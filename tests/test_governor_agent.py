"""The generated Governor agent, run against a fake Governor (data store, memory, call_llm).

Checks: it is current with the library; load_labels -> score -> status works;
its metrics equal the library's on the same inputs; canaries and regressions
accumulate; the judge is used only for unsure matches and never with an
audit model; errors come back as JSON instead of raising.
"""
import asyncio
import json
from pathlib import Path
import subprocess
import sys

from touchstone.fingerprint import Matcher
from touchstone.formats import Fixture, Item, Run
from touchstone.match import match_items
from touchstone.matcher_eval import evaluate
from touchstone.metrics import run_metrics
from test_fingerprint import _synthetic

ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / "governor" / "asvs_touchstone_score.py"


class FakeNamespace:
    def __init__(self):
        self.data = {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value):
        assert isinstance(value, str)
        self.data[key] = value


class FakeStore:
    def __init__(self):
        self.spaces = {}

    def use_namespace(self, name):
        return self.spaces.setdefault(name, FakeNamespace())


class FakeMemory:
    enabled = True

    def __init__(self):
        self.entries = []

    async def search(self, query, origin=None, origins=None, limit=50, disposition=None, include_inactive=False, **kw):
        wanted = set(origins or ([origin] if origin else []))
        out = [e for e in reversed(self.entries) if not wanted or e["origin"] in wanted]
        if disposition == "any":
            out = [e for e in out if e.get("disposition")]
        return out[:limit]

    async def write(self, **kw):
        kw["id"] = f"m{len(self.entries)}"
        self.entries.append(kw)
        return kw["id"]


def _agent(store, memory=None, call_llm=None):
    env = {"data_store": store, "memory": memory, "call_llm": call_llm}
    exec(compile(AGENT.read_text(), str(AGENT), "exec"), env)
    return lambda params: json.loads(asyncio.run(env["run"]({"inputText": json.dumps(params)}, {}))["outputText"])


def _structured(items):
    """Items back into the shape asvs_consolidate persists."""
    return [{"global_id": i.id, "title": i.title, "severity": i.severity.capitalize(), "cwe": i.category,
             "asvs_sections": i.requirements, "affected_files": [{"file": f, "line": "1"} for f in i.files],
             "description": i.description} for i in items]


META = "project: demo\nrepo: acme/demo\nhead_sha: abc1234\naudit_models: [model-a, model-b]\nasvs_level: L3\nscan_date: 2026-11-26\n"


def _setup(monkeypatch_env=None):
    labels, run, pairs = _synthetic()
    matcher = evaluate(labels, run, pairs, folds=4)["matcher"]
    fixture = {"id": "demo-abc1234", "version": "1", "target": {"repo": "acme/demo", "sha": "abc1234"},
               "valid": ["valid"], "dismissed": ["false_positive", "by_design"]}
    store = FakeStore()
    return labels, run, matcher, fixture, store


def test_generated_agent_is_current():
    assert subprocess.run([sys.executable, str(ROOT / "tools/build_governor_agent.py"), "--check"]).returncode == 0


def test_load_score_status_and_parity(monkeypatch):
    monkeypatch.setenv("ASVS_MEMORY", "true")
    labels, run, matcher, fixture, store = _setup()
    memory = FakeMemory()
    agent = _agent(store, memory)
    loaded = agent({"action": "load_labels", "repo": "acme/demo", "sha": "abc1234", "fixture": fixture,
                    "labels": [l.to_dict() for l in labels], "matcher": matcher})
    assert loaded["labels"] == len(labels) and loaded["matcher"]
    store.use_namespace("consolidated_findings:audit-reports:out/1").set("findings", json.dumps(_structured(run)))
    out = agent({"repo": "acme/demo", "sha": "abc1234", "reports_namespace": "audit-reports:out/1", "metadata_yaml": META})
    assert "error" not in out, out
    # Same numbers as the library on the same inputs.
    fx = Fixture(fixture["id"], "1", fixture["target"], labels, valid={"valid"}, dismissed={"false_positive", "by_design"})
    lib_items = [Item.from_dict(d) for d in [i.to_dict() for i in run]]
    lib = run_metrics(Run("1", {}, lib_items), fx, match_items(lib_items, labels, matcher=Matcher.from_json(matcher)))
    for name in ("known_valid_recall", "repeat_rate_dismissed", "precision_vs_triage"):
        assert out["result"]["metrics"][name]["value"] == lib[name]["value"]
    assert out["result"]["run"]["config_hash"].startswith("sha256:")
    # One labelled verdict entry per run, numbers only: no finding ids or titles.
    assert [e["origin"] for e in memory.entries] == ["touchstone:verdict:acme/demo"]
    assert memory.entries[0]["type"] == "fact" and "not a finding" in memory.entries[0]["body"]
    assert not any(l.id in memory.entries[0]["body"] or l.title in memory.entries[0]["body"] for l in labels)
    ts = out["touchstone"]
    assert ts["verdict"] == "ok" and ts["reasons"] == [] and ts["metrics"]["recall"]["value"] is not None
    assert len(json.dumps(ts)) < 4000    # small enough for the run record

    # A second run of the same config at the same commit: stability against the first,
    # and a regression when a valid label found before is missed now.
    found_before = out["result"]["metrics"].get("valid_found") or []
    assert found_before, "synthetic run should find at least one valid label"
    lost = found_before[0]
    lost_files = {l.files[0] for l in labels if l.id == lost and l.files}
    second = [i for i in run if not (set(i.files) & lost_files) and lost.replace("L-", "") not in i.id]
    store.use_namespace("consolidated_findings:audit-reports:out/2").set("findings", json.dumps(_structured(second)))
    out2 = agent({"repo": "acme/demo", "sha": "abc1234", "reports_namespace": "audit-reports:out/2", "metadata_yaml": META})
    assert out2["result"]["peers"] == ["1"] and out2["result"]["cross_run"]["stability"]["value"] > 0.5
    assert lost in out2["result"]["regressions"] and "Regressions" in out2["report_md"]
    assert out2["touchstone"]["verdict"] == "out_of_bounds" and out2["touchstone"]["needs_confirmation"]
    assert [r["kind"] for r in out2["touchstone"]["reasons"]] == ["canary"]
    status = agent({"action": "status", "repo": "acme/demo"})
    assert [r["run_id"] for r in status["runs"]] == ["1", "2"] and status["canaries"][lost]["history"][-1]["found"] is False


def test_judge_only_for_unsure_and_never_an_audit_model(monkeypatch):
    labels, run, matcher, fixture, store = _setup()
    calls = []

    async def call_llm(provider, model, messages, parameters, timeout, **kw):
        calls.append(model)
        # A thinking model: reasoning with braces first, then the answer.
        return ('<think>maybe {"relation": "same"} ... no</think>\n'
                + json.dumps({"target": None, "relation": "none", "reason": "test"})), {}

    agent = _agent(store, None, call_llm)
    agent({"action": "load_labels", "repo": "acme/demo", "sha": "abc1234", "fixture": fixture,
           "labels": [l.to_dict() for l in labels], "matcher": matcher})
    store.use_namespace("consolidated_findings:r:1").set("findings", json.dumps(_structured(run)))
    monkeypatch.setenv("TOUCHSTONE_JUDGE_PROVIDER", "llmao")
    monkeypatch.setenv("TOUCHSTONE_JUDGE_MODEL", "model-a")         # an audit model: refused
    out = agent({"repo": "acme/demo", "sha": "abc1234", "reports_namespace": "r:1", "metadata_yaml": META})
    assert not calls and "audit used" in out["result"]["matching"]["judge_note"]
    monkeypatch.setenv("TOUCHSTONE_JUDGE_MODEL", "model-a-int4")    # same weights, other precision: refused
    out = agent({"repo": "acme/demo", "sha": "abc1234", "reports_namespace": "r:1", "metadata_yaml": META})
    assert not calls and "variant" in out["result"]["matching"]["judge_note"]
    monkeypatch.setenv("TOUCHSTONE_JUDGE_MODEL", "judge-model")
    out = agent({"repo": "acme/demo", "sha": "abc1234", "reports_namespace": "r:1", "metadata_yaml": META,
                 "auto_confidence": 0.95})
    unsure = out["result"]["matching"]["judged"]
    assert unsure == len(calls) and 0 < unsure < len(run) and set(calls) == {"judge-model"}
    # The answer after the think block won: everything judged is "none", none "same".
    assert out["result"]["matching"]["methods"].get("judge") == unsure


def test_errors_are_json_and_missing_labels_skip():
    store = FakeStore()
    agent = _agent(store)
    assert "error" in agent({"repo": "acme/demo"})
    store.use_namespace("consolidated_findings:r:1").set("findings", "[]")
    assert "skipped" in agent({"repo": "acme/demo", "sha": "abc", "reports_namespace": "r:1"})
    assert "error" in agent({"action": "nope"})


def test_falls_back_to_consolidated_md():
    labels, run, matcher, fixture, store = _setup()
    agent = _agent(store)
    agent({"action": "load_labels", "repo": "acme/demo", "sha": "any", "fixture": fixture, "labels": [l.to_dict() for l in labels]})
    md = "\n".join(f"#### FINDING-{n:03d}: {i.title}\n\n| Severity | ASVS Level(s) | CWE | ASVS sections | Files |\n| --- | --- | --- | --- | --- |\n"
                   f"| Medium | L3 | N/A | {', '.join(i.requirements)} | {', '.join(i.files) or 'N/A'} |\n\n**Description**\n{i.description}\n\n---\n"
                   for n, i in enumerate(run, 1))
    store.use_namespace("r:md").set("consolidated.md", md)
    out = agent({"repo": "acme/demo", "sha": "def5678", "reports_namespace": "r:md"})
    assert out["result"]["run"]["parsed_findings"] == len(run)
    assert out["result"]["matching"]["method"] == "fingerprint matcher"   # the built-in weights
    assert out["result"]["fixture"]["other_commit"] is True and "another commit" in out["report_md"]


def test_verdicts_broken_drift_and_range():
    labels, run, matcher, fixture, store = _setup()
    agent = _agent(store)
    agent({"action": "load_labels", "repo": "acme/demo", "sha": "abc1234", "fixture": fixture,
           "labels": [l.to_dict() for l in labels], "matcher": matcher})

    def scan(ns, items, **extra):
        store.use_namespace(f"consolidated_findings:{ns}").set("findings", json.dumps(_structured(items)))
        return agent({"repo": "acme/demo", "sha": "abc1234", "reports_namespace": ns, "metadata_yaml": META, **extra})

    broken = scan("r:b", run, run_health={"broken": True, "reasons": ["12 of 40 sections failed"]})["touchstone"]
    assert broken["verdict"] == "out_of_bounds" and broken["reasons"][0] == {
        "kind": "broken", "automatic": True, "text": "12 of 40 sections failed"} and not broken["needs_confirmation"]
    # Two more normal runs make a range; then a run with a fifth of the findings is out of it.
    scan("r:2", run)
    scan("r:3", run)
    thin = scan("r:4", run[: len(run) // 5])["touchstone"]
    kinds = {r["kind"] for r in thin["reasons"]}
    assert thin["verdict"] == "out_of_bounds" and "range" in kinds and thin["needs_confirmation"]
    # Labels of another commit: not comparable, whatever else.
    other = agent({"repo": "acme/demo", "sha": "fff9999", "reports_namespace": "r:2", "metadata_yaml": META})
    assert other.get("skipped")          # no labels for that commit, and none for "any"
    agent({"action": "load_labels", "repo": "acme/demo", "sha": "any", "fixture": fixture,
           "labels": [l.to_dict() for l in labels]})
    other = agent({"repo": "acme/demo", "sha": "fff9999", "reports_namespace": "r:2", "metadata_yaml": META})
    assert other["touchstone"]["verdict"] == "not_comparable" and other["touchstone"]["reasons"][0]["kind"] == "drift"


# ---------------------------------------------------------------- Triage
TRIAGE = {"valid": "valid", "false_positive": "fp_wrong", "by_design": "by_design"}


def _entries(labels, repo="acme/demo", decided_at="2026-11-20T10:00:00Z"):
    """Labels as Governor's memory holds them: asvs:finding entries a person decided."""
    out = []
    for n, l in enumerate(labels):
        body = "\n".join([f"# {l.title}", "", f"- Finding: FINDING-{n:03d}", f"- Severity: {l.severity}",
                          f"- CWE: {l.category or 'none'}", f"- ASVS: {', '.join(l.requirements) or 'none'}",
                          f"- Repository: {repo} @ abc1234", "- Report: audit-reports:x", "", l.description])
        out.append({"id": f"mem-{n}", "origin": f"asvs:finding:{repo}", "title": l.title, "body": body,
                    "source": [f"https://github.com/{repo}/blob/abc1234/{f}#L10" for f in l.files],
                    "evidence": {"finding": {"global_id": f"FINDING-{n:03d}", "file": l.files[0] if l.files else None}},
                    "disposition": TRIAGE.get(l.disposition), "decided_at": decided_at,
                    "decision": {"kind": TRIAGE.get(l.disposition), "why": "test"}})
    return out


def test_triage_labels_fields_cutoff_and_holdout():
    from touchstone.adapters.triage import labels_from_entries
    labels, run, matcher, fixture, store = _setup()
    labels = [l for l in labels if l.disposition in TRIAGE][:6]
    entries = _entries(labels)
    entries[1]["decided_at"] = "2026-12-01T00:00:00Z"                    # decided after the scan started
    entries[2]["status"] = "superseded"
    entries[3]["decision"]["holdout"] = True                               # held out, not yet shown
    entries[4]["decision"]["holdout"] = True; entries[4]["seen_in_runs"] = ["a", "b", "c"]   # shown again 3 times
    entries[5]["disposition"] = None                                       # undecided
    got = {l.id: l for l in labels_from_entries(entries, decided_before="2026-11-26T00:00:00Z")}
    assert set(got) == {"mem-0", "mem-3", "mem-4"}
    first = got["mem-0"]
    assert first.title == labels[0].title and first.files == labels[0].files
    assert first.requirements == labels[0].requirements and labels[0].description in first.description
    assert "- Finding" not in first.description and first.disposition == labels[0].disposition
    assert got["mem-3"].heldout is True and got["mem-4"].heldout is False


def test_scores_against_triage_with_no_setup(monkeypatch):
    """No load_labels, no matcher, no index loaded: Triage decisions, the built-in
    matcher and the scan's own source are enough, and the numbers match the library."""
    from touchstone.adapters.triage import labels_from_entries, triage_fixture
    from touchstone.fingerprint import Matcher
    labels, run, matcher, fixture, store = _setup()
    labels = [l for l in labels if l.disposition in TRIAGE]
    memory = FakeMemory()
    memory.entries = _entries(labels)
    agent = _agent(store, memory)
    store.use_namespace("consolidated_findings:r:t").set("findings", json.dumps(_structured(run)))
    src = store.use_namespace("files:acme/demo")
    src.set("app/login/LoginAction.java", "public class LoginAction { public void execute() {} }")
    src.get_all = lambda: dict(src.data)
    out = agent({"repo": "acme/demo", "sha": "abc1234", "reports_namespace": "r:t", "metadata_yaml": META,
                 "code_namespace": "files:acme/demo", "memory_on": True})
    assert "error" not in out and "skipped" not in out, out
    assert out["result"]["fixture"]["source"].startswith("Triage") and out["result"]["matching"]["index"]
    assert out["touchstone"]["verdict"] in ("ok", "out_of_bounds") and out["touchstone"]["fixture"]["other_commit"] is False
    lib_labels = labels_from_entries(memory.entries[:len(labels)], decided_before="2026-11-26")
    lib_items = [Item.from_dict(i.to_dict()) for i in run]
    lib = run_metrics(Run("t", {}, lib_items), triage_fixture("acme/demo", lib_labels),
                      match_items(lib_items, lib_labels, matcher=Matcher.from_json(_default_matcher())))
    for name in ("known_valid_recall", "repeat_rate_dismissed", "precision_vs_triage"):
        assert out["result"]["metrics"][name]["value"] == lib[name]["value"]
    # Decisions made after the scan started don't count; with none before, the scan is skipped.
    late = FakeMemory()
    late.entries = _entries(labels, decided_at="2026-12-31T00:00:00Z")
    assert "skipped" in _agent(store, late)({"repo": "acme/demo", "sha": "abc1234", "reports_namespace": "r:t",
                                             "metadata_yaml": META})


def _default_matcher():
    return json.loads((ROOT / "governor" / "default_matcher_weights.json").read_text())
