# asvs_touchstone_score
#
# Grades an ASVS run against people's earlier decisions, inside Governor, as
# the last step the orchestrator calls. It reads what the run already wrote
# (structured findings, metadata.yml), matches each finding to the findings
# people have decided in Triage, with Touchstone's fingerprint matcher, computes
# Touchstone's metrics with intervals, and keeps its own history: one record
# per run, and a canary per known-valid and per dismissed label (found or
# not, run after run). It never changes a finding or the report.
#
# GENERATED FILE. Touchstone's modules are embedded below (_SOURCES) by
# tools/build_governor_agent.py, so this agent and `touchstone score` compute
# the same numbers. Edit the template and regenerate; do not edit by hand.
#
# Actions (inputText = JSON object, "action" defaults to "score"):
#
#   score        repo, sha, reports_namespace (required)
#                metadata_yaml   metadata.yml as the orchestrator just wrote it
#                                (config hash, models, coverage); optional
#                run_id          default: last part of reports_namespace
#                scan_started    when the scan started (default: scan_date in
#                                metadata_yaml); only decisions made before
#                                it count
#                code_namespace  the source the scan downloaded (files:{repo});
#                                used to check names findings mention
#                auto_confidence default 0.7 (matcher decisions below it go to
#                                the judge, or to the review queue without one)
#                run_health      from the orchestrator: sections, failed,
#                                failed_share, broken, reasons, memory_written
#                memory_on       whether ASVS_MEMORY was on for the run
#                                (decisions shown to the audit as guidance)
#   load_labels  optional, rarely needed: an answer key built offline (repo,
#                sha or "any", fixture, labels, matcher, index), which then
#                takes precedence over Triage for that repo.
#                `touchstone governor bundle` builds this input.
#   status       repo: canaries and the last runs, from the runs namespace.
#
# The answer key is Triage: every finding of the repo that a person decided
# (memory, origin asvs:finding:{repo}, read-only), decided before the scan
# started. valid counts as valid; fp_wrong, fp_context and by_design as
# dismissed; duplicate separately. A decision ticked "hold out" is reported
# as a held-out label. The matcher's weights ship inside this file.
#
# Data store:
#   reads   consolidated_findings:{reports_namespace}  key "findings"
#           files:{repo}  the scan's source, for the code index
#           touchstone_labels:{repo}[@{sha}]  only if an offline key was loaded
#   writes  touchstone_runs:{repo}  index (run list), run:{run_id} (items,
#           matches, metrics), canaries
#
# Results go to three places:
#   - the data store above: full history, matches and canaries (canaries name
#     findings, so they stay here);
#   - the returned "touchstone" object, which the orchestrator puts in its
#     result; Governor keeps it on the run record (Run page card);
#   - memory, one entry per run, origin touchstone:verdict:{owner/repo},
#     type fact: verdict, reasons and the metrics with intervals, numbers
#     only, no finding titles or ids. On when the run had memory on
#     (memory_on, or ASVS_MEMORY) and TOUCHSTONE_MEMORY is not false.
#     Governor treats every touchstone:* origin as an evaluation: it is kept
#     out of the Review queue, Ask, and every search that does not name the
#     origin (origins=["touchstone:*"] finds them). Needs Governor's 0078.
#
# Verdict ("touchstone.verdict/1"): ok, out_of_bounds or not_comparable, with
# reasons. Each reason has a kind and says whether it is automatic:
#   broken   (automatic)  the orchestrator's run_health says the run broke
#   drift    (automatic)  labels are from another commit
#   range    (to confirm) recall, repeat rate or the findings count is outside
#                         the range of 2+ earlier runs of the same config
#   canary   (to confirm) known-valid labels the last same-config run found
#                         and this one missed
# A person confirms the "to confirm" ones; Touchstone acts on nothing.
#
# Judge (optional): TOUCHSTONE_JUDGE_PROVIDER and TOUCHSTONE_JUDGE_MODEL, via
# Governor's call_llm. It must not be a model the audit used; the agent
# refuses to judge with one, or with another precision of one (qwen3.8-27b-int4
# is qwen3.8-27b). TOUCHSTONE_JUDGE_TIMEOUT (120), TOUCHSTONE_JUDGE_MAX_TOKENS
# (4000: thinking models spend tokens before they answer; their <think> block
# is dropped before the JSON is read).
#
# Output (outputText = JSON): summary, touchstone (the verdict object, small,
# for the run record), result (touchstone.result/1, full), report_md.
# Errors come back as {"error": ...}; the orchestrator should log and go on.


async def run(input_dict, tools):
    import json
    import os
    import sys
    import types
    from datetime import datetime, timezone

    _VERSION = "__TOUCHSTONE_VERSION__"
    _SOURCES = __TOUCHSTONE_SOURCES__
    _ORDER = ["stats", "formats", "match", "metrics", "fingerprint", "adapters", "adapters.asvs", "adapters.triage"]
    _DEFAULT_MATCHER = __TOUCHSTONE_DEFAULT_MATCHER__

    def _err(msg):
        return {"outputText": json.dumps({"error": msg})}

    def _load():
        """Touchstone's modules from the embedded sources, under a private
        package name so an installed touchstone is never shadowed."""
        root = "_touchstone_" + _VERSION.replace(".", "_")
        if root in sys.modules:
            return sys.modules[root]
        pkg = types.ModuleType(root)
        pkg.__path__ = []
        pkg.__version__ = _VERSION
        sys.modules[root] = pkg
        for name in _ORDER:
            full = root + "." + name
            mod = types.ModuleType(full)
            if name == "adapters":
                mod.__path__ = []
            mod.__package__ = full if name == "adapters" else full.rsplit(".", 1)[0]
            sys.modules[full] = mod
            exec(compile(_SOURCES[name], f"<touchstone/{name.replace('.', '/')}.py>", "exec"), mod.__dict__)
            parent = sys.modules[full.rsplit(".", 1)[0]]
            setattr(parent, name.split(".")[-1], mod)
        return pkg

    def _ns(name):
        return data_store.use_namespace(name)

    def _get_json(ns, key, default=None):
        try:
            raw = ns.get(key)
        except Exception:
            return default
        if raw in (None, ""):
            return default
        try:
            return json.loads(raw) if isinstance(raw, str) else raw
        except Exception:
            return default

    def _now():
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    # ------------------------------------------------------------ memory
    def _off(name):
        return (os.environ.get(name) or "").strip().lower() in ("0", "false", "no", "off")

    def _on(name):
        return (os.environ.get(name) or "").strip().lower() in ("1", "true", "yes", "on")

    async def _remember_verdict(repo, ts_obj, memory_on):
        """One labelled entry per run. Never raises: memory is a copy."""
        if _off("TOUCHSTONE_MEMORY") or not (memory_on or _on("ASVS_MEMORY")):
            return None
        mem = globals().get("memory")
        if mem is None or not getattr(mem, "enabled", False) or getattr(mem, "can_write", True) is False:
            return None
        m = ts_obj.get("metrics") or {}

        def fmt(row):
            if not row or row.get("value") is None:
                return "n/a"
            ci = row.get("ci")
            return f"{row['value']:.0%}" + (f" ({ci[0]:.0%}–{ci[1]:.0%})" if ci else "")

        summary = (f"Touchstone verdict for {repo} run {ts_obj['run_id']}: {ts_obj['verdict'].replace('_', ' ')}; "
                   f"recall {fmt(m.get('recall'))}, repeat of dismissed {fmt(m.get('repeat_dismissed'))}")
        body_lines = [f"# Touchstone verdict: {ts_obj['verdict'].replace('_', ' ')}", "",
                      "An evaluation of this scan against people's earlier decisions. "
                      "It is not a finding and not guidance.", "",
                      f"- run: {ts_obj['run_id']}", f"- config: {ts_obj.get('config_hash')}",
                      f"- fixture: {ts_obj['fixture']['id']} v{ts_obj['fixture']['version']}",
                      f"- recall of known-valid: {fmt(m.get('recall'))}",
                      f"- repeat rate of dismissed: {fmt(m.get('repeat_dismissed'))}",
                      f"- precision: {fmt(m.get('precision'))}",
                      f"- stability vs same-config runs: {fmt(m.get('stability'))}",
                      f"- canary regressions: {len(ts_obj.get('regressions') or [])}",
                      f"- needs a person to confirm: {'yes' if ts_obj.get('needs_confirmation') else 'no'}"]
        if ts_obj.get("reasons"):
            body_lines += ["", "Reasons:"] + [f"- {r['kind']} ({'automatic' if r['automatic'] else 'to confirm'}): {r['text']}"
                                               for r in ts_obj["reasons"]]
        try:
            return await mem.write(summary=summary[:300], body="\n".join(body_lines) + "\n", type="fact",
                                   source=[], title=summary[:120], origin=f"touchstone:verdict:{repo}",
                                   supersedes=None, model="touchstone " + _VERSION)
        except Exception as e:
            print(f"[touchstone] WARN: verdict not written to memory ({type(e).__name__}: {e})", flush=True)
            return None

    # ------------------------------------------------------------ judge
    def _judge_config(pipeline_models):
        provider = (os.environ.get("TOUCHSTONE_JUDGE_PROVIDER") or "").strip()
        model = (os.environ.get("TOUCHSTONE_JUDGE_MODEL") or "").strip()
        if not provider or not model or globals().get("call_llm") is None:
            return None, None
        def _same(judge, audit):
            # Same weights count as the same model: qwen3.8-27b-int4 is qwen3.8-27b.
            j, a = judge.lower().split("/")[-1], str(audit).lower().split("/")[-1]
            return bool(a) and (j == a or j.startswith(a + "-") or a.startswith(j + "-"))
        if any(_same(model, m) for m in pipeline_models or []):
            return None, f"judge model {model} is (a variant of) one the audit used; not judging (pick another)"
        return {"provider": provider, "model": model,
                "timeout": int(os.environ.get("TOUCHSTONE_JUDGE_TIMEOUT") or 120),
                "max_tokens": int(os.environ.get("TOUCHSTONE_JUDGE_MAX_TOKENS") or 4000)}, None

    JUDGE_PROMPT = (
        "You compare one security finding from a new scan with findings people already decided "
        "from an earlier scan of the same code. Pick the candidate that is the SAME issue (same "
        "weakness at the same place, so one fix resolves both), or say RELATED (same area, a "
        "different issue) or NONE. Wording differs between scans; judge the substance.\n\n"
        "New finding:\n{item}\n\nCandidates:\n{candidates}\n\n"
        'Return only JSON: {{"target": "<candidate id or null>", "relation": "same|related|none", '
        '"reason": "<=25 words"}}')

    def _brief(i):
        return json.dumps({"id": i.id, "title": i.title, "severity": i.severity, "files": i.files[:6],
                           "asvs": i.requirements, "cwe": i.category, "description": (i.description or "")[:900]})

    async def _judge(cfg, item, candidates):
        import re as _re
        prompt = JUDGE_PROMPT.format(item=_brief(item), candidates="\n".join(_brief(c) for c in candidates))
        raw, _ = await call_llm(provider=cfg["provider"], model=cfg["model"],
                                messages=[{"role": "user", "content": prompt}],
                                parameters={"max_tokens": cfg["max_tokens"]}, timeout=cfg["timeout"])
        # Thinking models put their reasoning first (and it can hold braces):
        # drop it, then take the last JSON object in what is left.
        text = _re.sub(r"<think>[\s\S]*?(</think>|$)", "", raw or "")
        answer = {}
        for m in reversed(list(_re.finditer(r"\{[^{}]*\}", text))):
            try:
                answer = json.loads(m.group())
                break
            except Exception:
                continue
        relation = str(answer.get("relation") or "none").lower()
        target = answer.get("target")
        if relation not in ("same", "related", "none") or (target and target not in {c.id for c in candidates}):
            return None, "none", "unparseable or off-list answer"
        return (target if relation != "none" else None), relation, str(answer.get("reason") or "")[:300]

    # ------------------------------------------------------------ actions
    def _labels_ns(repo, sha):
        for name in (f"touchstone_labels:{repo}@{sha}", f"touchstone_labels:{repo}"):
            ns = _ns(name)
            if _get_json(ns, "fixture.json"):
                return name, ns
        return None, None

    def load_labels(ts, params):
        repo = (params.get("repo") or "").strip().strip("/")
        sha = (params.get("sha") or "").strip()
        if not repo or not sha or not params.get("fixture") or not params.get("labels"):
            return _err("load_labels needs repo, sha (or 'any'), fixture and labels")
        labels = [ts.formats.Label.from_dict(d) for d in params["labels"]]      # validates the shape
        name = f"touchstone_labels:{repo}" if sha == "any" else f"touchstone_labels:{repo}@{sha}"
        ns = _ns(name)
        ns.set("fixture.json", json.dumps(params["fixture"]))
        ns.set("labels.jsonl", "\n".join(json.dumps(l.to_dict()) for l in labels) + "\n")
        if params.get("matcher"):
            ts.fingerprint.Matcher.from_json(params["matcher"])                  # validates the features
            ns.set("matcher.json", json.dumps(params["matcher"]))
        if params.get("index"):
            ns.set("index.json", json.dumps(params["index"]))
        return {"outputText": json.dumps({"namespace": name, "labels": len(labels),
                                          "matcher": bool(params.get("matcher")), "index": bool(params.get("index"))})}

    def status(ts, params):
        repo = (params.get("repo") or "").strip().strip("/")
        ns = _ns(f"touchstone_runs:{repo}")
        return {"outputText": json.dumps({"runs": (_get_json(ns, "index", []) or [])[-20:],
                                          "canaries": _get_json(ns, "canaries", {})}, indent=2)}

    async def score(ts, params):
        F, M, X, P, A = ts.formats, ts.match, ts.metrics, ts.fingerprint, ts.adapters.asvs
        repo = (params.get("repo") or "").strip().strip("/")
        sha = (params.get("sha") or "").strip()
        reports_namespace = (params.get("reports_namespace") or "").strip()
        if not repo or not sha or not reports_namespace:
            return _err("repo, sha and reports_namespace are required")
        run_id = (params.get("run_id") or reports_namespace.rstrip("/").split("/")[-1].split(":")[-1]).strip()
        auto = float(params.get("auto_confidence", 0.7))

        # The run: structured findings and its metadata.
        findings = _get_json(_ns(f"consolidated_findings:{reports_namespace}"), "findings")
        if findings is not None:
            items = [F.Item.from_dict(d) for d in A.items_from_structured(findings)]
        else:   # reports from before consolidate persisted structured findings
            md = _ns(reports_namespace).get(params.get("consolidated_key") or "consolidated.md")
            if not md:
                return _err(f"no findings: neither consolidated_findings:{reports_namespace} nor consolidated.md")
            items = [F.Item.from_dict(d) for d in A.parse_consolidated(md)]
        meta = A.read_metadata_text(params.get("metadata_yaml") or "")
        record = {"run_id": run_id, "pipeline": "asvs", "config_hash": A.config_hash(meta) if meta else None,
                  "config": {k: meta.get(k) for k in A.CONFIG_KEYS} if meta else {}, "models": meta.get("audit_models"),
                  "target": {"repo": repo, "commit": sha}, "started": meta.get("scan_date"),
                  "wall_seconds": meta.get("run_seconds"), "findings_total": meta.get("findings_total"),
                  "parsed_findings": len(items), "version": params.get("version")}
        run = F.Run(run_id, record, items)

        # The answer key. Normally people's Triage decisions: every decided
        # asvs:finding:{repo} entry in memory, read-only, decided before this
        # scan started. A key built offline and loaded into
        # touchstone_labels:{repo}[@sha] takes precedence when present.
        T = ts.adapters.triage
        labels_name, lns = _labels_ns(repo, sha)
        matcher_json = index_json = None
        labels_commit, other_commit = None, False
        if lns is not None:
            fixture_meta = _get_json(lns, "fixture.json")
            labels = [F.Label.from_dict(json.loads(line)) for line in (lns.get("labels.jsonl") or "").splitlines() if line.strip()]
            fixture = F.Fixture(id=fixture_meta["id"], version=str(fixture_meta.get("version", "1")),
                                target=fixture_meta.get("target", {}), labels=labels,
                                auditable_files=fixture_meta.get("auditable_files"))
            for key in ("valid", "dismissed", "separate"):
                if key in fixture_meta:
                    setattr(fixture, key, {F.normalize_disposition(v) for v in fixture_meta[key]})
            matcher_json, index_json = _get_json(lns, "matcher.json"), _get_json(lns, "index.json")
            labels_commit = (fixture.target or {}).get("sha") or (fixture.target or {}).get("commit")
            other_commit = bool(labels_commit) and not sha.startswith(str(labels_commit)) and not str(labels_commit).startswith(sha)
        else:
            mem = globals().get("memory")
            if mem is None or not getattr(mem, "enabled", False):
                return {"outputText": json.dumps({"skipped": "memory is off, so there are no Triage decisions "
                                                             "to grade against", "run_id": run_id})}
            entries = await mem.search(None, domain="*", origins=[f"asvs:finding:{repo}"],
                                       include_inactive=True, disposition="any", limit=2000)
            started = params.get("scan_started") or meta.get("scan_date")
            try:
                shown_after = int(os.environ.get("ASVS_HOLDOUT_SHOWN_AFTER") or 3)
            except ValueError:
                shown_after = 3
            labels = T.labels_from_entries(entries or [], decided_before=started, shown_after=shown_after)
            if not labels:
                return {"outputText": json.dumps({"skipped": f"no findings of {repo} decided in Triage before "
                                                             f"this scan", "run_id": run_id})}
            fixture = T.triage_fixture(repo, labels)
            labels_name = f"Triage (asvs:finding:{repo})"
        matcher_json = matcher_json or _DEFAULT_MATCHER
        matcher = P.Matcher.from_json(matcher_json) if matcher_json else None
        index = P.SourceIndex.from_json(index_json) if index_json else None
        if index is None and params.get("code_namespace"):
            # The source this scan downloaded: path -> text.
            try:
                index = P.SourceIndex.from_files(_ns(params["code_namespace"]).get_all() or {})
            except Exception as e:
                print(f"[touchstone] code index skipped ({type(e).__name__}: {e})", flush=True)

        # Match: the matcher decides what it is sure of; the judge (if any) the rest.
        matches = M.match_items(items, labels, matcher=matcher, index=index, auto_confidence=auto)
        judge_cfg, judge_note = _judge_config(record.get("models"))
        judged = 0
        if judge_cfg:
            by_id = {l.id: l for l in labels}
            item_by_id = {i.id: i for i in items}
            for k, m in enumerate(matches):
                if m.method not in ("matcher-low", "rules") or (m.method == "rules" and m.relation == "same"):
                    continue
                cand_ids = [c.split(":")[0] for c in m.reason.replace("candidates ", "").split(", ") if c] if m.method == "matcher-low" else []
                cands = [by_id[c] for c in cand_ids if c in by_id] or sorted(labels, key=lambda l: -M.rule_score(item_by_id[m.item], l))[:5]
                try:
                    target, relation, why = await _judge(judge_cfg, item_by_id[m.item], cands)
                    matches[k] = M.Match(m.item, target, relation, m.score, "judge", why)
                    judged += 1
                except Exception as e:
                    print(f"[touchstone] judge failed for {m.item} ({type(e).__name__}: {e}); kept the matcher's answer", flush=True)

        metrics = X.run_metrics(run, fixture, matches)
        heldout = fixture.split("heldout") if any(l.heldout for l in labels) else None
        metrics_heldout = X.run_metrics(run, heldout, matches) if heldout else None

        # History: earlier runs of the same configuration at the same commit give stability.
        rns = _ns(f"touchstone_runs:{repo}")
        index_rows = _get_json(rns, "index", []) or []
        peers = [r for r in index_rows if r.get("config_hash") and r.get("config_hash") == record["config_hash"]
                 and r.get("sha") == sha and r.get("run_id") != run_id][-4:]
        peer_runs, peer_matches = [run], {run_id: matches}
        for r in peers:
            saved = _get_json(rns, f"run:{r['run_id']}")
            if saved:
                peer_runs.append(F.Run(r["run_id"], saved.get("record", {}), [F.Item.from_dict(d) for d in saved["items"]]))
                peer_matches[r["run_id"]] = [M.Match(**d) for d in saved["matches"]]
        cross = X.cross_run_metrics(peer_runs, fixture, peer_matches) if len(peer_runs) >= 2 else None

        # Canaries: every valid and every dismissed label, found or not, run after run.
        canaries = _get_json(rns, "canaries", {}) or {}
        same_targets = {m.target for m in matches if m.relation == "same" and m.target}
        regressions = []
        for label in labels:
            kind = "valid" if label.disposition in fixture.valid else "dismissed" if label.disposition in fixture.dismissed else None
            if kind is None:
                continue
            c = canaries.setdefault(label.id, {"kind": kind, "title": label.title[:120], "history": []})
            found = label.id in same_targets
            last_same_config = [h for h in c["history"] if h.get("config_hash") == record["config_hash"]]
            if kind == "valid" and not found and last_same_config and last_same_config[-1]["found"]:
                regressions.append(label.id)
            c["history"] = (c["history"] + [{"run_id": run_id, "sha": sha[:12], "config_hash": record["config_hash"],
                                             "found": found, "at": _now()}])[-50:]

        def _value(name, src=metrics):
            row = src.get(name) if src else None
            return row.get("value") if isinstance(row, dict) else None

        result = {"schema": "touchstone.result/1", "touchstone": _VERSION, "created": _now(),
                  "fixture": {"id": fixture.id, "version": fixture.version, "labels": len(labels),
                              "valid": len(fixture.labels_with(fixture.valid)),
                              "dismissed": len(fixture.labels_with(fixture.dismissed)),
                              "source": labels_name, "other_commit": other_commit},
                  "matching": {"method": "fingerprint matcher" if matcher else "rules", "index": bool(index),
                               "auto_confidence": auto, "judge": judge_cfg["model"] if judge_cfg else None,
                               "judge_note": judge_note, "judged": judged,
                               "methods": {k: sum(m.method == k for m in matches) for k in {m.method for m in matches}}},
                  "run": record, "metrics": metrics, "metrics_heldout": metrics_heldout,
                  "cross_run": cross, "peers": [r["run_id"] for r in peers], "regressions": regressions}

        rns.set(f"run:{run_id}", json.dumps({"record": record, "items": [i.to_dict() for i in items],
                                             "matches": [m.to_dict() for m in matches], "metrics": metrics}, default=list))
        index_rows = [r for r in index_rows if r.get("run_id") != run_id] + [{
            "run_id": run_id, "sha": sha, "config_hash": record["config_hash"], "at": _now(),
            "recall": _value("known_valid_recall"), "repeat": _value("repeat_rate_dismissed"),
            "precision": _value("precision_vs_triage"), "findings": len(items)}]
        rns.set("index", json.dumps(index_rows[-500:]))
        rns.set("canaries", json.dumps(canaries))

        def pct(v):
            return "n/a" if v is None else f"{v:.0%}"

        def ci(name, src=metrics):
            row = (src or {}).get(name) or {}
            return f" ({row['ci'][0]:.0%}–{row['ci'][1]:.0%})" if row.get("ci") else ""

        valid_found = sum(1 for c in canaries.values() if c["kind"] == "valid" and c["history"][-1]["run_id"] == run_id and c["history"][-1]["found"])
        valid_total = sum(1 for c in canaries.values() if c["kind"] == "valid" and c["history"][-1]["run_id"] == run_id)
        lines = [f"# Touchstone: {run_id}", "",
                 f"Graded against {fixture.id} v{fixture.version} ({len(labels)} labels"
                 + (", from another commit" if other_commit else "") + f"), matching by "
                 + result["matching"]["method"] + (f", judge {judge_cfg['model']}" if judge_cfg else "") + ".", "",
                 "| metric | value (95% CI) |", "|---|---|",
                 f"| known-valid recall | {pct(_value('known_valid_recall'))}{ci('known_valid_recall')} ({valid_found} of {valid_total}) |",
                 f"| repeat rate, dismissed | {pct(_value('repeat_rate_dismissed'))}{ci('repeat_rate_dismissed')} |",
                 f"| precision vs triage | {pct(_value('precision_vs_triage'))}{ci('precision_vs_triage')} |"]
        if cross and cross.get("stability"):
            lines.append(f"| stability vs {len(peers)} earlier run(s), same config | {pct(cross['stability']['value'])} |")
        if metrics_heldout:
            lines.append(f"| known-valid recall, held-out labels | {pct(_value('known_valid_recall', metrics_heldout))} |")
        lines += ["", f"Matches: " + ", ".join(f"{k} {v}" for k, v in sorted(result["matching"]["methods"].items()))
                  + f"; {len(metrics.get('new_unlabeled') or [])} findings match no label."]
        if regressions:
            lines += ["", "**Regressions:** known-valid labels found by the last run of this configuration and missed now: "
                      + ", ".join(regressions)]
        if judge_note:
            lines += ["", f"Note: {judge_note}"]
        report_md = "\n".join(lines) + "\n"

        summary_line = (f"Touchstone {run_id}: recall {pct(_value('known_valid_recall'))} ({valid_found}/{valid_total}), "
                        f"repeat {pct(_value('repeat_rate_dismissed'))}, precision {pct(_value('precision_vs_triage'))}"
                        + (f", {len(regressions)} regression(s)" if regressions else ""))
        # ---- verdict: is this run usable, and comparable with the ones before? ----
        health = params.get("run_health") or {}
        reasons = []
        if health.get("broken"):
            reasons.append({"kind": "broken", "automatic": True,
                            "text": "; ".join(health.get("reasons") or []) or "the orchestrator marked the run broken"})
        if other_commit:
            reasons.append({"kind": "drift", "automatic": True,
                            "text": f"labels are for commit {labels_commit}, not {sha[:12]}"})
        earlier = [r for r in index_rows if r.get("run_id") != run_id and r.get("sha") == sha
                   and r.get("config_hash") and r.get("config_hash") == record["config_hash"]]
        if len(earlier) >= 2:
            for name, key, label in (("known_valid_recall", "recall", "recall"),
                                     ("repeat_rate_dismissed", "repeat", "repeat rate of dismissed")):
                vals = [r[key] for r in earlier if r.get(key) is not None]
                row = metrics.get(name) or {}
                v, band = row.get("value"), row.get("ci")
                if len(vals) >= 2 and v is not None and not (min(vals) <= v <= max(vals)):
                    # Outside the earlier runs' range AND its own interval misses their mean.
                    mean = sum(vals) / len(vals)
                    if not band or not (band[0] <= mean <= band[1]):
                        reasons.append({"kind": "range", "automatic": False,
                                        "text": f"{label} {v:.0%}, earlier same-config runs {min(vals):.0%}–{max(vals):.0%}"})
            counts = [r["findings"] for r in earlier if r.get("findings")]
            if counts and not (0.5 * min(counts) <= len(items) <= 1.5 * max(counts)):
                reasons.append({"kind": "range", "automatic": False,
                                "text": f"{len(items)} findings, earlier same-config runs {min(counts)}–{max(counts)}"})
        if regressions:
            reasons.append({"kind": "canary", "automatic": False,
                            "text": f"{len(regressions)} known-valid finding(s) found by the last same-config run, missed now"})
        verdict = ("not_comparable" if any(r["kind"] == "drift" for r in reasons)
                   else "out_of_bounds" if reasons else "ok")

        def _m(name, src=metrics):
            row = (src or {}).get(name)
            return {k: row.get(k) for k in ("value", "ci", "n")} if isinstance(row, dict) else None

        touchstone = {
            "schema": "touchstone.verdict/1", "touchstone": _VERSION, "run_id": run_id,
            "verdict": verdict, "reasons": reasons,
            "needs_confirmation": any(not r["automatic"] for r in reasons),
            "config_hash": record["config_hash"], "fixture": {"id": fixture.id, "version": fixture.version,
                                                               "other_commit": other_commit},
            "metrics": {"recall": _m("known_valid_recall"), "repeat_dismissed": _m("repeat_rate_dismissed"),
                        "precision": _m("precision_vs_triage"),
                        "stability": (cross or {}).get("stability") and {
                            "value": cross["stability"].get("value"), "ci": cross["stability"].get("ci"),
                            "n": len(peer_runs)}},
            "heldout": {"recall": _m("known_valid_recall", metrics_heldout),
                        "repeat_dismissed": _m("repeat_rate_dismissed", metrics_heldout)} if metrics_heldout else None,
            "memory_on": params.get("memory_on"),
            "regressions": regressions,
            "matching": {"method": result["matching"]["method"], "judged": judged,
                         "unsure": sum(m.method == "matcher-low" for m in matches)},
        }
        result["verdict"] = touchstone
        if verdict != "ok":
            report_md += ("\n**Verdict: " + verdict.replace("_", " ") + "**\n\n"
                          + "\n".join(f"- {r['text']} ({r['kind']}, {'automatic' if r['automatic'] else 'to confirm'})"
                                       for r in reasons) + "\n")
            summary_line += f"; {verdict.replace('_', ' ')}: " + "; ".join(r["text"] for r in reasons)
        await _remember_verdict(repo, touchstone, params.get("memory_on"))
        print(f"[touchstone] {summary_line}", flush=True)
        return {"outputText": json.dumps({"summary": summary_line, "touchstone": touchstone, "result": result,
                                          "report_md": report_md}, default=list)}

    try:
        try:
            params = json.loads(input_dict.get("inputText") or "{}")
        except Exception as e:
            return _err(f"inputText must be JSON: {e}")
        if not isinstance(params, dict):
            return _err("inputText must be a JSON object")
        ts = _load()
        action = (params.get("action") or "score").strip()
        if action == "load_labels":
            return load_labels(ts, params)
        if action == "status":
            return status(ts, params)
        if action == "score":
            return await score(ts, params)
        return _err(f"unknown action {action!r} (score, load_labels, status)")
    except Exception as e:
        import traceback
        print(traceback.format_exc(), flush=True)
        return {"outputText": json.dumps({"error": f"{type(e).__name__}: {str(e) or '(no message)'}"})}
