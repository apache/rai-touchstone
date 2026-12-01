import json
from pathlib import Path

import pytest

from touchstone import synthetic
from touchstone.cli import main
from touchstone.compare import compare_arms
from touchstone.formats import Fixture, Item, Run, import_label_csv, normalize_category, normalize_disposition, normalize_path
from touchstone.health import check_log
from touchstone.match import Match, ReplayJudge, calibrate, match_items, rule_score
from touchstone.metrics import capture_recapture, cross_run_metrics, ppi_precision, run_metrics


def test_normalizers():
    assert normalize_path("./src/A.java:120-130") == "src/A.java"
    assert normalize_category("cwe 79") == "CWE-79"
    assert normalize_disposition("Valid-new") == "valid"
    assert normalize_disposition("By design") == "by_design"
    assert normalize_disposition("something else") == "undecided"


def test_label_csv_import_with_mapping_and_holdout(tmp_path):
    csv_path = tmp_path / "triage.csv"
    csv_path.write_text("Finding,Title,Verdict,Location,CWE\n"
                        + "".join(f"F{i},issue {i},{'Valid-new' if i < 3 else 'False positive'},src/X{i}.java:10,CWE-79\n" for i in range(12)))
    labels = import_label_csv(csv_path, {"id": "Finding", "title": "Title", "disposition": "Verdict", "files": "Location", "category": "CWE"},
                              heldout_fraction=0.25, seed=1)
    assert [l.disposition for l in labels].count("valid") == 3
    assert labels[0].files == ["src/X0.java"] and labels[0].category == "CWE-79"
    assert sum(l.heldout for l in labels) == 3
    with pytest.raises(ValueError, match="no column"):
        import_label_csv(csv_path, {"id": "Nope"})


def test_rules_match_many_to_one_and_keep_related_apart():
    label = Item("L1", "remember-me key uses weak hash", "high", ["src/auth/Remember.java"], "CWE-327", ["V6.2.1"])
    other = Item("L2", "open redirect", "low", ["src/web/Redirect.java"], "CWE-601", ["V5.1.5"])
    same_a = Item("a", "weak hash for remember me key", "high", ["src/auth/Remember.java"], "CWE-327", ["V6.2.1"])
    same_b = Item("b", "remember-me cookie key: weak hashing", "medium", ["Remember.java"], "CWE-327", [])
    related = Item("c", "weak hash in token code", "medium", ["src/auth/Token.java"], "CWE-327", ["V6.2.1"])
    unrelated = Item("d", "verbose error page", "low", ["src/web/Error.java"], "CWE-209", [])
    matches = {m.item: m for m in match_items([same_a, same_b, related, unrelated], [label, other])}
    assert matches["a"].relation == "same" and matches["a"].target == "L1"
    assert matches["b"].relation == "same" and matches["b"].target == "L1"   # many-to-one
    assert matches["c"].relation == "related" and matches["c"].target == "L1"
    assert matches["d"].relation == "none" and matches["d"].target is None
    assert rule_score(same_a, label) > rule_score(related, label)


def test_judge_only_sees_rule_candidates_and_calibration():
    label = Item("L1", "xss in template", files=["a/T.java"], category="CWE-79")
    item = Item("x", "unescaped output", files=["b/Other.java"], category="CWE-79")
    judge = ReplayJudge({"x": ("L1", "same")})
    (m,) = match_items([item], [label], judge=judge)
    assert m.method == "judge" and m.relation == "same" and m.target == "L1"
    report = calibrate([m, Match("y", None, "none", 0, "judge")], {"x": ("L1", "same"), "y": ("L1", "related")})
    assert report["items"] == 2 and report["agreement"]["value"] == pytest.approx(0.5)


@pytest.fixture(scope="module")
def synthetic_world(tmp_path_factory):
    root = tmp_path_factory.mktemp("ts")
    synthetic.make(root, valid=40, false_positive=60, by_design=40, hardening=10, runs=4, recall=0.5, repeat=0.3, seed=3, name="base")
    synthetic.make(root, valid=40, false_positive=60, by_design=40, hardening=10, runs=4, recall=0.2, repeat=0.6, seed=3, name="worse")
    fixture = Fixture.load(root / "fixture" / "fixture.json")
    base = [Run.load(p) for p in sorted(root.glob("base-run*"))]
    worse = [Run.load(p) for p in sorted(root.glob("worse-run*"))]
    return root, fixture, base, worse


def test_metrics_recover_known_rates(synthetic_world):
    _root, fixture, base, _worse = synthetic_world
    matches = {r.id: match_items(r.items, fixture.labels) for r in base}
    recalls = [run_metrics(r, fixture, matches[r.id])["known_valid_recall"]["value"] for r in base]
    repeats = [run_metrics(r, fixture, matches[r.id])["repeat_rate_dismissed"]["value"] for r in base]
    assert sum(recalls) / len(recalls) == pytest.approx(0.5, abs=0.12)
    assert sum(repeats) / len(repeats) == pytest.approx(0.3, abs=0.1)
    cross = cross_run_metrics(base, fixture, matches)
    assert len(cross["pairs"]) == 6
    assert cross["valid_found_in_all"]["value"] < cross["valid_found_in_any"]["value"]
    assert cross["valid_found_in_all"]["value"] == pytest.approx(0.5 ** 4, abs=0.08)


def test_regression_gate_flags_a_worse_candidate(synthetic_world):
    _root, fixture, base, worse = synthetic_world
    matches = {r.id: match_items(r.items, fixture.labels) for r in base + worse}
    result = compare_arms(fixture, base, worse, matches)
    assert result["verdict"] == "needs sign-off"
    assert set(result["failed_gates"]) >= {"known_valid_recall", "repeat_rate_dismissed"}
    same = compare_arms(fixture, base[:2], base[2:], matches)
    assert same["verdict"] == "pass"
    assert all(g["verdict"] == "within noise" for k, g in same["gates"].items() if k in ("known_valid_recall", "repeat_rate_dismissed"))


def test_capture_recapture_is_a_floor(synthetic_world):
    _root, _fixture, base, _worse = synthetic_world
    est = capture_recapture(base[0], base[1])
    assert est["value"] >= est["seen"] - 1e-9
    assert est["both"] <= min(est["n1"], est["n2"])


def test_ppi_removes_a_generous_judge(synthetic_world):
    _root, fixture, base, _worse = synthetic_world
    valid = {l.id for l in fixture.labels_with(fixture.valid)}
    dismissed = {l.id for l in fixture.labels_with(fixture.dismissed)}
    decided = valid | dismissed
    truth = [m for r in base for m in match_items(r.items, fixture.labels) if m.relation == "same" and m.target in decided]
    true_precision = sum(m.target in valid for m in truth) / len(truth)
    some_valid = sorted(valid)[0]
    # A judge that wrongly maps every third dismissed match onto a valid label.
    judged = [Match(m.item, some_valid if (m.target in dismissed and k % 3 == 0) else m.target, "same", 1.0, "judge")
              for k, m in enumerate(truth)]
    human = {m.item: (m.target, "same") for m in truth[::4]}
    est = ppi_precision(judged, human, valid, decided)
    naive = sum(m.target in valid for m in judged) / len(judged)
    assert abs(est["value"] - true_precision) < abs(naive - true_precision)
    assert est["ci"][0] <= true_precision <= est["ci"][1]


def test_health_flags_classes_and_scrubs_paths():
    log = "\n".join(["INFO start", "WARN JSON answer has no entry for V5.1.1 in /home/x/project/src/Main.java",
                     "ERROR file selection failed, falling back to all files", "HTTP 401 from metrics host"])
    report = check_log(log)
    assert not report["healthy"]
    assert set(report["over_threshold"]) == {"structured_answer", "selection_failure"}
    assert report["counts"]["telemetry"] == 1
    assert "/home/x" not in report["examples"]["structured_answer"][0]


def test_cli_demo_and_result_files(tmp_path, capsys):
    assert main(["demo", str(tmp_path / "demo")]) == 0
    out = capsys.readouterr().out
    assert "verdict: PASS" in out and "known_valid_recall" in out
    result = json.loads((tmp_path / "demo" / "result-baseline.json").read_text())
    assert result["schema"] == "touchstone.result/1"
    assert result["summary"]["unhealthy_runs"] == ["baseline-run1"]
    assert "stability" in result["cross_run"]
    cmp = json.loads((tmp_path / "demo" / "result-compare.json").read_text())
    assert cmp["comparison"]["unhealthy_runs_left_out"] == ["baseline-run1", "candidate-run1"]


def test_cli_compare_exit_code_and_heldout_split(synthetic_world, tmp_path):
    root, _fixture, _base, _worse = synthetic_world
    fixture = str(root / "fixture" / "fixture.json")
    code = main(["compare", "--fixture", fixture, "--baseline", *map(str, sorted(root.glob("base-run*"))),
                 "--candidate", *map(str, sorted(root.glob("worse-run*"))), "--out", str(tmp_path / "c.json")])
    assert code == 2
    main(["score", "--fixture", fixture, "--split", "heldout", *map(str, sorted(root.glob("base-run*"))), "--out", str(tmp_path / "h.json")])
    held = json.loads((tmp_path / "h.json").read_text())
    assert held["fixture"]["split"] == "heldout" and held["fixture"]["labels"] < 150
    assert Path(tmp_path / "h.json").is_file()


def test_pairs_csv_reads_review_layout(tmp_path):
    from touchstone.match import read_pairs_csv
    p = tmp_path / "review.csv"
    p.write_text("finding,scan_severity,title,earlier_finding,match,disposition\n"
                 "R-1,High,a,L-9,same,valid\nR-2,Low,b,,new,\nR-3,Low,c,L-2,related,\n")
    assert read_pairs_csv(p) == {"R-1": ("L-9", "same"), "R-2": (None, "none"), "R-3": ("L-2", "related")}


def test_example_judge_parses_thinking_replies():
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("judge_example", Path(__file__).parent.parent / "examples/judge_example.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.parse_answer('<think>{"relation": "same"}?</think>{"target": "L-1", "relation": "related", "reason": "x"}') == {
        "target": "L-1", "relation": "related", "reason": "x"}
    assert mod.parse_answer("<think>never finished")["relation"] == "none"
