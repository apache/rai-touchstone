"""The generic walkthrough in examples/generic gives the numbers its README states."""
import json
from pathlib import Path
import subprocess
import sys

EX = Path(__file__).resolve().parent.parent / "examples" / "generic"


def ts(*args, cwd):
    return subprocess.run([sys.executable, "-m", "touchstone", *map(str, args)], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout


def test_generic_walkthrough(tmp_path):
    root = EX.parent.parent
    ts("adapt", "table", EX / "run1.csv", EX / "run2.csv", "--map", EX / "map.json",
       "--config", '{"model": "reviewer-v1", "prompt": "3"}', "--out", tmp_path / "runs", cwd=root)
    r1, r2 = (json.loads((tmp_path / "runs" / n / "run.json").read_text()) for n in ("run1", "run2"))
    assert r1["config_hash"] == r2["config_hash"] and r2["parsed_findings"] == 5
    ts("labels", "import", EX / "decisions.csv", "--map", EX / "decisions-map.json",
       "--join-run", tmp_path / "runs" / "run1", "--out", tmp_path / "fx" / "labels.jsonl", cwd=root)
    (tmp_path / "fx" / "fixture.json").write_text((EX / "fixture.json").read_text())
    ts("score", "--fixture", tmp_path / "fx" / "fixture.json", tmp_path / "runs" / "run2",
       "--out", tmp_path / "result.json", cwd=root)
    m = json.loads((tmp_path / "result.json").read_text())["summary"]
    assert round(m["known_valid_recall"]["value"], 2) == 0.5
    assert round(m["repeat_rate_dismissed"]["value"], 2) == 0.75
    assert round(m["precision_vs_triage"]["value"], 2) == 0.25


def test_table_adapter_nested_json_and_lists(tmp_path):
    from touchstone.adapters.table import convert
    (tmp_path / "r.json").write_text(json.dumps({"results": [
        {"key": "x1", "msg": "Hard-coded key", "loc": {"paths": "a/b.py; a/c.py"}, "kind": "secrets"}]}))
    rec = convert(tmp_path / "r.json", tmp_path / "out", {"id": "key", "title": "msg", "files": "loc.paths",
                                                          "category": "kind"})
    item = json.loads((tmp_path / "out" / "items.jsonl").read_text())
    assert rec["parsed_findings"] == 1 and item["files"] == ["a/b.py", "a/c.py"] and item["category"] == "SECRETS"
