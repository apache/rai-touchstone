"""Guard: nothing report-shaped is ever committed.

Audit results, people's decisions and answer keys belong in a private folder
outside the checkout. Only the synthetic examples and tests may hold files
of those shapes.
"""
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parent.parent
ALLOWED = ("tests/", "examples/generic/")
REPORT_NAMES = {"consolidated.md", "metadata.yml", "_run_metrics.md", "items.jsonl", "labels.jsonl",
                "run.json", "fixture.json", "load.json", "matcher.json", "index.json"}


def tracked() -> list[str]:
    try:
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return [str(p.relative_to(ROOT)) for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts]
    return out.split()


def test_no_report_files_outside_examples_and_tests():
    bad = [f for f in tracked() if Path(f).name in REPORT_NAMES and not f.startswith(ALLOWED)]
    assert not bad, f"report-shaped files must stay out of the repo: {bad}"


def test_no_disposition_csvs():
    bad = [f for f in tracked() if re.search(r"disposition", Path(f).name, re.I) and f.endswith(".csv")
           and not f.startswith(ALLOWED)]
    assert not bad, f"people's decisions must stay out of the repo: {bad}"
