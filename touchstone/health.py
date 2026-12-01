"""Run health from a pipeline's log: catch a bad run before reading its findings.

Each error class has a pattern and a threshold. A run over any threshold is
unhealthy and is left out of comparisons. Reports carry only error text and
counts, never findings or code, so they can be filed as public issues.
"""
from __future__ import annotations

import json
from pathlib import Path
import re

# Patterns from the ASVS log; a pipeline can pass its own table as JSON.
ERROR_CLASSES = {
    "model_host": {"pattern": r"llmao.*(error|timeout)|failed after \d+ drafts|ReadTimeout|ConnectionError|retrying",
                   "threshold": 10, "effect": "missing batches or patches; the run is not comparable"},
    "structured_answer": {"pattern": r"JSON fallback|JSON answer has no entry for",
                          "threshold": 0, "effect": "requirements silently unaudited"},
    "selection_failure": {"pattern": r"file selection failed",
                          "threshold": 0, "effect": "slow, and a different file set from the other arm"},
    "truncated_context": {"pattern": r"truncating inventory|omits \d+ of \d+ files",
                          "threshold": 5, "effect": "decisions made with less information than designed"},
    "missing_sections": {"pattern": r"section\(s\) missing|re-?consolidat\w* from nothing",
                         "threshold": 0, "effect": "verdicts without evidence"},
    "telemetry": {"pattern": r"HTTP 401|401 Unauthorized",
                  "threshold": None, "effect": "no cost or throughput numbers (does not make a run unhealthy)"},
}

MAX_EXAMPLE = 200


def load_classes(path: str | Path | None) -> dict:
    if path is None:
        return ERROR_CLASSES
    return json.loads(Path(path).read_text(encoding="utf-8"))


def check_log(text: str, classes: dict = ERROR_CLASSES) -> dict:
    counts, examples = {}, {}
    compiled = {name: re.compile(spec["pattern"], re.IGNORECASE) for name, spec in classes.items()}
    for line in text.splitlines():
        for name, pattern in compiled.items():
            if pattern.search(line):
                counts[name] = counts.get(name, 0) + 1
                if len(examples.setdefault(name, [])) < 3:
                    examples[name].append(_scrub(line)[:MAX_EXAMPLE])
    over = [name for name, spec in classes.items()
            if spec.get("threshold") is not None and counts.get(name, 0) > spec["threshold"]]
    return {"healthy": not over, "over_threshold": over, "counts": {n: counts.get(n, 0) for n in classes}, "examples": examples}


def _scrub(line: str) -> str:
    # Keep error text, drop anything that looks like a path into the audited
    # project or a quoted code excerpt.
    line = re.sub(r"(/[\w.\-]+){2,}", "<path>", line)
    line = re.sub(r"`[^`]{20,}`", "<code>", line)
    return line.strip()


def issue_markdown(name: str, count: int, runs: int, examples: list[str], spec: dict) -> str:
    """Body for one weekly issue per error class (file it with `gh issue create`)."""
    lines = [f"**{name}**: {count} occurrences across {runs} runs this week.", "",
             f"Effect on results: {spec.get('effect', 'see Touchstone docs')}.", "", "Examples (error text only):", ""]
    lines += [f"    {e}" for e in examples[:3]]
    return "\n".join(lines) + "\n"
