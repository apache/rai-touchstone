"""A synthetic fixture with known truth, for tests and for trying Touchstone.

It has the shape real data tends to have (a few valid issues, many dismissed
ones, run-to-run churn) with invented files and titles: no project's real
findings. Each label has a fixed chance of being reported per run, so the
metrics should recover those chances.
"""
from __future__ import annotations

import json
from pathlib import Path
import random

from .formats import write_jsonl

AREAS = [("auth", "CWE-287", "V2.1.1", "authentication bypass in login handler"),
         ("session", "CWE-384", "V3.2.1", "session fixation after login"),
         ("xss", "CWE-79", "V5.3.3", "unescaped user input in template"),
         ("xxe", "CWE-611", "V5.5.2", "xml parser allows external entities"),
         ("csrf", "CWE-352", "V4.2.2", "state-changing request without csrf token"),
         ("crypto", "CWE-327", "V6.2.1", "weak hash used for remember-me key"),
         ("authz", "CWE-862", "V4.1.3", "missing authorization check on admin action"),
         ("redirect", "CWE-601", "V5.1.5", "open redirect via return url"),
         ("logging", "CWE-532", "V7.1.1", "credentials written to log"),
         ("upload", "CWE-434", "V12.2.1", "file upload without type check")]


def make(root: str | Path, *, valid: int = 5, false_positive: int = 36, by_design: int = 23, hardening: int = 30,
         runs: int = 3, recall: float = 0.4, repeat: float = 0.45, noise_items: int = 25, seed: int = 0,
         name: str = "baseline", heldout_fraction: float = 0.33) -> Path:
    rng = random.Random(seed)
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    labels = []
    plan = [("valid", valid), ("false_positive", false_positive), ("by_design", by_design), ("hardening", hardening)]
    n = 0
    for disposition, count in plan:
        for _ in range(count):
            n += 1
            area, cwe, req, title = AREAS[n % len(AREAS)]
            labels.append({"id": f"L{n:03d}", "title": f"{title} ({n})", "severity": rng.choice(["low", "medium", "high"]),
                           "files": [f"src/main/java/org/example/{area}/Handler{n}.java"], "category": cwe,
                           "requirements": [req], "disposition": disposition, "decided_by": "synthetic",
                           "heldout": rng.random() < heldout_fraction})
    (root / "fixture").mkdir(exist_ok=True)
    write_jsonl(root / "fixture" / "labels.jsonl", labels)
    (root / "fixture" / "fixture.json").write_text(json.dumps({
        "id": "synthetic-demo", "version": "1", "target": {"repo": "example/app", "commit": "0000000"},
        "labels": "labels.jsonl", "valid": ["valid", "fixed", "covered"], "dismissed": ["false_positive", "by_design"],
        "separate": ["hardening", "docs_gap", "duplicate"], "auditable_files": 883}, indent=2) + "\n")
    chance = {"valid": recall, "false_positive": repeat, "by_design": repeat, "hardening": 0.5}
    for r in range(runs):
        run_rng = random.Random(f"{seed}:{name}:{r}")
        items = []
        for label in labels:
            if run_rng.random() < chance[label["disposition"]]:
                copies = 2 if run_rng.random() < 0.1 else 1   # sometimes one issue is reported twice
                for c in range(copies):
                    items.append({"id": f"{name}-{r}-{label['id']}-{c}", "title": label["title"].split(" (")[0] + run_rng.choice(["", " in handler", " (variant)"]),
                                  "severity": label["severity"] if run_rng.random() < 0.7 else run_rng.choice(["low", "medium", "high"]),
                                  "files": label["files"], "category": label["category"], "requirements": label["requirements"]})
        for k in range(noise_items):
            area, cwe, req, title = AREAS[run_rng.randrange(len(AREAS))]
            items.append({"id": f"{name}-{r}-new-{k}", "title": f"possible {title} variant {run_rng.randrange(10**6)}",
                          "severity": "medium", "files": [f"src/main/java/org/example/{area}/Other{run_rng.randrange(10**6)}.java"],
                          "category": cwe, "requirements": [req]})
        folder = root / f"{name}-run{r + 1}"
        folder.mkdir(exist_ok=True)
        write_jsonl(folder / "items.jsonl", items)
        minutes = run_rng.uniform(140, 245)
        (folder / "run.json").write_text(json.dumps({
            "run_id": f"{name}-run{r + 1}", "pipeline": "synthetic", "version": "0", "config_hash": f"cfg-{name}",
            "fixture": "synthetic-demo", "steps": {"discover": minutes * 6, "audit": minutes * 48, "triage": minutes * 6},
            "calls": {"large": 400, "small": 2000}, "tokens": {"large": {"in": 2e6, "out": 3e5}}, "errors": {},
            "files_audited": 883}, indent=2) + "\n")
        log = ["INFO start", "WARN JSON fallback to prose for V5.3.3" if r == 0 else "INFO ok", "INFO done"]
        (folder / "run.log").write_text("\n".join(log) + "\n")
    return root
