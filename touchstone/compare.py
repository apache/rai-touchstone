"""Regression gate: is a candidate configuration worse than the baseline?

Both arms run the same pinned fixture at least twice. Quality metrics that
live on labels (recall of valid labels, repeat of dismissed ones) are compared
label by label: each label's value is the share of an arm's runs that found it,
so the comparison is paired and uses every run. Metrics that live on runs
(stability, wall time) are compared as run means, with the spread inside each
arm as the noise floor.

A gate fails only when the 95% interval of the difference lies wholly on the
bad side AND the difference is larger than the noise floor. Anything else is
"pass" or "within noise". Defaults follow the plan: recall not lower, repeat
rate not higher, stability not lower, wall time at most 20% higher unless
recall rose.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Sequence

from . import stats
from .formats import Fixture, Run
from .match import Match
from .metrics import label_found_rates


@dataclass
class Gates:
    recall_not_lower: bool = True
    repeat_not_higher: bool = True
    stability_not_lower: bool = True
    max_time_increase: float = 0.20
    custom: dict = field(default_factory=dict)


def _spread(values: Sequence[float]) -> float:
    if len(values) < 2:
        return 0.0
    m = sum(values) / len(values)
    return math.sqrt(sum((v - m) ** 2 for v in values) / (len(values) - 1))


def compare_arms(fixture: Fixture, baseline: Sequence[Run], candidate: Sequence[Run],
                 matches: dict[str, Sequence[Match]], stability: tuple[Sequence[float], Sequence[float]] | None = None,
                 gates: Gates = Gates()) -> dict:
    if len(baseline) < 2 or len(candidate) < 2:
        note = "each arm needs at least 2 runs to measure its own noise; verdicts below are provisional"
    else:
        note = None
    out: dict = {"baseline_runs": [r.id for r in baseline], "candidate_runs": [r.id for r in candidate], "gates": {}, "note": note}
    configs = {r.config_hash for r in baseline}, {r.config_hash for r in candidate}
    if all(len(c) == 1 for c in configs) and configs[0] == configs[1] and None not in configs[0]:
        out["warning"] = "both arms have the same config hash: this compares a configuration with itself (that is a noise-floor run)"

    valid = [label.id for label in fixture.labels_with(fixture.valid)]
    dismissed = [label.id for label in fixture.labels_with(fixture.dismissed)]
    recall_rose = False
    if valid:
        a = label_found_rates(baseline, matches, valid)
        b = label_found_rates(candidate, matches, valid)
        c = stats.paired_difference([a[v] for v in valid], [b[v] for v in valid], metric="known_valid_recall", higher_is_better=True)
        recall_rose = c.verdict == "better"
        out["gates"]["known_valid_recall"] = _gate(c, gates.recall_not_lower, len(valid), "labels")
        if len(valid) < 20:
            mde = stats.min_detectable_effect(len(valid), 0.5, 0.5, rho=0.5)
            out["gates"]["known_valid_recall"]["power_note"] = (
                f"only {len(valid)} valid labels: changes under about {mde:.0%} will usually read as within noise; "
                "seeded fixtures are needed to measure recall finely")
    if dismissed:
        a = label_found_rates(baseline, matches, dismissed)
        b = label_found_rates(candidate, matches, dismissed)
        c = stats.paired_difference([a[v] for v in dismissed], [b[v] for v in dismissed], metric="repeat_rate_dismissed", higher_is_better=False)
        out["gates"]["repeat_rate_dismissed"] = _gate(c, gates.repeat_not_higher, len(dismissed), "labels")
    if stability is not None:
        sa, sb = stability
        if sa and sb:
            floor = max(_spread(sa), _spread(sb))
            diff = sum(sb) / len(sb) - sum(sa) / len(sa)
            se = math.sqrt(_spread(sa) ** 2 / max(len(sa), 1) + _spread(sb) ** 2 / max(len(sb), 1)) if len(sa) > 1 and len(sb) > 1 else None
            ci = (diff - 1.96 * se, diff + 1.96 * se) if se else None
            verdict = "within noise"
            if ci and ci[1] < 0 and -diff > floor:
                verdict = "worse"
            elif ci and ci[0] > 0 and diff > floor:
                verdict = "better"
            out["gates"]["stability"] = {"baseline": sum(sa) / len(sa), "candidate": sum(sb) / len(sb), "difference": diff,
                                         "ci": list(ci) if ci else None, "noise_floor": floor, "verdict": verdict,
                                         "gate": "fail" if verdict == "worse" and gates.stability_not_lower else "pass",
                                         "unit": "run pairs"}
    ta = [m for m in (r.wall_minutes() for r in baseline) if m is not None]
    tb = [m for m in (r.wall_minutes() for r in candidate) if m is not None]
    if ta and tb:
        mean_a, mean_b = sum(ta) / len(ta), sum(tb) / len(tb)
        ratio = mean_b / mean_a if mean_a else None
        failed = ratio is not None and ratio > 1 + gates.max_time_increase and not recall_rose
        out["gates"]["wall_time"] = {"baseline_minutes": mean_a, "candidate_minutes": mean_b, "ratio": ratio,
                                     "limit": 1 + gates.max_time_increase, "gate": "fail" if failed else "pass",
                                     "verdict": "slower" if ratio and ratio > 1 else "not slower"}
    failed = [name for name, g in out["gates"].items() if g.get("gate") == "fail"]
    out["verdict"] = "needs sign-off" if failed else "pass"
    out["failed_gates"] = failed
    return out


def _gate(c: stats.Comparison, enforce: bool, n: int, unit: str) -> dict:
    d = c.difference
    return {"baseline": c.a, "candidate": c.b, "difference": d.value, "ci": list(d.ci) if d.ci else None, "n": n, "unit": unit,
            "verdict": c.verdict, "gate": "fail" if enforce and c.verdict == "worse" else "pass"}
