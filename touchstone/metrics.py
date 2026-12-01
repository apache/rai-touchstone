"""Metrics for one run, for several runs of one configuration, and their intervals.

Per run, against the fixture's labels (people's decisions):
  precision_vs_triage     matched findings whose label is valid / matched findings
                          with a decided label (clustered by label: several
                          findings can share one)
  known_valid_recall      valid labels found / valid labels
  repeat_rate_dismissed   dismissed labels reported again / dismissed labels
  new_unlabeled           findings matching no label: a review queue, not errors
  coverage                files audited / auditable files (when the run says)
  wall_minutes, tokens, model_calls, errors

Across runs of one configuration (the noise floor):
  stability               matched findings between two runs, as a share of both
                          (Dice: 2|M| / (|A| + |B|), symmetric), plus each direction
  severity_agreement      same severity on matched pairs; high-or-above separately
  valid_found_in_all      pass^k: a valid label found in every one of k runs
                          (Yao et al. 2024), next to found-in-any (pass@k)
  estimated_total_issues  capture-recapture (Chapman) from two runs' overlap: a
                          lower bound, since runs share a model and are not independent
"""
from __future__ import annotations

from collections import defaultdict
from itertools import combinations
import math
from typing import Sequence

from . import stats
from .formats import HIGH_OR_ABOVE, Fixture, Run
from .match import Judge, Match, RuleWeights, match_items


def run_metrics(run: Run, fixture: Fixture, matches: Sequence[Match]) -> dict:
    labels = {label.id: label for label in fixture.labels}
    valid = {label.id for label in fixture.labels_with(fixture.valid)}
    dismissed = {label.id for label in fixture.labels_with(fixture.dismissed)}
    decided = valid | dismissed
    same = [m for m in matches if m.relation == "same" and m.target in labels]
    judged = [m for m in same if m.target in decided]
    out: dict = {"findings": len(run.items), "matched_same": len(same),
                 "matched_related": sum(m.relation == "related" for m in matches),
                 "new_unlabeled": [m.item for m in matches if m.relation == "none"],
                 # "related" findings inherit no label: a person decides them.
                 "related_to_review": [{"item": m.item, "label": m.target} for m in matches if m.relation == "related"]}
    if judged:
        values = [float(m.target in valid) for m in judged]
        clusters = [m.target for m in judged]
        est = stats.mean_estimate(values, clusters if len(set(clusters)) >= 5 else None)
        out["precision_vs_triage"] = _clip(est.to_dict()) | {"matched_decided": len(judged)}
    found = {m.target for m in same}
    if valid:
        out["known_valid_recall"] = stats.proportion_estimate(len(found & valid), len(valid)).to_dict()
        out["valid_found"] = sorted(found & valid)
    if dismissed:
        out["repeat_rate_dismissed"] = stats.proportion_estimate(len(found & dismissed), len(dismissed)).to_dict()
    for name in sorted(fixture.separate):
        ids = {label.id for label in fixture.labels_with({name})}
        if ids:
            out.setdefault("separate", {})[name] = {"labels": len(ids), "found": len(found & ids)}
    audited = run.record.get("files_audited")
    if audited is not None and fixture.auditable_files:
        out["coverage"] = stats.proportion_estimate(int(audited), int(fixture.auditable_files)).to_dict()
    out["cost"] = {"wall_minutes": run.wall_minutes(), "tokens": _sum_nested(run.record.get("tokens")),
                   "model_calls": _sum_nested(run.record.get("calls")), "errors": _sum_nested(run.record.get("errors"))}
    return out


def cross_run_metrics(runs: Sequence[Run], fixture: Fixture, per_run_matches: dict[str, Sequence[Match]],
                      *, weights: RuleWeights = RuleWeights(), judge: Judge | None = None) -> dict:
    out: dict = {"runs": len(runs)}
    pairs = []
    for a, b in combinations(runs, 2):
        m = [x for x in match_items(a.items, b.items, weights=weights, judge=judge) if x.relation == "same"]
        matched_b = {x.target for x in m}
        dice = 2 * len(m) / (len(a.items) + len(b.items)) if (a.items or b.items) else 0.0
        by_id_a = {i.id: i for i in a.items}
        by_id_b = {i.id: i for i in b.items}
        sev = [float(by_id_a[x.item].severity == by_id_b[x.target].severity) for x in m]
        high = [float((by_id_a[x.item].severity in HIGH_OR_ABOVE) == (by_id_b[x.target].severity in HIGH_OR_ABOVE)) for x in m]
        pairs.append({"a": a.id, "b": b.id, "dice": dice,
                      "a_in_b": len({x.item for x in m}) / len(a.items) if a.items else None,
                      "b_in_a": len(matched_b) / len(b.items) if b.items else None,
                      "severity_agreement": sum(sev) / len(sev) if sev else None,
                      "high_agreement": sum(high) / len(high) if high else None,
                      "high_counts": [sum(i.severity in HIGH_OR_ABOVE for i in a.items), sum(i.severity in HIGH_OR_ABOVE for i in b.items)]})
    if pairs:
        out["pairs"] = pairs
        out["stability"] = _over_pairs([p["dice"] for p in pairs])
        sev = [p["severity_agreement"] for p in pairs if p["severity_agreement"] is not None]
        if sev:
            out["severity_agreement"] = _over_pairs(sev)
        high = [p["high_agreement"] for p in pairs if p["high_agreement"] is not None]
        if high:
            out["high_severity_agreement"] = _over_pairs(high)
    valid = [label.id for label in fixture.labels_with(fixture.valid)]
    k = len(runs)
    if valid and k:
        found_per_label = {v: sum(any(m.relation == "same" and m.target == v for m in per_run_matches[r.id]) for r in runs) for v in valid}
        all_k = [stats.pass_hat_k(k, c, k) for c in found_per_label.values()]
        any_k = [stats.pass_at_k(k, c, k) for c in found_per_label.values()]
        out["valid_found_in_all"] = _clip(stats.mean_estimate(all_k).to_dict()) | {"k": k}
        out["valid_found_in_any"] = _clip(stats.mean_estimate(any_k).to_dict()) | {"k": k}
        out["valid_found_per_label"] = found_per_label
    if len(runs) >= 2:
        out["estimated_total_issues"] = capture_recapture(runs[0], runs[1], weights=weights)
    return out


def capture_recapture(a: Run, b: Run, *, weights: RuleWeights = RuleWeights()) -> dict:
    """Chapman's estimator of how many distinct issues exist, from two runs.

    n1, n2 = distinct findings per run; m = findings in both. Runs of one
    pipeline tend to find the same easy issues, which biases the estimate
    low: read it as a floor on the real total."""
    m = sum(1 for x in match_items(a.items, b.items, weights=weights) if x.relation == "same")
    n1, n2 = len(a.items), len(b.items)
    estimate = (n1 + 1) * (n2 + 1) / (m + 1) - 1
    variance = (n1 + 1) * (n2 + 1) * (n1 - m) * (n2 - m) / ((m + 1) ** 2 * (m + 2))
    se = math.sqrt(variance)
    return {"value": estimate, "se": se, "ci": [max(n1 + n2 - m, estimate - 1.96 * se), estimate + 1.96 * se],
            "n1": n1, "n2": n2, "both": m, "seen": n1 + n2 - m, "method": "chapman (lower bound)"}


def ppi_precision(judge_matches: Sequence[Match], human: dict[str, tuple[str | None, str]], valid: set[str], decided: set[str]) -> dict | None:
    """Precision against triage with prediction-powered inference: the judge
    matches every finding, people re-check a sample, and the people's
    corrections remove the judge's bias (Angelopoulos et al. 2023)."""

    def is_valid(target, relation):
        return float(relation == "same" and target in valid)

    scored = [m for m in judge_matches if m.relation == "same" and m.target in decided]
    labeled = [m for m in scored if m.item in human]
    unlabeled = [m for m in scored if m.item not in human]
    if len(labeled) < 2 or len(unlabeled) < 2:
        return None
    est = stats.ppi_mean([is_valid(*human[m.item]) for m in labeled], [is_valid(m.target, m.relation) for m in labeled],
                         [is_valid(m.target, m.relation) for m in unlabeled])
    return _clip(est.to_dict()) | {"human_checked": len(labeled), "judge_only": len(unlabeled)}


def summarize_runs(per_run: dict[str, dict], metric: str) -> dict | None:
    rows = [r[metric] for r in per_run.values() if isinstance(r.get(metric), dict)]
    values = [r["value"] for r in rows]
    if not values:
        return None
    if len(rows) == 1:   # one run: no between-run spread, so report that run's own interval (within-run only)
        return dict(rows[0]) | {"per_run": values, "note": "one run: within-run interval only"}
    est = stats.mean_estimate(values)
    return _clip(est.to_dict()) | {"per_run": values}


def _over_pairs(values: list[float]) -> dict:
    est = stats.mean_estimate(values)
    return _clip(est.to_dict()) | {"min": min(values), "max": max(values), "pairs": len(values)}


def _clip(d: dict) -> dict:
    if d.get("ci"):
        d["ci"] = [max(0.0, d["ci"][0]), min(1.0, d["ci"][1])] if 0 <= d["value"] <= 1 else d["ci"]
    return d


def _sum_nested(value) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, dict):
        total = 0.0
        for v in value.values():
            s = _sum_nested(v)
            total += s or 0
        return total
    return None


def label_found_rates(runs: Sequence[Run], per_run_matches: dict[str, Sequence[Match]], label_ids: Sequence[str]) -> dict[str, float]:
    """For each label, the share of runs that found it (used by paired comparisons)."""
    rates = defaultdict(float)
    for run in runs:
        found = {m.target for m in per_run_matches[run.id] if m.relation == "same"}
        for label in label_ids:
            rates[label] += float(label in found) / len(runs)
    return {label: rates[label] for label in label_ids}
