"""How well does matching agree with people? Cross-validated on human pairs.

Input: the run whose findings became the labels, a later run, and people's
decisions for the later run's findings (same / related / new, with the earlier
finding they point to). Each method ranks the labels for every finding and
then decides same / related / new from the top score.

Methods compared:
  title        word overlap of titles (the baseline that started this)
  tfidf        TF-IDF cosine of title + description
  rules        Touchstone's first rule score (files, CWE, requirement, title)
  fingerprint  the fingerprint comparison with a logistic model, fitted only
               on the training folds (5-fold, split by finding)

Metrics, per method:
  same_top1    human "same" findings whose top-ranked label is the one people chose
  same_top5    ... within the top five (what a judge would be shown)
  decision     the 3-way decision is right (and, for "same", names the right label)
  same_precision / same_recall   of the "same" decisions
"""
from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
import random
from typing import Callable, Sequence

from .fingerprint import FEATURES, Comparer, DecisionModel, Matcher, RankModel, SourceIndex, decision_features, fingerprint, words
from .formats import Item
from .match import rule_score


@dataclass
class HumanPair:
    item: str
    target: str | None
    relation: str   # same, related, new


def read_human_pairs(path: str | Path, *, item="finding", target="earlier_finding", relation="match") -> list[HumanPair]:
    out = []
    with Path(path).open(newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            rel = (row.get(relation) or "new").strip().lower()
            rel = {"none": "new", "unrelated": "new"}.get(rel, rel)
            out.append(HumanPair(row[item].strip(), (row.get(target) or "").strip() or None, rel))
    return out


def _jac(a, b):
    a, b = set(a), set(b)
    return len(a & b) / len(a | b) if a | b else 0.0


def _decide(score: float, thresholds: dict) -> str:
    return "same" if score >= thresholds["same"] else "related" if score >= thresholds["related"] else "new"


def _tune(scored: list[tuple[HumanPair, str, float]]) -> dict:
    """Pick the two thresholds that maximize 3-way decision accuracy."""
    values = sorted({round(s, 4) for _, _, s in scored})
    grid = values[:: max(1, len(values) // 60)] + [1.01]
    best, best_acc = {"same": 0.5, "related": 0.2}, -1.0
    for i, t_rel in enumerate(grid):
        for t_same in grid[i:]:
            th = {"same": t_same, "related": t_rel}
            acc = sum(_correct(h, top, s, th) for h, top, s in scored) / len(scored)
            if acc > best_acc:
                best, best_acc = th, acc
    return best


def _correct(h: HumanPair, top: str, score: float, th: dict) -> bool:
    d = _decide(score, th)
    if d != h.relation:
        return False
    return d != "same" or top == h.target


def _metrics(ranked: dict[str, list[tuple[str, float]]], pairs: Sequence[HumanPair], th: dict) -> dict:
    same = [p for p in pairs if p.relation == "same"]
    top1 = sum(ranked[p.item][0][0] == p.target for p in same)
    top5 = sum(p.target in [t for t, _ in ranked[p.item][:5]] for p in same)
    decided = [(p, ranked[p.item][0][0], ranked[p.item][0][1]) for p in pairs]
    correct = sum(_correct(p, t, s, th) for p, t, s in decided)
    said_same = [(p, t) for p, t, s in decided if _decide(s, th) == "same"]
    right_same = sum(p.relation == "same" and p.target == t for p, t in said_same)
    return {"same_top1": top1 / len(same), "same_top5": top5 / len(same), "decision": correct / len(pairs),
            "same_precision": right_same / len(said_same) if said_same else None,
            "same_recall": right_same / len(same), "n_pairs": len(pairs), "n_same": len(same)}


def evaluate(labels: Sequence[Item], run: Sequence[Item], pairs: Sequence[HumanPair], *, index: SourceIndex | None = None,
             folds: int = 5, seed: int = 0) -> dict:
    by_id = {i.id: i for i in run}
    pairs = [p for p in pairs if p.item in by_id]
    fps_l = {i.id: fingerprint(i, index) for i in labels}
    fps_r = {i.id: fingerprint(i, index) for i in run}
    comparer = Comparer(list(fps_l.values()) + list(fps_r.values()))
    feats = {(r, l): comparer.features(fps_r[r], fps_l[l]) for r in fps_r for l in fps_l}
    label_items = {i.id: i for i in labels}

    def rank(score: Callable[[str, str], float]) -> dict[str, list[tuple[str, float]]]:
        return {p.item: sorted(((l, score(p.item, l)) for l in fps_l), key=lambda t: -t[1]) for p in pairs}

    results = {}
    simple = {
        "title": lambda r, l: _jac(words(by_id[r].title), words(label_items[l].title)),
        "tfidf": lambda r, l: feats[(r, l)][8],
        "rules": lambda r, l: rule_score(by_id[r], label_items[l]),
    }
    order = list(range(len(pairs)))
    random.Random(seed).shuffle(order)
    fold_of = {pairs[k].item: n % folds for n, k in enumerate(order)}
    for name, fn in simple.items():
        ranked = rank(fn)
        results[name] = _cv_thresholds(ranked, pairs, fold_of, folds)

    # Fingerprint matcher: ranker + decision model fitted on training folds only.
    def fit(train: Sequence[HumanPair], only: list[int] | None = None) -> Matcher:
        cols = only or list(range(len(FEATURES)))

        def mask(x):
            return [v if j in cols else 0.0 for j, v in enumerate(x)]
        groups = []
        for p in train:
            if p.target in fps_l and p.relation in ("same", "related"):
                ids = list(fps_l)
                groups.append(([mask(feats[(p.item, l)]) for l in ids], ids.index(p.target), 1.0 if p.relation == "same" else 0.5))
        rank_model = RankModel.fit(groups)
        xs, ys = [], []
        for p in train:
            ranked = sorted(((l, rank_model.score(mask(feats[(p.item, l)])), feats[(p.item, l)]) for l in fps_l), key=lambda t: -t[1])
            xs.append(decision_features(ranked))
            ys.append(p.relation)
        return Matcher(rank_model, DecisionModel.fit(xs, ys))

    def run_cv(only: list[int] | None = None) -> dict:
        decided = {}
        ranked_all = {}
        for f in range(folds):
            m = fit([p for p in pairs if fold_of[p.item] != f], only)
            for p in pairs:
                if fold_of[p.item] == f:
                    ranked = sorted(((l, m.rank.score(feats[(p.item, l)]), feats[(p.item, l)]) for l in fps_l), key=lambda t: -t[1])
                    ranked_all[p.item] = [(l, s) for l, s, _ in ranked]
                    label, conf = m.decision.decide(decision_features(ranked))[:2]
                    decided[p.item] = (ranked[0][0], label, conf)
        return _summary(pairs, ranked_all, decided)

    text_only = [FEATURES.index("text"), FEATURES.index("title")]
    results["tfidf+decide"] = run_cv(text_only)
    results["fingerprint"] = run_cv()
    final = fit(pairs)
    final.meta = {"fitted_on": len(pairs), "folds": folds, "cv": results["fingerprint"]}
    coverage = {
        "label_anchors": sum(bool(f.anchors) for f in fps_l.values()) / len(fps_l),
        "run_anchors": sum(bool(f.anchors) for f in fps_r.values()) / len(fps_r),
        "label_families": sum(bool(f.families) for f in fps_l.values()) / len(fps_l),
        "run_families": sum(bool(f.families) for f in fps_r.values()) / len(fps_r),
    }
    return {"methods": results, "matcher": final.to_json(), "coverage": coverage, "folds": folds}


def _summary(pairs, ranked_all, decided) -> dict:
    same = [p for p in pairs if p.relation == "same"]
    def ok(p):
        t, d = decided[p.item][:2]
        return d == p.relation and (d != "same" or t == p.target)
    correct = sum(ok(p) for p in pairs)
    said_same = [(p, decided[p.item][0]) for p in pairs if decided[p.item][1] == "same"]
    right = sum(p.relation == "same" and p.target == t for p, t in said_same)
    confusion: dict = {}
    for p in pairs:
        confusion.setdefault(p.relation, {}).setdefault(decided[p.item][1], 0)
        confusion[p.relation][decided[p.item][1]] += 1
    # Auto-decide band: sort by decision confidence; what accuracy do we get if only the top X% is decided
    # automatically and the rest goes to the judge?
    curve = []
    if all(len(v) > 2 for v in decided.values()):
        by_conf = sorted(pairs, key=lambda p: -decided[p.item][2])
        for frac in (0.25, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0):
            head = by_conf[:max(1, round(frac * len(by_conf)))]
            curve.append({"coverage": frac, "min_confidence": round(decided[head[-1].item][2], 3),
                          "accuracy": sum(ok(p) for p in head) / len(head)})
    return {
        "auto_decide_curve": curve,
        "same_top1": sum(ranked_all[p.item][0][0] == p.target for p in same) / len(same),
        "same_top5": sum(p.target in [t for t, _ in ranked_all[p.item][:5]] for p in same) / len(same),
        "decision": correct / len(pairs),
        "same_precision": right / len(said_same) if said_same else None,
        "same_recall": right / len(same),
        "confusion_human_by_model": confusion,
    }


def _cv_thresholds(ranked, pairs, fold_of, folds) -> dict:
    """Thresholds tuned on training folds, applied to the held-out fold."""
    scored = {p.item: (p, ranked[p.item][0][0], ranked[p.item][0][1]) for p in pairs}
    decisions = []
    for f in range(folds):
        th = _tune([scored[p.item] for p in pairs if fold_of[p.item] != f])
        decisions.extend((scored[p.item], th) for p in pairs if fold_of[p.item] == f)
    same = [p for p in pairs if p.relation == "same"]
    correct = sum(_correct(h, t, s, th) for (h, t, s), th in decisions)
    said_same = [(h, t) for (h, t, s), th in decisions if _decide(s, th) == "same"]
    right = sum(h.relation == "same" and h.target == t for h, t in said_same)
    return {
        "same_top1": sum(ranked[p.item][0][0] == p.target for p in same) / len(same),
        "same_top5": sum(p.target in [t for t, _ in ranked[p.item][:5]] for p in same) / len(same),
        "decision": correct / len(pairs),
        "same_precision": right / len(said_same) if said_same else None,
        "same_recall": right / len(same),
    }
