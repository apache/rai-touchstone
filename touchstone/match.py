"""Decide whether two items describe the same issue.

Rules first (shared files, same CWE or requirement, similar titles), then an
optional judge for what the rules leave open. Matching is many-to-one: several
findings can point at one label. "related" is kept apart from "same": a related
finding inherits no label and goes to a person.

The judge is any program that reads JSON on stdin and writes JSON on stdout,
so Touchstone holds no model credentials and the judge model can be swapped
(and must differ from the pipeline's). Its decisions are checked against
human-made pairs with :func:`calibrate` before they are trusted.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
from typing import Protocol, Sequence

from .formats import Item
from . import stats

STOPWORDS = {"a", "an", "the", "of", "in", "on", "to", "for", "and", "or", "is", "are", "be", "by", "with", "via", "not",
             "no", "from", "at", "as", "can", "may", "could", "missing", "insufficient", "lack", "improper", "use", "using"}


@dataclass
class Match:
    item: str
    target: str | None
    relation: str          # "same", "related", "none"
    score: float
    method: str            # "rules", "judge", "human"
    reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RuleWeights:
    files: float = 0.4
    category: float = 0.2
    requirements: float = 0.2
    title: float = 0.2
    same: float = 0.6       # at or above, with a shared file: same issue
    related: float = 0.35   # at or above: related, for a person to decide


def _words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOPWORDS and len(w) > 1}


def _file_overlap(a: Sequence[str], b: Sequence[str]) -> float:
    if not a or not b:
        return 0.0

    def same(x: str, y: str) -> bool:  # tolerate different roots: suffix match
        return x == y or x.endswith("/" + y) or y.endswith("/" + x)

    hits = sum(1 for x in a if any(same(x, y) for y in b))
    return hits / max(len(a), len(b))


def rule_score(item: Item, target: Item, weights: RuleWeights = RuleWeights()) -> float:
    title_a, title_b = _words(item.title), _words(target.title)
    title = len(title_a & title_b) / len(title_a | title_b) if title_a | title_b else 0.0
    category = float(item.category is not None and item.category == target.category)
    requirements = float(bool(set(item.requirements) & set(target.requirements)))
    return (weights.files * _file_overlap(item.files, target.files) + weights.category * category
            + weights.requirements * requirements + weights.title * title)


class Judge(Protocol):
    descriptor: dict

    def decide(self, item: Item, candidates: list[Item]) -> tuple[str | None, str, str]:
        """Return (target id or None, relation, reason)."""


class CommandJudge:
    """Runs ``command`` once per item: JSON in ({"item", "candidates"}), JSON out
    ({"target": id|null, "relation": "same|related|none", "reason": "..."})."""

    def __init__(self, command: list[str], *, model: str, prompt_file: str | None = None, timeout: float = 120):
        self.command = command
        self.timeout = timeout
        prompt_sha = hashlib.sha256(Path(prompt_file).read_bytes()).hexdigest() if prompt_file else None
        self.descriptor = {"kind": "command", "command": command, "model": model, "prompt_sha256": prompt_sha}

    def decide(self, item, candidates):
        payload = json.dumps({"item": item.to_dict(), "candidates": [c.to_dict() for c in candidates]})
        out = subprocess.run(self.command, input=payload, capture_output=True, text=True, timeout=self.timeout, check=True)
        answer = json.loads(out.stdout)
        relation = answer.get("relation", "none")
        if relation not in {"same", "related", "none"}:
            relation = "none"
        target = answer.get("target")
        if target is not None and target not in {c.id for c in candidates}:
            target, relation = None, "none"   # a judge may only pick from the candidates shown
        return target, relation, str(answer.get("reason", ""))[:500]


class ReplayJudge:
    """Answers from human-made pairs: for calibration runs and tests."""

    def __init__(self, pairs: dict[str, tuple[str | None, str]], name: str = "human pairs"):
        self.pairs = pairs
        self.descriptor = {"kind": "replay", "model": name}

    def decide(self, item, candidates):
        target, relation = self.pairs.get(item.id, (None, "none"))
        return target, relation, "replayed"


def match_items(items: Sequence[Item], targets: Sequence[Item], *, weights: RuleWeights = RuleWeights(),
                judge: Judge | None = None, top_k: int = 5, matcher=None, index=None,
                auto_confidence: float = 0.7) -> list[Match]:
    """Match each item to its best target (many-to-one).

    With a fitted ``matcher`` (see :mod:`touchstone.fingerprint`), findings are
    fingerprinted and ranked by the matcher. Decisions at or above
    ``auto_confidence`` are taken as they are; the rest go to the judge with the
    matcher's top candidates, or are kept with method "matcher-low" when there
    is no judge. Without a matcher, the rules below decide.
    """
    if matcher is not None:
        return _match_fingerprints(items, targets, matcher, index, judge, top_k, auto_confidence)
    matches = []
    for item in items:
        scored = sorted(((rule_score(item, t, weights), t) for t in targets), key=lambda st: -st[0])
        best_score, best = scored[0] if scored else (0.0, None)
        shares_file = best is not None and _file_overlap(item.files, best.files) > 0
        if best is not None and best_score >= weights.same and shares_file:
            matches.append(Match(item.id, best.id, "same", round(best_score, 4), "rules"))
            continue
        if judge is not None and scored:
            candidates = [t for s, t in scored[:top_k] if s > 0]
            if candidates:
                target, relation, reason = judge.decide(item, candidates)
                matches.append(Match(item.id, target if relation != "none" else None, relation, round(best_score, 4), "judge", reason))
                continue
        if best is not None and best_score >= weights.related:
            matches.append(Match(item.id, best.id, "related", round(best_score, 4), "rules"))
        else:
            matches.append(Match(item.id, None, "none", round(best_score, 4), "rules"))
    return matches


def _match_fingerprints(items, targets, matcher, index, judge, top_k, auto_confidence) -> list[Match]:
    from .fingerprint import Comparer, fingerprint

    fp_t = [fingerprint(t, index) for t in targets]
    fp_i = {i.id: fingerprint(i, index) for i in items}
    comparer = Comparer(fp_t + list(fp_i.values()))
    by_id = {t.id: t for t in targets}
    out = []
    for item in items:
        m = matcher.match(fp_i[item.id], fp_t, comparer, top_k=top_k)
        relation = "none" if m["relation"] == "new" else m["relation"]
        reason = "candidates " + ", ".join(f"{c['id']}:{c['p']}" for c in m["candidates"])
        if m["confidence"] >= auto_confidence or judge is None:
            method = "matcher" if m["confidence"] >= auto_confidence else "matcher-low"
            out.append(Match(item.id, m["target"], relation, m["confidence"], method, reason))
            continue
        candidates = [by_id[c["id"]] for c in m["candidates"]]
        target, rel, why = judge.decide(item, candidates)
        out.append(Match(item.id, target if rel != "none" else None, rel, m["confidence"], "judge", why))
    return out


def calibrate(judge_matches: Sequence[Match], human: dict[str, tuple[str | None, str]]) -> dict:
    """Judge versus people on the items people paired by hand.

    Agreement counts a judge answer as right when both the relation and the
    target agree ("none" needs no target). Kappa is on the relation alone.
    """
    rows = [(m, human[m.item]) for m in judge_matches if m.item in human]
    if not rows:
        return {"items": 0}
    agree = [float(m.relation == rel and (rel == "none" or m.target == tgt)) for m, (tgt, rel) in rows]
    kappa = stats.cohen_kappa([m.relation for m, _ in rows], [rel for _, (_t, rel) in rows])
    confusion: dict[str, dict[str, int]] = {}
    for m, (_t, rel) in rows:
        confusion.setdefault(rel, {}).setdefault(m.relation, 0)
        confusion[rel][m.relation] += 1
    return {"items": len(rows), "agreement": stats.proportion_estimate(int(sum(agree)), len(agree)).to_dict(),
            "kappa": kappa, "confusion_human_by_judge": confusion}


def read_pairs_csv(path: str | Path) -> dict[str, tuple[str | None, str]]:
    """Hand-made pairs: columns item, target (blank for none), relation.

    Also reads the layout people fill in when they review a later run
    (finding, earlier_finding, match), where "new" means none.
    """
    import csv

    out = {}
    with Path(path).open(newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            item = (row.get("item") or row.get("finding") or "").strip()
            if not item:
                continue
            relation = (row.get("relation") or row.get("match") or "none").strip().lower()
            relation = "none" if relation == "new" else relation
            target = (row.get("target") or row.get("earlier_finding") or "").strip() or None
            out[item] = (target if relation != "none" else None, relation if relation in {"same", "related", "none"} else "none")
    return out
