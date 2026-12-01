"""Labels from Governor's Triage: decided finding entries in memory.

People decide findings in Governor's Triage tab. Each decision is stored on
the finding's memory entry (origin asvs:finding:{owner/repo}) beside the
finding itself: its title, its files (in the source links), and a body with
severity, CWE, ASVS sections and description. Those decided entries are the
answer key; nothing has to be built or loaded.

    labels = labels_from_entries(entries, decided_before=scan_started)

Only decisions made before the scan started count, so a scan is never graded
on decisions about its own findings. A decision ticked "hold out" in Triage
(decision.holdout) becomes a held-out label until the entry has been seen
again in `shown_after` later runs, the same rule the orchestrator uses to
leave it out of the guidance.
"""
from __future__ import annotations

from datetime import datetime
import re
from typing import Iterable

from ..formats import Fixture, Label, normalize_category, normalize_severity

# Triage's dispositions -> Touchstone's
DISPOSITIONS = {
    "valid": "valid",
    "fp_wrong": "false_positive",
    "fp_context": "false_positive",
    "false_positive": "false_positive",
    "by_design": "by_design",
    "duplicate": "duplicate",
}


def _when(value) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _before(decided_at, cutoff) -> bool:
    if cutoff is None:
        return True
    a, b = _when(decided_at), _when(cutoff)
    if a is None or b is None:
        return True
    if (a.tzinfo is None) != (b.tzinfo is None):
        a, b = a.replace(tzinfo=None), b.replace(tzinfo=None)
    return a < b


def held_out(entry: dict, shown_after: int = 3) -> bool:
    decision = entry.get("decision") if isinstance(entry.get("decision"), dict) else {}
    if not (entry.get("holdout") or decision.get("holdout")):
        return False
    seen = entry.get("seen_in_runs")
    n = len(seen) if isinstance(seen, (list, tuple, set)) else int(seen or 0)
    return n < shown_after


def _files(entry: dict) -> list[str]:
    files = []
    for url in entry.get("source") or []:
        m = re.search(r"/blob/[^/]+/([^#?]+)", str(url))
        if m:
            files.append(m.group(1))
    finding = ((entry.get("evidence") or {}).get("finding") or {})
    if finding.get("file"):
        files.append(str(finding["file"]))
    return sorted(set(f.strip().lstrip("/") for f in files if f.strip()))


def _field(body: str, name: str) -> str:
    m = re.search(rf"^- {name}:\s*(.+)$", body, re.M)
    return m.group(1).strip() if m else ""


def _description(body: str) -> str:
    """The body without its title and "- Field:" header lines; remediation cut."""
    body = body.split("\n## Remediation")[0]
    lines = [ln for ln in body.splitlines() if not ln.startswith("# ") and not re.match(r"^- [A-Z][\w ]*:", ln)]
    return "\n".join(lines).strip()


def label_from_entry(entry: dict, *, shown_after: int = 3) -> Label | None:
    disposition = DISPOSITIONS.get(str(entry.get("disposition") or "").lower())
    if disposition is None:
        return None
    body = str(entry.get("body") or "")
    finding = ((entry.get("evidence") or {}).get("finding") or {})
    cwe = finding.get("cwe") or _field(body, "CWE")
    decision = entry.get("decision") if isinstance(entry.get("decision"), dict) else {}
    return Label(
        id=str(entry["id"]),
        title=str(entry.get("title") or entry.get("summary") or ""),
        severity=normalize_severity(str(finding.get("severity") or _field(body, "Severity") or "medium")),
        files=_files(entry),
        category=normalize_category(cwe) if cwe and str(cwe).lower() not in ("none", "null") else None,
        requirements=sorted(set(re.findall(r"\d+\.\d+\.\d+", _field(body, "ASVS")))),
        description=_description(body)[:3000],
        disposition=disposition,
        decided_by=str(decision.get("by") or entry.get("decided_by") or ""),
        notes=str(decision.get("why") or "")[:500],
        heldout=held_out(entry, shown_after),
    )


def labels_from_entries(entries: Iterable[dict], *, decided_before=None, shown_after: int = 3) -> list[Label]:
    """Decided, current entries -> labels. Undecided, superseded and later
    decisions are skipped. One label per entry."""
    out = []
    for entry in entries:
        if entry.get("status") == "superseded" or not entry.get("disposition"):
            continue
        if not _before(entry.get("decided_at"), decided_before):
            continue
        label = label_from_entry(entry, shown_after=shown_after)
        if label is not None:
            out.append(label)
    return out


def triage_fixture(repo: str, labels: list[Label]) -> Fixture:
    """The fixture for Triage labels: valid is valid, false positives and
    by-design are dismissed, duplicates are counted separately."""
    fixture = Fixture(id=f"triage:{repo}", version=str(len(labels)), target={"repo": repo}, labels=labels)
    fixture.valid = {"valid"}
    fixture.dismissed = {"false_positive", "by_design"}
    fixture.separate = {"duplicate"}
    return fixture
