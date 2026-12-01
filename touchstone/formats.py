"""The plain-file formats Touchstone reads and writes.

A pipeline contributes only an adapter that writes ``items.jsonl`` and an
exporter that writes ``run.json``; everything else here is pipeline-neutral.

    fixture.json   a pinned input, its label set, and what counts as valid
    labels.jsonl   human decisions on items (imported from the maintainers' CSV)
    RUN/run.json   one run's record: versions, config hash, timings, costs, errors
    RUN/items.jsonl  the run's items in the common schema
    RUN/run.log    optional: the pipeline's log, for health checks
"""
from __future__ import annotations

import csv
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
from typing import Any, Iterable

SEVERITIES = ["info", "low", "medium", "high", "critical"]
HIGH_OR_ABOVE = {"high", "critical"}

# Canonical dispositions. A fixture says which count as valid, which as
# dismissed, and which are reported separately (neither right nor wrong).
DISPOSITIONS = {"valid", "fixed", "covered", "false_positive", "by_design", "duplicate", "hardening", "docs_gap", "undecided"}


@dataclass
class Item:
    id: str
    title: str
    severity: str = "medium"
    files: list[str] = field(default_factory=list)
    category: str | None = None          # CWE-79, or a pipeline's own category
    requirements: list[str] = field(default_factory=list)  # ASVS ids such as V5.3.4
    description: str = ""
    remediation: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> "Item":
        return cls(
            id=str(data["id"]),
            title=str(data.get("title", "")),
            severity=normalize_severity(data.get("severity")),
            files=[normalize_path(f) for f in _as_list(data.get("files"))],
            category=normalize_category(data.get("category")),
            requirements=[str(r).strip() for r in _as_list(data.get("requirements")) if str(r).strip()],
            description=str(data.get("description", "")),
            remediation=str(data.get("remediation", "")),
        )

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Label(Item):
    disposition: str = "undecided"
    decided_by: str = ""
    notes: str = ""
    heldout: bool = False   # never loaded into the pipeline's memory

    @classmethod
    def from_dict(cls, data: dict) -> "Label":
        base = Item.from_dict(data)
        disposition = normalize_disposition(data.get("disposition"))
        return cls(**asdict(base), disposition=disposition, decided_by=str(data.get("decided_by", "")),
                   notes=str(data.get("notes", "")), heldout=bool(data.get("heldout", False)))


@dataclass
class Fixture:
    id: str
    version: str
    target: dict
    labels: list[Label]
    valid: set[str] = field(default_factory=lambda: {"valid", "fixed", "covered"})
    dismissed: set[str] = field(default_factory=lambda: {"false_positive", "by_design"})
    separate: set[str] = field(default_factory=lambda: {"hardening", "docs_gap", "duplicate"})
    auditable_files: int | None = None

    @classmethod
    def load(cls, path: str | Path) -> "Fixture":
        path = Path(path)
        data = json.loads(path.read_text(encoding="utf-8"))
        labels_path = path.parent / data.get("labels", "labels.jsonl")
        labels = [Label.from_dict(row) for row in read_jsonl(labels_path)]
        fixture = cls(id=data["id"], version=str(data.get("version", "1")), target=data.get("target", {}), labels=labels,
                      auditable_files=data.get("auditable_files"))
        for key in ("valid", "dismissed", "separate"):
            if key in data:
                setattr(fixture, key, {normalize_disposition(v) for v in data[key]})
        return fixture

    def split(self, which: str) -> "Fixture":
        """'heldout' keeps labels the pipeline never saw; 'all' keeps every label."""
        if which == "all":
            return self
        if which != "heldout":
            raise ValueError("split must be 'all' or 'heldout'")
        kept = [label for label in self.labels if label.heldout]
        return Fixture(self.id, self.version + "+heldout", self.target, kept, self.valid, self.dismissed, self.separate, self.auditable_files)

    def labels_with(self, dispositions: set[str]) -> list[Label]:
        return [label for label in self.labels if label.disposition in dispositions]


@dataclass
class Run:
    id: str
    record: dict
    items: list[Item]
    log: str | None = None

    @classmethod
    def load(cls, folder: str | Path) -> "Run":
        folder = Path(folder)
        record = json.loads((folder / "run.json").read_text(encoding="utf-8")) if (folder / "run.json").is_file() else {}
        items = [Item.from_dict(row) for row in read_jsonl(folder / "items.jsonl")]
        log_path = folder / "run.log"
        return cls(id=str(record.get("run_id", folder.name)), record=record, items=items,
                   log=log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else None)

    @property
    def config_hash(self) -> str | None:
        return self.record.get("config_hash")

    def wall_minutes(self) -> float | None:
        steps = self.record.get("steps")
        if isinstance(steps, dict) and steps:
            return sum(float(v) for v in steps.values()) / 60
        if self.record.get("wall_seconds") is not None:
            return float(self.record["wall_seconds"]) / 60
        return None


# ---------------------------------------------------------------- normalizing

def _as_list(value: Any) -> list:
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [v for v in re.split(r"[;,\s]+", str(value)) if v]


def normalize_path(path: str) -> str:
    path = str(path).strip().replace("\\", "/")
    path = re.sub(r":\d+(-\d+)?$", "", path)          # drop :line or :start-end
    return path.lstrip("./")


def normalize_category(value: Any) -> str | None:
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip().upper()
    match = re.search(r"CWE[-_ ]?(\d+)", text)
    return f"CWE-{match.group(1)}" if match else text


def normalize_severity(value: Any) -> str:
    text = str(value or "medium").strip().lower()
    aliases = {"informational": "info", "none": "info", "moderate": "medium", "med": "medium", "crit": "critical"}
    text = aliases.get(text, text)
    return text if text in SEVERITIES else "medium"


def normalize_disposition(value: Any) -> str:
    text = re.sub(r"[\s\-]+", "_", str(value or "undecided").strip().lower())
    aliases = {"valid_new": "valid", "true_positive": "valid", "tp": "valid", "confirmed": "valid", "fp": "false_positive",
               "not_a_bug": "false_positive", "invalid": "false_positive", "intended": "by_design", "wontfix": "by_design",
               "won't_fix": "by_design", "dup": "duplicate", "docs": "docs_gap", "documentation": "docs_gap", "": "undecided"}
    text = aliases.get(text, text)
    return text if text in DISPOSITIONS else "undecided"


# ---------------------------------------------------------------- files

def read_jsonl(path: str | Path) -> list[dict]:
    rows = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def write_jsonl(path: str | Path, rows: Iterable[dict]) -> None:
    with Path(path).open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def join_run(labels: list[Label], run_items: list[Item]) -> int:
    """Fill empty label fields from the finding each label was made for (same id).

    Maintainers' CSVs usually hold only an id, a title and a decision; the
    fingerprint matcher needs the finding's files, requirements and description.
    Returns how many labels were joined.
    """
    by_id = {i.id: i for i in run_items}
    joined = 0
    for label in labels:
        item = by_id.get(label.id)
        if item is None:
            continue
        joined += 1
        for name in ("title", "files", "category", "requirements", "description", "remediation"):
            if not getattr(label, name):
                setattr(label, name, getattr(item, name))
        if label.severity in ("", "medium") and item.severity:
            label.severity = item.severity
    return joined


def import_label_csv(csv_path: str | Path, mapping: dict[str, str], *, heldout_fraction: float = 0.0, seed: int = 0) -> list[Label]:
    """Read maintainers' labels in their own CSV layout.

    ``mapping`` names the CSV column for each field, e.g.
    {"id": "Finding", "title": "Title", "disposition": "Verdict", "files": "Location",
     "category": "CWE", "requirements": "ASVS", "severity": "Severity", "notes": "Comment"}.
    Unmapped fields stay empty. ``heldout_fraction`` marks a random share of
    labels as held out (never to be loaded into the pipeline's memory).
    """
    import random

    with Path(csv_path).open(newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))
    missing = [column for column in mapping.values() if rows and column not in rows[0]]
    if missing:
        raise ValueError(f"CSV has no column(s) {missing}; columns are {list(rows[0]) if rows else []}")
    labels = []
    for n, row in enumerate(rows):
        data = {field_name: row.get(column, "") for field_name, column in mapping.items()}
        data.setdefault("id", f"label-{n + 1:04d}")
        if not data.get("id"):
            data["id"] = f"label-{n + 1:04d}"
        labels.append(Label.from_dict(data))
    if heldout_fraction:
        rng = random.Random(seed)
        chosen = set(rng.sample(range(len(labels)), round(heldout_fraction * len(labels))))
        for n, label in enumerate(labels):
            label.heldout = n in chosen
    return labels
