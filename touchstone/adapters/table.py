"""Any pipeline's results, from a table, into a Touchstone run folder.

Most pipelines can export their results as CSV, JSON Lines or a JSON list.
A small field map says which of the pipeline's columns fills which Touchstone
field; nothing else about the pipeline needs to be known.

    {"id": "comment_id", "title": "summary", "severity": "level",
     "files": "path", "category": "rule", "description": "body"}

Fields: id (required), title, severity, files, category, requirements,
description, remediation. A field may be left out. A value that holds several
entries ("a.py; b.py") is split on , ; or |. Columns not in the map are kept
in nothing: Touchstone never needs them.

The run's configuration (model, prompt version, settings) goes in run.json
from --config; runs with the same configuration share a config hash, which is
how Touchstone groups repeated runs of one setup.
"""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import re

from ..formats import Item, write_jsonl

FIELDS = ("id", "title", "severity", "files", "category", "requirements", "description", "remediation")
LIST_FIELDS = {"files", "requirements"}


def read_rows(path: str | Path) -> list[dict]:
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".csv":
        return list(csv.DictReader(text.splitlines()))
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    data = json.loads(text)
    if isinstance(data, dict):   # {"results": [...]} or similar: the first list in it
        data = next((v for v in data.values() if isinstance(v, list)), [])
    return list(data)


def _get(row: dict, key: str):
    """A column name, or a dotted path into nested JSON (location.file)."""
    value = row
    for part in key.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def map_row(row: dict, field_map: dict[str, str]) -> dict:
    out = {}
    for name in FIELDS:
        key = field_map.get(name)
        if not key:
            continue
        value = _get(row, key)
        if name in LIST_FIELDS:
            if isinstance(value, str):
                value = [v.strip() for v in re.split(r"[,;|]", value) if v.strip()]
            elif value is None:
                value = []
        out[name] = value if value is not None else ""
    if not out.get("id"):
        raise ValueError(f"row has no id (map 'id' to a column): {row}")
    return out


def config_hash(config: dict) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()[:16]


def convert(results: str | Path, out: str | Path, field_map: dict[str, str], *, run_id: str | None = None,
            config: dict | None = None) -> dict:
    results, out = Path(results), Path(out)
    items = [Item.from_dict(map_row(r, field_map)) for r in read_rows(results)]
    out.mkdir(parents=True, exist_ok=True)
    write_jsonl(out / "items.jsonl", (i.to_dict() for i in items))
    config = config or {}
    record = {"run_id": run_id or out.name, "pipeline": "table", "source": results.name,
              "config": config, "config_hash": config_hash(config) if config else None,
              "parsed_findings": len(items), "findings_total": len(items), "fixture": None}
    (out / "run.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record
