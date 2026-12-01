"""ASVS pipeline adapter: a report folder -> Touchstone's run folder.

Reads what the ASVS pipeline publishes per run:

    metadata.yml        project, commit, models, level, guidance flags, coverage, timings
    consolidated.md     one "#### FINDING-NNN: title" section per finding, each with
                        a table: Severity | ASVS Level(s) | CWE | ASVS sections | Files | ...
                        and optional **Known:** / **Patch:** lines
    _run_metrics.md     per-step minutes and token counts, telemetry errors

and writes items.jsonl and run.json in the common schema. Nothing from the
report other than these fields is copied. The config hash covers the settings
that define "the same configuration" (models, level, guidance inputs), so runs
can be grouped into arms.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

from ..formats import normalize_category, normalize_path, normalize_severity, write_jsonl

FINDING = re.compile(r"^#{3,4}\s+(FINDING-\d+)\s*[:\-–]\s*(.+?)\s*$")
CONFIG_KEYS = ("audit_models", "asvs_level", "guidance_source", "security_model_supplied", "audit_guidance_supplied",
               "audit_guidance_namespaces", "supplemental_code_namespaces", "guidance_digest")


def read_metadata(path: Path) -> dict:
    return read_metadata_text(Path(path).read_text(encoding="utf-8"))


def read_metadata_text(text: str) -> dict:
    """metadata.yml is flat `key: value`, lists in [a, b]; parsed without PyYAML."""
    data: dict = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        value = value.strip()
        if value.startswith("[") and value.endswith("]"):
            data[key.strip()] = [v.strip() for v in value[1:-1].split(",") if v.strip()]
        elif value in ("null", "~", ""):
            data[key.strip()] = None
        elif value in ("true", "false"):
            data[key.strip()] = value == "true"
        elif re.fullmatch(r"-?\d+", value):
            data[key.strip()] = int(value)
        else:
            data[key.strip()] = value
    return data


def _cells(row: str) -> list[str]:
    return [c.strip() for c in row.strip().strip("|").split("|")]


FIELDS = {"severity", "asvs level(s)", "cwe", "asvs sections", "files", "source reports", "related"}


def parse_consolidated(text: str) -> list[dict]:
    """Finding sections, with their field table in either layout the pipeline
    writes: one header row and one value row, or one "| Field | Value |" row
    per field (seen in older reports)."""
    items: list[dict] = []
    fields: list[dict] = []
    current: dict | None = None
    header: list[str] | None = None
    for line in text.splitlines():
        m = FINDING.match(line)
        if m:
            current = {"id": m.group(1), "title": m.group(2), "known": None, "duplicate_of": None, "patch": None}
            items.append(current)
            fields.append({})
            header = None
            continue
        if current is None:
            continue
        row = fields[-1]
        if re.match(r"^\*\*(Description|Remediation)\*\*:?\s*$", line.strip()):
            current["_section"] = "description" if "Description" in line else "remediation"
            continue
        inline = re.match(r"^\**(Description|Observed|Inferred|Data flow|Impact|Remediation)\**:\**\s*(.+)$", line.strip())
        if inline:
            current["_section"] = "remediation" if inline.group(1) == "Remediation" else "description"
            key = current["_section"]
            current[key] = (current.get(key, "") + "\n" + inline.group(2)).strip()[:3000]
            continue
        if line.strip() == "---":
            current["_section"] = None
        elif current.get("_section") and not line.startswith("|"):
            key = current["_section"]
            if len(current.get(key, "")) < 3000:
                current[key] = (current.get(key, "") + "\n" + line).strip()
            continue
        if line.startswith("**Known:**"):
            known = line[len("**Known:**"):].strip()
            dup = re.search(r"same finding as (FINDING-\d+) in this run", known)
            current["duplicate_of"] = dup.group(1) if dup else None
            current["known"] = ("earlier_scan" if "earlier scan" in known else "same_run" if dup else
                                "open_pr" if "open PR" in known or "may be fixed" in known else "other")
        elif line.startswith("**Patch:**"):
            patch = line[len("**Patch:**"):].strip().lower()
            current["patch"] = "proposed" if patch.startswith(("proposed", "yes", "see", "finding-")) else patch.split(":")[0][:40]
        elif line.startswith("|") and not all(re.fullmatch(r":?-{2,}:?", c) for c in _cells(line) if c):
            cells = _cells(line)
            first = cells[0].lower()
            if first == "severity" and len(cells) > 2 and "asvs" in line.lower():
                header = [c.lower() for c in cells]          # horizontal: header row
            elif header and "severity" not in row:
                row.update(zip(header, cells))               # horizontal: the value row
                header = None
            elif len(cells) == 2 and first in FIELDS and first not in row:
                row[first] = cells[1]                         # vertical: Field | Value
    for item, row in zip(items, fields):
        item["severity"] = normalize_severity(re.sub(r"[^A-Za-z]", "", row.get("severity", ""))) if row.get("severity") else "medium"
        cwes = re.findall(r"CWE-\d+", row.get("cwe", ""), re.IGNORECASE)
        item["category"] = normalize_category(cwes[0]) if cwes else None
        item["requirements"] = re.findall(r"\d+\.\d+\.\d+", row.get("asvs sections", ""))
        files = re.split(r"\s*(?:,|<br\s*/?>|;)\s*", row.get("files", ""))
        # Keep only things that look like paths: tables sometimes hold prose ("All templates").
        item["files"] = [normalize_path(f.strip("` ")) for f in files
                         if re.search(r"/|\.[A-Za-z0-9]{1,6}$", f.strip("` ")) and " " not in f.strip("` ")]
        item["levels"] = re.findall(r"L\d", row.get("asvs level(s)", ""))
        item["related"] = re.findall(r"FINDING-\d+", row.get("related", ""))
        item.pop("_section", None)
        item.setdefault("description", "")
        item.setdefault("remediation", "")
    return items


def parse_run_metrics(text: str) -> dict:
    steps, tokens, telemetry_errors = {}, {"prompt": 0, "generated": 0}, 0
    for line in text.splitlines():
        cells = _cells(line) if line.startswith("|") else []
        if len(cells) >= 6 and re.match(r"^\d", cells[0]):
            try:
                steps[cells[0]] = round(float(cells[1]) * 60, 1)
            except ValueError:
                continue
            tokens["prompt"] += int(cells[4].replace(",", "") or 0) if cells[4].replace(",", "").isdigit() else 0
            tokens["generated"] += int(cells[5].replace(",", "") or 0) if cells[5].replace(",", "").isdigit() else 0
        if "HTTP 401" in line:
            telemetry_errors += 1
    return {"steps": steps, "tokens": tokens, "telemetry_errors": telemetry_errors}


def config_hash(metadata: dict) -> str:
    identity = {k: metadata.get(k) for k in CONFIG_KEYS}
    return "sha256:" + hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:16]


def convert(report: str | Path, out: str | Path, *, log: str | Path | None = None, version: str | None = None) -> dict:
    report, out = Path(report), Path(out)
    metadata = read_metadata(report / "metadata.yml")
    items = parse_consolidated((report / "consolidated.md").read_text(encoding="utf-8"))
    metrics = parse_run_metrics((report / "_run_metrics.md").read_text(encoding="utf-8")) if (report / "_run_metrics.md").is_file() else {}
    audited = None
    match = re.match(r"(\d+)\s+of\s+(\d+)", str(metadata.get("source_files_audited") or ""))
    if match:
        audited = int(match.group(1))
    out.mkdir(parents=True, exist_ok=True)
    write_jsonl(out / "items.jsonl", items)
    record = {
        "run_id": report.name,
        "pipeline": "asvs",
        "version": version,                    # the agents' commit: not in the report yet
        "config_hash": config_hash(metadata),
        "config": {k: metadata.get(k) for k in CONFIG_KEYS},
        "fixture": f"{metadata.get('project')}-{metadata.get('short_sha') or metadata.get('head_sha')}",
        "target": {"repo": metadata.get("repo"), "commit": metadata.get("head_sha")},
        "models": metadata.get("audit_models"),
        "started": metadata.get("scan_date"),
        "steps": metrics.get("steps") or {},
        "wall_seconds": metadata.get("run_seconds"),
        "tokens": metrics.get("tokens"),
        "errors": {"telemetry": metrics.get("telemetry_errors", 0)},
        "files_audited": audited,
        "findings_total": metadata.get("findings_total"),
        "patches_proposed": metadata.get("patches_proposed"),
        "guidance_earlier_decisions": metadata.get("guidance_earlier_decisions"),
        "parsed_findings": len(items),
    }
    (out / "run.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if log is not None:
        (out / "run.log").write_text(Path(log).read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    return record


def items_from_structured(findings: list[dict]) -> list[dict]:
    """Items from the structured findings asvs_consolidate persists
    (data store ``consolidated_findings:{reports_namespace}``, key "findings").

    Same fields as :func:`parse_consolidated`, for the agent running inside
    Governor; the published markdown is not needed there.
    """
    items = []
    for f in findings or []:
        files = []
        for af in f.get("affected_files") or []:
            path = af.get("file") if isinstance(af, dict) else str(af)
            if path and re.search(r"/|\.[A-Za-z0-9]{1,6}$", path) and " " not in path:
                files.append(normalize_path(path))
        cwe = f.get("cwe")
        cwes = re.findall(r"CWE-\d+", str(cwe or ""), re.IGNORECASE)
        sections = f.get("asvs_sections") or []
        if isinstance(sections, str):
            sections = [sections]
        items.append({
            "id": f.get("global_id") or f.get("finding_id") or f"FINDING-{len(items) + 1:03d}",
            "title": f.get("title") or "",
            "severity": normalize_severity(re.sub(r"[^A-Za-z]", "", str(f.get("severity") or "medium"))),
            "files": sorted(set(files)),
            "category": normalize_category(cwes[0]) if cwes else None,
            "requirements": sorted({m for s in sections for m in re.findall(r"\d+\.\d+\.\d+", str(s))}),
            "description": str(f.get("description") or "")[:3000],
            "remediation": str(f.get("recommended_remediation") or "")[:3000],
        })
    return items
