from touchstone.adapters.asvs import config_hash, convert, parse_consolidated, read_metadata
from touchstone.formats import Run

# Invented findings in the ASVS report layouts; no real project's results.
CONSOLIDATED = """# Security Audit Consolidated Report — example/app

## 2. Findings
### 2.2 High

#### FINDING-001: Session token accepted from query string

**Known:** found by an earlier scan, not decided yet.

**Patch:** proposed (FINDING-001.patch)

| Severity | ASVS Level(s) | CWE | ASVS sections | Files | Source Reports | Related |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 🟠 High | L2, L3 | CWE-598 | 7.2.1, 7.2.2 | src/app/session.py, src/app/web.py:40 | 7.2.1.md | FINDING-002 |

#### FINDING-002: Same token issue on the API path

**Known:** the same finding as FINDING-001 in this run, not decided yet.

| Severity | ASVS Level(s) | CWE | ASVS sections | Files | Source Reports | Related |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 🟡 Medium | L2 | N/A | 7.2.1 | src/app/api.py | 7.2.1.md | |

#### FINDING-003: Verbose error page

| Severity | 🔵 Low |
| ASVS Level(s) | L1 |
| CWE | CWE-209 |
| ASVS sections | 16.5.1 |
| Files | `src/app/errors.py` |
"""

METADATA = """project:           app
repo:              example/app
head_sha:          abc1234
short_sha:         abc1234
scan_date:         2026-11-23T17:21:34Z
audit_models:      [model-a, model-b]
asvs_level:        L3
guidance_source:   both
security_model_supplied: false
source_files_audited: 90 of 100 (discovery listed 20; coverage assign)
findings_total:    3
run_seconds:       600
"""

RUN_METRICS = """# Run metrics

| step | minutes | tier | prefix-cache | prompt tok | gen tok | preemptions |
|---|---:|---|---:|---:|---:|---:|
| 1 download | 0.5 | LIGHT | - | 0 | 0 | 0 |
| 3 audit | 8.0 | LIGHT | 3% | 1,000 | 200 | 0 |

HEAVY host: not sampled at least once (HTTP 401: the host wants an API key).
"""


def test_both_table_layouts_and_known_lines():
    items = {i["id"]: i for i in parse_consolidated(CONSOLIDATED)}
    assert items["FINDING-001"]["severity"] == "high" and items["FINDING-001"]["category"] == "CWE-598"
    assert items["FINDING-001"]["files"] == ["src/app/session.py", "src/app/web.py"]
    assert items["FINDING-001"]["requirements"] == ["7.2.1", "7.2.2"] and items["FINDING-001"]["known"] == "earlier_scan"
    assert items["FINDING-002"]["duplicate_of"] == "FINDING-001" and items["FINDING-002"]["category"] is None
    assert items["FINDING-003"]["severity"] == "low" and items["FINDING-003"]["files"] == ["src/app/errors.py"]
    assert items["FINDING-003"]["requirements"] == ["16.5.1"]


def test_convert_writes_a_run_folder(tmp_path):
    report = tmp_path / "app-2026-11-23-abc1234"
    report.mkdir()
    (report / "consolidated.md").write_text(CONSOLIDATED)
    (report / "metadata.yml").write_text(METADATA)
    (report / "_run_metrics.md").write_text(RUN_METRICS)
    record = convert(report, tmp_path / "runs" / report.name, version="deadbeef")
    run = Run.load(tmp_path / "runs" / report.name)
    assert len(run.items) == 3 and record["findings_total"] == 3
    assert record["files_audited"] == 90 and record["fixture"] == "app-abc1234"
    assert record["errors"]["telemetry"] == 1 and record["tokens"] == {"prompt": 1000, "generated": 200}
    assert run.wall_minutes() == 8.5
    meta = read_metadata(report / "metadata.yml")
    assert meta["audit_models"] == ["model-a", "model-b"] and meta["security_model_supplied"] is False
    other = dict(meta, audit_models=["model-c"])
    assert config_hash(meta) != config_hash(other) and config_hash(meta) == config_hash(dict(meta, scan_date="later"))


def test_separator_rows_without_colons_and_prose_files():
    text = """#### FINDING-001: Something

| Severity | ASVS Level(s) | CWE | ASVS sections | Files | Source Reports | Related |
| --- | --- | --- | --- | --- | --- | --- |
| 🟡 Medium | L3 | N/A | 6.3.7 | src/app/Admin.java, All in-scope templates | 6.3.7.md | None |

**Description**
The `Admin.save()` method trusts its input.
"""
    (item,) = parse_consolidated(text)
    assert item["severity"] == "medium" and item["requirements"] == ["6.3.7"]
    assert item["files"] == ["src/app/Admin.java"]
    assert "Admin.save()" in item["description"]
