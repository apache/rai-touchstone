# Touchstone file formats

All files are JSON or JSON Lines, UTF-8.

## fixture.json

```json
{
  "id": "myapp-abc1234",
  "version": "2026-01-10",
  "target": {"repo": "example/myapp", "commit": "abc1234"},
  "labels": "labels.jsonl",
  "valid": ["valid", "fixed", "covered"],
  "dismissed": ["false_positive", "by_design"],
  "separate": ["hardening", "docs_gap", "duplicate"],
  "auditable_files": 883
}
```

`version` names the label-set version; every result records it.

## labels.jsonl (one human decision per line)

| field | meaning |
|---|---|
| `id` | label id |
| `title`, `severity`, `files`, `category`, `requirements`, `description` | as in items |
| `disposition` | `valid`, `fixed`, `covered`, `false_positive`, `by_design`, `duplicate`, `hardening`, `docs_gap` or `undecided`. Common spellings are mapped: "Valid-new" becomes `valid`, "By design" becomes `by_design`. |
| `decided_by`, `notes` | who decided, and why |
| `heldout` | true for labels never loaded into the pipeline's memory; `--split heldout` scores only these |

`touchstone labels import CSV --map map.json` writes this from a CSV in any
column layout.

## RUN/items.jsonl (one item per line, written by the pipeline's adapter)

| field | type | notes |
|---|---|---|
| `id` | string | unique within the run |
| `title` | string | |
| `severity` | string | `info`, `low`, `medium`, `high`, `critical` |
| `files` | list of strings | repository-relative; `:line` suffixes are dropped |
| `category` | string | a CWE id (`CWE-79`) or the pipeline's own category |
| `requirements` | list of strings | ASVS ids such as `V5.3.4` |
| `description` | string | |

## RUN/run.json (written by the exporter)

```json
{
  "run_id": "myapp-2026-01-15-abc1234",
  "pipeline": "asvs", "version": "<commit of the agents>",
  "config_hash": "sha256 of the effective config", "fixture": "myapp-abc1234",
  "models": {"large": {"name": "...", "temperature": 0.2}},
  "started": "...", "ended": "...",
  "steps": {"discover": 900, "audit": 9600, "triage": 1200},
  "calls": {"large": 412, "small": 2210},
  "tokens": {"large": {"in": 2100000, "out": 310000}},
  "errors": {"model_host": 3},
  "cache": {"enabled": false},
  "files_audited": 883
}
```

`steps` are in seconds. `files_audited` gives coverage.

## RUN/run.log (optional)

The pipeline's own log. `touchstone health` counts the error classes in it.
Pass `--health-classes` to use a different table of patterns and thresholds.

## pairs.csv (hand-made matches, for judge calibration and PPI)

```
item,target,relation
f-012,L044,same
f-013,L044,related
f-014,,none
```

## result.json (written by `score` and `compare`)

`schema: touchstone.result/1`. It holds the fixture id, version and split; the
judge descriptor (model and prompt hash) and its calibration; and each run's id,
config hash and health. `per_run` holds each run's metrics with intervals.
`summary` holds the means over healthy runs. `cross_run` holds stability,
severity agreement, found-in-all and found-in-any, and the total-issues
estimate. The review queue lists unmatched and related findings for a person to
decide. For `compare`, `comparison` gives a verdict per gate with its interval
and noise floor, the overall verdict, and the runs left out as unhealthy.

## Hand-made pairs for the matcher (`matcher fit --pairs`)

One row per finding of a later run, as people fill it in when they review that run:

| column (option) | meaning |
|---|---|
| `finding` (`--item-col`) | the later run's finding id |
| `earlier_finding` (`--target-col`) | the earlier run's finding it repeats or relates to; blank for new |
| `match` (`--relation-col`) | `same`, `related` or `new` |

Other columns (disposition, notes) are ignored by the fit.

## matcher.json

Weights of the fitted ranker and decision model, the feature names they were
fitted on (a matcher with other features is refused), and cross-validation
aggregates in `meta`. It holds no finding text.

## index.json

Names that exist in the audited source at one commit: classes, methods per
class, config keys and file names, each with the files they occur in. Built
with `touchstone index build SRC`. It is derived from the project's source, so
store it with the private fixture.
