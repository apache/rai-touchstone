# Touchstone in Governor

`governor/touchstone_score.py` is a Governor agent in the style of the ASVS
agents: one file, imports inside `run()`, JSON in `inputText`, JSON out, and a
catch-all so it never raises. The ASVS orchestrator calls it once, last, after
`metadata.yml` and `_run_metrics.md`. It grades the run, keeps its own history
in the data store, and returns a verdict that the orchestrator puts in its own
result. Governor keeps that result on the run record.

It is generated: `tools/build_governor_agent.py` embeds Touchstone's modules
(stats, formats, match, metrics, fingerprint, the ASVS adapter) as source and
loads them under a private package name inside `run()`. Nothing needs
installing in Governor, and the agent computes exactly what `touchstone score`
computes. Edit `governor/touchstone_score.template.py` or the library, then:

```bash
python3 tools/build_governor_agent.py          # regenerate
python3 tools/build_governor_agent.py --check  # CI: fail if stale (also a test)
```

## How a run flows

```mermaid
sequenceDiagram
    autonumber
    participant O as asvs_orchestrate
    participant A as audit sections
    participant C as compare + patches
    participant T as touchstone_score
    participant DS as data store
    participant MEM as memory
    participant R as run record (Run page)

    O->>MEM: guidance: accepted digest + "already decided" list<br/>(held-out decisions left out)
    O->>A: audit every section
    A-->>O: successes, failures
    O->>O: run_health: broken if > 25% of sections failed
    O->>C: findings, "memory": not broken
    C->>MEM: asvs:finding:{repo} (skipped when broken)
    O->>O: metadata.yml, _run_metrics.md
    O->>T: repo, sha, reports_ns, metadata.yml, run_health, memory_on
    T->>DS: read findings, touchstone_labels:{repo}@{sha}
    T->>DS: write touchstone_runs:{repo}
    T->>MEM: touchstone:verdict:{owner/repo} (numbers only)
    T-->>O: summary, touchstone verdict, report
    O-->>R: result.run_health, result.touchstone
```

Touchstone writes one memory entry per run, labelled so nobody mistakes it
for a finding: origin `touchstone:verdict:{owner/repo}`, type `fact`. It holds the
verdict, its reasons and the metrics with intervals, as numbers only, with no
finding titles or ids. The per-label canaries name findings, so they stay in
Touchstone's data store. The run record drives the Run page; memory keeps the
history where people and later agents can search it.

Governor (patch 0078) treats every memory entry whose origin starts with
`touchstone:` as an evaluation: it stays out of the Review queue and its count,
out of Ask, and out of every search, a person's or an agent's, unless the
search names the origin. Browse has a "Touchstone verdicts" toggle, and
`memory.search(None, origins=["touchstone:*"])` reads them (a trailing `*` is
a prefix match). **Deploy Governor's 0078 before this agent**, or every
verdict lands in the Review queue.

## What it writes

| Where | What | Who reads it |
|---|---|---|
| data store `touchstone_runs:{repo}`, key `run:{run_id}` | this run's findings, matches, metrics | Touchstone: stability for later runs of the same config |
| key `index` | one row per run: recall, repeat rate, precision, findings count, config hash | Touchstone: the range for later verdicts; `status` |
| key `canaries` | every valid and dismissed label: found or not, last 50 runs | Touchstone: regressions; `status` |
| the orchestrator's result, key `touchstone` | the verdict object below | Governor: Run page card, run-list chip, Triage note |
| memory, origin `touchstone:verdict:{owner/repo}`, type `fact` | verdict, reasons, metrics with intervals; no finding ids or titles | people (Browse, "Touchstone verdicts" toggle); agents that search `origins=["touchstone:*"]` |

No ASVS agent reads `touchstone_*` namespaces or `touchstone:*` memory. Every
memory read that feeds a prompt filters by origin (the "already decided" list
and the digest by `asvs:finding:` / `glasswing:finding:`; the proposer by
`guidance:` / `proposal:`; compare's priors by finding origins), and since
Governor's 0078 no search returns `touchstone:*` entries unless it asks for
them by origin. Keep it so: **reads that feed a prompt never name
`touchstone:*`.** A grade the audit can read is a grade it can learn to game.

## The verdict (`result.touchstone`, schema `touchstone.verdict/1`)

```json
{
  "verdict": "out_of_bounds",
  "reasons": [
    {"kind": "range", "automatic": false, "text": "recall 20%, earlier same-config runs 40%–60%"},
    {"kind": "canary", "automatic": false, "text": "1 known-valid finding(s) found by the last same-config run, missed now"}
  ],
  "needs_confirmation": true,
  "config_hash": "sha256:…",
  "fixture": {"id": "myapp-abc1234", "version": "1", "other_commit": false},
  "metrics": {
    "recall": {"value": 0.2, "ci": [0.04, 0.62], "n": 5},
    "repeat_dismissed": {"value": 0.46, "ci": [0.33, 0.59], "n": 59},
    "precision": {"value": …, "ci": […], "n": …},
    "stability": {"value": …, "ci": […], "n": 3}
  },
  "heldout": {"recall": …, "repeat_dismissed": …},
  "memory_on": true,
  "regressions": ["FINDING-003"],
  "matching": {"method": "fingerprint matcher", "judged": 0, "unsure": 59}
}
```

| Kind | Meaning | Decided by |
|---|---|---|
| `broken` | the orchestrator's run health: more than `ASVS_BROKEN_FAILURE_SHARE` (0.25) of sections failed, or none succeeded. The report is published; nothing from the run is written to memory. | automatic |
| `drift` | the labels are for another commit → verdict `not_comparable` | automatic |
| `range` | recall, repeat rate or the findings count is outside the range of 2+ earlier runs of the same config at the same commit (and, for the rates, the run's own interval misses their mean) | a person confirms |
| `canary` | known-valid labels the last same-config run found and this one missed | a person confirms |

`verdict` is `not_comparable` if any reason is `drift`, else `out_of_bounds` if
there is any reason, else `ok`. Touchstone acts on nothing; Governor shows it.

## Held-out decisions

A person ticks **Hold out from scans (eval)** on a decision in Triage
(`decision.holdout`). The decision stays a normal decision everywhere except
the guidance: the orchestrator's "already decided" list, the digest trigger
and the digest skip it. It counts as shown once its memory entry has been seen
again in `ASVS_HOLDOUT_SHOWN_AFTER` later runs (default 3), computed at read
time. Touchstone reports recall and repeat rate for held-out decisions beside
the shown ones; shown minus held-out is how much the guidance generalizes.

Today Touchstone takes the held-out set from the labels (`heldout` on each
label). Keep it the same as what was ticked in Triage.

## Set up

1. **Add the agent** to Governor as `touchstone_score` (paste
   `governor/touchstone_score.py`).
2. **Load the labels** for a project. On a laptop, from the private fixture:

   ```bash
   touchstone governor bundle --fixture fixtures/myapp-abc1234/fixture.json \
       --matcher matcher.json --index index.json --repo example/myapp --sha abc1234 --out load.json
   ```

   Run `touchstone_score` once with `load.json` as its input. This writes
   `touchstone_labels:example/myapp@abc1234`. `--sha any` makes labels grade
   scans of any commit (verdict `not_comparable`). Delete `load.json`
   afterwards: it holds the labels.
3. **Apply the agent patches** (the agents zip): the orchestrator hook, run
   health and holdout filter; compare and patches honouring `"memory": false`;
   the digest's holdout filter.
4. **Environment** (on the orchestrator):

   | Variable | Default | Meaning |
   |---|---|---|
   | `TOUCHSTONE_SCORE` | off | call the agent at the end of each run |
   | `TOUCHSTONE_JUDGE_PROVIDER`, `TOUCHSTONE_JUDGE_MODEL` | unset | judge for unsure matches; refused if it is one of the run's `audit_models` or another precision of one (`qwen3.8-27b-int4`, `qwen3-8b-bf16`). In the current fleet: `qwen3.5-9b` |
   | `TOUCHSTONE_JUDGE_TIMEOUT`, `TOUCHSTONE_JUDGE_MAX_TOKENS` | 120, 4000 | thinking models spend tokens before answering; their `<think>` block is dropped |
   | `TOUCHSTONE_MEMORY` | on with `ASVS_MEMORY` | `false` keeps the verdict out of memory |
   | `ASVS_BROKEN_FAILURE_SHARE` | 0.25 | share of failed sections that makes a run broken; 1 turns it off |
   | `ASVS_HOLDOUT_SHOWN_AFTER` | 3 | later runs after which a held-out decision counts as shown |

   Give the judge its own llmao key, so its calls are told apart from the
   audit's in the prompt log.

Other action: `{"action": "status", "repo": "..."}` returns the last 20 runs
and the canaries.
