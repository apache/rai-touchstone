# Touchstone

Touchstone answers three questions about an agent pipeline: how often it is
right, how much it varies between identical runs, and whether a change made it
better or worse. It reads a pipeline's outputs after the fact and grades them
against people's decisions. It never runs inside the pipeline and shares none
of its prompts, memory or models.

Python 3.10+, standard library only.

```bash
uv venv && uv pip install -e . pytest
.venv/bin/python -m pytest -q          # the tests
.venv/bin/touchstone --help
```

## Try it

```bash
python3 -m touchstone demo /tmp/touchstone-demo
```

This builds a synthetic fixture with known answers (a few valid issues, many
dismissed ones, run-to-run churn), plus two arms of three runs each. It scores
one arm and compares the two. One run per arm has a log error, so the health
check leaves it out.

## Use it

```bash
# 1. Labels from the maintainers' CSV, in their own layout; hold a third out of the pipeline's memory
touchstone labels import decisions.csv --map examples/label-map.json \
    --out fixtures/myapp/labels.jsonl --heldout 0.33

# 2. Turn ASVS report folders into run folders (items.jsonl + run.json)
touchstone adapt asvs reports/myapp-run-1 reports/myapp-run-2 --out runs/

# 3. Score runs of one configuration (noise floor, precision, recall, repeat rate, stability)
touchstone score --fixture fixtures/myapp/fixture.json runs/baseline-1 runs/baseline-2 runs/baseline-3 \
    --out results/baseline.json

# 4. Regression gate: candidate configuration against baseline, same fixture
touchstone compare --fixture fixtures/myapp/fixture.json \
    --baseline runs/baseline-1 runs/baseline-2 --candidate runs/patch28-1 runs/patch28-2 --out results/patch28.json

# Judge for what the rules leave open, checked against hand-made pairs
touchstone calibrate --fixture ... runs/baseline-1 --pairs pairs.csv \
    --judge-cmd "python3 examples/judge_example.py" --judge-model "$JUDGE_MODEL"

# Health of runs from their logs; issue bodies for recurring error classes
touchstone health runs/* --issues

# Fingerprint matching: index the audited source, fit on people's pairs, then score with it
touchstone index build ~/src/myapp --out fixtures/myapp/index.json
touchstone matcher fit --labels runs/myapp-1 --run runs/myapp-2 --pairs run-2-pairs.csv \
    --index fixtures/myapp/index.json --out fixtures/myapp/matcher.json
touchstone score --fixture ... runs/* --matcher fixtures/myapp/matcher.json --index fixtures/myapp/index.json
```

Step 1 takes `--join-run runs/myapp-1` to give labels the files, sections
and description of the finding they were made for (the matcher needs them).

## Any pipeline

ASVS is the first pipeline, not the only one. Any pipeline whose results can
be exported as CSV, JSON Lines or JSON is scored the same way, with a small
field map (`touchstone adapt table`). `examples/generic/` walks through a
made-up code-review bot in five commands.

## In Governor

`governor/asvs_touchstone_score.py` runs the same code as a Governor agent, called
by the ASVS orchestrator as its last step. It grades each scan against the
findings people have decided in Triage, so there is nothing to load. It keeps per-run grades and
canaries in its own data store namespace, writes one labelled verdict entry
per run to memory (numbers only), and returns the verdict (ok, out of bounds,
not comparable) for Governor's run record. The audit reads none of it.
See [docs/governor.md](docs/governor.md); how everything fits together, with
diagrams, is in [docs/architecture.md](docs/architecture.md).

`compare` exits 0 on pass and 2 when a gate needs a person's sign-off.

## What a pipeline provides

An adapter that writes `items.jsonl` and `run.json` per run. The ASVS adapter
(`touchstone adapt asvs`) reads the published report folder (`metadata.yml`,
`consolidated.md`, `_run_metrics.md`). It handles both finding-table layouts and
records each finding's "Known" status (earlier scan, same-run duplicate, open
PR). The config hash covers models, level and guidance inputs, so runs group
into arms by configuration. See [docs/formats.md](docs/formats.md). Nothing else in Touchstone is
specific to a pipeline.

## Methods

- **Fingerprints, a fitted matcher, then a judge.** Each finding is described
  by where it is (files, code anchors checked against the source, component),
  what it claims (ASVS sections, weakness family, claim kind, CWE) and its
  words. A small ranker and decision model, fitted on people's pairs, decide
  what they are sure of; the judge sees only the unsure ones with the top five
  candidates. On the first project measured, the matcher put the right label first
  96% of the time (titles alone: 83%). See [docs/matching.md](docs/matching.md). Without a matcher,
  the v0.1 rules (shared files, CWE, requirement, title) decide. The judge is
  any program speaking JSON on stdin and stdout, so Touchstone holds no model
  credentials, and it is checked against hand-made pairs before it is trusted.
- **"Related" is not "same".** A related finding inherits no label; it goes to
  the review queue with the unmatched ones.
- **Intervals on everything.** Wilson intervals for proportions. Errors are
  clustered by label when several findings share one. Means are taken over runs
  when there are several.
- **PPI precision.** With a judge and some human-checked matches,
  prediction-powered inference corrects the judge's bias (Angelopoulos et al.
  2023).
- **Consistency.** Stability is symmetric (Dice over matched pairs). For each
  valid label, Touchstone reports both "found in all k runs" (pass^k, Yao et al.
  2024) and "found in any".
- **Capture–recapture.** Two runs' overlap gives a floor on how many real
  issues exist.
- **Paired regression gate.** Label-level quality metrics are compared label by
  label, as the share of each arm's runs that found the label. Run-level metrics
  use the spread inside each arm as the noise floor. A gate fails only when the
  whole interval is on the bad side and the difference exceeds that noise. A
  power note says when a fixture is too small to show a change.

`touchstone/stats.py` is shared with trashpanda's `bench`. Change it in both
places.

## Rules

Audited projects' results stay private: they go in private fixture repositories,
never into public issues, PRs or shared fixtures. Health reports carry only
error text and counts, with paths scrubbed.
