# Scoring any pipeline: a worked example

Touchstone doesn't need to know what a pipeline does. It needs three things,
all as plain tables:

1. **Results**: what each run produced, one row per finding (any columns).
2. **Decisions**: what people decided about the findings of one run
   (`valid`, `false_positive`, `by_design`, ...).
3. **A field map**: which of the results' columns is the id, title, file,
   category and so on.

This folder is a made-up code-review bot run twice on one codebase. All of it
is invented.

| File | What |
| --- | --- |
| `run1.csv`, `run2.csv` | the bot's comments from two runs, in the bot's own columns |
| `map.json` | the field map: `comment_id` → id, `summary` → title, `path` → files, `rule` → category, ... |
| `decisions.csv`, `decisions-map.json` | a maintainer's decision on each of run 1's comments |
| `fixture.json` | which decisions count as valid and which as dismissed |

## Five commands

```bash
T=~/touchstone-private/review-bot      # outside the repo: results and decisions are private
# 1. each results file becomes a run folder (the config groups repeated runs of one setup)
python3 -m touchstone adapt table examples/generic/run1.csv examples/generic/run2.csv \
    --map examples/generic/map.json --config '{"model": "reviewer-v1", "prompt": "3"}' --out $T/runs
# 2. the decisions become labels, joined to the run-1 findings they were made about
python3 -m touchstone labels import examples/generic/decisions.csv --map examples/generic/decisions-map.json \
    --join-run $T/runs/run1 --out $T/fixture/labels.jsonl
# 3. say which decisions count as valid and which as dismissed
cp examples/generic/fixture.json $T/fixture/
# 4. grade run 2 against the decisions
python3 -m touchstone score --fixture $T/fixture/fixture.json $T/runs/run2
# 5. later: compare two configurations
python3 -m touchstone compare --fixture $T/fixture/fixture.json --baseline $T/runs/run2 --candidate $T/runs/run3
```

Step 4 prints:

| metric | value | what it means here |
| --- | --- | --- |
| known-valid recall | 50% (1 of 2) | run 2 found the null dereference again but not the file-handle leak |
| repeat rate, dismissed | 75% (3 of 4) | three comments people had already dismissed came back |
| precision vs triage | 25% | of run 2's comments that match a decision, one was valid |

The password-logging comment matches no decision, so it goes to the review
queue in `result.json` for someone to decide. That decision becomes a label
for the next run.

## For your own pipeline

- Export each run's results as CSV, JSON Lines or JSON. Nested JSON works with
  dotted names in the map (`"files": "location.path"`).
- Write the map. Only `id` is required. Matching works best with files, a
  category and a description.
- Collect people's decisions in a CSV with the finding id and a decision
  column. Map their words to Touchstone's (`valid`, `false_positive`,
  `by_design`, `duplicate`, `fixed`, `hardening`, `docs_gap`) in the label map
  if they differ.
- Keep all of it outside the repo. The repo holds code, these synthetic
  examples and tests, nothing else.

Matching here uses Touchstone's rules (shared file, category and words). Once
you have a hundred or so hand-made pairs between two runs,
`touchstone matcher fit` learns a better matcher (see `docs/matching.md`).
