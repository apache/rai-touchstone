# Matching findings across runs

Every Touchstone metric starts with one decision per finding: which labelled
finding from an earlier run is it, if any? Two runs of the same pipeline on
the same commit word the same issue differently ("Unescaped user input in
the search page" versus "Reflected XSS via query parameter"), and many different issues share
words ("session", "cookie", "missing"). Titles are not enough.

## The fingerprint

A finding is described along axes that two runs tend to agree on even when
the prose differs:

| Axis | Field | From |
|---|---|---|
| WHERE | `files` | the files the report names (prose such as "all templates" is dropped) |
| | `locus` | those files plus the files of every code anchor |
| | `anchors` | `Class`, `Class#method`, `#method`, `key:config.key`, `file:name.vm` mentioned in the title or description, **kept only if they exist in the source at the audited commit** (the source index), so invented names don't count |
| | `component` | words from the paths: packages, directories, class names split at capitals |
| WHAT | `asvs`, `asvs_sections` | requirement ids (6.3.3) and their sections (6.3) |
| | `families` | weakness families from a fixed taxonomy of 30 (xss_output, session_lifetime, remember_me, secret_in_code, authz, ...), so a CWE is not needed |
| | `claim` | defect, missing_control, config, docs, hardening |
| | `cwe` | when the report has one |
| TEXT | `tokens`, `title_tokens` | content words, for TF-IDF |

`key` is a short stable id (primary anchor or file, main family, sections) for
following one issue across runs. Matching does not depend on it.

The source index is built once per audited commit:

```bash
touchstone index build /path/to/checkout --out index.json   # Java, Python, JS/TS, Go, Kotlin, .properties
```

## From fingerprints to a decision

```mermaid
flowchart TB
    new[new finding] --> fpn[fingerprint]
    old[(every labelled finding<br/>of the earlier run)] --> fpo[fingerprints]
    fpn --> C
    fpo --> C[Comparer: 12 features per candidate<br/>file, locus, anchor, component, asvs, asvs_section,<br/>family, claim, text tf-idf, title, cwe, severity]
    C --> R["RankModel: conditional logit<br/>P(candidate k) = softmax(w · x_k)"]
    R --> D["DecisionModel: multinomial logit on the top candidates<br/>(top prob, margin, its file/locus/anchor/asvs/family/claim/text/title)<br/>→ same / related / new, with a confidence"]
    D -->|confidence ≥ 0.7| A[auto-decided]
    D -->|below| J[judge, shown the top 5]
    J --> A2[decided]
    D -->|below, no judge| Q[kept, marked matcher-low<br/>for the review queue]
```

Both models are small (12 and 3×10 weights), fitted on people's pairs with
plain gradient descent, and saved as JSON:

```bash
touchstone matcher fit --labels runs/EARLIER --run runs/LATER --pairs later-dispositions.csv \
    --index index.json --out matcher.json --eval matcher-eval.json
```

`--pairs` is the CSV people fill in when they review a later run: the later
finding, the earlier finding it repeats, and the relation (same, related,
new). Column names are options (`--item-col`, `--target-col`,
`--relation-col`). The fit cross-validates by finding (5 folds; models are fitted on
the training folds only) and compares four other methods on the same folds.

## Results so far

One project so far: two runs of the same configuration at the same commit,
with every finding of the later run paired by hand with the earlier run's
findings (same, related or new). Aggregates only; the findings stay private.

| Method | Same: right label first | in top 5 | 3-way decision right | "same" precision | "same" recall |
|---|---|---|---|---|---|
| Title word overlap | 83% | 93% | 58% | 61% | 74% |
| TF-IDF, title + description | 84% | 97% | 59% | 66% | 76% |
| Touchstone v0.1 rules | 64% | 94% | 52% | 49% | 61% |
| TF-IDF + decision model | 81% | 99% | 63% | 67% | 81% |
| **Fingerprint matcher** | **96%** | **100%** | **74%** | **79%** | **89%** |

Thresholds for the first three were tuned on the training folds too, so the
comparison is fair. Anchors were found for 66% of the earlier findings and 91%
of the later ones (the later run's descriptions name more code); families for
96% and 99%.

Where the confidence cut falls (fingerprint matcher, cross-validated):

| Decided automatically | Confidence at least | Right |
|---|---|---|
| 25% | 0.93 | 93% |
| 50% | 0.70 | 93% |
| 70% | 0.55 | 86% |
| 100% | 0.35 | 74% |

So the default sends about half the findings to the judge (or to people). For
every "same" pair the right label is among the five candidates the judge is
shown; for "related" pairs, 86% of the time.

Scored end to end on the later run with the matcher, Touchstone's recall and
repeat rate came within a few points of the people's own count. The v0.1 rules
were far off on both.

What is still hard:

- **related versus same.** People call a finding "related" when it is the same
  weakness at another place, or a narrower claim. The matcher picks the right
  related label first only about half the time. This band is the judge's job.
- **One run of one project.** The weights are fitted on one project. Refit when pairs
  from another project exist; check with `matcher fit`, which prints the
  comparison table every time.
- **Labels without text.** Maintainers' CSVs hold a title and a decision.
  `labels import --join-run` copies files, sections and description from the
  finding the label was made for; without that the fingerprint has little to
  work with.

## Using it

```bash
touchstone score --fixture fixture.json runs/LATER --matcher matcher.json --index index.json [--auto-confidence 0.7] \
    [--judge-cmd "python3 examples/judge_example.py" --judge-model MODEL]
touchstone compare --fixture fixture.json --baseline ... --candidate ... --matcher matcher.json --index index.json
```

Without `--matcher`, the v0.1 rules decide.
