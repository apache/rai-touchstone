# How the evaluation systems work

There are two harnesses with one statistics core:

- **trashpanda bench** grades language models (trashpanda checkpoints and public
  baselines) on held-out data and fixed tasks. It lives in the trashpanda repo
  (`trashpanda bench`, see its `docs/bench.md`).
- **Touchstone** grades agent pipelines (first: the ASVS audit agents in
  Governor) against people's decisions about their findings. It lives here.

Both report every number with a 95% interval and compare two configurations
pairwise against a measured noise floor. `touchstone/stats.py` is the same file
as `trashpanda/bench/stats.py`.

```mermaid
flowchart LR
    subgraph TP["trashpanda (models)"]
        data[(prepared dataset<br/>+ provenance)] --> train[trashpanda train]
        train --> ckpt[(checkpoints)]
        ckpt --> bench[trashpanda bench]
        hf[(public models<br/>hf:NAME@rev)] --> bench
        tasks[(tasks: held-out bpb, code pairs,<br/>BLiMP, cloze MC, LAMBADA, probes)] --> bench
        bench --> bres[(result.json + items/*.jsonl)]
        bres --> bcmp[bench compare / noise / table]
    end
    subgraph TS["Touchstone (agents)"]
        runs[(pipeline runs:<br/>findings + run facts)] --> match[fingerprint + matcher<br/>+ optional judge]
        labels[(people's labels)] --> match
        match --> metrics[metrics with intervals]
        metrics --> tres[(touchstone.result/1)]
        tres --> gate[compare: regression gate]
    end
    stats{{stats.py<br/>Wilson, clustered SE, cluster bootstrap,<br/>paired difference, noise floor, SNR, PPI}}
    stats -.-> bench
    stats -.-> bcmp
    stats -.-> metrics
    stats -.-> gate
```

## 1. trashpanda bench (models)

```mermaid
flowchart TB
    subgraph Bob["Bob (2× GPU, in screen)"]
        run["tp-run.sh --train-seed N --bench"] --> prep[prepare: tokenizer + data mix<br/>provenance per source]
        prep --> train[train: checkpoints, KEEP_LAST=5]
        train --> autob[bench on the final checkpoint]
        tpb["tp-bench.sh<br/>(refuses if GPUs busy)"] --> many[bench every run in /data/runs<br/>+ gpt2, pythia-70m/160m, SmolLM2-135M]
    end
    autob --> R[(/data/runs/NAME/bench)]
    many --> B[(/data/bench/MODEL)]
    subgraph Scoring["trashpanda bench run"]
        load[load: checkpoint, run folder or hf:NAME@rev] --> score[one scorer for all models:<br/>log-likelihood of continuations]
        score --> bpb[held-out bits per byte, per source<br/>sources the model trained on are left out]
        score --> pairs[minimal pairs: code bugs, BLiMP<br/>acc + margin]
        score --> mc[cloze multiple choice<br/>bpb_correct, acc, acc_norm, margin]
        score --> gen[probes: greedy completions]
    end
    R --> table
    B --> table[bench table: side by side]
    B --> cmp[bench compare A B: paired by item id<br/>B − A with CI; verdict vs noise floor]
    seeds[(same recipe, seeds 1..3)] --> noise[bench noise: spread across seeds<br/>+ SNR across models]
    noise --> cmp
```

What a number means: an interval covers sampling of items. Training randomness
is measured separately by retraining with other seeds (`--train-seed`), and
`bench compare --noise` calls any difference smaller than that spread "within
noise". Continuous metrics (bits per byte, margins) are preferred at small
scale because they rank models more reliably than accuracy (Heineman et al.
2025; Magnusson et al. 2025).

## 2. Touchstone offline (on a laptop)

```mermaid
flowchart TB
    csv[(maintainers' CSV<br/>finding, disposition, notes)] --> imp["labels import --map<br/>--join-run EARLIER_RUN"]
    rep1[(earlier report folder)] --> ad1[adapt asvs] --> run1[(run folder<br/>items.jsonl + run.json)]
    run1 --> imp
    imp --> fx[(fixture: fixture.json + labels.jsonl<br/>valid / dismissed / separate)]
    src[(audited source at the commit)] --> idx[index build] --> index[(index.json)]
    pairs[(hand-made pairs CSV<br/>later finding → earlier finding,<br/>same / related / new)] --> fit[matcher fit<br/>5-fold CV vs title, tf-idf, rules]
    run1 --> fit
    rep2[(later report folders)] --> ad2[adapt asvs] --> run2[(run folders)]
    run2 --> fit
    index --> fit
    fit --> mjson[(matcher.json<br/>weights only)]
    fx --> score[score / compare]
    run2 --> score
    mjson --> score
    index --> score
    judge[[judge: any command,<br/>JSON in and out]] -.->|unsure matches only| score
    score --> res[(result.json:<br/>recall, repeat, precision,<br/>stability, pass^k, capture–recapture)]
    score --> q[(review queue:<br/>unmatched + related)]
    res --> gate{compare: pass / needs sign-off}
```

Run folders are the only pipeline-specific input. `touchstone adapt asvs`
writes them from the published report (`metadata.yml`, `consolidated.md`,
`_run_metrics.md`). The config hash (models, level, guidance inputs) groups
runs into arms.

## 3. Touchstone inside Governor

The same code runs as a Governor agent, `asvs_touchstone_score`, called by the ASVS
orchestrator as its last step. `tools/build_governor_agent.py` embeds
Touchstone's modules in the agent file, so it needs nothing installed and its
numbers equal `touchstone score`'s (a test checks this). It writes only its
own data store namespace and one labelled verdict entry in memory; its
verdict also goes back in the orchestrator's result, which Governor keeps on
the run record. Details: [governor.md](governor.md).

```mermaid
sequenceDiagram
    autonumber
    participant O as asvs_orchestrate
    participant A as audit sections
    participant C as compare + patches
    participant T as asvs_touchstone_score
    participant DS as data store
    participant MEM as memory
    participant J as judge (llmao, not an audit model)
    participant R as run record (Run page)

    O->>MEM: guidance: digest + "already decided" (held-out left out)
    O->>A: audit every section
    A-->>O: successes, failures
    O->>O: run_health (broken if > 25% of sections failed)
    O->>C: findings, "memory": not broken
    C->>MEM: asvs:finding:{repo} (skipped when broken)
    O->>O: metadata.yml, _run_metrics.md
    O->>T: repo, sha, reports_ns, metadata.yml, run_health, memory_on
    T->>MEM: read Triage decisions (asvs:finding:{repo}, read-only)
    T->>DS: read consolidated_findings, the scan's source (files:{repo})
    T-->>J: unsure matches, top-5 candidates each
    J-->>T: same / related / none
    T->>DS: write touchstone_runs:{repo} (run, index, canaries)
    T->>MEM: touchstone:verdict:{owner/repo} (numbers only)
    T-->>O: summary, verdict, report
    O-->>R: result.run_health, result.touchstone
```

```mermaid
flowchart LR
    subgraph ASVS["memory: read by ASVS agents"]
        a1["asvs:finding:{repo}<br/>dispositions, decision.holdout"]
        a2["guidance:{repo}, digest"]
    end
    subgraph TSO["Touchstone only"]
        t2["touchstone_runs:{repo}<br/>(data store)"]
        t3["touchstone:verdict:{owner/repo}<br/>(memory; hidden from Review and searches)"]
    end
    R["run record<br/>result.touchstone"]
    A[ASVS agents] --> a1
    a1 -->|decided, not held out| A
    a2 --> A
    a1 -->|"decided before the scan: the answer key (read-only)"| T[asvs_touchstone_score]
    T --> t2
    T --> t3
    t3 --> P["people: search, Browse"]
    T --> R
    R --> UI["Run page card, run-list chip,<br/>Triage note"]
```

Isolation is the point: Touchstone's labels and grades must not reach the
audit, or the audit would be graded on answers it was shown. Dismissed
decisions do reach the audit on purpose: the orchestrator lists them as
"already decided" and the digest summarizes them (valid ones are never passed
in). So with memory on, a lower repeat rate of dismissed findings mixes "the
scanner improved" with "the scanner obeyed the list". Held-out decisions
(ticked in Triage) are left out of both, and Touchstone reports them
separately: shown minus held-out is how far the guidance generalizes.

## 4. Matching findings across runs

Grading depends on deciding which earlier finding a new finding is. See
[matching.md](matching.md) for the fingerprint, the models and the results.

```mermaid
flowchart LR
    f[finding:<br/>title, description,<br/>files, ASVS, CWE] --> fp
    idx[(source index:<br/>classes, methods,<br/>config keys, files)] --> fp[fingerprint]
    fp --> where[WHERE: files, locus,<br/>code anchors, component]
    fp --> what[WHAT: ASVS ids + sections,<br/>weakness families, claim kind, CWE]
    fp --> text[TEXT: tf-idf tokens, title]
    where --> cmpf[Comparer: 12 similarity features<br/>per candidate]
    what --> cmpf
    text --> cmpf
    cmpf --> rank[RankModel:<br/>conditional logit over candidates]
    rank --> dec[DecisionModel:<br/>same / related / new + confidence]
    dec -->|confidence ≥ threshold| auto[decided]
    dec -->|below| jd[judge or review queue]
```

## 5. Where the pieces live

| Piece | Repo / place | Entry point |
|---|---|---|
| Model scoring | trashpanda | `python -m trashpanda bench run/compare/noise/table/tasks` |
| Training seed override | trashpanda | `--config '{"seed": N}'`, `tp-run.sh --train-seed N` |
| Workstation scripts | trashpanda `scripts/` | `tp-run.sh`, `tp-bench.sh`, `tp-fans.py` |
| Agent grading | touchstone | `touchstone labels/adapt/index/matcher/score/compare/calibrate/health` |
| Governor agent | touchstone `governor/` → Governor | `asvs_touchstone_score` (generated), hook in `asvs_orchestrate` |
| Answer key in Governor | Triage decisions in memory | nothing to load; `touchstone governor bundle` only for an offline key |
