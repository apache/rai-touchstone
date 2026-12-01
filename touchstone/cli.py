"""touchstone: score agent pipeline runs against human labels, with intervals.

    touchstone labels import LABELS.csv --map map.json --out fixture/labels.jsonl
    touchstone score --fixture fixture/fixture.json RUN [RUN ...] --out result.json
    touchstone compare --fixture fixture/fixture.json --baseline R1 R2 --candidate R3 R4 --out result.json
    touchstone calibrate --fixture fixture/fixture.json RUN --pairs pairs.csv --judge-cmd "..." --judge-model M
    touchstone health RUN [RUN ...] [--issues]
    touchstone adapt asvs REPORT [REPORT ...] --out RUNS/
    touchstone adapt table RESULTS.csv|.jsonl|.json --map map.json --out RUNS/ [--config '{"model": "x"}']
    touchstone index build SRC --out index.json          # classes, methods and keys of the audited source
    touchstone matcher fit --labels L --run R --pairs P [--index I] --out matcher.json [--eval eval.json]
    touchstone governor bundle --fixture F [--matcher M] [--index I] --repo R --sha S --out input.json
    touchstone demo OUT     # a synthetic fixture and runs, scored and compared end to end
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shlex
import sys

from . import __version__
from .compare import Gates, compare_arms
from .formats import Fixture, Run, import_label_csv, write_jsonl
from .health import check_log, issue_markdown, load_classes
from .match import CommandJudge, calibrate, match_items, read_pairs_csv
from .metrics import cross_run_metrics, ppi_precision, run_metrics, summarize_runs


def _judge(args) -> CommandJudge | None:
    if not getattr(args, "judge_cmd", None):
        return None
    if not args.judge_model:
        raise SystemExit("--judge-model is required with --judge-cmd (it is recorded with every result)")
    return CommandJudge(shlex.split(args.judge_cmd), model=args.judge_model, prompt_file=args.judge_prompt)


def _matching(args) -> dict:
    """matcher and index options shared by score, compare and calibrate."""
    out = {}
    if getattr(args, "matcher", None):
        from .fingerprint import Matcher
        out["matcher"] = Matcher.load(args.matcher)
        out["auto_confidence"] = args.auto_confidence
    if getattr(args, "index", None):
        from .fingerprint import SourceIndex
        out["index"] = SourceIndex.from_json(json.loads(Path(args.index).read_text(encoding="utf-8")))
    return out


def _runs(paths, classes) -> tuple[list[Run], dict]:
    runs, health = [], {}
    for p in paths:
        run = Run.load(p)
        runs.append(run)
        health[run.id] = check_log(run.log, classes) if run.log is not None else {"healthy": True, "note": "no run.log"}
    return runs, health


def _header(fixture: Fixture, split: str, judge, pairs) -> dict:
    return {"schema": "touchstone.result/1", "touchstone": __version__,
            "created": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "fixture": {"id": fixture.id, "version": fixture.version, "split": split, "labels": len(fixture.labels),
                        "valid": len(fixture.labels_with(fixture.valid)), "dismissed": len(fixture.labels_with(fixture.dismissed))},
            "judge": judge.descriptor if judge else {"kind": "rules only"}, "human_pairs": len(pairs) if pairs else 0}


def score(args) -> dict:
    fixture = Fixture.load(args.fixture).split(args.split)
    classes = load_classes(args.health_classes)
    runs, health = _runs(args.runs, classes)
    judge = _judge(args)
    pairs = read_pairs_csv(args.pairs) if args.pairs else {}
    result = _header(fixture, args.split, judge, pairs)
    matches = {r.id: match_items(r.items, fixture.labels, judge=judge, **_matching(args)) for r in runs}
    healthy = [r for r in runs if health[r.id]["healthy"]]
    per_run = {r.id: run_metrics(r, fixture, matches[r.id]) | {"healthy": health[r.id]["healthy"]} for r in runs}
    result["runs"] = [{"id": r.id, "config_hash": r.config_hash, "version": r.record.get("version"), "health": health[r.id]} for r in runs]
    result["per_run"] = per_run
    summary = {}
    for metric in ("precision_vs_triage", "known_valid_recall", "repeat_rate_dismissed", "coverage"):
        s = summarize_runs({r.id: per_run[r.id] for r in healthy}, metric)
        if s:
            summary[metric] = s
    result["summary"] = summary | {"healthy_runs": len(healthy), "unhealthy_runs": [r.id for r in runs if r not in healthy]}
    if len(healthy) >= 2:
        result["cross_run"] = cross_run_metrics(healthy, fixture, matches, judge=judge)
    if pairs:
        valid = {l.id for l in fixture.labels_with(fixture.valid)}
        decided = valid | {l.id for l in fixture.labels_with(fixture.dismissed)}
        all_matches = [m for r in healthy for m in matches[r.id]]
        if judge:
            result["judge"]["calibration"] = calibrate(all_matches, pairs)
        ppi = ppi_precision(all_matches, pairs, valid, decided)
        if ppi:
            result["summary"]["precision_vs_triage_ppi"] = ppi
    result["review_queue"] = {r.id: {"new": per_run[r.id]["new_unlabeled"], "related": per_run[r.id]["related_to_review"]} for r in runs}
    return result


def compare(args) -> dict:
    fixture = Fixture.load(args.fixture).split(args.split)
    classes = load_classes(args.health_classes)
    base, h1 = _runs(args.baseline, classes)
    cand, h2 = _runs(args.candidate, classes)
    health = h1 | h2
    dropped = [r.id for r in base + cand if not health[r.id]["healthy"]]
    base = [r for r in base if health[r.id]["healthy"]]
    cand = [r for r in cand if health[r.id]["healthy"]]
    judge = _judge(args)
    result = _header(fixture, args.split, judge, None)
    matches = {r.id: match_items(r.items, fixture.labels, judge=judge) for r in base + cand}
    stab_a = [p["dice"] for p in cross_run_metrics(base, fixture, matches).get("pairs", [])] if len(base) > 1 else []
    stab_b = [p["dice"] for p in cross_run_metrics(cand, fixture, matches).get("pairs", [])] if len(cand) > 1 else []
    gates = Gates(max_time_increase=args.max_time_increase)
    result["comparison"] = compare_arms(fixture, base, cand, matches, (stab_a, stab_b), gates)
    result["comparison"]["unhealthy_runs_left_out"] = dropped
    result["runs"] = [{"id": r.id, "arm": "baseline" if r in base else "candidate", "health": health[r.id]} for r in base + cand]
    return result


def _print_score(result: dict) -> None:
    s = result["summary"]
    print(f"fixture {result['fixture']['id']} v{result['fixture']['version']} ({result['fixture']['split']}): "
          f"{result['fixture']['valid']} valid, {result['fixture']['dismissed']} dismissed labels; judge: {result['judge'].get('model', result['judge']['kind'])}")
    print(f"runs: {s['healthy_runs']} healthy" + (f", left out: {', '.join(s['unhealthy_runs'])}" if s["unhealthy_runs"] else ""))
    print()
    print("| metric | value (95% CI) | n |")
    print("|---|---|---|")
    for name, row in s.items():
        if isinstance(row, dict) and "value" in row:
            ci = f" ({row['ci'][0]:.0%}–{row['ci'][1]:.0%})" if row.get("ci") else ""
            n = f"{row.get('n')} runs" if len(row.get("per_run", [])) > 1 else f"n = {row.get('n')} (one run)"
            print(f"| {name} | {row['value']:.0%}{ci} | {n} |")
    cross = result.get("cross_run", {})
    for name in ("stability", "severity_agreement", "high_severity_agreement", "valid_found_in_all", "valid_found_in_any"):
        row = cross.get(name)
        if row:
            ci = f" ({row['ci'][0]:.0%}–{row['ci'][1]:.0%})" if row.get("ci") else ""
            extra = f"range {row['min']:.0%}–{row['max']:.0%}, {row['pairs']} pairs" if "pairs" in row else f"k = {row.get('k')}"
            print(f"| {name} | {row['value']:.0%}{ci} | {extra} |")
    if "estimated_total_issues" in cross:
        e = cross["estimated_total_issues"]
        print(f"| estimated_total_issues (floor) | {e['value']:.0f} (≥ {e['ci'][0]:.0f}) | seen {e['seen']} |")
    new = sum(len(v["new"]) for v in result["review_queue"].values())
    related = sum(len(v["related"]) for v in result["review_queue"].values())
    print(f"\nreview queue in result.json: {new} findings match no label, {related} are only related to one")


def _print_compare(result: dict) -> None:
    c = result["comparison"]
    print(f"verdict: {c['verdict'].upper()}" + (f" (failed: {', '.join(c['failed_gates'])})" if c["failed_gates"] else ""))
    for key in ("note", "warning"):
        if c.get(key):
            print(f"{key}: {c[key]}")
    print("\n| gate | baseline | candidate | difference (95% CI) | verdict | gate |\n|---|---|---|---|---|---|")
    for name, g in c["gates"].items():
        if name == "wall_time":
            print(f"| wall_time | {g['baseline_minutes']:.0f} min | {g['candidate_minutes']:.0f} min | ×{g['ratio']:.2f} (limit ×{g['limit']:.2f}) | {g['verdict']} | {g['gate']} |")
            continue
        ci = f" ({g['ci'][0]:+.0%} to {g['ci'][1]:+.0%})" if g.get("ci") else ""
        print(f"| {name} | {g['baseline']:.0%} | {g['candidate']:.0%} | {g['difference']:+.0%}{ci} | {g['verdict']} | {g['gate']} |")
        if g.get("power_note"):
            print(f"|  | | | {g['power_note']} | | |")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="touchstone", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    labels = sub.add_parser("labels", help="import maintainers' labels")
    labels_sub = labels.add_subparsers(dest="labels_command", required=True)
    imp = labels_sub.add_parser("import", help="CSV in any layout -> labels.jsonl")
    imp.add_argument("csv", type=Path)
    imp.add_argument("--map", type=Path, required=True, help='JSON: {"id": "Finding", "disposition": "Verdict", ...}')
    imp.add_argument("--out", type=Path, required=True)
    imp.add_argument("--heldout", type=float, default=0.0, help="share of labels to hold out from the pipeline's memory")
    imp.add_argument("--seed", type=int, default=0)
    imp.add_argument("--join-run", type=Path, help="run folder the labels were made for: fills files, requirements and "
                     "description from each finding with the same id (needed by the fingerprint matcher)")

    def common(p):
        p.add_argument("--fixture", type=Path, required=True)
        p.add_argument("--split", choices=("all", "heldout"), default="all", help="heldout: only labels the pipeline never saw")
        p.add_argument("--judge-cmd", help="program that judges unmatched items (JSON on stdin and stdout)")
        p.add_argument("--judge-model", help="model the judge uses (recorded; must not be one the pipeline uses)")
        p.add_argument("--judge-prompt", help="prompt file the judge uses (its hash is recorded)")
        p.add_argument("--health-classes", type=Path, help="JSON table of error classes (default: the ASVS table)")
        p.add_argument("--matcher", type=Path, help="fitted matcher JSON (touchstone matcher fit); default: rules")
        p.add_argument("--index", type=Path, help="source index JSON (touchstone index build) for code anchors")
        p.add_argument("--auto-confidence", type=float, default=0.7,
                       help="matcher decisions below this go to the judge (default 0.7)")
        p.add_argument("--out", type=Path)
        p.add_argument("--json", action="store_true", help="print result.json instead of the summary")

    s = sub.add_parser("score", help="metrics for runs of one configuration")
    common(s)
    s.add_argument("runs", type=Path, nargs="+")
    s.add_argument("--pairs", type=Path, help="hand-made pairs CSV (item,target,relation): judge calibration and PPI precision")

    c = sub.add_parser("compare", help="regression gate: candidate runs vs baseline runs")
    common(c)
    c.add_argument("--baseline", type=Path, nargs="+", required=True)
    c.add_argument("--candidate", type=Path, nargs="+", required=True)
    c.add_argument("--max-time-increase", type=float, default=0.20)

    cal = sub.add_parser("calibrate", help="judge agreement with hand-made pairs")
    common(cal)
    cal.add_argument("runs", type=Path, nargs="+")
    cal.add_argument("--pairs", type=Path, required=True)

    h = sub.add_parser("health", help="error classes found in run logs")
    h.add_argument("runs", type=Path, nargs="+")
    h.add_argument("--health-classes", type=Path)
    h.add_argument("--issues", action="store_true", help="print one issue body per recurring error class")

    ad = sub.add_parser("adapt", help="convert a pipeline's report folder into a Touchstone run folder")
    ad.add_argument("pipeline", choices=("asvs", "table"),
                    help="asvs: ASVS report folders; table: any pipeline's results as CSV, JSON Lines or JSON")
    ad.add_argument("reports", type=Path, nargs="+",
                    help="asvs: report folders (metadata.yml, consolidated.md); table: result files, one run each")
    ad.add_argument("--map", type=Path, help="table: JSON field map, Touchstone field -> the results' column")
    ad.add_argument("--config", help="table: the run's configuration as JSON (model, prompt version...); "
                    "runs with the same configuration are grouped as repeats")
    ad.add_argument("--out", type=Path, required=True, help="parent folder: one run folder per report is written inside")
    ad.add_argument("--log", type=Path, help="the pipeline's log for a single report, copied as run.log for health checks")
    ad.add_argument("--version", help="the agents' commit that produced the run (not in the report yet)")

    ix = sub.add_parser("index", help="index the audited source so findings can be anchored to code")
    ix_sub = ix.add_subparsers(dest="index_command", required=True)
    ixb = ix_sub.add_parser("build", help="SRC checkout -> index.json (classes, methods, config keys, file names)")
    ixb.add_argument("src", type=Path)
    ixb.add_argument("--out", type=Path, required=True)

    mt = sub.add_parser("matcher", help="fit and evaluate the fingerprint matcher from hand-made pairs")
    mt_sub = mt.add_subparsers(dest="matcher_command", required=True)
    mf = mt_sub.add_parser("fit", help="cross-validate against title, tf-idf and rules, then fit on all pairs")
    mf.add_argument("--labels", type=Path, required=True, help="labels.jsonl, or a run folder, of the earlier run")
    mf.add_argument("--run", type=Path, required=True, help="run folder whose findings were paired by hand")
    mf.add_argument("--pairs", type=Path, required=True, help="CSV with the later finding, its earlier finding and the relation")
    mf.add_argument("--item-col", default="finding")
    mf.add_argument("--target-col", default="earlier_finding")
    mf.add_argument("--relation-col", default="match")
    mf.add_argument("--index", type=Path)
    mf.add_argument("--folds", type=int, default=5)
    mf.add_argument("--out", type=Path, required=True, help="matcher.json")
    mf.add_argument("--eval", type=Path, help="write the cross-validation report here (aggregates only)")

    gv = sub.add_parser("governor", help="inputs for the asvs_touchstone_score agent in Governor")
    gv_sub = gv.add_subparsers(dest="governor_command", required=True)
    gb = gv_sub.add_parser("bundle", help="labels, matcher and index as one load_labels input for the agent")
    gb.add_argument("--fixture", type=Path, required=True)
    gb.add_argument("--matcher", type=Path)
    gb.add_argument("--index", type=Path)
    gb.add_argument("--repo", required=True, help="owner/repo as the orchestrator names it")
    gb.add_argument("--sha", required=True, help="the labelled commit, or 'any' for labels used at every commit")
    gb.add_argument("--out", type=Path, required=True)

    d = sub.add_parser("demo", help="build a synthetic fixture and runs, then score and compare them")
    d.add_argument("out", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "labels":
        mapping = json.loads(args.map.read_text(encoding="utf-8"))
        labels = import_label_csv(args.csv, mapping, heldout_fraction=args.heldout, seed=args.seed)
        if args.join_run:
            from .formats import join_run
            print(f"joined {join_run(labels, Run.load(args.join_run).items)} of {len(labels)} labels to {args.join_run.name}")
        args.out.parent.mkdir(parents=True, exist_ok=True)
        write_jsonl(args.out, [l.to_dict() for l in labels])
        counts: dict[str, int] = {}
        for l in labels:
            counts[l.disposition] = counts.get(l.disposition, 0) + 1
        print(f"wrote {len(labels)} labels to {args.out}: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
        if counts.get("undecided"):
            print("note: some dispositions were not recognized and are 'undecided'; check the CSV values or extend the aliases")
        return 0
    if args.command == "health":
        classes = load_classes(args.health_classes)
        totals: dict[str, int] = {}
        examples: dict[str, list[str]] = {}
        for p in args.runs:
            run = Run.load(p)
            if run.log is None:
                print(f"{run.id}: no run.log")
                continue
            report = check_log(run.log, classes)
            state = "healthy" if report["healthy"] else "UNHEALTHY (" + ", ".join(report["over_threshold"]) + ")"
            print(f"{run.id}: {state}  " + ", ".join(f"{k} {v}" for k, v in report["counts"].items() if v))
            for k, v in report["counts"].items():
                totals[k] = totals.get(k, 0) + v
                examples.setdefault(k, []).extend(report["examples"].get(k, []))
        if args.issues:
            for name, count in totals.items():
                if count:
                    print("\n---\n" + issue_markdown(name, count, len(args.runs), examples[name], classes[name]))
        return 0
    if args.command == "demo":
        return demo(args.out)
    if args.command == "index":
        from .fingerprint import SourceIndex
        index = SourceIndex.build(args.src)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(index.to_json()) + "\n", encoding="utf-8")
        print(f"indexed {args.src}: {index.summary()}")
        return 0
    if args.command == "matcher":
        return matcher_fit(args)
    if args.command == "governor":
        fixture_data = json.loads(args.fixture.read_text(encoding="utf-8"))
        fixture = Fixture.load(args.fixture)
        payload = {"action": "load_labels", "repo": args.repo, "sha": args.sha,
                   "fixture": {k: v for k, v in fixture_data.items() if k != "labels"},
                   "labels": [l.to_dict() for l in fixture.labels]}
        if args.matcher:
            payload["matcher"] = json.loads(args.matcher.read_text(encoding="utf-8"))
        if args.index:
            payload["index"] = json.loads(args.index.read_text(encoding="utf-8"))
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps({"inputText": json.dumps(payload)}) + "\n", encoding="utf-8")
        print(f"wrote {args.out}: {len(fixture.labels)} labels" + (", matcher" if args.matcher else "")
              + (", index" if args.index else "") + f" for touchstone_labels:{args.repo}" + ("" if args.sha == "any" else f"@{args.sha}")
              + "\nprivate: it holds the labels; keep it off public repos and delete it after loading")
        return 0
    if args.command == "adapt" and args.pipeline == "table":
        from .adapters.table import convert as convert_table

        if not args.map:
            raise SystemExit("adapt table needs --map (see examples/generic/map.json)")
        field_map = json.loads(args.map.read_text(encoding="utf-8"))
        config = json.loads(args.config) if args.config else None
        for results in args.reports:
            record = convert_table(results, args.out / results.stem, field_map, config=config)
            print(f"{record['run_id']}: {record['parsed_findings']} items, config {record['config_hash']}")
        return 0
    if args.command == "adapt":
        from .adapters.asvs import convert

        if args.log and len(args.reports) > 1:
            raise SystemExit("--log goes with a single report")
        for report in args.reports:
            record = convert(report, args.out / report.name, log=args.log, version=args.version)
            print(f"{record['run_id']}: {record['parsed_findings']} findings (report says {record['findings_total']}), "
                  f"config {record['config_hash']}, fixture {record['fixture']}")
            if record["findings_total"] is not None and record["parsed_findings"] != record["findings_total"]:
                print("  warning: parsed count differs from the report's total; check consolidated.md's format")
        return 0
    if args.command == "calibrate":
        fixture = Fixture.load(args.fixture).split(args.split)
        judge = _judge(args)
        if judge is None:
            raise SystemExit("calibrate needs --judge-cmd and --judge-model")
        pairs = read_pairs_csv(args.pairs)
        opts = _matching(args)
        auto = opts.get("auto_confidence", 0.7)
        if "matcher" in opts:
            # Ask the judge about every paired finding, with the matcher's top
            # candidates, so the judge itself is measured (not the matcher).
            opts["auto_confidence"] = 1.01
        items = [i for p in args.runs for i in Run.load(p).items if i.id in pairs]
        matches = [m for m in match_items(items, fixture.labels, judge=judge, **opts) if m.method == "judge"]
        report = {"all_paired": calibrate(matches, pairs), "judge": judge.descriptor}
        if "matcher" in opts:
            # The band the judge would get in a real run: matcher confidence below the cut.
            report["band_below_auto_confidence"] = calibrate([m for m in matches if m.score < auto], pairs)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    result = score(args) if args.command == "score" else compare(args)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2, sort_keys=True, default=list) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True, default=list))
    elif args.command == "score":
        _print_score(result)
    else:
        _print_compare(result)
    return 0 if args.command == "score" or result["comparison"]["verdict"] == "pass" else 2


def _items(path: Path):
    from .formats import Label, read_jsonl
    if path.is_dir():
        return Run.load(path).items
    return [Label.from_dict(d) for d in read_jsonl(path)]


def matcher_fit(args) -> int:
    from .fingerprint import SourceIndex
    from .matcher_eval import evaluate, read_human_pairs

    index = SourceIndex.from_json(json.loads(args.index.read_text(encoding="utf-8"))) if args.index else None
    pairs = read_human_pairs(args.pairs, item=args.item_col, target=args.target_col, relation=args.relation_col)
    report = evaluate(_items(args.labels), _items(args.run), pairs, index=index, folds=args.folds)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report["matcher"], indent=2) + "\n", encoding="utf-8")
    if args.eval:
        args.eval.write_text(json.dumps({k: v for k, v in report.items() if k != "matcher"}, indent=2) + "\n", encoding="utf-8")
    print(f"{len(pairs)} hand-made pairs, {args.folds}-fold cross-validation (fitted on training folds only)\n")
    print(f"{'method':14s} {'same top1':>9s} {'top5':>5s} {'3-way':>6s} {'same P':>7s} {'same R':>7s}")
    for name, m in report["methods"].items():
        sp = "-" if m["same_precision"] is None else f"{m['same_precision']:.0%}"
        print(f"{name:14s} {m['same_top1']:>9.0%} {m['same_top5']:>5.0%} {m['decision']:>6.0%} {sp:>7s} {m['same_recall']:>7.0%}")
    curve = report["methods"]["fingerprint"].get("auto_decide_curve") or []
    if curve:
        print("\nauto-decide band (rest to the judge): " + ", ".join(
            f"{c['coverage']:.0%} at conf>={c['min_confidence']} -> {c['accuracy']:.0%}" for c in curve))
    cov = report["coverage"]
    print(f"\nanchored to code: labels {cov['label_anchors']:.0%}, run {cov['run_anchors']:.0%}; wrote {args.out}")
    return 0


def demo(out: Path) -> int:
    from .synthetic import make

    make(out, runs=3, recall=0.4, repeat=0.45, seed=1, name="baseline")
    make(out, runs=3, recall=0.8, repeat=0.25, seed=1, name="candidate")
    fixture = out / "fixture" / "fixture.json"
    base = sorted(out.glob("baseline-run*"))
    cand = sorted(out.glob("candidate-run*"))
    print("== score: baseline arm (3 runs of one configuration)\n")
    main(["score", "--fixture", str(fixture), *map(str, base), "--out", str(out / "result-baseline.json")])
    print("\n== compare: candidate vs baseline\n")
    code = main(["compare", "--fixture", str(fixture), "--baseline", *map(str, base), "--candidate", *map(str, cand),
                 "--out", str(out / "result-compare.json")])
    print(f"\nresults in {out}")
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
