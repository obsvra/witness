"""CLI entrypoint for the Witness cross-model eval harness (`python3 -m evals`)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from evals.agy_client import check_sweep_quota_guard
from evals.corpus import get_cases
from evals.runner import (
    eval_convergence,
    eval_critique,
    eval_synthesis,
    export_gemini_batch_jsonl,
    make_timestamped_report,
    render_markdown_report,
    save_report_json,
    score_gemini_batch_jsonl,
)


def _cmd_list(args: argparse.Namespace) -> int:
    cases = get_cases(tiers=args.tier, case_ids=args.cases)
    print(f"{'CASE ID':<28} {'TIER':<14} {'REF SPEC':<9} {'TRAPS':<6} {'ORACLE':<7} TAGS")
    print("-" * 82)
    for c in cases:
        print(
            f"{c.case_id:<28} {c.tier:<14} {'yes' if c.reference_spec else 'no':<9} "
            f"{len(c.traps):<6} {'yes' if c.oracle else 'no':<7} {', '.join(c.tags)}"
        )
    print(f"\nTotal: {len(cases)} case(s), {sum(len(c.traps) for c in cases)} planted trap(s).")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    cases = get_cases(tiers=args.tier, case_ids=args.cases)
    if not cases:
        print("No matching eval cases.", file=sys.stderr)
        return 1

    models: list[str] = args.model
    critique_models: list[str] = args.critique_model or models

    if args.runner == "agy":
        all_models = list(dict.fromkeys(models + critique_models))
        try:
            warnings = check_sweep_quota_guard(
                all_models,
                len(cases),
                allow_frontier_sweep=args.allow_frontier_sweep,
            )
        except ValueError as exc:
            print(f"Quota guard blocked run: {exc}", file=sys.stderr)
            return 2
        for w in warnings:
            print(f"Note: {w}", file=sys.stderr)

    synth_summaries = []
    crit_summaries = []
    conv_summaries = []

    if args.suite in ("synthesis", "all"):
        for m in models:
            synth_summaries.append(eval_synthesis(cases, model=m, runner=args.runner, two_step=args.two_step))

    if args.suite in ("critique", "all"):
        for cm in critique_models:
            crit_summaries.append(
                eval_critique(cases, model=cm, runner=args.runner, critique_mode=args.critique_mode)
            )

    if args.suite in ("convergence", "all"):
        for m in models:
            for cm in critique_models:
                conv_summaries.append(
                    eval_convergence(
                        cases,
                        draft_model=m,
                        critique_model=cm,
                        runner=args.runner,
                        critique_mode=args.critique_mode,
                    )
                )

    report = make_timestamped_report(
        synthesis=synth_summaries,
        critique=crit_summaries,
        convergence=conv_summaries,
    )
    print(render_markdown_report(report))

    if args.out:
        save_report_json(report, args.out)
        print(f"Saved JSON report to {args.out}")
    return 0


def _cmd_batch_export(args: argparse.Namespace) -> int:
    cases = get_cases(tiers=args.tier, case_ids=args.cases)
    count = export_gemini_batch_jsonl(cases, args.out, mode=args.mode)
    print(f"Exported {count} Gemini Batch {args.mode} request(s) to {args.out}")
    return 0


def _cmd_batch_score(args: argparse.Namespace) -> int:
    summary = score_gemini_batch_jsonl(args.input, mode=args.mode, model=args.model)
    report = make_timestamped_report(
        synthesis=[summary] if args.mode == "synthesis" else [],
        critique=[summary] if args.mode == "critique" else [],
    )
    print(render_markdown_report(report))
    if args.out:
        save_report_json(report, args.out)
        print(f"Saved JSON report to {args.out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m evals")
    sub = parser.add_subparsers(dest="command", required=True)

    list_p = sub.add_parser("list", help="List benchmark cases, tiers, and planted ambiguity traps")
    list_p.add_argument("--tier", action="append", default=None)
    list_p.add_argument("--cases", action="append", default=None)

    run_p = sub.add_parser("run", help="Run cross-model benchmarks via metered SDK or headless agy CLI")
    run_p.add_argument("--suite", choices=("synthesis", "critique", "convergence", "all"), default="all")
    run_p.add_argument("--runner", choices=("sdk", "agy"), default="sdk")
    run_p.add_argument("--model", action="append", required=True, help="Draft/target model slug (repeatable)")
    run_p.add_argument("--critique-model", action="append", default=None, help="Critique model slug (repeatable)")
    run_p.add_argument(
        "--critique-mode",
        choices=("concrete", "symbolic", "hybrid"),
        default="concrete",
        help="Stage [2] critique strategy for A/B comparison (default: concrete)",
    )
    run_p.add_argument(
        "--two-step",
        action="store_true",
        help="Use two-step ontology-locked Stage [1] synthesis for A/B comparison",
    )
    run_p.add_argument("--tier", action="append", default=None)
    run_p.add_argument("--cases", action="append", default=None)
    run_p.add_argument("--allow-frontier-sweep", action="store_true", help="Opt in to >5 cases on frontier agy pools")
    run_p.add_argument("--out", type=Path, default=None, help="Optional JSON report output path")

    bexp_p = sub.add_parser("batch-export", help="Export Gemini Batch API JSONL for overnight regression sweeps")
    bexp_p.add_argument("--mode", choices=("synthesis", "critique"), default="synthesis")
    bexp_p.add_argument("--tier", action="append", default=None)
    bexp_p.add_argument("--cases", action="append", default=None)
    bexp_p.add_argument("--out", type=Path, required=True)

    bscore_p = sub.add_parser("batch-score", help="Mechanically score a Gemini Batch API JSONL response file")
    bscore_p.add_argument("--mode", choices=("synthesis", "critique"), default="synthesis")
    bscore_p.add_argument("--input", type=Path, required=True)
    bscore_p.add_argument("--model", default="gemini-3.5-flash-lite")
    bscore_p.add_argument("--out", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.command == "list":
        return _cmd_list(args)
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "batch-export":
        return _cmd_batch_export(args)
    if args.command == "batch-score":
        return _cmd_batch_score(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
