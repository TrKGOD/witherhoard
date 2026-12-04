#!/usr/bin/env python3
"""Run the vulnerability-discovery benchmark against the local vulnerable lab.

Everything runs for real: the graph, the planner, the deterministic policy gate, tool selection,
the scope-enforcing HTTP broker, the evidence vault and the independent oracles. Every request
reaches a loopback server started by this script and nothing else; no external network is used and
no external target is contacted.

    python scripts/run_discovery_benchmark.py
    python scripts/run_discovery_benchmark.py --browser --require-browser
    python scripts/run_discovery_benchmark.py --json-out .local/discovery-benchmark.json
    python scripts/run_discovery_benchmark.py --compare .local/baseline.json

Without ``--browser`` the xss class can only ever reach INCONCLUSIVE: confirming reflected XSS
needs an observed execution, and no test double stands in for one here. ``--browser`` supplies a
real headless Chromium whose navigation is confined to the lab's own loopback origin and port by
the same allowlist the HTTP broker enforces.

The exit status is 0 whenever the benchmark completed. It is not a pass/fail gate: use
``--fail-on-false-positive`` to make a precision regression break a build. That flag also
fails on an unscored confirmation -- a SUPPORTED verdict on a (class, route) the answer
sheet does not declare is a positive measured against nothing, the same blind spot as a
false positive and just as invisible in the precision number -- and on a real
vulnerability that was REFUTED outright, which is a wrong answer rather than an undecided one.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.benchmark.discovery import (SCORED_CATEGORIES, browser_execution_driver,  # noqa: E402
                                      format_report, run_discovery_benchmark)
from core.benchmark.scenarios import ALLOWED_TEST_CLASSES  # noqa: E402
from core.benchmark.vulnerable_lab import VulnerableLabHandler  # noqa: E402
from core.planner import PlannerBudget  # noqa: E402
from tests.lab import LabEngagement  # noqa: E402


def _compare(current: dict, baseline: dict) -> str:
    """Per-class before/after. A regression in any class is named, not averaged away."""
    previous = {item["category"]: item for item in baseline.get("per_class", [])}
    lines = ["", "Comparison with baseline (baseline -> current):",
             f"{'class':<16}{'precision':>22}{'recall':>18}{'FP':>10}"]
    lines.append("-" * 66)

    def cell(value):
        return "-" if value is None else f"{value:.3f}"

    for item in current.get("per_class", []):
        old = previous.get(item["category"], {})
        direction = ""
        if old:
            for key in ("precision", "recall"):
                new_value, old_value = item.get(key), old.get(key)
                if isinstance(new_value, float) and isinstance(old_value, float):
                    if new_value < old_value - 1e-9:
                        direction = "  REGRESSED"
                    elif new_value > old_value + 1e-9 and not direction:
                        direction = "  improved"
            if item["false_positives"] > old.get("false_positives", 0):
                direction = "  REGRESSED"
        lines.append(
            f"{item['category']:<16}"
            f"{cell(old.get('precision')) + ' -> ' + cell(item['precision']):>22}"
            f"{cell(old.get('recall')) + ' -> ' + cell(item['recall']):>18}"
            f"{str(old.get('false_positives', '-')) + ' -> ' + str(item['false_positives']):>10}"
            + direction)
    return "\n".join(lines)


def gate_failures(report: dict, *, fail_on_false_positive: bool) -> list:
    """Why ``--fail-on-false-positive`` should fail this run, or an empty list.

    A function rather than four lines inside ``main`` so the gate can be tested on a report
    without starting the lab: a gate that cannot be tested is how one ends up passing a run
    that measured nothing.
    """
    if not fail_on_false_positive:
        return []
    failures = []
    if report["overall"]["false_positives"]:
        failures.append("a false positive was reported")
    # Scored as neither a hit nor a false positive, so precision was measured over less than
    # the whole surface. `core.benchmark.discovery` reports these for exactly this reason;
    # leaving the gate blind to them made the printed report the only place they showed.
    if report["unscored_confirmations"]:
        failures.append("a confirmation landed on a (class, route) the answer sheet does not "
                        "declare, so it was measured against nothing")
    # A real vulnerability actively REFUTED is a wrong answer, not an undecided one, and the
    # per-class rows carry it separately for that reason.
    refuted_real = sum(item["refuted_real"] for item in report["per_class"])
    if refuted_real:
        failures.append(f"{refuted_real} real vulnerability(ies) were REFUTED outright")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json-out", help="write the full result as JSON to this path")
    parser.add_argument("--compare", help="a previous --json-out file to compare against")
    # `choices` is load-bearing, not politeness: an unrecognised category produced an all-zero
    # ClassResult, so `--categories path-traversal` (a hyphen for an underscore) printed a
    # clean table, scored nothing, and exited 0 under --fail-on-false-positive. A gate wired
    # to that exit code would have reported green over a run that measured nothing.
    parser.add_argument("--categories", nargs="*", default=list(SCORED_CATEGORIES),
                        choices=list(SCORED_CATEGORIES),
                        help="limit scoring to these hypothesis categories "
                             "(default: all of them)")
    parser.add_argument("--max-cycles", type=int, default=6)
    parser.add_argument("--fail-on-false-positive", action="store_true",
                        help="exit non-zero if any class reported a false positive, if a "
                             "confirmation landed on a (class, route) the ground truth does "
                             "not declare, or if a real vulnerability was refuted outright")
    parser.add_argument("--browser", action="store_true",
                        help="observe DOM execution with a real headless Chromium, so the xss "
                             "class can reach a confirmed finding instead of INCONCLUSIVE")
    parser.add_argument("--require-browser", action="store_true",
                        help="with --browser, exit non-zero if no browser could be launched, so a "
                             "run that silently measured xss without one is never reported green")
    args = parser.parse_args()
    if not args.categories:
        parser.error("--categories needs at least one category; omit the flag to score all of "
                     "them. Scoring nothing and exiting 0 is the one outcome this benchmark must not "
                     "be able to report.")

    lab = LabEngagement(VulnerableLabHandler, allowed_classes=list(ALLOWED_TEST_CLASSES)).open()
    driver = None
    try:
        if args.browser:
            driver = browser_execution_driver(lab.server.origin)
            if driver is None:
                print("no usable headless Chromium could be launched; xss cannot reach SUPPORTED.")
                if args.require_browser:
                    return 2
        elif args.require_browser:
            parser.error("--require-browser has no meaning without --browser")
        report = run_discovery_benchmark(
            lab, categories=tuple(args.categories), execution_driver=driver,
            budget=PlannerBudget(max_cycles=max(1, args.max_cycles), max_tasks=200,
                                 select_per_cycle=40))
    finally:
        if driver is not None:
            driver.close()
        lab.close()

    print(format_report(report))
    if args.compare:
        try:
            baseline = json.loads(Path(args.compare).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"\ncould not read baseline {args.compare}: {exc}")
        else:
            print(_compare(report, baseline))
    if args.json_out:
        target = Path(args.json_out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
        print(f"\nwrote {target}")
    failed = gate_failures(report, fail_on_false_positive=args.fail_on_false_positive)
    if failed:
        print("\nFAIL: " + "; ".join(failed) + ".")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
