#!/usr/bin/env python3
"""Drive one real engagement against the local vulnerable lab and measure the evidence program.

Everything runs for real and nothing leaves loopback: the guarded same-origin discovery runner,
the attack graph, the adaptive planner, the deterministic policy gate, tool selection, the
scope-enforcing HTTP broker, the evidence vault, the independent oracles, the artifact
catalogue, the coverage ledger, the reproduction generator, the regression engine and the
reporting engine. The lab is started by this script on an ephemeral loopback port and is the
only host contacted.

    python scripts/run_lab_engagement.py
    python scripts/run_lab_engagement.py --out-dir .local/lab-engagement --json-out .local/lab-engagement/record.json
    python scripts/run_lab_engagement.py --require-all-claims

What it measures is in ``core/benchmark/lab_engagement.py``: four claims about the subsystems
Roadmap 3 added, each able to come back false. The exit status is 0 whenever the run completed;
``--require-all-claims`` makes an unestablished claim a non-zero exit, so a CI job can tell a
run that measured something from a run that proved nothing.

The run writes the rendered reports and the exported reproduction package under ``--out-dir``.
That is engagement evidence: keep it under ``.local/`` and out of Git.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.benchmark.discovery import browser_execution_driver  # noqa: E402
from core.benchmark.lab_engagement import format_report, run_lab_engagement  # noqa: E402
from core.benchmark.scenarios import ALLOWED_TEST_CLASSES  # noqa: E402
from core.benchmark.vulnerable_lab import PatchableVulnerableLabHandler  # noqa: E402
from core.planner import PlannerBudget  # noqa: E402
from tests.lab import LabEngagement  # noqa: E402

DEFAULT_OUT = ".local/lab-engagement"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out-dir", default=DEFAULT_OUT,
                        help="where the rendered reports and the exported package are written "
                             f"(default {DEFAULT_OUT}; keep it under .local/)")
    parser.add_argument("--json-out", help="write the full measurement record as JSON here")
    parser.add_argument("--max-cycles", type=int, default=6)
    parser.add_argument("--browser", action="store_true",
                        help="observe DOM execution with a real headless Chromium, so the "
                             "reflection class can reach a confirmed finding")
    parser.add_argument("--require-all-claims", action="store_true",
                        help="exit non-zero unless every claim was established by this run")
    args = parser.parse_args()

    # The patchable handler, because claim 4 needs a target that can be remediated between two
    # retests without the engagement's scope or the finding's asset changing.
    lab = LabEngagement(PatchableVulnerableLabHandler,
                        allowed_classes=list(ALLOWED_TEST_CLASSES)).open()
    PatchableVulnerableLabHandler.patched = frozenset()
    driver = None
    try:
        if args.browser:
            driver = browser_execution_driver(lab.server.origin)
            if driver is None:
                print("no usable headless Chromium could be launched; reflection cannot be "
                      "confirmed in this run.")
        record = run_lab_engagement(
            lab, out_dir=args.out_dir, execution_driver=driver,
            budget=PlannerBudget(max_cycles=max(1, args.max_cycles), max_tasks=200,
                                 select_per_cycle=40))
    finally:
        if driver is not None:
            driver.close()
        PatchableVulnerableLabHandler.patched = frozenset()
        lab.close()

    print(format_report(record))
    if args.json_out:
        target = Path(args.json_out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(record, indent=2, sort_keys=True, default=str),
                          encoding="utf-8")
        print(f"\nwrote {target}")
    if args.require_all_claims and not record["all_claims_established"]:
        print("\nFAIL: not every claim was established by this run.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
