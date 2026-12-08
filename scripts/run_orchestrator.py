#!/usr/bin/env python3
"""Generate a validated engagement plan with the LLM orchestrator and optionally execute it.

Two execution engines are available:

``--adaptive`` (recommended)
    The adaptive orchestrator: observe, plan, execute, evaluate, repeated. Independent
    specialists in the same dependency layer run concurrently under the engagement's own
    limits, discoveries are shared between them, and agents may propose follow-up work that
    the orchestrator adjudicates. Reports persisted concurrency evidence.

default (sequential)
    The original one-task-at-a-time dispatcher. Unchanged, and still the default, so existing
    runbooks behave exactly as before.

Concurrency here is a *scheduling* property: how many specialists reason at once. It is not
the rate at which requests reach a target. Requests-per-second, target concurrency, scope,
Skill Binding and broker policy are enforced separately and are unaffected by ``--max-workers``.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.llm_orchestrator import run_orchestrator
from core.orchestration import Workflow


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=".local/state.sqlite3")
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--claude-bin", default="claude")
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--plan-only", action="store_true")
    parser.add_argument("--plan-out")
    parser.add_argument(
        "--adaptive", action="store_true",
        help="Run the concurrent, adaptive orchestrator instead of the sequential dispatcher.")
    parser.add_argument(
        "--max-workers", type=int, default=None,
        help="Specialists reasoning at once (capped by agent_concurrency in the engagement "
             "rules). Does not change the request rate against the target.")
    parser.add_argument(
        "--max-cycles", type=int, default=4,
        help="Observe/plan/execute/evaluate cycles before the adaptive loop stops.")
    parser.add_argument(
        "--recover", action="store_true",
        help="Reconcile an interrupted engagement before running. Tasks whose request may "
             "already have been dispatched are held for the operator, never retried.")
    args = parser.parse_args()
    if (args.max_workers or args.max_cycles != 4 or args.recover) and not args.adaptive:
        parser.error("--max-workers, --max-cycles and --recover require --adaptive")
    Path(args.db).parent.mkdir(parents=True, exist_ok=True)
    scheduler = None
    if args.adaptive:
        from core.orchestrator.controller import run_adaptive_engagement
        from core.scheduler import SchedulerOptions

        def scheduler(workflow, engagement_id, **kwargs):
            options = SchedulerOptions(
                max_workers=args.max_workers or SchedulerOptions().max_workers,
                task_timeout_seconds=max(args.timeout_seconds, 30),
                recover_interrupted=args.recover)
            return run_adaptive_engagement(
                workflow, engagement_id, max_cycles=args.max_cycles,
                scheduler_options=options, **kwargs)

    with Workflow(args.db) as workflow:
        result = run_orchestrator(
            workflow, args.engagement_id, args.model, args.claude_bin,
            args.timeout_seconds, dispatch=not args.plan_only, scheduler=scheduler,
        )
    if args.plan_out:
        target = Path(args.plan_out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(result["plan"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, json.JSONDecodeError, RuntimeError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        raise SystemExit(2)
