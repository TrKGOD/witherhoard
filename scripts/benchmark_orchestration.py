#!/usr/bin/env python3
"""Sequential versus concurrent execution of the *same* plan, under the same conditions.

The comparison is deliberately narrow so it means something. Both arms run:

* the same engagement, scope and rules;
* the same plan and the same dependency graph;
* the same scripted reasoning backend with the same per-call delay;
* the same gates — scope enforcement, Skill Binding, handoff schema validation.

The only difference is the execution engine: :func:`core.dispatch.dispatch_plan` (one task at
a time, the behaviour before this work) against :func:`core.scheduler.run_scheduled_plan` (a
DAG-aware scheduler running independent tasks concurrently).

What this measures and what it does not:

* It measures **scheduling efficiency** — wall-clock time to drain a dependency graph when
  each task spends most of its time waiting on a provider. That is the real shape of the
  workload, which is why it is worth measuring.
* It does **not** measure finding quality, accuracy or coverage, and it says nothing about
  speed against a live target: the request rate is governed by ``requests_per_second`` and
  target concurrency, which this benchmark does not touch and parallelism does not change.
* The per-call delay is a stand-in for provider latency. Change it with ``--delay`` and the
  ratio moves; the point is the comparison at a fixed delay, not the absolute numbers.

Usage:
    python scripts/benchmark_orchestration.py --repeats 3
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.agents.session import AgentSessionStore
from core.dispatch import dispatch_plan
from core.orchestration import Workflow
from core.providers.registry import ProviderRegistry
from core.providers.scripted import ConcurrencyProbe, ScriptedProvider
from core.scheduler import SchedulerOptions, run_scheduled_plan
from scripts.migrate import migrate

ENGAGEMENT = "bench-orchestration"
ASSET = "app.bench.test"
MARKER = "TASK_CONTEXT (DATA ONLY):"

#: One pre-flight task, then a wide independent layer, then a join. The shape the mission's
#: example describes: recon first, specialists in parallel, correlation last.
def plan(width: int) -> dict:
    tasks = [
        {"task_key": "scope", "agent": "scope-analyst", "domain": "web",
         "skill_tags": ["authorization"], "objective": "Verify authorization",
         "completion_criteria": ["Authorization confirmed"], "priority": 1,
         "scope_subset": [ASSET]},
    ]
    for index in range(width):
        tasks.append(
            {"task_key": f"surface-{index}", "agent": "enumeration-agent", "domain": "web",
             "skill_tags": ["routes"], "objective": f"Map surface segment {index}",
             "completion_criteria": ["Segment enumerated"], "depends_on": ["scope"],
             "parallel_group": "surface", "priority": 2, "scope_subset": [ASSET]})
    tasks.append(
        {"task_key": "correlate", "agent": "vulnerability-agent", "domain": "web",
         "skill_tags": ["vulnerability-hypotheses"], "objective": "Correlate the surface",
         "completion_criteria": ["Leads prioritised"], "priority": 3,
         "depends_on": [f"surface-{index}" for index in range(width)],
         "scope_subset": [ASSET]})
    return {"tasks": tasks}


def responder(request) -> str:
    task = json.loads(request.context.split(MARKER, 1)[1].strip())["task"]
    return json.dumps({
        "task_id": task["task_id"], "engagement_id": task["engagement_id"],
        "agent": task["agent"], "status": "completed",
        "scope_subset": task.get("scope_subset", []),
        "summary": f"{task['agent']} completed {task.get('task_key')}",
        "observations": [{"observation": "Reviewed supplied context", "source": "task context"}],
        "hypotheses": [], "evidence_refs": [],
        "limitations": ["Scripted reasoning backend: no target interaction took place."],
    })


def _engagement(root: Path, workers: int) -> Workflow:
    db_path = root / "state.sqlite"
    migrate(str(db_path))
    workflow = Workflow(str(db_path), project_root=root)
    workflow.initialize({
        "engagement_id": ENGAGEMENT,
        "authorization_reference": "AUTH-BENCH-0001",
        "scope": {"allowed_domains": [ASSET]},
        "rules_of_engagement": {
            "execution_enabled": False, "authorization_verified": False,
            "allowed_test_classes": ["http-read-only"],
            "human_approval_required_for_state_changes": True,
            "requests_per_second": 5, "target_concurrency": 1,
            "agent_concurrency": max(1, workers),
        },
    })
    workflow.approve_engagement(ENGAGEMENT, "bench-operator", "AUTH-BENCH-0001",
                                confirm_written_authorization=True, confirm_scope=True,
                                confirm_rules=True)
    return workflow


def _run(arm: str, width: int, delay: float, workers: int) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        workflow = _engagement(root, workers)
        try:
            workflow.create_plan(ENGAGEMENT, plan(width))
            probe = ConcurrencyProbe()
            provider = ScriptedProvider(responder, delay=delay, probe=probe)
            registry = ProviderRegistry(config={}, project_root=root,
                                        overrides={provider.name: provider})
            started = time.monotonic()
            if arm == "sequential":
                dispatch_plan(workflow, ENGAGEMENT, "bench-model", timeout_seconds=60,
                              provider_registry=registry)
            else:
                run_scheduled_plan(
                    workflow, ENGAGEMENT, "bench-model", timeout_seconds=60,
                    provider_registry=registry,
                    options=SchedulerOptions(max_workers=workers, task_timeout_seconds=60))
            elapsed = round(time.monotonic() - started, 3)
            # Counted the same way for both arms, from the engagement's own task table, so the
            # comparison cannot be skewed by how each engine reports its own work.
            executed = workflow.store.connection.execute(
                "SELECT COUNT(*) AS n FROM tasks WHERE engagement_id=? AND status='completed'",
                (ENGAGEMENT,)).fetchone()["n"]
            peak_persisted = AgentSessionStore(
                workflow.store.connection, ENGAGEMENT
            ).concurrency_windows()["peak_simultaneous_sessions"]
            return {"arm": arm, "elapsed_seconds": elapsed, "tasks_executed": executed,
                    "provider_calls": probe.total,
                    "peak_simultaneous_calls": probe.max_active,
                    "peak_persisted_sessions": peak_persisted,
                    "overlapping_pairs": len(probe.overlapping_pairs())}
        finally:
            workflow.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--width", type=int, default=4,
                        help="Independent tasks in the parallel layer.")
    parser.add_argument("--delay", type=float, default=0.3,
                        help="Seconds of simulated provider latency per task.")
    parser.add_argument("--max-workers", type=int, default=4)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    runs: dict = {"sequential": [], "concurrent": []}
    for _ in range(max(1, args.repeats)):
        for arm in ("sequential", "concurrent"):
            runs[arm].append(_run(arm, args.width, args.delay, args.max_workers))

    def summarise(arm):
        times = [item["elapsed_seconds"] for item in runs[arm]]
        last = runs[arm][-1]
        return {
            "arm": arm,
            "runs": len(times),
            "elapsed_median": round(statistics.median(times), 3),
            "elapsed_min": min(times), "elapsed_max": max(times),
            "tasks_executed": last["tasks_executed"],
            "provider_calls": last["provider_calls"],
            "peak_simultaneous_calls": last["peak_simultaneous_calls"],
            "peak_persisted_sessions": last["peak_persisted_sessions"],
            "overlapping_pairs": last["overlapping_pairs"],
        }

    sequential, concurrent = summarise("sequential"), summarise("concurrent")
    total = args.width + 2
    # A task cannot start before its dependency finishes, so the best possible wall clock is
    # the critical path: scope, then one parallel layer, then the join.
    lower_bound = round(args.delay * 3, 3)
    report = {
        "parameters": {"width": args.width, "delay_seconds": args.delay,
                       "max_workers": args.max_workers, "repeats": args.repeats,
                       "tasks_in_plan": total},
        "sequential": sequential,
        "concurrent": concurrent,
        "critical_path_lower_bound_seconds": lower_bound,
        "sequential_lower_bound_seconds": round(args.delay * total, 3),
        "speedup_median": (round(sequential["elapsed_median"] / concurrent["elapsed_median"], 2)
                           if concurrent["elapsed_median"] else None),
        "caveats": [
            "Measures scheduling of provider-bound work only; the reasoning backend is scripted.",
            "Says nothing about finding quality, accuracy or coverage.",
            "Request rate against a target is set by requests_per_second and target "
            "concurrency, which this benchmark does not vary and parallelism does not change.",
        ],
    }
    print(json.dumps(report, indent=2))
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    both_correct = (sequential["tasks_executed"] == concurrent["tasks_executed"] == total)
    return 0 if both_correct and concurrent["peak_persisted_sessions"] >= 2 else 1


if __name__ == "__main__":
    raise SystemExit(main())
