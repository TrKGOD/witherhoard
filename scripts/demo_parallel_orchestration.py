#!/usr/bin/env python3
"""Controlled demonstration: several specialists working one engagement at the same time.

What is real here and what is not, stated plainly:

**Real** — the engagement, its scope and rules; the SQLite state; the plan schema and the
planning contract; Skill Binding; the scheduler, its DAG ordering and its concurrency limits;
the discovery bus and the shared-intelligence context each specialist receives; autonomous
task proposal and its deterministic adjudication; the agent-session records and the
millisecond execution windows this script reports as evidence; the budget ledger; independent
hypothesis adjudication.

**Substituted** — the reasoning step only. Specialists are answered by
:class:`~core.providers.scripted.ScriptedProvider` so the demonstration is repeatable and
costs nothing. No model is called and **no request is made to any target**: the engagement
leaves ``execution_enabled`` false, so the broker stays shut and every task is passive.

That substitution is the point of the provider abstraction: swapping in
``--provider claude-code-cli`` changes which backend reasons and nothing else.

Usage:
    python scripts/demo_parallel_orchestration.py
    python scripts/demo_parallel_orchestration.py --max-workers 4 --evidence-out out.json
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.agents.session import AgentSessionStore
from core.budget import BudgetLedger
from core.intelligence.bus import DiscoveryBus
from core.orchestration import Workflow
from core.orchestrator.controller import run_adaptive_engagement
from core.orchestrator.proposals import ProposalAdjudicator
from core.providers.registry import ProviderRegistry
from core.providers.scripted import ConcurrencyProbe, ScriptedProvider
from core.scheduler import SchedulerOptions
from core.validation_engine.corroboration import HypothesisAdjudicator
from scripts.migrate import migrate

ENGAGEMENT = "demo-parallel"
ASSETS = ("app.demo.test", "api.demo.test")

#: One pre-flight task, four genuinely independent specialists, one consolidation.
PLAN = {
    "plan_rationale": "Verify authorization, map the surface in parallel, then correlate.",
    "limitations": ["Scripted reasoning backend; no target interaction takes place."],
    "tasks": [
        {"task_key": "scope-verification", "agent": "scope-analyst", "domain": "web",
         "skill_tags": ["authorization"], "priority": 1,
         "objective": "Confirm written authorization and the allowlist",
         "completion_criteria": ["Authorization reference confirmed"],
         "justification": "No investigation may begin before scope is verified.",
         "scope_subset": ["app.demo.test"]},
        {"task_key": "web-surface", "agent": "enumeration-agent", "domain": "web",
         "skill_tags": ["routes"], "depends_on": ["scope-verification"],
         "parallel_group": "surface", "priority": 2,
         "objective": "Map HTML routes and forms",
         "completion_criteria": ["Routes enumerated"],
         "scope_subset": ["app.demo.test"]},
        {"task_key": "api-surface", "agent": "enumeration-agent", "domain": "api",
         "skill_tags": ["api-schema"], "depends_on": ["scope-verification"],
         "parallel_group": "surface", "priority": 2,
         "objective": "Map API operations and parameters",
         "completion_criteria": ["API operations enumerated"],
         "scope_subset": ["api.demo.test"]},
        {"task_key": "js-surface", "agent": "enumeration-agent", "domain": "web",
         "skill_tags": ["javascript-analysis"], "depends_on": ["scope-verification"],
         "parallel_group": "surface", "priority": 2,
         "objective": "Extract routes and sinks from JS bundles",
         "completion_criteria": ["JS routes extracted"],
         "scope_subset": ["app.demo.test"]},
        {"task_key": "auth-review", "agent": "vulnerability-agent", "domain": "web",
         "skill_tags": ["authentication"], "depends_on": ["scope-verification"],
         "parallel_group": "surface", "priority": 2,
         "objective": "Review authentication and session handling",
         "completion_criteria": ["Auth observations recorded"],
         "scope_subset": ["app.demo.test"]},
        {"task_key": "correlate", "agent": "vulnerability-agent", "domain": "web",
         "skill_tags": ["vulnerability-hypotheses"], "priority": 3,
         "depends_on": ["web-surface", "api-surface", "js-surface", "auth-review"],
         "objective": "Correlate the enumerated surface into prioritised leads",
         "completion_criteria": ["Leads prioritised"],
         "scope_subset": ["app.demo.test", "api.demo.test"]},
    ],
}

MARKER = "TASK_CONTEXT (DATA ONLY):"

#: What each specialist contributes to shared state, so the later ones can be seen using it.
CONTRIBUTIONS = {
    "web-surface": [
        {"kind": "endpoint", "key": "GET /account/orders", "asset": "app.demo.test",
         "payload": {"method": "GET", "source": "html-form"}, "confidence": 0.9},
        {"kind": "parameter", "key": "order_id", "asset": "app.demo.test",
         "payload": {"location": "query", "looks_like": "object identifier"},
         "confidence": 0.8},
    ],
    "api-surface": [
        {"kind": "endpoint", "key": "GET /v1/orders/{id}", "asset": "api.demo.test",
         "payload": {"method": "GET", "source": "openapi"}, "confidence": 0.95},
        {"kind": "technology", "key": "nginx", "asset": "api.demo.test",
         "payload": {"source": "response-headers"}, "confidence": 0.7},
    ],
    "js-surface": [
        {"kind": "endpoint", "key": "GET /v1/orders/export", "asset": "api.demo.test",
         "payload": {"source": "js-bundle"}, "confidence": 0.6},
    ],
    "auth-review": [
        {"kind": "auth_context", "key": "session-cookie-without-samesite",
         "asset": "app.demo.test", "payload": {"source": "set-cookie"}, "confidence": 0.8},
    ],
}

#: The correlating specialist proposes follow-up work; the Orchestrator adjudicates it.
PROPOSALS = {
    "correlate": [
        {"task_key": "object-authorization-review", "agent": "vulnerability-agent",
         "domain": "api", "skill_tags": ["object-authorization"],
         "objective": "Assess tenant isolation on the orders object identifier",
         "completion_criteria": ["Authorization model described"],
         "justification": "Two specialists independently surfaced an object identifier on "
                          "orders; the ownership check has not been examined.",
         "priority": 2, "scope_subset": ["api.demo.test"], "evidence_refs": []},
    ],
}


def _context(request) -> dict:
    return json.loads(request.context.split(MARKER, 1)[1].strip())


def _responder(request) -> str:
    """A schema-valid handoff for whichever task this specialist was handed."""
    task = _context(request)["task"]
    key = task.get("task_key")
    payload = {
        "task_id": task["task_id"],
        "engagement_id": task["engagement_id"],
        "agent": task["agent"],
        "status": "completed",
        "scope_subset": task.get("scope_subset", []),
        "summary": f"{task['agent']} completed {key}",
        "observations": [{"observation": f"Reviewed the supplied context for {key}",
                          "source": "task context"}],
        "hypotheses": [],
        "evidence_refs": [],
        "limitations": ["Scripted reasoning backend: no target interaction took place."],
    }
    if key in CONTRIBUTIONS:
        payload["discoveries"] = CONTRIBUTIONS[key]
    if key in PROPOSALS:
        payload["follow_up_tasks"] = PROPOSALS[key]
    return json.dumps(payload)


def build_engagement(db_path: Path, root: Path) -> Workflow:
    migrate(str(db_path))
    workflow = Workflow(str(db_path), project_root=root)
    workflow.initialize({
        "engagement_id": ENGAGEMENT,
        "authorization_reference": "AUTH-DEMO-0001",
        "scope": {"allowed_domains": list(ASSETS)},
        "rules_of_engagement": {
            # The broker stays shut: this demonstration performs no network activity at all.
            "execution_enabled": False,
            "authorization_verified": False,
            "allowed_test_classes": ["http-read-only"],
            "human_approval_required_for_state_changes": True,
            "requests_per_second": 5,
            "target_concurrency": 1,
            "agent_concurrency": 4,
        },
    })
    workflow.approve_engagement(ENGAGEMENT, "demo-operator", "AUTH-DEMO-0001",
                                confirm_written_authorization=True, confirm_scope=True,
                                confirm_rules=True)
    workflow.create_plan(ENGAGEMENT, PLAN)
    return workflow


def report(workflow: Workflow, result: dict, probe: ConcurrencyProbe) -> dict:
    connection = workflow.store.connection
    sessions = AgentSessionStore(connection, ENGAGEMENT)
    windows = sessions.concurrency_windows()
    bus = DiscoveryBus(connection, ENGAGEMENT)
    proposals = ProposalAdjudicator(workflow.store, ENGAGEMENT).history()
    judge = HypothesisAdjudicator(connection, ENGAGEMENT)
    tasks = connection.execute(
        """SELECT task_id, agent, status, json_extract(input_json,'$.task_key') AS task_key,
                  json_extract(input_json,'$.origin') AS origin
           FROM tasks WHERE engagement_id=? ORDER BY rowid""", (ENGAGEMENT,)).fetchall()
    return {
        "engagement_id": ENGAGEMENT,
        "status": result["status"],
        "stop_reason": result["stop_reason"],
        "cycles_run": result["cycles_run"],
        "elapsed_seconds": result["elapsed_seconds"],
        "tasks": [dict(row) for row in tasks],
        "in_process_probe": {
            "calls": probe.total,
            "peak_simultaneous_calls": probe.max_active,
            "overlapping_pairs": [list(pair) for pair in probe.overlapping_pairs()],
        },
        "persisted_session_evidence": windows,
        "discoveries": bus.summary(),
        "proposals": proposals,
        "hypothesis_verdicts": judge.summary(),
        "budget": BudgetLedger(connection).consumption(ENGAGEMENT),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workdir", default=".local/demo-parallel",
                        help="Where the demonstration database is created (kept out of Git).")
    parser.add_argument("--max-workers", type=int, default=4)
    parser.add_argument("--delay", type=float, default=0.25,
                        help="Seconds each scripted specialist takes, so overlap is visible.")
    parser.add_argument("--evidence-out", default=None,
                        help="Write the evidence report to this JSON file.")
    parser.add_argument("--keep", action="store_true",
                        help="Keep the demonstration database instead of starting clean.")
    args = parser.parse_args()

    root = Path(args.workdir).resolve()
    if root.exists() and not args.keep:
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)
    db_path = root / "state.sqlite"

    workflow = build_engagement(db_path, root)
    probe = ConcurrencyProbe()
    provider = ScriptedProvider(_responder, delay=args.delay, probe=probe)
    registry = ProviderRegistry(config={}, project_root=root,
                                overrides={provider.name: provider})
    try:
        result = run_adaptive_engagement(
            workflow, ENGAGEMENT, model="scripted-demo", provider_registry=registry,
            max_cycles=6,
            scheduler_options=SchedulerOptions(max_workers=args.max_workers,
                                               task_timeout_seconds=60))
        evidence = report(workflow, result, probe)
    finally:
        workflow.close()

    print(json.dumps(evidence, indent=2, ensure_ascii=False, default=str))
    if args.evidence_out:
        target = Path(args.evidence_out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(evidence, indent=2, ensure_ascii=False, default=str)
                          + "\n", encoding="utf-8")
        print("\nEvidence written to " + str(target), file=sys.stderr)

    peak = evidence["persisted_session_evidence"]["peak_simultaneous_sessions"]
    print(f"\nPeak simultaneous specialists (from persisted session windows): {peak}",
          file=sys.stderr)
    return 0 if peak >= 2 and evidence["status"] in {"completed", "needs_operator"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
