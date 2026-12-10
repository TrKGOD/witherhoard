"""The adaptive orchestrator: observe, plan, execute, evaluate — then do it again.

The orchestrator used to be a planner: it generated JSON, handed it to a sequential dispatcher
and terminated. It had no view of the engagement after that point, so it could not reprioritise
on what was learned, notice an unproductive branch, or decide that another specialist was
needed.

This controller runs the engagement as a loop. Each cycle:

1. **observe** — read the real state: task statuses, what the discovery bus holds, which
   assets have no coverage, what the budget and concurrency limits allow, which executions are
   waiting on an operator.
2. **plan** — decide what this cycle should do. Reprioritise queued work from the observation
   (a task whose assets now have discoveries attached is worth more than one with none), and
   decide whether replanning is even warranted.
3. **execute** — hand the ready DAG to :class:`~core.scheduler.scheduler.TaskScheduler`, which
   runs independent specialists concurrently under the engagement's own limits.
4. **evaluate** — fold the results back in: task proposals are adjudicated as each handoff
   lands, and after the scheduler wave the hypothesis adjudicator checks peer corroboration
   against integrity-verified Evidence Vault artifacts; identify branches that produced nothing;
   decide whether to continue, stop, or hand back to the operator.

Every cycle's observation and decision is persisted in ``orchestrator_cycles``, so "why did it
replan?" has an answer after the fact.

Replanning is deliberately conservative. A cycle that produced no new discoveries, no new tasks
and no state change does not trigger another: the loop stops with ``no_progress`` rather than
spinning. Depth, cycle, task and budget ceilings bound it. The orchestrator can decide *what to
investigate*; it can never decide what it is *allowed* to do — scope, authorization, active
execution, Skill Binding and broker policy stay deterministic and unchanged.
"""
from __future__ import annotations

import json
import time
from dataclasses import replace

from core.agents.session import AgentSessionStore
from core.budget import BudgetLedger
from core.execution_policy import ExecutionLimitError, load_limits
from core.evidence import EvidenceVault
from core.intelligence.bus import DiscoveryBus
from core.orchestration import Workflow, _scope_assets
from core.orchestrator.proposals import ProposalAdjudicator
from core.validation_engine.corroboration import HypothesisAdjudicator
from core.scheduler import CancellationToken, SchedulerOptions, TaskScheduler
from core.store import new_id, utc_now


class OrchestratorError(RuntimeError):
    pass


class AdaptiveOrchestrator:
    """Drives one engagement through repeated observe/plan/execute/evaluate cycles."""

    def __init__(self, db_path, engagement_id: str, *, project_root=None,
                 model: str = "inherit", claude_bin: str = "claude",
                 provider_registry=None, max_cycles: int = 4,
                 scheduler_options: SchedulerOptions | None = None,
                 cancellation: CancellationToken | None = None,
                 graph_factory=None):
        self.db_path = str(db_path)
        self.engagement_id = engagement_id
        self.project_root = project_root
        self.model = model
        self.claude_bin = claude_bin
        self.provider_registry = provider_registry
        self.max_cycles = max(1, min(int(max_cycles), 20))
        self.scheduler_options = scheduler_options or SchedulerOptions()
        self.cancellation = cancellation or CancellationToken()
        self.graph_factory = graph_factory

    def _workflow(self) -> Workflow:
        if self.project_root is None:
            return Workflow(self.db_path)
        return Workflow(self.db_path, project_root=self.project_root)

    def _adjudicate_hypotheses(self) -> list[dict]:
        """Persist deterministic hypothesis verdicts after a complete scheduler wave.

        This runs only after workers have finished, so the adjudicator reads a stable set of
        discoveries and evidence. It never promotes a hypothesis without independently
        corroborating evidence whose bytes verify in the engagement's Evidence Vault.
        """
        with self._workflow() as workflow:
            vault = EvidenceVault(workflow.store, workflow.project_root)
            adjudicator = HypothesisAdjudicator(
                workflow.store.connection, self.engagement_id, vault=vault)
            return adjudicator.adjudicate_all(persist=True)

    # -- 1. observe --------------------------------------------------------------------
    def observe(self) -> dict:
        """Read the engagement's actual state. No decisions here, only facts."""
        with self._workflow() as workflow:
            connection = workflow.store.connection
            row = connection.execute(
                "SELECT status,scope_json,rules_json FROM engagements WHERE engagement_id=?",
                (self.engagement_id,)).fetchone()
            if row is None:
                raise OrchestratorError("Unknown engagement: " + self.engagement_id)
            rules = json.loads(row["rules_json"])
            try:
                limits = load_limits(rules)
            except ExecutionLimitError as exc:
                raise OrchestratorError("Invalid execution limits: " + str(exc)) from exc
            scope_assets = sorted(_scope_assets(json.loads(row["scope_json"])))

            task_rows = connection.execute(
                "SELECT task_id,agent,status,input_json,output_json FROM tasks "
                "WHERE engagement_id=? ORDER BY rowid", (self.engagement_id,)).fetchall()
            tasks = []
            for task_row in task_rows:
                data = json.loads(task_row["input_json"])
                tasks.append({
                    "task_id": task_row["task_id"], "task_key": data.get("task_key"),
                    "agent": task_row["agent"], "status": task_row["status"],
                    "depends_on": data.get("depends_on", []) or [],
                    "scope_subset": data.get("scope_subset", []) or [],
                    "priority": data.get("priority", 3),
                    "origin": data.get("origin", "plan"),
                    "followup_depth": data.get("followup_depth", 0),
                    "active_testing": bool(data.get("active_testing")),
                    "has_output": bool(task_row["output_json"]),
                })
            by_status: dict = {}
            for task in tasks:
                by_status[task["status"]] = by_status.get(task["status"], 0) + 1

            bus = DiscoveryBus(connection, self.engagement_id)
            discoveries = bus.summary()
            covered_assets = {record["asset"] for record in bus.query(limit=2000)
                              if record["asset"]}
            hypotheses = bus.query(kind="hypothesis", limit=500)
            refutations = {record["key"] for record in bus.query(kind="refutation", limit=500)}

            budget = BudgetLedger(connection)
            usage = budget.consumption(self.engagement_id)
            remaining = budget.remaining(self.engagement_id, limits)

            sessions = AgentSessionStore(connection, self.engagement_id)
            session_rows = sessions.list()
            awaiting = connection.execute(
                "SELECT COUNT(*) AS n FROM executions WHERE engagement_id=? AND status IN "
                "('INTERRUPTED','RECONCILIATION_REQUIRED')", (self.engagement_id,)
            ).fetchone()["n"]
            proposals = ProposalAdjudicator(workflow.store, self.engagement_id).summary()
            hypothesis_adjudications = HypothesisAdjudicator(
                connection, self.engagement_id).summary()

        return {
            "observed_at": utc_now(),
            "engagement_status": row["status"],
            "execution_limits": limits.as_dict(),
            "scope_assets": scope_assets,
            "tasks": tasks,
            "tasks_by_status": by_status,
            "queued": [task["task_key"] for task in tasks if task["status"] == "queued"],
            "blocked": [task["task_key"] for task in tasks
                        if task["status"] in {"blocked", "needs_operator", "failed"}],
            "discoveries": discoveries,
            "assets_with_discoveries": sorted(covered_assets),
            "assets_without_discoveries": sorted(set(scope_assets) - covered_assets),
            "open_hypotheses": [record["key"] for record in hypotheses
                                if record["key"] not in refutations],
            "refuted_hypotheses": sorted(refutations),
            "budget": {**usage, "limit": limits.max_requests_per_engagement,
                       "remaining": remaining},
            "agent_sessions": len(session_rows),
            "executions_awaiting_operator": awaiting,
            "proposals": proposals,
            "hypothesis_adjudications": hypothesis_adjudications,
        }

    # -- 2. plan ----------------------------------------------------------------------
    def plan(self, observation: dict, previous: dict | None = None) -> dict:
        """Decide this cycle's action from the observation, and say why."""
        queued = observation["queued"]
        runnable = self._runnable(observation)
        decision = {"reprioritised": [], "unproductive_branches": [],
                    "replan_requested": False}

        if observation["engagement_status"] not in {"active", "approved", "draft"}:
            decision.update(action="stop", reason="engagement_is_not_available_for_work")
            return decision
        if self.cancellation.cancelled:
            decision.update(action="stop", reason="cancelled")
            return decision
        if not queued:
            decision.update(action="stop", reason="no_queued_work")
            return decision
        if not runnable:
            decision.update(action="stop",
                            reason="every_queued_task_is_waiting_on_an_unmet_dependency")
            return decision

        # Avoid pointless replanning: a cycle that changed nothing does not get another.
        # ``previous`` is the previous cycle's *opening* observation, so this compares one whole
        # cycle against the next. (Comparing against that cycle's closing observation would
        # always report "unchanged": no work happens between the two reads.)
        if previous is not None:
            unchanged = (
                previous["discoveries"]["total"] == observation["discoveries"]["total"]
                and previous["tasks_by_status"] == observation["tasks_by_status"]
                and set(previous["queued"]) == set(queued))
            if unchanged:
                decision.update(action="stop", reason="no_progress_since_the_previous_cycle")
                return decision

        # Reprioritise from what is now known: work on assets where peers have already found
        # something is more likely to be productive than work on assets with nothing yet.
        informed = set(observation["assets_with_discoveries"])
        for task in observation["tasks"]:
            if task["status"] != "queued":
                continue
            assets = set(task["scope_subset"])
            if assets and assets & informed and task["priority"] > 2:
                decision["reprioritised"].append(
                    {"task_key": task["task_key"], "from": task["priority"], "to": 2,
                     "because": "peer discoveries exist for its assets"})
            elif assets and informed and not (assets & informed) and task["priority"] < 4:
                decision["reprioritised"].append(
                    {"task_key": task["task_key"], "from": task["priority"], "to": 4,
                     "because": "no discoveries recorded for its assets yet"})

        # An unproductive branch: a completed task that produced no discoveries while its
        # peers produced some. Recorded for the operator, never auto-cancelled.
        if observation["discoveries"]["total"]:
            publishers = set(observation["discoveries"]["by_publisher"])
            silent = {task["agent"] for task in observation["tasks"]
                      if task["status"] == "completed"} - publishers
            decision["unproductive_branches"] = sorted(silent)

        decision.update(action="execute", reason="runnable_tasks_exist",
                        runnable=len(runnable))
        return decision

    @staticmethod
    def _runnable(observation: dict) -> list:
        statuses = {task["task_key"]: task["status"] for task in observation["tasks"]}
        return [task["task_key"] for task in observation["tasks"]
                if task["status"] == "queued"
                and all(statuses.get(dep) == "completed" for dep in task["depends_on"])]

    def _apply_priorities(self, decision: dict) -> None:
        if not decision.get("reprioritised"):
            return
        with self._workflow() as workflow:
            connection = workflow.store.connection
            for change in decision["reprioritised"]:
                connection.execute(
                    "UPDATE tasks SET input_json=json_set(input_json,'$.priority',?) "
                    "WHERE engagement_id=? AND json_extract(input_json,'$.task_key')=? "
                    "AND status='queued'",
                    (change["to"], self.engagement_id, change["task_key"]))
            connection.commit()

    # -- 3. execute -------------------------------------------------------------------
    def execute(self, on_handoff) -> dict:
        # One dependency layer per cycle: the orchestrator, not the scheduler, decides when to
        # look again. Within the wave the layer's independent tasks still run concurrently.
        options = self.scheduler_options
        if options.max_waves is None:
            options = replace(options, max_waves=1)
        scheduler = TaskScheduler(
            self.db_path, self.engagement_id, project_root=self.project_root,
            model=self.model, claude_bin=self.claude_bin,
            provider_registry=self.provider_registry,
            options=options, cancellation=self.cancellation,
            on_handoff=on_handoff, graph_factory=self.graph_factory)
        return scheduler.run()

    # -- 4. evaluate ------------------------------------------------------------------
    def evaluate(self, before: dict, after: dict, run: dict) -> dict:
        new_discoveries = after["discoveries"]["total"] - before["discoveries"]["total"]
        new_tasks = len(after["tasks"]) - len(before["tasks"])
        completed = (after["tasks_by_status"].get("completed", 0)
                     - before["tasks_by_status"].get("completed", 0))
        failed = (after["tasks_by_status"].get("failed", 0)
                  - before["tasks_by_status"].get("failed", 0))
        progressed = bool(new_discoveries or new_tasks or completed or failed)
        # Name the real reason the loop would end here. A drained queue means the engagement's
        # work is done, which is not the same as a cycle that ran and achieved nothing; the
        # caller used to report both as "no further progress".
        if self.cancellation.cancelled:
            stop_reason = "cancelled"
        elif not after["queued"]:
            stop_reason = "no_queued_work"
        elif not progressed:
            stop_reason = "no_further_progress"
        else:
            stop_reason = None
        return {
            "new_discoveries": new_discoveries,
            "tasks_created_by_agents": new_tasks,
            "tasks_completed": completed,
            "tasks_failed": failed,
            "progressed": progressed,
            "peak_concurrency": run.get("peak_concurrency"),
            "awaiting_operator": after["executions_awaiting_operator"],
            "stop_reason": stop_reason,
            "continue": stop_reason is None,
        }

    def _persist_cycle(self, index: int, phase: str, observation: dict, decision: dict) -> None:
        with self._workflow() as workflow:
            workflow.store.connection.execute(
                """INSERT INTO orchestrator_cycles(cycle_id,engagement_id,cycle_index,phase,
                   observation_json,decision_json,created_at) VALUES(?,?,?,?,?,?,?)""",
                (new_id("cycle"), self.engagement_id, index, phase,
                 json.dumps(_compact(observation), sort_keys=True, default=str),
                 json.dumps(decision, sort_keys=True, default=str), utc_now()))
            workflow.store.connection.commit()

    # -- the loop ---------------------------------------------------------------------
    def run(self) -> dict:
        """Run the control loop until it stops making progress, is bounded out, or is cancelled."""
        from core.orchestrator.proposals import make_handoff_hook

        started = time.monotonic()
        hook = make_handoff_hook(self.engagement_id)
        cycles: list = []
        previous_observation = None
        stop_reason = None

        for index in range(self.max_cycles):
            observation = self.observe()
            decision = self.plan(observation, previous_observation)
            self._persist_cycle(index, "plan", observation, decision)
            if decision["action"] != "execute":
                stop_reason = decision["reason"]
                cycles.append({"cycle": index, "action": decision["action"],
                               "reason": decision["reason"], "decision": decision})
                break
            self._apply_priorities(decision)
            run = self.execute(hook)
            # Adjudicate only after the wave completes: all peer discoveries are now visible,
            # and evidence verification runs against the persisted vault artifacts.
            hypothesis_adjudications = self._adjudicate_hypotheses()
            after = self.observe()
            assessment = self.evaluate(observation, after, run)
            self._persist_cycle(index, "evaluate", after, assessment)
            cycles.append({
                "cycle": index, "action": "execute", "reason": decision["reason"],
                "decision": decision, "scheduler": {
                    "status": run["status"], "stop_reason": run["stop_reason"],
                    "tasks_executed": run["tasks_executed"],
                    "peak_concurrency": run["peak_concurrency"],
                    "max_workers": run["max_workers"],
                    "elapsed_seconds": run["elapsed_seconds"],
                    "concurrency_evidence": run.get("concurrency_evidence"),
                    "results": run["results"]},
                "assessment": assessment,
                "hypothesis_adjudications": hypothesis_adjudications})
            previous_observation = observation
            if not assessment["continue"]:
                stop_reason = assessment["stop_reason"]
                break
        else:
            stop_reason = "max_cycles_reached"

        final = self.observe()
        with self._workflow() as workflow:
            proposals = ProposalAdjudicator(workflow.store, self.engagement_id)
            proposal_history = proposals.history()
            sessions = AgentSessionStore(workflow.store.connection, self.engagement_id)
            concurrency = sessions.concurrency_windows()
            hypothesis_judge = HypothesisAdjudicator(
                workflow.store.connection, self.engagement_id)
            hypothesis_history = hypothesis_judge.history()
            hypothesis_summary = hypothesis_judge.summary()
        statuses = set(final["tasks_by_status"])
        if statuses and statuses == {"completed"}:
            status = "completed"
        elif self.cancellation.cancelled:
            status = "cancelled"
        elif {"needs_operator", "blocked"} & statuses or final["blocked"]:
            status = "needs_operator"
        elif "failed" in statuses:
            status = "failed"
        else:
            status = "incomplete"
        return {
            "engagement_id": self.engagement_id,
            "status": status,
            "stop_reason": stop_reason,
            "cycles": cycles,
            "cycles_run": len(cycles),
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "final_observation": final,
            "proposals": proposal_history,
            "hypothesis_adjudications": hypothesis_history,
            "hypothesis_summary": hypothesis_summary,
            "concurrency_evidence": concurrency,
        }


def _compact(observation: dict) -> dict:
    """Trim an observation for persistence: counts and keys, not every task body."""
    return {key: value for key, value in observation.items() if key != "tasks"} | {
        "task_count": len(observation.get("tasks", []))}


def run_adaptive_engagement(workflow, engagement_id, *, model="inherit",
                            claude_bin="claude", provider_registry=None, max_cycles=4,
                            max_workers=None, task_timeout_seconds=None,
                            scheduler_options=None, cancellation=None, graph_factory=None):
    """Convenience entry point used by ``scripts/run_orchestrator.py --adaptive``.

    Pass either ``scheduler_options`` or the ``max_workers`` / ``task_timeout_seconds``
    shorthands; given both, the explicit shorthands win over the options object.
    """
    options = scheduler_options or SchedulerOptions()
    overrides = {}
    if max_workers is not None:
        overrides["max_workers"] = max_workers
    if task_timeout_seconds is not None:
        overrides["task_timeout_seconds"] = task_timeout_seconds
    if overrides:
        options = replace(options, **overrides)
    orchestrator = AdaptiveOrchestrator(
        workflow.store.db_path, engagement_id, project_root=workflow.project_root,
        model=model, claude_bin=claude_bin, provider_registry=provider_registry,
        max_cycles=max_cycles, cancellation=cancellation, graph_factory=graph_factory,
        scheduler_options=options)
    return orchestrator.run()
