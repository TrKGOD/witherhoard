"""The task scheduler: genuine concurrent specialist execution under one set of controls.

``dispatch_plan`` drained the DAG one task at a time. This scheduler runs independent tasks
*simultaneously* while keeping every control the sequential path had, and it is a scheduler
rather than a fan-out: it owns state, dependencies, concurrency, failures and resources.

Why threads. The work a specialist does is almost entirely waiting — on a provider process and
on the HTTP broker. Threads give real overlap for that with no new dependency and no change to
the existing synchronous code, and they let each worker hold its own SQLite connection (WAL
mode allows concurrent readers with one writer at a time). Processes would buy isolation the
container-backed worker manager already provides for tools, at the cost of serialising every
database write through IPC. ``asyncio`` would mean rewriting the synchronous broker, store and
provider call paths. So: a bounded thread pool, one connection per worker.

What makes it a scheduler and not ``gather``:

* **Dependencies** — a task becomes runnable only when every ``depends_on`` task is
  ``completed``. The ready set is recomputed after each completion, so follow-up tasks created
  mid-run join the current wave.
* **Concurrency** — bounded by ``agent_concurrency`` from the engagement's own limits, and
  additionally per target origin, so no amount of parallelism raises traffic against a target.
* **Queues and priority** — ready tasks are ordered by explicit ``priority``, then by how many
  other tasks they unblock, then by plan order.
* **Duplicate prevention** — three independent layers: an in-process claim set, a
  database compare-and-swap on ``queued -> running`` (so a second process cannot double-run a
  task), and the dispatcher's own dependency re-check.
* **Timeouts and cancellation** — every task carries a deadline; a cancelled run stops
  submitting new work and lets in-flight specialists settle, which is what makes shutdown
  graceful rather than abrupt.
* **Failure isolation** — one specialist failing marks only its own task failed. Independent
  branches keep running; dependants stay queued, exactly as the operating contract requires.
* **Recovery** — on start, sessions and executions whose leases lapsed are settled to
  ``interrupted``; nothing is ever silently re-run, because a request may already have been
  sent.

The scheduler never bypasses a control. It calls the same :func:`core.dispatch.dispatch_task`
the sequential dispatcher calls, so scope enforcement, Skill Binding, manifest pinning,
validation independence, broker policy and handoff validation are evaluated identically — on
exactly one code path.
"""
from __future__ import annotations

import json
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field

from core.agents.session import AgentSessionStore
from core.budget import BudgetLedger
from core.dispatch import DispatchError, dispatch_task
from core.execution_ledger import ExecutionLedger
from core.execution_policy import ExecutionLimitError, load_limits
from core.intelligence.bus import DiscoveryBus
from core.model_router import ModelRoutingError, select_model
from core.orchestration import Workflow
from core.store import utc_now

#: Statuses a dependency must reach before a dependant may run.
SATISFIED = frozenset({"completed"})
#: Statuses that mean a task will not run again without operator action.
SETTLED = frozenset({"completed", "failed", "blocked", "needs_operator"})


class SchedulerError(RuntimeError):
    pass


@dataclass
class SchedulerOptions:
    """How the scheduler runs. Every bound is explicit and auditable."""

    #: Simultaneous specialists. ``None`` takes the engagement's ``agent_concurrency``.
    max_workers: int | None = None
    #: Per-task wall-clock budget handed to the provider.
    task_timeout_seconds: float = 180.0
    #: Whole-run budget. Reaching it stops new submissions; in-flight work still settles.
    run_timeout_seconds: float | None = None
    #: Upper bound on tasks executed in one run, including dynamically created follow-ups.
    max_tasks: int = 200
    #: Settle sessions and executions abandoned by a dead worker before scheduling.
    recover_interrupted: bool = True
    #: Re-read the task table between waves so follow-ups created mid-run are picked up.
    adaptive: bool = True
    #: Submission rounds before the scheduler stops taking new work. ``None`` drains the DAG.
    #:
    #: The adaptive orchestrator sets this to 1 so each of its cycles executes exactly one
    #: dependency layer and then hands control back to observe/plan/evaluate. Without it a
    #: single scheduler run would drain everything — including tasks agents proposed during
    #: the run — and the control loop would only ever get one cycle.
    max_waves: int | None = None


@dataclass
class TaskRecord:
    task_id: str
    task_key: str
    agent: str
    status: str
    depends_on: list
    priority: int = 3
    parallel_group: str | None = None
    active_testing: bool = False
    scope_subset: list = field(default_factory=list)
    complexity: str | None = None


class CancellationToken:
    """Cooperative cancellation shared by the scheduler loop and its workers."""

    def __init__(self):
        self._event = threading.Event()
        self.reason: str | None = None

    def cancel(self, reason: str = "cancelled by caller") -> None:
        self.reason = reason
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def wait(self, timeout: float) -> bool:
        return self._event.wait(timeout)


class TaskScheduler:
    """Concurrent, dependency-aware execution of one engagement's task DAG."""

    def __init__(self, db_path, engagement_id: str, *, project_root=None,
                 model: str = "inherit", claude_bin: str = "claude",
                 provider_registry=None, options: SchedulerOptions | None = None,
                 cancellation: CancellationToken | None = None, audit=None,
                 graph_factory=None, on_handoff=None):
        self.db_path = str(db_path)
        self.engagement_id = engagement_id
        self.project_root = project_root
        self.model = model
        self.claude_bin = claude_bin
        self.provider_registry = provider_registry
        self.options = options or SchedulerOptions()
        self.cancellation = cancellation or CancellationToken()
        self.on_handoff = on_handoff
        #: Called with ``(engagement_id, actor, event, details)`` for observability.
        self.audit = audit
        #: Builds a per-thread AttackGraph, if the caller wants graph projection.
        self.graph_factory = graph_factory
        self._claimed: set = set()
        self._claim_lock = threading.Lock()
        self._results: list = []
        self._results_lock = threading.Lock()
        self._active: dict = {}
        self._peak_concurrency = 0

    # -- connections -------------------------------------------------------------------
    def _open_workflow(self) -> Workflow:
        """A fresh Workflow — and therefore a fresh SQLite connection — for one thread.

        ``sqlite3`` connections are bound to their creating thread, so sharing one across
        workers would raise. WAL mode lets these connections read concurrently while writes
        serialise, which is exactly the contention profile this workload has.
        """
        if self.project_root is None:
            return Workflow(self.db_path)
        return Workflow(self.db_path, project_root=self.project_root)

    def _record_audit(self, actor: str, event: str, details: dict) -> None:
        if self.audit is not None:
            self.audit(self.engagement_id, actor, event, details)
            return
        with self._open_workflow() as workflow:
            workflow.store.append_audit(self.engagement_id, actor, event, details)
            workflow.store.connection.commit()

    # -- planning ----------------------------------------------------------------------
    def _load_limits(self, workflow):
        row = workflow.store.connection.execute(
            "SELECT rules_json,status FROM engagements WHERE engagement_id=?",
            (self.engagement_id,)).fetchone()
        if row is None:
            raise SchedulerError("Unknown engagement: " + self.engagement_id)
        rules = json.loads(row["rules_json"])
        try:
            return load_limits(rules), rules, row["status"]
        except ExecutionLimitError as exc:
            raise SchedulerError("Invalid execution limits: " + str(exc)) from exc

    @staticmethod
    def _load_tasks(workflow, engagement_id) -> list:
        rows = workflow.store.connection.execute(
            "SELECT task_id,agent,status,input_json FROM tasks WHERE engagement_id=? ORDER BY rowid",
            (engagement_id,)).fetchall()
        tasks = []
        for row in rows:
            data = json.loads(row["input_json"])
            key = data.get("task_key")
            if not isinstance(key, str) or not key:
                raise SchedulerError("Task plan contains a missing task_key")
            priority = data.get("priority")
            tasks.append(TaskRecord(
                task_id=row["task_id"], task_key=key, agent=row["agent"],
                status=row["status"], depends_on=list(data.get("depends_on", []) or []),
                priority=priority if isinstance(priority, int) and 1 <= priority <= 5 else 3,
                parallel_group=data.get("parallel_group"),
                active_testing=bool(data.get("active_testing")),
                scope_subset=list(data.get("scope_subset", []) or []),
                complexity=data.get("complexity")))
        keys = [task.task_key for task in tasks]
        if len(set(keys)) != len(keys):
            raise SchedulerError("Task plan contains duplicate task keys")
        return tasks

    def _ready(self, tasks) -> list:
        """Runnable tasks, best first.

        A task is runnable when it is queued, unclaimed, and every dependency has completed.
        Ordering: explicit priority, then how much the task unblocks (so the DAG opens up
        rather than narrowing), then plan order.
        """
        by_key = {task.task_key: task for task in tasks}
        unblocks: dict = {task.task_key: 0 for task in tasks}
        for task in tasks:
            for dependency in task.depends_on:
                if dependency in unblocks:
                    unblocks[dependency] += 1
        ready = []
        for index, task in enumerate(tasks):
            if task.status != "queued":
                continue
            with self._claim_lock:
                if task.task_id in self._claimed:
                    continue
            missing = [dep for dep in task.depends_on
                       if by_key.get(dep) is None
                       or by_key[dep].status not in SATISFIED]
            if missing:
                continue
            ready.append((task.priority, -unblocks[task.task_key], index, task))
        ready.sort(key=lambda item: item[:3])
        return [item[3] for item in ready]

    def _claim(self, task: TaskRecord) -> bool:
        """Reserve a task in this process. The database CAS is the cross-process guarantee."""
        with self._claim_lock:
            if task.task_id in self._claimed:
                return False
            self._claimed.add(task.task_id)
            return True

    # -- recovery ----------------------------------------------------------------------
    def recover(self) -> dict:
        """Settle work abandoned by a dead worker. Never re-runs anything.

        A task left ``running`` with no live session is returned to ``queued`` only when its
        execution ledger shows nothing was dispatched. If a request may already have reached
        the target, the task stays blocked for an operator: re-running it could duplicate a
        request that was already sent.
        """
        with self._open_workflow() as workflow:
            connection = workflow.store.connection
            sessions = AgentSessionStore(connection, self.engagement_id)
            ledger = ExecutionLedger(connection)
            budget = BudgetLedger(connection)
            recovered_sessions = sessions.reconcile_stale()
            recovered_executions = ledger.reconcile_stale(engagement_id=self.engagement_id)
            settled_budget = budget.reconcile_stale(self.engagement_id)
            requeued, held = [], []
            rows = connection.execute(
                "SELECT task_id FROM tasks WHERE engagement_id=? AND status='running'",
                (self.engagement_id,)).fetchall()
            for row in rows:
                task_id = row["task_id"]
                live = [item for item in sessions.list(task_id=task_id)
                        if item["status"] == "running"]
                if live:
                    continue                      # a live worker still owns it
                dispatched = connection.execute(
                    "SELECT COUNT(*) AS n FROM executions WHERE engagement_id=? AND task_id=? "
                    "AND (request_dispatched=1 OR status IN ('RECONCILIATION_REQUIRED','RUNNING'))",
                    (self.engagement_id, task_id)).fetchone()["n"]
                if dispatched:
                    workflow.store.update_task(task_id, "needs_operator", {
                        "error": "Interrupted after a request may have been dispatched; "
                                 "reconcile the execution ledger before resuming."})
                    held.append(task_id)
                else:
                    workflow.store.finish_agent_run_for_task(task_id, "failed")
                    workflow.store.update_task(task_id, "failed", {
                        "error": "Interrupted before any request was dispatched."})
                    workflow.store.update_task(task_id, "queued", {
                        "recovered": "requeued after worker loss"})
                    requeued.append(task_id)
            connection.commit()
        summary = {"sessions": recovered_sessions, "executions": recovered_executions,
                   "budget_reservations": settled_budget,
                   "requeued_tasks": requeued, "held_for_operator": held}
        if any(summary.values()):
            self._record_audit("scheduler", "scheduler.recovered", summary)
        return summary

    # -- execution ---------------------------------------------------------------------
    def _run_one(self, task: TaskRecord, routing_policy: dict, primary_model: str) -> dict:
        """Execute one specialist on this worker thread, with its own database connection."""
        started = time.monotonic()
        with self._claim_lock:
            self._active[task.task_id] = {"agent": task.agent, "task_key": task.task_key,
                                          "started": started}
            self._peak_concurrency = max(self._peak_concurrency, len(self._active))
        try:
            with self._open_workflow() as workflow:
                connection = workflow.store.connection
                graph = self.graph_factory(connection, self.engagement_id) \
                    if self.graph_factory else None
                bus = DiscoveryBus(connection, self.engagement_id, graph=graph)
                trigger = "high_complexity" if task.complexity == "high" else None
                try:
                    route = select_model({"complexity": task.complexity}, primary_model,
                                         routing_policy, attempt=0, trigger=trigger)
                except ModelRoutingError as exc:
                    raise SchedulerError("Invalid task model route: " + str(exc)) from exc
                result = dispatch_task(
                    workflow, task.task_id, route["model"], self.claude_bin,
                    timeout_seconds=int(self.options.task_timeout_seconds),
                    provider_registry=self.provider_registry, bus=bus, graph=graph,
                    on_handoff=self.on_handoff)
                result["model_route"] = route
                result["scheduled_at"] = utc_now()
                result["worker"] = threading.current_thread().name
                return result
        except DispatchError as exc:
            # One specialist's failure is its own: independent branches keep running and the
            # task's dependants simply stay queued.
            return {"task_id": task.task_id, "task_key": task.task_key, "agent": task.agent,
                    "status": "failed", "error": str(exc),
                    "worker": threading.current_thread().name,
                    "elapsed_seconds": round(time.monotonic() - started, 3)}
        except Exception as exc:                      # noqa: BLE001 - recorded, never hidden
            return {"task_id": task.task_id, "task_key": task.task_key, "agent": task.agent,
                    "status": "failed", "error": "scheduler_error: " + str(exc),
                    "worker": threading.current_thread().name,
                    "elapsed_seconds": round(time.monotonic() - started, 3)}
        finally:
            with self._claim_lock:
                self._active.pop(task.task_id, None)

    def run(self) -> dict:
        """Drain the runnable DAG concurrently and return what happened."""
        started = time.monotonic()
        with self._open_workflow() as workflow:
            limits, rules, engagement_status = self._load_limits(workflow)
            routing_policy = rules.get("model_routing", {}) or {}
            try:
                primary_route = select_model({}, self.model, routing_policy)
            except ModelRoutingError as exc:
                raise SchedulerError("Invalid model routing policy: " + str(exc)) from exc
            primary_model = primary_route["model"]
        workers = self.options.max_workers or limits.agent_concurrency
        workers = max(1, min(int(workers), limits.agent_concurrency))

        recovery = self.recover() if self.options.recover_interrupted else {}
        self._record_audit("scheduler", "scheduler.started", {
            "max_workers": workers, "agent_concurrency": limits.agent_concurrency,
            "target_concurrency": limits.target_concurrency,
            "requests_per_second": limits.requests_per_second,
            "task_timeout_seconds": self.options.task_timeout_seconds,
            "engagement_status": engagement_status})

        executed = 0
        waves = 0
        stop_reason = None
        futures: dict = {}
        with ThreadPoolExecutor(max_workers=workers,
                                thread_name_prefix="witherhoard-agent") as pool:
            while True:
                if self.cancellation.cancelled and not futures:
                    stop_reason = stop_reason or "cancelled"
                    break
                deadline_hit = (self.options.run_timeout_seconds is not None
                                and time.monotonic() - started > self.options.run_timeout_seconds)
                if deadline_hit and not futures:
                    stop_reason = "run_timeout"
                    break
                wave_budget_left = (self.options.max_waves is None
                                    or waves < self.options.max_waves)
                if not self.cancellation.cancelled and not deadline_hit and wave_budget_left:
                    with self._open_workflow() as workflow:
                        tasks = self._load_tasks(workflow, self.engagement_id)
                    ready = self._ready(tasks)
                    capacity = workers - len(futures)
                    submitted = 0
                    for task in ready[:max(0, capacity)]:
                        if executed + len(futures) >= self.options.max_tasks:
                            stop_reason = "max_tasks"
                            break
                        if not self._claim(task):
                            continue
                        futures[pool.submit(self._run_one, task, routing_policy,
                                            primary_model)] = task
                        submitted += 1
                    if submitted:
                        waves += 1
                elif not futures and not wave_budget_left:
                    stop_reason = "wave_limit"
                    break
                if not futures:
                    if stop_reason is None:
                        stop_reason = "drained"
                    break
                done, _ = wait(list(futures), timeout=1.0, return_when=FIRST_COMPLETED)
                for future in done:
                    task = futures.pop(future)
                    try:
                        result = future.result()
                    except Exception as exc:          # noqa: BLE001 - never lose a worker
                        result = {"task_id": task.task_id, "task_key": task.task_key,
                                  "agent": task.agent, "status": "failed",
                                  "error": "worker_crashed: " + str(exc)}
                    executed += 1
                    with self._results_lock:
                        self._results.append(result)
                if not self.options.adaptive and not futures:
                    stop_reason = stop_reason or "drained"
                    break

        return self._report(started, executed, waves, workers, limits, stop_reason, recovery)

    # -- reporting ---------------------------------------------------------------------
    def _report(self, started, executed, waves, workers, limits, stop_reason, recovery) -> dict:
        with self._open_workflow() as workflow:
            final = workflow.status(self.engagement_id)
            tasks = self._load_tasks(workflow, self.engagement_id)
            bus = DiscoveryBus(workflow.store.connection, self.engagement_id)
            discoveries = bus.summary()
            sessions = AgentSessionStore(workflow.store.connection, self.engagement_id)
            session_rows = sessions.list()
            concurrency = sessions.concurrency_windows()
        by_key = {task.task_key: task.status for task in tasks}
        queued = [key for key, status in by_key.items() if status == "queued"]
        blocked = [key for key, status in by_key.items()
                   if status in {"blocked", "needs_operator", "failed"}]
        dependency_map = {task.task_key: task.depends_on for task in tasks}
        dependency_blocked = [key for key in queued
                              if any(by_key.get(dep) != "completed"
                                     for dep in dependency_map.get(key, []))]
        statuses = set(by_key.values())
        if statuses and statuses == {"completed"}:
            status = "completed"
        elif self.cancellation.cancelled:
            status = "cancelled"
        elif "needs_operator" in statuses or "blocked" in statuses or dependency_blocked:
            status = "needs_operator"
        elif "failed" in statuses:
            status = "failed"
        else:
            status = "incomplete"
        concurrency_evidence = [
            {"session_id": item["session_id"], "agent": item["agent"],
             "task_id": item["task_id"], "status": item["status"],
             "started_at": item["started_at"], "finished_at": item["finished_at"],
             "provider": item["provider"], "model": item["model"]}
            for item in session_rows
        ]
        return {
            "engagement_id": self.engagement_id,
            "status": status,
            "stop_reason": stop_reason,
            "results": list(self._results),
            "tasks_executed": executed,
            "scheduling_waves": waves,
            "max_workers": workers,
            "peak_concurrency": self._peak_concurrency,
            # The framework's own persisted proof of simultaneity, independent of any
            # in-process counter: overlapping agent-session windows.
            "concurrency_evidence": concurrency,
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "execution_limits": limits.as_dict(),
            "remaining_task_keys": queued,
            "blocked_task_keys": blocked,
            "dependency_blocked_task_keys": dependency_blocked,
            "recovery": recovery,
            "discoveries": discoveries,
            "agent_sessions": concurrency_evidence,
            "workflow_status": final,
        }


def run_scheduled_plan(workflow, engagement_id, model, claude_bin="claude",
                       timeout_seconds=180, *, max_workers=None, provider_registry=None,
                       options=None, on_handoff=None, graph_factory=None):
    """Drop-in concurrent replacement for :func:`core.dispatch.dispatch_plan`.

    Takes the live ``workflow`` only for its database path and project root: the scheduler
    opens its own connection per worker, because a ``sqlite3`` connection belongs to the
    thread that created it.
    """
    resolved = options or SchedulerOptions(max_workers=max_workers,
                                           task_timeout_seconds=timeout_seconds)
    scheduler = TaskScheduler(
        workflow.store.db_path, engagement_id, project_root=workflow.project_root,
        model=model, claude_bin=claude_bin, provider_registry=provider_registry,
        options=resolved, on_handoff=on_handoff, graph_factory=graph_factory)
    return scheduler.run()
