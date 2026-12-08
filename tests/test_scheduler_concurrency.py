"""Evidence that specialists genuinely run at the same time, and under the same controls.

These tests do not infer concurrency from total runtime. They assert on recorded execution
*windows*: the provider records when each call started and finished, and the framework
persists one ``agent_sessions`` row per instantiated specialist with its own timestamps. Two
agents overlapped only if their windows overlapped.

Only the reasoning step is scripted. Scope enforcement, Skill Binding, handoff schema
validation, evidence provenance, task state transitions and the budget all run exactly as in
production.
"""
from __future__ import annotations

import json
import threading
import time
import unittest

from core.agents.session import AgentSessionStore
from core.budget import BudgetExhausted, BudgetLedger
from core.execution_policy import load_limits
from core.intelligence.bus import DiscoveryBus
from core.orchestration import Workflow
from core.providers.scripted import ConcurrencyProbe, ScriptedProvider
from core.scheduler import CancellationToken, SchedulerOptions, TaskScheduler
from tests.scheduler_lab import (
    PARALLEL_PLAN,
    EngagementLab,
    handoff_for,
    task_context,
)


def _overlaps(windows):
    """Pairs of (agent, start, end) windows that genuinely overlapped in time."""
    pairs = []
    for index, (name_a, start_a, end_a) in enumerate(windows):
        for name_b, start_b, end_b in windows[index + 1:]:
            if start_a < end_b and start_b < end_a:
                pairs.append((name_a, name_b))
    return pairs


class TwoAgentsAtOnceTests(unittest.TestCase):
    """Mandatory test 1 and 2: two, then three or more, specialists executing simultaneously."""

    def setUp(self):
        self.lab = EngagementLab()
        self.addCleanup(self.lab.close)
        self.lab.create_plan()

    def _scheduler(self, provider_registry, **options):
        return TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=provider_registry,
            options=SchedulerOptions(task_timeout_seconds=30, **options))

    def test_two_agents_execute_simultaneously(self):
        _, registry, probe = self.lab.provider(delay=0.25)
        result = self._scheduler(registry, max_workers=2).run()
        self.assertEqual(result["status"], "completed")
        self.assertGreaterEqual(probe.max_active, 2,
                                "two provider calls were never in flight at the same time")
        self.assertTrue(probe.overlapping_pairs(), "no two execution windows overlapped")
        self.assertGreaterEqual(result["peak_concurrency"], 2)

    def test_four_agents_work_on_independent_tasks_at_once(self):
        # The plan has four independent tasks behind one dependency, so a working scheduler
        # must have all four in flight together.
        _, registry, probe = self.lab.provider(delay=0.3)
        result = self._scheduler(registry, max_workers=4).run()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(probe.max_active, 4,
                         f"expected 4 simultaneous specialists, saw {probe.max_active}")
        self.assertGreaterEqual(len(probe.overlapping_pairs()), 6)   # 4 choose 2
        # Independent evidence from the framework's own persisted state, not the probe.
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            sessions = AgentSessionStore(workflow.store.connection, self.lab.engagement_id)
            rows = [item for item in sessions.list() if item["status"] == "completed"]
        self.assertEqual(len(rows), len(PARALLEL_PLAN["tasks"]))
        self.assertTrue(all(item["session_id"] for item in rows))
        self.assertTrue(all(item["provider"] == "scripted-test-provider" for item in rows))

    def test_concurrency_is_proven_by_persisted_session_windows(self):
        # Do not use a wall-clock speed threshold here: shared CI runners are noisy.
        # Prove overlap from the framework's persisted agent-session timestamps instead.
        _, registry, probe = self.lab.provider(delay=0.3)
        result = self._scheduler(registry, max_workers=4).run()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(probe.max_active, 4)
        self.assertGreaterEqual(len(probe.overlapping_pairs()), 6)

        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            sessions = AgentSessionStore(workflow.store.connection, self.lab.engagement_id)
            windows = sessions.concurrency_windows()
        self.assertEqual(windows["peak_simultaneous_sessions"], 4)
        self.assertGreaterEqual(len(windows["overlapping_pairs"]), 6)

    def test_single_worker_is_still_correct(self):
        # Concurrency is a setting, not a requirement: one worker must still drain the DAG.
        _, registry, probe = self.lab.provider(delay=0.01)
        result = self._scheduler(registry, max_workers=1).run()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(probe.max_active, 1)
        self.assertEqual(result["peak_concurrency"], 1)


class DependencyOrderingTests(unittest.TestCase):
    """Mandatory test 3: the DAG's dependencies are respected under concurrency."""

    def setUp(self):
        self.lab = EngagementLab()
        self.addCleanup(self.lab.close)
        self.lab.create_plan()

    def test_dependencies_are_respected_while_running_in_parallel(self):
        order: list = []
        lock = threading.Lock()
        # Hold all four independent specialists at the same point until each has started.
        # This proves the intended overlap without relying on scheduler timing or CI load.
        middle_wave = threading.Barrier(4)

        def responder(request):
            context = task_context(request)
            key = context["task"].get("task_key")
            with lock:
                order.append(("start", key, time.monotonic()))
            if key in ("web-surface", "api-surface", "js-surface", "auth-review"):
                middle_wave.wait(timeout=10)
            time.sleep(0.15)
            with lock:
                order.append(("end", key, time.monotonic()))
            return handoff_for(request)

        _, registry, probe = self.lab.provider(responder, delay=0.0)
        result = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=4, task_timeout_seconds=30)).run()
        self.assertEqual(result["status"], "completed")

        ends = {key: at for kind, key, at in order if kind == "end"}
        starts = {key: at for kind, key, at in order if kind == "start"}
        # "scope" gates everything: nothing may start before it finished.
        for key in ("web-surface", "api-surface", "js-surface", "auth-review"):
            self.assertGreater(starts[key], ends["scope"],
                               f"{key} started before its dependency 'scope' completed")
        # "consolidate" waits for all four of its dependencies.
        for key in ("web-surface", "api-surface", "js-surface", "auth-review"):
            self.assertGreater(starts["consolidate"], ends[key],
                               f"consolidate started before {key} completed")
        # ... and the four middle tasks still overlapped each other.
        middle = [(key, starts[key], ends[key])
                  for key in ("web-surface", "api-surface", "js-surface", "auth-review")]
        self.assertGreaterEqual(len(_overlaps(middle)), 6)

    def test_a_dependant_never_runs_when_its_dependency_fails(self):
        def responder(request):
            context = task_context(request)
            if context["task"].get("task_key") == "api-surface":
                raise RuntimeError("scripted provider failure")
            return handoff_for(request)

        _, registry, _ = self.lab.provider(responder, delay=0.02)
        result = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=4, task_timeout_seconds=30)).run()
        statuses = {item["task_key"]: item["status"] for item in result["workflow_status"]["tasks"]}
        self.assertEqual(statuses["api-surface"], "failed")
        # Mandatory test 10: the other independent branches still completed.
        for key in ("web-surface", "js-surface", "auth-review"):
            self.assertEqual(statuses[key], "completed",
                             f"{key} was disrupted by an unrelated specialist's failure")
        # The dependant stayed queued rather than running on an incomplete dependency.
        self.assertEqual(statuses["consolidate"], "queued")
        self.assertIn("consolidate", result["dependency_blocked_task_keys"])
        self.assertEqual(result["status"], "needs_operator")


class DuplicatePreventionTests(unittest.TestCase):
    """Mandatory test 7: a task is never executed twice, even by concurrent schedulers."""

    def setUp(self):
        self.lab = EngagementLab()
        self.addCleanup(self.lab.close)
        self.lab.create_plan()

    def test_no_task_runs_twice_within_one_scheduler(self):
        _, registry, probe = self.lab.provider(delay=0.05)
        result = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=4, task_timeout_seconds=30)).run()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(probe.total, len(PARALLEL_PLAN["tasks"]))
        keys = [item["task_key"] for item in result["results"]]
        self.assertEqual(len(keys), len(set(keys)))

    def test_two_schedulers_on_one_engagement_do_not_double_run(self):
        # Cross-process safety comes from the database compare-and-swap on queued->running,
        # not from the in-process claim set. Two schedulers share the database and must
        # between them run each task exactly once.
        probe = ConcurrencyProbe()
        provider = ScriptedProvider(lambda request: handoff_for(request), delay=0.1,
                                    probe=probe)
        from core.providers.registry import ProviderRegistry
        registry = ProviderRegistry(config={}, project_root=self.lab.root,
                                    overrides={provider.name: provider})
        results: list = []

        def run_one():
            scheduler = TaskScheduler(
                self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
                model="scripted-1", provider_registry=registry,
                options=SchedulerOptions(max_workers=3, task_timeout_seconds=30,
                                         recover_interrupted=False))
            results.append(scheduler.run())

        threads = [threading.Thread(target=run_one) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=90)

        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            sessions = AgentSessionStore(workflow.store.connection, self.lab.engagement_id)
            per_task: dict = {}
            for item in sessions.list():
                per_task.setdefault(item["task_id"], []).append(item)
            runs = workflow.store.connection.execute(
                "SELECT task_id,COUNT(*) AS n FROM agent_runs WHERE engagement_id=? "
                "GROUP BY task_id", (self.lab.engagement_id,)).fetchall()
        for task_id, items in per_task.items():
            completed = [item for item in items if item["status"] == "completed"]
            self.assertLessEqual(len(completed), 1,
                                 f"task {task_id} produced {len(completed)} completed sessions")
        for row in runs:
            self.assertEqual(row["n"], 1,
                             f"task {row['task_id']} was started {row['n']} times")


class ConcurrencyLimitTests(unittest.TestCase):
    """Mandatory test 8: the global concurrency limit holds."""

    def test_agent_concurrency_caps_simultaneous_specialists(self):
        with EngagementLab(rules={"agent_concurrency": 2}) as lab:
            lab.create_plan()
            _, registry, probe = lab.provider(delay=0.2)
            result = TaskScheduler(
                lab.db, lab.engagement_id, project_root=lab.root, model="scripted-1",
                provider_registry=registry,
                options=SchedulerOptions(task_timeout_seconds=30)).run()
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["max_workers"], 2)
            self.assertLessEqual(probe.max_active, 2,
                                 f"{probe.max_active} specialists ran against a limit of 2")

    def test_requested_workers_cannot_exceed_the_engagement_limit(self):
        # Asking for more parallelism than the engagement authorises does not grant it.
        with EngagementLab(rules={"agent_concurrency": 2}) as lab:
            lab.create_plan()
            _, registry, probe = lab.provider(delay=0.15)
            result = TaskScheduler(
                lab.db, lab.engagement_id, project_root=lab.root, model="scripted-1",
                provider_registry=registry,
                options=SchedulerOptions(max_workers=8, task_timeout_seconds=30)).run()
            self.assertEqual(result["max_workers"], 2)
            self.assertLessEqual(probe.max_active, 2)


class CancellationAndTimeoutTests(unittest.TestCase):
    """Mandatory test 11: timeout and cancellation."""

    def setUp(self):
        self.lab = EngagementLab()
        self.addCleanup(self.lab.close)
        self.lab.create_plan()

    def test_cancellation_stops_new_work_and_shuts_down_gracefully(self):
        token = CancellationToken()
        started = threading.Event()

        def responder(request):
            started.set()
            time.sleep(0.2)
            return handoff_for(request)

        _, registry, probe = self.lab.provider(responder, delay=0.0)
        scheduler = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry, cancellation=token,
            options=SchedulerOptions(max_workers=2, task_timeout_seconds=30))
        canceller = threading.Thread(
            target=lambda: (started.wait(5), token.cancel("operator stop")))
        canceller.start()
        result = scheduler.run()
        canceller.join(timeout=5)

        self.assertEqual(result["status"], "cancelled")
        self.assertEqual(result["stop_reason"], "cancelled")
        # Graceful: whatever was in flight settled rather than being abandoned mid-write.
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            running = workflow.store.connection.execute(
                "SELECT COUNT(*) AS n FROM tasks WHERE engagement_id=? AND status='running'",
                (self.lab.engagement_id,)).fetchone()["n"]
            live_sessions = workflow.store.connection.execute(
                "SELECT COUNT(*) AS n FROM agent_sessions WHERE engagement_id=? AND status='running'",
                (self.lab.engagement_id,)).fetchone()["n"]
        self.assertEqual(running, 0, "a task was left running after graceful shutdown")
        self.assertEqual(live_sessions, 0, "an agent session was left running")
        self.assertLess(probe.total, len(PARALLEL_PLAN["tasks"]))

    def test_a_task_that_exceeds_its_timeout_fails_only_itself(self):
        def responder(request):
            context = task_context(request)
            if context["task"].get("task_key") == "js-surface":
                time.sleep(3.0)              # past this task's 10s floor? no: provider-level
            return handoff_for(request)

        # The provider itself enforces the deadline, so drive the timeout through it.
        from core.providers.base import ProviderTimeout

        def timing_out(request):
            context = task_context(request)
            if context["task"].get("task_key") == "js-surface":
                raise ProviderTimeout("scripted provider exceeded its deadline")
            return handoff_for(request)

        _, registry, _ = self.lab.provider(timing_out, delay=0.02)
        result = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=4, task_timeout_seconds=15)).run()
        statuses = {item["task_key"]: item["status"]
                    for item in result["workflow_status"]["tasks"]}
        self.assertEqual(statuses["js-surface"], "failed")
        for key in ("web-surface", "api-surface", "auth-review"):
            self.assertEqual(statuses[key], "completed")
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            sessions = AgentSessionStore(workflow.store.connection, self.lab.engagement_id)
            timed_out = [item for item in sessions.list() if item["status"] == "timed_out"]
        self.assertEqual(len(timed_out), 1)
        self.assertEqual(timed_out[0]["agent"], "enumeration-agent")

    def test_run_timeout_stops_submitting_new_tasks(self):
        _, registry, probe = self.lab.provider(delay=0.4)
        result = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=1, task_timeout_seconds=30,
                                     run_timeout_seconds=0.5)).run()
        self.assertEqual(result["stop_reason"], "run_timeout")
        self.assertLess(probe.total, len(PARALLEL_PLAN["tasks"]))
        self.assertTrue(result["remaining_task_keys"])


class RecoveryTests(unittest.TestCase):
    """Mandatory tests 12 and 13: worker recovery and persistence after interruption."""

    def setUp(self):
        self.lab = EngagementLab()
        self.addCleanup(self.lab.close)
        self.created = self.lab.create_plan()

    def test_an_interrupted_task_is_requeued_when_nothing_was_dispatched(self):
        # Simulate a worker that died: the task is running, its session's lease has lapsed,
        # and the execution ledger shows no request ever left.
        task_id = self.created[0]["task_id"]
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            workflow.store.start_task_with_run(task_id, model="scripted-1")
            sessions = AgentSessionStore(workflow.store.connection, self.lab.engagement_id,
                                         lease_seconds=-1.0)
            session_id = sessions.create(agent="scope-analyst", task_id=task_id)
            sessions.transition(session_id, "running")
            workflow.store.connection.commit()

        _, registry, probe = self.lab.provider(delay=0.02)
        result = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=4, task_timeout_seconds=30)).run()

        self.assertIn(task_id, result["recovery"]["requeued_tasks"])
        self.assertEqual(result["status"], "completed")
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            sessions = AgentSessionStore(workflow.store.connection, self.lab.engagement_id)
            statuses = [item["status"] for item in sessions.list(task_id=task_id)]
        self.assertIn("interrupted", statuses)   # the dead session is recorded as such
        self.assertIn("completed", statuses)     # and the retry is a new session

    def test_an_interrupted_task_whose_request_may_have_been_sent_waits_for_an_operator(self):
        # Never auto-retry an active task after an interruption: the request may already have
        # consumed budget and reached the target.
        task_id = self.created[0]["task_id"]
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            connection = workflow.store.connection
            workflow.store.start_task_with_run(task_id, model="scripted-1")
            sessions = AgentSessionStore(connection, self.lab.engagement_id, lease_seconds=-1.0)
            session_id = sessions.create(agent="scope-analyst", task_id=task_id)
            sessions.transition(session_id, "running")
            from core.execution_ledger import ExecutionLedger
            ledger = ExecutionLedger(connection, lease_seconds=-1.0)
            execution_id = ledger.create(
                engagement_id=self.lab.engagement_id, kind="http", tool_id="active-http",
                execution_profile="safe", task_id=task_id)
            ledger.authorize(execution_id, {"decision": "allow", "source": "test"})
            ledger.start(execution_id)
            ledger.mark_dispatched(execution_id)
            connection.commit()

        _, registry, _ = self.lab.provider(delay=0.02)
        scheduler = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=4, task_timeout_seconds=30))
        recovery = scheduler.recover()
        self.assertIn(task_id, recovery["held_for_operator"])
        self.assertNotIn(task_id, recovery["requeued_tasks"])
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            status = workflow.store.connection.execute(
                "SELECT status FROM tasks WHERE task_id=?", (task_id,)).fetchone()["status"]
        self.assertEqual(status, "needs_operator")

    def test_a_partially_completed_engagement_resumes_where_it_stopped(self):
        _, registry, first_probe = self.lab.provider(delay=0.3)
        token = CancellationToken()
        started = threading.Event()

        def responder(request):
            started.set()
            time.sleep(0.2)
            return handoff_for(request)

        _, registry, first_probe = self.lab.provider(responder, delay=0.0)
        scheduler = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry, cancellation=token,
            options=SchedulerOptions(max_workers=1, task_timeout_seconds=30))
        canceller = threading.Thread(target=lambda: (started.wait(5), token.cancel("stop")))
        canceller.start()
        first = scheduler.run()
        canceller.join(timeout=5)
        self.assertEqual(first["status"], "cancelled")
        completed_first = {item["task_key"] for item in first["workflow_status"]["tasks"]
                           if item["status"] == "completed"}
        self.assertTrue(completed_first)
        self.assertLess(len(completed_first), len(PARALLEL_PLAN["tasks"]))

        # A new scheduler over the same persisted state finishes the rest and repeats nothing.
        _, resume_registry, resume_probe = self.lab.provider(delay=0.02)
        second = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=resume_registry,
            options=SchedulerOptions(max_workers=4, task_timeout_seconds=30)).run()
        self.assertEqual(second["status"], "completed")
        self.assertEqual(resume_probe.total,
                         len(PARALLEL_PLAN["tasks"]) - len(completed_first))


class SharedBudgetTests(unittest.TestCase):
    """Mandatory test 9: the HTTP budget is shared and spent atomically."""

    def setUp(self):
        self.lab = EngagementLab(rules={"max_requests_per_engagement": 5})
        self.addCleanup(self.lab.close)

    def test_concurrent_reservations_cannot_overspend_the_quota(self):
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            limits = load_limits(json.loads(workflow.store.connection.execute(
                "SELECT rules_json FROM engagements WHERE engagement_id=?",
                (self.lab.engagement_id,)).fetchone()["rules_json"]))
        self.assertEqual(limits.max_requests_per_engagement, 5)

        granted, refused = [], []
        lock = threading.Lock()
        barrier = threading.Barrier(12)

        def claim():
            # Each thread needs its own connection: a sqlite3 connection belongs to one thread.
            with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
                ledger = BudgetLedger(workflow.store.connection)
                barrier.wait(timeout=20)            # maximise real contention
                try:
                    reservation = ledger.reserve(self.lab.engagement_id, limits)
                except BudgetExhausted:
                    with lock:
                        refused.append(1)
                    return
                ledger.mark_dispatched(reservation)
                ledger.settle(reservation)
                with lock:
                    granted.append(reservation)

        threads = [threading.Thread(target=claim) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)

        self.assertEqual(len(granted), 5, f"quota of 5 granted {len(granted)} reservations")
        self.assertEqual(len(refused), 7)
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            usage = BudgetLedger(workflow.store.connection).consumption(self.lab.engagement_id)
        self.assertEqual(usage["spent"], 5)
        self.assertEqual(usage["reserved"], 0)

    def test_an_undispatched_reservation_returns_to_the_pool(self):
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            connection = workflow.store.connection
            limits = load_limits(json.loads(connection.execute(
                "SELECT rules_json FROM engagements WHERE engagement_id=?",
                (self.lab.engagement_id,)).fetchone()["rules_json"]))
            ledger = BudgetLedger(connection)
            reservation = ledger.reserve(self.lab.engagement_id, limits)
            self.assertEqual(ledger.remaining(self.lab.engagement_id, limits), 4)
            ledger.release(reservation)
            self.assertEqual(ledger.remaining(self.lab.engagement_id, limits), 5)

    def test_a_dispatched_reservation_is_charged_even_if_it_then_fails(self):
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            connection = workflow.store.connection
            limits = load_limits(json.loads(connection.execute(
                "SELECT rules_json FROM engagements WHERE engagement_id=?",
                (self.lab.engagement_id,)).fetchone()["rules_json"]))
            ledger = BudgetLedger(connection)
            reservation = ledger.reserve(self.lab.engagement_id, limits)
            ledger.mark_dispatched(reservation)
            # The target may already have seen it, so release must charge, not refund.
            ledger.release(reservation)
            self.assertEqual(ledger.consumption(self.lab.engagement_id)["spent"], 1)
            self.assertEqual(ledger.remaining(self.lab.engagement_id, limits), 4)

    def test_no_quota_configured_means_no_cumulative_limit(self):
        with EngagementLab(engagement_id="eng-unlimited") as lab:
            with Workflow(lab.db, project_root=lab.root) as workflow:
                connection = workflow.store.connection
                limits = load_limits(json.loads(connection.execute(
                    "SELECT rules_json FROM engagements WHERE engagement_id=?",
                    (lab.engagement_id,)).fetchone()["rules_json"]))
                self.assertIsNone(limits.max_requests_per_engagement)
                ledger = BudgetLedger(connection)
                self.assertIsNone(ledger.remaining(lab.engagement_id, limits))
                for _ in range(40):
                    reservation = ledger.reserve(lab.engagement_id, limits)
                    ledger.mark_dispatched(reservation)
                    ledger.settle(reservation)
                self.assertEqual(ledger.consumption(lab.engagement_id)["spent"], 40)


class SharedIntelligenceTests(unittest.TestCase):
    """Mandatory test 4: specialists see each other's discoveries."""

    def setUp(self):
        self.lab = EngagementLab()
        self.addCleanup(self.lab.close)
        self.lab.create_plan()

    def test_a_later_specialist_receives_what_earlier_ones_published(self):
        seen: dict = {}
        lock = threading.Lock()

        def responder(request):
            context = task_context(request)
            key = context["task"].get("task_key")
            with lock:
                seen[key] = context.get("shared_intelligence", {}).get("discoveries", {})
            publications = {
                "web-surface": [{"kind": "endpoint", "key": "/login",
                                 "asset": "app.example.test",
                                 "payload": {"method": "GET"}, "confidence": 0.8}],
                "api-surface": [{"kind": "endpoint", "key": "/api/v1/orders",
                                 "asset": "app.example.test",
                                 "payload": {"method": "GET"}, "confidence": 0.8},
                                {"kind": "parameter", "key": "/api/v1/orders#order_id",
                                 "asset": "app.example.test",
                                 "payload": {"location": "query"}, "confidence": 0.7}],
                "js-surface": [{"kind": "technology", "key": "react",
                                "asset": "app.example.test",
                                "payload": {"source": "bundle"}, "confidence": 0.6}],
            }
            return handoff_for(request, discoveries=publications.get(key))

        _, registry, _ = self.lab.provider(responder, delay=0.05)
        result = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=4, task_timeout_seconds=30)).run()
        self.assertEqual(result["status"], "completed")
        # The last task depends on all three publishers, so it must have seen their work.
        consolidated = seen["consolidate"]
        endpoints = {item["key"] for item in consolidated.get("endpoint", [])}
        self.assertEqual(endpoints, {"/login", "/api/v1/orders"})
        self.assertIn("react", {item["key"] for item in consolidated.get("technology", [])})
        self.assertIn("/api/v1/orders#order_id",
                      {item["key"] for item in consolidated.get("parameter", [])})
        # The first task ran before anything was published, so it saw nothing.
        self.assertEqual(seen["scope"], {})
        self.assertEqual(result["discoveries"]["by_kind"],
                         {"endpoint": 2, "parameter": 1, "technology": 1})

    def test_the_same_discovery_from_two_agents_is_stored_once(self):
        duplicate = [{"kind": "endpoint", "key": "/shared", "asset": "app.example.test",
                      "payload": {"method": "GET"}, "confidence": 0.5}]

        def responder(request):
            context = task_context(request)
            key = context["task"].get("task_key")
            if key in ("web-surface", "api-surface", "js-surface"):
                return handoff_for(request, discoveries=duplicate)
            return handoff_for(request)

        _, registry, _ = self.lab.provider(responder, delay=0.05)
        result = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=4, task_timeout_seconds=30)).run()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["discoveries"]["by_kind"], {"endpoint": 1})
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            bus = DiscoveryBus(workflow.store.connection, self.lab.engagement_id)
            records = bus.query(kind="endpoint")
        self.assertEqual(len(records), 1)

    def test_a_discovery_outside_the_task_scope_is_refused(self):
        def responder(request):
            context = task_context(request)
            if context["task"].get("task_key") == "web-surface":
                return handoff_for(request, discoveries=[
                    {"kind": "endpoint", "key": "/elsewhere",
                     "asset": "not-in-scope.example.test", "payload": {}},
                    {"kind": "endpoint", "key": "/ok", "asset": "app.example.test",
                     "payload": {}}])
            return handoff_for(request)

        _, registry, _ = self.lab.provider(responder, delay=0.02)
        result = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=4, task_timeout_seconds=30)).run()
        self.assertEqual(result["status"], "completed")
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            bus = DiscoveryBus(workflow.store.connection, self.lab.engagement_id)
            keys = {item["key"] for item in bus.query(kind="endpoint")}
        self.assertEqual(keys, {"/ok"},
                         "a specialist published outside its assigned scope subset")

    def test_a_discovery_citing_unknown_evidence_is_refused(self):
        def responder(request):
            context = task_context(request)
            if context["task"].get("task_key") == "web-surface":
                return handoff_for(request, discoveries=[
                    {"kind": "endpoint", "key": "/fabricated", "asset": "app.example.test",
                     "payload": {}, "evidence_refs": ["ev_does_not_exist"]}])
            return handoff_for(request)

        _, registry, _ = self.lab.provider(responder, delay=0.02)
        TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=4, task_timeout_seconds=30)).run()
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            bus = DiscoveryBus(workflow.store.connection, self.lab.engagement_id)
            self.assertEqual(bus.query(kind="endpoint"), [])

    def test_subscribers_read_each_discovery_once(self):
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            bus = DiscoveryBus(workflow.store.connection, self.lab.engagement_id)
            for index in range(3):
                bus.publish(kind="endpoint", key=f"/r{index}", asset="app.example.test",
                            published_by="recon-agent", payload={"i": index})
            first = bus.consume("api-security-agent")
            self.assertEqual(len(first), 3)
            self.assertEqual(bus.consume("api-security-agent"), [])
            bus.publish(kind="endpoint", key="/r3", asset="app.example.test",
                        published_by="recon-agent", payload={"i": 3})
            second = bus.consume("api-security-agent")
            self.assertEqual([item["key"] for item in second], ["/r3"])
            # A different subscriber still sees the full history.
            self.assertEqual(len(bus.consume("auth-agent")), 4)


if __name__ == "__main__":
    unittest.main()
