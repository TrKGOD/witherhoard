"""Mandatory test 17: the Broker's limits hold when many agents run at once.

Parallel execution is only safe if the controls are enforced where the requests are actually
serialised — in the database — rather than in a single process's memory. These tests run real
threads, each with its own SQLite connection, against the real slot lease, the real scope
validator and the real budget ledger. The property under test is the one the mission states:
*parallel execution cannot bypass individual or global limits.*
"""
from __future__ import annotations

import threading
import time
import unittest

from core.active_executor import (ActiveExecutionError, _acquire_slot, _release_slot,
                                  _validate_request_scope)
from core.budget import BudgetExhausted, BudgetLedger
from core.execution_policy import MAX_REQUESTS_PER_SECOND, load_limits
from core.orchestration import Workflow
from tests.scheduler_lab import EngagementLab


class _Harness:
    """Runs a callable on N threads that all start together."""

    def __init__(self, lab, workers):
        self.lab = lab
        self.workers = workers
        self.barrier = threading.Barrier(workers)
        self.results: list = []
        self.errors: list = []
        self.lock = threading.Lock()

    def run(self, body):
        def worker(index):
            workflow = Workflow(self.lab.db, project_root=self.lab.root)
            try:
                self.barrier.wait(timeout=30)
                outcome = body(index, workflow.store.connection)
                with self.lock:
                    self.results.append(outcome)
            except Exception as exc:                      # recorded, never swallowed
                with self.lock:
                    self.errors.append(exc)
            finally:
                workflow.close()

        threads = [threading.Thread(target=worker, args=(index,))
                   for index in range(self.workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)
        return self.results, self.errors


class _ConnectionMixin:
    def connect(self, lab=None):
        """A connection of our own, closed before the temporary engagement is removed."""
        workflow = Workflow((lab or self.lab).db, project_root=(lab or self.lab).root)
        self.addCleanup(workflow.close)
        return workflow.store.connection


class SlotConcurrencyTests(_ConnectionMixin, unittest.TestCase):
    """The execution slot is a database lease, so it binds every thread and process."""

    def setUp(self):
        self.lab = EngagementLab(engagement_id="eng-broker")
        self.addCleanup(self.lab.close)
        self.lab.approve()

    def _held(self, connection) -> int:
        return connection.execute(
            "SELECT COUNT(*) AS n FROM execution_slots WHERE engagement_id=?",
            (self.lab.engagement_id,)).fetchone()["n"]

    def test_no_more_slots_are_held_than_target_concurrency_allows(self):
        limit, workers = 2, 8
        peak = []

        def body(_index, connection):
            token = _acquire_slot(connection, self.lab.engagement_id,
                                  requests_per_second=MAX_REQUESTS_PER_SECOND,
                                  concurrency=limit, lease_seconds=20)
            try:
                observed = self._held(connection)
                peak.append(observed)
                time.sleep(0.05)              # hold it, so an overrun would be visible
                return observed
            finally:
                _release_slot(connection, self.lab.engagement_id, token)

        results, errors = _Harness(self.lab, workers).run(body)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), workers)
        self.assertLessEqual(max(peak), limit,
                             f"{max(peak)} slots were held at once with a limit of {limit}")
        self.assertEqual(self._held(self.connect()), 0,
                         "a slot was left behind after every request finished")

    def test_raising_concurrency_does_not_raise_the_request_rate(self):
        """The security-relevant separation: overlap more, never send faster."""
        rate, workers = 5.0, 6
        starts = []
        lock = threading.Lock()

        def body(_index, connection):
            token = _acquire_slot(connection, self.lab.engagement_id,
                                  requests_per_second=rate, concurrency=4, lease_seconds=20)
            with lock:
                starts.append(time.monotonic())
            _release_slot(connection, self.lab.engagement_id, token)
            return True

        _, errors = _Harness(self.lab, workers).run(body)
        self.assertEqual(errors, [])
        ordered = sorted(starts)
        span = ordered[-1] - ordered[0]
        minimum = (workers - 1) / rate
        self.assertGreaterEqual(round(span, 3), round(minimum * 0.9, 3),
                                f"{workers} requests started within {span:.3f}s, faster than "
                                f"{rate}/s allows ({minimum:.3f}s minimum)")

    def test_a_dead_workers_slot_is_reclaimed_rather_than_lost_forever(self):
        connection = self.connect()
        # A slot whose lease has already expired: the worker that held it died.
        connection.execute(
            """INSERT INTO execution_slots(slot_token,engagement_id,owner,acquired_epoch,
               expires_epoch) VALUES(?,?,?,?,?)""",
            ("dead-token", self.lab.engagement_id, "pid-dead",
             time.time() - 100, time.time() - 50))
        connection.commit()

        token = _acquire_slot(connection, self.lab.engagement_id, requests_per_second=5.0,
                              concurrency=1, lease_seconds=10)
        self.assertIsNotNone(token)
        remaining = connection.execute(
            "SELECT slot_token FROM execution_slots WHERE engagement_id=?",
            (self.lab.engagement_id,)).fetchall()
        self.assertEqual([row["slot_token"] for row in remaining], [token])
        _release_slot(connection, self.lab.engagement_id, token)

    def test_a_held_slot_makes_a_competing_request_time_out_rather_than_proceed(self):
        """Fail closed: if capacity never frees, the request is refused, not sent anyway."""
        holder = self.connect()
        waiter = self.connect()
        token = _acquire_slot(holder, self.lab.engagement_id, requests_per_second=5.0,
                              concurrency=1, lease_seconds=60)
        try:
            with self.assertRaises(ActiveExecutionError):
                _acquire_slot(waiter, self.lab.engagement_id, requests_per_second=5.0,
                              concurrency=1, lease_seconds=60, deadline_seconds=0.5)
        finally:
            _release_slot(holder, self.lab.engagement_id, token)


class ScopeUnderConcurrencyTests(_ConnectionMixin, unittest.TestCase):
    """Scope is validated per request, so no amount of parallelism widens it."""

    def setUp(self):
        self.lab = EngagementLab(engagement_id="eng-scope-conc")
        self.addCleanup(self.lab.close)
        self.lab.approve()
        self.scope = {"allowed_domains": ["app.example.test"]}

    def test_every_thread_is_refused_the_same_out_of_scope_host(self):
        workers = 10

        def body(index, _connection):
            try:
                _validate_request_scope("https://evil.example.com/" + str(index),
                                        self.scope, ["app.example.test"])
                return "allowed"
            except ActiveExecutionError as exc:
                return str(exc)

        results, errors = _Harness(self.lab, workers).run(body)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), workers)
        self.assertNotIn("allowed", results,
                         "an out-of-scope host was accepted on at least one thread")

    def test_a_task_scope_subset_still_binds_under_concurrency(self):
        """An in-scope asset outside *this task's* subset is still refused on every thread."""
        lab = EngagementLab(engagement_id="eng-subset",
                            assets=("app.example.test", "api.example.test"))
        self.addCleanup(lab.close)
        lab.approve()
        scope = {"allowed_domains": ["app.example.test", "api.example.test"]}
        workers = 8

        def body(_index, _connection):
            try:
                _validate_request_scope("https://api.example.test/orders", scope,
                                        ["app.example.test"])   # subset excludes api.*
                return "allowed"
            except ActiveExecutionError:
                return "refused"

        results, errors = _Harness(lab, workers).run(body)
        self.assertEqual(errors, [])
        self.assertEqual(set(results), {"refused"})


class BudgetUnderConcurrencyTests(_ConnectionMixin, unittest.TestCase):
    """A request quota, when the operator sets one, is global and atomic."""

    def setUp(self):
        self.lab = EngagementLab(engagement_id="eng-budget-conc",
                                 rules={"max_requests_per_engagement": 6})
        self.addCleanup(self.lab.close)
        self.lab.approve()

    def test_the_quota_is_never_exceeded_however_many_agents_compete(self):
        quota, workers = 6, 20
        limits = load_limits({"requests_per_second": 5,
                              "max_requests_per_engagement": quota})
        self.assertTrue(limits.has_request_quota)

        def body(index, connection):
            ledger = BudgetLedger(connection, owner=f"worker-{index}")
            try:
                reservation = ledger.reserve(self.lab.engagement_id, limits)
            except BudgetExhausted:
                return "refused"
            ledger.mark_dispatched(reservation)
            ledger.settle(reservation)
            return "reserved"

        results, errors = _Harness(self.lab, workers).run(body)
        self.assertEqual(errors, [])
        self.assertEqual(results.count("reserved"), quota,
                         f"{results.count('reserved')} requests were charged against a "
                         f"quota of {quota}")
        self.assertEqual(results.count("refused"), workers - quota)

        ledger = BudgetLedger(self.connect())
        consumption = ledger.consumption(self.lab.engagement_id)
        self.assertEqual(consumption["spent"], quota)
        self.assertEqual(consumption["in_flight"], 0, "a reservation was left in flight")
        self.assertEqual(ledger.remaining(self.lab.engagement_id, limits), 0)

    def test_an_engagement_without_a_quota_is_not_given_one_by_concurrency(self):
        """CLAUDE.md: there is no cumulative per-engagement HTTP request quota by default."""
        limits = load_limits({"requests_per_second": 5})
        self.assertFalse(limits.has_request_quota)

        def body(index, connection):
            ledger = BudgetLedger(connection, owner=f"worker-{index}")
            reservation = ledger.reserve(self.lab.engagement_id, limits)
            ledger.mark_dispatched(reservation)
            ledger.settle(reservation)
            return "reserved"

        results, errors = _Harness(self.lab, 12).run(body)
        self.assertEqual(errors, [])
        self.assertEqual(results.count("reserved"), 12)


if __name__ == "__main__":
    unittest.main()
