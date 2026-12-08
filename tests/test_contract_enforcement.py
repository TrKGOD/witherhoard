"""Mandatory tests 14, 15, 19 and 20.

14. Skill Binding: a valid tag selects a Skill; an invalid one is refused — the gate is never
    widened to accept a Skill that does not exist.
15. Schemas: every field the planning contract promises is accepted, and every invalid shape is
    rejected.
19. Recovery of an incomplete engagement: interrupted sessions, executions and reservations are
    reconciled rather than blindly retried.
20. End-to-end orchestrator execution: plan, then run it concurrently, with real gates.
"""
from __future__ import annotations

import json
import time
import unittest

from core.agents.session import AgentSessionStore
from core.budget import BudgetLedger
from core.dispatch import DispatchError, dispatch_task
from core.execution_policy import load_limits
from core.orchestration import Workflow, WorkflowError
from core.planning_contract import (build_vocabulary, mandatory_groups, plan_feedback,
                                    render_feedback, validate_requirement_tables)
from core.scheduler import SchedulerOptions, TaskScheduler
from tests.scheduler_lab import PARALLEL_PLAN, EngagementLab, handoff_for


class SkillBindingTests(unittest.TestCase):
    """Mandatory test 14. The gate fails closed: no Skill selected means no specialist runs."""

    def setUp(self):
        self.lab = EngagementLab(engagement_id="eng-binding")
        self.addCleanup(self.lab.close)
        self.lab.approve()

    def test_the_vocabulary_comes_from_the_registry_not_from_a_prompt(self):
        vocabulary = build_vocabulary()
        self.assertIn("scope-analyst", vocabulary["agents"])
        tags = vocabulary["agents"]["scope-analyst"]["by_domain"]["web"]["valid_skill_tags"]
        self.assertIn("authorization", tags)
        # The tag the planner actually emitted in the reported failure does not exist.
        self.assertNotIn("scope-analysis", tags)

    def test_the_requirement_tables_only_name_registered_tags_and_agents(self):
        validate_requirement_tables()          # raises if a table drifted from the registry

    def test_a_valid_tag_binds_and_the_specialist_runs(self):
        self.lab.create_plan(PARALLEL_PLAN)
        _, registry, probe = self.lab.provider(delay=0.01)
        result = TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=4, task_timeout_seconds=30)).run()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(probe.total, len(PARALLEL_PLAN["tasks"]))

    def test_an_unregistered_tag_is_refused_with_the_real_vocabulary(self):
        problems = plan_feedback(
            {"tasks": [{"task_key": "scope-verification", "agent": "scope-analyst",
                        "domain": "web", "skill_tags": ["scope-analysis"],
                        "objective": "Verify scope",
                        "completion_criteria": ["done"],
                        "scope_subset": ["app.example.test"]}]},
            allowed_assets=["app.example.test"])
        self.assertTrue(problems)
        rendered = render_feedback(problems)
        self.assertIn("scope-analysis", rendered)
        self.assertIn("authorization", rendered,
                      "the correction did not name the tags that do exist")

    def test_dispatch_refuses_a_task_whose_tag_selects_no_skill(self):
        """The hard gate, at dispatch time, on a task that reached the database."""
        self.lab.create_plan({"tasks": [
            {"task_key": "scope", "agent": "scope-analyst", "domain": "web",
             "skill_tags": ["authorization"], "objective": "Verify authorization",
             "completion_criteria": ["done"], "scope_subset": ["app.example.test"]}]})
        row = self.lab.workflow.store.connection.execute(
            "SELECT task_id FROM tasks WHERE engagement_id=?",
            (self.lab.engagement_id,)).fetchone()
        _, registry, _ = self.lab.provider(delay=0.0)
        with self.assertRaises(DispatchError) as caught:
            dispatch_task(self.lab.workflow, row["task_id"], "scripted-1",
                          provider_registry=registry, domain="web",
                          tags=["no-such-methodology"])
        self.assertIn("Skill", str(caught.exception))

    def test_mandatory_groups_are_declared_per_agent_and_mode(self):
        passive = mandatory_groups("scope-analyst", False)
        self.assertTrue(passive, "scope analysis has no mandatory tag group")
        self.assertTrue(all(isinstance(group, set) for group in passive))


class PlanSchemaTests(unittest.TestCase):
    """Mandatory test 15. One planning contract: the promised fields, and the refusals."""

    def setUp(self):
        self.lab = EngagementLab(engagement_id="eng-schema")
        self.addCleanup(self.lab.close)
        self.lab.approve()

    FULL_PLAN = {
        "plan_rationale": "Authorization first, then surface mapping.",
        "assumptions": ["The staging host mirrors production routing."],
        "limitations": ["No cumulative request quota is configured for this engagement."],
        "tasks": [
            {"task_key": "scope", "agent": "scope-analyst", "domain": "web",
             "skill_tags": ["authorization"], "objective": "Verify written authorization",
             "completion_criteria": ["Authorization reference confirmed"],
             "justification": "Nothing may run before scope is verified.",
             "limitations": ["Cannot confirm subdomain ownership from passive data alone."],
             "priority": 1, "parallel_group": "pre-flight",
             "scope_subset": ["app.example.test"]},
            {"task_key": "surface", "agent": "enumeration-agent", "domain": "web",
             "skill_tags": ["routes"], "objective": "Map routes and forms",
             "completion_criteria": ["Routes enumerated"], "depends_on": ["scope"],
             "justification": "Routes are the input to every later investigation.",
             "priority": 2, "scope_subset": ["app.example.test"]},
        ],
    }

    def test_every_field_the_contract_promises_is_accepted(self):
        """The reported contradiction: the prompt asked for limitations, the schema refused."""
        self.assertEqual(plan_feedback(self.FULL_PLAN,
                                       allowed_assets=["app.example.test"]), [])
        created = self.lab.workflow.create_plan(self.lab.engagement_id, self.FULL_PLAN)
        self.assertEqual(len(created), 2)

    def test_task_level_limitations_and_justifications_survive_persistence(self):
        self.lab.workflow.create_plan(self.lab.engagement_id, self.FULL_PLAN)
        row = self.lab.workflow.store.connection.execute(
            "SELECT input_json FROM tasks WHERE engagement_id=? AND "
            "json_extract(input_json,'$.task_key')='scope'",
            (self.lab.engagement_id,)).fetchone()
        stored = json.loads(row["input_json"])
        self.assertEqual(stored["justification"],
                         "Nothing may run before scope is verified.")
        self.assertTrue(stored["limitations"])

    def test_an_unknown_task_field_is_still_rejected(self):
        """Widening the contract must not make it permissive."""
        plan = json.loads(json.dumps(self.FULL_PLAN))
        plan["tasks"][0]["exploit_now"] = True
        problems = plan_feedback(plan, allowed_assets=["app.example.test"])
        self.assertTrue(problems, "an unknown task field was accepted")
        self.assertIn("exploit_now", render_feedback(problems))

    def test_an_out_of_range_priority_is_rejected(self):
        plan = json.loads(json.dumps(self.FULL_PLAN))
        plan["tasks"][0]["priority"] = 9
        self.assertTrue(plan_feedback(plan, allowed_assets=["app.example.test"]))

    def test_a_dependency_on_a_task_that_does_not_exist_is_rejected(self):
        plan = json.loads(json.dumps(self.FULL_PLAN))
        plan["tasks"][1]["depends_on"] = ["never-planned"]
        problems = plan_feedback(plan, allowed_assets=["app.example.test"])
        self.assertTrue(problems)
        self.assertIn("never-planned", render_feedback(problems))

    def test_a_dependency_cycle_is_rejected(self):
        plan = json.loads(json.dumps(self.FULL_PLAN))
        plan["tasks"][0]["depends_on"] = ["surface"]
        self.assertTrue(plan_feedback(plan, allowed_assets=["app.example.test"]))

    def test_an_asset_outside_the_engagement_is_rejected(self):
        plan = json.loads(json.dumps(self.FULL_PLAN))
        plan["tasks"][0]["scope_subset"] = ["evil.example.com"]
        problems = plan_feedback(plan, allowed_assets=["app.example.test"])
        self.assertTrue(problems)
        self.assertIn("evil.example.com", render_feedback(problems))

    def test_the_deterministic_backstop_rejects_it_too(self):
        """Even if the contract were bypassed, create_plan still refuses out-of-scope work."""
        plan = json.loads(json.dumps(self.FULL_PLAN))
        plan["tasks"][0]["scope_subset"] = ["evil.example.com"]
        with self.assertRaises(WorkflowError) as caught:
            self.lab.workflow.create_plan(self.lab.engagement_id, plan)
        self.assertIn("scope", str(caught.exception).lower())

    def test_a_missing_completion_criterion_is_rejected(self):
        plan = json.loads(json.dumps(self.FULL_PLAN))
        del plan["tasks"][0]["completion_criteria"]
        self.assertTrue(plan_feedback(plan, allowed_assets=["app.example.test"]))

    def test_a_plan_with_no_tasks_is_rejected(self):
        self.assertTrue(plan_feedback({"tasks": []}, allowed_assets=["app.example.test"]))


class RecoveryTests(unittest.TestCase):
    """Mandatory test 19: an interrupted engagement is reconciled, never blindly resumed."""

    def setUp(self):
        self.lab = EngagementLab(engagement_id="eng-recovery")
        self.addCleanup(self.lab.close)
        self.lab.approve()
        self.lab.create_plan(PARALLEL_PLAN)

    def _scheduler(self, registry, **kwargs):
        return TaskScheduler(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            options=SchedulerOptions(max_workers=2, task_timeout_seconds=30, **kwargs))

    def test_a_lease_expired_session_is_marked_interrupted_not_running(self):
        connection = self.lab.workflow.store.connection
        sessions = AgentSessionStore(connection, self.lab.engagement_id)
        session_id = sessions.create(agent="enumeration-agent", task_id=None, worker_id="dead")
        sessions.transition(session_id, "running")
        connection.execute(
            "UPDATE agent_sessions SET lease_expires_epoch=? WHERE session_id=?",
            (time.time() - 60, session_id))
        connection.commit()

        _, registry, _ = self.lab.provider(delay=0.01)
        report = self._scheduler(registry).recover()
        self.assertGreaterEqual(len(report["sessions"]), 1)
        self.assertEqual(sessions.get(session_id)["status"], "interrupted")

    def test_an_orphaned_budget_reservation_is_settled(self):
        connection = self.lab.workflow.store.connection
        limits = load_limits({"requests_per_second": 5,
                              "max_requests_per_engagement": 10})
        ledger = BudgetLedger(connection, owner="dead-worker")
        reservation = ledger.reserve(self.lab.engagement_id, limits)
        connection.execute(
            "UPDATE budget_reservations SET created_at=? WHERE reservation_id=?",
            ("2020-01-01T00:00:00Z", reservation))
        connection.commit()
        self.assertEqual(ledger.consumption(self.lab.engagement_id)["in_flight"], 1)

        _, registry, _ = self.lab.provider(delay=0.01)
        report = self._scheduler(registry).recover()
        self.assertGreaterEqual(len(report["budget_reservations"]), 1)
        self.assertEqual(ledger.consumption(self.lab.engagement_id)["in_flight"], 0,
                         "an orphaned reservation still holds capacity after recovery")

    def test_recovery_holds_a_task_whose_request_may_already_have_been_sent(self):
        """CLAUDE.md: never auto-retry an active task without reconciling broker logs first."""
        _, registry, _ = self.lab.provider(delay=0.01)
        report = self._scheduler(registry).recover()
        self.assertIn("held_for_operator", report)
        self.assertIn("requeued_tasks", report)

    def test_an_engagement_resumes_and_finishes_after_an_interruption(self):
        """Run, interrupt mid-DAG, then resume: the rest of the work completes."""
        _, registry, probe = self.lab.provider(delay=0.02)
        first = self._scheduler(registry, max_tasks=2).run()
        self.assertEqual(first["tasks_executed"], 2)
        self.assertEqual(first["stop_reason"], "max_tasks")

        _, registry2, probe2 = self.lab.provider(delay=0.02)
        second = self._scheduler(registry2, recover_interrupted=True).run()
        self.assertEqual(second["status"], "completed")
        self.assertEqual(probe.total + probe2.total, len(PARALLEL_PLAN["tasks"]),
                         "resuming re-ran work that had already completed")


class EndToEndOrchestratorTests(unittest.TestCase):
    """Mandatory test 20: plan with the planner, then execute it concurrently."""

    PLAN_REPLY = {
        "plan_rationale": "Verify scope, then map the surface in parallel.",
        "limitations": ["Scripted reasoning backend: no target interaction took place."],
        "tasks": PARALLEL_PLAN["tasks"],
    }

    def setUp(self):
        self.lab = EngagementLab(engagement_id="eng-e2e")
        self.addCleanup(self.lab.close)
        self.lab.approve()

    def test_the_orchestrator_plans_and_then_executes_concurrently(self):
        from core.llm_orchestrator import run_orchestrator
        from core.orchestrator.controller import run_adaptive_engagement

        def responder(request):
            # The planner call has no TASK_CONTEXT; specialist calls do.
            if "TASK_CONTEXT" not in request.context:
                return json.dumps(self.PLAN_REPLY)
            return handoff_for(request)

        _, registry, probe = self.lab.provider(responder, delay=0.12)
        result = run_orchestrator(
            self.lab.workflow, self.lab.engagement_id, "scripted-1",
            provider_registry=registry, scheduler=run_adaptive_engagement)

        self.assertEqual(len(result["plan"]["tasks"]), len(PARALLEL_PLAN["tasks"]))
        execution = result["dispatch"]
        self.assertEqual(execution["status"], "completed")
        self.assertEqual(probe.total, len(PARALLEL_PLAN["tasks"]) + 1,
                         "the planner call plus one call per task should have been made")
        self.assertGreaterEqual(probe.max_active, 2,
                                "the end-to-end run never had two specialists active at once")
        evidence = execution["concurrency_evidence"]
        self.assertGreaterEqual(evidence["peak_simultaneous_sessions"], 2)
        self.assertTrue(evidence["overlapping_pairs"],
                        "no persisted session windows overlapped")


if __name__ == "__main__":
    unittest.main()
