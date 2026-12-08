"""Autonomous task generation and adaptive replanning, end to end.

Mandatory tests 5, 6, 7 and 20: an agent proposes work, the orchestrator adjudicates it
deterministically, the new task actually runs, and the loop replans on new evidence without
ever letting a proposal widen what the engagement is allowed to do.
"""
from __future__ import annotations

import json
import unittest

from core.intelligence.bus import DiscoveryBus
from core.orchestration import Workflow
from core.orchestrator import AdaptiveOrchestrator, ProposalAdjudicator
from core.scheduler import SchedulerOptions
from tests.scheduler_lab import EngagementLab, handoff_for, task_context

#: A minimal two-stage plan: the second stage is where proposals come from.
SMALL_PLAN = {
    "tasks": [
        {"task_key": "scope", "agent": "scope-analyst", "domain": "web",
         "skill_tags": ["authorization"], "objective": "Verify authorization",
         "completion_criteria": ["Authorization confirmed"], "priority": 1,
         "scope_subset": ["app.example.test"]},
        {"task_key": "enumerate", "agent": "enumeration-agent", "domain": "api",
         "skill_tags": ["api-schema"], "objective": "Map API operations",
         "completion_criteria": ["Operations enumerated"], "depends_on": ["scope"],
         "priority": 2, "scope_subset": ["app.example.test"]},
    ]
}

AUTH_PROPOSAL = {
    "task_key": "authorization-review",
    "agent": "vulnerability-agent",
    "objective": "Investigate object-level authorization on the enumerated order endpoints",
    "justification": "The enumerated API exposes a client-supplied order_id with no visible "
                     "tenant binding, which is an object-authorization lead.",
    "completion_criteria": ["Authorization hypothesis assessed against supplied evidence"],
    "domain": "api",
    "skill_tags": ["object-authorization"],
    "scope_subset": ["app.example.test"],
    "evidence_refs": [],
    "priority": 2,
}


def _responder(proposals_for=("enumerate",), discoveries_for=None, proposal=None):
    """A scripted specialist that proposes follow-up work from one named task."""
    discoveries_for = discoveries_for or {}

    def responder(request):
        context = task_context(request)
        key = context["task"].get("task_key")
        follow_ups = [proposal or AUTH_PROPOSAL] if key in proposals_for else None
        return handoff_for(request, discoveries=discoveries_for.get(key),
                           follow_ups=follow_ups)

    return responder


class AutonomousTaskGenerationTests(unittest.TestCase):
    """Mandatory test 5: an agent's proposal becomes a real task and runs."""

    def setUp(self):
        self.lab = EngagementLab(engagement_id="eng-adaptive")
        self.addCleanup(self.lab.close)
        self.lab.create_plan(SMALL_PLAN)

    def _orchestrator(self, registry, **kwargs):
        return AdaptiveOrchestrator(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry,
            scheduler_options=SchedulerOptions(max_workers=3, task_timeout_seconds=30),
            **kwargs)

    def test_a_proposed_task_is_created_and_executed_in_a_later_cycle(self):
        _, registry, probe = self.lab.provider(_responder(), delay=0.02)
        result = self._orchestrator(registry, max_cycles=4).run()

        accepted = [item for item in result["proposals"] if item["decision"] == "accepted"]
        self.assertEqual(len(accepted), 1)
        self.assertEqual(accepted[0]["task_key"], "authorization-review")
        self.assertEqual(accepted[0]["agent"], "vulnerability-agent")
        self.assertIn("order_id", accepted[0]["justification"])
        self.assertIsNotNone(accepted[0]["created_task_id"])
        self.assertEqual(accepted[0]["depth"], 1)

        # The proposed task really ran: three provider calls, not two.
        statuses = {task["task_key"]: task["status"]
                    for task in result["final_observation"]["tasks"]}
        self.assertEqual(statuses["authorization-review"], "completed")
        self.assertEqual(probe.total, 3)
        self.assertEqual(result["status"], "completed")

    def test_the_proposed_task_records_its_origin_and_depends_on_its_evidence(self):
        _, registry, _ = self.lab.provider(_responder(), delay=0.02)
        self._orchestrator(registry, max_cycles=4).run()
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            row = workflow.store.connection.execute(
                "SELECT input_json FROM tasks WHERE engagement_id=? AND "
                "json_extract(input_json,'$.task_key')=?",
                (self.lab.engagement_id, "authorization-review")).fetchone()
        data = json.loads(row["input_json"])
        self.assertEqual(data["origin"], "agent_proposal")
        self.assertEqual(data["origin_agent"], "enumeration-agent")
        self.assertEqual(data["depends_on"], ["enumerate"])
        self.assertEqual(data["followup_depth"], 1)
        self.assertFalse(data["active_testing"])
        self.assertIn("passive analysis only", data["constraints"])
        self.assertTrue(data["justification"])

    def test_the_same_proposal_from_two_handoffs_creates_one_task(self):
        # Mandatory test 7, at the proposal layer: duplicate work is not queued twice.
        _, registry, _ = self.lab.provider(
            _responder(proposals_for=("scope", "enumerate")), delay=0.02)
        result = self._orchestrator(registry, max_cycles=4).run()
        accepted = [item for item in result["proposals"] if item["decision"] == "accepted"]
        rejected = [item for item in result["proposals"] if item["decision"] == "rejected"]
        self.assertEqual(len(accepted), 1)
        self.assertEqual([item["decision_reason"] for item in rejected], ["duplicate_task_key"])

    def test_an_equivalent_investigation_is_refused_even_under_a_new_key(self):
        variant = dict(AUTH_PROPOSAL, task_key="authorization-review-2",
                       objective="  INVESTIGATE object-level authorization on the enumerated "
                                 "order endpoints!!  ")

        def responder(request):
            context = task_context(request)
            key = context["task"].get("task_key")
            if key == "scope":
                return handoff_for(request, follow_ups=[AUTH_PROPOSAL])
            if key == "enumerate":
                return handoff_for(request, follow_ups=[variant])
            return handoff_for(request)

        _, registry, _ = self.lab.provider(responder, delay=0.02)
        result = self._orchestrator(registry, max_cycles=4).run()
        rejected = [item for item in result["proposals"] if item["decision"] == "rejected"]
        self.assertIn("an_equivalent_investigation_already_exists",
                      {item["decision_reason"] for item in rejected})


class ProposalPolicyTests(unittest.TestCase):
    """A proposal can never widen what the engagement authorises."""

    def setUp(self):
        self.lab = EngagementLab(engagement_id="eng-policy")
        self.addCleanup(self.lab.close)
        self.created = self.lab.create_plan(SMALL_PLAN)
        self.handoff = {
            "task_id": self.created[1]["task_id"],
            "engagement_id": self.lab.engagement_id,
            "agent": "enumeration-agent", "status": "completed",
            "scope_subset": ["app.example.test"], "summary": "done",
            "observations": [], "hypotheses": [], "evidence_refs": [], "limitations": [],
        }

    def _adjudicate(self, proposal):
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            adjudicator = ProposalAdjudicator(workflow.store, self.lab.engagement_id)
            return adjudicator.adjudicate({"task_key": "enumerate", "followup_depth": 0},
                                          {**self.handoff, "follow_up_tasks": [proposal]},
                                          {"task_id": self.created[1]["task_id"],
                                           "agent": "enumeration-agent"})

    def test_a_proposal_cannot_authorize_active_testing(self):
        result = self._adjudicate(dict(AUTH_PROPOSAL, active_testing=True))
        self.assertEqual(result["accepted"], [])
        self.assertEqual(result["rejected"][0]["reason"],
                         "a_proposal_cannot_authorize_active_testing")

    def test_a_proposal_cannot_widen_scope_beyond_its_parent_handoff(self):
        result = self._adjudicate(dict(AUTH_PROPOSAL,
                                       scope_subset=["app.example.test", "other.example.test"]))
        self.assertEqual(result["rejected"][0]["reason"],
                         "scope_must_be_a_subset_of_the_proposing_handoff")

    def test_a_proposal_cannot_attach_an_identity_or_pin_manifests(self):
        identity = self._adjudicate(dict(AUTH_PROPOSAL, auth_identity_id="tenant-a",
                                         auth_session_id="sess_" + "0" * 32))
        self.assertEqual(identity["rejected"][0]["reason"],
                         "a_proposal_cannot_attach_an_identity")
        manifests = self._adjudicate(dict(AUTH_PROPOSAL, request_files=[
            {"path": ".local/requests/x.json", "sha256": "0" * 64}]))
        self.assertEqual(manifests["rejected"][0]["reason"],
                         "a_proposal_cannot_pin_request_manifests")

    def test_a_proposal_naming_an_unregistered_skill_tag_is_refused(self):
        result = self._adjudicate(dict(AUTH_PROPOSAL, skill_tags=["made-up-tag"]))
        self.assertEqual(result["rejected"][0]["reason"],
                         "no_compatible_passive_skill_for_this_agent_domain_and_tags")

    def test_a_proposal_for_the_active_testing_agent_is_refused(self):
        result = self._adjudicate(dict(AUTH_PROPOSAL, agent="active-testing-agent"))
        self.assertEqual(result["rejected"][0]["reason"],
                         "agent_cannot_be_proposed_autonomously")

    def test_a_proposal_citing_evidence_the_handoff_does_not_hold_is_refused(self):
        result = self._adjudicate(dict(AUTH_PROPOSAL, evidence_refs=["ev_not_mine"]))
        self.assertEqual(result["rejected"][0]["reason"],
                         "evidence_must_come_from_the_proposing_handoff")

    def test_depth_is_bounded(self):
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            adjudicator = ProposalAdjudicator(workflow.store, self.lab.engagement_id)
            deep = adjudicator.adjudicate(
                {"task_key": "enumerate", "followup_depth": adjudicator.max_depth + 5},
                {**self.handoff, "follow_up_tasks": [AUTH_PROPOSAL]},
                {"task_id": self.created[1]["task_id"], "agent": "enumeration-agent"})
        self.assertEqual(deep["rejected"][0]["reason"], "maximum_depth")

    def test_an_exhausted_request_quota_refuses_new_proposals(self):
        from core.budget import BudgetLedger
        from core.execution_policy import load_limits
        with EngagementLab(engagement_id="eng-quota",
                           rules={"max_requests_per_engagement": 1}) as lab:
            created = lab.create_plan(SMALL_PLAN)
            with Workflow(lab.db, project_root=lab.root) as workflow:
                connection = workflow.store.connection
                limits = load_limits(json.loads(connection.execute(
                    "SELECT rules_json FROM engagements WHERE engagement_id=?",
                    (lab.engagement_id,)).fetchone()["rules_json"]))
                ledger = BudgetLedger(connection)
                reservation = ledger.reserve(lab.engagement_id, limits)
                ledger.mark_dispatched(reservation)
                ledger.settle(reservation)
                adjudicator = ProposalAdjudicator(workflow.store, lab.engagement_id)
                result = adjudicator.adjudicate(
                    {"task_key": "enumerate", "followup_depth": 0},
                    {"task_id": created[1]["task_id"], "engagement_id": lab.engagement_id,
                     "agent": "enumeration-agent", "status": "completed",
                     "scope_subset": ["app.example.test"], "summary": "s",
                     "observations": [], "hypotheses": [], "evidence_refs": [],
                     "limitations": [], "follow_up_tasks": [AUTH_PROPOSAL]},
                    {"task_id": created[1]["task_id"], "agent": "enumeration-agent"})
        self.assertEqual(result["rejected"][0]["reason"],
                         "engagement_request_budget_is_exhausted")

    def test_the_number_of_proposals_per_handoff_is_bounded(self):
        many = [dict(AUTH_PROPOSAL, task_key=f"probe-{index}",
                     objective=f"Investigate lead {index}") for index in range(8)]
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            adjudicator = ProposalAdjudicator(workflow.store, self.lab.engagement_id)
            result = adjudicator.adjudicate(
                {"task_key": "enumerate", "followup_depth": 0},
                {**self.handoff, "follow_up_tasks": many},
                {"task_id": self.created[1]["task_id"], "agent": "enumeration-agent"})
        self.assertEqual(result["considered"], 3)
        self.assertLessEqual(len(result["accepted"]), 3)


    def test_a_proposed_task_is_passive_and_receives_no_tools(self):
        # The real guarantee is not the methodology's risk class but active_testing=False and
        # an empty tool set: a proposed task cannot reach the network however it is phrased.
        requests_seen = []

        def responder(request):
            requests_seen.append((request.agent, tuple(request.allowed_tools)))
            key = task_context(request)["task"].get("task_key")
            follow_ups = [AUTH_PROPOSAL] if key == "enumerate" else None
            return handoff_for(request, follow_ups=follow_ups)

        _, registry, _ = self.lab.provider(responder, delay=0.01)
        result = AdaptiveOrchestrator(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry, max_cycles=4,
            scheduler_options=SchedulerOptions(max_workers=2, task_timeout_seconds=30)).run()
        self.assertEqual(result["status"], "completed")
        self.assertTrue(requests_seen)
        for agent, tools in requests_seen:
            self.assertEqual(tools, (), f"{agent} was handed tools for a passive task")
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            row = workflow.store.connection.execute(
                "SELECT input_json FROM tasks WHERE engagement_id=? AND "
                "json_extract(input_json,'$.task_key')=?",
                (self.lab.engagement_id, "authorization-review")).fetchone()
        self.assertFalse(json.loads(row["input_json"])["active_testing"])


class AdaptiveReplanningTests(unittest.TestCase):
    """Mandatory test 6: the loop reprioritises on new evidence, and stops when it should."""

    def setUp(self):
        self.lab = EngagementLab(engagement_id="eng-replan")
        self.addCleanup(self.lab.close)

    def test_priorities_are_revised_from_peer_discoveries(self):
        plan = {"tasks": [
            {"task_key": "scope", "agent": "scope-analyst", "domain": "web",
             "skill_tags": ["authorization"], "objective": "Verify authorization",
             "completion_criteria": ["ok"], "priority": 1,
             "scope_subset": ["app.example.test"]},
            {"task_key": "informed", "agent": "vulnerability-agent", "domain": "web",
             "skill_tags": ["authentication"], "objective": "Review authentication",
             "completion_criteria": ["ok"], "depends_on": ["scope"], "priority": 5,
             "scope_subset": ["app.example.test"]},
        ]}
        self.lab.create_plan(plan)
        _, registry, _ = self.lab.provider(_responder(
            proposals_for=(), discoveries_for={"scope": [
                {"kind": "technology", "key": "nginx", "asset": "app.example.test",
                 "payload": {"source": "headers"}, "confidence": 0.7}]}), delay=0.02)
        orchestrator = AdaptiveOrchestrator(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry, max_cycles=3,
            scheduler_options=SchedulerOptions(max_workers=2, task_timeout_seconds=30))
        result = orchestrator.run()
        reprioritised = [change for cycle in result["cycles"]
                         for change in cycle["decision"].get("reprioritised", [])]
        self.assertTrue(any(change["task_key"] == "informed" and change["to"] == 2
                            for change in reprioritised),
                        "a task whose assets gained discoveries was not reprioritised")
        self.assertEqual(result["status"], "completed")

    def test_the_loop_stops_rather_than_replanning_with_nothing_new(self):
        self.lab.create_plan(SMALL_PLAN)
        _, registry, probe = self.lab.provider(_responder(proposals_for=()), delay=0.01)
        result = AdaptiveOrchestrator(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry, max_cycles=8,
            scheduler_options=SchedulerOptions(max_workers=2, task_timeout_seconds=30)).run()
        self.assertEqual(result["stop_reason"], "no_queued_work")
        self.assertLessEqual(result["cycles_run"], 3,
                             "the loop kept replanning after it had drained the DAG")
        self.assertEqual(probe.total, len(SMALL_PLAN["tasks"]))

    def test_every_cycle_is_persisted_with_its_observation_and_decision(self):
        self.lab.create_plan(SMALL_PLAN)
        _, registry, _ = self.lab.provider(_responder(), delay=0.01)
        AdaptiveOrchestrator(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry, max_cycles=4,
            scheduler_options=SchedulerOptions(max_workers=2, task_timeout_seconds=30)).run()
        with Workflow(self.lab.db, project_root=self.lab.root) as workflow:
            rows = workflow.store.connection.execute(
                "SELECT cycle_index,phase,observation_json,decision_json FROM orchestrator_cycles "
                "WHERE engagement_id=? ORDER BY cycle_index,phase",
                (self.lab.engagement_id,)).fetchall()
        self.assertGreaterEqual(len(rows), 2)
        phases = {row["phase"] for row in rows}
        self.assertEqual(phases, {"plan", "evaluate"})
        first = json.loads(rows[0]["observation_json"])
        self.assertIn("tasks_by_status", first)
        self.assertIn("budget", first)
        self.assertIn("execution_limits", first)

    def test_an_engagement_with_a_blocked_branch_reports_needs_operator(self):
        self.lab.create_plan(SMALL_PLAN)

        def responder(request):
            context = task_context(request)
            if context["task"].get("task_key") == "enumerate":
                return handoff_for(request, status="needs_operator",
                                   summary="A test account is required to continue.")
            return handoff_for(request)

        _, registry, _ = self.lab.provider(responder, delay=0.01)
        result = AdaptiveOrchestrator(
            self.lab.db, self.lab.engagement_id, project_root=self.lab.root,
            model="scripted-1", provider_registry=registry, max_cycles=3,
            scheduler_options=SchedulerOptions(max_workers=2, task_timeout_seconds=30)).run()
        self.assertEqual(result["status"], "needs_operator")
        self.assertIn("enumerate", result["final_observation"]["blocked"])


class ObservationTests(unittest.TestCase):
    """The orchestrator observes real state, including coverage gaps."""

    def test_assets_without_discoveries_are_reported_as_gaps(self):
        with EngagementLab(engagement_id="eng-gaps",
                           assets=("a.example.test", "b.example.test")) as lab:
            lab.create_plan({"tasks": [
                {"task_key": "scope", "agent": "scope-analyst", "domain": "web",
                 "skill_tags": ["authorization"], "objective": "Verify authorization",
                 "completion_criteria": ["ok"], "scope_subset": ["a.example.test"]}]})
            with Workflow(lab.db, project_root=lab.root) as workflow:
                bus = DiscoveryBus(workflow.store.connection, lab.engagement_id)
                bus.publish(kind="endpoint", key="/x", asset="a.example.test",
                            published_by="recon-agent", payload={})
            orchestrator = AdaptiveOrchestrator(
                lab.db, lab.engagement_id, project_root=lab.root, model="scripted-1")
            observation = orchestrator.observe()
        self.assertEqual(observation["assets_with_discoveries"], ["a.example.test"])
        self.assertEqual(observation["assets_without_discoveries"], ["b.example.test"])
        self.assertEqual(observation["discoveries"]["total"], 1)
        self.assertIsNone(observation["budget"]["limit"])

    def test_a_refuted_hypothesis_leaves_the_open_set(self):
        with EngagementLab(engagement_id="eng-refuted") as lab:
            with Workflow(lab.db, project_root=lab.root) as workflow:
                bus = DiscoveryBus(workflow.store.connection, lab.engagement_id)
                bus.publish(kind="hypothesis", key="idor:/orders", asset="app.example.test",
                            published_by="vulnerability-agent", payload={}, trust="inferred")
                bus.publish(kind="hypothesis", key="xss:/search", asset="app.example.test",
                            published_by="vulnerability-agent", payload={}, trust="inferred")
                bus.publish(kind="refutation", key="idor:/orders",
                            asset="app.example.test", published_by="validation-agent",
                            payload={"reason": "tenant binding enforced"})
            observation = AdaptiveOrchestrator(
                lab.db, lab.engagement_id, project_root=lab.root,
                model="scripted-1").observe()
        self.assertEqual(observation["open_hypotheses"], ["xss:/search"])
        self.assertEqual(observation["refuted_hypotheses"], ["idor:/orders"])


if __name__ == "__main__":
    unittest.main()
