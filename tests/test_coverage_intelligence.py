"""Granular testing coverage: what counts as covered, and what stays a gap.

The two claims these tests exist to defend are the ones every coverage figure in a report rests
on: a discovered endpoint is not a tested endpoint, and a completed task is not a covered
vulnerability class. Everything else here follows from those -- a proposed test is not coverage,
a blocked test stays a visible gap, an inconclusive test answered nothing, one tested parameter
does not cover an endpoint's other inputs, and a test run as one identity says nothing about
another.
"""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.coverage import CoverageIntelligence, CoverageLedger
from core.coverage.model import (ATTACK_SURFACE, AUTOMATED_CLASSES, BUSINESS_LOGIC, DIMENSIONS,
                                 IDENTITY, MANUAL_CLASSES, STATES, VULNERABILITY_CLASS,
                                 CoverageError, advances, class_for_category,
                                 disposition_to_state, is_automated, is_gap, rank)
from core.evidence import EvidenceVault
from core.execution_ledger import ExecutionLedger
from core.graph import AttackGraph, GraphIngestor
from core.planner import AdaptivePlanner, PlannerBudget
from core.store import StateStore
from scripts.migrate import migrate

SCOPE = {"allowed_domains": ["app.local"], "allowed_http_ports": [443, 80],
         "allowed_applications": [], "allowed_ips": [], "allowed_cidrs": [],
         "excluded_assets": []}
RULES = {"execution_enabled": True, "authorization_verified": True,
         "allowed_test_classes": ["web-authorization-idor", "web-sqli", "web-xss", "web-ssrf",
                                  "web-authorization-bac", "web-open-redirect", "web-ssti",
                                  "web-path-traversal"],
         "prohibited_test_classes": ["denial-of-service"],
         "human_approval_required_for_state_changes": True}
ORIGIN = "https://app.local:443"


class CoverageTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "state.sqlite3")
        migrate(self.db)
        self.store = StateStore(self.db)
        self.store.create_engagement("eng", "COV-LAB", SCOPE, RULES, status="active")
        self.graph = AttackGraph(self.store.connection, "eng")
        self.ing = GraphIngestor(self.graph)
        self.ledger = CoverageLedger(self.store.connection, "eng", graph=self.graph)
        self.intel = CoverageIntelligence(self.ledger)
        self._seed()

    def tearDown(self):
        self.store.close()
        try:
            self.tmp.cleanup()
        except (PermissionError, OSError):
            pass            # Windows holds the sqlite file briefly after close

    def _seed(self):
        self.ing.register_identity("alice")
        self.ing.register_identity("bob")
        # A wide search endpoint: more parameters than one class will probe.
        self.search = self.ing.register_endpoint("GET", ORIGIN, "/api/search")
        for name in ("q", "file", "redirect", "sort", "lang", "note", "tag"):
            self._parameter(self.search, name)
        self.ing.observe_access("alice", self.search)
        # An object-bearing endpoint, for the authorization grain.
        self.orders = self.ing.register_endpoint("GET", ORIGIN, "/api/orders/{id}")
        obj = self.graph.upsert_node("object", "order-7", trust="control_plane")
        self.graph.upsert_edge(self.orders, "REFERENCES", obj, trust="observed")
        self.ing.declare_object_owner("order-7", "bob")
        self.ing.observe_access("alice", self.orders)
        # A state-changing endpoint, which may not run without operator approval.
        self.export = self.ing.register_endpoint("POST", ORIGIN, "/api/export")
        self._parameter(self.export, "target")

    def _parameter(self, endpoint_node_id, name, *, location="query"):
        key = f"{self._endpoint_key(endpoint_node_id)}?{name}"
        node = self.graph.upsert_node("parameter", key, label=name,
                                      attributes={"location": location}, trust="observed")
        self.graph.upsert_edge(endpoint_node_id, "ACCEPTS", node, trust="observed")
        return key

    def _endpoint_key(self, node_id):
        return self.graph.get_node_by_id(node_id)["key"]

    # -- helpers -------------------------------------------------------------------------
    def _class_cell(self, endpoint_node_id, vulnerability_class, *, parameter=None,
                    identity=None, importance=0.5):
        endpoint_key = self._endpoint_key(endpoint_node_id)
        if parameter:
            return self.ledger.declare(
                VULNERABILITY_CLASS, "parameter", f"{endpoint_key}?{parameter}",
                subject_label=parameter, parent_subject_key=endpoint_key,
                vulnerability_class=vulnerability_class, identity=identity,
                importance=importance)
        return self.ledger.declare(VULNERABILITY_CLASS, "endpoint", endpoint_key,
                                   vulnerability_class=vulnerability_class, identity=identity,
                                   importance=importance)

    def _evidence(self, name="probe.json", content=b"{}"):
        vault = EvidenceVault(self.store, self.tmp.name, max_bytes=65536)
        return vault.capture("eng", "http_request", name, content, "tester")["evidence_id"]

    def _execution_row(self, *, task_id=None, engagement_id="eng"):
        """A genuine ledger execution. The coverage ledger stores no reference it cannot resolve,
        so a cell's provenance columns need real rows, exactly as they do for evidence."""
        return ExecutionLedger(self.store.connection).create(
            engagement_id=engagement_id, kind="http", tool_id="active_http",
            execution_profile="broker", task_id=task_id)


class ModelTests(CoverageTestBase):
    def test_the_nine_states_and_four_dimensions_are_the_documented_vocabulary(self):
        self.assertEqual(set(STATES), {"NOT_TESTED", "PLANNED", "RUNNING", "TESTED", "SUPPORTED",
                                       "REFUTED", "INCONCLUSIVE", "BLOCKED", "NEEDS_OPERATOR"})
        self.assertEqual(set(DIMENSIONS), {ATTACK_SURFACE, IDENTITY, VULNERABILITY_CLASS,
                                           BUSINESS_LOGIC})

    def test_only_an_executed_conclusion_is_coverage(self):
        self.assertFalse(is_gap("SUPPORTED", True))
        self.assertFalse(is_gap("REFUTED", True))
        # Everything else is a gap, whatever the state claims.
        for state in ("NOT_TESTED", "PLANNED", "RUNNING", "TESTED", "INCONCLUSIVE", "BLOCKED",
                      "NEEDS_OPERATOR"):
            self.assertTrue(is_gap(state, True), state)
        self.assertTrue(is_gap("SUPPORTED", False))

    def test_state_advances_but_never_regresses(self):
        self.assertTrue(advances("NOT_TESTED", "PLANNED"))
        self.assertTrue(advances("INCONCLUSIVE", "SUPPORTED"))
        self.assertFalse(advances("SUPPORTED", "NOT_TESTED"))
        self.assertFalse(advances("REFUTED", "PLANNED"))
        self.assertGreater(rank("SUPPORTED"), rank("INCONCLUSIVE"))

    def test_the_class_vocabulary_is_read_from_the_strategy_table(self):
        # Derived, not restated: a class is "automated" only while a strategy says so.
        self.assertEqual(class_for_category("idor_bola"), "object_authorization")
        self.assertEqual(class_for_category("xss"), "reflected_input")
        self.assertIsNone(class_for_category("not_a_category"))
        self.assertTrue(is_automated("sqli"))
        self.assertFalse(is_automated("jwt"))
        self.assertFalse(set(AUTOMATED_CLASSES) & set(MANUAL_CLASSES))

    def test_an_unknown_disposition_is_inconclusive_not_a_guess(self):
        self.assertEqual(disposition_to_state("SUPPORTED"), "SUPPORTED")
        self.assertEqual(disposition_to_state("probably"), "INCONCLUSIVE")

    def test_a_subject_type_must_belong_to_its_dimension(self):
        with self.assertRaises(CoverageError):
            self.ledger.declare(ATTACK_SURFACE, "role", "admin")
        with self.assertRaises(CoverageError):
            self.ledger.declare("not_a_dimension", "endpoint", "x")


class DeclarationTests(CoverageTestBase):
    def test_discovered_surface_becomes_gaps_with_names(self):
        self.ledger.declare_surface()
        endpoints = self.ledger.items(dimension=ATTACK_SURFACE, subject_type="endpoint")
        self.assertEqual({cell["subject_key"] for cell in endpoints},
                         {self._endpoint_key(self.search), self._endpoint_key(self.orders),
                          self._endpoint_key(self.export)})
        for cell in endpoints:
            self.assertEqual(cell["state"], "NOT_TESTED")
            self.assertFalse(cell["executed"])
            self.assertTrue(cell["is_gap"])

    def test_a_declaration_is_idempotent_and_never_resets_what_was_learned(self):
        cell = self._class_cell(self.search, "sqli", parameter="q")
        self.ledger.record_outcome(cell["item_id"], "REFUTED", executed=True, reason="no signal")
        again = self._class_cell(self.search, "sqli", parameter="q")
        self.assertEqual(again["item_id"], cell["item_id"])
        self.assertEqual(again["state"], "REFUTED")
        self.assertTrue(again["executed"])
        self.assertEqual(len(self.ledger.items(dimension=VULNERABILITY_CLASS)), 1)

    def test_the_authorization_grain_follows_control_plane_facts(self):
        self.ledger.declare_surface()
        ownership = self.ledger.items(dimension=IDENTITY, subject_type="object_ownership")
        self.assertEqual([(cell["subject_key"], cell["identity"]) for cell in ownership],
                         [("order-7", "bob")])

    def test_a_role_grant_becomes_a_function_access_cell(self):
        self.ing.register_role("admin")
        self.ing.authorize_role_access("admin", self.export)
        self.ledger.declare_surface()
        access = self.ledger.items(dimension=IDENTITY, subject_type="function_access")
        self.assertEqual([(cell["subject_key"], cell["identity"]) for cell in access],
                         [(self._endpoint_key(self.export), "admin")])

    def test_input_locations_are_tracked_so_an_unprobed_location_is_visible(self):
        self._parameter(self.export, "payload", location="json_body")
        self.ledger.declare_surface()
        locations = {cell["subject_label"] for cell
                     in self.ledger.items(dimension=ATTACK_SURFACE,
                                          subject_type="input_location")}
        self.assertEqual(locations, {"query", "json_body"})

    def test_an_api_operation_cell_appears_only_when_the_surface_says_so(self):
        self.assertEqual(self.ledger.items(dimension=ATTACK_SURFACE,
                                           subject_type="api_operation"), [])
        self.ing.register_endpoint("GET", ORIGIN, "/api/v2/me",
                                   attributes={"operation_id": "getMe"})
        self.ledger.declare_surface()
        self.assertEqual([cell["subject_key"] for cell
                          in self.ledger.items(dimension=ATTACK_SURFACE,
                                               subject_type="api_operation")], ["getMe"])


class ExecutionIsNotIntentTests(CoverageTestBase):
    def test_a_discovered_endpoint_is_not_a_tested_endpoint(self):
        self.ledger.declare_surface()
        untested = [item["endpoint"] for item in self.intel.endpoints_discovered_but_untested()]
        self.assertIn(self._endpoint_key(self.search), untested)

    def test_a_proposed_test_is_not_executed_coverage(self):
        cell = self._class_cell(self.search, "sqli", parameter="q")
        self.ledger.plan(cell["item_id"], reason="selected for this cycle")
        after = self.ledger.get(cell["item_id"])
        self.assertEqual(after["state"], "PLANNED")
        self.assertFalse(after["executed"])
        self.assertTrue(after["is_gap"])
        self.assertEqual(self.ledger.counts()["total"]["concluded"], 0)

    def test_recording_a_conclusion_without_an_execution_is_refused(self):
        cell = self._class_cell(self.search, "sqli", parameter="q")
        with self.assertRaises(CoverageError) as caught:
            self.ledger.record_outcome(cell["item_id"], "SUPPORTED", executed=False)
        self.assertIn("without an executed test", str(caught.exception))
        self.assertEqual(self.ledger.get(cell["item_id"])["state"], "NOT_TESTED")

    def test_the_database_refuses_a_conclusion_without_an_execution(self):
        # The trigger is the backstop for anything that writes outside this class.
        cell = self._class_cell(self.search, "sqli", parameter="q")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "UPDATE coverage_items SET state='SUPPORTED' WHERE item_id=?",
                (cell["item_id"],))

    def test_executed_coverage_cannot_be_revoked(self):
        cell = self._class_cell(self.search, "sqli", parameter="q")
        self.ledger.record_outcome(cell["item_id"], "REFUTED", executed=True)
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "UPDATE coverage_items SET executed=0 WHERE item_id=?", (cell["item_id"],))

    def test_a_settled_cell_is_not_pushed_backwards_by_a_later_pass(self):
        cell = self._class_cell(self.search, "sqli", parameter="q")
        self.ledger.record_outcome(cell["item_id"], "SUPPORTED", executed=True)
        self.ledger.plan(cell["item_id"], reason="re-declared by a later cycle")
        self.assertEqual(self.ledger.get(cell["item_id"])["state"], "SUPPORTED")
        refusals = [event for event in self.ledger.events(cell["item_id"])
                    if event["reason"] == "transition_refused"]
        self.assertEqual(len(refusals), 1)
        self.assertEqual(refusals[0]["detail"]["proposed_state"], "PLANNED")

    def test_a_blocked_test_remains_a_visible_gap(self):
        cell = self._class_cell(self.export, "sqli", parameter="target")
        self.ledger.block(cell["item_id"], "awaiting_operator_approval_for_state_change",
                          needs_operator=True)
        waiting = self.intel.needs_operator()
        self.assertEqual([item["subject"] for item in waiting], [cell["subject_key"]])
        self.assertTrue(self.ledger.get(cell["item_id"])["is_gap"])
        self.assertIn(cell["item_id"], [gap["item_id"] for gap in self.intel.gaps()])

    def test_an_inconclusive_test_answered_nothing_and_stays_a_gap(self):
        cell = self._class_cell(self.search, "sqli", parameter="q")
        self.ledger.start(cell["item_id"])
        self.ledger.record_outcome(cell["item_id"], "INCONCLUSIVE", executed=True,
                                   reason="reflection_confound")
        after = self.ledger.get(cell["item_id"])
        self.assertTrue(after["executed"])        # effort was spent
        self.assertTrue(after["is_gap"])          # and nothing was answered
        self.assertEqual([item["subject"] for item in self.intel.inconclusive()],
                         [cell["subject_key"]])

    def test_every_state_change_is_explainable_afterwards(self):
        execution = self._execution_row()
        cell = self._class_cell(self.search, "sqli", parameter="q")
        self.ledger.plan(cell["item_id"])
        self.ledger.start(cell["item_id"], execution_id=execution)
        self.ledger.record_outcome(cell["item_id"], "REFUTED", executed=True,
                                   execution_id=execution, reason="baseline matched")
        events = self.ledger.events(cell["item_id"])
        self.assertEqual([event["to_state"] for event in events],
                         ["NOT_TESTED", "PLANNED", "RUNNING", "REFUTED"])
        self.assertEqual(events[-1]["execution_id"], execution)
        self.assertEqual(self.ledger.get(cell["item_id"])["attempts"], 1)

    def test_coverage_history_is_append_only(self):
        cell = self._class_cell(self.search, "sqli", parameter="q")
        for statement in ("UPDATE coverage_events SET to_state='SUPPORTED' WHERE item_id=?",
                          "DELETE FROM coverage_events WHERE item_id=?"):
            with self.assertRaises(sqlite3.IntegrityError):
                self.store.connection.execute(statement, (cell["item_id"],))

    def test_an_executed_test_rolls_up_only_the_facets_it_exercised(self):
        self.ledger.declare_surface()
        cell = self._class_cell(self.search, "sqli", parameter="q", identity="alice")
        self.ledger.record_outcome(cell["item_id"], "REFUTED", executed=True)
        endpoint = self.ledger.find(ATTACK_SURFACE, "endpoint", self._endpoint_key(self.search))
        self.assertEqual(endpoint["state"], "TESTED")
        self.assertTrue(endpoint["executed"])
        # ... and not the endpoint nobody touched.
        other = self.ledger.find(ATTACK_SURFACE, "endpoint", self._endpoint_key(self.export))
        self.assertEqual(other["state"], "NOT_TESTED")
        self.assertFalse(other["executed"])
        surface = self.intel.untested_attack_surface()
        self.assertNotIn(self._endpoint_key(self.search), surface.get("endpoint", []))
        self.assertIn(self._endpoint_key(self.export), surface.get("endpoint", []))

    def test_a_rolled_up_facet_names_the_test_that_exercised_it(self):
        # A facet's whole claim is "a test really ran here", so a facet marked TESTED while
        # naming no execution is the one thing it must not be -- and it is what the first lab
        # engagement produced 28 times, from the outcome path that reports no execution id of
        # its own. The cell's own execution is used when the caller names none.
        self.ledger.declare_surface()
        execution = self._execution_row()
        cell = self._class_cell(self.search, "sqli", parameter="q", identity="alice")
        self.ledger.record_outcome(cell["item_id"], "REFUTED", executed=True,
                                   execution_id=execution)
        for facet in (self.ledger.find(ATTACK_SURFACE, "endpoint",
                                       self._endpoint_key(self.search)),
                      self.ledger.find(ATTACK_SURFACE, "parameter",
                                       self._endpoint_key(self.search) + "?q")):
            self.assertEqual(facet["state"], "TESTED", facet["subject_key"])
            self.assertEqual(facet["last_execution_id"], execution, facet["subject_key"])
        self.assertEqual(
            self.store.connection.execute(
                "SELECT COUNT(*) AS n FROM coverage_items WHERE engagement_id='eng' "
                "AND executed=1 AND last_execution_id IS NULL").fetchone()["n"], 0)

    def test_a_rollup_never_invents_a_conclusion(self):
        self.ledger.declare_surface()
        cell = self._class_cell(self.search, "sqli", parameter="q")
        self.ledger.record_outcome(cell["item_id"], "SUPPORTED", executed=True)
        endpoint = self.ledger.find(ATTACK_SURFACE, "endpoint", self._endpoint_key(self.search))
        self.assertEqual(endpoint["state"], "TESTED")     # a test ran here; nothing more
        self.assertTrue(endpoint["is_gap"])


class GranularityTests(CoverageTestBase):
    def test_one_tested_class_does_not_cover_the_others(self):
        self.ledger.declare_surface()
        cell = self._class_cell(self.search, "sqli", parameter="q")
        self.ledger.record_outcome(cell["item_id"], "REFUTED", executed=True)
        classes = self.intel.classes_for_endpoint(self._endpoint_key(self.search))
        self.assertEqual(classes["classes_considered"], ["sqli"])
        self.assertIn("ssrf", classes["classes_never_considered"])
        self.assertIn("object_authorization", classes["classes_never_considered"])
        sqli = self.intel.endpoints_tested_for("sqli")
        self.assertEqual(sqli["concluded"], [self._endpoint_key(self.search)])
        self.assertIn(self._endpoint_key(self.export), sqli["never_considered"])

    def test_one_tested_parameter_does_not_cover_the_others(self):
        self.ledger.declare_surface()
        tested = self._class_cell(self.search, "sqli", parameter="q")
        self.ledger.record_outcome(tested["item_id"], "REFUTED", executed=True)
        untested = {item["parameter"] for item
                    in self.intel.parameters_untested(vulnerability_class="sqli")}
        self.assertNotIn("q", untested)
        self.assertEqual(untested, {"file", "redirect", "sort", "lang", "note", "tag", "target"})
        endpoint = next(item for item in self.intel.by_endpoint()
                        if item["endpoint"] == self._endpoint_key(self.search))
        self.assertEqual(endpoint["parameters_discovered"], 7)
        self.assertEqual(endpoint["parameters_executed"], 1)
        self.assertEqual(endpoint["by_class"]["sqli"]["parameters"], ["q"])

    def test_a_test_as_one_identity_says_nothing_about_another(self):
        self.ledger.declare_surface()
        as_alice = self._class_cell(self.orders, "object_authorization", identity="alice")
        self.ledger.record_outcome(as_alice["item_id"], "REFUTED", executed=True)
        identities = self.intel.identity_coverage()
        self.assertEqual(identities["tests_executed_as"], ["alice"])
        self.assertIn("bob", identities["identities_never_tested_as"])
        # The same subject under another identity is a cell of its own.
        as_bob = self._class_cell(self.orders, "object_authorization", identity="bob")
        self.assertNotEqual(as_bob["item_id"], as_alice["item_id"])
        self.assertEqual(as_bob["state"], "NOT_TESTED")

    def test_a_class_with_no_executor_is_a_named_gap_not_a_silent_absence(self):
        report = self.intel.report()
        self.assertIn("jwt", report["classes_without_automation"])
        self.assertFalse(report["by_vulnerability_class"]["jwt"]["automated_executor"])
        self.assertTrue(report["by_vulnerability_class"]["sqli"]["automated_executor"])
        self.assertIn("require operator-led testing", report["note"])

    def test_a_manual_class_gap_ranks_below_one_the_framework_can_close(self):
        automated = self._class_cell(self.search, "sqli", parameter="q", importance=0.5)
        manual = self._class_cell(self.search, "jwt", importance=0.5)
        ranked = {gap["item_id"]: gap for gap in self.intel.gaps()}
        self.assertGreater(ranked[automated["item_id"]]["rank"],
                           ranked[manual["item_id"]]["rank"])
        self.assertIn("no automated executor", ranked[manual["item_id"]]["why"])

    def test_business_logic_surface_is_accounted_for_separately(self):
        self.graph.upsert_node("workflow", "checkout", label="checkout", trust="observed")
        self.graph.upsert_node("trust_boundary", "payments", trust="observed")
        self.ledger.declare_surface()
        subjects = {(item["subject_type"], item["subject"])
                    for item in self.intel.business_logic_coverage()}
        self.assertEqual(subjects, {("workflow", "checkout"), ("trust_boundary", "payments")})
        self.assertTrue(all(item["is_gap"] for item in self.intel.business_logic_coverage()))


class EvidenceAndRecordTests(CoverageTestBase):
    def test_coverage_only_cites_evidence_this_engagement_holds(self):
        real = self._evidence()
        cell = self._class_cell(self.search, "sqli", parameter="q")
        self.ledger.record_outcome(cell["item_id"], "REFUTED", executed=True,
                                   evidence_refs=[real, "ev-does-not-exist"])
        self.assertEqual(self.ledger.get(cell["item_id"])["evidence_refs"], [real])

    def test_a_cross_engagement_validation_record_is_not_attached(self):
        self.store.create_engagement("other", "OTHER", SCOPE, RULES, status="active")
        cell = self._class_cell(self.search, "sqli", parameter="q")
        self.ledger.record_outcome(cell["item_id"], "REFUTED", executed=True,
                                   validation_record_id="rec-from-elsewhere")
        self.assertIsNone(self.ledger.get(cell["item_id"])["validation_record_id"])

    def test_one_engagement_never_sees_another_engagements_coverage(self):
        self.store.create_engagement("other", "OTHER", SCOPE, RULES, status="active")
        other = CoverageLedger(self.store.connection, "other")
        other.declare(ATTACK_SURFACE, "endpoint", "GET https://elsewhere.local/secret")
        self._class_cell(self.search, "sqli", parameter="q")
        self.assertEqual([cell["subject_key"] for cell in other.items()],
                         ["GET https://elsewhere.local/secret"])
        self.assertNotIn("GET https://elsewhere.local/secret",
                         [cell["subject_key"] for cell in self.ledger.items()])
        with self.assertRaises(CoverageError):
            other.get(self._class_cell(self.search, "sqli", parameter="q")["item_id"])

    def test_a_reason_is_redacted_before_it_is_stored(self):
        cell = self._class_cell(self.search, "sqli", parameter="q")
        self.ledger.block(cell["item_id"], "blocked while using Authorization: Bearer sk-secret-1")
        stored = self.ledger.get(cell["item_id"])["state_reason"]
        self.assertNotIn("sk-secret-1", stored)
        self.assertNotIn("sk-secret-1", str(self.ledger.events(cell["item_id"])))


class HypothesisSyncTests(CoverageTestBase):
    def _row(self, **overrides):
        row = {"hypothesis_id": "hyp_test", "category": "sqli", "test_class": "web-sqli",
               "target_node_id": self.search, "target_label": "/api/search", "parameter": "q",
               "required_identity": "alice", "risk": "high", "confidence": 0.25,
               "state_changing": False, "status": "READY", "status_reason": None,
               "executed": False, "supporting_evidence": [], "last_execution_id": None}
        row.update(overrides)
        return row

    def test_a_hypothesis_is_tracked_at_the_parameter_grain_it_names(self):
        cell = self.ledger.cell_for_hypothesis(self._row())
        self.assertEqual(cell["subject_type"], "parameter")
        self.assertEqual(cell["subject_label"], "q")
        self.assertEqual(cell["vulnerability_class"], "sqli")
        self.assertEqual(cell["identity"], "alice")
        self.assertEqual(cell["parent_subject_key"], self._endpoint_key(self.search))
        self.assertEqual(cell["hypothesis_id"], "hyp_test")

    def test_a_hypothesis_without_a_parameter_covers_the_endpoint_only(self):
        cell = self.ledger.cell_for_hypothesis(self._row(parameter=None, category="idor_bola",
                                                         target_node_id=self.orders))
        self.assertEqual(cell["subject_type"], "endpoint")
        self.assertEqual(cell["subject_key"], self._endpoint_key(self.orders))
        self.assertEqual(cell["vulnerability_class"], "object_authorization")

    def test_an_unknown_category_is_not_silently_filed_somewhere(self):
        self.assertIsNone(self.ledger.cell_for_hypothesis(self._row(category="telepathy")))

    def test_a_ready_hypothesis_is_planned_coverage_not_executed_coverage(self):
        self.ledger.sync_from_hypotheses([self._row()])
        cell = self.ledger.cell_for_hypothesis(self._row(), declare=False)
        self.assertEqual(cell["state"], "PLANNED")
        self.assertFalse(cell["executed"])

    def test_a_policy_refusal_becomes_a_visible_operator_gap(self):
        self.ledger.sync_from_hypotheses([self._row(
            status="BLOCKED", status_reason="awaiting_operator_approval_for_state_change")])
        cell = self.ledger.cell_for_hypothesis(self._row(), declare=False)
        self.assertEqual(cell["state"], "NEEDS_OPERATOR")
        self.assertTrue(cell["is_gap"])

    def test_a_policy_refusal_with_no_operator_action_is_simply_blocked(self):
        self.ledger.sync_from_hypotheses([self._row(status="BLOCKED",
                                                    status_reason="test_class_not_allowed")])
        cell = self.ledger.cell_for_hypothesis(self._row(), declare=False)
        self.assertEqual(cell["state"], "BLOCKED")

    def test_a_supported_hypothesis_that_never_ran_is_downgraded_with_its_reason(self):
        # An executor's own claim that it concluded something is not proof it reached the target.
        result = self.ledger.sync_from_hypotheses([self._row(status="SUPPORTED", executed=False)])
        self.assertEqual(result["downgraded_without_execution"], 1)
        cell = self.ledger.cell_for_hypothesis(self._row(), declare=False)
        self.assertEqual(cell["state"], "INCONCLUSIVE")
        self.assertEqual(cell["state_reason"], "conclusion_without_execution")

    def test_a_repeat_sync_does_not_report_a_downgrade_it_did_not_make(self):
        # The counter says what this call did. A cell already sitting at INCONCLUSIVE is not
        # downgraded again, so reporting it every cycle would overstate what the fold changed.
        row = self._row(status="SUPPORTED", executed=False)
        self.assertEqual(self.ledger.sync_from_hypotheses([row]),
                         {"updated": 1, "downgraded_without_execution": 1, "unchanged": 0})
        self.assertEqual(self.ledger.sync_from_hypotheses([row]),
                         {"updated": 0, "downgraded_without_execution": 0, "unchanged": 1})

    def test_an_outcome_is_recorded_from_the_execution_not_the_disposition(self):
        self.ledger.declare_surface()
        cell = self.ledger.record_hypothesis_outcome(
            self._row(), "SUPPORTED", {"executed": False, "reason": "no_probeable_parameter"})
        self.assertEqual(cell["state"], "INCONCLUSIVE")
        self.assertFalse(cell["executed"])
        endpoint = self.ledger.find(ATTACK_SURFACE, "endpoint", self._endpoint_key(self.search))
        self.assertEqual(endpoint["state"], "NOT_TESTED")     # nothing was exercised

    def test_an_executed_outcome_carries_its_execution_and_evidence(self):
        ref = self._evidence()
        execution = self._execution_row()
        cell = self.ledger.record_hypothesis_outcome(
            self._row(), "REFUTED", {"executed": True, "execution_id": execution,
                                     "evidence_refs": [ref], "reason": "baseline matched"})
        self.assertEqual(cell["state"], "REFUTED")
        self.assertEqual(cell["last_execution_id"], execution)
        self.assertEqual(cell["evidence_refs"], [ref])
        self.assertFalse(cell["is_gap"])

    def test_a_multi_request_outcome_keeps_the_executions_it_reports_as_a_list(self):
        # An authorization pair or a boolean triple reports `execution_ids` and sometimes no
        # single `execution_id`; the first lab engagement lost every such reference, so the
        # cells those tests concluded named the planner's task pseudo-reference instead.
        execution = self._execution_row()
        cell = self.ledger.record_hypothesis_outcome(
            self._row(), "REFUTED", {"executed": True, "execution_ids": [None, execution],
                                     "reason": "baseline matched"})
        self.assertEqual(cell["last_execution_id"], execution)

    def test_a_cell_never_stores_an_execution_reference_that_resolves_to_nothing(self):
        other = self._execution_row(engagement_id="eng")
        self.store.create_engagement("other", "OTHER", SCOPE, RULES, status="active")
        foreign = self._execution_row(engagement_id="other")
        for reference in ("exec-does-not-exist", foreign, "task:never-ran"):
            cell = self.ledger.record_hypothesis_outcome(
                self._row(hypothesis_id="hyp_" + str(abs(hash(reference)))[:6]), "REFUTED",
                {"executed": True, "execution_id": reference})
            self.assertEqual(cell["state"], "REFUTED")        # the verdict still stands
            self.assertIsNone(cell["last_execution_id"], reference)
        cell = self.ledger.record_hypothesis_outcome(
            self._row(), "REFUTED", {"executed": True, "execution_id": other})
        self.assertEqual(cell["last_execution_id"], other)

    def test_a_task_reference_resolves_to_that_task_most_recent_execution(self):
        # `AssessmentPipeline` records a hypothesis whose test took several requests as
        # "task:<task_id>". Stored unchanged it named nothing a reader could resolve.
        first = self._execution_row(task_id="task-7")
        latest = self._execution_row(task_id="task-7")
        self.assertNotEqual(first, latest)
        cell = self.ledger.sync_from_hypotheses(
            [self._row(status="REFUTED", executed=True, last_execution_id="task:task-7")])
        self.assertEqual(cell["updated"], 1)
        stored = self.ledger.cell_for_hypothesis(self._row(), declare=False)
        self.assertEqual(stored["state"], "REFUTED")
        self.assertEqual(stored["last_execution_id"], latest)

    def test_a_settled_hypothesis_is_not_re_folded_on_every_cycle(self):
        # The planner re-folds every hypothesis each cycle. A sync carries no validation record,
        # so each repeat wrote a conclusive event that looked unjudged -- 89 of them in the first
        # lab engagement, against cells that had already been concluded properly once.
        row = self._row(status="REFUTED", executed=True,
                        last_execution_id=self._execution_row())
        self.assertEqual(self.ledger.sync_from_hypotheses([row]),
                         {"updated": 1, "downgraded_without_execution": 0, "unchanged": 0})
        cell = self.ledger.cell_for_hypothesis(self._row(), declare=False)
        events = len(self.ledger.events(cell["item_id"]))
        for _ in range(3):
            self.assertEqual(self.ledger.sync_from_hypotheses([row]),
                             {"updated": 0, "downgraded_without_execution": 0, "unchanged": 1})
        self.assertEqual(len(self.ledger.events(cell["item_id"])), events)
        self.assertEqual(self.ledger.get(cell["item_id"])["state"], "REFUTED")


class PlannerIntegrationTests(CoverageTestBase):
    def _planner(self, executor=None, **budget):
        options = {"max_cycles": 2, "max_tasks": 8, "select_per_cycle": 3}
        options.update(budget)
        return AdaptivePlanner(self.store, "eng", self.graph, executor=executor,
                               budget=PlannerBudget(**options), coverage_ledger=self.ledger)

    @staticmethod
    def _executor(disposition="REFUTED", executed=True):
        def executor(hyp):
            return {"disposition": disposition, "executed": executed, "evidence_refs": [],
                    "reason": "synthetic"}
        return executor

    def test_the_planner_runs_identically_without_a_coverage_ledger(self):
        plain = AdaptivePlanner(self.store, "eng", self.graph, executor=self._executor(),
                                budget=PlannerBudget(max_cycles=1, max_tasks=2))
        report = plain.run()
        self.assertNotIn("granular", report["coverage"])
        self.assertEqual(self.ledger.items(), [])

    def test_coverage_is_updated_from_what_the_planner_actually_executed(self):
        report = self._planner(self._executor()).run()
        granular = report["coverage"]["granular"]
        self.assertGreater(granular["summary"]["total"]["concluded"], 0)
        concluded = self.ledger.items(dimension=VULNERABILITY_CLASS, state="REFUTED")
        self.assertTrue(concluded)
        for cell in concluded:
            self.assertTrue(cell["executed"])
            self.assertEqual(cell["attempts"], 1)
            self.assertIsNotNone(cell["hypothesis_id"])

    def test_a_plan_only_run_records_intent_and_no_coverage(self):
        self.store.connection.execute(
            "UPDATE engagements SET rules_json=json_set(rules_json,'$.execution_enabled',"
            "json('false')) WHERE engagement_id='eng'")
        self.store.connection.commit()
        report = self._planner(self._executor()).run()
        self.assertEqual(report["stop_reason"], "plan_only")
        self.assertEqual(self.ledger.counts()["total"]["concluded"], 0)
        self.assertEqual(self.ledger.counts()["total"]["executed"], 0)
        self.assertTrue(self.ledger.items(dimension=VULNERABILITY_CLASS, state="PLANNED"))

    def test_a_state_changing_test_stays_an_operator_gap(self):
        self._planner(self._executor()).run()
        export_cells = [cell for cell in self.ledger.items(dimension=VULNERABILITY_CLASS)
                        if cell["parent_subject_key"] == self._endpoint_key(self.export)
                        or cell["subject_key"] == self._endpoint_key(self.export)]
        self.assertTrue(export_cells)
        for cell in export_cells:
            self.assertFalse(cell["executed"])
            self.assertIn(cell["state"], ("NEEDS_OPERATOR", "BLOCKED", "NOT_TESTED"))
        waiting = {item["subject"] for item in self.intel.needs_operator()}
        self.assertTrue(any(self._endpoint_key(self.export) in subject for subject in waiting))

    def test_coverage_gaps_become_proposals_that_still_pass_policy(self):
        # The planner caps how many parameters one class probes; the parameters beyond that cap
        # are the gap worth re-proposing, and a proposal is still only a candidate.
        planner = self._planner(self._executor(), max_cycles=3, max_tasks=12,
                                coverage_proposals_per_cycle=4)
        planner.run()
        proposed = [row for row in planner.hyp.list()
                    if row["parameter"] in ("lang", "note", "sort", "tag")]
        self.assertTrue(proposed, "no coverage-driven proposal reached the hypothesis store")
        for row in proposed:
            self.assertIn(row["status"], ("PROPOSED", "READY", "RUNNING", "SUPPORTED", "REFUTED",
                                          "INCONCLUSIVE", "BLOCKED"))

    def test_a_coverage_proposal_keeps_its_parameter_and_does_not_collapse(self):
        planner = self._planner(self._executor(), max_cycles=1, max_tasks=1)
        [hid] = planner.add_proposals([{
            "category": "sqli", "target_node_id": self.search, "parameter": "note",
            "proposed_test": "coverage gap", "confidence": 0.2}], source="coverage-gap")
        row = planner.hyp.get(hid)
        self.assertEqual(row["parameter"], "note")
        [other] = planner.add_proposals([{
            "category": "sqli", "target_node_id": self.search, "parameter": "lang",
            "proposed_test": "coverage gap", "confidence": 0.2}], source="coverage-gap")
        self.assertNotEqual(hid, other)

    def test_a_coverage_proposal_cannot_widen_scope_or_authorization(self):
        outside = self.graph.upsert_node(
            "endpoint", "GET https://elsewhere.invalid/admin", label="/admin",
            attributes={"method": "GET", "origin": "https://elsewhere.invalid",
                        "path": "/admin"}, trust="inferred")
        planner = self._planner(self._executor(), max_cycles=1, max_tasks=1)
        [hid] = planner.add_proposals([{
            "category": "sqli", "target_node_id": outside, "parameter": "q",
            "required_identity": "root", "proposed_test": "coverage gap"}], source="coverage-gap")
        planner.run()
        row = planner.hyp.get(hid)
        self.assertEqual(row["status"], "BLOCKED")
        self.assertIn(row["status_reason"], ("target_out_of_scope", "identity_not_authorized"))
        self.assertFalse(row["executed"])

    def test_the_planner_never_loses_an_outcome_to_a_coverage_failure(self):
        class Broken:
            graph = None

            def __getattr__(self, name):
                def explode(*_args, **_kwargs):
                    raise RuntimeError("coverage backend unavailable")
                return explode

        audited = []
        planner = AdaptivePlanner(self.store, "eng", self.graph, executor=self._executor(),
                                  budget=PlannerBudget(max_cycles=1, max_tasks=2),
                                  audit=lambda event, details: audited.append(event),
                                  coverage_ledger=Broken())
        report = planner.run()
        self.assertEqual(report["tasks_used"], 2)
        self.assertIn("planner.coverage_failed", audited)
        self.assertTrue(planner.hyp.list("REFUTED"))

    def test_the_report_block_separates_coverage_from_gaps(self):
        report = self._planner(self._executor()).run()["coverage"]["granular"]
        for key in ("summary", "by_vulnerability_class", "by_endpoint", "identity_coverage",
                    "authorization_coverage", "business_logic_coverage",
                    "untested_attack_surface", "endpoints_discovered_but_untested",
                    "inconclusive", "blocked", "needs_operator", "top_gaps",
                    "classes_without_automation", "note"):
            self.assertIn(key, report)
        total = report["summary"]["total"]
        self.assertEqual(total["items"], total["concluded"] + total["gaps"])
        self.assertIn("Coverage counts executed tests only", report["note"])


if __name__ == "__main__":
    unittest.main()
