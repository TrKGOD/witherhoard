"""One real engagement against the local vulnerable lab, and what it is allowed to prove.

The Roadmap 3 subsystems -- artifacts, reproduction packages, granular coverage, regression
testing -- were unit-tested and never measured: nothing drove them through the scope-enforcing
broker and the ordinary planner entrypoint at once, and the coverage ledger in particular was
reachable from its tests alone, because `AssessmentPipeline` never passed one. The harness under
test here (`core.benchmark.lab_engagement`) drives all four and reports whether each claim holds:

1. coverage cells reach `executed` and then a conclusion because work ran, traceable to a logged
   broker request and a verified validation record;
2. a coverage gap is proposed by `CoverageIntelligence`, selected by the live planner, executed;
3. a reproduction package is generated from vault evidence and then executed through the broker;
4. one finding retests FIX_VERIFIED against a patched lab and one STILL_PRESENT against the
   unpatched lab, with the original evidence and package version intact afterwards.

Nothing below the lab's own request handler is mocked, and every request crosses loopback. The
engagement runs once for the whole module: the assertions read its record and its database.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from http.client import HTTPConnection
from urllib.parse import urlencode

from core.benchmark.lab_engagement import (FIX_ROUTE, PRESENT_CLASS, PRESENT_ROUTE,
                                           format_report, not_exercised, run_lab_engagement)
from core.benchmark.scenarios import ALLOWED_TEST_CLASSES
from core.benchmark.vulnerable_lab import (GROUND_TRUTH, ROUTES, SAFE_TWIN, SCORED_CLASSES,
                                           WIDE_ROUTE, WIDE_ROUTE_GROUND_TRUTH,
                                           WIDE_ROUTE_PARAMETERS, WIDE_ROUTE_SINK,
                                           PatchableVulnerableLabHandler, VulnerableLabHandler,
                                           route_parameters)
from core.probes import MAX_PROBED_PARAMETERS, probe_parameters
from core.regression import FIX_VERIFIED, REGRESSION_DETECTED, STILL_PRESENT
from core.planner import PlannerBudget
from tests.lab import LabEngagement, LabServer


class WideRouteTests(unittest.TestCase):
    """`/archive`: a route with more inputs than one class will probe.

    The gap proposer exists for the inputs a probe budget leaves untested, and on the lab's
    original thirteen routes there were none -- no endpoint had more parameters than
    `MAX_PROBED_PARAMETERS`, so `CoverageIntelligence` had nothing to propose and the subsystem
    could not be measured at all. This route creates the gap honestly: the one parameter that
    reaches the sink is the one the hint ranking puts outside the cap.
    """

    @classmethod
    def setUpClass(cls):
        cls.server = LabServer(PatchableVulnerableLabHandler).start()

    @classmethod
    def tearDownClass(cls):
        PatchableVulnerableLabHandler.patched = frozenset()
        cls.server.stop()

    def get(self, route, **params):
        """One GET, without following a redirect: a 302's own body and status are the evidence."""
        connection = HTTPConnection("127.0.0.1", self.server.port, timeout=10)
        try:
            connection.request("GET", route + ("?" + urlencode(params) if params else ""))
            response = connection.getresponse()
            body = response.read().decode("utf-8", "replace")
            # The Location header is part of what a route says: a 302 has no body at all.
            return response.status, body + "\n" + str(response.getheader("Location") or "")
        finally:
            connection.close()

    def test_the_sink_parameter_is_the_one_a_probe_budget_cannot_reach(self):
        self.assertGreater(len(WIDE_ROUTE_PARAMETERS), MAX_PROBED_PARAMETERS)
        ranked = [name for name, _hint in probe_parameters(list(WIDE_ROUTE_PARAMETERS),
                                                           "path_traversal")]
        self.assertEqual(len(ranked), MAX_PROBED_PARAMETERS)
        self.assertNotIn(WIDE_ROUTE_SINK, ranked)       # hence a real, non-contrived gap

    def test_only_the_sink_parameter_reaches_the_fixture(self):
        status, body = self.get(WIDE_ROUTE, **{WIDE_ROUTE_SINK: "../../../etc/passwd"})
        self.assertEqual(status, 200)
        self.assertIn("root:x:0:0", body)
        for name in WIDE_ROUTE_PARAMETERS:
            if name == WIDE_ROUTE_SINK:
                continue
            with self.subTest(parameter=name):
                _status, other = self.get(WIDE_ROUTE, **{name: "../../../etc/passwd"})
                self.assertNotIn("root:x:0:0", other)

    def test_nothing_on_the_route_is_reflected(self):
        # Reflection would make an injection class look present on a route that has none, which
        # is what its answer-sheet rows (REFUTED for sqli, ssti, xss) assert it does not.
        marker = "wh-probe-7{{7*7}}<b>"
        for name in WIDE_ROUTE_PARAMETERS:
            with self.subTest(parameter=name):
                _status, body = self.get(WIDE_ROUTE, **{name: marker})
                self.assertNotIn(marker, body)
                self.assertNotIn("49", body)

    def test_the_route_has_an_answer_sheet_and_stays_out_of_the_scored_tables(self):
        # Declared, so a false positive on it is visible; outside ROUTES and GROUND_TRUTH, so the
        # discovery benchmark's own numbers and assertions are untouched by its existence.
        self.assertNotIn(WIDE_ROUTE, ROUTES)
        self.assertEqual([key for key in GROUND_TRUTH if key[1] == WIDE_ROUTE], [])
        for category in SCORED_CLASSES:
            self.assertIn((category, WIDE_ROUTE), WIDE_ROUTE_GROUND_TRUTH)
        self.assertEqual(WIDE_ROUTE_GROUND_TRUTH[("path_traversal", WIDE_ROUTE)], "SUPPORTED")
        self.assertEqual(route_parameters(WIDE_ROUTE), WIDE_ROUTE_PARAMETERS)
        self.assertEqual(route_parameters("/go"), ("next",))        # the str form still works
        self.assertEqual(route_parameters("/nonexistent"), ("q",))

    def test_the_lab_proper_is_never_patchable(self):
        self.assertFalse(VulnerableLabHandler._patched(VulnerableLabHandler, "/go"))

    def test_a_patched_route_is_fixed_behind_the_same_url(self):
        """A retest must meet a *remediated* target, not a different one.

        The finding's asset, the engagement's scope and the recorded URL all stay what they were,
        so the regression engine judges the fix rather than refusing the retest as out of scope.
        """
        status, body = self.get("/go", next="https://elsewhere.invalid/cb")
        self.assertEqual(status, 302)
        self.assertIn("elsewhere.invalid", body)        # the defect: an attacker-named host
        PatchableVulnerableLabHandler.patched = frozenset(SAFE_TWIN) | {WIDE_ROUTE}
        try:
            _status, patched = self.get("/go", next="https://elsewhere.invalid/cb")
            self.assertNotIn("elsewhere.invalid", patched)
            self.assertNotIn("root:x:0:0",
                             self.get(WIDE_ROUTE, **{WIDE_ROUTE_SINK: "../../etc/passwd"})[1])
        finally:
            PatchableVulnerableLabHandler.patched = frozenset()
        self.assertIn("root:x:0:0",
                      self.get(WIDE_ROUTE, **{WIDE_ROUTE_SINK: "../../etc/passwd"})[1])


class LabEngagementTests(unittest.TestCase):
    """One engagement, shared by the assertions below: it sends real requests, so it runs once."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.lab = LabEngagement(PatchableVulnerableLabHandler,
                                allowed_classes=list(ALLOWED_TEST_CLASSES)).open()
        try:
            cls.record = run_lab_engagement(
                cls.lab, out_dir=Path(cls.tmp.name) / "run",
                budget=PlannerBudget(max_cycles=6, max_tasks=200, select_per_cycle=40))
        except Exception:
            cls.lab.close()
            cls.tmp.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        PatchableVulnerableLabHandler.patched = frozenset()
        cls.lab.close()
        try:
            cls.tmp.cleanup()
        except (PermissionError, OSError):
            pass            # Windows holds the snapshot briefly after close

    # -- the engagement itself -------------------------------------------------------------
    def test_requests_really_crossed_loopback_and_findings_were_validated(self):
        self.assertGreater(self.record["engagement"]["requests_sent"], 0,
                           "an engagement that sent no requests measures nothing")
        self.assertGreater(self.record["engagement"]["validated_findings"], 0)
        self.assertEqual(self.record["engagement"]["coverage_bookkeeping_failures"], [])

    def test_the_run_scores_against_the_answer_sheet_without_a_false_positive(self):
        scoring = self.record["scoring"]
        self.assertGreater(scoring["cells_scored"], 0)
        self.assertEqual(scoring["disagreements"], [])
        for category, item in scoring["per_class"].items():
            with self.subTest(category=category):
                self.assertEqual(item["false_positives"], 0, item)

    # -- claim 1: coverage written by real work --------------------------------------------
    def test_coverage_cells_are_written_from_genuine_broker_executions(self):
        coverage = self.record["claim_1_coverage"]
        self.assertTrue(coverage["established"], coverage)
        self.assertGreater(coverage["cells"]["total"], 0)
        self.assertGreater(coverage["cells"]["concluded"], 0)
        # Every conclusion traces to a logged broker request AND a verified validation record.
        self.assertEqual(coverage["concluded_cells_without_that_chain"], [])
        self.assertEqual(
            coverage["concluded_cells_traced_to_a_broker_request_and_a_verified_record"],
            coverage["cells"]["concluded"])
        self.assertGreater(coverage["distinct_executions_behind_concluded_cells"], 1)
        self.assertGreater(coverage["distinct_records_behind_concluded_cells"], 1)

    def test_no_facet_claims_a_test_ran_without_naming_it(self):
        coverage = self.record["claim_1_coverage"]
        self.assertEqual(coverage["facet_cells_without_an_execution"], [])
        self.assertGreater(coverage["facet_cells_traced_to_a_broker_request"], 0)

    def test_the_two_coverage_invariants_hold_after_a_real_run(self):
        coverage = self.record["claim_1_coverage"]
        self.assertEqual(coverage["ratchet_or_conclusion_violations"], [])
        audit = coverage["event_audit"]
        self.assertEqual(audit["conclusive_events"],
                         audit["conclusive_events_carrying_a_validation_record"])
        # A settled cell is not re-concluded once per planner cycle.
        self.assertEqual(audit["conclusive_events_that_re_record_a_state_the_cell_already_had"], 0)

    def test_every_ledger_execution_behind_coverage_is_a_logged_broker_request(self):
        coverage = self.record["claim_1_coverage"]
        self.assertGreater(coverage["broker_requests_logged"], 0)
        self.assertEqual(coverage["ledger_executions"],
                         coverage["ledger_executions_tied_to_a_broker_request"])

    # -- claim 2: a gap proposed, selected and executed ------------------------------------
    def test_a_coverage_gap_is_proposed_selected_by_the_planner_and_executed(self):
        proposals = self.record["claim_2_gap_proposals"]
        self.assertTrue(proposals["established"], proposals)
        self.assertGreater(proposals["proposals_emitted"], 0)
        self.assertGreater(proposals["selected_by_the_live_planner"], 0)
        self.assertGreater(proposals["executed"], 0)
        self.assertLessEqual(proposals["selected_by_the_live_planner"],
                             proposals["proposals_emitted"])
        self.assertLessEqual(proposals["executed"], proposals["selected_by_the_live_planner"])

    def test_the_gap_proposer_reaches_a_defect_the_generator_could_not(self):
        proposals = self.record["claim_2_gap_proposals"]
        self.assertTrue(proposals["found_a_defect_the_generator_could_not_reach"], proposals)
        wide = proposals["wide_route"]
        self.assertEqual(wide["sink_parameter"], WIDE_ROUTE_SINK)
        self.assertEqual(wide["generator_classes_on_the_sink_parameter"], [])
        self.assertIn(PRESENT_CLASS, wide["coverage_proposal_classes_on_the_sink_parameter"])
        self.assertGreater(wide["hypotheses_the_generator_produced"], 0)   # it was not idle
        # ...and the proposal on the sink parameter is the one that found the defect.
        sink = [item for item in self.record["claim_2_gap_proposals"]["detail"]
                if item["parameter"] == WIDE_ROUTE_SINK and item["category"] == PRESENT_CLASS]
        self.assertEqual(len(sink), 1, sink)
        self.assertTrue(sink[0]["selected_by_the_planner"])
        self.assertTrue(sink[0]["executed"])
        self.assertEqual(sink[0]["status"], "SUPPORTED")
        self.assertTrue(sink[0]["findings"])

    # -- claim 3: a package generated, then executed ---------------------------------------
    def test_a_reproduction_package_moves_from_generated_to_executed(self):
        package = self.record["claim_3_reproduction"]
        self.assertTrue(package["established"], package)
        self.assertEqual(package["package"]["state_at_generation"], "generated")
        self.assertEqual(package["package"]["state_after_execution"], "executed")
        self.assertTrue(package["package"]["evidence_sufficient"])
        self.assertEqual(package["package"]["missing_evidence"], [])
        self.assertGreater(package["package"]["source_artifacts"], 0)

    def test_the_package_was_executed_through_the_broker(self):
        sent = self.record["claim_3_reproduction"]["sent_through_the_broker"]
        self.assertTrue(sent, "a package marked executed with no brokered request behind it")
        for request in sent:
            self.assertIn(request["method"], ("GET", "HEAD", "OPTIONS"))
            self.assertTrue(request["execution_id"])
            self.assertTrue(200 <= int(request["status_code"]) < 400, request)

    def test_the_package_still_verifies_after_being_executed(self):
        integrity = self.record["claim_3_reproduction"]["integrity_after_execution"]
        self.assertTrue(integrity["record_intact"])
        self.assertTrue(integrity["generated_artifacts_valid"])
        self.assertTrue(integrity["usable_for_retest"])
        self.assertEqual(integrity["drifted_source_artifacts"], [])
        self.assertEqual(integrity["source_artifacts_verified"],
                         integrity["source_artifacts_total"])

    def test_the_rendered_script_refuses_to_send_until_authorization_is_confirmed(self):
        gate = self.record["claim_3_reproduction"]["confirm_authorized_gate"]
        self.assertTrue(gate["ran"])
        self.assertTrue(gate["refused"])
        self.assertNotEqual(gate["exit_code"], 0)
        self.assertTrue(gate["printed_the_request_it_would_send"])

    def test_the_executed_state_reaches_the_report(self):
        reproduction = self.record["claim_3_reproduction"]
        self.assertTrue(reproduction["report_says_executed"])
        self.assertFalse(reproduction["report_says_generated_only"])
        self.assertEqual(reproduction["reported_state"].get("executed"), 1)

    # -- claim 4: a fix verified, a defect still present -----------------------------------
    def test_a_patched_finding_verifies_and_an_unpatched_one_is_still_present(self):
        regression = self.record["claim_4_regression"]
        self.assertTrue(regression["established"], regression)
        outcomes = regression["outcomes"]
        self.assertEqual(outcomes["fix_verified"]["outcome"], FIX_VERIFIED)
        self.assertEqual(outcomes["regression_detected"]["outcome"], REGRESSION_DETECTED)
        self.assertEqual(outcomes["still_present"]["outcome"], STILL_PRESENT)
        # The fix and the regression are the same finding, on the route that was patched; the
        # defect that was never touched is a different finding on a different route.
        self.assertEqual(outcomes["fix_verified"]["finding_id"],
                         outcomes["regression_detected"]["finding_id"])
        self.assertNotEqual(outcomes["still_present"]["finding_id"],
                            outcomes["fix_verified"]["finding_id"])
        self.assertIn(FIX_ROUTE, outcomes["fix_verified"]["probe_url"])
        self.assertIn(PRESENT_ROUTE, outcomes["still_present"]["probe_url"])
        self.assertEqual(outcomes["fix_verified"]["finding_status_after"], "resolved")
        self.assertEqual(outcomes["still_present"]["finding_status_after"], "validated")
        for item in outcomes.values():
            self.assertTrue(item["evidence_verified"], item["label"])
            self.assertTrue(item["retest_execution_ids"], item["label"])
            self.assertEqual(item["history"]["scope_status"], "verified", item["label"])

    def test_every_retest_was_initiated_by_the_production_stage(self):
        """The part that had to be true for this claim to be about the framework.

        The first run of this measurement drove ``retest_probe`` and ``RegressionTester``
        itself, which is how it found that nothing in the engagement flow ever initiated a
        retest (``docs/CAPABILITY_AUDIT.md`` section 3 item 5). These retests go through
        ``core.regression.stage``, so what is measured is the caller the framework now has --
        including that it recovers the hypothesis behind a finding on its own, from the record
        that established it, rather than being handed one.
        """
        outcomes = self.record["claim_4_regression"]["outcomes"]
        self.assertTrue(outcomes)
        for item in outcomes.values():
            self.assertTrue(item.get("initiated_by_stage"), item["label"])
            self.assertEqual(item["stage_recovered_hypothesis"], item["hypothesis_asked_for"],
                             item["label"])

    def test_a_verified_fix_that_breaks_again_is_told_apart_from_one_never_fixed(self):
        # The distinction a report cannot make without persisted history.
        self.assertTrue(self.record["claim_4_regression"]["regression_distinction_established"])
        for rows in self.record["claim_4_regression"]["history"]["by_finding"].values():
            for row in rows:
                self.assertTrue(row["history_integrity"], row)
                self.assertEqual(row["scope_status"], "verified", row)
                self.assertTrue(row["evidence_refs"], row)      # judged on named evidence
                self.assertTrue(row["executions"], row)
                self.assertTrue(row["validation_record_id"], row)
                # A finding with a package is retested against it and the package still
                # verifies; a finding without one is still retested, and says so.
                if row["reproduction_package"] is not None:
                    self.assertEqual(row["reproduction_package"]["integrity"], "verified", row)
                    self.assertEqual(row["reproduction_package"]["version"], 1, row)

    def test_the_original_proof_survives_every_retest(self):
        preserved = self.record["claim_4_regression"]["original_proof_preserved"]
        self.assertTrue(preserved["original_record_unchanged"])
        self.assertTrue(preserved["original_record_still_present"])
        self.assertTrue(preserved["original_package_still_verifies"])
        self.assertTrue(preserved["original_package_sources_unchanged"])
        self.assertTrue(preserved["original_package_usable_for_retest"])
        # Three retests later the package is still the version the finding was judged on.
        self.assertEqual(preserved["original_package_version"], 1)
        self.assertEqual(preserved["current_package_version"],
                         preserved["original_package_version"])

    def test_a_retest_outcome_is_folded_back_into_coverage_with_a_record(self):
        after = self.record["claim_4_regression"]["coverage_after_retest"]
        self.assertGreater(after["events"], 0)
        self.assertTrue(after["all_carry_a_validation_record"])

    # -- reporting -------------------------------------------------------------------------
    def test_the_report_carries_the_new_sections_and_no_fixture_content(self):
        reporting = self.record["reporting"]
        self.assertGreater(reporting["artifact_count"], 0)
        self.assertEqual(reporting["artifact_integrity_failed"], [])
        self.assertFalse(reporting["fixture_content_in_the_rendered_report"])
        for section in ("granular_coverage", "reproduction_packages", "regression_history",
                        "artifact_inventory"):
            self.assertIn(section, reporting["sections_present"], section)
        self.assertTrue(reporting["limitations"])

    def test_the_record_is_serialisable_and_reports_what_it_did_not_establish(self):
        self.assertTrue(self.record["all_claims_established"], self.record["claims"])
        json.loads(json.dumps(self.record))     # the measurements must survive a round trip
        text = format_report(self.record)
        self.assertIn("coverage_ledger_from_real_executions", text)
        self.assertIn("[PASS]", text)
        self.assertNotIn("[FAIL]", text)

    def test_the_account_names_what_the_run_never_reached(self):
        # A passing claim says what ran, never what did not: these are documented paths in the
        # same subsystems with no measurement behind them, and the written account must say so.
        missing = not_exercised(self.record)
        self.assertTrue(missing, "a run that reached every path in these subsystems is not credible")
        self.assertIn("not established by this run", format_report(self.record))
        for item in missing:
            self.assertIn(item, format_report(self.record))


if __name__ == "__main__":
    unittest.main()
