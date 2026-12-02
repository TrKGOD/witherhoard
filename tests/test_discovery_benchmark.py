"""End-to-end: the real pipeline against a known-vulnerable local lab, scored against ground truth.

Nothing is mocked below the lab's own request handler. The graph, the planner, the deterministic
policy gate, tool selection, the scope-enforcing HTTP broker, the evidence vault, the independent
oracles and the finding lifecycle all run, and every request really crosses loopback.

The lab's trap routes are the point. Three of them are shaped exactly like a finding and are not
one, so a run that reports them has a measurable precision loss rather than an argument about
interpretation:

* ``/trap/redirect`` -- the probe URL echoed inside a same-origin ``Location``;
* ``/trap/render``   -- the expected product printed as ordinary page content;
* ``/trap/file``     -- the refused path echoed back with no file content.
"""
import json
import unittest

from core.benchmark.discovery import (GROUND_TRUTH, ROUTES, format_report,
                                      run_discovery_benchmark)
from core.benchmark.scenarios import ALLOWED_TEST_CLASSES
from core.benchmark.vulnerable_lab import VulnerableLabHandler
from core.planner import PlannerBudget
from tests.lab import LabEngagement


class DiscoveryBenchmarkTests(unittest.TestCase):
    """One benchmark run, shared by the assertions below: it sends real requests, so it runs once."""

    @classmethod
    def setUpClass(cls):
        cls.lab = LabEngagement(VulnerableLabHandler,
                                allowed_classes=list(ALLOWED_TEST_CLASSES)).open()
        try:
            cls.report = run_discovery_benchmark(
                cls.lab, budget=PlannerBudget(max_cycles=6, max_tasks=200, select_per_cycle=40))
        except Exception:
            cls.lab.close()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.lab.close()

    def results(self):
        return {item["category"]: item for item in self.report["per_class"]}

    # -- the numbers the brief asks for ----------------------------------------------------
    def test_every_scored_class_was_actually_executed(self):
        for category, item in self.results().items():
            with self.subTest(category=category):
                self.assertGreater(item["cases"], 0, f"{category} scored no cases")
                self.assertEqual(item["not_executed"], 0,
                                 f"{category} had hypotheses that never ran: {item}")

    def test_requests_really_reached_the_lab(self):
        self.assertGreater(self.report["requests_sent"], 0,
                           "a benchmark that sent no requests measures nothing")

    def test_no_false_positive_in_any_class(self):
        """Precision is the first-order requirement: a trap route must never become a finding."""
        for category, item in self.results().items():
            with self.subTest(category=category):
                self.assertEqual(item["false_positives"], 0,
                                 f"{category} reported a false positive: {item['errors']}")

    def test_each_vulnerable_route_is_confirmed(self):
        expected = {category for (category, _route), truth in GROUND_TRUTH.items()
                    if truth == "SUPPORTED"}
        for category, item in self.results().items():
            if category not in expected:
                continue
            with self.subTest(category=category):
                # Reflection cannot confirm without a browser observation, by design; it must
                # still establish the injection rather than refute it.
                if category == "xss":
                    self.assertEqual(item["false_positives"], 0)
                    continue
                self.assertGreaterEqual(item["true_positives"], 1,
                                        f"{category} missed its vulnerable route: {item['errors']}")

    def test_no_real_vulnerability_is_actively_refuted(self):
        """The worst error of all: a confident wrong answer about a route that is vulnerable.
        Leaving it INCONCLUSIVE also costs recall, but is counted separately as an honest miss."""
        for category, item in self.results().items():
            with self.subTest(category=category):
                self.assertEqual(item["refuted_real"], 0,
                                 f"{category} refuted a real vulnerability: {item['errors']}")

    def test_confirmed_classes_reach_precision_of_one(self):
        for category in ("open_redirect", "ssti", "path_traversal"):
            with self.subTest(category=category):
                item = self.results()[category]
                self.assertEqual(item["precision"], 1.0,
                                 f"{category} precision is {item['precision']}: {item['errors']}")

    def test_a_confirmation_produced_an_independently_validated_finding(self):
        self.assertGreater(self.report["findings"]["validated"], 0,
                           "a confirmed class must reach a validated finding")
        rows = self.lab.workflow.store.connection.execute(
            "SELECT proposed_by,validated_by FROM findings WHERE status='validated'").fetchall()
        for row in rows:
            self.assertNotEqual(row["proposed_by"], row["validated_by"],
                                "the proposer must not be the validator")

    def test_coverage_is_measured_and_reported(self):
        coverage = self.report["coverage"]
        self.assertEqual(coverage["routes_registered"], len(ROUTES))
        self.assertGreater(coverage["routes_tested"], 0)
        self.assertLessEqual(coverage["routes_tested"], coverage["routes_registered"])

    def test_undefined_metrics_are_none_rather_than_a_flattering_number(self):
        for item in self.report["per_class"]:
            with self.subTest(category=item["category"]):
                if item["true_positives"] + item["false_positives"] == 0:
                    self.assertIsNone(item["precision"])
                if item["true_positives"] + item["false_negatives"] == 0:
                    self.assertIsNone(item["recall"])

    def test_the_report_serialises_and_formats(self):
        json.dumps(self.report)                      # must round-trip for --json-out
        text = format_report(self.report)
        self.assertIn("OVERALL", text)
        self.assertIn("route coverage", text)

    def test_a_second_run_sends_no_further_requests_without_new_evidence(self):
        """The planner must recognise work it has already done."""
        before = self.report["requests_sent"]
        again = run_discovery_benchmark(
            self.lab, budget=PlannerBudget(max_cycles=2, max_tasks=50, select_per_cycle=40))
        self.assertEqual(again["requests_sent"], before,
                         "a repeat run re-tested the same hypotheses with no new evidence")


class LabGroundTruthTests(unittest.TestCase):
    """The lab itself must be what it claims: every route declared, every trap really a trap."""

    def test_every_ground_truth_route_exists_in_the_route_table(self):
        for (_category, route) in GROUND_TRUTH:
            with self.subTest(route=route):
                self.assertIn(route, ROUTES, "a scored route has no registered parameter")

    def test_every_route_has_ground_truth_for_at_least_one_class(self):
        scored = {route for (_category, route) in GROUND_TRUTH}
        self.assertEqual(set(ROUTES), scored,
                         "a lab route with no declared answer cannot be scored")

    def test_the_lab_declares_both_vulnerable_and_safe_cases_per_class(self):
        by_class: dict = {}
        for (category, _route), truth in GROUND_TRUTH.items():
            by_class.setdefault(category, set()).add(truth)
        for category, truths in by_class.items():
            with self.subTest(category=category):
                self.assertEqual(truths, {"SUPPORTED", "REFUTED"},
                                 "a class needs a positive and a negative case to be measurable")


if __name__ == "__main__":
    unittest.main()
