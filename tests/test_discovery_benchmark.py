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
import contextlib
import io
import sys
import unittest
from unittest.mock import patch

from core.benchmark.discovery import (GROUND_TRUTH, ROUTES, ClassResult,
                                      browser_execution_driver, format_report, lab_origin_scope,
                                      route_of, run_discovery_benchmark)
from core.benchmark.scenarios import ALLOWED_TEST_CLASSES
from core.benchmark.vulnerable_lab import (SCORED_CLASSES, TRAPS, VULNERABLE_CLASSES,
                                           VulnerableLabHandler, route_parameters)
from core.probes import MAX_PROBED_PARAMETERS, choose_probe_parameter, probe_parameters
from core.planner import PlannerBudget
from scripts.run_discovery_benchmark import gate_failures
from scripts.run_discovery_benchmark import main as benchmark_main
from tests.lab import LabEngagement
from tests.support import require_browser_or_skip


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

    def test_every_registered_route_is_actually_reached(self):
        """Measured against the live pipeline, not against a constructed label.

        Route derivation is shared by scoring and coverage, so a rewrite that places labels
        incorrectly scores nothing while still looking plausible in isolation. This is the
        assertion that catches it: all twelve routes get a terminal status in a real run.
        """
        coverage = self.report["coverage"]
        self.assertEqual(coverage["untested_routes"], [], coverage)
        self.assertEqual(coverage["routes_tested"], len(ROUTES), coverage)
        self.assertEqual(coverage["route_coverage"], 1.0, coverage)

    def test_no_confirmation_falls_outside_the_ground_truth(self):
        """The answer sheet must cover every cell a confirmation can land in.

        A SUPPORTED verdict on an undeclared (class, route) is scored as neither a hit nor a false
        positive, so precision would be measured over part of the surface only. ``/render``
        reflects its parameter unescaped as well as evaluating it, and a browser-confirmed XSS
        finding there used to land in exactly that blind spot.
        """
        self.assertEqual(self.report["unscored_confirmations"], [],
                         "a class confirmed on a route the ground truth does not declare")

    def test_every_scored_case_was_placed_on_a_known_route(self):
        """No class may score zero cases: that is what an unplaceable label looks like."""
        for item in self.report["per_class"]:
            with self.subTest(category=item["category"]):
                self.assertGreater(item["cases"], 0,
                                   "a class with no cases means its rows were never matched to "
                                   "the lab's ground truth")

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

    def test_the_ground_truth_is_exhaustive_over_classes_and_routes(self):
        """Every scored class is declared for every route -- no undeclared cells."""
        self.assertEqual(set(VULNERABLE_CLASSES), set(ROUTES),
                         "every registered route needs a ground-truth row")
        for category in SCORED_CLASSES:
            for route in ROUTES:
                with self.subTest(category=category, route=route):
                    self.assertIn((category, route), GROUND_TRUTH)
        self.assertEqual(len(GROUND_TRUTH), len(SCORED_CLASSES) * len(ROUTES))

    def test_each_declared_defect_names_a_class_this_lab_scores(self):
        for route, present in VULNERABLE_CLASSES.items():
            for category in present:
                with self.subTest(route=route, category=category):
                    self.assertIn(category, SCORED_CLASSES)
                    self.assertEqual(GROUND_TRUTH[(category, route)], "SUPPORTED")

    def test_every_trap_is_declared_safe_for_the_class_it_baits(self):
        for route, category in TRAPS.items():
            with self.subTest(route=route, category=category):
                self.assertIn(route, ROUTES)
                self.assertEqual(GROUND_TRUTH[(category, route)], "REFUTED",
                                 "a trap that is declared vulnerable is not a trap")

    def test_a_route_may_carry_more_than_one_real_defect(self):
        """``/render`` both evaluates its parameter and injects it unescaped."""
        self.assertEqual(set(VULNERABLE_CLASSES["/render"]), {"ssti", "xss"})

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


class BrowserDiscoveryBenchmarkTests(unittest.TestCase):
    """The same benchmark with a REAL headless Chromium, which is what xss needs to be measurable.

    Without an execution driver the xss class cannot reach SUPPORTED at all -- surviving markup is
    not proof that it executes -- so its recall is 0.000 and that number says nothing about the
    detector. Here the browser observes the DOM, so reflected XSS is scored like every other
    class, and the lab's JSON trap (`/trap/echo`, unencoded reflection a browser never parses as
    markup) has to survive it.

    ``require_browser_or_skip`` launches a browser rather than importing the package: the
    ``compatibility`` CI jobs install Playwright WITHOUT a Chromium binary and skip here, while the
    ``test`` job installs Chromium and sets ``WITHERHOARD_REQUIRE_BROWSER=1``, where a missing
    browser raises instead of skipping -- so "the browser benchmark did not run" cannot be reported
    as green.
    """

    @classmethod
    def setUpClass(cls):
        require_browser_or_skip()
        cls.lab = LabEngagement(VulnerableLabHandler,
                                allowed_classes=list(ALLOWED_TEST_CLASSES)).open()
        cls.driver = None
        try:
            cls.driver = browser_execution_driver(cls.lab.server.origin)
            if cls.driver is None:                  # probed usable above, so this is a real fault
                raise AssertionError("a browser launched for the probe but not for the benchmark")
            cls.report = run_discovery_benchmark(
                cls.lab, execution_driver=cls.driver,
                budget=PlannerBudget(max_cycles=6, max_tasks=200, select_per_cycle=40))
        except Exception:
            if cls.driver is not None:
                cls.driver.close()
            cls.lab.close()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.driver.close()
        cls.lab.close()

    def results(self):
        return {item["category"]: item for item in self.report["per_class"]}

    def test_the_report_records_that_a_real_browser_was_used(self):
        self.assertTrue(self.report["browser_execution"],
                        "the xss numbers are only readable when the run says it had a browser")
        self.assertIn("real Chromium", format_report(self.report))

    def test_reflected_xss_is_confirmed_by_an_observed_execution(self):
        xss = self.results()["xss"]
        self.assertEqual(xss["false_positives"], 0, xss)
        self.assertGreaterEqual(xss["true_positives"], 1,
                                "with a browser, a real reflected-XSS route must be confirmed")
        self.assertEqual(xss["recall"], 1.0, xss)
        self.assertEqual(xss["precision"], 1.0, xss)

    def test_both_unescaped_reflection_routes_are_confirmed(self):
        """``/echo`` and ``/render`` both inject the parameter unescaped into an HTML body."""
        rows = {route_of(row["target_label"], self.report["origin"]): row["status"]
                for row in self.lab.workflow.store.connection.execute(
                    "SELECT target_label,status FROM planner_hypotheses "
                    "WHERE engagement_id=? AND category='xss'", (self.lab.engagement_id,))}
        for route in ("/echo", "/render"):
            with self.subTest(route=route):
                self.assertEqual(rows.get(route), "SUPPORTED", rows)

    def test_the_json_trap_survives_a_real_browser(self):
        """`/trap/echo` reflects unencoded into a JSON body: a browser must not execute it."""
        self.assertEqual(GROUND_TRUTH[("xss", "/trap/echo")], "REFUTED")
        rows = {route_of(row["target_label"], self.report["origin"]): row["status"]
                for row in self.lab.workflow.store.connection.execute(
                    "SELECT target_label,status FROM planner_hypotheses "
                    "WHERE engagement_id=? AND category='xss'", (self.lab.engagement_id,))}
        self.assertNotEqual(rows.get("/trap/echo"), "SUPPORTED",
                            "unencoded reflection into JSON is not an executable sink")

    def test_no_class_reports_a_false_positive_with_a_browser_in_the_loop(self):
        for category, item in self.results().items():
            with self.subTest(category=category):
                self.assertEqual(item["false_positives"], 0, item)
        self.assertEqual(self.report["overall"]["false_positives"], 0)

    def test_no_confirmation_falls_outside_the_ground_truth(self):
        self.assertEqual(self.report["unscored_confirmations"], [],
                         "a browser-confirmed finding landed on an undeclared ground-truth cell")

    def test_every_browser_navigation_was_confined_to_the_lab(self):
        """The driver's scope guard is the broker's allowlist, narrowed to one loopback port."""
        scope = lab_origin_scope(self.report["origin"])
        self.assertTrue(scope.allows(self.report["origin"] + "/echo?q=1"))
        for outside in ("http://127.0.0.1:1/x", "http://example.com/", "file:///etc/passwd",
                        "http://169.254.169.254/latest/meta-data/"):
            with self.subTest(url=outside):
                self.assertFalse(scope.allows(outside))


class RouteDerivationTests(unittest.TestCase):
    """The rule that turns a hypothesis's target label into a lab route.

    Scoring and coverage used to derive the route two different ways, and the coverage one matched
    by SUFFIX. Four of the twelve registered routes are a suffix of another: ``/go`` of
    ``/safe/go``; ``/render`` of ``/safe/render`` and ``/trap/render``; ``/download`` of
    ``/safe/download``; ``/echo`` of ``/safe/echo`` and ``/trap/echo``. A run that tested only the
    ``/safe/*`` and ``/trap/*`` variants therefore reported their base routes as covered too, and
    route coverage could be overstated by four of twelve. These tests pin the exact rule.
    """
    ORIGIN = "http://127.0.0.1:9999"

    def labels(self, route):
        """Every label shape a hypothesis row is observed to carry for one route.

        The BARE PATH is the shape `register_surface` actually produces, and testing only the
        absolute shape is how a rewrite of this function passed its unit tests while scoring
        nothing at all against the live pipeline. All three shapes are pinned here.
        """
        return [route, f"GET {route}", f"GET {self.ORIGIN}{route}?p", f"{self.ORIGIN}{route}"]

    def test_a_route_is_derived_exactly_and_not_by_suffix(self):
        for label in self.labels("/safe/go"):
            with self.subTest(label=label):
                self.assertEqual(route_of(label, self.ORIGIN), "/safe/go")
        for label in self.labels("/go"):
            with self.subTest(label=label):
                self.assertEqual(route_of(label, self.ORIGIN), "/go")

    def test_testing_a_safe_variant_does_not_mark_its_base_route_covered(self):
        """The regression itself: ``/safe/go`` must not satisfy ``/go``."""
        for label in self.labels("/safe/go"):
            with self.subTest(label=label):
                derived = route_of(label, self.ORIGIN)
                self.assertNotEqual(derived, "/go")
                # The coverage set is exact membership, so only /safe/go is covered.
                self.assertEqual({derived} & set(ROUTES), {"/safe/go"})

    def test_every_route_that_is_a_suffix_of_another_is_distinguished(self):
        suffixes = [(short, long) for short in ROUTES for long in ROUTES
                    if short != long and long.endswith(short)]
        self.assertTrue(suffixes, "the lab must keep routes that would expose a suffix match")
        for short, long in suffixes:
            for label in self.labels(long):
                with self.subTest(short=short, long=long, label=label):
                    self.assertEqual(route_of(label, self.ORIGIN), long)

    def test_every_registered_route_round_trips_in_every_label_shape(self):
        for route in ROUTES:
            for label in self.labels(route):
                with self.subTest(route=route, label=label):
                    self.assertEqual(route_of(label, self.ORIGIN), route)

    def test_a_label_from_another_origin_is_not_a_route_of_this_lab(self):
        self.assertEqual(route_of("GET http://elsewhere.invalid/go?next", self.ORIGIN), "")
        self.assertEqual(route_of("http://elsewhere.invalid/go", self.ORIGIN), "")

    def test_a_label_that_is_not_a_route_at_all_is_rejected(self):
        for label in ("", "   ", None, "relative/path", "identity:alice"):
            with self.subTest(label=label):
                self.assertEqual(route_of(label, self.ORIGIN), "")

    def test_a_query_or_fragment_is_not_part_of_the_route(self):
        self.assertEqual(route_of("/render?greeting=x", self.ORIGIN), "/render")
        self.assertEqual(route_of("/render#frag", self.ORIGIN), "/render")


class BrowserDriverAvailabilityTests(unittest.TestCase):
    """The driver factory must fail soft, and the benchmark must import without Playwright.

    Playwright is an OPTIONAL dependency: `pip install -r requirements.txt` does not bring it, and
    the `compatibility` CI jobs install the package *without* a Chromium binary. So there are two
    distinct failure modes and the benchmark has to survive both by declining to use a browser --
    never by raising, and never by scoring xss with a stand-in.
    """

    def test_the_benchmark_imports_without_touching_playwright(self):
        """Module-level imports must not reach the optional dependency."""
        import ast
        import pathlib as pl
        for module in ("core/benchmark/discovery.py", "core/benchmark/vulnerable_lab.py",
                       "core/probes.py"):
            with self.subTest(module=module):
                tree = ast.parse((pl.Path(__file__).resolve().parents[1] / module)
                                 .read_text(encoding="utf-8"))
                for node in tree.body:            # top level only; lazy imports are the point
                    names = []
                    if isinstance(node, ast.Import):
                        names = [a.name for a in node.names]
                    elif isinstance(node, ast.ImportFrom):
                        names = [node.module or ""]
                    for name in names:
                        self.assertFalse(name.startswith("playwright"), name)
                        self.assertFalse(name.startswith("core.browser.playwright"), name)

    def test_no_driver_when_playwright_is_not_installed(self):
        import builtins

        from core.benchmark import discovery
        real = builtins.__import__

        def refuse(name, *args, **kwargs):
            if name.startswith("playwright"):
                raise ImportError("No module named 'playwright'")
            return real(name, *args, **kwargs)

        builtins.__import__ = refuse
        try:
            self.assertIsNone(discovery.browser_execution_driver("http://127.0.0.1:1"))
        finally:
            builtins.__import__ = real

    def test_no_driver_when_the_browser_binary_cannot_launch(self):
        """The package can be installed with no binary; importing it proves nothing."""
        try:
            from playwright import sync_api
        except ImportError:
            self.skipTest("playwright is not installed, which the previous test covers")

        from core.benchmark import discovery
        real = sync_api.sync_playwright

        class Failing:
            def __enter__(self):
                raise RuntimeError("Executable doesn't exist")

            def __exit__(self, *exc):
                return False

        sync_api.sync_playwright = lambda: Failing()
        try:
            self.assertIsNone(discovery.browser_execution_driver("http://127.0.0.1:1"))
        finally:
            sync_api.sync_playwright = real

    def test_a_run_without_a_browser_says_so_in_its_report(self):
        """So a recall of 0.000 for xss can never be read as a detection result."""
        report = {"browser_execution": False, "lab": "x", "origin": "http://127.0.0.1:1",
                  "per_class": [], "requests_sent": 0, "runtime_seconds": 0.0,
                  "findings": {"total": 0, "validated": 0}, "unscored_confirmations": [],
                  "overall": {"true_positives": 0, "false_positives": 0, "false_negatives": 0,
                              "true_negatives": 0, "inconclusive": 0, "not_executed": 0,
                              "cases": 0, "precision": None, "recall": None, "f1": None,
                              "inconclusive_rate": None},
                  "coverage": {"routes_registered": 0, "routes_tested": 0, "route_coverage": None,
                               "untested_routes": []}}
        text = format_report(report)
        self.assertIn("browser execution: NONE", text)
        self.assertIn("xss cannot reach SUPPORTED without it", text)
        report["browser_execution"] = True
        self.assertIn("real Chromium", format_report(report))


class RecallAccountingTests(unittest.TestCase):
    """A real vulnerability that was never attempted is still a miss."""

    def test_an_unattempted_real_vulnerability_counts_against_recall(self):
        result = ClassResult("ssti")
        result.true_positives = 1
        result.not_executed = 1
        result.not_executed_on_real = 1
        result.false_negatives = 1
        metrics = result.metrics()
        self.assertEqual(metrics["recall"], 0.5,
                         "recall must be computed over every real case, attempted or not")
        self.assertEqual(metrics["not_executed_on_real"], 1,
                         "and the reason must be reported separately from a wrong answer")

    def test_f1_is_defined_when_precision_is_measured_as_zero(self):
        result = ClassResult("open_redirect")
        result.false_positives = 1          # precision 0.0, measured
        result.false_negatives = 1          # recall 0.0, measured
        metrics = result.metrics()
        self.assertEqual(metrics["precision"], 0.0)
        self.assertIsNone(metrics["f1"], "0/0 leaves F1 genuinely undefined")

    def test_a_metric_with_no_cases_is_undefined_rather_than_zero(self):
        metrics = ClassResult("path_traversal").metrics()
        self.assertIsNone(metrics["precision"])
        self.assertIsNone(metrics["recall"])
        self.assertIsNone(metrics["f1"])


class ParameterCoverageTests(unittest.TestCase):
    """Probing one parameter per endpoint was a recall ceiling with nothing behind it.

    The ranking decided which parameter carried the probe, and whichever name lost was never
    tested at all -- so a vulnerability in the second-ranked parameter of an endpoint was
    invisible no matter how good the oracle was. These pin the ranking, the cap, and the fact that
    both answers come from one definition.
    """

    def test_every_matching_parameter_is_offered_best_first(self):
        ranked = probe_parameters(["page", "file", "q", "id"], "path_traversal")
        self.assertEqual([name for name, _hint in ranked], ["file", "page"],
                         "both traversal-shaped names, and `file` outranks `page`")

    def test_the_single_pick_is_the_first_of_the_ranking(self):
        """One definition, two views: `choose_probe_parameter` must not disagree with the list."""
        for names in (["page", "file"], ["download", "report"], ["q"], []):
            with self.subTest(names=names):
                ranked = probe_parameters(names, "path_traversal")
                self.assertEqual(choose_probe_parameter(names, "path_traversal"),
                                 ranked[0] if ranked else None)

    def test_a_wide_endpoint_cannot_flood_the_budget(self):
        many = [f"file{index}" for index in range(20)]
        self.assertEqual(len(probe_parameters(many, "path_traversal")), MAX_PROBED_PARAMETERS)

    def test_a_parameter_carrying_no_signal_is_not_offered(self):
        self.assertEqual(probe_parameters(["id", "limit", "offset"], "path_traversal"), [])

    def test_a_name_no_probe_could_be_sent_in_is_never_ranked(self):
        """The rule lives in the ranking, so a caller cannot rank a name it then cannot use.

        `ssti` is why this matters most: `parameter_hint` answers "rendered-parameter" for every
        name outside `SSTI_EXCLUDED`, so the ranking has no hint table to fall back on and this
        filter is the only thing between a discovered name and a hypothesis naming it. Each name
        below matches a hint and is still unsendable: a space, a redacted value, a non-ASCII
        character, 80 characters.
        """
        unsendable = ["file path", "session_file", "doc" + chr(233), "page" * 20]
        for kind in ("path_traversal", "ssti"):
            with self.subTest(kind=kind):
                ranked = probe_parameters(unsendable + ["file"], kind)
                self.assertEqual([name for name, _hint in ranked], ["file"],
                                 "only the one name a probe can actually be carried in")
                self.assertEqual(choose_probe_parameter(unsendable, kind), None,
                                 "and the single-pick view agrees rather than picking one")


class CellAggregationTests(unittest.TestCase):
    """One ground-truth cell is one question, however many parameters answer it."""

    def setUp(self):
        self.lab = LabEngagement(VulnerableLabHandler,
                                 allowed_classes=list(ALLOWED_TEST_CLASSES)).open()
        self.addCleanup(self.lab.close)

    def statuses_for(self, route, category):
        rows = self.lab.workflow.store.connection.execute(
            "SELECT parameter,status,target_label FROM planner_hypotheses "
            "WHERE engagement_id=? AND category=?",
            (self.lab.engagement_id, category)).fetchall()
        origin = self.lab.server.origin
        return {row["parameter"]: row["status"] for row in rows
                if route_of(row["target_label"], origin) == route}

    def test_a_vulnerability_in_a_second_ranked_parameter_is_found(self):
        """`/report` is the case the old one-parameter-per-endpoint planner could not reach.

        Its traversal sink is `page`; `file` is allowlisted and refutes. Every name-ranked chooser
        puts `file` first, so probing a single parameter tested the safe one and concluded the
        route was clean. The assertion below is on the ranking as much as on the finding: if
        `page` ever became the top pick, this test would stop proving anything.
        """
        ranked = [name for name, _hint in probe_parameters(list(route_parameters("/report")),
                                                           "path_traversal")]
        self.assertEqual(ranked[0], "file", "the safe parameter must still rank first")
        self.assertIn("page", ranked[1:], "the vulnerable one must still be reached only by depth")

        report = run_discovery_benchmark(
            self.lab, categories=("path_traversal",),
            budget=PlannerBudget(max_cycles=6, max_tasks=200, select_per_cycle=40))
        per_class = {item["category"]: item for item in report["per_class"]}["path_traversal"]
        self.assertEqual(per_class["false_negatives"], 0, per_class["errors"])
        self.assertEqual(per_class["true_positives"], 2,
                         "both /download and /report must be found")
        self.assertIn("page", per_class["parameters_probed"])
        self.assertIn("file", per_class["parameters_probed"])

    def test_each_parameter_is_a_distinct_hypothesis_sending_a_distinct_request(self):
        run_discovery_benchmark(
            self.lab, categories=("path_traversal",),
            budget=PlannerBudget(max_cycles=6, max_tasks=200, select_per_cycle=40))
        statuses = self.statuses_for("/report", "path_traversal")
        self.assertEqual(set(statuses), {"file", "page"},
                         "one hypothesis per parameter, each naming its own")
        # The dispositions differing IS the proof that the requests differed: the same URL against
        # a deterministic handler cannot come back disclosed once and refuted once. This is what
        # failed while `HypothesisStore._row` did not read the column back -- both hypotheses then
        # probed the top-ranked parameter and both refuted, duplicating the work and finding
        # nothing. `active_request_log` deliberately stores no URL, so there is nothing to compare
        # directly, and the distinct executions below are the second half of the evidence.
        self.assertEqual(statuses["page"], "SUPPORTED")
        self.assertEqual(statuses["file"], "REFUTED")
        executions = [row["last_execution_id"] for row in
                      self.lab.workflow.store.connection.execute(
                          "SELECT parameter,last_execution_id,target_label FROM planner_hypotheses "
                          "WHERE engagement_id=? AND category='path_traversal'",
                          (self.lab.engagement_id,))
                      if route_of(row["target_label"], self.lab.server.origin) == "/report"]
        self.assertEqual(len(executions), len(set(executions)),
                         "each parameter must be its own execution, not a shared one")
        self.assertTrue(all(executions), "both parameters must actually have executed")


class CellPrecedenceTests(unittest.TestCase):
    """How several parameters' verdicts fold into one cell verdict, which decides the score."""

    def fold(self, statuses):
        # The same precedence `run_discovery_benchmark` applies, exercised directly so each rule
        # is pinned without standing up a lab for every combination.
        resolved = {"SUPPORTED", "REFUTED", "INCONCLUSIVE"}
        statuses = set(statuses)
        if "SUPPORTED" in statuses:
            return "SUPPORTED"
        if "INCONCLUSIVE" in statuses:
            return "INCONCLUSIVE"
        if statuses - resolved:
            return "NOT_EXECUTED"
        return "REFUTED" if "REFUTED" in statuses else "NOT_EXECUTED"

    def test_a_confirmation_on_any_parameter_answers_the_cell(self):
        self.assertEqual(self.fold(["REFUTED", "SUPPORTED"]), "SUPPORTED")
        self.assertEqual(self.fold(["INCONCLUSIVE", "SUPPORTED"]), "SUPPORTED")

    def test_anything_undecided_outranks_a_refutation(self):
        """"Absent" is a claim about the route; it is not established while a parameter is open."""
        self.assertEqual(self.fold(["REFUTED", "INCONCLUSIVE"]), "INCONCLUSIVE")
        self.assertEqual(self.fold(["REFUTED", "PROPOSED"]), "NOT_EXECUTED",
                         "a parameter never attempted must not be scored as a true negative")

    def test_a_refutation_needs_every_parameter_refuted(self):
        self.assertEqual(self.fold(["REFUTED", "REFUTED"]), "REFUTED")
        self.assertEqual(self.fold(["REFUTED"]), "REFUTED")


class BenchmarkGateTests(unittest.TestCase):
    """`--fail-on-false-positive` is documented as the way to break a build on a regression.

    It read one number, so a run that measured nothing passed it: `--categories path-traversal`
    (a hyphen where the category has an underscore) produced an all-zero ClassResult, printed a
    clean table and exited 0. `--categories` is now closed to the scored set, an empty list is
    refused, and the gate also fails on the two outcomes that are worse than a false positive
    but were invisible to it.
    """

    def report(self, **overrides):
        base = {"overall": {"false_positives": 0}, "unscored_confirmations": [],
                "per_class": [{"refuted_real": 0}]}
        base.update(overrides)
        return base

    def test_a_clean_report_passes(self):
        self.assertEqual(gate_failures(self.report(), fail_on_false_positive=True), [])

    def test_the_gate_is_off_unless_asked_for(self):
        self.assertEqual(
            gate_failures(self.report(overall={"false_positives": 3}),
                          fail_on_false_positive=False), [])

    def test_a_false_positive_fails(self):
        self.assertEqual(len(gate_failures(self.report(overall={"false_positives": 1}),
                                           fail_on_false_positive=True)), 1)

    def test_a_confirmation_outside_the_answer_sheet_fails(self):
        """Scored as neither a hit nor a false positive, so precision was measured over less than
        the whole surface -- the one outcome the printed report named and the gate did not."""
        failures = gate_failures(self.report(unscored_confirmations=[["ssti", "/render"]]),
                                 fail_on_false_positive=True)
        self.assertEqual(len(failures), 1)
        self.assertIn("answer sheet", failures[0])

    def test_a_refuted_real_vulnerability_fails(self):
        failures = gate_failures(self.report(per_class=[{"refuted_real": 0}, {"refuted_real": 2}]),
                                 fail_on_false_positive=True)
        self.assertEqual(len(failures), 1)
        self.assertIn("REFUTED", failures[0])

    def test_the_categories_flag_is_closed_to_the_scored_set(self):
        """argparse exits 2 before the lab is ever started, so this costs nothing."""
        for argv in (["--categories", "path-traversal"], ["--categories"],
                     ["--categories", "sqli"]):
            with self.subTest(argv=argv):
                with patch.object(sys, "argv", ["run_discovery_benchmark.py"] + argv):
                    with self.assertRaises(SystemExit) as caught:
                        with contextlib.redirect_stderr(io.StringIO()):
                            benchmark_main()
                self.assertEqual(caught.exception.code, 2)
