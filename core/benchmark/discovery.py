"""Vulnerability-discovery benchmark: the real pipeline against a known-vulnerable local lab.

This is not the synthetic scenario harness in :mod:`core.benchmark.runner`, which scores oracles on
fabricated evidence. Here the whole path runs for real -- graph, planner, deterministic policy,
tool selection, the scope-enforcing HTTP broker, the evidence vault, the independent oracles -- and
every request actually reaches :mod:`core.benchmark.vulnerable_lab` over loopback. The only thing
supplied in advance is the attack surface (the routes and parameters a crawler would have found)
and the answer sheet.

What it reports, per vulnerability class and overall:

* true/false positives and negatives against :data:`vulnerable_lab.GROUND_TRUTH`;
* precision, recall and F1 -- reported as ``None`` where the denominator is zero rather than as a
  flattering 0.0 or 1.0;
* the inconclusive rate, separately, because an inconclusive result is neither a hit nor a miss
  and averaging it into either hides it;
* coverage: how much of the registered surface actually got a request;
* confirmed findings, requests sent, and wall-clock time.

A class is scored only where the lab has a row for it, so adding a class to the pipeline without
adding lab routes cannot inflate the numbers.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from urllib.parse import urlsplit

from core.benchmark.vulnerable_lab import (GROUND_TRUTH, ROUTES, VulnerableLabHandler,
                                           route_parameters)
from core.browser.scope import OriginScope
from core.graph import AttackGraph, GraphIngestor
from core.pipeline import AssessmentPipeline, IdentityDirectory
from core.planner import PlannerBudget

# The classes this benchmark scores. Each needs lab routes in GROUND_TRUTH.
SCORED_CATEGORIES = ("open_redirect", "ssti", "path_traversal", "xss")


#: A hypothesis row counts as *tested* only with one of these terminal statuses. A row the policy
#: refused, or one never selected, is not coverage.
_TESTED = ("SUPPORTED", "REFUTED", "INCONCLUSIVE")


def _ratio(numerator: int, denominator: int):
    """``None`` when undefined. A precision of 0.0 and an undefined precision are different facts."""
    return None if denominator == 0 else round(numerator / denominator, 4)


def route_of(target_label: str, origin: str) -> str:
    """The lab route a hypothesis row targets, or ``""`` when the label is not one of its routes.

    One rule, used by both the scoring loop and the coverage count. They had two, and the coverage
    one matched by SUFFIX: ``"/safe/go".endswith("/go")`` is true, so testing ``/safe/go`` alone
    reported ``/go`` as covered too -- and ``/go``, ``/render``, ``/download`` and ``/echo`` are
    each a suffix of another registered route. Route coverage could therefore be overstated by
    four routes out of twelve. Deriving the route exactly, once, is what makes the number mean
    what it says.

    A hypothesis's ``target_label`` is the endpoint node's label, which is the bare path
    (``/safe/echo``) for a surface registered by :func:`register_surface`. An absolute form
    (``GET https://host:port/safe/echo?q``) is accepted too, and an absolute URL on some *other*
    origin is rejected rather than silently scored against this lab's ground truth.
    """
    label = str(target_label or "").strip()
    if not label:
        return ""
    method, _, remainder = label.partition(" ")
    if method.isupper() and method.isalpha() and remainder.strip():
        label = remainder.strip()                       # "GET /echo" -> "/echo"
    if "://" in label:
        if not origin or not label.startswith(origin):
            return ""                                   # an absolute URL on a different origin
        label = label[len(origin):]
    elif not label.startswith("/"):
        return ""                                       # neither a path nor a URL we can place
    return label.split("?")[0].split("#")[0] or "/"


@dataclass
class ClassResult:
    category: str
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0
    inconclusive: int = 0
    not_executed: int = 0
    # A real vulnerability actively REFUTED, as opposed to one left undecided. Both count against
    # recall, but they are different engineering failures: the first is a wrong answer and the
    # second is an honest one, so they are never merged into a single number here.
    refuted_real: int = 0
    inconclusive_on_real: int = 0
    not_executed_on_real: int = 0
    #: Distinct parameter names this class actually carried a probe to. Reported because a class
    #: can score a perfect recall while having tested one parameter per endpoint: the number says
    #: how much of the surface the score was measured over.
    parameters_probed: set = field(default_factory=set)
    errors: list = field(default_factory=list)

    @property
    def scored(self) -> int:
        return (self.true_positives + self.false_positives + self.true_negatives
                + self.inconclusive + self.not_executed + self.refuted_real)

    def metrics(self) -> dict:
        precision = _ratio(self.true_positives, self.true_positives + self.false_positives)
        recall = _ratio(self.true_positives, self.true_positives + self.false_negatives)
        f1 = None
        if precision is not None and recall is not None and (precision + recall) > 0:
            f1 = round(2 * precision * recall / (precision + recall), 4)
        return {
            "category": self.category, "true_positives": self.true_positives,
            "false_positives": self.false_positives, "false_negatives": self.false_negatives,
            "true_negatives": self.true_negatives, "inconclusive": self.inconclusive,
            "not_executed": self.not_executed, "cases": self.scored,
            "refuted_real": self.refuted_real,
            "inconclusive_on_real": self.inconclusive_on_real,
            "not_executed_on_real": self.not_executed_on_real,
            "precision": precision, "recall": recall, "f1": f1,
            "inconclusive_rate": _ratio(self.inconclusive, self.scored),
            "parameters_probed": sorted(self.parameters_probed),
            "parameter_count": len(self.parameters_probed),
            "errors": list(self.errors),
        }


def lab_origin_scope(origin: str) -> OriginScope:
    """The browser's scope guard, confined to the lab's own loopback host and ephemeral port.

    The same allowlist shape the HTTP broker enforces, so an escalated browser navigation cannot
    reach anything the brokered request could not. ``allowed_http_ports`` is load-bearing: the lab
    binds an ephemeral port and the guard refuses a port it was not explicitly given.
    """
    parsed = urlsplit(origin)
    return OriginScope({"allowed_domains": [], "allowed_ips": [parsed.hostname],
                        "allowed_cidrs": [], "allowed_http_ports": [parsed.port],
                        "excluded_assets": [], "allowed_applications": []},
                       [parsed.hostname])


def browser_execution_driver(origin: str):
    """A real headless Chromium driver scoped to ``origin``, or ``None`` when none can launch.

    Confirming reflected XSS needs an observed execution, so without this the xss class can only
    ever reach INCONCLUSIVE. The benchmark is never handed a test double in its place: a fabricated
    execution observation is exactly the mocked result this benchmark exists to avoid, so the
    honest outcome of "no browser here" is a recall of 0.000 for xss and a note saying why.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    try:
        with sync_playwright() as playwright:
            playwright.chromium.launch(headless=True).close()
    except Exception:                                   # noqa: BLE001 - no usable browser binary
        return None
    from core.browser.playwright_driver import PlaywrightExecutionDriver
    return PlaywrightExecutionDriver(lab_origin_scope(origin))


def register_surface(ingestor: GraphIngestor, origin: str, routes=None) -> dict:
    """Project the lab's routes and parameters as *observed* structure, as discovery would.

    Supplied rather than crawled so the benchmark measures vulnerability discovery and not crawler
    coverage; the trust tier is still ``observed``, so nothing here can assert authorization.
    """
    graph = ingestor.graph
    registered = {}
    for route, declared in sorted((routes or ROUTES).items()):
        node = ingestor.register_endpoint("GET", origin, route, trust="observed",
                                          provenance="benchmark-surface")
        # Every parameter the route accepts, not just the first: registering one would hide the
        # very gap the multi-parameter route exists to measure.
        names = (declared,) if isinstance(declared, str) else tuple(declared)
        for parameter in names:
            key = f"GET {origin}{route}?{parameter}"
            param = graph.upsert_node("parameter", key, label=parameter, trust="observed",
                                      provenance=[{"source": "benchmark-surface"}], confidence=0.5)
            graph.upsert_edge(node, "ACCEPTS", param, trust="observed",
                              provenance=[{"source": "benchmark-surface"}], confidence=0.5)
        registered[route] = node
    return registered


def run_discovery_benchmark(lab, *, budget: PlannerBudget | None = None,
                            categories=SCORED_CATEGORIES, execution_driver=None) -> dict:
    """Drive the real pipeline against ``lab`` (an open ``LabEngagement``) and score the result."""
    started = time.monotonic()
    connection = lab.workflow.store.connection
    graph = AttackGraph(connection, lab.engagement_id)
    register_surface(GraphIngestor(graph), lab.server.origin)

    pipeline = AssessmentPipeline(
        lab.workflow, lab.engagement_id, IdentityDirectory({}), project_root=lab.root,
        execution_driver=execution_driver,
        budget=budget or PlannerBudget(max_cycles=6, max_tasks=120, select_per_cycle=40))
    cycles = []
    while True:
        report = pipeline.run()
        cycles.append({"stop_reason": report.get("stop_reason"),
                       "selected": len(report.get("selected", []) or [])})
        if report.get("stop_reason") == "no_ready_candidates" or len(cycles) >= 8:
            break

    results = {category: ClassResult(category) for category in categories}
    rows = [dict(row) for row in connection.execute(
        "SELECT * FROM planner_hypotheses WHERE engagement_id=?", (lab.engagement_id,))]
    origin = lab.server.origin

    # One ground-truth cell is one question -- "is this class present at this route?" -- and since
    # migration 015 it can be answered by SEVERAL hypotheses, one per parameter. Scoring per row
    # would count one cell two or three times, inflating whichever column the extra parameters
    # landed in and measuring precision and recall over denominators the answer sheet never
    # declared. So rows are folded into their cell first, and each cell is scored exactly once.
    cells: dict = {}
    for row in rows:
        category = row["category"]
        if category not in results:
            continue
        route = route_of(row.get("target_label"), origin)
        if (category, route) not in GROUND_TRUTH:
            continue                               # not a scored row for this class
        cells.setdefault((category, route), []).append(row)

    for (category, route), group in sorted(cells.items()):
        truth = GROUND_TRUTH[(category, route)]
        result = results[category]
        statuses = {str(row.get("status") or "") for row in group}
        # Fail-closed precedence, and REFUTED is deliberately last. A confirmation on ANY
        # parameter answers the cell: the class IS present at this route, and finding it on one
        # parameter is finding it. Short of that, anything undecided -- an INCONCLUSIVE, or a
        # parameter never attempted at all -- outranks a refutation, because "absent" is a claim
        # about the whole route and it has not been established while any parameter is still
        # unanswered. Scoring such a cell as a true negative would be exactly the overclaim this
        # benchmark exists to catch, and it would quietly inflate precision.
        resolved = {"SUPPORTED", "REFUTED", "INCONCLUSIVE"}
        if "SUPPORTED" in statuses:
            status = "SUPPORTED"
        elif "INCONCLUSIVE" in statuses:
            status = "INCONCLUSIVE"
        elif statuses - resolved:
            status = "NOT_EXECUTED"
        elif "REFUTED" in statuses:
            status = "REFUTED"
        else:
            status = "NOT_EXECUTED"
        reason = next((row.get("status_reason") for row in group
                       if str(row.get("status") or "") == status), None)
        probed = sorted({str(row.get("parameter") or "") for row in group} - {""})
        result.parameters_probed.update(probed)

        if status == "SUPPORTED":
            if truth == "SUPPORTED":
                result.true_positives += 1
            else:
                result.false_positives += 1
                result.errors.append({"route": route, "expected": truth, "got": status,
                                      "reason": reason, "parameters": probed})
        elif status == "REFUTED":
            if truth == "REFUTED":
                result.true_negatives += 1
            else:
                # The worst error: a real vulnerability given a confident wrong answer.
                result.refuted_real += 1
                result.false_negatives += 1
                result.errors.append({"route": route, "expected": truth, "got": status,
                                      "reason": reason, "parameters": probed})
        elif status == "INCONCLUSIVE":
            result.inconclusive += 1
            if truth == "SUPPORTED":
                # Also a recall miss, but an honest one: counted against recall and reported
                # separately from an outright refutation, because they need different fixes.
                result.inconclusive_on_real += 1
                result.false_negatives += 1
        else:
            result.not_executed += 1
            if truth == "SUPPORTED":
                # Never attempted, so never found. Counted against recall like any other miss --
                # otherwise a class that is simply not reached would report a flattering recall
                # over the handful of cases it did attempt -- and reported separately, because the
                # fix is "make it executable", not "make the oracle better".
                result.not_executed_on_real += 1
                result.false_negatives += 1

    # A SUPPORTED verdict on a (class, route) the answer sheet does not declare is neither scored
    # as a hit nor as a false positive -- it is simply invisible, and precision is then measured
    # over less than the whole surface. Report every one so the gap is a visible number rather
    # than a silent omission; `tests/test_discovery_benchmark.py` requires it to be empty.
    unscored_confirmations = sorted(
        {(str(row["category"]), route_of(row.get("target_label"), origin)) for row in rows
         if str(row.get("status")) == "SUPPORTED"
         and route_of(row.get("target_label"), origin) in ROUTES
         and (str(row["category"]), route_of(row.get("target_label"), origin)) not in GROUND_TRUTH})

    findings = [dict(row) for row in connection.execute(
        "SELECT finding_id,status,title FROM findings WHERE engagement_id=?", (lab.engagement_id,))]
    requests = connection.execute(
        "SELECT COUNT(*) c FROM active_request_log WHERE engagement_id=?",
        (lab.engagement_id,)).fetchone()["c"]
    tested_routes = {route_of(row.get("target_label"), origin) for row in rows
                     if str(row.get("status")) in _TESTED} & set(ROUTES)

    per_class = [results[category].metrics() for category in categories]
    totals = {key: sum(item[key] for item in per_class) for key in
              ("true_positives", "false_positives", "false_negatives", "true_negatives",
               "inconclusive", "not_executed", "cases")}
    overall_precision = _ratio(totals["true_positives"],
                               totals["true_positives"] + totals["false_positives"])
    overall_recall = _ratio(totals["true_positives"],
                            totals["true_positives"] + totals["false_negatives"])
    overall_f1 = None
    # `is not None`, never truthiness: a precision of 0.0 is a measured fact and F1 is defined
    # there (it is 0.0). Only a zero denominator leaves it undefined.
    if (overall_precision is not None and overall_recall is not None
            and (overall_precision + overall_recall) > 0):
        overall_f1 = round(2 * overall_precision * overall_recall / (overall_precision + overall_recall), 4)
    return {
        "lab": "synthetic-vulnerable-lab-v1",
        "origin": origin,
        # Load-bearing for reading the xss row: without an execution driver that class cannot
        # reach SUPPORTED at all, so its recall is a property of this run's configuration and not
        # of the detector.
        "browser_execution": execution_driver is not None,
        "per_class": per_class,
        "overall": {**totals, "precision": overall_precision, "recall": overall_recall,
                    "f1": overall_f1,
                    "inconclusive_rate": _ratio(totals["inconclusive"], totals["cases"])},
        "unscored_confirmations": [list(item) for item in unscored_confirmations],
        "coverage": {"routes_registered": len(ROUTES), "routes_tested": len(tested_routes),
                     "route_coverage": _ratio(len(tested_routes), len(ROUTES)),
                     "untested_routes": sorted(set(ROUTES) - tested_routes)},
        "findings": {"total": len(findings),
                     "validated": sum(1 for f in findings if f["status"] == "validated")},
        "requests_sent": requests,
        "cycles": cycles,
        "runtime_seconds": round(time.monotonic() - started, 3),
    }


def format_report(report: dict) -> str:
    """A compact text table; ``-`` where a metric is undefined rather than a misleading number."""
    def cell(value):
        return "-" if value is None else (f"{value:.3f}" if isinstance(value, float) else str(value))

    lines = [f"Vulnerability discovery benchmark - {report['lab']}", ""]
    header = f"{'class':<16}{'TP':>4}{'FP':>4}{'FN':>4}{'TN':>4}{'INC':>5}{'prec':>8}{'recall':>8}{'F1':>8}"
    lines += [header, "-" * len(header)]
    for item in report["per_class"]:
        lines.append(
            f"{item['category']:<16}{item['true_positives']:>4}{item['false_positives']:>4}"
            f"{item['false_negatives']:>4}{item['true_negatives']:>4}{item['inconclusive']:>5}"
            f"{cell(item['precision']):>8}{cell(item['recall']):>8}{cell(item['f1']):>8}")
    overall = report["overall"]
    lines += ["-" * len(header),
              f"{'OVERALL':<16}{overall['true_positives']:>4}{overall['false_positives']:>4}"
              f"{overall['false_negatives']:>4}{overall['true_negatives']:>4}"
              f"{overall['inconclusive']:>5}{cell(overall['precision']):>8}"
              f"{cell(overall['recall']):>8}{cell(overall['f1']):>8}", ""]
    coverage = report["coverage"]
    lines += [f"route coverage   : {coverage['routes_tested']}/{coverage['routes_registered']} "
              f"({cell(coverage['route_coverage'])})",
              f"inconclusive rate: {cell(overall['inconclusive_rate'])}",
              f"findings         : {report['findings']['validated']} validated "
              f"of {report['findings']['total']}",
              f"requests sent    : {report['requests_sent']}",
              f"browser execution: {'real Chromium' if report.get('browser_execution') else 'NONE'}"
              + ("" if report.get("browser_execution") else
                 "  (xss cannot reach SUPPORTED without it)"),
              f"runtime          : {report['runtime_seconds']}s"]
    if coverage["untested_routes"]:
        lines.append("untested routes  : " + ", ".join(coverage["untested_routes"]))
    if report.get("unscored_confirmations"):
        lines += ["", "CONFIRMED but not in the ground truth (the answer sheet is incomplete, so "
                  "these are scored as neither a hit nor a false positive):"]
        lines += [f"  {category:<16} {route}" for category, route in report["unscored_confirmations"]]
    errors = [(item["category"], error) for item in report["per_class"] for error in item["errors"]]
    if errors:
        lines += ["", "disagreements with ground truth:"]
        lines += [f"  {category:<16} {error['route']:<18} expected {error['expected']}, "
                  f"got {error['got']}" for category, error in errors]
    return "\n".join(lines)


__all__ = ["GROUND_TRUTH", "ROUTES", "VulnerableLabHandler", "SCORED_CATEGORIES", "ClassResult",
           "browser_execution_driver", "format_report", "lab_origin_scope", "register_surface",
           "route_of", "run_discovery_benchmark"]
