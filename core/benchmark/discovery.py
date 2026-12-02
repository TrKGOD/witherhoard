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

import json
import time
from dataclasses import dataclass, field

from core.benchmark.vulnerable_lab import GROUND_TRUTH, ROUTES, VulnerableLabHandler
from core.graph import AttackGraph, GraphIngestor
from core.pipeline import AssessmentPipeline, IdentityDirectory
from core.planner import PlannerBudget
from core.planner.hypothesis import HypothesisStore

# The classes this benchmark scores. Each needs lab routes in GROUND_TRUTH.
SCORED_CATEGORIES = ("open_redirect", "ssti", "path_traversal", "xss")


def _ratio(numerator: int, denominator: int):
    """``None`` when undefined. A precision of 0.0 and an undefined precision are different facts."""
    return None if denominator == 0 else round(numerator / denominator, 4)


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
            "precision": precision, "recall": recall, "f1": f1,
            "inconclusive_rate": _ratio(self.inconclusive, self.scored),
            "errors": list(self.errors),
        }


def register_surface(ingestor: GraphIngestor, origin: str, routes=None) -> dict:
    """Project the lab's routes and parameters as *observed* structure, as discovery would.

    Supplied rather than crawled so the benchmark measures vulnerability discovery and not crawler
    coverage; the trust tier is still ``observed``, so nothing here can assert authorization.
    """
    graph = ingestor.graph
    registered = {}
    for route, parameter in sorted((routes or ROUTES).items()):
        node = ingestor.register_endpoint("GET", origin, route, trust="observed",
                                          provenance="benchmark-surface")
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
    store = HypothesisStore(connection, lab.engagement_id)
    rows = [dict(row) for row in connection.execute(
        "SELECT * FROM planner_hypotheses WHERE engagement_id=?", (lab.engagement_id,))]
    origin = lab.server.origin
    for row in rows:
        category = row["category"]
        if category not in results:
            continue
        label = str(row.get("target_label") or "")
        route = label.split(origin, 1)[1] if origin in label else label
        route = route.split("?")[0]
        truth = GROUND_TRUTH.get((category, route))
        if truth is None:
            continue                               # not a scored row for this class
        result, status = results[category], str(row.get("status") or "")
        if status == "SUPPORTED":
            if truth == "SUPPORTED":
                result.true_positives += 1
            else:
                result.false_positives += 1
                result.errors.append({"route": route, "expected": truth, "got": status,
                                      "reason": row.get("status_reason")})
        elif status == "REFUTED":
            if truth == "REFUTED":
                result.true_negatives += 1
            else:
                # The worst error: a real vulnerability given a confident wrong answer.
                result.refuted_real += 1
                result.false_negatives += 1
                result.errors.append({"route": route, "expected": truth, "got": status,
                                      "reason": row.get("status_reason")})
        elif status == "INCONCLUSIVE":
            result.inconclusive += 1
            if truth == "SUPPORTED":
                # Also a recall miss, but an honest one: counted against recall and reported
                # separately from an outright refutation, because they need different fixes.
                result.inconclusive_on_real += 1
                result.false_negatives += 1
        else:
            result.not_executed += 1

    findings = [dict(row) for row in connection.execute(
        "SELECT finding_id,status,title FROM findings WHERE engagement_id=?", (lab.engagement_id,))]
    requests = connection.execute(
        "SELECT COUNT(*) c FROM active_request_log WHERE engagement_id=?",
        (lab.engagement_id,)).fetchone()["c"]
    tested_routes = {
        route for route in ROUTES
        if any(str(row.get("target_label") or "").split("?")[0].endswith(route)
               and str(row.get("status")) in ("SUPPORTED", "REFUTED", "INCONCLUSIVE")
               for row in rows)}

    per_class = [results[category].metrics() for category in categories]
    totals = {key: sum(item[key] for item in per_class) for key in
              ("true_positives", "false_positives", "false_negatives", "true_negatives",
               "inconclusive", "not_executed", "cases")}
    overall_precision = _ratio(totals["true_positives"],
                               totals["true_positives"] + totals["false_positives"])
    overall_recall = _ratio(totals["true_positives"],
                            totals["true_positives"] + totals["false_negatives"])
    overall_f1 = None
    if overall_precision and overall_recall and (overall_precision + overall_recall) > 0:
        overall_f1 = round(2 * overall_precision * overall_recall / (overall_precision + overall_recall), 4)
    return {
        "lab": "synthetic-vulnerable-lab-v1",
        "origin": origin,
        "per_class": per_class,
        "overall": {**totals, "precision": overall_precision, "recall": overall_recall,
                    "f1": overall_f1,
                    "inconclusive_rate": _ratio(totals["inconclusive"], totals["cases"])},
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
              f"runtime          : {report['runtime_seconds']}s"]
    if coverage["untested_routes"]:
        lines.append("untested routes  : " + ", ".join(coverage["untested_routes"]))
    errors = [(item["category"], error) for item in report["per_class"] for error in item["errors"]]
    if errors:
        lines += ["", "disagreements with ground truth:"]
        lines += [f"  {category:<16} {error['route']:<18} expected {error['expected']}, "
                  f"got {error['got']}" for category, error in errors]
    return "\n".join(lines)


__all__ = ["GROUND_TRUTH", "ROUTES", "VulnerableLabHandler", "SCORED_CATEGORIES", "ClassResult",
           "format_report", "register_surface", "run_discovery_benchmark"]
