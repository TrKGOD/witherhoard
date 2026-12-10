"""One real engagement against the local vulnerable lab, measuring the evidence program.

`core/benchmark/discovery.py` already drives the real pipeline against
:mod:`core.benchmark.vulnerable_lab` and scores what it found. It says nothing about the
subsystems Roadmap 3 added, every one of which was `implemented_unverified`: covered by unit
tests and by one *synthetic* end-to-end test, and never driven by an engagement. This module
drives them, through the same entrypoints an operator uses, and records what actually happened.

Four claims, each measured here and each able to come back false:

1. **The coverage ledger is written from genuine broker executions.** A cell reaches a
   conclusion only when an execution the ledger can name really ran, and that execution is
   cross-checked against `active_request_log` -- an HTTP status code the lab returned -- not
   against the planner's opinion that something ran.
2. **A coverage gap proposal is produced, selected by the live planner, and executed.** The
   proposer's documented purpose is the gap `MAX_PROBED_PARAMETERS` leaves behind, so the lab
   grew exactly one route wide enough to leave one (:data:`vulnerable_lab.WIDE_ROUTE`). The
   measurement is whether the real `AdaptivePlanner` takes the proposal and whether the probe
   finds the defect its own generator could not reach.
3. **A reproduction package moves `generated` to `executed`.** The package is generated from
   vault evidence this engagement captured, its own integrity checks are re-run, its rendered
   script is executed in its refusing mode to confirm the `--confirm-authorized` gate, and the
   requests it names are sent *through the broker* -- which is the only thing `executed` is
   allowed to mean, because `core/reproduction/` has no transport of its own.
4. **A retest tells a fix from a defect that is still there.** One finding is retested against
   a remediated lab (`FIX_VERIFIED`), one against the unchanged lab (`STILL_PRESENT`), and the
   first is then retested again after the fix is reverted (`REGRESSION_DETECTED`) -- the
   distinction the regression history exists to make. The original validation record and the
   original package version are checked afterwards, because a retest that overwrites the proof
   it was testing against would be worse than no retest.

Everything runs against loopback and nothing else. The result is a dict of measurements with an
``established`` flag per claim, so a maturity classification can be read off the run instead of
asserted about it. :func:`not_exercised` is the other half of that: it derives, from the same
record, the paths these subsystems have that the run never took, and :func:`format_report` prints
them whether or not every claim passed — because a passing claim says what ran, never what did
not, and a maturity classification needs both.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import time
from pathlib import Path

from core.artifacts import ArtifactStore
from core.benchmark.discovery import register_surface, route_of
from core.benchmark.vulnerable_lab import (GROUND_TRUTH, ROUTES, SAFE_TWIN, WIDE_ROUTE,
                                           WIDE_ROUTE_GROUND_TRUTH, WIDE_ROUTE_PARAMETERS,
                                           WIDE_ROUTE_SINK)
from core.coverage import CoverageIntelligence
from core.coverage.model import (CONCLUSIVE_STATES, DIMENSIONS, STATES,
                                 SUPPORTED as COVERAGE_SUPPORTED)
from core.graph import AttackGraph, GraphIngestor
from core.pipeline import AssessmentPipeline, IdentityDirectory
from core.planner import PlannerBudget
from core.regression import (FIX_VERIFIED, REGRESSION_DETECTED, STILL_PRESENT, RegressionTester,
                             RetestStage)
from core.reporting import ReportingEngine
from core.reproduction import EXECUTED, GENERATED, ReproductionGenerator, export_package
from core.validation_engine import FindingValidator

#: The agent name the retests are requested and judged under. It must not be the pipeline's
#: proposer (`PipelineExecutor.PROPOSER`): `retest_finding` refuses a retest by the agent that
#: proposed the finding, which is the proposer-is-not-the-validator rule applied to retests.
RETEST_VALIDATOR = "regression-retest-validator"

#: The route whose defect is fixed for the `FIX_VERIFIED` retest, and the class of the finding
#: that is retested there. `/go` is an unauthenticated open redirect whose fixed twin returns a
#: same-origin `Location`, which is the refutation the oracle is built to make.
FIX_ROUTE = "/go"
FIX_CLASS = "open_redirect"
#: The route deliberately left alone, so its finding is still present when retested.
PRESENT_ROUTE = "/download"
PRESENT_CLASS = "path_traversal"


def _lab_routes() -> dict:
    """Every route the engagement registers: the scored lab plus the wide route."""
    return {**ROUTES, WIDE_ROUTE: WIDE_ROUTE_PARAMETERS}


def _ground_truth() -> dict:
    return {**GROUND_TRUTH, **WIDE_ROUTE_GROUND_TRUTH}


class _Audit:
    """Collects the audit stream the planner and the pipeline emit, for the record."""

    def __init__(self):
        self.events: list = []

    def __call__(self, event, details):
        self.events.append({"event": str(event), "details": details})

    def of(self, event: str) -> list:
        return [item["details"] for item in self.events if item["event"] == event]


def _rows(connection, sql, *parameters) -> list:
    return [dict(row) for row in connection.execute(sql, parameters)]


# -- stage 1: observation ------------------------------------------------------------------
def observe_surface(pipeline: AssessmentPipeline, origin: str) -> dict:
    """Run the guarded discovery runner for real, then register the declared surface.

    Both, and the distinction matters. The crawl is the real capability -- same-origin, through
    the broker -- and what it produces is recorded as-is. It produces endpoints and *no
    parameters*: `core/pipeline/discovery.py` projects a parameter only from an OpenAPI
    operation or an observed HTML form, never from a query string it crawled, and the lab has
    neither. A coverage ledger with no parameter cells cannot have a parameter gap, and
    `CoverageIntelligence.proposals()` only proposes for parameter cells, so claim 2 would be
    unreachable for a reason that has nothing to do with the coverage subsystem.

    So the parameters are supplied, exactly as `core/benchmark/discovery.py` supplies them and
    for the same declared reason, and the gap the crawl leaves is reported as a measurement
    rather than worked around silently.
    """
    crawl = pipeline.discover(origin + "/", max_pages=20, max_depth=2)
    report, projected = crawl["report"], crawl["projected"]
    graph = pipeline.graph
    before = len(graph.nodes("parameter"))
    registered = register_surface(GraphIngestor(graph), origin, routes=_lab_routes())
    return {
        "crawl": {
            "status": report.get("status"),
            "endpoints_projected": projected["endpoints"],
            "parameters_projected": projected["parameters"],
            "evidence_refs": len(report.get("evidence_refs", []) or []),
            "gap": ("the discovery runner crawled the surface through the broker and projected "
                    f"{projected['endpoints']} endpoints and {projected['parameters']} "
                    "parameters: core/pipeline/discovery.py projects a parameter only from an "
                    "OpenAPI operation or an observed HTML form, so a crawled query string "
                    "never becomes a parameter node"),
        },
        "supplied": {
            "routes": len(registered),
            "parameter_nodes_before": before,
            "parameter_nodes_after": len(graph.nodes("parameter")),
            "why": ("the declared routes and parameters a crawler would have found, supplied as "
                    "observed structure so the run measures the evidence program and not "
                    "crawler coverage"),
        },
    }


# -- stage 2: the engagement ---------------------------------------------------------------
def drive_engagement(pipeline: AssessmentPipeline, *, max_runs: int = 8) -> list:
    """Run the ordinary planner loop until it has no ready candidate left."""
    cycles = []
    while True:
        report = pipeline.run()
        cycles.append({"stop_reason": report.get("stop_reason"),
                       "cycles": report.get("cycles_run"),
                       "selected": len(report.get("selected", []) or []),
                       "by_status": report.get("hypotheses_by_status")
                       or report.get("by_status") or {}})
        if report.get("stop_reason") == "no_ready_candidates" or len(cycles) >= max_runs:
            return cycles


# -- claim 1: the coverage ledger, written from executions ---------------------------------
def measure_coverage_ledger(pipeline: AssessmentPipeline, connection) -> dict:
    """Did coverage cells reach a conclusion because work ran?

    The chain checked here is cell -> coverage event -> ledger execution -> `active_request_log`
    row with a status code the lab returned, plus a validation record for every conclusion. A
    cell concluded without that chain is reported, not averaged away.
    """
    ledger = pipeline.coverage_ledger
    if ledger is None:
        return {"established": False, "reason": "the pipeline was built without a coverage ledger"}
    intelligence = CoverageIntelligence(ledger, graph=pipeline.graph)
    # `active_request_log` has an id of its own; the broker records it on the ledger execution
    # as `external_ref` (core/active_executor.py). Joining on the ledger id alone finds nothing,
    # which is what makes this cross-check worth doing: a conclusive coverage event is tied to
    # an HTTP status code the lab returned, not to the planner's belief that something ran.
    logged = {row["execution_id"]: row for row in
              _rows(connection, "SELECT * FROM active_request_log WHERE engagement_id=?",
                    pipeline.engagement_id)}
    executions = {row["execution_id"]: row for row in
                  _rows(connection, "SELECT * FROM executions WHERE engagement_id=?",
                        pipeline.engagement_id)}
    requests = {execution_id: logged[row["external_ref"]]
                for execution_id, row in executions.items()
                if row["external_ref"] in logged}
    records = {row["record_id"]: row for row in
               _rows(connection, "SELECT * FROM validation_records WHERE engagement_id=?",
                     pipeline.engagement_id)}

    events = ledger.events(limit=50000)
    cells = ledger.items()

    # The claim is about CELLS: did this cell reach a conclusion because work ran? So each
    # concluded cell is traced to the execution it names and to the record that judged it.
    backed, unbacked = [], []
    for cell in cells:
        if cell["state"] not in CONCLUSIVE_STATES:
            continue
        execution_id = cell["last_execution_id"]
        record_id = cell["validation_record_id"]
        execution = executions.get(execution_id) if execution_id else None
        request = requests.get(execution_id) if execution_id else None
        record = records.get(record_id) if record_id else None
        proof = {
            "item_id": cell["item_id"], "subject": cell["subject_key"],
            "vulnerability_class": cell["vulnerability_class"], "state": cell["state"],
            "executed": cell["executed"], "execution_id": execution_id,
            "execution_status": execution["status"] if execution else None,
            "execution_tool": execution["tool_id"] if execution else None,
            "broker_status_code": request["status_code"] if request else None,
            "broker_outcome": request["outcome"] if request else None,
            "broker_target_host": request["target_host"] if request else None,
            "broker_method": request["method"] if request else None,
            "ledger_exit_status": execution["exit_status"] if execution else None,
            "validation_record_id": record_id,
            "record_disposition": record["disposition"] if record else None,
            "record_evidence_verified": bool(record["evidence_verified"]) if record else None,
            "finding_id": cell["finding_id"],
        }
        if (cell["executed"] and request is not None and request["outcome"] == "completed"
                and request["status_code"] is not None and record is not None
                and bool(record["evidence_verified"])):
            backed.append(proof)
        else:
            unbacked.append(proof)

    # Facets carry no verdict of their own, so TESTED is the whole truth about them. They still
    # have to name a real execution: that is what makes `untested_attack_surface` mean anything.
    facets, facets_unbacked = 0, []
    for cell in cells:
        if cell["state"] != "TESTED":
            continue
        request = requests.get(cell["last_execution_id"]) if cell["last_execution_id"] else None
        if cell["executed"] and request is not None and request["status_code"] is not None:
            facets += 1
        else:
            facets_unbacked.append({"item_id": cell["item_id"], "subject": cell["subject_key"],
                                    "subject_type": cell["subject_type"],
                                    "execution_id": cell["last_execution_id"],
                                    "executed": cell["executed"]})

    # The two invariants, read back from the database rather than trusted.
    violations = _rows(connection,
                       "SELECT item_id,state,executed FROM coverage_items WHERE engagement_id=? "
                       "AND state IN ('TESTED','SUPPORTED','REFUTED') AND executed=0",
                       pipeline.engagement_id)
    downgrades = [event for event in events
                  if "conclusion_without_execution" in str(event.get("reason") or "")]
    refusals = [event for event in events if event.get("reason") == "transition_refused"]

    # The event stream, audited separately. A cell's conclusion is written once by
    # `record_hypothesis_outcome`, with the validation record; `sync_from_hypotheses` then re-folds
    # the same hypothesis status on every later cycle, and because it passes no record, each of
    # those repeats is a conclusive event with no record behind it. The cell keeps its record
    # (`_apply` COALESCEs it), so nothing is lost -- but the event log is noisier than
    # docs/COVERAGE_INTELLIGENCE.md implies, and an auditor reading events rather than cells would
    # see conclusions that look unjudged. Counted here rather than glossed over.
    conclusive_events = [event for event in events if event["to_state"] in CONCLUSIVE_STATES]
    repeats = [event for event in conclusive_events if event["from_state"] == event["to_state"]]
    counts = ledger.counts()
    report = intelligence.report()
    return {
        "established": bool(backed) and not unbacked and not violations and not facets_unbacked,
        "cells": {"total": counts["total"]["items"], "executed": counts["total"]["executed"],
                  "concluded": counts["total"]["concluded"], "gaps": counts["total"]["gaps"]},
        "by_state": {key: value for key, value in counts.items() if key != "total"},
        # Which of the four dimensions and nine states a run actually populated. Two dimensions
        # need facts this lab does not declare -- identities and business-logic nodes -- so a
        # headline cell count says nothing about whether they work.
        "cells_by_dimension": {dimension: len([cell for cell in cells
                                               if cell["dimension"] == dimension])
                               for dimension in DIMENSIONS},
        "states_reached": sorted({cell["state"] for cell in cells}),
        "states_never_reached": sorted(set(STATES) - {cell["state"] for cell in cells}),
        "concluded_cells_traced_to_a_broker_request_and_a_verified_record": len(backed),
        "concluded_cells_without_that_chain": unbacked,
        "facet_cells_traced_to_a_broker_request": facets,
        "facet_cells_without_an_execution": facets_unbacked,
        "ratchet_or_conclusion_violations": violations,
        "executor_conclusions_downgraded_for_want_of_an_execution": len(downgrades),
        "transitions_refused_as_backwards": len(refusals),
        "broker_requests_logged": len(logged),
        "ledger_executions": len(executions),
        "ledger_executions_tied_to_a_broker_request": len(requests),
        "distinct_executions_behind_concluded_cells":
            len({proof["execution_id"] for proof in backed}),
        "distinct_records_behind_concluded_cells":
            len({proof["validation_record_id"] for proof in backed}),
        "sample_proofs": backed[:5],
        "event_audit": {
            "events_total": len(events),
            "conclusive_events": len(conclusive_events),
            "conclusive_events_carrying_a_validation_record":
                len([event for event in conclusive_events if event["validation_record_id"]]),
            "conclusive_events_that_re_record_a_state_the_cell_already_had": len(repeats),
            "note": ("A conclusive event must name the record that judged it, and a settled "
                     "cell must not collect one event per planner cycle: sync_from_hypotheses "
                     "carries no validation record, so a repeat fold used to write a conclusion "
                     "that looked unjudged."),
        },
        "untested_attack_surface": {key: len(value) for key, value
                                    in report["untested_attack_surface"].items()},
        "classes_without_automation": report["classes_without_automation"],
        "blocked": [{"subject": item["subject"], "label": item["label"],
                      "vulnerability_class": item["vulnerability_class"],
                      "reason": item["reason"]} for item in report["blocked"]],
        "needs_operator": len(report["needs_operator"]),
        "inconclusive": [{"subject": item["subject"], "label": item["label"],
                          "vulnerability_class": item["vulnerability_class"],
                          "reason": item["reason"]} for item in report["inconclusive"]],
    }


# -- claim 2: a gap proposal the live planner selected and executed ------------------------
#: Every proposal `CoverageIntelligence` emits carries this prefix in its supporting evidence,
#: which is how a hypothesis that exists only because of a coverage gap is told apart from one
#: `generate_candidates` produced. (`planner_hypotheses` has no origin column; the audit stream
#: records the proposal, and this is the row-level trace of the same fact.)
_PROPOSAL_MARK = "coverage gap:"


def measure_gap_proposals(pipeline: AssessmentPipeline, connection, audit: _Audit,
                          origin: str) -> dict:
    """Did the proposer emit, did the planner select, did the probe run, and did it find anything?"""
    proposed = audit.of("planner.coverage_gaps_proposed")
    hypotheses = _rows(connection, "SELECT * FROM planner_hypotheses WHERE engagement_id=?",
                       pipeline.engagement_id)
    from_gaps = [row for row in hypotheses if _PROPOSAL_MARK in str(row["supporting_evidence_json"])]
    decisions = _rows(connection,
                      "SELECT hypothesis_id,selected,cycle,score FROM planner_decisions "
                      "WHERE engagement_id=?", pipeline.engagement_id)
    selected_ids = {row["hypothesis_id"] for row in decisions if row["selected"]}
    records = _rows(connection, "SELECT record_id,hypothesis_id,finding_id,disposition,"
                                "vulnerability_class FROM validation_records WHERE engagement_id=?",
                    pipeline.engagement_id)
    by_hypothesis: dict = {}
    for row in records:
        if row["hypothesis_id"]:
            by_hypothesis.setdefault(row["hypothesis_id"], []).append(row)

    detail = []
    for row in sorted(from_gaps, key=lambda item: (item["category"], str(item["parameter"]))):
        confirmations = [item for item in by_hypothesis.get(row["hypothesis_id"], [])
                         if item["disposition"] == "SUPPORTED"]
        detail.append({
            "hypothesis_id": row["hypothesis_id"], "category": row["category"],
            "parameter": row["parameter"], "route": route_of(row["target_label"], origin),
            "status": row["status"], "status_reason": row["status_reason"],
            "executed": bool(row["executed"]), "attempts": row["attempts"],
            "selected_by_the_planner": row["hypothesis_id"] in selected_ids,
            "score": row["score"],
            "findings": sorted({item["finding_id"] for item in confirmations if item["finding_id"]}),
        })
    executed = [item for item in detail if item["executed"]]
    confirmed = [item for item in detail if item["findings"]]

    # What the planner's own generator reached on the wide route, so the gap being filled is a
    # measured difference rather than a claim. A generated hypothesis for the sink parameter
    # would mean the cap did not bite and the proposal proved nothing.
    wide = [row for row in hypotheses if route_of(row["target_label"], origin) == WIDE_ROUTE]
    generated_wide = [row for row in wide
                      if _PROPOSAL_MARK not in str(row["supporting_evidence_json"])]
    sink_from_generator = sorted({
        row["category"] for row in generated_wide if row["parameter"] == WIDE_ROUTE_SINK})
    sink_from_proposal = sorted({
        item["category"] for item in detail if item["parameter"] == WIDE_ROUTE_SINK})
    return {
        "established": bool(executed),
        "found_a_defect_the_generator_could_not_reach": bool(
            [item for item in confirmed if item["parameter"] == WIDE_ROUTE_SINK]),
        "proposal_batches": proposed,
        "proposals_emitted": sum(len(item.get("gaps", []) or []) for item in proposed),
        "hypotheses_from_a_coverage_gap": len(detail),
        "selected_by_the_live_planner": len([item for item in detail
                                             if item["selected_by_the_planner"]]),
        "executed": len(executed),
        "confirmed_findings": len(confirmed),
        "detail": detail,
        "wide_route": {
            "route": WIDE_ROUTE, "parameters": list(WIDE_ROUTE_PARAMETERS),
            "sink_parameter": WIDE_ROUTE_SINK,
            "hypotheses_the_generator_produced": len(generated_wide),
            "generator_classes_on_the_sink_parameter": sink_from_generator,
            "coverage_proposal_classes_on_the_sink_parameter": sink_from_proposal,
            "note": ("the generator caps each class at core.probes.MAX_PROBED_PARAMETERS "
                     "parameters per endpoint, which is why the sink parameter carries no "
                     "generated hypothesis for its real class"),
        },
    }


def score_routes(connection, engagement_id: str, origin: str) -> dict:
    """Score every declared (class, route) cell this engagement reached, wide route included.

    Folded per cell, as `core/benchmark/discovery.py` folds them: one ground-truth cell is one
    question however many parameters answered it.
    """
    truth = _ground_truth()
    rows = _rows(connection, "SELECT * FROM planner_hypotheses WHERE engagement_id=?",
                 engagement_id)
    cells: dict = {}
    for row in rows:
        key = (row["category"], route_of(row["target_label"], origin))
        if key in truth:
            cells.setdefault(key, []).append(row)
    resolved = {"SUPPORTED", "REFUTED", "INCONCLUSIVE"}
    scored, errors = {}, []
    for (category, route), group in sorted(cells.items()):
        statuses = {str(row["status"]) for row in group}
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
        expected = truth[(category, route)]
        bucket = scored.setdefault(category, {"true_positives": 0, "false_positives": 0,
                                              "true_negatives": 0, "false_negatives": 0,
                                              "inconclusive": 0, "not_executed": 0})
        if status == "SUPPORTED":
            bucket["true_positives" if expected == "SUPPORTED" else "false_positives"] += 1
        elif status == "REFUTED":
            bucket["true_negatives" if expected == "REFUTED" else "false_negatives"] += 1
        elif status == "INCONCLUSIVE":
            bucket["inconclusive"] += 1
            bucket["false_negatives"] += 1 if expected == "SUPPORTED" else 0
        else:
            bucket["not_executed"] += 1
            bucket["false_negatives"] += 1 if expected == "SUPPORTED" else 0
        if (status == "SUPPORTED") != (expected == "SUPPORTED") and status in ("SUPPORTED",
                                                                              "REFUTED"):
            errors.append({"category": category, "route": route, "expected": expected,
                           "got": status})
    return {"per_class": scored, "disagreements": errors,
            "cells_scored": sum(sum(bucket.values()) for bucket in scored.values()),
            "declared_cells": len(truth)}


# -- claim 3: a reproduction package, generated then executed ------------------------------
def _confirmed_findings(connection, engagement_id: str) -> list:
    return _rows(connection,
                 "SELECT finding_id,title,status,asset,method,severity,proposed_by "
                 "FROM findings WHERE engagement_id=? AND status='validated' ORDER BY created_at",
                 engagement_id)


def _hypothesis_of(connection, engagement_id: str, finding_id: str):
    row = connection.execute(
        "SELECT hypothesis_id FROM validation_records WHERE engagement_id=? AND finding_id=? "
        "AND hypothesis_id IS NOT NULL ORDER BY created_at,rowid LIMIT 1",
        (engagement_id, finding_id)).fetchone()
    if row is None:
        return None
    return connection.execute("SELECT * FROM planner_hypotheses WHERE hypothesis_id=?",
                              (row["hypothesis_id"],)).fetchone()


def _run_guard(script: Path) -> dict:
    """Run a rendered package script with no arguments. It must refuse and send nothing.

    With no ``--confirm-authorized`` the script prints the request it would send and exits
    non-zero, so this check reaches the file's real refusal path without any request leaving the
    machine. Sending it *with* the flag is the operator's step and this framework does not take
    it: `core/reproduction/` has no transport, and a reproduction is sent through the broker.
    """
    shell = shutil.which("bash") or shutil.which("sh")
    if shell is None:
        return {"ran": False, "reason": "no POSIX shell is available to run the rendered script",
                "refusal_text_present": "--confirm-authorized" in script.read_text(encoding="utf-8")}
    # The script's own name, from its own directory: a Windows relative path with backslashes is
    # not something a POSIX shell can open, and a run that failed to find the file would look
    # exactly like a refusal in the exit code.
    completed = subprocess.run([shell, "./" + script.name], capture_output=True, text=True,
                               timeout=60, cwd=str(script.parent.resolve()),
                               env={**os.environ, "WITHERHOARD_CI": "1"})
    output = (completed.stdout or "") + (completed.stderr or "")
    return {"ran": True, "exit_code": completed.returncode,
            "refused": completed.returncode != 0 and "Refusing to send" in output,
            "printed_the_request_it_would_send": "curl" in output,
            "output_head": output[:400]}


def measure_reproduction(pipeline: AssessmentPipeline, lab, connection, *, out_dir: Path) -> dict:
    """Generate a package from this engagement's evidence, then move it to ``executed``."""
    engagement_id = pipeline.engagement_id
    vault = pipeline.executor.vault
    artifacts = ArtifactStore(connection, engagement_id, vault=vault)
    backfill = artifacts.backfill_from_evidence(captured_by="lab-engagement-backfill")
    integrity = artifacts.verify_all()
    generator = ReproductionGenerator(pipeline.workflow.store, engagement_id, vault,
                                      artifacts=artifacts)
    findings = _confirmed_findings(connection, engagement_id)
    if not findings:
        return {"established": False, "reason": "the engagement confirmed no finding to reproduce",
                "artifacts": {"catalogued": backfill["catalogued"]}}
    chosen = next((item for item in findings if FIX_ROUTE in str(item["title"])), findings[0])
    package = generator.generate(chosen["finding_id"])
    exported = export_package(generator, package["package_id"], out_dir / "reproduction-package")

    scripts = sorted(Path(out_dir / "reproduction-package").rglob("*.sh"))
    guard = _run_guard(scripts[0]) if scripts else {
        "ran": False, "reason": "the package rendered no shell script"}

    # `executed` means the package's requests went out through the broker. The steps are read
    # back from the package record itself, so what is sent is what the package says to send.
    sent, execution_ids = [], []
    for step in package["plan"].get("plan_requests", []):
        manifest = lab.manifest("repro-" + step["label"][-24:].replace("/", "-"),
                                method=step["method"])
        manifest["url"] = step["url"]
        manifest["purpose"] = ("Authorized execution of reproduction package "
                               + package["package_id"] + " for finding " + chosen["finding_id"])
        manifest["follow_redirects"] = False
        outcome = lab.executor.execute_request_file(
            engagement_id, *_task_for(lab, [manifest]))
        sent.append({"url": step["url"], "method": step["method"],
                     "status_code": outcome.get("status_code"),
                     "execution_id": outcome.get("execution_id"),
                     "evidence_refs": len(outcome.get("evidence_refs") or [])})
        if outcome.get("execution_id"):
            execution_ids.append(outcome["execution_id"])

    executed = generator.mark_executed(package["package_id"], execution_ids) if execution_ids else None
    verification = generator.verify(package["package_id"])
    reports = ReportingEngine(pipeline.workflow.store, pipeline.executor.project_root)
    technical = reports.build("technical", engagement_id)
    markdown = reports.generate("technical", engagement_id, "markdown")
    return {
        "established": bool(executed and executed["reproduction_state"] == EXECUTED
                            and verification["record_intact"]
                            and verification["usable_for_retest"]),
        "artifacts": {"catalogued_by_backfill": backfill["catalogued"],
                      "catalogued_total": integrity["artifacts"],
                      "integrity_verified": integrity["verified"],
                      "integrity_failed": integrity["failed"],
                      "unverifiable": len(integrity["unverifiable"]),
                      "all_stored_artifacts_valid": integrity["all_stored_artifacts_valid"]},
        "finding_id": chosen["finding_id"], "finding_title": chosen["title"],
        "package": {
            "package_id": package["package_id"], "version": package["version"],
            "vulnerability_class": package["vulnerability_class"],
            "output_format": package["output_format"],
            "evidence_sufficient": bool(package["evidence_sufficient"]),
            "missing_evidence": package["missing_evidence"],
            "source_artifacts": len(package["source_artifact_ids"]),
            "generated_artifacts": len(package["generated_artifact_ids"]),
            "state_at_generation": package["reproduction_state"],
            "state_after_execution": executed["reproduction_state"] if executed else None,
        },
        "exported": {"directory": str(out_dir / "reproduction-package"),
                     "files": sorted(Path(item).name for item in exported.get("files", []) or []),
                     "manifest_reproduction_state": exported.get("reproduction_state")},
        "confirm_authorized_gate": guard,
        "sent_through_the_broker": sent,
        "integrity_after_execution": {
            "record_intact": verification["record_intact"],
            "usable_for_retest": verification["usable_for_retest"],
            "drifted_source_artifacts": verification["drifted_source_artifacts"],
            "source_artifacts_verified": len(
                [item for item in verification["source_artifacts"]
                 if item["matches_recorded"] and item["bytes_valid"]]),
            "source_artifacts_total": len(verification["source_artifacts"]),
            "generated_artifacts_valid": all(item.get("valid")
                                             for item in verification["generated_artifacts"]),
        },
        "reported_state": technical["reproduction_packages"]["by_state"],
        "report_says_generated_only": "GENERATED ONLY" in markdown,
        "report_says_executed": EXECUTED in json.dumps(
            technical["reproduction_packages"]["by_state"]),
        "generator": generator, "artifact_store": artifacts,
    }


def _task_for(lab, requests: list) -> tuple:
    """Pin ``requests`` to an active task and return ``(task_id, first manifest path)``."""
    task_id, paths = lab.start_task(requests)
    return task_id, paths[0]


# -- claim 4: retests that can tell a fix from a defect ------------------------------------
def measure_regression(pipeline: AssessmentPipeline, lab, connection, *, generator,
                       artifacts) -> dict:
    """Retest one finding against a fixed lab and one against the unchanged lab."""
    engagement_id = pipeline.engagement_id
    store = pipeline.workflow.store
    validator = FindingValidator(store, pipeline.executor.vault, validator_id=RETEST_VALIDATOR)
    tester = RegressionTester(store, engagement_id, pipeline.executor.vault, validator=validator,
                              generator=generator, coverage_ledger=pipeline.coverage_ledger)
    # The retests go through the production stage. The first version of this measurement drove
    # `retest_probe` and `RegressionTester` directly, which is how it found that nothing in the
    # engagement flow ever initiated a retest; now that `core.regression.stage` exists, driving it
    # here is what makes the measurement evidence about the framework rather than about the
    # harness. The tester above is still built so the measurement can read the history back, and
    # it is handed to the stage so both see one tester.
    stage = RetestStage(store, engagement_id, pipeline.executor, tester=tester,
                        generator=generator, coverage_ledger=pipeline.coverage_ledger)
    findings = _confirmed_findings(connection, engagement_id)

    def pick(route: str, category: str):
        for item in findings:
            row = _hypothesis_of(connection, engagement_id, item["finding_id"])
            if row is None:
                continue
            if row["category"] == category and str(row["target_label"] or "").endswith(route):
                return item, dict(row)
        return None, None

    outcomes: dict = {}
    fix_finding, fix_hypothesis = pick(FIX_ROUTE, FIX_CLASS)
    present_finding, present_hypothesis = pick(PRESENT_ROUTE, PRESENT_CLASS)

    def retest(finding, hypothesis, label: str) -> dict:
        """One retest, asked for the way the engagement flow asks: by finding id.

        ``hypothesis`` is no longer passed to the executor here -- the stage recovers it from the
        record that established the finding, which is the part that had to work for this to be a
        measurement of the framework. It is still taken as an argument so the measurement can say
        which route each retest was about.
        """
        report = stage.run(finding_ids=[finding["finding_id"]], limit=1)
        entries = report["retested"] or report["skipped"]
        entry = entries[0] if entries else {"reason": "the stage selected nothing"}
        if "outcome" not in entry:
            return {"label": label, "blocked_before_the_retest": entry.get("reason"),
                    "evidence_requests": entry.get("evidence_requests"),
                    "stage_recovered_hypothesis": entry.get("hypothesis_id")}
        row = next((item for item in reversed(tester.history(finding["finding_id"]))
                    if item["regression_id"] == entry.get("regression_id")), {})
        return {"label": label, "finding_id": finding["finding_id"],
                "probe_url": entry.get("probe_url"), "probe_parameter": entry.get("probe_parameter"),
                "retest_execution_ids": entry.get("execution_ids") or [],
                "initiated_by_stage": True,
                "stage_recovered_hypothesis": entry.get("hypothesis_id"),
                "hypothesis_asked_for": hypothesis.get("hypothesis_id"),
                "outcome": entry.get("outcome"), "disposition": entry.get("disposition"),
                "finding_status_after": entry.get("finding_status"),
                "validation_record_id": entry.get("record_id"),
                "evidence_verified": entry.get("evidence_verified"),
                "history": {"sequence": row.get("sequence"),
                            "original_finding_status": row.get("original_finding_status"),
                            "original_validation_record_id": row.get("original_validation_record_id"),
                            "original_package_id": row.get("original_package_id"),
                            "original_package_version": row.get("original_package_version"),
                            "package_integrity": row.get("package_integrity"),
                            "scope_status": row.get("scope_status")}}

    handler = lab.server.server.RequestHandlerClass
    original_record = None
    original_package = None
    if fix_finding is not None:
        original_record = _hypothesis_record(connection, engagement_id, fix_finding["finding_id"])
        original_package = generator.current(fix_finding["finding_id"])
        # The operator remediates the route. Same origin, same port, same asset: the retest meets
        # a fixed target rather than a different one.
        handler.patched = frozenset({FIX_ROUTE})
        outcomes["fix_verified"] = retest(fix_finding, fix_hypothesis, "patched " + FIX_ROUTE)
        handler.patched = frozenset()
        # And again after the fix is reverted: the one distinction only history can make.
        outcomes["regression_detected"] = retest(fix_finding, fix_hypothesis,
                                                 "reverted " + FIX_ROUTE)
    if present_finding is not None:
        outcomes["still_present"] = retest(present_finding, present_hypothesis,
                                           "unchanged " + PRESENT_ROUTE)

    preserved = None
    if fix_finding is not None and original_record is not None:
        current_package = generator.current(fix_finding["finding_id"])
        record_row = connection.execute(
            "SELECT record_id,disposition,evidence_verified,integrity_hash FROM "
            "validation_records WHERE record_id=?", (original_record["record_id"],)).fetchone()
        verification = generator.verify(original_package["package_id"]) if original_package else {}
        preserved = {
            "original_record_still_present": record_row is not None,
            "original_record_disposition": record_row["disposition"] if record_row else None,
            "original_record_unchanged": bool(
                record_row and record_row["integrity_hash"] == original_record["integrity_hash"]),
            "original_package_version": original_package["version"] if original_package else None,
            "current_package_version": current_package["version"] if current_package else None,
            "original_package_still_verifies": verification.get("record_intact"),
            "original_package_sources_unchanged": not verification.get(
                "drifted_source_artifacts", ["unknown"]),
            "original_package_usable_for_retest": verification.get("usable_for_retest"),
        }

    # `report()` is the block the Reporting Engine embeds, and it re-verifies each row's own
    # integrity hash, which is the property an append-only history is for.
    history = tester.report()
    coverage_after = _coverage_after_retest(pipeline, connection)
    return {
        "established": (outcomes.get("fix_verified", {}).get("outcome") == FIX_VERIFIED
                        and outcomes.get("still_present", {}).get("outcome") == STILL_PRESENT),
        "regression_distinction_established":
            outcomes.get("regression_detected", {}).get("outcome") == REGRESSION_DETECTED,
        "outcomes": outcomes,
        "original_proof_preserved": preserved,
        "history": history,
        "coverage_after_retest": coverage_after,
        "tester": tester,
    }


def _hypothesis_record(connection, engagement_id: str, finding_id: str):
    row = connection.execute(
        "SELECT record_id,integrity_hash,disposition FROM validation_records WHERE "
        "engagement_id=? AND finding_id=? ORDER BY created_at,rowid LIMIT 1",
        (engagement_id, finding_id)).fetchone()
    return dict(row) if row is not None else None


def _coverage_after_retest(pipeline: AssessmentPipeline, connection) -> dict:
    """What a retest wrote into the coverage ledger, and on whose authority."""
    if pipeline.coverage_ledger is None:
        return {}
    events = [event for event in pipeline.coverage_ledger.events(limit=50000)
              if event["actor"] == "regression-engine"]
    return {"events": len(events),
            "all_carry_a_validation_record": all(event.get("validation_record_id")
                                                 for event in events),
            "states": sorted({event["to_state"] for event in events}),
            "supported_again": len([event for event in events
                                    if event["to_state"] == COVERAGE_SUPPORTED])}


# -- reporting -----------------------------------------------------------------------------
def measure_reporting(pipeline: AssessmentPipeline, *, out_dir: Path) -> dict:
    """Build every report type and check that it says what the run actually established."""
    reports = ReportingEngine(pipeline.workflow.store, pipeline.executor.project_root)
    rendered: dict = {}
    structured: dict = {}
    for report_type in reports.report_types():
        structured[report_type] = reports.build(report_type, pipeline.engagement_id)
        for fmt in ("markdown", "json"):
            text = reports.generate(report_type, pipeline.engagement_id, fmt)
            rendered[f"{report_type}.{fmt}"] = text
            target = out_dir / "reports" / f"{report_type}.{'md' if fmt == 'markdown' else 'json'}"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
    technical = structured["technical"]
    executive = structured["executive"]
    markdown = rendered["technical.markdown"]
    leaked = [token for token in ("root:x:0:0", "synthetic lab fixture")
              if token in markdown]
    return {
        "report_types": sorted(structured),
        "sections_present": sorted(key for key in (
            "artifact_inventory", "evidence_completeness", "reproduction_packages",
            "validation_history", "granular_coverage", "regression_history",
            "confirmed_findings", "limitations") if key in technical),
        "artifact_count": technical["artifact_inventory"]["artifact_count"],
        "artifact_integrity_failed": technical["artifact_inventory"]["integrity"]["failed"],
        "coverage_headline": executive.get("coverage_headline"),
        "fixes_verified": executive.get("fixes_verified"),
        "regressions_detected": executive.get("regressions_detected"),
        "regression_summary": technical["regression_history"]["summary"],
        "reproduction_by_state": technical["reproduction_packages"]["by_state"],
        "limitations": technical["limitations"],
        "fixture_content_in_the_rendered_report": leaked,
        "written_to": str(out_dir / "reports"),
    }


# -- the whole run -------------------------------------------------------------------------
def run_lab_engagement(lab, *, out_dir, budget: PlannerBudget | None = None,
                       execution_driver=None) -> dict:
    """Drive one engagement against ``lab`` and measure the four claims. Returns the record."""
    started = time.monotonic()
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    audit = _Audit()
    connection = lab.workflow.store.connection
    origin = lab.server.origin
    AttackGraph(connection, lab.engagement_id)        # ensure the graph exists for this engagement
    pipeline = AssessmentPipeline(
        lab.workflow, lab.engagement_id, IdentityDirectory({}), project_root=lab.root,
        audit=audit, execution_driver=execution_driver,
        budget=budget or PlannerBudget(max_cycles=6, max_tasks=200, select_per_cycle=40))

    surface = observe_surface(pipeline, origin)
    cycles = drive_engagement(pipeline)
    coverage = measure_coverage_ledger(pipeline, connection)
    proposals = measure_gap_proposals(pipeline, connection, audit, origin)
    reproduction = measure_reproduction(pipeline, lab, connection, out_dir=out_dir)
    regression = ({"established": False, "reason": reproduction.get("reason", "no package")}
                  if "generator" not in reproduction else
                  measure_regression(pipeline, lab, connection,
                                     generator=reproduction["generator"],
                                     artifacts=reproduction["artifact_store"]))
    reporting = measure_reporting(pipeline, out_dir=out_dir)

    findings = _rows(connection, "SELECT finding_id,title,status FROM findings WHERE "
                                 "engagement_id=? ORDER BY created_at", lab.engagement_id)
    requests = connection.execute("SELECT COUNT(*) c FROM active_request_log WHERE engagement_id=?",
                                  (lab.engagement_id,)).fetchone()["c"]
    for key in ("generator", "artifact_store"):
        reproduction.pop(key, None)
    regression.pop("tester", None)
    # The engagement's own database, kept so the measurements can be re-derived from the rows
    # rather than from this summary. It is engagement evidence: it belongs under .local/ and
    # never in Git. `backup` rather than a file copy because the store runs in WAL mode.
    database = out_dir / "engagement.sqlite3"
    database.unlink(missing_ok=True)
    with sqlite3.connect(database) as snapshot:
        connection.backup(snapshot)

    claims = {
        "1_coverage_ledger_from_real_executions": coverage["established"],
        "2_gap_proposal_selected_and_executed": proposals["established"],
        "3_reproduction_package_generated_then_executed": reproduction["established"],
        "4_retest_fix_verified_and_still_present": regression["established"],
    }
    return {
        "lab": "synthetic-vulnerable-lab-v1+wide-route",
        "origin": origin,
        "engagement_id": lab.engagement_id,
        "browser_execution": execution_driver is not None,
        "surface": surface,
        "engagement": {
            "planner_runs": cycles,
            "requests_sent": requests,
            "findings": findings,
            "validated_findings": len([item for item in findings if item["status"] == "validated"]),
            "coverage_bookkeeping_failures": audit.of("planner.coverage_failed"),
        },
        "claim_1_coverage": coverage,
        "claim_2_gap_proposals": proposals,
        "claim_3_reproduction": reproduction,
        "claim_4_regression": regression,
        "scoring": score_routes(connection, lab.engagement_id, origin),
        "reporting": reporting,
        "claims": claims,
        "all_claims_established": all(claims.values()),
        "engagement_database": str(database),
        "runtime_seconds": round(time.monotonic() - started, 3),
    }


def not_exercised(record: dict) -> list:
    """Paths these subsystems have but this run never took.

    A claim that passed says what the run proved; it says nothing about the code around it that
    the run never reached. Each of these is a documented reporting path with no measurement
    behind it after this engagement, and naming them is what keeps a passing run from reading as
    a blanket endorsement of the subsystem.
    """
    coverage = record["claim_1_coverage"]
    repro = record["claim_3_reproduction"]
    outcomes = {item.get("outcome") for item in (record["claim_4_regression"].get("outcomes")
                                                 or {}).values()}
    missing = []
    if not coverage.get("untested_attack_surface"):
        missing.append("the NEVER-TESTED surface report: the whole registered surface was probed, "
                       "so `untested_attack_surface` was empty and that path rendered nothing")
    if not coverage.get("blocked"):
        missing.append("the blocked-gap path: no test was refused by policy in this engagement")
    if not coverage.get("needs_operator"):
        missing.append("the needs-operator gap path: nothing here required operator approval")
    if not coverage.get("transitions_refused_as_backwards"):
        missing.append("the `executed` ratchet refusing a backwards transition: no attempt was "
                       "made to un-execute a cell, so the guard was never invoked in anger")
    if not coverage.get("executor_conclusions_downgraded_for_want_of_an_execution"):
        missing.append("the downgrade of an executor conclusion that never ran: every conclusion "
                       "this run recorded had an execution behind it already")
    if not repro.get("reported_state", {}).get("independently_validated"):
        missing.append("the `independently_validated` reproduction state: a package reached "
                       "`executed` and no further")
    for outcome in ("RETEST_BLOCKED", "RETEST_INCONCLUSIVE"):
        if outcome not in outcomes:
            missing.append(f"a real retest ending {outcome}: only "
                           + ", ".join(sorted(outcomes)) + " were produced")
    empty = [dimension for dimension, count in (coverage.get("cells_by_dimension") or {}).items()
             if not count]
    if empty:
        missing.append("the " + ", ".join(sorted(empty)) + " coverage dimension(s): this lab "
                       "declares no identities and no business-logic nodes, so those cells were "
                       "never created and nothing about them was measured")
    unreached = coverage.get("states_never_reached") or []
    if unreached:
        missing.append("coverage state(s) " + ", ".join(unreached)
                       + ": no cell in this run ever held them")
    classes = coverage.get("classes_without_automation") or []
    if classes:
        missing.append(f"{len(classes)} vulnerability class(es) have no executor or oracle and "
                       "were not tested at all: " + ", ".join(classes[:6])
                       + ("..." if len(classes) > 6 else ""))
    return missing


def format_report(record: dict) -> str:
    """A compact text account, including what the run did not establish."""
    lines = [f"Lab engagement - {record['lab']}", f"origin {record['origin']}", ""]
    for key, value in record["claims"].items():
        lines.append(f"  [{'PASS' if value else 'FAIL'}] {key}")
    engagement = record["engagement"]
    coverage, proposals = record["claim_1_coverage"], record["claim_2_gap_proposals"]
    repro, regression = record["claim_3_reproduction"], record["claim_4_regression"]
    lines += [
        "",
        f"requests through the broker : {engagement['requests_sent']}",
        f"validated findings          : {engagement['validated_findings']} "
        f"of {len(engagement['findings'])}",
        f"coverage cells              : {coverage['cells']['total']} total, "
        f"{coverage['cells']['executed']} executed, {coverage['cells']['concluded']} concluded, "
        f"{coverage['cells']['gaps']} gaps",
        f"concluded cells traced to a broker request and a verified record: "
        f"{coverage['concluded_cells_traced_to_a_broker_request_and_a_verified_record']}"
        f" of {coverage['cells']['concluded']}",
        f"facet cells traced to a broker request: "
        f"{coverage['facet_cells_traced_to_a_broker_request']}",
        f"coverage-gap proposals      : {proposals['proposals_emitted']} emitted, "
        f"{proposals['selected_by_the_live_planner']} selected, {proposals['executed']} executed, "
        f"{proposals['confirmed_findings']} confirmed",
        f"reproduction package        : {repro.get('package', {}).get('state_at_generation')} -> "
        f"{repro.get('package', {}).get('state_after_execution')} "
        f"({repro.get('package', {}).get('output_format')})",
        f"--confirm-authorized gate   : "
        f"{'refused as designed' if repro.get('confirm_authorized_gate', {}).get('refused') else 'NOT CONFIRMED'}",
        f"retests                     : "
        + ", ".join(f"{item.get('label')}={item.get('outcome') or item.get('blocked_before_the_retest')}"
                    for item in (regression.get("outcomes") or {}).values()),
        f"runtime                     : {record['runtime_seconds']}s",
    ]
    failures = [key for key, value in record["claims"].items() if not value]
    if failures:
        lines += ["", "CLAIMS NOT ESTABLISHED by this run:"] + ["  - " + key for key in failures]
    # Always, not only on failure: a passing claim says what ran, never what did not.
    lines += ["", "not established by this run:"] + ["  - " + item
                                                     for item in not_exercised(record)]
    for key, title in (("concluded_cells_without_that_chain",
                        "concluded cells this run could not tie to a broker request and a "
                        "verified record"),
                       ("facet_cells_without_an_execution",
                        "facet cells marked TESTED with no execution behind them")):
        if coverage.get(key):
            lines += ["", title + ":"]
            lines += ["  " + json.dumps(item, sort_keys=True) for item in coverage[key][:5]]
    if record["scoring"]["disagreements"]:
        lines += ["", "disagreements with the answer sheet:"]
        lines += [f"  {item['category']:<16}{item['route']:<14} expected {item['expected']}, "
                  f"got {item['got']}" for item in record["scoring"]["disagreements"]]
    return "\n".join(lines)


__all__ = ["FIX_CLASS", "FIX_ROUTE", "PRESENT_CLASS", "PRESENT_ROUTE", "RETEST_VALIDATOR",
           "drive_engagement", "format_report", "measure_coverage_ledger", "measure_gap_proposals",
           "measure_regression", "measure_reporting", "measure_reproduction",
           "not_exercised", "observe_surface", "run_lab_engagement", "score_routes"]
