"""Normalized report inputs.

Gathers everything a report needs from persisted state: engagement metadata, **confirmed**
findings (validated/reported/resolved) whose evidence integrity is re-verified at report
time, the unvalidated/candidate material kept strictly separate, the discovered attack
surface, and tool-execution records. Reuses the existing validated-findings gate and
evidence vault. Secrets (the authorization reference) are not exposed.

The artifact inventory, reproduction-package, coverage and regression views below read the
same persisted records their own subsystems read, through those subsystems' own query APIs.
Nothing here recomputes a verdict: a report that disagreed with the ledger it reports on
would be a second source of truth. Every one of them degrades to a stated reason rather than
to silence, because a section that is empty because a table does not exist yet and a section
that is empty because nothing was found must not look the same in a report.
"""
from __future__ import annotations

import json
import sqlite3

from core.artifacts import ArtifactError, ArtifactStore
from core.artifacts.manifest import engagement_manifest, finding_manifest
from core.coverage import CoverageIntelligence, CoverageLedger
from core.graph import AttackGraph
from core.evidence import EvidenceError, EvidenceVault
from core.redaction import redact, redact_value
from core.regression import RegressionTester
from core.reproduction import ReproductionGenerator
from core.validation_engine import ValidationRecordStore
from core.tools.observations import ObservationStore

#: Raised by a subsystem whose tables a database predating its migration does not have.
_MISSING = (sqlite3.OperationalError, sqlite3.DatabaseError, ArtifactError, ValueError, KeyError)

_CONFIRMED = ("validated", "reported", "resolved")


def _text(value):
    """Free text on its way into a report.

    A title, description, impact, precondition or validation note is written by an agent or an
    operator, and nothing stops one of them from pasting a request that carries a token. The
    report is the document that leaves the engagement, so every free-text field passes through
    redaction here, at the one place the report assembles them, rather than at each renderer.
    """
    return redact(value) if isinstance(value, str) else value
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


class ReportContext:
    def __init__(self, store, engagement_id: str, *, project_root="."):
        self.store = store
        self.engagement_id = engagement_id
        self.project_root = project_root
        self.vault = EvidenceVault(store, project_root)
        row = store.connection.execute(
            "SELECT engagement_id,status,scope_json,rules_json FROM engagements WHERE engagement_id=?",
            (engagement_id,)).fetchone()
        if row is None:
            raise ValueError("Unknown engagement: " + str(engagement_id))
        self._engagement = row
        self._artifact_store = None

    def engagement(self) -> dict:
        return {"engagement_id": self.engagement_id, "status": self._engagement["status"],
                "scope": json.loads(self._engagement["scope_json"]),
                "authorization_reference": "[REDACTED]"}

    def _validation_class(self, finding_id: str):
        records = ValidationRecordStore(self.store.connection, self.engagement_id).for_finding(finding_id)
        supported = [r for r in records if r["disposition"] == "SUPPORTED"]
        return (supported[-1]["vulnerability_class"] if supported else None,
                [r["record_id"] for r in records],
                all(ValidationRecordStore(self.store.connection, self.engagement_id).verify(r["record_id"])
                    for r in records) if records else True)

    def confirmed_findings(self) -> tuple[list, list]:
        rows = self.store.connection.execute(
            "SELECT * FROM findings WHERE engagement_id=? AND status IN ('validated','reported','resolved') "
            "ORDER BY finding_id", (self.engagement_id,)).fetchall()
        included, excluded = [], []
        for row in sorted(rows, key=lambda r: (_SEVERITY_ORDER.get(r["severity"], 5), r["finding_id"])):
            refs = json.loads(row["evidence_refs_json"])
            evidence = self.store.finding_evidence(row["finding_id"])
            integrity = {}
            for evidence_id in refs:
                try:
                    integrity[evidence_id] = self.vault.verify(evidence_id)["valid"]
                except (EvidenceError, OSError):
                    integrity[evidence_id] = False
            if not refs or not all(integrity.values()):
                excluded.append({"finding_id": row["finding_id"],
                                 "reason": "missing or failed evidence integrity verification"})
                continue
            vclass, record_ids, records_ok = self._validation_class(row["finding_id"])
            supporting = [r for r in ValidationRecordStore(self.store.connection, self.engagement_id)
                          .for_finding(row["finding_id"]) if r["disposition"] == "SUPPORTED"]
            verified = bool(supporting) and all(r["evidence_verified"] for r in supporting)
            included.append({
                "finding_id": row["finding_id"], "title": _text(row["title"]),
                "status": row["status"],
                "severity": row["severity"], "asset": _text(row["asset"]),
                "method": row["method"],
                "parameter": _text(row["parameter"]), "vulnerability_class": vclass,
                "description": _text(row["description"]), "impact": _text(row["impact"]),
                "preconditions": redact_value(json.loads(row["preconditions_json"] or "[]")),
                "validated_by": row["validated_by"],
                "validation_notes": _text(row["validation_notes"]),
                "validation_records": record_ids, "validation_records_integrity_ok": records_ok,
                "validation_evidence_verified": verified,
                "evidence": [{"evidence_id": e["evidence_id"], "type": e["evidence_type"],
                              "sha256": e["sha256"], "redacted": bool(e["redacted"]),
                              "integrity_verified": True} for e in evidence],
            })
        return included, excluded

    def unvalidated(self) -> dict:
        rows = self.store.connection.execute(
            "SELECT finding_id,title,status,severity,asset FROM findings WHERE engagement_id=? "
            "AND status IN ('observation','hypothesis','validation_pending','needs_more_evidence') "
            "ORDER BY finding_id", (self.engagement_id,)).fetchall()
        candidates = ObservationStore(self.store.connection, self.engagement_id).candidates()
        return {
            "unvalidated_findings": [{key: _text(value) for key, value in dict(r).items()}
                                     for r in rows],
            "candidate_observations": [{"tool_id": c["tool_id"], "observation_type": c["observation_type"],
                                        "vulnerability_class": c["vulnerability_class"],
                                        "severity_candidate": c["severity_candidate"],
                                        "target": _text(c["target_reference"]),
                                        "disposition": c["disposition"]}
                                       for c in candidates],
            "note": "Unvalidated findings and scanner candidates are NOT confirmed vulnerabilities.",
        }

    def investigation(self) -> dict:
        """What was investigated, what is still open, and what was never tested."""
        rows = self.store.connection.execute(
            "SELECT * FROM planner_hypotheses WHERE engagement_id=? ORDER BY score DESC,hypothesis_id",
            (self.engagement_id,)).fetchall()
        by_class: dict = {}
        unresolved = []
        no_executor = 0
        for row in rows:
            bucket = by_class.setdefault(row["test_class"], {
                "hypotheses": 0, "executed": 0, "supported": 0, "refuted": 0, "inconclusive": 0, "blocked": 0})
            bucket["hypotheses"] += 1
            bucket["executed"] += 1 if row["executed"] else 0
            key = {"SUPPORTED": "supported", "REFUTED": "refuted", "INCONCLUSIVE": "inconclusive",
                   "BLOCKED": "blocked"}.get(row["status"])
            if key:
                bucket[key] += 1
            if row["status"] not in ("SUPPORTED", "REFUTED"):
                unresolved.append({
                    "hypothesis_id": row["hypothesis_id"], "category": row["category"],
                    "test_class": row["test_class"], "target": _text(row["target_label"]),
                    "status": row["status"],
                    "reason": _text(row["status_reason"]), "executed": bool(row["executed"]),
                    "evidence_requests": redact_value(
                        json.loads(row["evidence_requests_json"] or "[]"))})
            if str(row["status_reason"] or "").startswith("no_automated_executor"):
                no_executor += 1
        tested = {e["dst_node_id"] for e in self.store.connection.execute(
            "SELECT dst_node_id FROM graph_edges WHERE engagement_id=? AND edge_type='TARGETS'",
            (self.engagement_id,)).fetchall()}
        endpoints = self.store.connection.execute(
            "SELECT node_id,node_key FROM graph_nodes WHERE engagement_id=? AND node_type='endpoint' "
            "ORDER BY node_key", (self.engagement_id,)).fetchall()
        return {
            "hypotheses_total": len(rows), "coverage_by_test_class": by_class,
            "unresolved_hypotheses": unresolved,
            "untested_endpoints": [e["node_key"] for e in endpoints if e["node_id"] not in tested],
            "hypotheses_without_automated_executor": no_executor,
        }

    def execution_summary(self) -> dict:
        """Execution-ledger view: what ran, what failed and what an operator still has to settle."""
        rows = self.store.connection.execute(
            "SELECT kind,status,COUNT(*) c FROM executions WHERE engagement_id=? GROUP BY kind,status",
            (self.engagement_id,)).fetchall()
        pending = self.store.connection.execute(
            "SELECT execution_id,tool_id,status FROM executions WHERE engagement_id=? "
            "AND status IN ('INTERRUPTED','RECONCILIATION_REQUIRED') ORDER BY created_at",
            (self.engagement_id,)).fetchall()
        return {"by_kind_and_status": [{"kind": r["kind"], "status": r["status"], "count": r["c"]} for r in rows],
                "awaiting_operator_reconciliation": [dict(p) for p in pending]}

    def attack_surface(self) -> dict:
        def nodes(node_type):
            rows = self.store.connection.execute(
                "SELECT node_key,label,attributes_json,trust FROM graph_nodes WHERE engagement_id=? AND node_type=? "
                "ORDER BY node_key", (self.engagement_id, node_type)).fetchall()
            return [{"key": _text(r["node_key"]), "label": _text(r["label"]),
                     "trust": r["trust"],
                     "attributes": redact_value(json.loads(r["attributes_json"]))}
                    for r in rows]
        observations = ObservationStore(self.store.connection, self.engagement_id)
        detected = observations.list(disposition="DETECTED")
        return {
            "hosts": nodes("host"), "services": nodes("service"), "endpoints": nodes("endpoint"),
            "routes": nodes("route"), "parameters": nodes("parameter"), "technologies": nodes("technology"),
            "detected_observations": len(detected),
            "coverage_note": "Discovery is not asserted to be complete; unexplored areas may remain.",
        }

    # ------------------------------------------------------------------ artifacts
    def _artifacts(self) -> ArtifactStore:
        if self._artifact_store is None:
            self._artifact_store = ArtifactStore(self.store.connection, self.engagement_id,
                                                 vault=self.vault)
        return self._artifact_store

    def artifact_inventory(self) -> dict:
        """The engagement's artifact inventory, with integrity status, as a derived manifest.

        This is ``core.artifacts.manifest.engagement_manifest`` verbatim: the report shows the
        same inventory the artifact layer derives, so there is nothing for the two to disagree
        about. Manifest entries carry references, hashes, categories and collection states --
        never artifact bytes, and never a credential.
        """
        try:
            return engagement_manifest(self._artifacts(), include_findings=True)
        except _MISSING as exc:
            return {"available": False,
                    "reason": "Artifact catalogue unavailable: " + str(exc),
                    "artifact_count": 0, "collection_status_counts": {},
                    "artifacts_by_category": {}}

    def evidence_completeness(self) -> dict:
        """Per confirmed finding: is its evidence complete, and what is missing.

        Completeness is the artifact layer's own answer (recorded gaps plus unmet evidence
        contract requirements). A generated script or a drafted request satisfies nothing, so a
        finding whose package holds only those is reported as incomplete.
        """
        store = self._artifacts()
        rows = self.store.connection.execute(
            "SELECT finding_id FROM findings WHERE engagement_id=? ORDER BY finding_id",
            (self.engagement_id,)).fetchall()
        per_finding, incomplete = {}, []
        for row in rows:
            try:
                gaps = store.missing_for_finding(row["finding_id"])
            except _MISSING as exc:
                per_finding[row["finding_id"]] = {"available": False, "reason": str(exc)}
                continue
            per_finding[row["finding_id"]] = gaps
            if not gaps["evidence_complete"]:
                incomplete.append(row["finding_id"])
        return {"by_finding": per_finding, "incomplete": sorted(incomplete),
                "note": "An evidence gap is reported as a gap. A missing artifact is never "
                        "inferred to be present because a finding was validated."}

    def finding_manifests(self) -> dict:
        """One derived manifest per confirmed finding: its package, integrity and gaps."""
        store = self._artifacts()
        included, _ = self.confirmed_findings()
        manifests = {}
        for finding in included:
            try:
                manifests[finding["finding_id"]] = finding_manifest(store, finding["finding_id"])
            except _MISSING as exc:
                manifests[finding["finding_id"]] = {"available": False, "reason": str(exc)}
        return manifests

    # -------------------------------------------------------- reproduction packages
    def reproduction_packages(self) -> dict:
        """Reproduction package references and their execution status.

        ``reproduction_state`` is reported as recorded and never upgraded here. ``generated``
        means the files exist and nothing has been run; it is not evidence of anything. Only
        ``independently_validated`` means a validator other than the proposer judged the
        evidence of an execution of this package.
        """
        try:
            generator = ReproductionGenerator(self.store, self.engagement_id, self.vault,
                                              artifacts=self._artifacts())
            rows = self.store.connection.execute(
                "SELECT DISTINCT finding_id FROM reproduction_packages WHERE engagement_id=? "
                "ORDER BY finding_id", (self.engagement_id,)).fetchall()
        except _MISSING as exc:
            return {"available": False, "reason": "Reproduction packages unavailable: " + str(exc),
                    "by_finding": {}, "by_state": {}}
        by_finding, by_state = {}, {}
        for row in rows:
            packages = []
            for package in generator.for_finding(row["finding_id"]):
                try:
                    integrity = generator.verify(package["package_id"])
                except _MISSING as exc:
                    integrity = {"record_intact": None, "usable_for_retest": None,
                                 "reason": str(exc), "drifted_source_artifacts": []}
                by_state[package["reproduction_state"]] = by_state.get(
                    package["reproduction_state"], 0) + 1
                packages.append({
                    "package_id": package["package_id"], "version": package["version"],
                    "current": package["superseded_by"] is None,
                    "vulnerability_class": package["vulnerability_class"],
                    "reproduction_state": package["reproduction_state"],
                    "output_format": package["output_format"],
                    "execution_ids": package["execution_ids"],
                    "validation_record_id": package["validation_record_id"],
                    "evidence_sufficient": package["evidence_sufficient"],
                    "missing_evidence": package["missing_evidence"],
                    "generated_by": package["generated_by"],
                    "record_intact": integrity.get("record_intact"),
                    "usable_for_retest": integrity.get("usable_for_retest"),
                    "drifted_source_artifacts": integrity.get("drifted_source_artifacts", []),
                })
            by_finding[row["finding_id"]] = packages
        return {
            "by_finding": by_finding, "by_state": by_state,
            "note": "A generated package is a script and a document, not proof. Only "
                    "independently_validated means an independent validator judged the "
                    "evidence of an execution of it.",
        }

    # ------------------------------------------------------------ validation history
    def validation_history(self) -> dict:
        """Every validation record of every finding, in order, with validator provenance.

        Includes refuted and inconclusive records: a finding that was refuted once and
        supported later is a different claim from one supported first time, and the report has
        to show the difference. Record integrity is re-verified at report time.
        """
        records = ValidationRecordStore(self.store.connection, self.engagement_id)
        rows = self.store.connection.execute(
            "SELECT record_id,finding_id,hypothesis_id,disposition,oracle,vulnerability_class,"
            "validator_id,validator_version,sanitized,evidence_verified,created_at "
            "FROM validation_records WHERE engagement_id=? ORDER BY created_at,rowid",
            (self.engagement_id,)).fetchall()
        history, dispositions = {}, {}
        for row in rows:
            dispositions[row["disposition"]] = dispositions.get(row["disposition"], 0) + 1
            history.setdefault(row["finding_id"] or "(unlinked)", []).append({
                "record_id": row["record_id"], "hypothesis_id": row["hypothesis_id"],
                "disposition": row["disposition"], "oracle": row["oracle"],
                "vulnerability_class": row["vulnerability_class"],
                "validator_id": row["validator_id"],
                "validator_version": row["validator_version"],
                "sanitized": bool(row["sanitized"]),
                "evidence_verified": bool(row["evidence_verified"]),
                "record_integrity_ok": records.verify(row["record_id"]),
                "at": row["created_at"]})
        return {"by_finding": history, "records_total": len(rows),
                "by_disposition": dict(sorted(dispositions.items())),
                "note": "Refuted and inconclusive records are kept: they are the record of "
                        "what was tested and answered, not noise to be dropped."}

    # ------------------------------------------------------------------- coverage
    def coverage_intelligence(self) -> dict:
        """The granular coverage view: by endpoint, by class, untested surface, gaps.

        Read-only: the ledger is written from execution and validation events, never from a
        report, so building a report cannot change what the engagement is deemed to have
        covered.
        """
        try:
            graph = AttackGraph(self.store.connection, self.engagement_id)
            ledger = CoverageLedger(self.store.connection, self.engagement_id, graph=graph)
            return CoverageIntelligence(ledger, graph=graph).report()
        except _MISSING as exc:
            return {"available": False,
                    "reason": "Coverage ledger unavailable: " + str(exc),
                    "summary": {}, "by_endpoint": [], "by_vulnerability_class": {}}

    # ----------------------------------------------------------------- regression
    def regression_history(self) -> dict:
        """Retest history per finding, with the outcome of each retest and its provenance."""
        try:
            return RegressionTester(self.store, self.engagement_id, self.vault).report()
        except _MISSING as exc:
            return {"available": False,
                    "reason": "Regression history unavailable: " + str(exc),
                    "summary": {"by_outcome": {}, "retests": 0,
                                "findings_with_regressions": [], "blocked_retests": []},
                    "by_finding": {}}

    def tool_execution(self) -> dict:
        workers = self.store.connection.execute(
            "SELECT worker_id,task_id,backend,status,started_at,finished_at,tool_executions_json,cleanup_status "
            "FROM worker_executions WHERE engagement_id=? ORDER BY started_at", (self.engagement_id,)).fetchall()
        by_tool = {}
        for obs in ObservationStore(self.store.connection, self.engagement_id).list():
            bucket = by_tool.setdefault(obs["tool_id"], {"detected": 0, "candidates": 0, "errors": 0})
            key = {"DETECTED": "detected", "CANDIDATE": "candidates", "ERROR": "errors"}.get(obs["disposition"])
            if key:
                bucket[key] += 1
        return {
            "workers": [{"worker_id": w["worker_id"], "task_id": w["task_id"], "backend": w["backend"],
                         "status": w["status"], "cleanup_status": w["cleanup_status"],
                         "tool_executions": json.loads(w["tool_executions_json"])} for w in workers],
            "by_tool": by_tool,
        }
