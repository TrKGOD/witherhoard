"""Regression testing: retest a finding, and keep the history of what that proved.

This is a wrapper around :meth:`core.validation_engine.lifecycle.FindingValidator.retest_finding`,
not a second retest path and not a second finding state machine. The existing method still does
the validation and every lifecycle transition. What is added around it is the part that was
missing: the preconditions a retest has to satisfy before it is allowed to run at all, and the
persisted history that makes a retest meaningful afterwards.

Four preconditions, each of which produces a ``BLOCKED`` outcome rather than a silent retest.
A blocked retest leaves the finding exactly as it was:

``asset_no_longer_in_scope``
    The engagement's scope changed and the finding's asset is no longer in it. Nothing may be
    retested there, whatever the finding says.
``reproduction_package_no_longer_verifies``
    The finding has a reproduction package whose own record, or whose source evidence, no longer
    verifies. The package is the record of what the original conditions were, so a retest
    carried out against a tampered one cannot claim to have reproduced them.
``state_changing_retest_requires_operator_approval``
    Unchanged from the existing gate, recorded as an outcome here so the gap stays visible
    instead of being only an exception.
``previous_retest_execution_awaiting_reconciliation``
    The last retest's execution died in a state where its request may already have been sent.
    Issuing another one would be the silent retry the operating contract forbids; an operator
    has to resolve the execution first.

What the history answers, and nothing else could
------------------------------------------------
``FIX_VERIFIED`` followed later by the vulnerability being present again is a **regression**, not
a fix that never worked. Telling those apart needs the earlier outcome to still exist, which is
why ``regression_tests`` is append-only and why the row references the reproduction package
version and the validation record that were current when the retest ran, rather than copying
either. The original evidence and the original package are never overwritten.
"""
from __future__ import annotations

import json

from core.active_executor import ActiveExecutionError, _validate_request_scope
from core.coverage.model import REFUTED as COVERAGE_REFUTED
from core.coverage.model import SUPPORTED as COVERAGE_SUPPORTED
from core.execution_ledger import NEEDS_OPERATOR
from core.redaction import redact
from core.store import new_id, utc_now
from core.validation_engine.lifecycle import (FIX_VERIFIED, REGRESSION_DETECTED, RETEST_BLOCKED,
                                              RETEST_INCONCLUSIVE, RETEST_OUTCOMES,
                                              RETESTABLE_STATUSES, STILL_PRESENT,
                                              FindingValidator)
from core.validation_engine.records import SUPPORTED, ValidationRecordStore, integrity_hash

#: Outcomes that say the vulnerability is present right now.
PRESENT_OUTCOMES = (STILL_PRESENT, REGRESSION_DETECTED)

BLOCK_REASONS = {
    "asset_no_longer_in_scope":
        "The finding's asset is no longer inside the engagement's scope.",
    "reproduction_package_no_longer_verifies":
        "The finding's reproduction package no longer verifies, so a retest cannot establish "
        "that it reproduced the original conditions.",
    "state_changing_retest_requires_operator_approval":
        "A state-changing retest needs explicit operator approval for the request.",
    "previous_retest_execution_awaiting_reconciliation":
        "The previous retest's execution is unresolved and its request may already have been "
        "sent; an operator must reconcile it before another retest is issued.",
}


class RegressionError(ValueError):
    pass


def _evidence_refs(request: dict) -> list:
    """Every vault reference the retest was judged on, in the order the request names them.

    A validation request names its evidence in an ``evidence`` mapping of role -> reference --
    that is the shape :class:`core.validation_engine.engine.ExploitValidationEngine` takes and the
    shape every caller in this repository builds. Reading only a flat ``evidence_refs`` key meant
    ``regression_tests.retest_evidence_refs_json`` was empty for every real retest, which the
    first lab engagement showed plainly: the column documented as "the ledger executions and the
    evidence they produced" named the executions and no evidence. Both forms are read here.
    """
    refs = [str(ref) for ref in (request.get("evidence_refs") or []) if ref]
    evidence = request.get("evidence")
    if isinstance(evidence, dict):
        refs += [str(ref) for ref in evidence.values() if isinstance(ref, str) and ref]
    elif isinstance(evidence, str) and evidence:
        refs.append(evidence)
    return list(dict.fromkeys(refs))


class RegressionTester:
    def __init__(self, store, engagement_id: str, vault=None, *, validator=None, generator=None,
                 coverage_ledger=None, execution_status=None, audit=None):
        self.store = store
        self.engagement_id = engagement_id
        self.vault = vault
        self.validator = validator or FindingValidator(store, vault)
        #: Optional :class:`core.reproduction.generator.ReproductionGenerator`, for package reuse.
        self.generator = generator
        #: Optional :class:`core.coverage.store.CoverageLedger`.
        self.coverage_ledger = coverage_ledger
        #: callable(execution_id) -> ledger status, or None to read the execution ledger directly.
        self.execution_status = execution_status or self._ledger_status
        self.audit = audit or (lambda event, details: None)
        self.records = ValidationRecordStore(store.connection, engagement_id)

    # -- context -------------------------------------------------------------------------
    def _finding(self, finding_id: str):
        row = self.store.connection.execute(
            "SELECT * FROM findings WHERE finding_id=? AND engagement_id=?",
            (finding_id, self.engagement_id)).fetchone()
        if row is None:
            raise RegressionError("Unknown finding in this engagement: " + str(finding_id))
        return row

    def _engagement_scope(self) -> tuple:
        row = self.store.connection.execute(
            "SELECT scope_json FROM engagements WHERE engagement_id=?",
            (self.engagement_id,)).fetchone()
        if row is None:
            raise RegressionError("Unknown engagement: " + str(self.engagement_id))
        scope = json.loads(row["scope_json"])
        task_scope = (list(scope.get("allowed_domains", []))
                      + list(scope.get("allowed_applications", []))
                      + list(scope.get("allowed_ips", [])))
        return scope, task_scope

    def _scope_status(self, asset) -> tuple:
        """Is this finding's asset still in scope? Uses the broker's own allowlist check.

        ``not_checkable`` is honest rather than permissive: the asset is not a host or URL this
        check can parse, so it says so, and the broker still enforces scope on every request that
        produced the retest evidence.
        """
        text = str(asset or "").strip()
        if not text:
            return "not_checkable", "the finding records no asset"
        url = text if text.startswith(("http://", "https://")) else "https://" + text
        scope, task_scope = self._engagement_scope()
        try:
            _validate_request_scope(url, scope, task_scope)
        except ActiveExecutionError as exc:
            if "Only absolute HTTP/HTTPS URLs" in str(exc) or "not permitted" in str(exc):
                return "not_checkable", redact(str(exc))[:200]
            return "refused", redact(str(exc))[:200]
        return "verified", None

    def _package_context(self, finding_id: str) -> tuple:
        """The current reproduction package for this finding, and whether it still verifies."""
        if self.generator is None:
            return None, "absent", None
        package = self.generator.current(finding_id)
        if package is None:
            return None, "absent", None
        verification = self.generator.verify(package["package_id"])
        if verification.get("usable_for_retest"):
            return package, "verified", verification
        return package, "failed", verification

    def _original_record(self, finding_id: str):
        """The record that established this finding: the first SUPPORTED one, else the latest.

        The *first* supporting record is the original proof; later ones are retests of it. When
        there is no supporting record (a finding validated before the engine existed), the latest
        record is named instead, so the history still points somewhere real.
        """
        records = self.records.for_finding(finding_id)
        supported = [record for record in records if record["disposition"] == SUPPORTED]
        chosen = supported[0] if supported else (records[-1] if records else None)
        return chosen["record_id"] if chosen else None

    def _ledger_status(self, execution_id: str):
        row = self.store.connection.execute(
            "SELECT status FROM executions WHERE execution_id=? AND engagement_id=?",
            (execution_id, self.engagement_id)).fetchone()
        return row["status"] if row else None

    def _unresolved_execution(self, finding_id: str):
        for row in self.history(finding_id):
            for execution_id in row["retest_execution_ids"]:
                try:
                    status = self.execution_status(execution_id)
                except Exception:  # noqa: BLE001 - an unreadable ledger is not a green light
                    return execution_id
                if status in NEEDS_OPERATOR:
                    return execution_id
        return None

    # -- the retest ----------------------------------------------------------------------
    def _blocking_reason(self, finding_id, request, *, scope_status, package_integrity) -> tuple:
        if scope_status == "refused":
            return "asset_no_longer_in_scope", None
        if package_integrity == "failed":
            return "reproduction_package_no_longer_verifies", None
        if request.get("state_changing") and not request.get("approved_state_change"):
            return "state_changing_retest_requires_operator_approval", None
        unresolved = self._unresolved_execution(finding_id)
        if unresolved:
            return "previous_retest_execution_awaiting_reconciliation", unresolved
        return None, None

    def retest(self, finding_id: str, request: dict, validator: str, *, execution_ids=()) -> dict:
        """Retest one finding. Returns the validator's result plus the persisted history row."""
        finding = self._finding(finding_id)
        original_status = finding["status"]
        if original_status not in RETESTABLE_STATUSES:
            raise RegressionError(
                "Only a validated, reported or resolved finding can be retested (is: "
                + original_status + ")")
        request = dict(request or {})
        package, package_integrity, verification = self._package_context(finding_id)
        scope_status, scope_reason = self._scope_status(finding["asset"])
        original_record = self._original_record(finding_id)
        executions = [str(item) for item in dict.fromkeys(execution_ids or ())]
        if request.get("execution_id") and request["execution_id"] not in executions:
            executions.append(str(request["execution_id"]))

        context = {
            "original_status": original_status, "original_record": original_record,
            "package": package, "package_integrity": package_integrity,
            "scope_status": scope_status, "executions": executions,
            "evidence_refs": _evidence_refs(request),
            "requested_by": validator,
        }

        blocked, detail = self._blocking_reason(
            finding_id, request, scope_status=scope_status, package_integrity=package_integrity)
        if blocked:
            reason = BLOCK_REASONS[blocked]
            if detail:
                reason += " (execution " + str(detail) + ")"
            if scope_reason and blocked == "asset_no_longer_in_scope":
                reason += " " + scope_reason
            row = self._persist(finding_id, context, outcome=RETEST_BLOCKED,
                                outcome_reason=blocked + ": " + reason, record_id=None,
                                status_after=original_status, request=request)
            self.audit("regression.blocked", {"finding_id": finding_id, "reason": blocked})
            # The finding is untouched: a blocked retest proves nothing either way.
            return {"outcome": RETEST_BLOCKED, "blocked_by": blocked, "reason": reason,
                    "finding_status": original_status, "record_id": None,
                    "regression": row, "package_verification": verification}

        result = self.validator.retest_finding(finding_id, request, validator)
        row = self._persist(finding_id, context, outcome=result["outcome"],
                            outcome_reason=result.get("disposition"),
                            record_id=result.get("record_id"),
                            status_after=result.get("finding_status"), request=request)
        self._update_coverage(finding_id, result)
        self.audit("regression.retested", {"finding_id": finding_id, "outcome": result["outcome"],
                                           "from_status": original_status})
        return {**result, "regression": row, "package_verification": verification}

    # -- persistence ---------------------------------------------------------------------
    def _next_sequence(self, finding_id: str) -> int:
        row = self.store.connection.execute(
            "SELECT COALESCE(MAX(sequence),0) AS top FROM regression_tests "
            "WHERE engagement_id=? AND finding_id=?",
            (self.engagement_id, finding_id)).fetchone()
        return int(row["top"]) + 1

    def _persist(self, finding_id, context, *, outcome, outcome_reason, record_id, status_after,
                 request) -> dict:
        if outcome not in RETEST_OUTCOMES:
            raise RegressionError("Unknown retest outcome: " + str(outcome))
        package = context["package"] or {}
        provenance = {"validator_id": getattr(self.validator, "validator_id", None),
                      "version": getattr(self.validator, "version", None),
                      "requested_by": context["requested_by"]}
        material = {
            "regression_id": None, "engagement_id": self.engagement_id, "finding_id": finding_id,
            "sequence": self._next_sequence(finding_id),
            "original_finding_status": context["original_status"],
            "original_validation_record_id": context["original_record"],
            "original_package_id": package.get("package_id"),
            "original_package_version": package.get("version"),
            "package_integrity": context["package_integrity"],
            "scope_status": context["scope_status"],
            "new_validation_record_id": record_id, "outcome": outcome,
            "retest_execution_ids": context["executions"],
            "retest_evidence_refs": context["evidence_refs"],
            "validator_provenance": provenance,
        }
        regression_id = new_id("reg")
        material["regression_id"] = regression_id
        now = utc_now()
        with self.store.connection:
            self.store.connection.execute(
                "INSERT INTO regression_tests(regression_id,engagement_id,finding_id,sequence,"
                "original_finding_status,finding_status_after,original_validation_record_id,"
                "new_validation_record_id,original_package_id,original_package_version,"
                "package_integrity,scope_status,state_changing,approved_state_change,"
                "retest_execution_ids_json,retest_evidence_refs_json,outcome,outcome_reason,"
                "requested_by,validator_provenance_json,integrity_hash,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (regression_id, self.engagement_id, finding_id, material["sequence"],
                 context["original_status"], status_after, context["original_record"], record_id,
                 package.get("package_id"), package.get("version"), context["package_integrity"],
                 context["scope_status"], 1 if request.get("state_changing") else 0,
                 1 if request.get("approved_state_change") else 0,
                 json.dumps(material["retest_execution_ids"]),
                 json.dumps(material["retest_evidence_refs"]), outcome,
                 redact(str(outcome_reason))[:400] if outcome_reason else None,
                 str(context["requested_by"]), json.dumps(provenance, sort_keys=True),
                 integrity_hash(material), now))
        return self.get(regression_id)

    def _update_coverage(self, finding_id: str, result: dict) -> None:
        """Fold a retest's conclusion into coverage, on the strength of its validation record."""
        if self.coverage_ledger is None or not result.get("record_id"):
            return
        outcome = result.get("outcome")
        if outcome == FIX_VERIFIED:
            state = COVERAGE_REFUTED
        elif outcome in PRESENT_OUTCOMES:
            state = COVERAGE_SUPPORTED
        else:
            return                      # an inconclusive retest changes no coverage answer
        for cell in self.coverage_ledger.items(finding_id=finding_id):
            try:
                self.coverage_ledger.record_outcome(
                    cell["item_id"], state, executed=True,
                    validation_record_id=result["record_id"],
                    reason="retest outcome " + str(outcome), actor="regression-engine",
                    supersede=True)
            except Exception as exc:  # noqa: BLE001 - coverage must not cost a retest its result
                self.audit("regression.coverage_failed",
                           {"finding_id": finding_id, "reason": redact(str(exc))[:200]})

    # -- reads ---------------------------------------------------------------------------
    def get(self, regression_id: str) -> dict:
        row = self.store.connection.execute(
            "SELECT * FROM regression_tests WHERE regression_id=? AND engagement_id=?",
            (regression_id, self.engagement_id)).fetchone()
        if row is None:
            raise RegressionError("Unknown regression test: " + str(regression_id))
        return self._as_dict(row)

    def history(self, finding_id: str) -> list[dict]:
        rows = self.store.connection.execute(
            "SELECT * FROM regression_tests WHERE engagement_id=? AND finding_id=? "
            "ORDER BY sequence", (self.engagement_id, finding_id)).fetchall()
        return [self._as_dict(row) for row in rows]

    def all_history(self, *, limit: int = 2000) -> list[dict]:
        rows = self.store.connection.execute(
            "SELECT * FROM regression_tests WHERE engagement_id=? ORDER BY finding_id,sequence "
            "LIMIT ?", (self.engagement_id, int(limit))).fetchall()
        return [self._as_dict(row) for row in rows]

    def verify(self, regression_id: str) -> dict:
        """Has this history row been rewritten since it was recorded?"""
        row = self.get(regression_id)
        material = {key: row[key] for key in (
            "regression_id", "engagement_id", "finding_id", "sequence",
            "original_finding_status", "original_validation_record_id", "original_package_id",
            "original_package_version", "package_integrity", "scope_status",
            "new_validation_record_id", "outcome", "retest_execution_ids",
            "retest_evidence_refs", "validator_provenance")}
        expected = integrity_hash(material)
        return {"regression_id": regression_id, "valid": expected == row["integrity_hash"],
                "expected_integrity_hash": expected,
                "stored_integrity_hash": row["integrity_hash"]}

    def summary(self) -> dict:
        rows = self.store.connection.execute(
            "SELECT outcome,COUNT(*) AS n FROM regression_tests WHERE engagement_id=? "
            "GROUP BY outcome", (self.engagement_id,)).fetchall()
        by_outcome = {row["outcome"]: int(row["n"]) for row in rows}
        regressions = self.store.connection.execute(
            "SELECT DISTINCT finding_id FROM regression_tests WHERE engagement_id=? "
            "AND outcome='REGRESSION_DETECTED'", (self.engagement_id,)).fetchall()
        blocked = self.store.connection.execute(
            "SELECT finding_id,outcome_reason FROM regression_tests WHERE engagement_id=? "
            "AND outcome='BLOCKED' ORDER BY created_at", (self.engagement_id,)).fetchall()
        return {
            "by_outcome": by_outcome,
            "retests": sum(by_outcome.values()),
            "findings_with_regressions": sorted(row["finding_id"] for row in regressions),
            "blocked_retests": [{"finding_id": row["finding_id"], "reason": row["outcome_reason"]}
                                for row in blocked],
            "note": "A retest outcome describes the evidence it was given. BLOCKED means no "
                    "retest ran and the finding is unchanged; INCONCLUSIVE means one ran and "
                    "answered nothing. Neither is evidence that a fix holds.",
        }

    def report(self) -> dict:
        """The regression block the Reporting Engine embeds, per finding and in order."""
        per_finding: dict = {}
        for row in self.all_history():
            per_finding.setdefault(row["finding_id"], []).append({
                "sequence": row["sequence"], "outcome": row["outcome"],
                "from_status": row["original_finding_status"],
                "to_status": row["finding_status_after"],
                "original_validation_record_id": row["original_validation_record_id"],
                "validation_record_id": row["new_validation_record_id"],
                "reproduction_package": ({"package_id": row["original_package_id"],
                                          "version": row["original_package_version"],
                                          "integrity": row["package_integrity"]}
                                         if row["original_package_id"] else None),
                "scope_status": row["scope_status"],
                "executions": row["retest_execution_ids"],
                "evidence_refs": row["retest_evidence_refs"],
                "requested_by": row["requested_by"], "at": row["created_at"],
                "history_integrity": self.verify(row["regression_id"])["valid"]})
        return {"summary": self.summary(), "by_finding": per_finding}

    @staticmethod
    def _as_dict(row) -> dict:
        return {
            "regression_id": row["regression_id"], "engagement_id": row["engagement_id"],
            "finding_id": row["finding_id"], "sequence": int(row["sequence"]),
            "original_finding_status": row["original_finding_status"],
            "finding_status_after": row["finding_status_after"],
            "original_validation_record_id": row["original_validation_record_id"],
            "new_validation_record_id": row["new_validation_record_id"],
            "original_package_id": row["original_package_id"],
            "original_package_version": (int(row["original_package_version"])
                                         if row["original_package_version"] is not None else None),
            "package_integrity": row["package_integrity"], "scope_status": row["scope_status"],
            "state_changing": bool(row["state_changing"]),
            "approved_state_change": bool(row["approved_state_change"]),
            "retest_execution_ids": json.loads(row["retest_execution_ids_json"]),
            "retest_evidence_refs": json.loads(row["retest_evidence_refs_json"]),
            "outcome": row["outcome"], "outcome_reason": row["outcome_reason"],
            "requested_by": row["requested_by"],
            "validator_provenance": json.loads(row["validator_provenance_json"]),
            "integrity_hash": row["integrity_hash"], "created_at": row["created_at"],
        }
