"""Finding lifecycle integration and safe retesting.

Drives the *existing* finding state machine (`core.store.transition_finding` /
`FINDING_TRANSITIONS`) from the engine's disposition rather than duplicating it, and
reuses the existing independence gate: a finding can only reach ``validated`` through an
eligible independent review by someone other than the proposer. Retesting after
remediation compares fresh evidence through the same oracle and never auto-repeats a
state-changing test.

**Verified-evidence gate.** Only a validation computed on evidence that the engine itself
resolved from the vault and integrity-checked (``record.evidence_verified``) may move a
finding anywhere but ``needs_more_evidence``. A result derived from data embedded in the
request is recorded, but it can neither confirm, reject nor resolve a finding: otherwise any
agent could manufacture a "confirmed" finding by passing fabricated response bodies.

Lifecycle mapping (directive §9.5 adapted to existing statuses):
DISCOVERED→`observation`/`hypothesis`, VALIDATION_PENDING→`validation_pending`,
CONFIRMED→`validated`, REFUTED→`rejected`, INCONCLUSIVE→`needs_more_evidence`,
REPORTED→`reported`, RETEST_PENDING→`retest_pending`, FIX_VERIFIED→`resolved`,
STILL_PRESENT→re-`validated`.
"""
from __future__ import annotations

from core.graph.store import AttackGraph
from core.validation_engine.engine import ExploitValidationEngine, ValidationError
from core.validation_engine.facts import GraphFacts
from core.validation_engine.records import INCONCLUSIVE, REFUTED, SUPPORTED, ValidationRecordStore
from core.validation_engine.resolver import EvidenceResolver

UNVERIFIED_NOTE = ("Validation ran on data embedded in the request, not on vault-verified evidence; "
                   "it cannot change the finding. Re-run with evidence references.")

# Retest outcomes. Defined here, where the mapping from a disposition to a finding status is
# applied, so there is one vocabulary; core/regression re-exports them.
FIX_VERIFIED = "FIX_VERIFIED"
STILL_PRESENT = "STILL_PRESENT"
REGRESSION_DETECTED = "REGRESSION_DETECTED"
RETEST_INCONCLUSIVE = "INCONCLUSIVE"
RETEST_BLOCKED = "BLOCKED"
RETEST_OUTCOMES = (FIX_VERIFIED, STILL_PRESENT, REGRESSION_DETECTED, RETEST_INCONCLUSIVE,
                   RETEST_BLOCKED)

#: Statuses a finding can be retested from. ``resolved`` is included because that is what a
#: regression test is: re-examining a fix that was verified. The lifecycle allows only
#: ``resolved -> retest_pending``, so a resolved finding cannot be moved any other way.
RETESTABLE_STATUSES = ("validated", "reported", "resolved")


class FindingValidator:
    def __init__(self, store, vault=None, *, validator_id: str = "exploit-validation-engine",
                 version: str = "1.0"):
        self.store = store
        self.vault = vault
        self.validator_id = validator_id
        self.version = version

    def _finding(self, finding_id: str):
        row = self.store.connection.execute(
            "SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        if row is None:
            raise ValidationError("Unknown finding: " + str(finding_id))
        return row

    def engine_for(self, engagement_id: str) -> ExploitValidationEngine:
        resolver = EvidenceResolver(self.vault, engagement_id) if self.vault is not None else None
        facts = GraphFacts(AttackGraph(self.store.connection, engagement_id)) if resolver else None
        return ExploitValidationEngine(
            engagement_id, record_store=ValidationRecordStore(self.store.connection, engagement_id),
            resolver=resolver, facts=facts, validator_id=self.validator_id, version=self.version)

    def validate_finding(self, finding_id: str, request: dict, validator: str) -> dict:
        finding = self._finding(finding_id)
        if finding["status"] != "validation_pending":
            raise ValidationError("Finding must be in validation_pending to validate (is: "
                                  + finding["status"] + ")")
        if validator.strip() == finding["proposed_by"]:
            raise ValidationError("The proposing agent cannot validate its own finding")
        record = self.engine_for(finding["engagement_id"]).validate({**request, "finding_id": finding_id})

        if not record.evidence_verified:
            status = self.store.transition_finding(finding_id, "needs_more_evidence", validator,
                                                   validation_notes=UNVERIFIED_NOTE)
            return {"disposition": record.disposition, "record_id": record.record_id,
                    "finding_status": status, "gated": "unverified_evidence",
                    "evidence_requests": record.evidence_requests}
        if record.disposition == SUPPORTED:
            self.store.record_finding_review(finding_id, validator, {
                "decision": "eligible_for_independent_validation",
                "supported_claims": [record.record_id], "refuted_claims": [], "inconclusive_claims": []},
                record.to_dict())
            status = self.store.transition_finding(finding_id, "validated", validator,
                                                   validation_notes=record.explanation)
        elif record.disposition == REFUTED:
            status = self.store.transition_finding(finding_id, "rejected", validator,
                                                   validation_notes=record.explanation)
        else:
            status = self.store.transition_finding(finding_id, "needs_more_evidence", validator,
                                                   validation_notes=record.explanation)
        return {"disposition": record.disposition, "record_id": record.record_id,
                "finding_status": status, "evidence_requests": record.evidence_requests}

    def retest_finding(self, finding_id: str, request: dict, validator: str) -> dict:
        """Retest one finding against fresh evidence and move it through the existing lifecycle.

        Two behaviours depend on where the finding started, because the same disposition means
        different things about a fix:

        * a ``resolved`` finding found present again is a **regression**, not a fix that never
          worked, and it is reported as ``REGRESSION_DETECTED``;
        * an inconclusive retest of a ``resolved`` finding leaves it ``resolved``. An
          inconclusive result is not evidence that a verified fix failed, and moving the finding
          to ``needs_more_evidence`` on the strength of one would quietly un-resolve it.
        """
        finding = self._finding(finding_id)
        original_status = finding["status"]
        if original_status not in RETESTABLE_STATUSES:
            raise ValidationError("Only a validated, reported or resolved finding can be retested")
        if request.get("state_changing") and not request.get("approved_state_change"):
            raise ValidationError("A state-changing retest requires explicit operator approval")
        if validator.strip() == finding["proposed_by"]:
            raise ValidationError("The proposing agent cannot retest its own finding")

        engine = self.engine_for(finding["engagement_id"])
        if engine.resolver is None:
            # Refuse *before* touching the finding: an unverifiable retest must not be able to
            # knock a validated finding out of that state (nor "verify" a fix on fabricated data).
            raise ValidationError("Retesting requires evidence references resolved from the vault")
        # Validate first: malformed or foreign evidence raises here and leaves the finding as it was.
        record = engine.validate({**request, "finding_id": finding_id})
        self.store.transition_finding(finding_id, "retest_pending", validator,
                                      validation_notes="Retest after remediation.")

        if record.disposition == REFUTED:
            status = self.store.transition_finding(finding_id, "resolved", validator,
                                                   validation_notes="FIX_VERIFIED: " + record.explanation)
            outcome = FIX_VERIFIED
        elif record.disposition == SUPPORTED:
            self.store.record_finding_review(finding_id, validator, {
                "decision": "eligible_for_independent_validation",
                "supported_claims": [record.record_id], "refuted_claims": [], "inconclusive_claims": []},
                record.to_dict())
            outcome = REGRESSION_DETECTED if original_status == "resolved" else STILL_PRESENT
            status = self.store.transition_finding(finding_id, "validated", validator,
                                                   validation_notes=outcome + ": " + record.explanation)
        elif original_status == "resolved":
            status = self.store.transition_finding(
                finding_id, "resolved", validator,
                validation_notes="Retest inconclusive; the verified fix stands: " + record.explanation)
            outcome = RETEST_INCONCLUSIVE
        else:
            status = self.store.transition_finding(finding_id, "needs_more_evidence", validator,
                                                   validation_notes="Retest inconclusive: " + record.explanation)
            outcome = RETEST_INCONCLUSIVE
        return {"disposition": record.disposition, "outcome": outcome,
                "record_id": record.record_id, "finding_status": status,
                "original_finding_status": original_status,
                "evidence_verified": bool(record.evidence_verified),
                "evidence_requests": record.evidence_requests}
