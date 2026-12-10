"""The stage that initiates a retest.

``RegressionTester`` judges a retest correctly and ``PipelineExecutor.retest_probe`` collects the
evidence for one through the broker, but until this module nothing in the engagement flow ever
*asked*. The lab engagement found that gap by having to drive the retests itself
(``docs/LAB_ENGAGEMENT.md``, ``docs/CAPABILITY_AUDIT.md`` section 3 item 5): a remediation cycle
needed an operator, so the framework could not notice a fix.

This is the missing caller and nothing more. It owns no retest logic, no finding states and no
verdicts:

* which findings are worth retesting -- here;
* how the fresh evidence is collected -- ``PipelineExecutor.retest_probe``, the ordinary probe
  path, same policy, same pinned manifest, same scope-enforcing broker, same vault;
* whether the retest is allowed to run at all -- ``RegressionTester``'s four preconditions;
* what the evidence means -- the independent validator, through
  ``FindingValidator.retest_finding``.

Why ``resolved`` findings, automatically, and nothing else
---------------------------------------------------------
:meth:`RetestStage.due` selects findings in state ``resolved`` that have never been retested from
``resolved``. That is the one case where retesting unasked is clearly right and clearly bounded:
somebody has claimed this vulnerability is fixed, and checking a claimed fix against the target is
exactly what this subsystem is for. Everything else stays opt-in through ``finding_ids``.

The alternative -- retesting every ``validated`` finding on every cycle -- was rejected. It would
re-attack findings that were just proved, spend the engagement's request budget on work no one
asked for, and never terminate: a ``FIX_VERIFIED`` retest leaves a ``resolved`` finding
``resolved``, so "retest everything retestable" would re-probe the same finding on every run
forever. The due rule reads the history that already exists (``regression_tests
.original_finding_status``) instead of a new flag, so it cannot drift from what actually happened.

What it refuses to do
---------------------
A finding whose retest cannot be planned is **skipped with its reason recorded**, never given an
outcome. A blocked probe, a class with no single-request retest, a finding whose hypothesis cannot
be recovered and a finding this stage's own validator proposed are all gaps, and a gap that
silently became ``FIX_VERIFIED`` would be the worst defect this framework could ship.
"""
from __future__ import annotations

from core.planner.hypothesis import HypothesisStore
from core.regression.engine import RegressionTester
from core.reproduction.generator import ReproductionGenerator
from core.validation_engine.lifecycle import RETESTABLE_STATUSES, FindingValidator

#: How many findings one stage run may retest. Each costs one brokered request, so the bound is
#: here for the same reason the planner has a budget: an engagement must not spend itself on
#: retests. A caller that wants more passes ``limit``.
DEFAULT_LIMIT = 5

#: The agent a retest is requested and judged under. It must not be the pipeline's proposer:
#: ``retest_finding`` refuses a retest by the agent that proposed the finding, which is the
#: proposer-is-not-the-validator rule applied to retests. Fixed rather than derived, so the
#: validator of record for a retest is the same name in the history, the report and the audit log.
RETEST_VALIDATOR = "regression-retest-validator"

#: The state whose claimed fix this stage verifies without being asked. See the module docstring.
AUTOMATIC_STATUS = "resolved"


class RetestStage:
    """Initiate retests for findings that are due, and report what could not be retested."""

    def __init__(self, store, engagement_id: str, executor, *, tester=None, generator=None,
                 coverage_ledger=None, audit=None, validator_id: str = RETEST_VALIDATOR):
        self.store = store
        self.engagement_id = engagement_id
        self.executor = executor
        self.validator_id = validator_id
        self.audit = audit or (lambda event, details: None)
        vault = getattr(executor, "vault", None)
        # A generator is not optional here, even though `RegressionTester` accepts None. Without
        # one `_package_context` reports every package as `absent`, and the
        # `reproduction_package_no_longer_verifies` precondition can then never fire -- a control
        # that looks present in the history and is not. A caller may still pass its own.
        if generator is None and vault is not None:
            generator = ReproductionGenerator(store, engagement_id, vault, audit=self.audit)
        self.generator = generator
        self.tester = tester or RegressionTester(
            store, engagement_id, vault,
            validator=FindingValidator(store, vault, validator_id=validator_id),
            generator=generator, coverage_ledger=coverage_ledger, audit=self.audit)
        self.hypotheses = HypothesisStore(store.connection, engagement_id)

    # -- what is due ---------------------------------------------------------------------
    def _findings(self, statuses) -> list[dict]:
        placeholders = ",".join("?" for _ in statuses)
        rows = self.store.connection.execute(
            "SELECT finding_id,title,status,asset,proposed_by FROM findings "
            "WHERE engagement_id=? AND status IN (" + placeholders + ") ORDER BY created_at,rowid",
            (self.engagement_id, *statuses)).fetchall()
        return [dict(row) for row in rows]

    def _retested_from(self, finding_id: str, status: str) -> bool:
        """Has this finding already been retested from ``status``?

        Read from the append-only history, which records the status each retest started from. A
        blocked retest counts: it proved nothing, but it also did not leave the finding unexamined,
        and re-probing on every run because the last attempt was blocked is the retry loop the
        operating contract forbids. An operator clears a block and asks again by ``finding_ids``.
        """
        row = self.store.connection.execute(
            "SELECT 1 FROM regression_tests WHERE engagement_id=? AND finding_id=? "
            "AND original_finding_status=? LIMIT 1",
            (self.engagement_id, finding_id, status)).fetchone()
        return row is not None

    def due(self) -> list[dict]:
        """Findings whose claimed fix has never been checked: ``resolved``, never retested."""
        return [finding for finding in self._findings((AUTOMATIC_STATUS,))
                if not self._retested_from(finding["finding_id"], AUTOMATIC_STATUS)]

    def hypothesis_for(self, finding_id: str) -> dict | None:
        """The hypothesis a finding came from, through the record that established it.

        ``findings`` has no hypothesis column; ``validation_records`` carries both ids, so the
        earliest record naming a hypothesis is the finding's origin. Returning the planner's own
        row -- rather than a dict assembled from the finding's asset and parameter -- is what makes
        the retest probe the same endpoint, parameter and identity the original test did.
        """
        row = self.store.connection.execute(
            "SELECT hypothesis_id FROM validation_records WHERE engagement_id=? AND finding_id=? "
            "AND hypothesis_id IS NOT NULL ORDER BY created_at,rowid LIMIT 1",
            (self.engagement_id, finding_id)).fetchone()
        if row is None:
            return None
        return self.hypotheses.get(row["hypothesis_id"])

    # -- the stage -----------------------------------------------------------------------
    def run(self, *, finding_ids=None, limit: int = DEFAULT_LIMIT) -> dict:
        """Retest the named findings, or every due one. Returns outcomes and skips with reasons."""
        if finding_ids is None:
            selected = self.due()
        else:
            wanted = [str(item) for item in dict.fromkeys(finding_ids)]
            known = {finding["finding_id"]: finding
                     for finding in self._findings(RETESTABLE_STATUSES)}
            selected = [known[finding_id] for finding_id in wanted if finding_id in known]
            missing = [finding_id for finding_id in wanted if finding_id not in known]
        considered = len(selected)
        bounded = selected[:max(0, int(limit))] if limit is not None else selected

        retested, skipped = [], []
        if finding_ids is not None:
            skipped.extend({"finding_id": finding_id, "reason": "not_a_retestable_finding"}
                           for finding_id in missing)
        for finding in bounded:
            outcome = self._retest_one(finding)
            (retested if "outcome" in outcome else skipped).append(outcome)

        report = {"considered": considered, "retested": retested, "skipped": skipped,
                  "deferred_over_limit": max(0, considered - len(bounded))}
        self.audit("regression.stage_ran",
                   {"considered": considered, "retested": len(retested), "skipped": len(skipped)})
        return report

    def _retest_one(self, finding: dict) -> dict:
        finding_id = finding["finding_id"]
        if str(finding.get("proposed_by") or "").strip() == self.validator_id:
            # Refused by `retest_finding` anyway; refused here so it is a recorded skip rather
            # than an exception, and so the reason names the rule.
            return {"finding_id": finding_id, "reason": "proposer_is_this_stages_validator"}
        hypothesis = self.hypothesis_for(finding_id)
        if hypothesis is None:
            return {"finding_id": finding_id, "reason": "no_hypothesis_recorded_for_this_finding"}
        probe = self.executor.retest_probe(dict(hypothesis))
        if "request" not in probe:
            return {"finding_id": finding_id, "reason": probe.get("blocked") or "probe_failed",
                    "evidence_requests": probe.get("evidence_requests") or [],
                    "hypothesis_id": hypothesis.get("hypothesis_id")}
        result = self.tester.retest(finding_id, probe["request"], self.validator_id,
                                    execution_ids=probe.get("execution_ids") or ())
        return {"finding_id": finding_id, "outcome": result.get("outcome"),
                "disposition": result.get("disposition"),
                # Whether the retest's own evidence verified in the vault. Passed through rather
                # than summarised: an outcome whose evidence did not verify is not the same fact
                # as one whose evidence did, and only the validator can say which this is.
                "evidence_verified": result.get("evidence_verified"),
                "finding_status": result.get("finding_status"),
                "original_finding_status": finding["status"],
                "record_id": result.get("record_id"),
                "blocked_by": result.get("blocked_by"),
                "hypothesis_id": hypothesis.get("hypothesis_id"),
                "probe_url": probe.get("url"), "probe_parameter": probe.get("parameter"),
                "execution_ids": list(probe.get("execution_ids") or []),
                "regression_id": (result.get("regression") or {}).get("regression_id")}
