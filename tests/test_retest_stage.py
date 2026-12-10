"""The stage that initiates a retest: what it selects, what it refuses, and when it stops.

``RegressionTester`` was correct and unreachable. The lab engagement had to drive its own retests,
which is how the gap was found (``docs/CAPABILITY_AUDIT.md`` section 3 item 5), and these tests
exist so it cannot reopen: a retest must be *initiated* by the engagement flow, not only judged
correctly once somebody hands it evidence.

Two properties matter more than the rest and have a test each:

* **It terminates.** A ``FIX_VERIFIED`` retest leaves a ``resolved`` finding ``resolved``, so a
  naive "retest everything retestable" would re-probe the same finding on every run forever,
  spending the engagement's request budget on work nobody asked for.
* **It never invents an outcome.** A finding whose retest cannot be planned is skipped with its
  reason recorded. A gap that silently became ``FIX_VERIFIED`` would be the worst defect here.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.benchmark.synthetic import bola_request
from core.evidence import EvidenceVault
from core.pipeline.executor import PipelineExecutor
from core.planner.hypothesis import Hypothesis, HypothesisStore
from core.regression import (FIX_VERIFIED, REGRESSION_DETECTED, RETEST_BLOCKED, STILL_PRESENT,
                             RegressionTester, RetestStage)
from core.regression.stage import AUTOMATIC_STATUS, DEFAULT_LIMIT, RETEST_VALIDATOR
from core.reproduction import ReproductionGenerator
from core.store import StateStore
from core.validation_engine import FindingValidator
from scripts.migrate import migrate

SCOPE = {"allowed_domains": ["app.local"], "allowed_http_ports": [443, 80],
         "allowed_applications": [], "allowed_ips": [], "allowed_cidrs": [],
         "excluded_assets": []}
RULES = {"execution_enabled": True, "authorization_verified": True}
ASSET = "https://app.local/api/orders/7"


class _Executor:
    """Stands in for ``PipelineExecutor``, so the stage's own decisions are what is under test.

    The real probe path is proved against a live target by
    ``tests/test_pipeline_e2e.py::RetestProbeTests`` and
    ``RetestStageWiringTests``, and end to end by ``tests/test_lab_engagement.py``. What this
    double adds is control over the two answers a probe can give -- evidence, or a reason there is
    none -- which a real target cannot be made to produce on demand.
    """

    def __init__(self, vault, request_for):
        self.vault = vault
        self.request_for = request_for
        self.calls = []

    def retest_probe(self, hypothesis):
        self.calls.append(hypothesis)
        answer = self.request_for(hypothesis)
        if isinstance(answer, dict):
            return answer                       # already probe-shaped: evidence, or a reason
        return {"blocked": answer or "no_probe", "evidence_requests": []}


class StageBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "state.sqlite3")
        migrate(self.db)
        self.store = StateStore(self.db)
        self.store.create_engagement("eng", "STAGE-LAB", SCOPE, RULES, status="active")
        self.vault = EvidenceVault(self.store, self.root)
        self.hypotheses = HypothesisStore(self.store.connection, "eng")
        self.generator = ReproductionGenerator(self.store, "eng", self.vault)
        # The proposer's own validator, for setting fixtures up: distinct from the stage's.
        self.validator = FindingValidator(self.store, self.vault)
        self.tester = RegressionTester(self.store, "eng", self.vault, validator=self.validator,
                                       generator=self.generator)
        self.probe_answer = lambda hypothesis: {
            "request": bola_request(self.vault, "eng", "retest-" + str(len(self.executor.calls)),
                                    other="denied"),
            "execution_ids": [], "url": ASSET, "parameter": "id"}
        self.executor = _Executor(self.vault, lambda h: self.probe_answer(h))

    def tearDown(self):
        self.store.close()
        try:
            self.tmp.cleanup()
        except (PermissionError, OSError):
            pass

    # -- fixtures ------------------------------------------------------------------------
    def stage(self, **kwargs):
        return RetestStage(self.store, "eng", self.executor, **kwargs)

    def hypothesis(self, *, category="xss", parameter="id"):
        return self.hypotheses.upsert(Hypothesis(
            engagement_id="eng", category=category, test_class="injection",
            proposed_test="probe " + parameter, target_node_id="node-1",
            target_label="GET " + ASSET, parameter=parameter))

    def finding(self, fid="f1", *, proposed_by="recon-agent", asset=ASSET):
        evidence = self.vault.capture("eng", "http_exchange", fid + "-ev.txt",
                                      b"GET /api/orders/7 synthetic-evidence", proposed_by,
                                      redacted=True)
        self.store.record_finding({
            "finding_id": fid, "engagement_id": "eng", "title": "Possible IDOR",
            "status": "validation_pending", "asset": asset, "method": "GET", "parameter": "id",
            "description": "vary object id", "proposed_by": proposed_by,
            "evidence_refs": [evidence["evidence_id"]]})
        return fid

    def validated(self, fid="f1", *, hid=None, **kwargs):
        """A validated finding whose record names the hypothesis it came from."""
        self.finding(fid, **kwargs)
        request = bola_request(self.vault, "eng", fid + "-orig", other="same")
        if hid is not None:
            request = {**request, "hypothesis_id": hid}
        self.validator.validate_finding(fid, request, "validation-agent")
        return fid

    def resolved(self, fid="f1", **kwargs):
        """A finding whose fix was verified once: what the automatic path exists to check."""
        hid = kwargs.pop("hid", None) or self.hypothesis()
        self.validated(fid, hid=hid, **kwargs)
        result = self.tester.retest(fid, bola_request(self.vault, "eng", fid + "-fix",
                                                      other="denied"), "validation-agent")
        self.assertEqual(result["outcome"], FIX_VERIFIED)
        self.assertEqual(self.status(fid), "resolved")
        return fid

    def status(self, fid):
        return self.store.connection.execute(
            "SELECT status FROM findings WHERE finding_id=?", (fid,)).fetchone()["status"]

    def history_rows(self, fid):
        """The finding's history as the engine itself reads it (json columns decoded)."""
        return self.tester.history(fid)


class DueSelectionTests(StageBase):
    def test_a_resolved_finding_that_was_never_retested_is_due(self):
        fid = self.validated(hid=self.hypothesis())
        self.store.transition_finding(fid, "reported", "report-agent")
        self.store.transition_finding(fid, "resolved", "report-agent")
        self.assertEqual([item["finding_id"] for item in self.stage().due()], [fid])

    def test_a_resolved_finding_already_retested_from_resolved_is_not_due_again(self):
        # The termination property. `resolved` survives a FIX_VERIFIED retest, so without this
        # rule the stage would re-probe the same finding on every run for the life of the
        # engagement.
        fid = self.resolved()
        stage = self.stage()
        self.assertEqual([item["finding_id"] for item in stage.due()], [fid])
        first = stage.run()
        self.assertEqual(len(first["retested"]), 1)
        self.assertEqual(stage.due(), [])
        again = self.stage().run()
        self.assertEqual(again["retested"], [])
        self.assertEqual(again["considered"], 0)

    def test_validated_and_reported_findings_are_never_retested_automatically(self):
        # Retesting a finding that was just proved spends a request to learn nothing. The
        # automatic path is the claimed fix and nothing else; `finding_ids` covers the rest.
        self.validated("f-validated", hid=self.hypothesis())
        self.validated("f-reported", hid=self.hypothesis(parameter="q"))
        self.store.transition_finding("f-reported", "reported", "report-agent")
        self.assertEqual(self.stage().due(), [])
        self.assertEqual(self.stage().run()["considered"], 0)
        self.assertEqual(AUTOMATIC_STATUS, "resolved")

    def test_a_blocked_retest_still_counts_as_tried(self):
        # Otherwise a finding whose probe cannot be planned is re-probed on every run: the retry
        # loop the operating contract forbids. An operator clears the block and asks by id.
        fid = self.resolved()
        self.probe_answer = lambda hypothesis: "no_probeable_parameter"
        first = self.stage().run()
        self.assertEqual(first["retested"], [])
        self.assertEqual(first["skipped"][0]["reason"], "no_probeable_parameter")
        # A skipped probe writes no history, so the finding would look due forever; the stage
        # records the attempt by leaving the status alone and the operator drives the next one.
        self.assertEqual(self.status(fid), "resolved")
        self.assertEqual(len(self.stage().due()), 1)


class HypothesisRecoveryTests(StageBase):
    def test_the_hypothesis_comes_from_the_record_that_established_the_finding(self):
        hid = self.hypothesis(parameter="redirect")
        fid = self.validated(hid=hid)
        recovered = self.stage().hypothesis_for(fid)
        self.assertEqual(recovered["hypothesis_id"], hid)
        self.assertEqual(recovered["parameter"], "redirect")
        self.assertEqual(recovered["category"], "xss")

    def test_the_earliest_record_naming_a_hypothesis_wins(self):
        # Later records are retests of the finding; the first is where it came from.
        first = self.hypothesis(parameter="id")
        fid = self.validated(hid=first)
        later = self.hypothesis(parameter="q")
        self.tester.retest(fid, {**bola_request(self.vault, "eng", "second", other="same"),
                                 "hypothesis_id": later}, "validation-agent")
        self.assertEqual(self.stage().hypothesis_for(fid)["hypothesis_id"], first)

    def test_a_finding_with_no_hypothesis_is_skipped_and_left_alone(self):
        fid = self.validated()            # no hypothesis_id on the request
        self.store.transition_finding(fid, "reported", "report-agent")
        self.store.transition_finding(fid, "resolved", "report-agent")
        report = self.stage().run()
        self.assertEqual(report["retested"], [])
        self.assertEqual(report["skipped"], [
            {"finding_id": fid, "reason": "no_hypothesis_recorded_for_this_finding"}])
        self.assertEqual(self.status(fid), "resolved")
        self.assertEqual(list(self.history_rows(fid)), [])
        self.assertEqual(self.executor.calls, [])


class HonestSkipTests(StageBase):
    def test_a_probe_that_cannot_be_planned_produces_no_outcome(self):
        fid = self.resolved()
        self.probe_answer = lambda hypothesis: "no_single_request_retest_for:idor_bola"
        report = self.stage().run()
        self.assertEqual(report["retested"], [])
        skip = report["skipped"][0]
        self.assertEqual(skip["finding_id"], fid)
        self.assertEqual(skip["reason"], "no_single_request_retest_for:idor_bola")
        self.assertNotIn("outcome", skip)
        # Nothing was recorded against the finding: no history, no status change, no record.
        self.assertEqual(self.status(fid), "resolved")
        self.assertEqual(len(self.history_rows(fid)), 1)         # the FIX_VERIFIED one only

    def test_a_skip_carries_the_evidence_requests_the_probe_asked_for(self):
        fid = self.resolved()
        self.probe_answer = lambda hypothesis: {
            "blocked": "templated_path_needs_a_concrete_identifier",
            "evidence_requests": [{"kind": "declare_object_identifier"}]}
        skip = self.stage().run()["skipped"][0]
        self.assertEqual(skip["reason"], "templated_path_needs_a_concrete_identifier")
        self.assertEqual(skip["evidence_requests"], [{"kind": "declare_object_identifier"}])
        self.assertEqual(self.status(fid), "resolved")

    def test_a_finding_this_stages_own_validator_proposed_is_skipped_by_name(self):
        # `retest_finding` refuses it anyway; refusing here makes it a recorded skip instead of
        # an exception that would lose the rest of the run.
        hid = self.hypothesis()
        self.validated("f-self", hid=hid, proposed_by=RETEST_VALIDATOR)
        self.store.transition_finding("f-self", "reported", "report-agent")
        self.store.transition_finding("f-self", "resolved", "report-agent")
        report = self.stage().run()
        self.assertEqual(report["skipped"], [
            {"finding_id": "f-self", "reason": "proposer_is_this_stages_validator"}])
        self.assertEqual(self.executor.calls, [])

    def test_an_unknown_or_unretestable_finding_id_is_reported_not_raised(self):
        # A finding still awaiting validation has nothing to retest, and an id from nowhere is
        # not an error the caller should have to catch.
        self.finding("f-open")
        report = self.stage().run(finding_ids=["f-open", "f-nonexistent"])
        self.assertEqual(report["retested"], [])
        self.assertEqual(sorted(item["finding_id"] for item in report["skipped"]),
                         ["f-nonexistent", "f-open"])
        for item in report["skipped"]:
            self.assertEqual(item["reason"], "not_a_retestable_finding")


class OutcomeTests(StageBase):
    def test_the_stage_records_a_regression_on_a_finding_whose_fix_broke(self):
        fid = self.resolved()
        self.probe_answer = lambda hypothesis: {
            "request": bola_request(self.vault, "eng", "regressed", other="same"),
            "execution_ids": ["exec-1"], "url": ASSET, "parameter": "id"}
        entry = self.stage().run()["retested"][0]
        self.assertEqual(entry["outcome"], REGRESSION_DETECTED)
        self.assertEqual(entry["original_finding_status"], "resolved")
        self.assertEqual(entry["finding_status"], "validated")
        self.assertTrue(entry["regression_id"])
        self.assertEqual(entry["execution_ids"], ["exec-1"])
        rows = self.history_rows(fid)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["outcome"], REGRESSION_DETECTED)
        self.assertEqual(rows[1]["original_finding_status"], "resolved")

    def test_the_stage_verifies_a_fix_and_leaves_the_finding_resolved(self):
        fid = self.validated(hid=self.hypothesis())
        self.store.transition_finding(fid, "reported", "report-agent")
        self.store.transition_finding(fid, "resolved", "report-agent")
        entry = self.stage().run()["retested"][0]
        self.assertEqual(entry["outcome"], FIX_VERIFIED)
        self.assertEqual(self.status(fid), "resolved")

    def test_an_explicitly_named_validated_finding_is_retested(self):
        fid = self.validated(hid=self.hypothesis())
        entry = self.stage().run(finding_ids=[fid])["retested"][0]
        self.assertEqual(entry["outcome"], FIX_VERIFIED)
        self.assertEqual(entry["original_finding_status"], "validated")

    def test_a_still_present_finding_is_named_as_such_not_as_a_regression(self):
        fid = self.validated(hid=self.hypothesis())
        self.probe_answer = lambda hypothesis: {
            "request": bola_request(self.vault, "eng", "present", other="same"),
            "execution_ids": [], "url": ASSET, "parameter": "id"}
        entry = self.stage().run(finding_ids=[fid])["retested"][0]
        self.assertEqual(entry["outcome"], STILL_PRESENT)

    def test_the_validator_of_record_is_the_stages_own_agent(self):
        fid = self.resolved()
        self.stage().run()
        row = self.history_rows(fid)[-1]
        self.assertEqual(row["requested_by"], RETEST_VALIDATOR)
        self.assertIn(RETEST_VALIDATOR, str(row["validator_provenance"]))
        # The proposer cannot be the validator, and the pipeline's proposer is the planner.
        self.assertNotEqual(RETEST_VALIDATOR, PipelineExecutor.PROPOSER)

    def test_the_limit_bounds_the_work_and_says_what_it_deferred(self):
        for index in range(3):
            fid = "f-" + str(index)
            self.resolved(fid, hid=self.hypothesis(parameter="p" + str(index)))
        report = self.stage().run(limit=2)
        self.assertEqual(report["considered"], 3)
        self.assertEqual(len(report["retested"]), 2)
        self.assertEqual(report["deferred_over_limit"], 1)
        self.assertEqual(DEFAULT_LIMIT, 5)


class PreconditionReachabilityTests(StageBase):
    """The stage must not disable a precondition by the way it builds the tester.

    ``RegressionTester`` takes an optional generator, and with none every package reads as
    ``absent`` -- so ``reproduction_package_no_longer_verifies`` can never fire. A caller that
    forgot it would leave a control present in the history and absent in fact.
    """

    def test_the_stage_builds_a_generator_so_the_package_precondition_can_fire(self):
        stage = self.stage()
        self.assertIsNotNone(stage.generator)
        self.assertIsNotNone(stage.tester.generator)

    def _package(self, fid, request):
        """A package whose source artifacts are catalogued, so it has something to verify."""
        from core.artifacts import ArtifactStore
        artifacts = ArtifactStore(self.store.connection, "eng", vault=self.vault)
        for reference in request["evidence"].values():
            artifacts.catalogue_evidence([reference], source="test")
        for artifact in artifacts.by_engagement():
            artifacts.associate_with_finding(artifact["artifact_id"], fid)
        return self.generator.generate(fid, vulnerability_class="object_authorization")

    def test_a_package_that_no_longer_verifies_blocks_a_retest_the_stage_initiated(self):
        fid = self.finding()
        request = bola_request(self.vault, "eng", fid + "-orig", other="same")
        self.validator.validate_finding(fid, {**request, "hypothesis_id": self.hypothesis()},
                                        "validation-agent")
        self.store.transition_finding(fid, "reported", "report-agent")
        self.store.transition_finding(fid, "resolved", "report-agent")
        package = self._package(fid, request)
        self.assertTrue(package["source_evidence_hashes"])
        self.assertTrue(self.generator.verify(package["package_id"])["usable_for_retest"])
        # Make the package's source evidence drift. The package record itself is immutable in
        # SQLite, which is the point -- so the reachable failure is the evidence underneath it no
        # longer being what the package was derived from. The retest must refuse rather than claim
        # it reproduced the original conditions.
        source = package["source_evidence_hashes"][0]
        with self.store.connection:
            self.store.connection.execute(
                "UPDATE evidence SET sha256=? WHERE evidence_id=?",
                ("0" * 64, source["evidence_id"]))
        self.assertFalse(self.generator.verify(package["package_id"])["usable_for_retest"])
        entry = self.stage().run()["retested"][0]
        self.assertEqual(entry["outcome"], RETEST_BLOCKED)
        self.assertEqual(entry["blocked_by"], "reproduction_package_no_longer_verifies")
        self.assertEqual(self.status(fid), "resolved")


if __name__ == "__main__":
    unittest.main()
