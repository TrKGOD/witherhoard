"""Regression testing: retests that prove something, and a history that survives them.

The distinction these tests exist for is the one a report cannot make without persisted
history: a fix that never worked (STILL_PRESENT) and a verified fix that has broken again
(REGRESSION_DETECTED) are different facts, and telling them apart requires the earlier outcome
to still be on record. The rest is the safety envelope -- a retest that is blocked proves
nothing and must leave the finding exactly as it was, and no retest may silently follow an
execution whose request may already have been sent.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.benchmark.synthetic import bola_request
from core.coverage import CoverageLedger
from core.coverage.model import VULNERABILITY_CLASS
from core.evidence import EvidenceVault
from core.regression.engine import _evidence_refs
from core.validation_engine.records import integrity_hash
from core.regression import (FIX_VERIFIED, REGRESSION_DETECTED, RETEST_BLOCKED,
                             RETEST_INCONCLUSIVE, RETEST_OUTCOMES, STILL_PRESENT,
                             RegressionError, RegressionTester)
from core.reproduction import ReproductionGenerator
from core.store import StateStore
from core.validation import FINDING_TRANSITIONS
from core.validation_engine import FindingValidator, ValidationError
from scripts.migrate import migrate

SCOPE = {"allowed_domains": ["app.local"], "allowed_http_ports": [443, 80],
         "allowed_applications": [], "allowed_ips": [], "allowed_cidrs": [],
         "excluded_assets": []}
RULES = {"execution_enabled": True, "authorization_verified": True}


class RegressionTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "state.sqlite3")
        migrate(self.db)
        self.store = StateStore(self.db)
        self.store.create_engagement("eng", "REG-LAB", SCOPE, RULES, status="active")
        self.vault = EvidenceVault(self.store, self.root)
        self.validator = FindingValidator(self.store, self.vault)
        self.generator = ReproductionGenerator(self.store, "eng", self.vault)
        self.tester = RegressionTester(self.store, "eng", self.vault, validator=self.validator,
                                       generator=self.generator)

    def tearDown(self):
        self.store.close()
        try:
            self.tmp.cleanup()
        except (PermissionError, OSError):
            pass

    # -- fixtures ------------------------------------------------------------------------
    def req(self, other="same", tag="t"):
        """A validation request whose evidence lives in the vault: the only kind that can confirm."""
        return bola_request(self.vault, "eng", tag, other=other)

    def finding(self, fid="f1", *, asset="https://app.local/api/orders/7"):
        evidence = self.vault.capture("eng", "http_exchange", fid + "-ev.txt",
                                      b"GET /api/orders/7 synthetic-evidence", "recon-agent",
                                      redacted=True)
        self.store.record_finding({
            "finding_id": fid, "engagement_id": "eng", "title": "Possible IDOR",
            "status": "validation_pending", "asset": asset, "method": "GET", "parameter": "id",
            "description": "vary object id", "proposed_by": "recon-agent",
            "evidence_refs": [evidence["evidence_id"]]})
        return fid

    def validated(self, fid="f1", **kwargs):
        self.finding(fid, **kwargs)
        self.validator.validate_finding(fid, self.req("same"), "validation-agent")
        return fid

    def resolved(self, fid="f1", **kwargs):
        """A finding whose fix has been verified once: the starting point for a regression."""
        self.validated(fid, **kwargs)
        result = self.tester.retest(fid, self.req("denied", tag="fix"), "validation-agent")
        self.assertEqual(result["outcome"], FIX_VERIFIED)
        return fid

    def status(self, fid):
        return self.store.connection.execute(
            "SELECT status FROM findings WHERE finding_id=?", (fid,)).fetchone()["status"]


class LifecycleTests(RegressionTestBase):
    def test_a_resolved_finding_may_only_be_retested(self):
        # The one onward edge added to the state machine, and nothing else.
        self.assertEqual(FINDING_TRANSITIONS["resolved"], {"retest_pending"})

    def test_a_verified_fix_is_recorded_as_such(self):
        fid = self.validated()
        result = self.tester.retest(fid, self.req("denied"), "validation-agent")
        self.assertEqual(result["outcome"], FIX_VERIFIED)
        self.assertEqual(self.status(fid), "resolved")
        self.assertEqual([row["outcome"] for row in self.tester.history(fid)], [FIX_VERIFIED])

    def test_a_vulnerability_that_was_never_fixed_is_still_present(self):
        fid = self.validated()
        result = self.tester.retest(fid, self.req("same"), "validation-agent")
        self.assertEqual(result["outcome"], STILL_PRESENT)
        self.assertEqual(self.status(fid), "validated")

    def test_a_verified_fix_that_breaks_again_is_a_regression_not_a_repeat(self):
        fid = self.resolved()
        result = self.tester.retest(fid, self.req("same", tag="again"), "validation-agent")
        self.assertEqual(result["outcome"], REGRESSION_DETECTED)
        self.assertEqual(self.status(fid), "validated")
        self.assertEqual([row["outcome"] for row in self.tester.history(fid)],
                         [FIX_VERIFIED, REGRESSION_DETECTED])
        self.assertEqual([row["original_finding_status"] for row in self.tester.history(fid)],
                         ["validated", "resolved"])

    def test_an_inconclusive_retest_does_not_un_resolve_a_verified_fix(self):
        fid = self.resolved()
        result = self.tester.retest(fid, self.req("granted", tag="unclear"), "validation-agent")
        self.assertEqual(result["outcome"], RETEST_INCONCLUSIVE)
        self.assertEqual(self.status(fid), "resolved")

    def test_an_inconclusive_retest_of_a_live_finding_asks_for_more_evidence(self):
        fid = self.validated()
        result = self.tester.retest(fid, self.req("granted"), "validation-agent")
        self.assertEqual(result["outcome"], RETEST_INCONCLUSIVE)
        self.assertEqual(self.status(fid), "needs_more_evidence")

    def test_the_proposer_cannot_retest_its_own_finding(self):
        fid = self.validated()
        with self.assertRaises(ValidationError):
            self.tester.retest(fid, self.req("denied"), "recon-agent")
        self.assertEqual(self.status(fid), "validated")

    def test_a_finding_that_was_never_validated_cannot_be_retested(self):
        fid = self.finding()
        with self.assertRaises(RegressionError):
            self.tester.retest(fid, self.req("denied"), "validation-agent")
        self.assertEqual(self.tester.history(fid), [])

    def test_a_finding_from_another_engagement_is_not_reachable(self):
        self.store.create_engagement("other", "OTHER", SCOPE, RULES, status="active")
        fid = self.validated()
        elsewhere = RegressionTester(self.store, "other", self.vault)
        with self.assertRaises(RegressionError):
            elsewhere.retest(fid, self.req("denied"), "validation-agent")


class BlockingTests(RegressionTestBase):
    def test_an_asset_that_left_the_scope_blocks_the_retest(self):
        fid = self.validated(asset="https://app.local/api/orders/7")
        self.store.connection.execute(
            "UPDATE engagements SET scope_json=? WHERE engagement_id='eng'",
            ('{"allowed_domains": ["other.local"], "allowed_http_ports": [443],'
             ' "allowed_applications": [], "allowed_ips": [], "allowed_cidrs": [],'
             ' "excluded_assets": []}',))
        self.store.connection.commit()
        result = self.tester.retest(fid, self.req("same"), "validation-agent")
        self.assertEqual(result["outcome"], RETEST_BLOCKED)
        self.assertEqual(result["blocked_by"], "asset_no_longer_in_scope")
        # Blocked proves nothing either way, so the finding is untouched.
        self.assertEqual(self.status(fid), "validated")
        [row] = self.tester.history(fid)
        self.assertEqual(row["scope_status"], "refused")
        self.assertEqual(row["finding_status_after"], "validated")
        self.assertIsNone(row["new_validation_record_id"])

    def test_an_unparseable_asset_is_reported_as_unchecked_not_as_in_scope(self):
        fid = self.validated(asset="the mobile application's order screen")
        result = self.tester.retest(fid, self.req("denied"), "validation-agent")
        self.assertEqual(result["outcome"], FIX_VERIFIED)
        [row] = self.tester.history(fid)
        self.assertEqual(row["scope_status"], "not_checkable")

    def test_a_state_changing_retest_without_approval_is_blocked_and_recorded(self):
        fid = self.validated()
        result = self.tester.retest(fid, {**self.req("same"), "state_changing": True},
                                    "validation-agent")
        self.assertEqual(result["blocked_by"],
                         "state_changing_retest_requires_operator_approval")
        self.assertEqual(self.status(fid), "validated")
        [row] = self.tester.history(fid)
        self.assertTrue(row["state_changing"])
        self.assertFalse(row["approved_state_change"])

    def test_an_approved_state_changing_retest_runs_and_says_so(self):
        fid = self.validated()
        result = self.tester.retest(fid, {**self.req("denied"), "state_changing": True,
                                          "approved_state_change": True}, "validation-agent")
        self.assertEqual(result["outcome"], FIX_VERIFIED)
        [row] = self.tester.history(fid)
        self.assertTrue(row["state_changing"])
        self.assertTrue(row["approved_state_change"])

    def test_an_unresolved_previous_execution_is_never_silently_retried(self):
        fid = self.validated()
        statuses = {"exec-1": "RECONCILIATION_REQUIRED"}
        tester = RegressionTester(self.store, "eng", self.vault, validator=self.validator,
                                  generator=self.generator,
                                  execution_status=statuses.get)
        first = tester.retest(fid, self.req("same"), "validation-agent",
                              execution_ids=["exec-1"])
        self.assertEqual(first["outcome"], STILL_PRESENT)
        second = tester.retest(fid, self.req("denied", tag="retry"), "validation-agent")
        self.assertEqual(second["blocked_by"],
                         "previous_retest_execution_awaiting_reconciliation")
        self.assertIn("exec-1", second["reason"])
        self.assertEqual(self.status(fid), "validated")
        # Once the operator resolves it, the retest may proceed.
        statuses["exec-1"] = "COMPLETED"
        third = tester.retest(fid, self.req("denied", tag="after"), "validation-agent")
        self.assertEqual(third["outcome"], FIX_VERIFIED)

    def test_an_unreadable_execution_ledger_blocks_rather_than_assuming_the_best(self):
        fid = self.validated()

        def explode(_execution_id):
            raise RuntimeError("ledger unavailable")

        tester = RegressionTester(self.store, "eng", self.vault, validator=self.validator,
                                  execution_status=explode)
        tester.retest(fid, self.req("same"), "validation-agent", execution_ids=["exec-9"])
        blocked = tester.retest(fid, self.req("denied", tag="x"), "validation-agent")
        self.assertEqual(blocked["blocked_by"],
                         "previous_retest_execution_awaiting_reconciliation")

    def test_a_retest_without_vault_resolved_evidence_cannot_touch_the_finding(self):
        fid = self.validated()
        blind = RegressionTester(self.store, "eng", None,
                                 validator=FindingValidator(self.store, None))
        with self.assertRaises(ValidationError):
            blind.retest(fid, self.req("denied"), "validation-agent")
        self.assertEqual(self.status(fid), "validated")


class ReproductionPackageTests(RegressionTestBase):
    def _package(self, fid):
        request = self.req("same", tag="pkg")
        self.validator.validate_finding(fid, request, "validation-agent")
        from core.artifacts import ArtifactStore
        artifacts = ArtifactStore(self.store.connection, "eng", vault=self.vault)
        for name, payload in (("owner_request", request["evidence"]["owner_request"]),
                              ("owner_response", request["evidence"]["owner_response"]),
                              ("other_request", request["evidence"]["other_request"]),
                              ("other_response", request["evidence"]["other_response"])):
            artifacts.catalogue_evidence([payload], source="test")
        for artifact in artifacts.by_engagement():
            artifacts.associate_with_finding(artifact["artifact_id"], fid)
        return self.generator.generate(fid, vulnerability_class="object_authorization")

    def test_a_retest_names_the_package_version_it_was_carried_out_from(self):
        fid = self.finding()
        package = self._package(fid)
        result = self.tester.retest(fid, self.req("denied", tag="after"), "validation-agent")
        self.assertEqual(result["outcome"], FIX_VERIFIED)
        [row] = self.tester.history(fid)
        self.assertEqual(row["original_package_id"], package["package_id"])
        self.assertEqual(row["original_package_version"], package["version"])
        self.assertEqual(row["package_integrity"], "verified")

    def test_a_package_record_cannot_be_rewritten_in_place(self):
        # Migration 019 makes a generated package immutable, so "tampered" can only mean the
        # evidence under it changed -- which is what the next test exercises.
        fid = self.finding()
        package = self._package(fid)
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "UPDATE reproduction_packages SET integrity_hash='rewritten' WHERE package_id=?",
                (package["package_id"],))

    def test_a_package_whose_evidence_drifted_blocks_the_retest(self):
        fid = self.finding()
        package = self._package(fid)
        source = package["source_evidence_hashes"][0]
        path = self.store.connection.execute(
            "SELECT local_path FROM evidence WHERE evidence_id=?",
            (source["evidence_id"],)).fetchone()["local_path"]
        # local_path is stored relative to the project root the vault was opened with.
        (self.root / path).write_bytes(b"not the bytes this package was built from")
        self.assertFalse(self.generator.verify(package["package_id"])["usable_for_retest"])
        result = self.tester.retest(fid, self.req("denied", tag="after"), "validation-agent")
        self.assertEqual(result["blocked_by"], "reproduction_package_no_longer_verifies")
        # Blocked proves nothing, so the finding keeps the state it had.
        self.assertEqual(self.status(fid), "validated")
        [row] = self.tester.history(fid)
        self.assertEqual(row["package_integrity"], "failed")
        self.assertIsNone(row["new_validation_record_id"])

    def test_a_finding_with_no_package_is_still_retestable(self):
        fid = self.validated()
        result = self.tester.retest(fid, self.req("denied"), "validation-agent")
        self.assertEqual(result["outcome"], FIX_VERIFIED)
        self.assertEqual(self.tester.history(fid)[0]["package_integrity"], "absent")

    def test_the_original_package_and_its_evidence_are_preserved_across_a_retest(self):
        fid = self.finding()
        package = self._package(fid)
        before = self.generator.verify(package["package_id"])
        self.tester.retest(fid, self.req("same", tag="after"), "validation-agent")
        after = self.generator.verify(package["package_id"])
        self.assertTrue(before["record_intact"])
        self.assertEqual(before, after)
        self.assertEqual(self.generator.get(package["package_id"])["version"], package["version"])
        for artifact in self.generator.get(package["package_id"])["generated_artifact_ids"]:
            self.assertTrue(artifact)


class HistoryTests(RegressionTestBase):
    def test_the_history_names_the_original_record_and_the_new_one(self):
        fid = self.validated()
        result = self.tester.retest(fid, self.req("denied"), "validation-agent")
        [row] = self.tester.history(fid)
        self.assertIsNotNone(row["original_validation_record_id"])
        self.assertEqual(row["new_validation_record_id"], result["record_id"])
        self.assertNotEqual(row["original_validation_record_id"], row["new_validation_record_id"])
        self.assertEqual(row["validator_provenance"]["requested_by"], "validation-agent")
        self.assertEqual(row["validator_provenance"]["validator_id"],
                         self.validator.validator_id)

    def test_the_original_proof_is_never_overwritten(self):
        fid = self.validated()
        from core.validation_engine import ValidationRecordStore
        records = ValidationRecordStore(self.store.connection, "eng")
        original = records.for_finding(fid)[0]
        self.tester.retest(fid, self.req("denied"), "validation-agent")
        self.assertEqual(records.get(original["record_id"]), original)
        self.assertTrue(records.verify(original["record_id"]))
        self.assertEqual(len(records.for_finding(fid)), 2)

    def test_history_is_append_only(self):
        fid = self.validated()
        self.tester.retest(fid, self.req("denied"), "validation-agent")
        [row] = self.tester.history(fid)
        for statement in ("UPDATE regression_tests SET outcome='FIX_VERIFIED' WHERE regression_id=?",
                          "DELETE FROM regression_tests WHERE regression_id=?"):
            with self.assertRaises(sqlite3.IntegrityError):
                self.store.connection.execute(statement, (row["regression_id"],))

    def test_a_history_row_is_tamper_evident(self):
        fid = self.validated()
        self.tester.retest(fid, self.req("denied"), "validation-agent")
        [row] = self.tester.history(fid)
        self.assertTrue(self.tester.verify(row["regression_id"])["valid"])
        # The no-update trigger is the first line; the hash is what survives it being dropped.
        self.store.connection.executescript(
            "DROP TRIGGER regression_tests_no_update;"
            "UPDATE regression_tests SET outcome='STILL_PRESENT' WHERE regression_id='"
            + row["regression_id"] + "';")
        self.assertFalse(self.tester.verify(row["regression_id"])["valid"])

    def test_a_regression_cannot_be_claimed_without_an_earlier_verified_fix(self):
        fid = self.validated()
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "INSERT INTO regression_tests(regression_id,engagement_id,finding_id,sequence,"
                "original_finding_status,outcome,new_validation_record_id,requested_by,"
                "integrity_hash,created_at) VALUES('reg-x','eng',?,1,'validated',"
                "'REGRESSION_DETECTED','rec-x','tester','h','now')", (fid,))

    def test_a_conclusion_cannot_be_recorded_without_a_validation_record(self):
        fid = self.validated()
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "INSERT INTO regression_tests(regression_id,engagement_id,finding_id,sequence,"
                "original_finding_status,outcome,requested_by,integrity_hash,created_at) "
                "VALUES('reg-y','eng',?,1,'validated','FIX_VERIFIED','tester','h','now')", (fid,))

    def test_a_cross_engagement_finding_cannot_enter_the_history(self):
        self.store.create_engagement("other", "OTHER", SCOPE, RULES, status="active")
        fid = self.validated()
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "INSERT INTO regression_tests(regression_id,engagement_id,finding_id,sequence,"
                "original_finding_status,outcome,requested_by,integrity_hash,created_at) "
                "VALUES('reg-z','other',?,1,'validated','BLOCKED','tester','h','now')", (fid,))

    def test_the_summary_separates_a_blocked_retest_from_a_conclusion(self):
        fid = self.validated("f1")
        self.tester.retest(fid, {**self.req("same"), "state_changing": True}, "validation-agent")
        other = self.validated("f2")
        self.tester.retest(other, self.req("denied", tag="b"), "validation-agent")
        summary = self.tester.summary()
        self.assertEqual(summary["by_outcome"], {RETEST_BLOCKED: 1, FIX_VERIFIED: 1})
        self.assertEqual(summary["retests"], 2)
        self.assertEqual([item["finding_id"] for item in summary["blocked_retests"]], [fid])
        self.assertIn("BLOCKED means no retest ran", summary["note"])

    def test_the_report_block_lists_each_findings_retests_in_order(self):
        fid = self.resolved()
        self.tester.retest(fid, self.req("same", tag="again"), "validation-agent")
        report = self.tester.report()
        self.assertEqual([item["sequence"] for item in report["by_finding"][fid]], [1, 2])
        self.assertEqual([item["outcome"] for item in report["by_finding"][fid]],
                         [FIX_VERIFIED, REGRESSION_DETECTED])
        self.assertEqual(report["summary"]["findings_with_regressions"], [fid])
        self.assertTrue(all(item["history_integrity"] for item in report["by_finding"][fid]))

    def test_every_outcome_in_the_vocabulary_is_reachable_or_named(self):
        self.assertEqual(set(RETEST_OUTCOMES),
                         {FIX_VERIFIED, STILL_PRESENT, REGRESSION_DETECTED, RETEST_INCONCLUSIVE,
                          RETEST_BLOCKED})
        fid = self.resolved("f1")
        self.tester.retest(fid, self.req("same", tag="r2"), "validation-agent")
        other = self.validated("f2")
        self.tester.retest(other, self.req("same", tag="s"), "validation-agent")
        third = self.validated("f3")
        self.tester.retest(third, self.req("granted", tag="i"), "validation-agent")
        fourth = self.validated("f4")
        self.tester.retest(fourth, {**self.req("same", tag="b"), "state_changing": True},
                           "validation-agent")
        self.assertEqual(set(self.tester.summary()["by_outcome"]), set(RETEST_OUTCOMES))


class RetestEvidenceTests(RegressionTestBase):
    """What the history row names as the evidence the retest was judged on.

    The column is documented as the executions and the evidence they produced; the first lab
    engagement found it empty for every real retest, because a validation request names its
    evidence in an ``evidence`` role -> reference mapping and nothing here reads a flat
    ``evidence_refs`` key. An empty column makes the row unreviewable: a later reader cannot
    fetch what the outcome rested on.
    """

    def test_a_history_row_names_the_evidence_the_request_was_judged_on(self):
        fid = self.validated()
        request = self.req("denied")
        result = self.tester.retest(fid, request, "validation-agent")
        self.assertEqual(result["outcome"], FIX_VERIFIED)
        refs = result["regression"]["retest_evidence_refs"]
        self.assertEqual(sorted(refs), sorted(set(request["evidence"].values())))
        for ref in refs:
            self.assertTrue(self.vault.verify(ref)["valid"], ref)

    def test_the_evidence_is_part_of_what_the_integrity_hash_covers(self):
        # The row itself cannot be rewritten -- the history table is append-only in SQLite -- so
        # the hash is checked the other way round: swapping the references changes it, which is
        # what makes the column's contents attested rather than decorative.
        fid = self.validated()
        row = self.tester.retest(fid, self.req("denied"), "validation-agent")["regression"]
        self.assertTrue(self.tester.verify(row["regression_id"])["valid"])
        material = {key: row[key] for key in (
            "regression_id", "engagement_id", "finding_id", "sequence",
            "original_finding_status", "original_validation_record_id", "original_package_id",
            "original_package_version", "package_integrity", "scope_status",
            "new_validation_record_id", "outcome", "retest_execution_ids",
            "retest_evidence_refs", "validator_provenance")}
        self.assertEqual(integrity_hash(material), row["integrity_hash"])
        self.assertTrue(material["retest_evidence_refs"])
        self.assertNotEqual(integrity_hash({**material, "retest_evidence_refs": ["ev_rewritten"]}),
                            row["integrity_hash"])
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection:
                self.store.connection.execute(
                    "UPDATE regression_tests SET retest_evidence_refs_json=? WHERE regression_id=?",
                    (json.dumps(["ev_rewritten"]), row["regression_id"]))

    def test_a_flat_evidence_refs_key_is_read_too_and_never_duplicated(self):
        # Both shapes are accepted, in the order the request names them, without repeats.
        shared = "ev_shared"
        self.assertEqual(
            _evidence_refs({"evidence_refs": [shared, "", None],
                            "evidence": {"response": shared, "request": "ev_other"}}),
            [shared, "ev_other"])
        self.assertEqual(_evidence_refs({"evidence": "ev_single"}), ["ev_single"])
        self.assertEqual(_evidence_refs({}), [])


class CoverageIntegrationTests(RegressionTestBase):
    def _cell(self, fid):
        ledger = CoverageLedger(self.store.connection, "eng")
        cell = ledger.declare(VULNERABILITY_CLASS, "endpoint", "GET https://app.local/api/orders",
                              vulnerability_class="object_authorization", identity="alice")
        ledger.record_outcome(cell["item_id"], "SUPPORTED", executed=True, finding_id=fid,
                              reason="original finding")
        return ledger, ledger.get(cell["item_id"])

    def test_a_verified_fix_overturns_the_coverage_conclusion_with_its_record(self):
        fid = self.validated()
        ledger, cell = self._cell(fid)
        self.assertEqual(cell["state"], "SUPPORTED")
        tester = RegressionTester(self.store, "eng", self.vault, validator=self.validator,
                                  coverage_ledger=ledger)
        result = tester.retest(fid, self.req("denied"), "validation-agent")
        after = ledger.get(cell["item_id"])
        self.assertEqual(after["state"], "REFUTED")
        self.assertEqual(after["validation_record_id"], result["record_id"])
        self.assertEqual([event["to_state"] for event in ledger.events(cell["item_id"])],
                         ["NOT_TESTED", "SUPPORTED", "REFUTED"])

    def test_an_inconclusive_retest_changes_no_coverage_answer(self):
        fid = self.validated()
        ledger, cell = self._cell(fid)
        tester = RegressionTester(self.store, "eng", self.vault, validator=self.validator,
                                  coverage_ledger=ledger)
        tester.retest(fid, self.req("granted"), "validation-agent")
        self.assertEqual(ledger.get(cell["item_id"])["state"], "SUPPORTED")

    def test_a_blocked_retest_changes_no_coverage_answer(self):
        fid = self.validated()
        ledger, cell = self._cell(fid)
        tester = RegressionTester(self.store, "eng", self.vault, validator=self.validator,
                                  coverage_ledger=ledger)
        tester.retest(fid, {**self.req("denied"), "state_changing": True}, "validation-agent")
        self.assertEqual(ledger.get(cell["item_id"])["state"], "SUPPORTED")

    def test_a_coverage_conclusion_cannot_be_overturned_without_a_record(self):
        ledger = CoverageLedger(self.store.connection, "eng")
        cell = ledger.declare(VULNERABILITY_CLASS, "endpoint", "GET https://app.local/api/x",
                              vulnerability_class="sqli")
        ledger.record_outcome(cell["item_id"], "SUPPORTED", executed=True)
        ledger.record_outcome(cell["item_id"], "REFUTED", executed=True, supersede=True)
        self.assertEqual(ledger.get(cell["item_id"])["state"], "SUPPORTED")

    def test_a_retest_never_loses_its_result_to_a_coverage_failure(self):
        class Broken:
            def items(self, **_kwargs):
                return [{"item_id": "nope"}]

            def record_outcome(self, *_args, **_kwargs):
                raise RuntimeError("coverage unavailable")

        fid = self.validated()
        audited = []
        tester = RegressionTester(self.store, "eng", self.vault, validator=self.validator,
                                  coverage_ledger=Broken(),
                                  audit=lambda event, details: audited.append(event))
        result = tester.retest(fid, self.req("denied"), "validation-agent")
        self.assertEqual(result["outcome"], FIX_VERIFIED)
        self.assertEqual(self.status(fid), "resolved")
        self.assertIn("regression.coverage_failed", audited)


if __name__ == "__main__":
    unittest.main()
