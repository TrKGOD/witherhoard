"""Artifact management: catalogue, relationships, manifests, integrity and export.

The invariants under test are the ones the layer exists to guarantee:

* the vault stays the only integrity authority and the only place bytes live;
* collection state cannot lie about whether bytes exist;
* an artifact may support several findings, and never one in another engagement;
* a manifest is derived, so regenerating it tracks the database;
* a sanitized derivative never replaces, and always names, its original;
* a logical path built from caller-supplied names cannot escape an export root.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.artifacts import ArtifactStore, model
from core.artifacts.export import ExportError, export_engagement_inventory, export_finding_package
from core.artifacts.manifest import (MANIFEST_VERSION, engagement_manifest, finding_manifest,
                                     verify_manifest)
from core.artifacts.model import ArtifactError
from core.evidence import EvidenceVault
from core.store import StateStore, new_id, utc_now
from scripts.migrate import migrate
from tests.support import make_dir_link


class ArtifactTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "state.sqlite")
        migrate(self.db)
        self.store = StateStore(self.db)
        self.store.create_engagement("eng-a", "AUTH-A", {"assets": []}, {})
        self.store.create_engagement("eng-b", "AUTH-B", {"assets": []}, {})
        self.vault = EvidenceVault(self.store, self.root, max_bytes=65536)
        self.artifacts = ArtifactStore(self.store.connection, "eng-a", vault=self.vault)
        self.other = ArtifactStore(self.store.connection, "eng-b", vault=self.vault)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    # -- helpers ---------------------------------------------------------------------------
    def capture(self, store=None, *, engagement="eng-a", category="http_request",
                artifact_type="http_request", name="01-request.txt", body=b"GET / HTTP/1.1\r\n",
                **kwargs):
        store = store or self.artifacts
        return store.register_capture(
            self.vault, category=category, artifact_type=artifact_type, filename=name,
            content=body, captured_by="active-testing-agent", display_name=name,
            redacted=True, **kwargs)

    def finding(self, finding_id="find-1", *, engagement="eng-a", status="observation",
                proposed_by="vulnerability-agent"):
        self.store.record_finding({
            "finding_id": finding_id, "engagement_id": engagement, "title": "Synthetic finding",
            "status": status, "asset": "https://lab.invalid/report", "description": "synthetic",
            "proposed_by": proposed_by, "evidence_refs": []})
        return finding_id

    def execution(self, *, engagement="eng-a", execution_id=None):
        execution_id = execution_id or new_id("exec")
        now = utc_now()
        self.store.connection.execute(
            "INSERT INTO executions(execution_id,engagement_id,task_id,kind,tool_id,"
            "execution_profile,status,created_at,updated_at) "
            "VALUES(?,?,NULL,'http','broker','active_controlled','COMPLETED',?,?)",
            (execution_id, engagement, now, now))
        self.store.connection.commit()
        return execution_id

    def validation_record(self, finding_id, *, engagement="eng-a", verified=1,
                          disposition="SUPPORTED"):
        record_id = new_id("vrec")
        self.store.connection.execute(
            "INSERT INTO validation_records(record_id,engagement_id,finding_id,vulnerability_class,"
            "oracle,validator_id,validator_version,disposition,explanation,integrity_hash,"
            "created_at,evidence_verified) VALUES(?,?,?,'idor','object_authorization',"
            "'validation-agent','1.0',?,'synthetic','sha256:0',?,?)",
            (record_id, engagement, finding_id, disposition, utc_now(), verified))
        self.store.connection.commit()
        return record_id


class RegistrationTests(ArtifactTestBase):
    def test_registration_reads_digest_from_the_vault_and_stores_none_of_its_own(self):
        artifact = self.capture()
        self.assertEqual(artifact["collection_status"], model.COLLECTED)
        evidence = self.store.connection.execute(
            "SELECT sha256 FROM evidence WHERE evidence_id=?",
            (artifact["evidence_id"],)).fetchone()
        self.assertEqual(artifact["sha256"], evidence["sha256"])
        # The catalogue holds no digest column at all: the join is the only source.
        columns = {row[1] for row in self.store.connection.execute("PRAGMA table_info(artifacts)")}
        self.assertNotIn("sha256", columns)
        self.assertNotIn("local_path", columns)

    def test_one_artifact_per_evidence_row(self):
        artifact = self.capture()
        with self.assertRaises(sqlite3.IntegrityError):
            self.artifacts.register(
                category="http_request", artifact_type="http_request",
                display_name="duplicate.txt", collection_status=model.COLLECTED,
                evidence_id=artifact["evidence_id"])

    def test_collected_status_requires_stored_bytes(self):
        with self.assertRaises(ArtifactError) as caught:
            self.artifacts.register(category="screenshot", artifact_type="screenshot",
                                    display_name="shot.png", collection_status=model.COLLECTED)
        self.assertIn("asserts stored bytes", str(caught.exception))

    def test_proposed_artifact_cannot_name_stored_evidence(self):
        artifact = self.capture()
        with self.assertRaises(ArtifactError) as caught:
            self.artifacts.register(
                category="http_request", artifact_type="http_request",
                display_name="template.txt", collection_status=model.PROPOSED_NOT_EXECUTED,
                evidence_id=artifact["evidence_id"])
        self.assertIn("cannot name vault evidence", str(caught.exception))

    def test_database_refuses_a_contradictory_status_even_without_the_python_check(self):
        """The trigger is the backstop: an out-of-band writer gets the same refusal."""
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "INSERT INTO artifacts(artifact_id,engagement_id,evidence_id,category,"
                "artifact_type,display_name,collection_status,created_at,updated_at) "
                "VALUES('a1','eng-a',NULL,'screenshot','screenshot','s.png','collected',?,?)",
                (utc_now(), utc_now()))

    def test_validated_status_is_not_a_caller_assertion(self):
        with self.assertRaises(ArtifactError) as caught:
            self.artifacts.register(category="supporting", artifact_type="reproduction_notes",
                                    display_name="notes.txt",
                                    collection_status=model.VALIDATED)
        self.assertIn("set by the validation path", str(caught.exception))

    def test_unknown_category_and_status_are_refused(self):
        with self.assertRaises(ArtifactError):
            self.artifacts.register(category="made_up", artifact_type="x", display_name="n.txt",
                                    collection_status=model.MISSING, description="d")
        with self.assertRaises(ArtifactError):
            self.artifacts.register(category="supporting", artifact_type="x", display_name="n.txt",
                                    collection_status="probably_fine", description="d")

    def test_provenance_is_redacted_on_the_way_in(self):
        artifact = self.artifacts.register(
            category="supporting", artifact_type="reproduction_notes", display_name="n.txt",
            collection_status=model.MISSING, description="d",
            provenance={"api_key": "TEST_FIXTURE_VALUE", "tool": "curl"})
        self.assertEqual(artifact["provenance"]["api_key"], "[REDACTED]")
        self.assertEqual(artifact["provenance"]["tool"], "curl")

    def test_display_name_rejects_path_components(self):
        for bad in ("../escape.txt", "a/b.txt", "..", ".hidden"):
            with self.assertRaises(ArtifactError):
                self.artifacts.register(category="supporting", artifact_type="x",
                                        display_name=bad, collection_status=model.MISSING,
                                        description="d")


class AssociationTests(ArtifactTestBase):
    def test_one_artifact_supports_several_findings(self):
        artifact = self.capture()
        self.finding("find-1")
        self.finding("find-2")
        self.artifacts.associate_with_finding(artifact["artifact_id"], "find-1", linked_by="op")
        self.artifacts.associate_with_finding(artifact["artifact_id"], "find-2", linked_by="op",
                                              justification="Same response pair.")
        self.assertEqual({row["finding_id"] for row in
                          self.artifacts.findings_for(artifact["artifact_id"])},
                         {"find-1", "find-2"})
        self.assertEqual(len(self.artifacts.by_finding("find-1")), 1)
        self.assertEqual(len(self.artifacts.by_finding("find-2")), 1)

    def test_relinking_the_same_pair_updates_the_role_rather_than_duplicating(self):
        artifact = self.capture()
        self.finding("find-1")
        self.artifacts.associate_with_finding(artifact["artifact_id"], "find-1", linked_by="op")
        self.artifacts.associate_with_finding(artifact["artifact_id"], "find-1", role="required",
                                              linked_by="op")
        links = self.artifacts.findings_for(artifact["artifact_id"])
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["role"], "required")

    def test_execution_association_and_logical_path(self):
        execution_id = self.execution()
        artifact = self.capture(execution_id=execution_id)
        self.assertEqual(artifact["execution_id"], execution_id)
        self.assertEqual(artifact["logical_path"],
                         "engagements/eng-a/executions/" + execution_id + "/requests/01-request.txt")

    def test_associate_with_execution_after_the_fact(self):
        execution_id = self.execution()
        artifact = self.capture()
        self.artifacts.associate_with_execution(artifact["artifact_id"], execution_id)
        self.assertEqual(self.artifacts.get(artifact["artifact_id"])["execution_id"], execution_id)

    def test_typed_artifact_relationships_both_ways(self):
        request = self.capture(name="01-request.txt")
        response = self.capture(name="02-response.txt", category="http_response",
                                artifact_type="http_response", body=b"HTTP/1.1 200 OK\r\n")
        self.artifacts.relate(response["artifact_id"], request["artifact_id"], "response_to")
        outgoing = self.artifacts.relationships(response["artifact_id"])
        incoming = self.artifacts.relationships(request["artifact_id"])
        self.assertEqual(outgoing["related"],
                         [{"artifact_id": request["artifact_id"], "relationship": "response_to"}])
        self.assertEqual(incoming["referenced_by"],
                         [{"artifact_id": response["artifact_id"], "relationship": "response_to"}])

    def test_an_artifact_cannot_relate_to_itself(self):
        artifact = self.capture()
        with self.assertRaises(ArtifactError):
            self.artifacts.relate(artifact["artifact_id"], artifact["artifact_id"], "same")

    def test_parent_child_and_validation_record_links_are_reported(self):
        parent = self.capture(name="01-request.txt")
        child = self.capture(name="02-response.txt", category="http_response",
                             artifact_type="http_response", body=b"HTTP/1.1 200\r\n",
                             parent_artifact_id=parent["artifact_id"])
        finding_id = self.finding()
        record_id = self.validation_record(finding_id)
        self.artifacts.link_validation_record(child["artifact_id"], record_id)
        self.assertEqual(self.artifacts.relationships(parent["artifact_id"])["child_artifacts"],
                         [child["artifact_id"]])
        self.assertEqual(
            self.artifacts.relationships(child["artifact_id"])["validation_records"],
            [{"record_id": record_id, "role": "evidence"}])


class CrossEngagementIsolationTests(ArtifactTestBase):
    def test_artifact_cannot_be_linked_to_another_engagements_finding(self):
        artifact = self.capture()
        self.finding("find-b", engagement="eng-b")
        with self.assertRaises(ArtifactError) as caught:
            self.artifacts.associate_with_finding(artifact["artifact_id"], "find-b", linked_by="op")
        self.assertIn("different engagement", str(caught.exception))

    def test_database_refuses_the_cross_engagement_link_directly(self):
        artifact = self.capture()
        self.finding("find-b", engagement="eng-b")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "INSERT INTO artifact_findings(artifact_id,finding_id,engagement_id,role,"
                "linked_by,created_at) VALUES(?,?,'eng-a','supporting','op',?)",
                (artifact["artifact_id"], "find-b", utc_now()))

    def test_artifact_cannot_point_at_another_engagements_evidence(self):
        saved = self.vault.capture("eng-b", "http_request", "other.txt", b"x", "op", redacted=True)
        with self.assertRaises(ArtifactError) as caught:
            self.artifacts.register(category="http_request", artifact_type="http_request",
                                    display_name="other.txt",
                                    collection_status=model.COLLECTED,
                                    evidence_id=saved["evidence_id"])
        self.assertIn("different engagement", str(caught.exception))

    def test_artifact_cannot_point_at_another_engagements_execution(self):
        execution_id = self.execution(engagement="eng-b")
        with self.assertRaises(ArtifactError):
            self.artifacts.associate_with_execution(
                self.capture()["artifact_id"], execution_id)

    def test_reads_never_cross_the_engagement_boundary(self):
        mine = self.capture()
        theirs = self.capture(store=self.other, engagement="eng-b", name="b-request.txt")
        self.assertEqual([a["artifact_id"] for a in self.artifacts.by_engagement()],
                         [mine["artifact_id"]])
        self.assertEqual([a["artifact_id"] for a in self.other.by_engagement()],
                         [theirs["artifact_id"]])
        with self.assertRaises(ArtifactError):
            self.artifacts.get(theirs["artifact_id"])

    def test_relationship_across_engagements_is_refused_by_the_database(self):
        mine = self.capture()
        theirs = self.capture(store=self.other, engagement="eng-b", name="b-request.txt")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "INSERT INTO artifact_relationships(artifact_id,related_artifact_id,"
                "engagement_id,relationship,created_at) VALUES(?,?,'eng-a','peer',?)",
                (mine["artifact_id"], theirs["artifact_id"], utc_now()))


class RedactedDerivativeTests(ArtifactTestBase):
    def test_sanitized_copy_keeps_provenance_and_leaves_the_original_intact(self):
        original = self.capture(body=b"Authorization: Bearer secret-token-value\r\n")
        sanitized = self.artifacts.register_capture(
            self.vault, category="http_request", artifact_type="http_request",
            filename="01-request-redacted.txt",
            content=b"Authorization: Bearer [REDACTED]\r\n", captured_by="operator",
            display_name="01-request-redacted.txt", redacted=True,
            collection_status=model.REDACTED_COPY,
            derived_from_artifact_id=original["artifact_id"])
        self.assertEqual(sanitized["derived_from_artifact_id"], original["artifact_id"])
        # The original's bytes and digest are untouched.
        self.assertEqual(self.vault.read(original["evidence_id"]),
                         b"Authorization: Bearer secret-token-value\r\n")
        self.assertTrue(self.artifacts.verify(original["artifact_id"])["valid"])
        self.assertEqual(
            self.artifacts.relationships(original["artifact_id"])["redacted_derivatives"],
            [sanitized["artifact_id"]])

    def test_redacted_copy_without_an_original_is_refused(self):
        with self.assertRaises(ArtifactError) as caught:
            self.capture(collection_status=model.REDACTED_COPY)
        self.assertIn("must name the original", str(caught.exception))

    def test_a_redacted_copy_cannot_derive_from_another_redacted_copy(self):
        original = self.capture()
        first = self.capture(name="r1.txt", collection_status=model.REDACTED_COPY,
                             derived_from_artifact_id=original["artifact_id"])
        with self.assertRaises(ArtifactError):
            self.capture(name="r2.txt", collection_status=model.REDACTED_COPY,
                         derived_from_artifact_id=first["artifact_id"])


class IntegrityTests(ArtifactTestBase):
    def test_verification_detects_tampered_bytes_through_the_vault(self):
        artifact = self.capture()
        self.assertTrue(self.artifacts.verify(artifact["artifact_id"])["valid"])
        (self.root / artifact["local_path"]).write_bytes(b"tampered")
        outcome = self.artifacts.verify(artifact["artifact_id"])
        self.assertFalse(outcome["valid"])
        self.assertEqual(self.artifacts.verify_all()["failed"][0]["artifact_id"],
                         artifact["artifact_id"])

    def test_an_artifact_without_bytes_is_reported_unverifiable_not_invalid(self):
        missing = self.artifacts.register_missing(
            category="screenshot", artifact_type="screenshot", display_name="shot.png",
            description="never captured")
        outcome = self.artifacts.verify(missing["artifact_id"])
        self.assertFalse(outcome["verifiable"])
        self.assertNotIn("valid", outcome)
        self.assertTrue(self.artifacts.verify_all()["all_stored_artifacts_valid"])

    def test_encrypted_artifacts_verify_and_read_through_the_catalogue(self):
        key = bytes(range(32))
        encrypted_vault = EvidenceVault(self.store, self.root, max_bytes=65536,
                                        encryption_key=key)
        catalogue = ArtifactStore(self.store.connection, "eng-a", vault=encrypted_vault)
        artifact = catalogue.register_capture(
            encrypted_vault, category="http_response", artifact_type="http_response",
            filename="enc.txt", content=b"HTTP/1.1 200 OK\r\nsynthetic\r\n",
            captured_by="operator", display_name="enc.txt", redacted=True)
        self.assertEqual(artifact["encryption_algorithm"], "AES-256-GCM")
        self.assertTrue(catalogue.verify(artifact["artifact_id"])["valid"])
        self.assertNotIn(b"synthetic", (self.root / artifact["local_path"]).read_bytes())
        # A catalogue without the key still verifies ciphertext integrity, and cannot export.
        keyless = ArtifactStore(self.store.connection, "eng-a", vault=self.vault)
        self.assertTrue(keyless.verify(artifact["artifact_id"])["valid"])

    def test_validated_state_requires_a_record_that_verified_vault_evidence(self):
        artifact = self.capture()
        finding_id = self.finding()
        unverified = self.validation_record(finding_id, verified=0)
        with self.assertRaises(ArtifactError) as caught:
            self.artifacts.mark_validated(artifact["artifact_id"], unverified)
        self.assertIn("did not verify vault evidence", str(caught.exception))
        verified = self.validation_record(finding_id, verified=1)
        promoted = self.artifacts.mark_validated(artifact["artifact_id"], verified)
        self.assertEqual(promoted["collection_status"], model.VALIDATED)
        self.assertTrue(promoted["collection_status"] in model.SUBSTANTIATING_STATES)


class TransactionTests(ArtifactTestBase):
    def test_a_failed_finding_link_rolls_back_the_artifact_registration(self):
        """register(finding_id=...) is one transaction: a bad link leaves no orphan artifact."""
        before = len(self.artifacts.by_engagement())
        saved = self.vault.capture("eng-a", "http_request", "r.txt", b"GET /\r\n", "op",
                                   redacted=True)
        with self.assertRaises(ArtifactError):
            self.artifacts.register(
                category="http_request", artifact_type="http_request", display_name="r.txt",
                collection_status=model.COLLECTED, evidence_id=saved["evidence_id"],
                finding_id="does-not-exist")
        self.assertEqual(len(self.artifacts.by_engagement()), before)
        # The vault write is deliberately not rolled back; the orphan is catalogued on backfill.
        self.assertEqual(self.artifacts.backfill_from_evidence()["catalogued"], 1)

    def test_mark_validated_rolls_back_when_the_record_is_rejected(self):
        artifact = self.capture()
        finding_id = self.finding()
        record_id = self.validation_record(finding_id, verified=0)
        with self.assertRaises(ArtifactError):
            self.artifacts.mark_validated(artifact["artifact_id"], record_id)
        self.assertEqual(self.artifacts.get(artifact["artifact_id"])["collection_status"],
                         model.COLLECTED)
        self.assertEqual(self.store.connection.execute(
            "SELECT COUNT(*) c FROM artifact_validation_records").fetchone()["c"], 0)


class ManifestTests(ArtifactTestBase):
    def test_engagement_manifest_counts_every_collection_state_separately(self):
        self.capture()
        self.artifacts.register_missing(category="screenshot", artifact_type="screenshot",
                                        display_name="shot.png", description="not captured")
        self.artifacts.register_proposed(category="http_request", artifact_type="http_request",
                                         display_name="draft.txt", description="drafted only")
        manifest = engagement_manifest(self.artifacts)
        self.assertEqual(manifest["manifest_version"], MANIFEST_VERSION)
        self.assertEqual(manifest["collection_status_counts"]["collected"], 1)
        self.assertEqual(manifest["collection_status_counts"]["missing"], 1)
        self.assertEqual(manifest["collection_status_counts"]["proposed_not_executed"], 1)
        self.assertEqual(manifest["logical_root"], "engagements/eng-a")

    def test_manifest_marks_only_substantiating_artifacts(self):
        self.capture()
        self.artifacts.register_proposed(category="http_request", artifact_type="http_request",
                                         display_name="draft.txt", description="drafted only")
        manifest = engagement_manifest(self.artifacts)
        flags = {entry["collection_status"]: entry["substantiating"]
                 for entries in manifest["artifacts_by_category"].values()
                 for entry in entries}
        self.assertTrue(flags["collected"])
        self.assertFalse(flags["proposed_not_executed"])

    def test_manifest_is_regenerated_from_the_database_not_cached(self):
        finding_id = self.finding()
        first = finding_manifest(self.artifacts, finding_id)
        self.assertEqual(first["artifact_count"], 0)
        artifact = self.capture()
        self.artifacts.associate_with_finding(artifact["artifact_id"], finding_id, linked_by="op")
        second = finding_manifest(self.artifacts, finding_id)
        self.assertEqual(second["artifact_count"], 1)
        self.assertEqual(verify_manifest(self.artifacts, second)["consistent"], True)
        # The stale document is detectable, and the database wins.
        stale = verify_manifest(self.artifacts, first)
        self.assertTrue(stale["consistent"])          # it referenced nothing
        self.assertEqual(stale["referenced"], 0)

    def test_verify_manifest_reports_a_tampered_digest_instead_of_repairing_it(self):
        finding_id = self.finding()
        artifact = self.capture()
        self.artifacts.associate_with_finding(artifact["artifact_id"], finding_id, linked_by="op")
        manifest = finding_manifest(self.artifacts, finding_id)
        entry = manifest["artifacts_by_category"]["http_request"][0]
        entry["sha256"] = "0" * 64
        outcome = verify_manifest(self.artifacts, manifest)
        self.assertFalse(outcome["consistent"])
        self.assertEqual(outcome["mismatched_artifacts"][0]["artifact_id"],
                         artifact["artifact_id"])

    def test_verify_manifest_refuses_another_engagements_document(self):
        manifest = engagement_manifest(self.other)
        with self.assertRaises(ArtifactError):
            verify_manifest(self.artifacts, manifest)

    def test_finding_manifest_reports_unmet_contract_requirements(self):
        finding_id = self.finding()
        self.validation_record(finding_id)          # vulnerability_class = idor
        request = self.capture()
        self.artifacts.associate_with_finding(request["artifact_id"], finding_id,
                                              role="required", linked_by="op")
        manifest = finding_manifest(self.artifacts, finding_id)
        gaps = manifest["evidence_gaps"]
        self.assertEqual(gaps["vulnerability_class"], "idor")
        self.assertEqual(gaps["unmet_requirements"], ["http_response", "reproduction_notes"])
        self.assertFalse(gaps["evidence_complete"])

    def test_a_proposed_artifact_never_satisfies_a_requirement(self):
        finding_id = self.finding()
        self.validation_record(finding_id)
        self.artifacts.register_proposed(
            category="http_response", artifact_type="http_response", display_name="draft.txt",
            description="drafted response template", finding_id=finding_id)
        gaps = self.artifacts.missing_for_finding(finding_id)
        self.assertIn("http_response", gaps["unmet_requirements"])
        self.assertEqual(gaps["proposed_not_executed"][0]["artifact_type"], "http_response")

    def test_manifests_never_carry_the_authorization_reference_or_secrets(self):
        finding_id = self.finding()
        artifact = self.artifacts.register_missing(
            category="supporting", artifact_type="reproduction_notes", display_name="n.txt",
            description="Use Authorization: Bearer super-secret-token to reproduce",
            finding_id=finding_id)
        del artifact
        document = json.dumps(finding_manifest(self.artifacts, finding_id))
        self.assertNotIn("super-secret-token", document)
        self.assertNotIn("AUTH-A", document)
        self.assertIn("[REDACTED]", document)

    def test_finding_manifest_shows_validation_history_and_integrity(self):
        finding_id = self.finding()
        record_id = self.validation_record(finding_id)
        artifact = self.capture()
        self.artifacts.associate_with_finding(artifact["artifact_id"], finding_id, linked_by="op")
        manifest = finding_manifest(self.artifacts, finding_id)
        self.assertEqual(manifest["validation_records"][0]["record_id"], record_id)
        self.assertTrue(manifest["validation_records"][0]["evidence_verified"])
        self.assertTrue(manifest["integrity"]["all_stored_artifacts_valid"])

    def test_manifest_without_a_vault_says_integrity_was_not_checked(self):
        catalogue = ArtifactStore(self.store.connection, "eng-a")
        self.capture()
        manifest = engagement_manifest(catalogue)
        self.assertEqual(manifest["integrity"]["checked"], 0)
        self.assertEqual(len(manifest["integrity"]["not_checked"]), 1)
        entry = manifest["artifacts_by_category"]["http_request"][0]
        self.assertIsNone(entry["integrity_verified"])


class ExportTests(ArtifactTestBase):
    def test_export_writes_the_logical_tree_and_the_manifest(self):
        finding_id = self.finding()
        request = self.capture(name="01-request.txt")
        response = self.capture(name="02-response.txt", category="http_response",
                                artifact_type="http_response", body=b"HTTP/1.1 200 OK\r\n")
        for artifact in (request, response):
            self.artifacts.associate_with_finding(artifact["artifact_id"], finding_id,
                                                  linked_by="op")
        destination = self.root / "export"
        manifest = export_finding_package(self.artifacts, finding_id, destination)
        self.assertEqual(
            sorted(manifest["export"]["files_written"]),
            ["findings/find-1/evidence/requests/01-request.txt",
             "findings/find-1/evidence/responses/02-response.txt"])
        written = destination / "findings/find-1/evidence/requests/01-request.txt"
        self.assertEqual(written.read_bytes(), b"GET / HTTP/1.1\r\n")
        self.assertTrue((destination / "manifest.json").is_file())

    def test_export_records_gaps_in_the_manifest_and_writes_no_file_for_them(self):
        finding_id = self.finding()
        self.artifacts.register_missing(category="screenshot", artifact_type="screenshot",
                                        display_name="shot.png", description="not captured",
                                        finding_id=finding_id)
        destination = self.root / "export"
        manifest = export_finding_package(self.artifacts, finding_id, destination)
        self.assertEqual(manifest["export"]["files_written"], [])
        self.assertEqual(manifest["export"]["not_written"][0]["collection_status"], "missing")
        self.assertFalse((destination / "findings").exists())

    def test_export_refuses_an_artifact_that_fails_verification(self):
        finding_id = self.finding()
        artifact = self.capture()
        self.artifacts.associate_with_finding(artifact["artifact_id"], finding_id, linked_by="op")
        (self.root / artifact["local_path"]).write_bytes(b"tampered")
        with self.assertRaises(ExportError) as caught:
            export_finding_package(self.artifacts, finding_id, self.root / "export")
        self.assertIn("failed integrity verification", str(caught.exception))

    def test_export_destination_may_not_be_a_link(self):
        finding_id = self.finding()
        outside = self.root / "outside"
        outside.mkdir()
        link = self.root / "linked-export"
        make_dir_link(link, outside)
        with self.assertRaises(ExportError):
            export_finding_package(self.artifacts, finding_id, link)

    def test_a_planted_link_inside_the_export_root_cannot_redirect_a_write(self):
        finding_id = self.finding()
        artifact = self.capture(name="01-request.txt")
        self.artifacts.associate_with_finding(artifact["artifact_id"], finding_id, linked_by="op")
        destination = self.root / "export"
        outside = self.root / "outside"
        outside.mkdir()
        (destination / "findings/find-1/evidence").mkdir(parents=True)
        make_dir_link(destination / "findings/find-1/evidence/requests", outside)
        with self.assertRaises(ExportError) as caught:
            export_finding_package(self.artifacts, finding_id, destination)
        self.assertIn("escapes the export root", str(caught.exception))
        self.assertEqual(list(outside.iterdir()), [])

    def test_engagement_inventory_export_lists_references_without_copying_bytes(self):
        artifact = self.capture()
        destination = self.root / "inventory"
        result = export_engagement_inventory(self.artifacts, destination)
        self.assertEqual(result["artifact_count"], 1)
        index = json.loads((destination / "index.json").read_text(encoding="utf-8"))
        self.assertEqual(index["artifacts"][0]["sha256"], artifact["sha256"])
        # Only the two documents: no evidence bytes were duplicated into the inventory.
        self.assertEqual(sorted(path.name for path in destination.iterdir()),
                         ["index.json", "manifest.json"])


class LogicalPathTests(unittest.TestCase):
    def test_execution_origin_wins_over_a_finding_link_by_default(self):
        path = model.logical_path("http_request", engagement_id="eng-a",
                                  display_name="r.txt", finding_id="find-1",
                                  execution_id="exec-9")
        self.assertEqual(path, "engagements/eng-a/executions/exec-9/requests/r.txt")

    def test_finding_evidence_placement_is_explicit(self):
        path = model.logical_path("http_request", engagement_id="eng-a", display_name="r.txt",
                                  finding_id="find-1", execution_id="exec-9",
                                  in_finding_evidence=True)
        self.assertEqual(path, "engagements/eng-a/findings/find-1/evidence/requests/r.txt")

    def test_reproduction_artifacts_require_their_finding(self):
        with self.assertRaises(ArtifactError):
            model.logical_path("reproduction_script", engagement_id="eng-a",
                               display_name="reproduce.py")
        self.assertEqual(
            model.logical_path("reproduction_script", engagement_id="eng-a",
                               display_name="reproduce.py", finding_id="find-1",
                               package_id="pkg-1"),
            "engagements/eng-a/findings/find-1/reproduction/pkg-1/scripts/reproduce.py")

    def test_every_category_maps_to_a_folder(self):
        for category in model.CATEGORIES:
            path = model.logical_path(category, engagement_id="eng-a", display_name="x.txt",
                                      finding_id="find-1")
            self.assertTrue(path.startswith("engagements/eng-a/"), category)


class BackfillTests(ArtifactTestBase):
    def test_backfill_catalogues_historical_evidence_without_rewriting_it(self):
        saved = self.vault.capture("eng-a", "http_response", "legacy.txt",
                                   b"HTTP/1.1 200 OK\r\n", "legacy-agent", redacted=True)
        finding_id = self.finding()
        self.store.connection.execute("UPDATE evidence SET finding_id=? WHERE evidence_id=?",
                                      (finding_id, saved["evidence_id"]))
        self.store.connection.commit()
        before = self.store.connection.execute(
            "SELECT sha256,local_path FROM evidence WHERE evidence_id=?",
            (saved["evidence_id"],)).fetchone()
        result = self.artifacts.backfill_from_evidence()
        after = self.store.connection.execute(
            "SELECT sha256,local_path FROM evidence WHERE evidence_id=?",
            (saved["evidence_id"],)).fetchone()
        self.assertEqual(result["catalogued"], 1)
        self.assertEqual((before["sha256"], before["local_path"]),
                         (after["sha256"], after["local_path"]))
        artifact = self.artifacts.by_evidence(saved["evidence_id"])
        self.assertEqual(artifact["category"], "http_response")
        self.assertEqual(artifact["finding_ids"], [finding_id])

    def test_backfill_is_idempotent(self):
        self.vault.capture("eng-a", "http_request", "legacy.txt", b"GET /\r\n", "op",
                           redacted=True)
        self.assertEqual(self.artifacts.backfill_from_evidence()["catalogued"], 1)
        self.assertEqual(self.artifacts.backfill_from_evidence()["catalogued"], 0)

    def test_catalogue_execution_registers_only_that_executions_evidence(self):
        first = self.execution()
        second = self.execution()
        self.vault.capture("eng-a", "http_request", "a.txt", b"GET /a\r\n", "broker",
                           redacted=True, execution_id=first)
        self.vault.capture("eng-a", "http_response", "b.txt", b"HTTP/1.1 200\r\n", "broker",
                           redacted=True, execution_id=first)
        self.vault.capture("eng-a", "http_request", "c.txt", b"GET /c\r\n", "broker",
                           redacted=True, execution_id=second)
        result = self.artifacts.catalogue_execution(first)
        self.assertEqual(result["catalogued"], 2)
        self.assertEqual({a["category"] for a in self.artifacts.by_execution(first)},
                         {"http_request", "http_response"})
        self.assertEqual(self.artifacts.by_execution(second), [])
        # Re-running registers nothing, and never a duplicate.
        self.assertEqual(self.artifacts.catalogue_execution(first)["catalogued"], 0)

    def test_catalogue_evidence_skips_references_from_another_engagement(self):
        mine = self.vault.capture("eng-a", "http_request", "a.txt", b"GET /a\r\n", "broker",
                                  redacted=True)
        theirs = self.vault.capture("eng-b", "http_request", "b.txt", b"GET /b\r\n", "broker",
                                    redacted=True)
        result = self.artifacts.catalogue_evidence([mine["evidence_id"], theirs["evidence_id"]])
        self.assertEqual(result["catalogued"], 1)
        self.assertIsNotNone(self.artifacts.by_evidence(mine["evidence_id"]))
        self.assertIsNone(self.artifacts.by_evidence(theirs["evidence_id"]))

    def test_catalogue_preserves_the_existing_evidence_finding_link(self):
        finding_id = self.finding()
        saved = self.vault.capture("eng-a", "http_response", "r.txt", b"HTTP/1.1 200\r\n",
                                   "broker", redacted=True)
        self.store.connection.execute("UPDATE evidence SET finding_id=? WHERE evidence_id=?",
                                      (finding_id, saved["evidence_id"]))
        self.store.connection.commit()
        self.artifacts.catalogue_evidence([saved["evidence_id"]])
        artifact = self.artifacts.by_evidence(saved["evidence_id"])
        self.assertEqual(artifact["finding_ids"], [finding_id])


if __name__ == "__main__":
    unittest.main()
