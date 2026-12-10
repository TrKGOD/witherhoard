"""Reproduction package generation: sufficiency, provenance, safety and state.

The properties under test are the ones that keep a generated package from being mistaken for
proof, and keep it from becoming a way to send requests outside the broker:

* a package is built only from vault-verified evidence, and refuses to build on tampered bytes;
* insufficient evidence produces an honest, recorded refusal rather than invented steps;
* no credential reaches a generated file; every one becomes a named environment placeholder;
* every executable file refuses to run until invoked with ``--confirm-authorized``;
* ``generated`` cannot become ``executed`` without real ledger executions, and cannot become
  ``independently_validated`` without a record that verified vault evidence and a validator
  who is not the finding's proposer;
* the generator module imports no network transport at all.
"""
from __future__ import annotations

import ast
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.artifacts import ArtifactStore, model as artifact_model
from core.artifacts.export import ExportError
from core.evidence import EvidenceVault
from core.reproduction import (EXECUTED, GENERATED, INDEPENDENTLY_VALIDATED,
                               ReproductionError, ReproductionGenerator, export_package,
                               requirements_for, sufficiency)
from core.reproduction import render
from core.store import StateStore, new_id, utc_now
from scripts.migrate import migrate


class ReproductionTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "state.sqlite")
        migrate(self.db)
        self.store = StateStore(self.db)
        self.store.create_engagement("eng-a", "AUTH-A", {"assets": []}, {})
        self.vault = EvidenceVault(self.store, self.root, max_bytes=262144)
        self.artifacts = ArtifactStore(self.store.connection, "eng-a", vault=self.vault)
        self.events = []
        self.generator = ReproductionGenerator(
            self.store, "eng-a", self.vault, artifacts=self.artifacts,
            audit=lambda event, details: self.events.append((event, details)))

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    # -- fixtures --------------------------------------------------------------------------
    def finding(self, finding_id="find-1", *, proposed_by="vulnerability-agent"):
        self.store.record_finding({
            "finding_id": finding_id, "engagement_id": "eng-a",
            "title": "Broken object-level authorization on /orders",
            "status": "observation", "asset": "https://lab.invalid/orders/7",
            "description": "synthetic", "proposed_by": proposed_by, "evidence_refs": [],
            "preconditions": ["A synthetic order owned by the alice identity"]})
        return finding_id

    def artifact(self, name, artifact_type, category, document, *, finding_id="find-1",
                 role="required"):
        return self.artifacts.register_capture(
            self.vault, category=category, artifact_type=artifact_type, filename=name,
            content=json.dumps(document).encode("utf-8"),
            captured_by="active-testing-agent", display_name=name, redacted=True,
            finding_id=finding_id, finding_role=role)

    def request_artifact(self, name, *, identity, url="https://lab.invalid/orders/7",
                         method="GET", headers=None, finding_id="find-1"):
        return self.artifact(name, "http_request", "http_request", {
            "request_id": name.split("-")[0], "method": method, "url": url,
            "headers": headers if headers is not None else {
                "Authorization": "Bearer [REDACTED]", "Accept": "application/json"},
            "identity": identity, "credential_fingerprint": "sha256:" + identity, "body": None},
            finding_id=finding_id)

    def response_artifact(self, name, *, status=200, body='{"order":7}', finding_id="find-1"):
        return self.artifact(name, "http_response", "http_response", {
            "url": "https://lab.invalid/orders/7", "status": status,
            "headers": {"Content-Type": "application/json"}, "body": body,
            "body_truncated": False}, finding_id=finding_id)

    def notes_artifact(self, finding_id="find-1"):
        return self.artifact("repro-notes.json", "reproduction_notes", "supporting",
                             {"notes": "paired read-only comparison"}, finding_id=finding_id)

    def validation_record(self, finding_id="find-1", *, vclass="object_authorization",
                          validator="validation-agent", verified=1, disposition="SUPPORTED"):
        record_id = new_id("vrec")
        self.store.connection.execute(
            "INSERT INTO validation_records(record_id,engagement_id,finding_id,"
            "vulnerability_class,oracle,validator_id,validator_version,disposition,explanation,"
            "integrity_hash,created_at,evidence_verified) VALUES(?,?,?,?,?,?,'1.0',?,'x',"
            "'sha256:0',?,?)",
            (record_id, "eng-a", finding_id, vclass, vclass, validator, disposition,
             utc_now(), verified))
        self.store.connection.commit()
        return record_id

    def execution(self, *, engagement="eng-a"):
        execution_id = new_id("exec")
        now = utc_now()
        self.store.connection.execute(
            "INSERT INTO executions(execution_id,engagement_id,task_id,kind,tool_id,"
            "execution_profile,status,created_at,updated_at) "
            "VALUES(?,?,NULL,'http','active-http','active_controlled','COMPLETED',?,?)",
            (execution_id, engagement, now, now))
        self.store.connection.commit()
        return execution_id

    def complete_bola_finding(self, finding_id="find-1", **kwargs):
        self.finding(finding_id, **kwargs)
        self.request_artifact("r1-request.json", identity="alice", finding_id=finding_id)
        self.response_artifact("r1-response.json", finding_id=finding_id)
        self.request_artifact("r2-request.json", identity="bob", finding_id=finding_id)
        self.response_artifact("r2-response.json", finding_id=finding_id)
        self.notes_artifact(finding_id)
        self.validation_record(finding_id)
        return finding_id


class RequirementsTests(unittest.TestCase):
    def test_format_follows_the_pipelines_reproduction_shape(self):
        self.assertEqual(requirements_for("object_authorization")["output_format"], "python")
        self.assertEqual(requirements_for("sqli")["output_format"], "python")
        self.assertEqual(requirements_for("reflected_input")["output_format"], "curl")
        self.assertEqual(requirements_for("path_traversal")["output_format"], "curl")
        self.assertEqual(requirements_for("ssrf")["output_format"], "bash")

    def test_not_every_format_is_offered_for_every_class(self):
        formats = {requirements_for(name)["output_format"]
                   for name in ("object_authorization", "reflected_input", "ssrf")}
        self.assertEqual(formats, {"python", "curl", "bash"})
        # JavaScript and PowerShell are in the schema's vocabulary and are never selected,
        # because no renderer produces them.
        self.assertNotIn("javascript", formats)
        self.assertNotIn("powershell", formats)

    def test_an_unknown_class_is_refused_with_a_reason(self):
        needs = requirements_for("quantum_injection")
        self.assertFalse(needs["reproducible"])
        self.assertEqual(needs["output_format"], "none")
        self.assertIn("no pipeline strategy", needs["reason"])

    def test_multi_identity_classes_declare_two_identities(self):
        self.assertEqual(requirements_for("object_authorization")["required_identities"], 2)
        self.assertEqual(requirements_for("function_authorization")["required_identities"], 2)
        self.assertEqual(requirements_for("sqli")["required_identities"], 1)

    def test_ssrf_names_the_operator_run_listener_as_a_precondition(self):
        needs = requirements_for("ssrf")
        self.assertIn("never", needs["operator_infrastructure"])
        self.assertIn("listener", needs["operator_infrastructure"])

    def test_generated_notes_do_not_block_sufficiency_but_a_response_does(self):
        enough = sufficiency("object_authorization", {"http_request", "http_response"})
        self.assertTrue(enough["sufficient"])
        self.assertEqual(enough["missing_artifact_types"], ["reproduction_notes"])
        self.assertEqual(enough["blocking_artifact_types"], [])
        short = sufficiency("object_authorization", {"http_request"})
        self.assertFalse(short["sufficient"])
        self.assertEqual(short["blocking_artifact_types"], ["http_response"])


class GenerationTests(ReproductionTestBase):
    def test_a_valid_package_is_generated_from_verified_evidence(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        self.assertEqual(package["version"], 1)
        self.assertEqual(package["output_format"], "python")
        self.assertEqual(package["reproduction_state"], GENERATED)
        self.assertTrue(package["evidence_sufficient"])
        self.assertEqual(package["missing_evidence"], [])
        self.assertFalse(package["reproduced"])
        self.assertFalse(package["independently_validated"])
        # Every source artifact is named with the digest it had at generation.
        recorded = {item["sha256"] for item in package["source_evidence_hashes"]}
        actual = {artifact["sha256"] for artifact in self.artifacts.by_finding(finding_id)
                  if artifact["collection_status"] == artifact_model.COLLECTED}
        self.assertEqual(recorded, actual)

    def test_generated_files_are_catalogued_as_generated_artifacts(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        generated = [self.artifacts.get(aid) for aid in package["generated_artifact_ids"]]
        self.assertTrue(generated)
        for artifact in generated:
            self.assertEqual(artifact["collection_status"], artifact_model.GENERATED)
            self.assertNotIn(artifact["collection_status"], artifact_model.SUBSTANTIATING_STATES)
            self.assertEqual(artifact["source_tool"], "reproduction-generator")
        names = {artifact["display_name"] for artifact in generated}
        self.assertEqual(names, {"README.md", "reproduction-plan.json", "references.json",
                                 "config.example.json", "reproduce.py", "request-1.txt",
                                 "request-2.txt"})

    def test_generated_artifacts_record_what_they_were_derived_from(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        readme = next(aid for aid in package["generated_artifact_ids"]
                      if self.artifacts.get(aid)["display_name"] == "README.md")
        related = self.artifacts.relationships(readme)["related"]
        self.assertTrue(related)
        self.assertTrue(all(item["relationship"] == "generated_from" for item in related))
        self.assertEqual({item["artifact_id"] for item in related},
                         set(package["source_artifact_ids"]))

    def test_the_class_comes_from_the_validation_record_not_from_the_caller(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id, vulnerability_class="sqli")
        self.assertEqual(package["vulnerability_class"], "object_authorization")

    def test_a_finding_with_no_record_and_no_class_is_refused(self):
        self.finding()
        self.request_artifact("r1-request.json", identity="alice")
        self.response_artifact("r1-response.json")
        with self.assertRaises(ReproductionError) as caught:
            self.generator.generate("find-1")
        self.assertIn("no validation record", str(caught.exception))

    def test_a_class_hint_is_used_only_when_no_record_assigned_one(self):
        self.finding()
        self.request_artifact("r1-request.json", identity="alice")
        self.response_artifact("r1-response.json")
        self.notes_artifact()
        package = self.generator.generate("find-1", vulnerability_class="reflected_input")
        self.assertEqual(package["vulnerability_class"], "reflected_input")
        self.assertEqual(package["output_format"], "curl")

    def test_regeneration_versions_and_supersedes_without_rewriting_the_original(self):
        finding_id = self.complete_bola_finding()
        first = self.generator.generate(finding_id)
        second = self.generator.generate(finding_id)
        self.assertEqual((first["version"], second["version"]), (1, 2))
        reloaded = self.generator.get(first["package_id"])
        self.assertEqual(reloaded["superseded_by"], second["package_id"])
        self.assertEqual(reloaded["integrity_hash"], first["integrity_hash"])
        self.assertEqual(reloaded["generated_artifact_ids"], first["generated_artifact_ids"])
        self.assertEqual(self.generator.current(finding_id)["package_id"], second["package_id"])
        self.assertEqual(len(self.generator.for_finding(finding_id)), 2)

    def test_a_generated_package_record_is_immutable(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "UPDATE reproduction_packages SET plan_json='{}' WHERE package_id=?",
                (package["package_id"],))

    def test_generation_is_audited_as_generated_only(self):
        finding_id = self.complete_bola_finding()
        self.generator.generate(finding_id)
        event, details = next(item for item in self.events
                              if item[0] == "reproduction.package_generated")
        del event
        self.assertEqual(details["state"], GENERATED)
        self.assertIn("Nothing was executed", details["note"])


class InsufficientEvidenceTests(ReproductionTestBase):
    def test_insufficient_evidence_records_the_gap_and_invents_no_steps(self):
        self.finding()
        self.request_artifact("r1-request.json", identity="alice")   # no response at all
        self.validation_record()
        package = self.generator.generate("find-1")
        self.assertFalse(package["evidence_sufficient"])
        self.assertEqual(package["missing_evidence"], ["http_response"])
        steps = package["plan"]["steps"]
        self.assertEqual(len(steps), 1)
        self.assertIn("does not support a reproduction", steps[0])
        self.assertIn("No steps have been inferred", steps[0])
        self.assertEqual(package["plan"]["plan_requests"], [])

    def test_an_insufficient_package_gets_no_script(self):
        self.finding()
        self.request_artifact("r1-request.json", identity="alice")
        self.validation_record()
        package = self.generator.generate("find-1")
        names = {self.artifacts.get(aid)["display_name"]
                 for aid in package["generated_artifact_ids"]}
        self.assertEqual(names, {"README.md", "reproduction-plan.json", "references.json",
                                 "config.example.json"})
        self.assertNotIn("reproduce.py", names)

    def test_the_readme_states_the_missing_evidence(self):
        self.finding()
        self.request_artifact("r1-request.json", identity="alice")
        self.validation_record()
        package = self.generator.generate("find-1")
        readme = next(aid for aid in package["generated_artifact_ids"]
                      if self.artifacts.get(aid)["display_name"] == "README.md")
        text = self.vault.read(self.artifacts.get(readme)["evidence_id"]).decode("utf-8")
        self.assertIn("## Missing evidence", text)
        self.assertIn("http_response", text)
        self.assertIn("Nothing has been inferred", text)
        self.assertIn("| Evidence sufficient | no |", text)

    def test_a_proposed_artifact_does_not_make_the_evidence_sufficient(self):
        self.finding()
        self.request_artifact("r1-request.json", identity="alice")
        self.artifacts.register_proposed(
            category="http_response", artifact_type="http_response",
            display_name="draft-response.txt", description="drafted, never collected",
            finding_id="find-1")
        self.validation_record()
        package = self.generator.generate("find-1")
        self.assertFalse(package["evidence_sufficient"])
        self.assertEqual(package["missing_evidence"], ["http_response"])

    def test_an_unreproducible_class_is_recorded_as_such(self):
        self.finding()
        self.request_artifact("r1-request.json", identity="alice")
        self.response_artifact("r1-response.json")
        self.validation_record(vclass="security_header")
        package = self.generator.generate("find-1")
        self.assertEqual(package["output_format"], "none")
        self.assertFalse(package["evidence_sufficient"])


class TamperedEvidenceTests(ReproductionTestBase):
    def test_generation_refuses_tampered_source_evidence(self):
        finding_id = self.complete_bola_finding()
        artifact = self.artifacts.by_finding(finding_id)[0]
        (self.root / artifact["local_path"]).write_bytes(b'{"tampered":true}')
        with self.assertRaises(ReproductionError) as caught:
            self.generator.generate(finding_id)
        self.assertIn("failed integrity verification", str(caught.exception))
        self.assertEqual(self.generator.for_finding(finding_id), [])

    def test_verify_reports_source_drift_after_generation(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        self.assertTrue(self.generator.verify(package["package_id"])["usable_for_retest"])
        artifact = self.artifacts.get(package["source_artifact_ids"][0])
        (self.root / artifact["local_path"]).write_bytes(b'{"tampered":true}')
        outcome = self.generator.verify(package["package_id"])
        self.assertFalse(outcome["usable_for_retest"])
        self.assertIn(artifact["artifact_id"], outcome["drifted_source_artifacts"])
        self.assertTrue(outcome["record_intact"])

    def test_export_refuses_a_tampered_generated_file(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        generated = self.artifacts.get(package["generated_artifact_ids"][0])
        (self.root / generated["local_path"]).write_bytes(b"tampered")
        with self.assertRaises(ExportError):
            export_package(self.generator, package["package_id"], self.root / "out")


class SecretSafetyTests(ReproductionTestBase):
    def test_no_credential_reaches_a_generated_file(self):
        self.finding()
        self.request_artifact("r1-request.json", identity="alice", headers={
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig",
            "Cookie": "session=super-secret-session-value",
            "X-API-Key": "TEST_FIXTURE_VALUE",
            "Accept": "application/json"})
        self.response_artifact("r1-response.json")
        self.notes_artifact()
        package = self.generator.generate("find-1", vulnerability_class="reflected_input")
        for artifact_id in package["generated_artifact_ids"]:
            artifact = self.artifacts.get(artifact_id)
            text = self.vault.read(artifact["evidence_id"]).decode("utf-8")
            for secret in ("eyJhbGciOiJIUzI1NiJ9", "super-secret-session-value",
                           "sk-live-0123456789abcdefghij"):
                self.assertNotIn(secret, text, artifact["display_name"])

    def test_credential_headers_become_named_environment_placeholders(self):
        self.finding()
        self.request_artifact("r1-request.json", identity="alice", headers={
            "Authorization": "Bearer [REDACTED]", "Cookie": "[REDACTED]",
            "Accept": "application/json"})
        self.response_artifact("r1-response.json")
        self.notes_artifact()
        package = self.generator.generate("find-1", vulnerability_class="reflected_input")
        raw = self.generated_text(package, "request.txt")
        self.assertIn("Authorization: <<WITHERHOARD_AUTHORIZATION>>", raw)
        self.assertIn("Cookie: <<WITHERHOARD_COOKIE>>", raw)
        self.assertIn("Accept: application/json", raw)
        config = json.loads(self.generated_text(package, "config.example.json"))
        self.assertIn("WITHERHOARD_AUTHORIZATION", config["environment_variables"])
        self.assertTrue(all("never commit" in value for value in
                            config["environment_variables"].values()))

    def test_the_curl_script_reads_credentials_from_the_environment(self):
        self.finding()
        self.request_artifact("r1-request.json", identity="alice", headers={
            "Authorization": "Bearer [REDACTED]", "Accept": "application/json"})
        self.response_artifact("r1-response.json")
        self.notes_artifact()
        package = self.generator.generate("find-1", vulnerability_class="reflected_input")
        script = self.generated_text(package, "curl.sh")
        self.assertIn("WITHERHOARD_AUTHORIZATION:?set WITHERHOARD_AUTHORIZATION", script)
        self.assertNotIn("Bearer [REDACTED]", script)

    def generated_text(self, package, display_name):
        for artifact_id in package["generated_artifact_ids"]:
            artifact = self.artifacts.get(artifact_id)
            if artifact["display_name"] == display_name:
                return self.vault.read(artifact["evidence_id"]).decode("utf-8")
        raise AssertionError(display_name + " was not generated; got: " + ", ".join(
            self.artifacts.get(aid)["display_name"]
            for aid in package["generated_artifact_ids"]))


class ExecutionSafetyTests(ReproductionTestBase):
    #: Modules that can move bytes off this machine or start a process. ``urllib.parse`` is
    #: deliberately absent: splitting a recorded URL is not transport.
    FORBIDDEN_IMPORTS = ("socket", "ssl", "subprocess", "asyncio", "selectors", "telnetlib",
                         "ftplib", "smtplib", "requests", "httpx", "aiohttp", "urllib3",
                         "http.client", "urllib.request", "urllib.error", "xmlrpc.client")

    def test_the_generator_module_imports_no_network_transport(self):
        """A generated PoC must not be sendable from the generator. Proven structurally."""
        for module in ("core/reproduction/generator.py", "core/reproduction/render.py",
                       "core/reproduction/requirements.py", "core/reproduction/__init__.py"):
            imported = set()
            for node in ast.walk(ast.parse(Path(module).read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    imported.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module)
                    imported.update(node.module + "." + alias.name for alias in node.names)
            for name in sorted(imported):
                for forbidden in self.FORBIDDEN_IMPORTS:
                    self.assertFalse(name == forbidden or name.startswith(forbidden + "."),
                                     module + " imports " + name)

    def test_every_generated_script_refuses_to_run_without_explicit_confirmation(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        script = SecretSafetyTests.generated_text(self, package, "reproduce.py")
        self.assertIn("--confirm-authorized", script)
        self.assertIn("Refusing to send", script)
        # The generated Python is syntactically valid and its guard is in main(), not optional.
        tree = ast.parse(script)
        main = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "main")
        self.assertIsInstance(main.body[0], ast.If)

    def test_a_state_changing_reproduction_is_rendered_refused_not_armed(self):
        self.finding()
        self.request_artifact("r1-request.json", identity="alice", method="POST")
        self.response_artifact("r1-response.json")
        self.notes_artifact()
        package = self.generator.generate("find-1", vulnerability_class="reflected_input")
        script = SecretSafetyTests.generated_text(self, package, "curl.sh")
        self.assertIn("state-changing request", script)
        self.assertIn("operator approval", script)
        self.assertIn("exit 3", script)
        self.assertFalse(package["plan"]["read_only"])
        self.assertTrue(any("operator approval" in item
                            for item in package["plan"]["limitations"]))

    def test_the_plan_states_the_prohibited_activity_set(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        plan = json.loads(SecretSafetyTests.generated_text(self, package,
                                                           "reproduction-plan.json"))
        self.assertFalse(plan["safety"]["auto_execution"])
        self.assertTrue(plan["safety"]["state_changing_requires_operator_approval"])
        for prohibited in ("denial of service", "persistence", "stealth or evasion",
                           "bulk data extraction", "destructive operations",
                           "credential guessing", "unapproved state changes"):
            self.assertIn(prohibited, plan["safety"]["prohibited"])

    def test_the_bash_reproduction_never_starts_its_own_listener(self):
        self.finding()
        self.request_artifact("r1-request.json", identity="alice",
                              url="https://lab.invalid/fetch?url=https%3A%2F%2Fcb.invalid")
        self.response_artifact("r1-response.json")
        self.notes_artifact()
        package = self.generator.generate("find-1", vulnerability_class="ssrf")
        script = SecretSafetyTests.generated_text(self, package, "reproduce.sh")
        self.assertIn("neither starts nor hosts one", script)
        self.assertIn("WITHERHOARD_CALLBACK_URL", script)
        self.assertIn("does NOT", script)        # absence of a callback does not refute
        for forbidden in ("nc -l", "python -m http.server", "ngrok", "socat"):
            self.assertNotIn(forbidden, script)

    def test_the_python_reproduction_prints_no_verdict(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        script = SecretSafetyTests.generated_text(self, package, "reproduce.py")
        self.assertIn("It does not decide whether the difference confirms the finding", script)
        self.assertIn("This output is an observation, not a validated finding.", script)
        for verdict in ("VULNERABLE", "CONFIRMED", "EXPLOIT SUCCESSFUL"):
            self.assertNotIn(verdict, script)

    def test_the_paired_reproduction_lists_its_steps_in_a_stable_order(self):
        """Two artifacts captured in the same second must not reorder between generations."""
        finding_id = self.complete_bola_finding()
        first = self.generator.generate(finding_id)
        second = self.generator.generate(finding_id)
        labels = [step["label"] for step in first["plan"]["plan_requests"]]
        self.assertEqual(labels, ["r1", "r2"])
        self.assertEqual(labels, [step["label"] for step in second["plan"]["plan_requests"]])


class StateTransitionTests(ReproductionTestBase):
    def test_marking_executed_requires_real_executions_of_this_engagement(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        with self.assertRaises(ReproductionError):
            self.generator.mark_executed(package["package_id"], [])
        with self.assertRaises(ReproductionError) as caught:
            self.generator.mark_executed(package["package_id"], ["exec_does_not_exist"])
        self.assertIn("Unknown execution", str(caught.exception))
        self.assertEqual(self.generator.get(package["package_id"])["reproduction_state"],
                         GENERATED)
        execution_id = self.execution()
        updated = self.generator.mark_executed(package["package_id"], [execution_id])
        self.assertEqual(updated["reproduction_state"], EXECUTED)
        self.assertEqual(updated["execution_ids"], [execution_id])
        self.assertTrue(updated["reproduced"])
        self.assertFalse(updated["independently_validated"])

    def test_an_execution_from_another_engagement_cannot_mark_a_package_executed(self):
        self.store.create_engagement("eng-b", "AUTH-B", {"assets": []}, {})
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        foreign = self.execution(engagement="eng-b")
        with self.assertRaises(ReproductionError):
            self.generator.mark_executed(package["package_id"], [foreign])

    def test_a_generated_package_cannot_jump_straight_to_independently_validated(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        record_id = self.validation_record(finding_id)
        with self.assertRaises(ReproductionError) as caught:
            self.generator.mark_independently_validated(package["package_id"], record_id)
        self.assertIn("never executed", str(caught.exception))

    def test_independent_validation_needs_verified_evidence_and_another_validator(self):
        finding_id = self.complete_bola_finding(proposed_by="vulnerability-agent")
        package = self.generator.generate(finding_id)
        self.generator.mark_executed(package["package_id"], [self.execution()])

        unverified = self.validation_record(finding_id, verified=0)
        with self.assertRaises(ReproductionError) as caught:
            self.generator.mark_independently_validated(package["package_id"], unverified)
        self.assertIn("did not verify vault evidence", str(caught.exception))

        self_validated = self.validation_record(finding_id, validator="vulnerability-agent")
        with self.assertRaises(ReproductionError) as caught:
            self.generator.mark_independently_validated(package["package_id"], self_validated)
        self.assertIn("cannot be the independent validator", str(caught.exception))

        good = self.validation_record(finding_id, validator="validation-agent")
        updated = self.generator.mark_independently_validated(package["package_id"], good)
        self.assertEqual(updated["reproduction_state"], INDEPENDENTLY_VALIDATED)
        self.assertEqual(updated["validation_record_id"], good)
        self.assertTrue(updated["independently_validated"])

    def test_a_record_for_another_finding_cannot_validate_this_package(self):
        finding_id = self.complete_bola_finding()
        other = self.complete_bola_finding("find-2")
        package = self.generator.generate(finding_id)
        self.generator.mark_executed(package["package_id"], [self.execution()])
        foreign = self.validation_record(other)
        with self.assertRaises(ReproductionError) as caught:
            self.generator.mark_independently_validated(package["package_id"], foreign)
        self.assertIn("different finding", str(caught.exception))

    def test_an_independently_validated_package_cannot_go_back_to_executed(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        self.generator.mark_executed(package["package_id"], [self.execution()])
        self.generator.mark_independently_validated(
            package["package_id"], self.validation_record(finding_id))
        with self.assertRaises(ReproductionError):
            self.generator.mark_executed(package["package_id"], [self.execution()])

    def test_the_database_refuses_a_validated_state_without_a_record(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "UPDATE reproduction_packages SET reproduction_state=? WHERE package_id=?",
                (INDEPENDENTLY_VALIDATED, package["package_id"]))

    def test_the_readme_state_sentence_tracks_the_recorded_state(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        readme = SecretSafetyTests.generated_text(self, package, "README.md")
        self.assertIn("**Generated, not executed.**", readme)
        self.assertIn("not evidence that the vulnerability was reproduced", readme)
        # The exported manifest is what reports the later state, since the files are immutable.
        self.generator.mark_executed(package["package_id"], [self.execution()])
        manifest = export_package(self.generator, package["package_id"], self.root / "out")
        self.assertEqual(manifest["reproduction_state"], EXECUTED)
        self.assertIn("is not evidence of reproduction", " ".join(manifest["notes"]))


class ExportTests(ReproductionTestBase):
    def test_export_writes_the_documented_package_structure(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        destination = self.root / "reproduction"
        manifest = export_package(self.generator, package["package_id"], destination)
        self.assertEqual(sorted(manifest["files"]), [
            "README.md", "config/config.example.json", "evidence/references.json",
            "reproduction-plan.json", "requests/request-1.txt", "requests/request-2.txt",
            "scripts/reproduce.py"])
        self.assertTrue((destination / "manifest.json").is_file())
        self.assertTrue((destination / "scripts/reproduce.py").is_file())

    def test_the_exported_manifest_carries_source_digests_and_verification(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        manifest = export_package(self.generator, package["package_id"], self.root / "out")
        self.assertEqual(manifest["integrity_hash"], package["integrity_hash"])
        self.assertTrue(manifest["verification"]["usable_for_retest"])
        self.assertTrue(all(item["sha256"] for item in manifest["source_evidence_hashes"]))

    def test_the_export_carries_no_second_copy_of_the_source_evidence(self):
        finding_id = self.complete_bola_finding()
        package = self.generator.generate(finding_id)
        destination = self.root / "out"
        export_package(self.generator, package["package_id"], destination)
        bodies = b"".join(path.read_bytes() for path in destination.rglob("*")
                          if path.is_file())
        # The source response body is referenced by digest, never copied into the package.
        self.assertNotIn(b'"order":7', bodies)
        self.assertIn(b"references.json", b"".join(
            path.name.encode() for path in destination.rglob("*")))


class RenderUnitTests(unittest.TestCase):
    def test_sanitize_headers_splits_literals_from_placeholders(self):
        literal, placeholders = render.sanitize_headers({
            "Accept": "application/json", "Authorization": "Bearer [REDACTED]",
            "X-Api-Key": "live-key-value", "User-Agent": "scanner/1.0"})
        self.assertEqual(literal, {"Accept": "application/json", "User-Agent": "scanner/1.0"})
        self.assertEqual(placeholders, {"Authorization": "WITHERHOARD_AUTHORIZATION",
                                        "X-Api-Key": "WITHERHOARD_API_KEY"})

    def test_a_raw_request_keeps_the_target_and_hides_the_credential(self):
        raw = render.render_raw_request({
            "method": "GET", "url": "https://lab.invalid/orders/7?include=items",
            "headers": {"Authorization": "Bearer [REDACTED]"}})
        self.assertIn("GET /orders/7?include=items HTTP/1.1", raw)
        self.assertIn("Host: lab.invalid", raw)
        self.assertIn("Authorization: <<WITHERHOARD_AUTHORIZATION>>", raw)


if __name__ == "__main__":
    unittest.main()
