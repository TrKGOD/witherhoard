"""One synthetic engagement through the whole chain, ending in reports.

The subsystems are tested on their own elsewhere. This asserts that they compose: that a
single engagement can carry a finding from a graph fact through a hypothesis, an execution, an
independent validation, an artifact catalogue, a reproduction package and a retest, and that
the reports then say what actually happened -- including the parts that did not happen.

Four claims a report must not get wrong, each with a test here:

* a generated reproduction package is reported as generated, never as proof of reproduction;
* a coverage gap stays visible in the report, and an untested class is named as untested;
* a regression after a verified fix reaches the executive summary, not just the ledger;
* no credential, cookie or token reaches any rendered report, in any format.

No network is touched: every artifact is a synthetic document written into the vault.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from core.artifacts import ArtifactStore
from core.benchmark.synthetic import bola_request
from core.coverage import CoverageIntelligence, CoverageLedger
from core.coverage.model import ATTACK_SURFACE, VULNERABILITY_CLASS
from core.evidence import EvidenceVault
from core.graph import AttackGraph, GraphIngestor
from core.regression import FIX_VERIFIED, REGRESSION_DETECTED, RegressionTester
from core.reporting import FORMATS, ReportingEngine
from core.reproduction import EXECUTED, GENERATED, INDEPENDENTLY_VALIDATED, ReproductionGenerator
from core.store import StateStore, new_id, utc_now
from core.validation_engine import FindingValidator
from scripts.migrate import migrate

ORIGIN = "https://app.local:443"
ENDPOINT_KEY = "GET https://app.local:443/api/orders/{id}"
ASSET = "https://app.local/api/orders/7"
SCOPE = {"allowed_domains": ["app.local"], "allowed_http_ports": [443, 80],
         "allowed_applications": [], "allowed_ips": [], "allowed_cidrs": [],
         "excluded_assets": []}
RULES = {"execution_enabled": True, "authorization_verified": True}

#: Values that must never appear in a report, whatever the format. Each is deliberately
#: written into the engagement -- into a request header, a finding precondition, a gap
#: description and a cookie -- so the assertions fail if a report starts echoing raw evidence.
#: Every one is written beside the name of what it is (Authorization, sessionid, api_key,
#: password), because a labelled secret is what redaction can detect; an unlabelled string in
#: operator free text is not, and this framework does not claim otherwise (the limitation is
#: recorded in docs/ARTIFACT_MANAGEMENT.md).
SECRETS = ("eyJhbGciOiJIUzI1NiJ9.c2VjcmV0", "abc123deadbeef", "wh-api-key-9f2c1d", "hunter2")


class EngagementFixture(unittest.TestCase):
    """A synthetic engagement, built once per test, carried through every stage."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "state.sqlite3")
        migrate(self.db)
        self.store = StateStore(self.db)
        self.store.create_engagement("eng", "E2E-LAB", SCOPE, RULES, status="active")
        self.vault = EvidenceVault(self.store, self.root, max_bytes=262144)
        self.artifacts = ArtifactStore(self.store.connection, "eng", vault=self.vault)
        self.graph = AttackGraph(self.store.connection, "eng")
        self.ingest = GraphIngestor(self.graph)
        self.ledger = CoverageLedger(self.store.connection, "eng", graph=self.graph)
        self.intelligence = CoverageIntelligence(self.ledger, graph=self.graph)
        self.validator = FindingValidator(self.store, self.vault)
        self.generator = ReproductionGenerator(self.store, "eng", self.vault,
                                               artifacts=self.artifacts)
        self.tester = RegressionTester(self.store, "eng", self.vault, validator=self.validator,
                                       generator=self.generator, coverage_ledger=self.ledger)
        self.reports = ReportingEngine(self.store, self.root)

    def tearDown(self):
        self.store.close()
        try:
            self.tmp.cleanup()
        except (PermissionError, OSError):
            pass

    # -- stage 1: the operator declares the control plane, discovery observes the surface --
    def declare_and_discover(self) -> str:
        self.ingest.register_role("member", permissions=["read:own"], privilege_level=1)
        self.ingest.register_role("admin", permissions=["read:all"], privilege_level=10)
        self.ingest.register_identity("alice", tenant="acme")
        self.ingest.register_identity("bob", tenant="globex")
        self.ingest.grant_role("alice", "member")
        self.ingest.grant_role("bob", "member")
        endpoint = self.ingest.register_endpoint("GET", ORIGIN, "/api/orders/{id}")
        self.parameter(endpoint, "id", location="path")
        self.parameter(endpoint, "format", location="query")
        obj = self.graph.upsert_node("object", "order-7", trust="control_plane")
        self.graph.upsert_edge(endpoint, "REFERENCES", obj, trust="observed")
        self.ingest.declare_object_owner("order-7", "bob")
        self.ingest.observe_access("alice", endpoint)
        # A second endpoint nothing will ever test: the gap the reports have to keep showing.
        self.ingest.register_endpoint("GET", ORIGIN, "/api/invoices")
        self.ledger.declare_surface()
        return endpoint

    def parameter(self, endpoint_node_id, name, *, location="query"):
        """An observed input of an endpoint, as discovery records one."""
        endpoint_key = self.graph.get_node_by_id(endpoint_node_id)["key"]
        node = self.graph.upsert_node("parameter", endpoint_key + "?" + name, label=name,
                                      attributes={"location": location}, trust="observed")
        self.graph.upsert_edge(endpoint_node_id, "ACCEPTS", node, trust="observed")
        return endpoint_key + "?" + name

    # -- stage 2: a test is planned, runs, and its outcome is recorded --------------------
    def execute(self, *, status="COMPLETED") -> str:
        execution_id = new_id("exec")
        now = utc_now()
        self.store.connection.execute(
            "INSERT INTO executions(execution_id,engagement_id,task_id,kind,tool_id,"
            "execution_profile,status,created_at,updated_at) "
            "VALUES(?,?,NULL,'http','active-http','active_controlled',?,?,?)",
            (execution_id, "eng", status, now, now))
        self.store.connection.commit()
        return execution_id

    def cell(self, vulnerability_class, *, identity=None, endpoint_key=ENDPOINT_KEY):
        return self.ledger.declare(VULNERABILITY_CLASS, "endpoint", endpoint_key,
                                   vulnerability_class=vulnerability_class,
                                   identity=identity, importance=0.6)["item_id"]

    def cover(self):
        """Plan one object-authorization test; block one SSRF test for want of an operator."""
        item_id = self.cell("object_authorization", identity="alice")
        self.ledger.plan(item_id, hypothesis_id=None, reason="selected by the planner")
        self.ledger.block(self.cell("ssrf"),
                          "needs an operator-run out-of-band callback listener",
                          needs_operator=False)
        return item_id

    # -- stage 3: the finding, independently validated from vault evidence ----------------
    def propose_finding(self, finding_id="find-1") -> str:
        evidence = self.vault.capture(
            "eng", "http_exchange", finding_id + "-exchange.txt",
            ("GET /api/orders/7" + '\\n' + "Authorization: Bearer " + SECRETS[0]
             + '\\n' + "Cookie: sessionid=" + SECRETS[1]).encode("utf-8"), "recon-agent", redacted=True)
        self.store.record_finding({
            "finding_id": finding_id, "engagement_id": "eng",
            "title": "Broken object-level authorization on /api/orders/{id}",
            "status": "validation_pending", "asset": ASSET, "method": "GET", "parameter": "id",
            "severity": "high", "description": "alice reads an order owned by bob",
            "impact": "Any authenticated tenant can read another tenant's order",
            "preconditions": ["A synthetic order owned by bob",
                              "Reproduce with Authorization: Bearer " + SECRETS[0],
                              "api_key=" + SECRETS[2] + " identifies the test client"],
            "proposed_by": "vulnerability-agent", "evidence_refs": [evidence["evidence_id"]]})
        return finding_id

    def validate(self, finding_id="find-1", *, other="same") -> dict:
        return self.validator.validate_finding(
            finding_id, bola_request(self.vault, "eng", finding_id + other, other=other),
            "validation-agent")

    # -- stage 4: the artifact catalogue, including a declared gap -----------------------
    def catalogue(self, finding_id="find-1", execution_id=None):
        self.artifacts.backfill_from_evidence(captured_by="artifact-backfill")
        for name, identity in (("owner-request.json", "bob"), ("other-request.json", "alice")):
            self.artifacts.register_capture(
                self.vault, category="http_request", artifact_type="http_request",
                filename=name, display_name=name,
                content=json.dumps({
                    "request_id": name, "method": "GET", "url": ASSET,
                    "headers": {"Authorization": "Bearer [REDACTED]",
                                "X-Api-Key": "[REDACTED]"},
                    "identity": identity, "credential_fingerprint": "sha256:" + identity,
                    "body": None}).encode("utf-8"),
                captured_by="active-testing-agent", redacted=True, finding_id=finding_id,
                finding_role="required")
        for name in ("owner-response.json", "other-response.json"):
            self.artifacts.register_capture(
                self.vault, category="http_response", artifact_type="http_response",
                filename=name, display_name=name,
                content=json.dumps({
                    "url": ASSET, "status": 200, "headers": {"set-cookie": "[REDACTED]"},
                    "cookie_security_flags": [["httponly"]], "body": '{"order": 7}',
                    "body_truncated": False}).encode("utf-8"),
                captured_by="active-testing-agent", redacted=True, finding_id=finding_id,
                finding_role="required")
        self.artifacts.register_capture(
            self.vault, category="supporting", artifact_type="reproduction_notes",
            filename="notes.json", display_name="notes.json",
            content=json.dumps({"notes": "paired read-only comparison"}).encode("utf-8"),
            captured_by="validation-agent", redacted=True, finding_id=finding_id,
            finding_role="supporting")
        # A booked gap whose description carries a credential: it must be redacted on the way
        # into a manifest, not on the way out of a report.
        self.artifacts.register_missing(
            category="supporting", artifact_type="screenshot",
            display_name="admin-panel.png", finding_id=finding_id,
            description="Operator must capture this while signed in with password="
                        + SECRETS[3],
            requested_by="validation-agent")
        if execution_id:
            for artifact in self.artifacts.by_finding(finding_id):
                if artifact["collection_status"] != "missing":
                    self.artifacts.associate_with_execution(artifact["artifact_id"],
                                                            execution_id)

    # -- the whole chain ------------------------------------------------------------------
    def run_engagement(self, *, retest=True, regression=False) -> dict:
        endpoint = self.declare_and_discover()
        item_id = self.cover()
        execution_id = self.execute()
        self.ledger.start(item_id, execution_id=execution_id)
        finding_id = self.propose_finding()
        record = self.validate()
        self.ledger.record_outcome(
            item_id, "SUPPORTED", executed=True, execution_id=execution_id,
            finding_id=finding_id, validation_record_id=record["record_id"])
        self.catalogue(finding_id, execution_id)
        package = self.generator.generate(finding_id)
        outcomes = {}
        if retest:
            outcomes["fix"] = self.tester.retest(
                finding_id, bola_request(self.vault, "eng", "fix", other="denied"),
                "validation-agent", execution_ids=[self.execute()])
        if regression:
            outcomes["regression"] = self.tester.retest(
                finding_id, bola_request(self.vault, "eng", "again", other="same"),
                "validation-agent", execution_ids=[self.execute()])
        return {"endpoint": endpoint, "finding_id": finding_id, "record": record,
                "package": package, "execution_id": execution_id, "outcomes": outcomes}


class ChainTests(EngagementFixture):
    def test_the_whole_chain_runs_and_each_stage_leaves_its_record(self):
        state = self.run_engagement(retest=True, regression=True)
        finding_id = state["finding_id"]
        self.assertEqual(state["record"]["disposition"], "SUPPORTED")
        self.assertEqual(state["outcomes"]["fix"]["outcome"], FIX_VERIFIED)
        self.assertEqual(state["outcomes"]["regression"]["outcome"], REGRESSION_DETECTED)
        self.assertEqual(state["package"]["reproduction_state"], GENERATED)
        self.assertTrue(self.artifacts.by_finding(finding_id))
        self.assertEqual([row["outcome"] for row in self.tester.history(finding_id)],
                         [FIX_VERIFIED, REGRESSION_DETECTED])

    def test_the_technical_report_carries_every_section_the_protocol_requires(self):
        self.run_engagement(retest=True, regression=True)
        report = self.reports.build("technical", "eng")
        for key in ("artifact_inventory", "evidence_completeness", "reproduction_packages",
                    "validation_history", "granular_coverage", "regression_history",
                    "confirmed_findings", "unvalidated", "execution_summary", "limitations"):
            self.assertIn(key, report, key)
        self.assertTrue(report["artifact_inventory"]["artifact_count"])
        self.assertTrue(report["granular_coverage"]["by_endpoint"])
        self.assertTrue(report["validation_history"]["records_total"])
        self.assertTrue(report["regression_history"]["summary"]["retests"])

    def test_every_format_renders_for_every_report_type(self):
        self.run_engagement(retest=True, regression=True)
        for report_type in self.reports.report_types():
            for fmt in FORMATS:
                rendered = self.reports.generate(report_type, "eng", fmt)
                self.assertTrue(rendered.strip(), (report_type, fmt))

    def test_an_engagement_that_did_nothing_still_reports(self):
        # Every section must survive an empty engagement: a report that raises on a quiet
        # engagement is a report nobody can rely on at the start of one.
        for report_type in self.reports.report_types():
            structured = self.reports.build(report_type, "eng")
            self.assertEqual(structured["engagement"]["engagement_id"], "eng")
            self.assertTrue(self.reports.render(structured, "markdown").strip())


class EvidenceIntegrityTests(EngagementFixture):
    def test_the_report_shows_the_integrity_of_every_catalogued_artifact(self):
        self.run_engagement()
        inventory = self.reports.build("technical", "eng")["artifact_inventory"]
        self.assertTrue(inventory["integrity"]["checked"])
        self.assertEqual(inventory["integrity"]["failed"], [])

    def test_tampered_evidence_fails_integrity_and_drops_the_finding_from_confirmed(self):
        state = self.run_engagement(retest=False)
        row = self.store.connection.execute(
            "SELECT local_path FROM evidence WHERE engagement_id='eng' "
            "AND encryption_algorithm='none' AND evidence_type='http_exchange' "
            "LIMIT 1").fetchone()
        (self.root / row["local_path"]).write_bytes(b"rewritten after the fact")
        report = self.reports.build("technical", "eng")
        self.assertEqual(report["confirmed_findings"], [])
        self.assertEqual([item["finding_id"] for item in report["excluded_findings"]],
                         [state["finding_id"]])
        inventory = report["artifact_inventory"]
        self.assertTrue(inventory["integrity"]["failed"])
        self.assertIn("INTEGRITY FAILED", self.reports.generate("technical", "eng", "markdown"))

    def test_evidence_gaps_are_reported_as_gaps(self):
        state = self.run_engagement(retest=False)
        completeness = self.reports.build("technical", "eng")["evidence_completeness"]
        detail = completeness["by_finding"][state["finding_id"]]
        self.assertEqual([item["display_name"] for item in detail["recorded_missing"]],
                         ["admin-panel.png"])
        self.assertFalse(detail["evidence_complete"])
        self.assertIn(state["finding_id"], completeness["incomplete"])
        self.assertIn("Evidence completeness",
                      self.reports.generate("technical", "eng", "markdown"))


class ReproductionStatusTests(EngagementFixture):
    def test_a_generated_package_is_never_presented_as_proof(self):
        self.run_engagement(retest=False)
        report = self.reports.build("technical", "eng")
        packages = report["reproduction_packages"]
        self.assertEqual(packages["by_state"], {GENERATED: 1})
        [package] = next(iter(packages["by_finding"].values()))
        self.assertEqual(package["reproduction_state"], GENERATED)
        self.assertIsNone(package["validation_record_id"])
        self.assertEqual(package["execution_ids"], [])
        markdown = self.reports.generate("technical", "eng", "markdown")
        self.assertIn("GENERATED ONLY — not run, not proof of reproduction", markdown)
        self.assertTrue(any("generated but never executed" in limitation
                            for limitation in report["limitations"]))

    def test_execution_and_independent_validation_change_the_reported_status(self):
        state = self.run_engagement(retest=False)
        package_id = state["package"]["package_id"]
        self.generator.mark_executed(package_id, [self.execute()])
        self.assertEqual(self.reports.build("technical", "eng")["reproduction_packages"]
                         ["by_state"], {EXECUTED: 1})
        self.generator.mark_independently_validated(package_id, state["record"]["record_id"])
        report = self.reports.build("technical", "eng")
        self.assertEqual(report["reproduction_packages"]["by_state"],
                         {INDEPENDENTLY_VALIDATED: 1})
        [package] = next(iter(report["reproduction_packages"]["by_finding"].values()))
        self.assertEqual(package["validation_record_id"], state["record"]["record_id"])
        self.assertIn("independently validated",
                      self.reports.generate("technical", "eng", "markdown"))

    def test_a_package_whose_source_evidence_drifted_is_reported_as_unusable(self):
        state = self.run_engagement(retest=False)
        # Rewrite the bytes of an artifact the package was actually derived from.
        [item] = state["package"]["source_evidence_hashes"][:1]
        source = self.store.connection.execute(
            "SELECT local_path FROM evidence WHERE evidence_id=?",
            (item["evidence_id"],)).fetchone()
        (self.root / source["local_path"]).write_bytes(b'{"method": "DELETE"}')
        [package] = next(iter(self.reports.build("technical", "eng")
                              ["reproduction_packages"]["by_finding"].values()))
        self.assertFalse(package["usable_for_retest"])
        self.assertTrue(package["drifted_source_artifacts"])
        self.assertIn("SOURCE EVIDENCE DRIFTED",
                      self.reports.generate("technical", "eng", "markdown"))


class CoverageReportingTests(EngagementFixture):
    def test_a_discovered_endpoint_nothing_touched_is_reported_as_untested(self):
        self.run_engagement(retest=False)
        coverage = self.reports.build("technical", "eng")["granular_coverage"]
        untested = coverage["untested_attack_surface"]["endpoint"]
        self.assertIn("GET https://app.local:443/api/invoices", untested)
        self.assertNotIn(ENDPOINT_KEY, untested)
        self.assertIn("NEVER TESTED", self.reports.generate("coverage", "eng", "markdown"))

    def test_a_blocked_test_stays_visible_as_a_gap(self):
        self.run_engagement(retest=False)
        report = self.reports.build("technical", "eng")
        blocked = report["granular_coverage"]["blocked"]
        self.assertEqual([item["vulnerability_class"] for item in blocked], ["ssrf"])
        self.assertTrue(any("blocked and never ran" in limitation
                            for limitation in report["limitations"]))
        self.assertIn("out-of-band callback listener",
                      self.reports.generate("technical", "eng", "markdown"))

    def test_classes_with_no_automation_are_named_rather_than_counted_as_covered(self):
        self.run_engagement(retest=False)
        report = self.reports.build("technical", "eng")
        manual = report["granular_coverage"]["classes_without_automation"]
        for vulnerability_class in ("mfa_workflow", "multi_tenant_isolation", "oauth2"):
            self.assertIn(vulnerability_class, manual)
        self.assertTrue(any("no executor or oracle" in limitation
                            for limitation in report["limitations"]))

    def test_a_proposed_test_is_not_reported_as_coverage(self):
        self.declare_and_discover()
        self.ledger.plan(self.cell("sqli", identity="alice"), reason="proposed, never run")
        coverage = self.reports.build("coverage", "eng")["granular_coverage"]
        self.assertEqual(coverage["by_vulnerability_class"]["sqli"]["executed"], 0)
        self.assertEqual((coverage["summary"]["total"]["concluded"]), 0)
        self.assertTrue(coverage["summary"]["total"]["gaps"])

    def test_the_executive_summary_states_coverage_without_claiming_completeness(self):
        self.run_engagement(retest=False)
        report = self.reports.build("executive", "eng")
        headline = report["coverage_headline"]
        self.assertTrue(headline["available"])
        self.assertEqual(headline["conclusive"], 1)
        self.assertTrue(headline["gaps"])
        markdown = self.reports.generate("executive", "eng", "markdown")
        self.assertIn("Areas still untested, blocked or inconclusive", markdown)


class RegressionReportingTests(EngagementFixture):
    def test_a_verified_fix_is_reported_as_verified(self):
        self.run_engagement(retest=True)
        summary = self.reports.build("technical", "eng")["regression_history"]["summary"]
        self.assertEqual(summary["by_outcome"], {FIX_VERIFIED: 1})
        self.assertEqual(summary["findings_with_regressions"], [])
        self.assertEqual(self.reports.build("executive", "eng")["fixes_verified"], 1)

    def test_a_regression_reaches_the_executive_summary(self):
        state = self.run_engagement(retest=True, regression=True)
        executive = self.reports.build("executive", "eng")
        self.assertEqual(executive["regressions_detected"], [state["finding_id"]])
        self.assertTrue(any("Regression detected after a verified fix" in limitation
                            for limitation in executive["limitations"]))
        self.assertIn("Regressions after a verified fix",
                      self.reports.generate("executive", "eng", "markdown"))

    def test_the_history_names_the_record_and_package_behind_each_retest(self):
        state = self.run_engagement(retest=True, regression=True)
        history = self.reports.build("technical", "eng")["regression_history"]["by_finding"]
        entries = history[state["finding_id"]]
        self.assertEqual([entry["sequence"] for entry in entries], [1, 2])
        self.assertEqual([entry["from_status"] for entry in entries], ["validated", "resolved"])
        for entry in entries:
            self.assertTrue(entry["validation_record_id"])
            self.assertTrue(entry["history_integrity"])
            self.assertEqual(entry["reproduction_package"]["version"], 1)
        self.assertIn("REGRESSION AFTER VERIFIED FIX",
                      self.reports.generate("technical", "eng", "markdown"))

    def test_a_blocked_retest_is_reported_as_proving_nothing(self):
        state = self.run_engagement(retest=True)
        # The first retest's execution was interrupted after the fact. A second retest must not
        # silently follow it: a request may already have reached the target.
        [first] = self.tester.history(state["finding_id"])
        self.store.connection.execute(
            "UPDATE executions SET status='INTERRUPTED' WHERE execution_id=?",
            (first["retest_execution_ids"][0],))
        self.store.connection.commit()
        outcome = self.tester.retest(
            state["finding_id"], bola_request(self.vault, "eng", "blocked", other="denied"),
            "validation-agent")
        self.assertEqual(outcome["outcome"], "BLOCKED")
        self.assertEqual(self.store.connection.execute(
            "SELECT status FROM findings WHERE finding_id=?",
            (state["finding_id"],)).fetchone()["status"], "resolved")
        report = self.reports.build("technical", "eng")
        self.assertTrue(report["regression_history"]["summary"]["blocked_retests"])
        self.assertTrue(any("blocked and did not" in limitation
                            for limitation in report["limitations"]))


class ValidationHistoryTests(EngagementFixture):
    def test_refuted_and_inconclusive_records_are_kept_in_the_history(self):
        state = self.run_engagement(retest=True)
        history = self.reports.build("technical", "eng")["validation_history"]
        entries = history["by_finding"][state["finding_id"]]
        self.assertEqual([entry["disposition"] for entry in entries], ["SUPPORTED", "REFUTED"])
        for entry in entries:
            self.assertTrue(entry["record_integrity_ok"])
            self.assertTrue(entry["evidence_verified"])
            # The engine is the validator of record; the agent that asked for the validation
            # is a different field, and conflating them would hide who judged the evidence.
            self.assertEqual(entry["validator_id"], "exploit-validation-engine")
        self.assertEqual(history["by_disposition"], {"REFUTED": 1, "SUPPORTED": 1})

    def test_a_rewritten_record_is_reported_as_failing_its_own_integrity_check(self):
        state = self.run_engagement(retest=False)
        self.store.connection.execute(
            "UPDATE validation_records SET explanation='rewritten' WHERE record_id=?",
            (state["record"]["record_id"],))
        self.store.connection.commit()
        entries = (self.reports.build("technical", "eng")["validation_history"]["by_finding"]
                   [state["finding_id"]])
        self.assertFalse(entries[0]["record_integrity_ok"])


class SecretExposureTests(EngagementFixture):
    """§9: a report exposes no credential and no raw sensitive evidence, in any format."""

    def test_no_secret_reaches_any_rendered_report(self):
        self.run_engagement(retest=True, regression=True)
        for report_type in self.reports.report_types():
            for fmt in FORMATS:
                rendered = self.reports.generate(report_type, "eng", fmt)
                for secret in SECRETS:
                    self.assertNotIn(secret, rendered, (report_type, fmt, secret))

    def test_a_credential_in_a_finding_precondition_is_redacted_in_the_manifest(self):
        state = self.run_engagement(retest=False)
        manifests = self.reports.build("evidence_package", "eng")["finding_manifests"]
        rendered = json.dumps(manifests[state["finding_id"]])
        for secret in SECRETS:
            self.assertNotIn(secret, rendered, secret)
        self.assertIn("REDACTED", rendered)

    def test_the_authorization_reference_stays_redacted(self):
        self.run_engagement(retest=False)
        for report_type in self.reports.report_types():
            report = self.reports.build(report_type, "eng")
            self.assertEqual(report["engagement"]["authorization_reference"], "[REDACTED]")

    def test_no_artifact_bytes_are_embedded_in_a_manifest(self):
        state = self.run_engagement(retest=False)
        manifest = (self.reports.build("evidence_package", "eng")["finding_manifests"]
                    [state["finding_id"]])
        for entries in manifest["artifacts_by_category"].values():
            for entry in entries:
                self.assertNotIn("content", entry)
                self.assertNotIn("bytes", entry)
                self.assertTrue(entry.get("sha256") or entry["collection_status"] == "missing")


class SourceOfTruthTests(EngagementFixture):
    def test_building_a_report_changes_nothing(self):
        self.run_engagement(retest=True, regression=True)
        def snapshot():
            tables = ("findings", "validation_records", "artifacts", "coverage_items",
                      "coverage_events", "regression_tests", "reproduction_packages",
                      "evidence", "executions")
            return {table: self.store.connection.execute(
                "SELECT COUNT(*) AS n FROM " + table).fetchone()["n"] for table in tables}
        before = snapshot()
        for report_type in self.reports.report_types():
            for fmt in FORMATS:
                self.reports.generate(report_type, "eng", fmt)
        self.assertEqual(snapshot(), before)

    def test_a_manifest_is_derived_and_regenerating_it_gives_the_same_answer(self):
        state = self.run_engagement(retest=False)
        first = self.reports.build("evidence_package", "eng")["finding_manifests"][
            state["finding_id"]]
        second = self.reports.build("evidence_package", "eng")["finding_manifests"][
            state["finding_id"]]
        for manifest in (first, second):
            manifest.pop("generated_at")
        self.assertEqual(first, second)

    def test_the_report_agrees_with_the_ledgers_it_reports_on(self):
        state = self.run_engagement(retest=True, regression=True)
        report = self.reports.build("technical", "eng")
        self.assertEqual(report["granular_coverage"]["summary"], self.ledger.counts())
        self.assertEqual(report["regression_history"]["summary"]["retests"],
                         len(self.tester.history(state["finding_id"])))
        self.assertEqual(report["artifact_inventory"]["artifact_count"],
                         len(self.artifacts.by_engagement()))


class SarifTests(EngagementFixture):
    def test_sarif_carries_only_confirmed_findings(self):
        state = self.run_engagement(retest=False)
        sarif = json.loads(self.reports.generate("technical", "eng", "sarif"))
        [result] = sarif["runs"][0]["results"]
        self.assertEqual(result["properties"]["finding_id"], state["finding_id"])
        self.assertEqual(result["level"], "error")

    def test_a_coverage_report_has_no_sarif_results_rather_than_fabricated_ones(self):
        self.run_engagement(retest=False)
        sarif = json.loads(self.reports.generate("coverage", "eng", "sarif"))
        self.assertEqual(sarif["runs"][0]["results"], [])


if __name__ == "__main__":
    unittest.main()
