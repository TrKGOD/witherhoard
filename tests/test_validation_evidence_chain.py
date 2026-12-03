"""The validator receives evidence *references* and resolves them itself.

These tests pin the property that closes the "agent validates its own claim" gap: only
vault-verified evidence can confirm, reject or resolve a finding; policy facts come from the
control plane; and an unverifiable request can never degrade a finding that is already confirmed.
"""
import json
import tempfile
import unittest
from html import escape
from pathlib import Path
from urllib.parse import quote

from core.authorization_testing import response_fingerprint
from core.benchmark.synthetic import (authorization_pair, bola_request, capture_callback_log,
                                      capture_dom_execution, capture_http_request,
                                      capture_http_response)
from core.evidence import EvidenceVault
from core.graph import AttackGraph, GraphIngestor
from core.graph.schema import GraphError
from core.probes import (SSTI_PRODUCT, open_redirect_probe, path_traversal_probe, ssti_probe)
from core.protocol_testing import analyze_sqli_pair
from core.store import StateStore
from core.validation_engine import (EvidenceResolutionError, EvidenceResolver, ExploitValidationEngine,
                                    FindingValidator, GraphFacts, INCONCLUSIVE, REFUTED, SUPPORTED,
                                    ValidationError, ValidationRecordStore, build_finding_report)
from scripts.migrate import migrate


class ChainBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "s.sqlite3")
        migrate(self.db)
        self.store = StateStore(self.db)
        for engagement in ("eng", "other"):
            self.store.create_engagement(engagement, "AUTH", {}, {}, status="active")
        self.vault = EvidenceVault(self.store, self.root)
        self.graph = AttackGraph(self.store.connection, "eng")
        self.ingest = GraphIngestor(self.graph)
        self.records = ValidationRecordStore(self.store.connection, "eng")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def engine(self, *, with_facts=True):
        return ExploitValidationEngine(
            "eng", record_store=self.records, resolver=EvidenceResolver(self.vault, "eng"),
            facts=GraphFacts(self.graph) if with_facts else None)

    def response(self, name, status=200, body="", headers=None, engagement="eng"):
        return capture_http_response(self.vault, engagement, name, status=status, body=body, headers=headers)

    def ssrf_request(self, name, marker, engagement="eng"):
        """The request ``_plan_ssrf`` really sends: the marker rides in an operator-run callback
        URL, which is itself percent-encoded as a query parameter value."""
        return capture_http_request(
            self.vault, engagement, name,
            url="https://app.local/fetch?url=https%3A%2F%2Fcb.operator.test%2Fhook%3Fwh%3D" + marker)

    def bfla_evidence(self, tag, *, privileged="admin-svc", lower="plain-user",
                      url="https://app.local/api/admin/users", privileged_body=(200, "[]"),
                      lower_body=(200, "[]"), credentials=("fp-admin", "fp-user")):
        """The four artifacts a real function-level comparison vaults, as the resolver now wants
        them: a request and a response per side, each pair from one execution, the two sides on
        different credentials."""
        sides = authorization_pair(self.vault, "eng", tag, first_label=privileged,
                                   second_label=lower, first=privileged_body, second=lower_body,
                                   url=url, first_credentials=credentials[0],
                                   second_credentials=credentials[1])
        return {"baseline_request": sides["first"]["request"],
                "baseline_response": sides["first"]["response"],
                "lower_privilege_request": sides["second"]["request"],
                "lower_privilege_response": sides["second"]["response"]}

    def finding(self, fid="f1"):
        ev = self.vault.capture("eng", "http_exchange", fid + "-x.txt", b"synthetic " + fid.encode(),
                                "recon-agent", redacted=True)
        self.store.record_finding({
            "finding_id": fid, "engagement_id": "eng", "title": "Possible IDOR", "status": "validation_pending",
            "asset": "https://app.local", "method": "GET", "parameter": "id", "description": "vary id",
            "proposed_by": "recon-agent", "evidence_refs": [ev["evidence_id"]]})
        return fid


class ResolutionTests(ChainBase):
    def test_a_supported_result_records_exactly_which_bytes_it_was_computed_from(self):
        request = bola_request(self.vault, "eng", "chain", other="same")
        record = self.engine().validate(request)
        self.assertEqual(record.disposition, SUPPORTED)
        self.assertTrue(record.evidence_verified)
        roles = {d["role"]: d for d in record.evidence_hashes}
        # The requests are evidence too: without them the record cannot say which identity made
        # each call, and a comparison that cannot be attributed cannot be trusted.
        self.assertEqual(set(roles), {"owner_request", "owner_response",
                                      "other_request", "other_response"})
        self.assertEqual(roles["owner_request"]["execution_id"], roles["owner_response"]["execution_id"])
        self.assertNotEqual(roles["owner_request"]["execution_id"], roles["other_request"]["execution_id"])
        for role, descriptor in roles.items():
            stored = self.store.connection.execute(
                "SELECT sha256 FROM evidence WHERE evidence_id=?", (descriptor["evidence_id"],)).fetchone()
            self.assertEqual(descriptor["sha256"], stored["sha256"])
        self.assertTrue(self.records.verify(record.record_id))

    def test_the_recorded_evidence_chain_is_tamper_evident(self):
        record = self.engine().validate(bola_request(self.vault, "eng", "tamper", other="same"))
        self.store.connection.execute(
            "UPDATE validation_records SET evidence_hashes_json='[]' WHERE record_id=?", (record.record_id,))
        self.store.connection.commit()
        self.assertFalse(self.records.verify(record.record_id))

    def test_inline_response_bodies_are_refused_once_evidence_is_resolved_from_the_vault(self):
        request = bola_request(self.vault, "eng", "inline")
        for forged in ({"owner_response": {"status_code": 200, "response_excerpt": "{}"}},
                       {"ownership_confirmed": True}):
            with self.assertRaisesRegex(ValidationError, "Inline"):
                self.engine().validate({**request, **forged})

    def test_unknown_foreign_wrongly_typed_and_missing_references_are_rejected(self):
        good = bola_request(self.vault, "eng", "ref")
        foreign = self.response("foreign", engagement="other")
        request_artifact = capture_http_request(self.vault, "eng", "wrongtype", url="https://app.local/x")
        cases = {
            "unknown id": {**good, "evidence": {**good["evidence"], "other_response": "evidence_nope"}},
            "another engagement's evidence": {**good, "evidence": {**good["evidence"], "other_response": foreign}},
            "wrong evidence type": {**good, "evidence": {**good["evidence"], "other_response": request_artifact}},
            "same artifact for two roles": {**good, "evidence": {"owner_response": good["evidence"]["owner_response"],
                                                                 "other_response": good["evidence"]["owner_response"]}},
            "missing role": {**good, "evidence": {"owner_response": good["evidence"]["owner_response"]}},
            "extra role": {**good, "evidence": {**good["evidence"], "bonus": good["evidence"]["owner_response"]}},
            "no evidence mapping": {k: v for k, v in good.items() if k != "evidence"},
        }
        for label, request in cases.items():
            with self.assertRaises(ValidationError, msg=label):
                self.engine().validate(request)

    def test_evidence_altered_after_capture_fails_integrity_and_cannot_validate(self):
        request = bola_request(self.vault, "eng", "altered", other="same")
        row = self.store.connection.execute(
            "SELECT local_path FROM evidence WHERE evidence_id=?", (request["evidence"]["other_response"],)).fetchone()
        (self.root / row["local_path"]).write_bytes(b'{"status": 403, "body": "forged after the fact"}')
        with self.assertRaisesRegex(EvidenceResolutionError, "integrity"):
            self.engine().validate(request)

    def test_engagement_isolation_hides_foreign_evidence_entirely(self):
        foreign = self.response("hidden", engagement="other")
        with self.assertRaisesRegex(EvidenceResolutionError, "unknown or not part of this engagement"):
            EvidenceResolver(self.vault, "eng").response(foreign, "owner_response")


class ControlPlaneFactsTests(ChainBase):
    def _granted(self, tag="facts"):
        return bola_request(self.vault, "eng", tag, other="granted")

    def test_without_a_declared_owner_a_different_success_is_inconclusive_and_asks_for_the_fact(self):
        record = self.engine().validate(self._granted())
        self.assertEqual(record.disposition, INCONCLUSIVE)
        (request,) = record.evidence_requests
        self.assertEqual(request["kind"], "confirm_object_ownership")
        self.assertEqual(request["detail"]["object"], "order-7")

    def test_an_operator_declared_owner_turns_the_same_evidence_into_a_confirmation(self):
        self.ingest.declare_object_owner("order-7", "bob")
        record = self.engine().validate(self._granted("declared"))
        self.assertEqual(record.disposition, SUPPORTED)
        self.assertEqual(record.evidence_requests, [])

    def test_ambiguous_or_foreign_ownership_is_not_a_fact(self):
        self.ingest.declare_object_owner("order-7", "bob")
        self.ingest.declare_object_owner("order-7", "carol")            # two owners declared
        self.assertIsNone(GraphFacts(self.graph).object_owner("order-7"))
        self.assertEqual(self.engine().validate(self._granted("ambiguous")).disposition, INCONCLUSIVE)

    def test_ownership_by_a_different_identity_than_the_claimed_owner_does_not_confirm(self):
        self.ingest.declare_object_owner("order-7", "carol")            # not the identity the request names
        self.assertEqual(self.engine().validate(self._granted("wrong-owner")).disposition, INCONCLUSIVE)

    def test_function_restriction_comes_from_the_graph_not_the_request(self):
        endpoint = self.ingest.register_endpoint("GET", "https://app.local", "/api/admin/users")
        key = "GET https://app.local/api/admin/users"
        self.ingest.grant_role("admin-svc", "admin")                    # who holds the role: control plane
        self.ingest.register_identity("plain-user")
        request = {"vulnerability_class": "function_authorization", "baseline_role": "admin",
                   "comparison_role": "user", "function_reference": key,
                   "evidence": self.bfla_evidence("facts-a", url="https://app.local/api/admin/users")}
        first = self.engine().validate(request)
        self.assertEqual(first.disposition, INCONCLUSIVE)
        self.assertEqual(first.evidence_requests[0]["kind"], "confirm_function_role_restriction")
        self.ingest.authorize_role_access("admin", endpoint)            # operator declares the restriction
        request["evidence"] = self.bfla_evidence("facts-b", url="https://app.local/api/admin/users")
        self.assertEqual(self.engine().validate(request).disposition, SUPPORTED)

    def test_a_restriction_that_also_grants_the_lower_role_is_not_a_restriction(self):
        endpoint = self.ingest.register_endpoint("GET", "https://app.local", "/api/shared")
        self.ingest.authorize_role_access("admin", endpoint)
        self.ingest.authorize_role_access("user", endpoint)
        self.assertFalse(GraphFacts(self.graph).role_restriction("GET https://app.local/api/shared", "admin", "user"))


class AuthorizationAttributionTests(ChainBase):
    """A comparison may only be attributed to the identities that actually made the requests.

    Before this, `owner_identity` / `other_identity` and the two role names were caller context,
    and a vaulted response recorded nothing about who fetched it. The oracles' policy facts came
    from the control plane, so nothing could be confirmed *from nothing* -- but two responses that
    were both the owner's own could be labelled as a cross-identity pair and reach SUPPORTED. The
    requests are evidence now, and these tests drive the manipulations that used to work.
    """

    def setUp(self):
        super().setUp()
        self.ingest.declare_object_owner("order-7", "bob")

    def bola(self, tag, **kwargs):
        sides = authorization_pair(self.vault, "eng", tag, first_label=kwargs.pop("owner", "bob"),
                                   second_label=kwargs.pop("other", "alice"),
                                   first=(200, '{"id":7,"owner":"bob"}'),
                                   second=(200, '{"id":7,"owner":"bob"}'), **kwargs)
        return sides, {"vulnerability_class": "object_authorization",
                       "owner_identity": "bob", "other_identity": "alice",
                       "object_reference": "order-7",
                       "evidence": {"owner_request": sides["first"]["request"],
                                    "owner_response": sides["first"]["response"],
                                    "other_request": sides["second"]["request"],
                                    "other_response": sides["second"]["response"]}}

    # -- the positive control, so the refusals below are not just "everything is refused" --------
    def test_a_genuine_cross_identity_pair_still_confirms(self):
        _sides, request = self.bola("genuine")
        self.assertEqual(self.engine().validate(request).disposition, SUPPORTED)

    def test_a_response_cannot_be_attributed_to_an_identity_that_did_not_fetch_it(self):
        """The second side really went out as 'bob'; the caller presents it as 'alice'."""
        _sides, request = self.bola("mislabelled", other="bob", second_credentials="fp-second")
        with self.assertRaises(ValidationError) as caught:
            self.engine().validate(request)
        self.assertIn("was made as 'bob', not as 'alice'", str(caught.exception))

    def test_two_sides_on_the_same_credentials_are_not_two_identities(self):
        """The labels say bob and alice; both requests authenticated identically."""
        _sides, request = self.bola("same-creds", first_credentials="fp-one",
                                    second_credentials="fp-one")
        with self.assertRaises(ValidationError) as caught:
            self.engine().validate(request)
        self.assertIn("same credentials", str(caught.exception))

    def test_a_request_and_a_response_from_different_executions_cannot_be_paired(self):
        """Four genuine artifacts of this engagement, just not two brokered calls.

        The resolver already refuses the *same* artifact in two roles, so the manipulation that
        matters is subtler: take the non-owner's request from one real comparison and pair it with
        a non-owner response from another. Both are distinct, vault-verified artifacts; only the
        execution link says they do not belong together.
        """
        _sides, request = self.bola("crossed-a")
        other_sides, _ = self.bola("crossed-b")
        request["evidence"]["other_response"] = other_sides["second"]["response"]
        with self.assertRaises(ValidationError) as caught:
            self.engine().validate(request)
        self.assertIn("different executions", str(caught.exception))

    def test_an_artifact_that_records_no_identity_cannot_attribute_a_comparison(self):
        """A request captured before the broker recorded identities is refused, not assumed."""
        sides, request = self.bola("legacy")
        anonymous = capture_http_request(
            self.vault, "eng", "legacy-anon", url="https://app.local/api/orders/7")
        request["evidence"]["other_request"] = anonymous
        with self.assertRaises(ValidationError):
            self.engine().validate(request)

    def test_the_owner_side_is_checked_as_well_as_the_non_owner_side(self):
        _sides, request = self.bola("owner-swap", owner="carol")
        with self.assertRaises(ValidationError) as caught:
            self.engine().validate(request)
        self.assertIn("was made as 'carol', not as 'bob'", str(caught.exception))

    # -- function level -------------------------------------------------------------------------
    def _bfla(self, evidence):
        return {"vulnerability_class": "function_authorization", "baseline_role": "admin",
                "comparison_role": "user",
                "function_reference": "GET https://app.local/api/admin/users",
                "evidence": evidence}

    def _restricted_endpoint(self):
        endpoint = self.ingest.register_endpoint("GET", "https://app.local", "/api/admin/users")
        self.ingest.authorize_role_access("admin", endpoint)
        return endpoint

    def test_a_genuine_privilege_comparison_still_confirms(self):
        self._restricted_endpoint()
        self.ingest.grant_role("admin-svc", "admin")
        self.ingest.register_identity("plain-user")
        self.assertEqual(self.engine().validate(self._bfla(self.bfla_evidence("bfla-ok"))).disposition,
                         SUPPORTED)

    def test_the_privileged_side_must_hold_the_role_the_control_plane_declared(self):
        self._restricted_endpoint()
        self.ingest.register_identity("admin-svc")      # registered, but granted no role
        self.ingest.register_identity("plain-user")
        with self.assertRaises(ValidationError) as caught:
            self.engine().validate(self._bfla(self.bfla_evidence("bfla-norole")))
        self.assertIn("does not declare as holding 'admin'", str(caught.exception))

    def test_a_lower_privilege_side_that_also_holds_the_role_is_not_a_comparison(self):
        """Both sides were fetched by role holders, so there is no privilege boundary crossed."""
        self._restricted_endpoint()
        self.ingest.grant_role("admin-svc", "admin")
        self.ingest.grant_role("plain-user", "admin")
        with self.assertRaises(ValidationError) as caught:
            self.engine().validate(self._bfla(self.bfla_evidence("bfla-both")))
        self.assertIn("are not a privilege comparison", str(caught.exception))

    def test_an_observed_role_can_never_reach_the_graph_in_the_first_place(self):
        """The new fact rests on an existing control: HAS_ROLE is authorization, so the graph
        refuses to record one at anything below control-plane trust. A crawler therefore cannot
        make a response look privileged, and `identity_roles` has nothing to filter out."""
        self._restricted_endpoint()
        identity = self.ingest.register_identity("admin-svc")
        role = self.graph.upsert_node("role", "admin", trust="control_plane",
                                      provenance={"source": "operator"}, confidence=1.0)
        with self.assertRaises(GraphError):
            self.graph.upsert_edge(identity, "HAS_ROLE", role, trust="observed",
                                   provenance={"source": "crawler"}, confidence=0.5)
        self.ingest.register_identity("plain-user")
        self.assertEqual(GraphFacts(self.graph).identity_roles("admin-svc"), frozenset())
        with self.assertRaises(ValidationError):
            self.engine().validate(self._bfla(self.bfla_evidence("bfla-observed")))


class OtherOraclesOnVerifiedEvidenceTests(ChainBase):
    def test_sqli_fingerprints_are_computed_from_the_stored_bodies_not_asserted(self):
        differs = {"vulnerability_class": "sqli", "evidence": {
            "baseline": self.response("b", 200, "<p>3 results</p>"),
            "true_case": self.response("t", 200, "<p>3 results</p>"),
            "false_case": self.response("f", 200, "<p>0 results</p>")}}
        self.assertEqual(self.engine().validate(differs).disposition, SUPPORTED)
        same = {"vulnerability_class": "sqli", "evidence": {
            "baseline": self.response("b2", 200, "<p>3 results</p>"),
            "true_case": self.response("t2", 200, "<p>3 results</p>"),
            "false_case": self.response("f2", 200, "<p>3  results</p>")}}     # whitespace only
        self.assertEqual(self.engine().validate(same).disposition, REFUTED)
        with self.assertRaisesRegex(ValidationError, "Inline"):
            self.engine().validate({**same, "samples": {"baseline": {"normalized_fingerprint": "a"}}})

    def test_security_header_oracle_reads_the_headers_from_evidence(self):
        request = {"vulnerability_class": "security_header", "required_header": "content-security-policy",
                   "evidence": {"response": self.response("h1", 200, "x", headers={"X-Other": "1"})}}
        self.assertEqual(self.engine().validate(request).disposition, SUPPORTED)
        request["evidence"] = {"response": self.response(
            "h2", 200, "x", headers={"Content-Security-Policy": "default-src 'self'"})}
        self.assertEqual(self.engine().validate(request).disposition, REFUTED)

    def test_reflected_input_never_confirms_from_a_response_body_alone(self):
        marker = "wh-probe-7f3a"
        sent = capture_http_request(self.vault, "eng", "reflect-req", url="https://app.local/search?q=" + marker)
        html = self.response("reflect-html", 200, "<p>" + marker + "</p>", headers={"Content-Type": "text/html"})
        record = self.engine().validate({"vulnerability_class": "reflected_input", "marker": marker,
                                         "evidence": {"request": sent, "response": html}})
        self.assertEqual(record.disposition, INCONCLUSIVE)
        self.assertEqual(record.evidence_requests[0]["kind"], "probe_sink_with_context_payload")
        json_response = self.response("reflect-json", 200, '{"q": "' + marker + '"}',
                                      headers={"Content-Type": "application/json"})
        record = self.engine().validate({"vulnerability_class": "reflected_input", "marker": marker,
                                         "evidence": {"request": sent, "response": json_response}})
        self.assertNotEqual(record.disposition, SUPPORTED)

    def test_established_markup_injection_is_recorded_as_a_lead(self):
        marker = "wh-probe-7f3a"
        sent = capture_http_request(self.vault, "eng", "inj-req",
                                    url="https://app.local/search?q=%3C" + marker + "-x%3E")
        html = self.response("inj-html", 200, "<p>a <" + marker + "-x></p>",
                             headers={"Content-Type": "text/html"})
        record = self.engine().validate({"vulnerability_class": "reflected_input", "marker": marker,
                                         "evidence": {"request": sent, "response": html}})
        self.assertEqual(record.disposition, INCONCLUSIVE)
        self.assertTrue(record.comparison["structural_injection"])
        self.assertEqual(record.evidence_requests[0]["kind"], "observe_execution_in_browser")

    def test_a_percent_encoded_probe_still_counts_as_sent(self):
        """A probe carrying `<`/`>` is percent-encoded in a correctly built URL, so comparing the
        marker against the raw URL alone would reject every real probe."""
        marker = "wh-probe-7f3a"
        sent = capture_http_request(self.vault, "eng", "enc-req",
                                    url="https://app.local/s?q=%3C" + marker + "%3E")
        html = self.response("enc-html", 200, "<p>" + marker + "</p>",
                             headers={"Content-Type": "text/html"})
        record = self.engine().validate({"vulnerability_class": "reflected_input", "marker": marker,
                                         "evidence": {"request": sent, "response": html}})
        self.assertEqual(record.disposition, INCONCLUSIVE)

    def test_an_execution_observation_must_be_an_artifact_not_a_claim(self):
        marker = "wh-probe-7f3a"
        sent = capture_http_request(self.vault, "eng", "claim-req", url="https://app.local/s?q=" + marker)
        html = self.response("claim-html", 200, "<p>a <" + marker + "-x></p>",
                             headers={"Content-Type": "text/html"})
        base = {"vulnerability_class": "reflected_input", "marker": marker,
                "evidence": {"request": sent, "response": html}}
        with self.assertRaisesRegex(ValidationError, "Inline"):
            self.engine().validate({**base, "execution_observation": {"executed": True, "marker": marker}})

    def test_a_resolved_execution_observation_confirms(self):
        marker = "wh-probe-7f3a"
        sent = capture_http_request(self.vault, "eng", "ok-req", url="https://app.local/s?q=" + marker)
        html = self.response("ok-html", 200, "<p>a <" + marker + "-x></p>",
                             headers={"Content-Type": "text/html"})
        observation = capture_dom_execution(self.vault, "eng", "ok-exec", marker=marker)
        record = self.engine().validate({"vulnerability_class": "reflected_input", "marker": marker,
                                         "evidence": {"request": sent, "response": html,
                                                      "execution": observation}})
        self.assertEqual(record.disposition, SUPPORTED)
        self.assertIn("dom_execution", [d["evidence_type"] for d in record.evidence_hashes])

    def test_an_observation_for_another_probe_is_refused_outright(self):
        """Fail closed rather than silently inconclusive: an observation whose marker does not
        match the request is a mis-assembled validation, not a weak result."""
        marker = "wh-probe-7f3a"
        sent = capture_http_request(self.vault, "eng", "mm-req", url="https://app.local/s?q=" + marker)
        html = self.response("mm-html", 200, "<p>a <" + marker + "-x></p>",
                             headers={"Content-Type": "text/html"})
        observation = capture_dom_execution(self.vault, "eng", "mm-exec", marker="a-different-probe")
        with self.assertRaisesRegex(ValidationError, "different marker"):
            self.engine().validate({"vulnerability_class": "reflected_input", "marker": marker,
                                    "evidence": {"request": sent, "response": html,
                                                 "execution": observation}})

    def test_an_observation_for_another_request_url_is_refused_outright(self):
        marker = "wh-probe-7f3a"
        sent = capture_http_request(self.vault, "eng", "url-req", url="https://app.local/s?q=" + marker)
        html = self.response("url-html", 200, "<p>" + marker + "</p>",
                             headers={"Content-Type": "text/html"})
        observation = capture_dom_execution(self.vault, "eng", "url-exec", marker=marker,
                                            request_url="https://app.local/elsewhere?q=" + marker)
        with self.assertRaisesRegex(ValidationError, "different request"):
            self.engine().validate({"vulnerability_class": "reflected_input", "marker": marker,
                                    "evidence": {"request": sent, "response": html,
                                                 "execution": observation}})

    def test_the_execution_role_must_carry_the_execution_evidence_type(self):
        marker = "wh-probe-7f3a"
        sent = capture_http_request(self.vault, "eng", "ty-req", url="https://app.local/s?q=" + marker)
        html = self.response("ty-html", 200, "<p>" + marker + "</p>", headers={"Content-Type": "text/html"})
        other = self.response("ty-other", 200, "x")
        with self.assertRaisesRegex(EvidenceResolutionError, "dom_execution"):
            self.engine().validate({"vulnerability_class": "reflected_input", "marker": marker,
                                    "evidence": {"request": sent, "response": html, "execution": other}})

    def test_the_marker_must_have_been_part_of_the_executed_request(self):
        sent = capture_http_request(self.vault, "eng", "other-req", url="https://app.local/search?q=something")
        html = self.response("m-html", 200, "<p>wh-probe-9z</p>", headers={"Content-Type": "text/html"})
        with self.assertRaisesRegex(ValidationError, "marker"):
            self.engine().validate({"vulnerability_class": "reflected_input", "marker": "wh-probe-9z",
                                    "evidence": {"request": sent, "response": html}})

    def test_ssrf_with_no_callback_log_role_is_judged_by_reflection_alone(self):
        """``callback_log`` is optional: absent entirely when no callback log was ever configured
        for the engagement, not an empty/missing role that fails resolution."""
        marker = "a1b2c3d4e5f6a1b2c3d4"
        no_reflection = self.response("ssrf-r1", 200, "<p>queued</p>")
        record = self.engine().validate({"vulnerability_class": "ssrf", "marker": marker,
                                         "evidence": {"request": self.ssrf_request("ssrf-q1", marker), "response": no_reflection}})
        self.assertEqual(record.disposition, INCONCLUSIVE)
        self.assertEqual(record.evidence_requests[0]["kind"], "extend_observation_window")
        reflecting = self.response("ssrf-r2", 200, "<p>fetching " + marker + "</p>")
        record = self.engine().validate({"vulnerability_class": "ssrf", "marker": marker,
                                         "evidence": {"request": self.ssrf_request("ssrf-q2", marker), "response": reflecting}})
        self.assertEqual(record.disposition, INCONCLUSIVE)
        self.assertEqual(record.evidence_requests[0]["kind"], "confirm_outbound_fetch")

    def test_ssrf_with_a_matched_callback_log_confirms(self):
        marker = "a1b2c3d4e5f6a1b2c3d4"
        response = self.response("ssrf-match-r", 200, "<p>queued</p>")
        callback_log = capture_callback_log(self.vault, "eng", "ssrf-match-cb",
                                            events=[{"marker": marker, "source_ip": "203.0.113.9"}])
        record = self.engine().validate({"vulnerability_class": "ssrf", "marker": marker,
                                         "evidence": {"request": self.ssrf_request("ssrf-q3", marker),
                                                      "response": response, "callback_log": callback_log}})
        self.assertEqual(record.disposition, SUPPORTED)
        self.assertIn("other", [d["evidence_type"] for d in record.evidence_hashes])

    def test_ssrf_callback_match_is_recomputed_from_the_vaulted_bytes_not_trusted(self):
        """A present ``callback_log`` whose events do not actually contain the marker must not
        confirm -- the resolver re-checks the match itself rather than trusting a caller's claim."""
        marker = "a1b2c3d4e5f6a1b2c3d4"
        response = self.response("ssrf-nomatch-r", 200, "<p>queued</p>")
        callback_log = capture_callback_log(self.vault, "eng", "ssrf-nomatch-cb",
                                            events=[{"marker": "a-different-marker"}])
        record = self.engine().validate({"vulnerability_class": "ssrf", "marker": marker,
                                         "evidence": {"request": self.ssrf_request("ssrf-q4", marker),
                                                      "response": response, "callback_log": callback_log}})
        self.assertEqual(record.disposition, INCONCLUSIVE)

    def test_the_callback_log_role_must_carry_the_other_evidence_type(self):
        marker = "a1b2c3d4e5f6a1b2c3d4"
        response = self.response("ssrf-ty-r", 200, "<p>queued</p>")
        not_a_callback_log = self.response("ssrf-ty-wrong", 200, "x")
        with self.assertRaisesRegex(EvidenceResolutionError, "other"):
            self.engine().validate({"vulnerability_class": "ssrf", "marker": marker,
                                    "evidence": {"request": self.ssrf_request("ssrf-q5", marker),
                                             "response": response, "callback_log": not_a_callback_log}})


class ProbeContextIsTiedToTheExecutedRequestTests(ChainBase):
    """The resolver is where "a caller cannot describe a probe it did not execute" is enforced.

    It held for the marker and the payload, which are compared against the stored request, and did
    NOT hold for the two values the oracles compare *against*: the redirect probe's host and the
    template probe's expected/literal forms. Each decides a verdict on its own, so an
    unconstrained one is a false-positive path through the validation contract -- not reachable
    from the pipeline, whose only caller builds both from `core.probes`, but reachable through
    `ExploitValidationEngine.validate`, which is the API this layer exists to make safe.

    The marker is the one value confirmed to have been in the executed request, so every trusted
    value is now tied to it -- and the marker itself, which ``ssrf`` alone used to take on trust,
    is now checked for that class too.
    """

    def probe_request(self, name, marker, *, url=None, payload=None):
        return capture_http_request(
            self.vault, "eng", name,
            url=url or ("https://app.local/go?next=" + quote(payload or marker, safe="")))

    # -- ssrf ----------------------------------------------------------------------------
    def test_an_ssrf_marker_not_in_the_executed_request_is_refused(self):
        """A callback genuinely earned by one probe must not confirm a different one.

        ``callback_matched`` is recomputed from the vaulted log, so the log cannot be faked -- but
        the marker it is matched against was caller context and was never compared with the
        request. A caller could therefore present another probe's real callback as evidence for a
        hypothesis whose own request never carried that marker.
        """
        earned, claimed = "a1b2c3d4e5f6a1b2c3d4", "ffffffffffffffffffff"
        # the request that was really sent carried `claimed`; the callback log belongs to `earned`
        sent = self.ssrf_request("ssrf-mis-req", claimed)
        response = self.response("ssrf-mis-r", 200, "<p>queued</p>")
        log = capture_callback_log(self.vault, "eng", "ssrf-mis-cb",
                                   events=[{"marker": earned, "source_ip": "203.0.113.9"}])
        with self.assertRaisesRegex(ValidationError, "callback marker"):
            self.engine().validate({"vulnerability_class": "ssrf", "marker": earned,
                                    "evidence": {"request": sent, "response": response,
                                                 "callback_log": log}})

    def test_an_ssrf_marker_that_was_sent_still_confirms(self):
        """The positive control for the check above: nothing about a real probe changed."""
        marker = "a1b2c3d4e5f6a1b2c3d4"
        log = capture_callback_log(self.vault, "eng", "ssrf-ok-cb", events=[{"marker": marker}])
        record = self.engine().validate({
            "vulnerability_class": "ssrf", "marker": marker,
            "evidence": {"request": self.ssrf_request("ssrf-ok-req", marker),
                         "response": self.response("ssrf-ok-r", 200, "<p>queued</p>"),
                         "callback_log": log}})
        self.assertEqual(record.disposition, SUPPORTED)

    def test_the_ssrf_request_role_is_required_so_the_marker_can_be_checked(self):
        """Dropping the request is not a way around the check -- resolution fails without it."""
        marker = "a1b2c3d4e5f6a1b2c3d4"
        log = capture_callback_log(self.vault, "eng", "ssrf-norole-cb", events=[{"marker": marker}])
        with self.assertRaisesRegex(ValidationError, r"missing: \['request'\]"):
            self.engine().validate({
                "vulnerability_class": "ssrf", "marker": marker,
                "evidence": {"response": self.response("ssrf-norole-r", 200, "x"),
                             "callback_log": log}})

    # -- open redirect -------------------------------------------------------------------
    def redirect_request(self, name, probe, location, **extra):
        return {"vulnerability_class": "open_redirect", "marker": probe.marker, **extra,
                "evidence": {"request": self.probe_request(name, probe.marker,
                                                           payload=probe.payload),
                             "response": self.response(name + "r", 302, "",
                                                       headers={"Location": location})}}

    def test_a_caller_cannot_declare_the_host_the_location_is_compared_against(self):
        """`probe_host` is derived from the marker, so offering one is refused.

        As caller context it decided the verdict on its own: declaring the application's own host
        confirmed a benign same-origin redirect, because the oracle's equality check runs before
        its same-origin refutation.
        """
        probe = open_redirect_probe()
        for host in ("app.local", probe.marker + ".example.net"):
            with self.subTest(host=host), self.assertRaisesRegex(ValidationError, "Inline 'probe_host"):
                self.engine().validate(self.redirect_request(
                    "or-1", probe, "https://" + host + "/x", probe_host=host))

    def test_a_derived_host_that_was_never_sent_is_refused(self):
        """The derived host still has to appear in the request that actually ran."""
        probe = open_redirect_probe()
        request = self.redirect_request("or-2", probe, "https://" + probe.marker + ".invalid/x")
        request["evidence"]["request"] = self.probe_request(
            "or-2b", probe.marker, url="https://app.local/go?next=/dashboard")
        with self.assertRaisesRegex(ValidationError, "redirect probe host"):
            self.engine().validate(request)

    def test_the_real_redirect_probe_resolves_and_confirms(self):
        probe = open_redirect_probe()
        record = self.engine().validate(self.redirect_request("or-3", probe, probe.payload))
        self.assertEqual(record.disposition, SUPPORTED)
        self.assertEqual(record.comparison["probe_host"], probe.detail["probe_host"])

    def test_a_same_origin_location_echo_is_refuted_through_the_whole_chain(self):
        """The lab's trap, resolved from stored evidence rather than handed to the oracle."""
        probe = open_redirect_probe()
        echo = "/login?next=" + quote(probe.payload, safe="")
        self.assertEqual(self.engine().validate(
            self.redirect_request("or-4", probe, echo)).disposition, REFUTED)

    # -- SSTI ----------------------------------------------------------------------------
    def ssti_request(self, name, probe, body, status=200, **extra):
        return {"vulnerability_class": "ssti", "marker": probe.marker, "payload": probe.payload,
                **extra,
                "evidence": {"request": self.probe_request(name, probe.marker,
                                                           payload=probe.payload),
                             "response": self.response(name + "r", status, body)}}

    def test_a_caller_cannot_describe_what_counts_as_evaluated(self):
        """The forms the oracle compares against are derived, so offering them is refused.

        This replaces an earlier, weaker rule that merely required each caller-supplied form to be
        fenced by the marker. Fencing was necessary but not sufficient: the LITERAL form is fenced
        too, so nominating it as the *expected* form passed the check, and any page that echoed the
        payload then matched it -- pure reflection confirmed as template injection, with the
        product nowhere in the body. There is now nothing left to nominate.
        """
        probe = ssti_probe()
        for key, value in (("expected", probe.detail["literals"]),
                           ("literals", {"jinja": "Welcome"}),
                           ("product", 1), ("factors", [2, 3])):
            with self.subTest(key=key), self.assertRaisesRegex(ValidationError, "Inline '" + key):
                self.engine().validate(self.ssti_request(
                    "ssx-" + key, probe, "<p>" + probe.payload + "</p>", **{key: value}))

    def test_reflection_alone_refutes_template_injection(self):
        """The exact case the old contract could be made to confirm."""
        probe = ssti_probe()
        self.assertNotIn(str(SSTI_PRODUCT), probe.payload,
                         "the un-evaluated payload must not already contain the product")
        record = self.engine().validate(
            self.ssti_request("ss-1", probe, "<p>You searched for: " + probe.payload + "</p>"))
        self.assertEqual(record.disposition, REFUTED)

    def test_the_real_template_probe_resolves_and_confirms(self):
        probe = ssti_probe()
        body = "<h1>Hello</h1><p>" + probe.detail["expected"]["jinja"] + "</p>"
        self.assertEqual(self.engine().validate(
            self.ssti_request("ss-3", probe, body)).disposition, SUPPORTED)

    def test_a_marker_from_another_probe_cannot_borrow_this_response(self):
        """Every engine expression must be in the stored request, so the marker cannot be swapped."""
        sent, other = ssti_probe(), ssti_probe()
        request = self.ssti_request("ss-6", sent,
                                    "<p>" + other.detail["expected"]["jinja"] + "</p>")
        request["marker"] = other.marker
        with self.assertRaisesRegex(ValidationError, "expression was not part of"):
            self.engine().validate(request)

    def test_the_product_printed_elsewhere_is_refuted_through_the_whole_chain(self):
        """The lab's `/trap/render`: the number is on the page, outside its fence."""
        probe = ssti_probe()
        body = f"<p>Order total: {SSTI_PRODUCT}</p><p>{escape(probe.payload)}</p>"
        self.assertNotEqual(self.engine().validate(
            self.ssti_request("ss-4", probe, body)).disposition, SUPPORTED)

    # -- path traversal ------------------------------------------------------------------
    def traversal_request(self, name, probe, body, *, url=None, **extra):
        return {"vulnerability_class": "path_traversal", "marker": probe.marker,
                "payload": probe.payload, **extra,
                "evidence": {"request": self.probe_request(name, probe.marker, url=url,
                                                           payload=probe.payload),
                             "response": self.response(name + "r", 200, body)}}

    def test_a_traversal_payload_never_sent_is_refused(self):
        probe = path_traversal_probe()
        with self.assertRaisesRegex(ValidationError, "traversal payload"):
            self.engine().validate(self.traversal_request(
                "pt-1", probe, "root:x:0:0:lab:/root:/bin/sh",
                url="https://app.local/download?file=x"))

    def test_a_caller_cannot_choose_which_file_the_signature_is_judged_against(self):
        """The target is derived from the payload, so offering one is refused.

        It used to be caller context, checked only for naming a *known* target. A payload asking
        for `etc/passwd` could therefore be judged against the Windows-ini signature, so any page
        carrying a line like `[fonts]` confirmed disclosure of a file never requested.
        """
        probe = path_traversal_probe("unix_passwd")
        with self.assertRaisesRegex(ValidationError, "Inline 'target"):
            self.engine().validate(self.traversal_request(
                "pt-4", probe, "<h1>Sections</h1>\n[fonts]\n", target="windows_ini"))

    def test_windows_ini_content_does_not_confirm_a_unix_passwd_probe(self):
        """The same page without the caller's claim: judged against the file truly requested."""
        probe = path_traversal_probe("unix_passwd")
        record = self.engine().validate(self.traversal_request(
            "pt-5", probe, "<h1>Supported sections</h1>\n[fonts]\nUse these in your theme.\n"))
        self.assertEqual(record.disposition, REFUTED)
        self.assertEqual(record.comparison["target"], "unix_passwd")

    def test_a_payload_naming_no_known_target_is_refused(self):
        probe = path_traversal_probe()
        request = self.traversal_request("pt-6", probe, "x")
        request["payload"] = "../../etc/shadow"
        request["evidence"]["request"] = self.probe_request(
            "pt-6b", probe.marker, url="https://app.local/d?f=../../etc/shadow")
        with self.assertRaisesRegex(ValidationError, "known target"):
            self.engine().validate(request)

    def test_the_real_traversal_probe_resolves_and_confirms_on_the_signature(self):
        probe = path_traversal_probe()
        record = self.engine().validate(self.traversal_request(
            "pt-2", probe, "root:x:0:0:lab:/root:/bin/sh"))
        self.assertEqual(record.disposition, SUPPORTED)
        self.assertEqual(record.comparison["target"], "unix_passwd")
        self.assertNotIn("/bin/sh", str(record.comparison),
                         "the file's content must not enter the record")

    def test_the_echoed_path_trap_is_refuted_through_the_whole_chain(self):
        probe = path_traversal_probe()
        self.assertEqual(self.engine().validate(self.traversal_request(
            "pt-3", probe, "Could not open requested file: " + probe.payload)).disposition,
            REFUTED)

    def test_none_of_the_three_accepts_inline_response_data(self):
        """Each spec refuses a caller-supplied body or header: the vault is the only source."""
        probe = ssti_probe()
        base = {"vulnerability_class": "ssti", "marker": probe.marker, "payload": probe.payload,
                "evidence": {"request": self.probe_request("ss-5", probe.marker,
                                                           payload=probe.payload),
                             "response": self.response("ss-5r", 200, "<p>nothing</p>")}}
        with self.assertRaisesRegex(ValidationError, "Inline"):
            self.engine().validate({**base, "response_body": probe.detail["expected"]["jinja"]})


class LifecycleGateTests(ChainBase):
    def setUp(self):
        super().setUp()
        self.validator = FindingValidator(self.store, self.vault)

    def test_verified_evidence_confirms(self):
        fid = self.finding()
        result = self.validator.validate_finding(fid, bola_request(self.vault, "eng", "ok"), "validation-agent")
        self.assertEqual((result["disposition"], result["finding_status"]), (SUPPORTED, "validated"))

    def test_without_a_vault_nothing_can_be_confirmed(self):
        fid = self.finding()
        blind = FindingValidator(self.store)                    # no vault: cannot resolve anything
        inline = {"vulnerability_class": "object_authorization", "owner_identity": "bob",
                  "other_identity": "alice", "object_reference": "order-7",
                  "owner_response": {"status_code": 200, "response_excerpt": '{"id":1}'},
                  "other_response": {"status_code": 200, "response_excerpt": '{"id":1}'}}
        result = blind.validate_finding(fid, inline, "validation-agent")
        self.assertEqual(result["disposition"], SUPPORTED)      # the oracle's opinion is recorded...
        self.assertEqual(result["gated"], "unverified_evidence")
        self.assertEqual(result["finding_status"], "needs_more_evidence")  # ...but cannot confirm
        record = self.records.for_finding(fid)[0]
        self.assertFalse(record["evidence_verified"])

    def test_a_rejection_on_unverified_evidence_is_also_gated(self):
        fid = self.finding()
        blind = FindingValidator(self.store)
        denied = {"vulnerability_class": "object_authorization", "owner_identity": "bob", "other_identity": "alice",
                  "object_reference": "order-7",
                  "owner_response": {"status_code": 200, "response_excerpt": "{}"},
                  "other_response": {"status_code": 403, "response_excerpt": "{}"}}
        self.assertEqual(blind.validate_finding(fid, denied, "validation-agent")["finding_status"], "needs_more_evidence")

    def test_inline_data_with_a_vault_is_refused_and_leaves_the_finding_untouched(self):
        fid = self.finding()
        inline = {"vulnerability_class": "object_authorization", "owner_identity": "bob", "other_identity": "alice",
                  "object_reference": "order-7",
                  "owner_response": {"status_code": 200, "response_excerpt": "{}"},
                  "other_response": {"status_code": 200, "response_excerpt": "{}"}}
        with self.assertRaises(ValidationError):
            self.validator.validate_finding(fid, inline, "validation-agent")
        status = self.store.connection.execute("SELECT status FROM findings WHERE finding_id=?", (fid,)).fetchone()
        self.assertEqual(status["status"], "validation_pending")

    def test_an_inconclusive_result_carries_its_evidence_request_to_the_caller(self):
        fid = self.finding()
        result = self.validator.validate_finding(fid, bola_request(self.vault, "eng", "inc", other="granted"),
                                                 "validation-agent")
        self.assertEqual(result["finding_status"], "needs_more_evidence")
        self.assertEqual(result["evidence_requests"][0]["kind"], "confirm_object_ownership")

    def test_a_bad_retest_cannot_degrade_a_validated_finding(self):
        fid = self.finding()
        self.validator.validate_finding(fid, bola_request(self.vault, "eng", "first"), "validation-agent")
        for attempt in (FindingValidator(self.store),                         # cannot resolve evidence at all
                        self.validator):                                       # resolves, but the references are bogus
            bogus = {"vulnerability_class": "object_authorization", "owner_identity": "bob", "other_identity": "alice",
                     "object_reference": "order-7",
                     "evidence": {"owner_response": "evidence_x", "other_response": "evidence_y"}}
            with self.assertRaises(ValidationError):
                attempt.retest_finding(fid, bogus, "validation-agent")
            status = self.store.connection.execute("SELECT status FROM findings WHERE finding_id=?", (fid,)).fetchone()
            self.assertEqual(status["status"], "validated")

    def test_a_genuine_retest_still_verifies_a_fix(self):
        fid = self.finding()
        self.validator.validate_finding(fid, bola_request(self.vault, "eng", "before"), "validation-agent")
        result = self.validator.retest_finding(fid, bola_request(self.vault, "eng", "after", other="denied"),
                                               "validation-agent")
        self.assertEqual((result["outcome"], result["finding_status"]), ("FIX_VERIFIED", "resolved"))


class ReportHonestyTests(ChainBase):
    def test_a_verified_finding_reports_its_evidence_chain(self):
        fid = self.finding()
        FindingValidator(self.store, self.vault).validate_finding(
            fid, bola_request(self.vault, "eng", "rep"), "validation-agent")
        report = build_finding_report(self.store, fid)
        self.assertTrue(report["validation"]["evidence_verified"])
        self.assertIn("vault-verified", report["confidence_and_limitations"])
        self.assertTrue(report["validation"]["records"][0]["evidence_hashes"])

    def test_a_pre_chain_record_is_reported_but_never_described_as_verified(self):
        fid = self.finding("legacy")
        # A historical validated finding whose validation record was computed on embedded data.
        engine = ExploitValidationEngine("eng", record_store=self.records)
        record = engine.validate({
            "vulnerability_class": "object_authorization", "finding_id": fid, "owner_identity": "bob",
            "other_identity": "alice", "object_reference": "order-7",
            "owner_response": {"status_code": 200, "response_excerpt": '{"id":1}'},
            "other_response": {"status_code": 200, "response_excerpt": '{"id":1}'}})
        self.store.record_finding_review(fid, "validation-agent", {
            "decision": "eligible_for_independent_validation", "supported_claims": [record.record_id],
            "refuted_claims": [], "inconclusive_claims": []}, record.to_dict())
        self.store.transition_finding(fid, "validated", "validation-agent", validation_notes="historic")
        report = build_finding_report(self.store, fid)
        self.assertFalse(report["validation"]["evidence_verified"])
        self.assertIn("NOT re-resolved", report["confidence_and_limitations"])
        self.assertTrue(report["validation"]["integrity_verified"])      # still a valid, untampered record


class FixedDefectsTests(unittest.TestCase):
    def test_response_fingerprints_ignore_whitespace_differences(self):
        # Regression: the normaliser used a raw string r"\\s+" (a literal backslash followed by
        # "s"), so non-JSON bodies differing only in whitespace never matched.
        self.assertEqual(response_fingerprint("<p>hello   world</p>\n"), response_fingerprint("<p>hello world</p>"))
        self.assertEqual(response_fingerprint('{"a": "x   y"}'), response_fingerprint('{"a":"x y"}'))
        self.assertNotEqual(response_fingerprint("<p>hello</p>"), response_fingerprint("<p>goodbye</p>"))

    def test_sqlite_error_signatures_are_recognised(self):
        # Regression: the pattern contained SQLite\\/JDBC (a literal backslash) and no SQLite signatures.
        for message in ("sqlite3.OperationalError: near \"'\": syntax error", "[SQLITE_ERROR] SQL error", "SQLite/JDBC driver"):
            sample = {"baseline": {"status_code": 200, "body_excerpt": "ok"},
                      "true_case": {"status_code": 500, "body_excerpt": message},
                      "false_case": {"status_code": 200, "body_excerpt": "ok"}}
            self.assertIn("database_error_signature_observed", analyze_sqli_pair(sample)["findings"], message)


if __name__ == "__main__":
    unittest.main()
