"""Authentication and authorization testing: privilege ordering, tenancy, and auth oracles.

Two claims hold throughout, and most of these tests exist to defend them:

* **The control plane is the only authority.** A privilege level, a tenant and a role come from
  the operator's declaration on a ``control_plane`` node. Anything observed, inferred or absent
  leaves the relationship uncharacterised -- never assumed -- so application behaviour can
  neither grant privilege nor place an identity in a tenant.
* **No secret reaches a record.** The session oracle reads the cookie *attribute flags* the
  broker recorded (it redacts ``Set-Cookie`` itself), and the JWT oracle records the token's
  structure and never the token, a signature or a claim value.

Characterisation adds no attack path and sends no extra request: a horizontal escalation and a
cross-tenant access are the same paired comparison a BOLA path already proposes.
"""
from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

from core.auth.analysis import (JWT_WEAKNESSES, MAX_REASONABLE_LIFETIME_SECONDS,
                                METADATA_WEAKNESSES, OAUTH_REQUEST_WEAKNESSES,
                                SESSION_WEAKNESSES, AuthAnalysisError,
                                analyze_authorization_server_metadata, analyze_jwt,
                                analyze_oauth_authorization_request, analyze_session_cookies,
                                find_jwt)
from core.evidence import EvidenceVault
from core.graph import (AttackGraph, GraphIngestor, HORIZONTAL, LATERAL, VERTICAL,
                        crosses_tenant_boundary, highest_privilege_role,
                        identity_privilege_level, identity_tenant, privilege_relation,
                        propose_attack_paths, role_escalation, role_permission_inconsistencies,
                        role_privilege_level)
from core.planner.candidates import generate_candidates
from core.store import StateStore
from core.validation_engine import (INCONCLUSIVE, ORACLES, REFUTED, SUPPORTED,
                                    ExploitValidationEngine, EvidenceResolver, GraphFacts,
                                    OracleError, ValidationError, ValidationRecordStore)
from scripts.migrate import migrate

ORIGIN = "https://app.local:443"
SCOPE = {"allowed_domains": ["app.local"], "allowed_http_ports": [443, 80],
         "allowed_applications": [], "allowed_ips": [], "allowed_cidrs": [],
         "excluded_assets": []}


def _segment(payload) -> str:
    return base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")


def token(header, claims, signature="c2ln") -> str:
    return _segment(header) + "." + _segment(claims) + "." + signature


class SessionAnalysisTests(unittest.TestCase):
    def test_every_missing_attribute_is_named(self):
        analysis = analyze_session_cookies([[]])
        self.assertEqual(analysis["weaknesses"],
                         ["missing_httponly", "missing_samesite", "missing_secure"])
        self.assertEqual(analysis["cookies"], 1)

    def test_a_well_configured_cookie_has_no_weakness(self):
        analysis = analyze_session_cookies([["httponly", "samesite=lax", "secure"]])
        self.assertEqual(analysis["weaknesses"], [])

    def test_samesite_none_is_distinguished_from_samesite_absent(self):
        self.assertEqual(analyze_session_cookies([["httponly", "samesite=none", "secure"]])
                         ["weaknesses"], ["samesite_none"])
        self.assertEqual(analyze_session_cookies([["httponly", "secure"]])["weaknesses"],
                         ["missing_samesite"])

    def test_each_cookie_is_reported_separately(self):
        analysis = analyze_session_cookies([["httponly", "samesite=lax", "secure"], ["secure"]])
        self.assertEqual([entry["weaknesses"] for entry in analysis["per_cookie"]],
                         [[], ["missing_httponly", "missing_samesite"]])

    def test_absent_flags_are_an_error_rather_than_a_clean_bill(self):
        with self.assertRaises(AuthAnalysisError):
            analyze_session_cookies(None)

    def test_the_vocabulary_is_closed(self):
        for entry in ([[]], [["secure"]], [["httponly", "samesite=none"]]):
            for weakness in analyze_session_cookies(entry)["weaknesses"]:
                self.assertIn(weakness, SESSION_WEAKNESSES)


class JwtAnalysisTests(unittest.TestCase):
    def test_alg_none_is_named(self):
        analysis = analyze_jwt(token({"alg": "none"}, {"iss": "x", "aud": "y", "exp": 1, "iat": 0},
                                     signature=""))
        self.assertIn("alg_none", analysis["weaknesses"])

    def test_a_signed_algorithm_with_no_signature_is_the_same_unsafe_shape(self):
        analysis = analyze_jwt(token({"alg": "RS256"},
                                     {"iss": "x", "aud": "y", "exp": 1, "iat": 0}, signature=""))
        self.assertIn("alg_none", analysis["weaknesses"])

    def test_a_symmetric_signature_is_named(self):
        analysis = analyze_jwt(token({"alg": "HS256"},
                                     {"iss": "x", "aud": "y", "exp": 60, "iat": 0}))
        self.assertEqual(analysis["weaknesses"], ["symmetric_signature"])

    def test_a_missing_expiry_and_an_excessive_lifetime_are_different_findings(self):
        self.assertIn("missing_exp",
                      analyze_jwt(token({"alg": "RS256"}, {"iss": "x", "aud": "y"}))["weaknesses"])
        long_lived = analyze_jwt(token({"alg": "RS256"}, {
            "iss": "x", "aud": "y", "iat": 0, "exp": MAX_REASONABLE_LIFETIME_SECONDS + 1}))
        self.assertIn("excessive_lifetime", long_lived["weaknesses"])
        self.assertEqual(long_lived["lifetime_seconds"], MAX_REASONABLE_LIFETIME_SECONDS + 1)

    def test_a_sound_token_has_no_weakness(self):
        analysis = analyze_jwt(token({"alg": "RS256", "kid": "k1"},
                                     {"iss": "https://idp.local", "aud": "app", "iat": 0,
                                      "exp": 900}))
        self.assertEqual(analysis["weaknesses"], [])
        self.assertTrue(analysis["header"]["kid_present"])

    def test_no_claim_value_and_no_token_is_ever_returned(self):
        secret = "sensitive-subject-value"
        analysis = analyze_jwt(token({"alg": "HS256", "kid": "../../etc/passwd"},
                                     {"sub": secret, "email": "a@b.test", "iss": "i",
                                      "aud": "a", "iat": 0, "exp": 60}))
        rendered = json.dumps(analysis)
        self.assertNotIn(secret, rendered)
        self.assertNotIn("a@b.test", rendered)
        self.assertNotIn("etc/passwd", rendered)
        self.assertEqual(analysis["claims_present"], ["aud", "email", "exp", "iat", "iss", "sub"])

    def test_something_that_is_not_a_token_is_unparseable_not_insecure(self):
        for value in ("", "not.a.jwt", "a.b", None, 7):
            self.assertEqual(analyze_jwt(value)["weaknesses"], ["unparseable"])

    def test_a_token_is_found_in_a_response_body(self):
        good = token({"alg": "RS256"}, {"iss": "i", "aud": "a", "iat": 0, "exp": 60})
        body = json.dumps({"token_type": "Bearer", "access_token": good, "expires_in": 60})
        self.assertEqual(find_jwt(body), good)
        self.assertIsNone(find_jwt(json.dumps({"token_type": "Bearer"})))

    def test_the_vocabulary_is_closed(self):
        analysis = analyze_jwt(token({"alg": "none"}, {}))
        for weakness in analysis["weaknesses"]:
            self.assertIn(weakness, JWT_WEAKNESSES)


class OAuthAnalysisTests(unittest.TestCase):
    def test_a_request_missing_state_and_pkce_is_named(self):
        analysis = analyze_oauth_authorization_request(
            "https://idp.local/authorize?response_type=code&client_id=app"
            "&redirect_uri=https%3A%2F%2Fidp.local%2Fcb")
        self.assertEqual(analysis["weaknesses"], ["missing_pkce", "missing_state"])

    def test_a_plain_code_challenge_is_distinguished_from_a_missing_one(self):
        analysis = analyze_oauth_authorization_request(
            "https://idp.local/authorize?response_type=code&state=s&code_challenge=c"
            "&code_challenge_method=plain")
        self.assertEqual(analysis["weaknesses"], ["plain_code_challenge"])

    def test_an_implicit_flow_is_named(self):
        analysis = analyze_oauth_authorization_request(
            "https://idp.local/authorize?response_type=token&state=s&code_challenge=c"
            "&code_challenge_method=S256")
        self.assertEqual(analysis["weaknesses"], ["implicit_flow"])

    def test_a_redirect_to_another_host_is_named(self):
        analysis = analyze_oauth_authorization_request(
            "https://idp.local/authorize?response_type=code&state=s&code_challenge=c"
            "&code_challenge_method=S256&redirect_uri=https%3A%2F%2Felsewhere.test%2Fcb")
        self.assertEqual(analysis["weaknesses"], ["cross_origin_redirect_uri"])

    def test_a_sound_request_has_no_weakness(self):
        analysis = analyze_oauth_authorization_request(
            "https://idp.local/authorize?response_type=code&state=s&code_challenge=c"
            "&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fidp.local%2Fcb")
        self.assertEqual(analysis["weaknesses"], [])
        for weakness in OAUTH_REQUEST_WEAKNESSES:
            self.assertNotIn(weakness, analysis["weaknesses"])

    def test_a_missing_url_is_an_error(self):
        with self.assertRaises(AuthAnalysisError):
            analyze_oauth_authorization_request("")


class MetadataAnalysisTests(unittest.TestCase):
    SOUND = {"issuer": "https://idp.local", "jwks_uri": "https://idp.local/jwks",
             "code_challenge_methods_supported": ["S256"], "response_types_supported": ["code"],
             "id_token_signing_alg_values_supported": ["RS256"],
             "token_endpoint_auth_methods_supported": ["private_key_jwt"]}

    def test_a_sound_document_has_no_weakness(self):
        self.assertEqual(analyze_authorization_server_metadata(self.SOUND)["weaknesses"], [])

    def test_each_weakness_is_detected(self):
        cases = {
            "pkce_unsupported": {"code_challenge_methods_supported": []},
            "pkce_plain_only": {"code_challenge_methods_supported": ["plain"]},
            "implicit_flow_supported": {"response_types_supported": ["code", "token"]},
            "id_token_alg_none": {"id_token_signing_alg_values_supported": ["none"]},
            "id_token_symmetric_alg": {"id_token_signing_alg_values_supported": ["HS256"]},
            "missing_jwks_uri": {"jwks_uri": None},
            "token_endpoint_auth_none": {"token_endpoint_auth_methods_supported": ["none"]},
        }
        for weakness, override in cases.items():
            document = {**self.SOUND, **override}
            self.assertIn(weakness, analyze_authorization_server_metadata(document)["weaknesses"],
                          weakness)

    def test_an_issuer_mismatch_needs_the_operators_expectation(self):
        self.assertNotIn("issuer_mismatch",
                         analyze_authorization_server_metadata(self.SOUND)["weaknesses"])
        self.assertIn("issuer_mismatch", analyze_authorization_server_metadata(
            self.SOUND, expected_issuer="https://other.local")["weaknesses"])

    def test_a_json_string_is_accepted_and_junk_is_refused(self):
        self.assertEqual(analyze_authorization_server_metadata(
            json.dumps(self.SOUND))["weaknesses"], [])
        with self.assertRaises(AuthAnalysisError):
            analyze_authorization_server_metadata("not json")
        with self.assertRaises(AuthAnalysisError):
            analyze_authorization_server_metadata("[1, 2]")

    def test_the_vocabulary_is_closed(self):
        document = {"issuer": "https://idp.local", "response_types_supported": ["token"]}
        for weakness in analyze_authorization_server_metadata(document)["weaknesses"]:
            self.assertIn(weakness, METADATA_WEAKNESSES)


class ControlPlaneBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "state.sqlite3")
        migrate(self.db)
        self.store = StateStore(self.db)
        self.store.create_engagement("eng", "AUTHZ-LAB", SCOPE, {}, status="active")
        self.graph = AttackGraph(self.store.connection, "eng")
        self.ing = GraphIngestor(self.graph)

    def tearDown(self):
        self.store.close()
        try:
            self.tmp.cleanup()
        except (PermissionError, OSError):
            pass


class PrivilegeAndTenancyTests(ControlPlaneBase):
    def test_a_declared_privilege_level_is_read_back(self):
        self.ing.register_role("admin", privilege_level=10)
        self.ing.register_role("member", privilege_level=1)
        self.assertEqual(role_privilege_level(self.graph, "admin"), 10)
        self.assertEqual(role_privilege_level(self.graph, "member"), 1)

    def test_an_undeclared_level_is_none_rather_than_zero(self):
        self.ing.register_role("member")
        self.assertIsNone(role_privilege_level(self.graph, "member"))
        self.ing.grant_role("alice", "member")
        self.assertIsNone(identity_privilege_level(self.graph, "alice"))

    def test_an_observed_role_grants_no_privilege_level(self):
        # The application appearing to have a role is not the operator declaring one.
        self.graph.upsert_node("role", "ghost-admin", attributes={"privilege_level": 99},
                               trust="observed")
        self.assertIsNone(role_privilege_level(self.graph, "ghost-admin"))

    def test_an_identity_takes_the_highest_level_of_its_roles(self):
        self.ing.register_role("admin", privilege_level=10)
        self.ing.register_role("member", privilege_level=1)
        self.ing.grant_role("alice", "member")
        self.ing.grant_role("alice", "admin")
        self.assertEqual(identity_privilege_level(self.graph, "alice"), 10)

    def test_a_tenant_is_a_declaration_not_an_observation(self):
        self.ing.register_identity("alice", tenant="acme")
        self.assertEqual(identity_tenant(self.graph, "alice"), "acme")
        self.graph.upsert_node("identity", "mallory", attributes={"tenant": "acme"},
                               trust="observed")
        self.assertIsNone(identity_tenant(self.graph, "mallory"))

    def test_identities_at_the_same_level_are_a_horizontal_pair(self):
        self.ing.register_role("member", privilege_level=1)
        for who in ("alice", "bob"):
            self.ing.grant_role(who, "member")
        self.assertEqual(privilege_relation(self.graph, "alice", "bob")["relation"], HORIZONTAL)

    def test_reaching_a_higher_level_is_vertical_and_the_reverse_is_lateral(self):
        self.ing.register_role("admin", privilege_level=10)
        self.ing.register_role("member", privilege_level=1)
        self.ing.grant_role("alice", "member")
        self.ing.grant_role("root", "admin")
        self.assertEqual(privilege_relation(self.graph, "alice", "root")["relation"], VERTICAL)
        self.assertEqual(privilege_relation(self.graph, "root", "alice")["relation"], LATERAL)

    def test_an_uncharacterisable_pair_says_so_instead_of_guessing(self):
        self.ing.register_identity("alice")
        self.ing.register_identity("bob")
        relation = privilege_relation(self.graph, "alice", "bob")
        self.assertIsNone(relation["relation"])
        self.assertIn("no operator-declared privilege level", relation["reason"])
        tenancy = crosses_tenant_boundary(self.graph, "alice", "bob")
        self.assertIsNone(tenancy["crosses"])

    def test_a_tenant_crossing_is_reported_only_when_both_sides_are_declared(self):
        self.ing.register_identity("alice", tenant="acme")
        self.ing.register_identity("bob", tenant="globex")
        self.ing.register_identity("carol", tenant="acme")
        self.assertTrue(crosses_tenant_boundary(self.graph, "alice", "bob")["crosses"])
        self.assertFalse(crosses_tenant_boundary(self.graph, "alice", "carol")["crosses"])
        self.ing.register_identity("dave")
        self.assertIsNone(crosses_tenant_boundary(self.graph, "alice", "dave")["crosses"])

    def test_role_escalation_orders_the_actor_against_the_restricted_role(self):
        self.ing.register_role("admin", privilege_level=10)
        self.ing.register_role("member", privilege_level=1)
        self.ing.grant_role("alice", "member")
        self.assertEqual(role_escalation(self.graph, "alice", "admin")["relation"], VERTICAL)
        self.assertEqual(role_escalation(self.graph, "alice", "member")["relation"], HORIZONTAL)

    def test_the_most_privileged_role_is_chosen_and_order_is_stable_without_levels(self):
        self.ing.register_role("admin", privilege_level=10)
        self.ing.register_role("auditor", privilege_level=5)
        self.assertEqual(highest_privilege_role(self.graph, ["auditor", "admin"]), "admin")
        self.ing.register_role("zeta")
        self.ing.register_role("alpha")
        self.assertEqual(highest_privilege_role(self.graph, ["zeta", "alpha"]), "alpha")
        self.assertIsNone(highest_privilege_role(self.graph, []))


class ModelConsistencyTests(ControlPlaneBase):
    def test_a_role_without_a_privilege_level_is_reported_as_untestable_ordering(self):
        self.ing.register_role("member")
        kinds = [item["kind"] for item in role_permission_inconsistencies(self.graph)]
        self.assertIn("role_without_privilege_level", kinds)

    def test_a_grant_with_no_permission_behind_it_is_reported(self):
        endpoint = self.ing.register_endpoint("GET", ORIGIN, "/admin")
        self.ing.register_role("admin", privilege_level=10)
        self.ing.authorize_role_access("admin", endpoint)
        found = [item for item in role_permission_inconsistencies(self.graph)
                 if item["kind"] == "role_grants_access_without_permission"]
        self.assertEqual([item["subject"] for item in found], ["admin"])

    def test_a_permission_that_reaches_no_function_is_reported(self):
        self.ing.register_role("auditor", permissions=["read:all"], privilege_level=5)
        found = [item for item in role_permission_inconsistencies(self.graph)
                 if item["kind"] == "permission_grants_no_function"]
        self.assertEqual([item["subject"] for item in found], ["auditor"])

    def test_a_function_granted_across_levels_is_not_restricted_by_the_higher_grant(self):
        endpoint = self.ing.register_endpoint("GET", ORIGIN, "/admin/reports")
        self.ing.register_role("admin", permissions=["read:all"], privilege_level=10)
        self.ing.register_role("member", permissions=["read:own"], privilege_level=1)
        self.ing.authorize_role_access("admin", endpoint)
        self.ing.authorize_role_access("member", endpoint)
        found = [item for item in role_permission_inconsistencies(self.graph)
                 if item["kind"] == "function_granted_across_privilege_levels"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["levels"], [1, 10])
        self.assertEqual(found[0]["severity_hint"], "medium")

    def test_an_identity_holding_roles_of_different_privilege_is_reported(self):
        self.ing.register_role("admin", permissions=["p"], privilege_level=10)
        self.ing.register_role("member", permissions=["q"], privilege_level=1)
        self.ing.grant_role("alice", "admin")
        self.ing.grant_role("alice", "member")
        found = [item for item in role_permission_inconsistencies(self.graph)
                 if item["kind"] == "identity_holds_roles_of_different_privilege"]
        self.assertEqual([item["subject"] for item in found], ["alice"])

    def test_identical_roles_with_different_declared_access_is_reported(self):
        a = self.ing.register_endpoint("GET", ORIGIN, "/a")
        b = self.ing.register_endpoint("GET", ORIGIN, "/b")
        self.ing.register_role("member", permissions=["read"], privilege_level=1)
        for who in ("alice", "bob"):
            self.ing.grant_role(who, "member")
        self.ing.authorize_access("alice", a)
        self.ing.authorize_access("bob", a)
        self.ing.authorize_access("bob", b)
        found = [item for item in role_permission_inconsistencies(self.graph)
                 if item["kind"] == "same_roles_different_declared_access"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["roles"], ["member"])

    def test_a_consistent_model_reports_nothing(self):
        endpoint = self.ing.register_endpoint("GET", ORIGIN, "/admin")
        self.ing.register_role("admin", permissions=["read:all"], privilege_level=10)
        self.ing.authorize_role_access("admin", endpoint)
        self.assertEqual(role_permission_inconsistencies(self.graph), [])

    def test_an_observed_role_is_not_part_of_the_declared_model(self):
        self.graph.upsert_node("role", "observed-role", trust="observed")
        self.assertEqual(role_permission_inconsistencies(self.graph), [])


class CharacterisationTests(ControlPlaneBase):
    def _bola_surface(self, *, actor_tenant=None, owner_tenant=None, level=1):
        self.ing.register_role("member", privilege_level=level)
        self.ing.register_identity("alice", tenant=actor_tenant)
        self.ing.register_identity("bob", tenant=owner_tenant)
        self.ing.grant_role("alice", "member")
        self.ing.grant_role("bob", "member")
        endpoint = self.ing.register_endpoint("GET", ORIGIN, "/api/orders/{id}")
        obj = self.graph.upsert_node("object", "order-7", trust="control_plane")
        self.graph.upsert_edge(endpoint, "REFERENCES", obj, trust="observed")
        self.ing.declare_object_owner("order-7", "bob")
        self.ing.observe_access("alice", endpoint)
        return endpoint

    def _bola_candidates(self):
        """The path-derived BOLA hypotheses only.

        ``generate_candidates`` also emits an endpoint-level BOLA hypothesis for any endpoint that
        references an object -- that branch predates characterisation and is deliberately left
        alone, so the path-derived one is picked out by the ownership precondition it carries.
        """
        return [candidate for candidate in generate_candidates(self.graph, "eng")
                if candidate.category == "idor_bola"
                and any("owned by" in note for note in candidate.preconditions)]

    def test_characterisation_adds_no_path(self):
        self._bola_surface()
        paths = propose_attack_paths(self.graph)
        self.assertEqual([path["category"] for path in paths], ["cross_identity_object_access"])
        # One path in, one path out: a horizontal escalation and a cross-tenant access are the
        # same paired comparison, so characterising them spends no extra request.
        self.assertEqual(len(self._bola_candidates()), 1)
        untouched = [c for c in generate_candidates(self.graph, "eng")
                     if c.category == "idor_bola" and not c.preconditions]
        self.assertEqual(len(untouched), 1)

    def test_a_pair_at_the_same_level_is_horizontal_escalation(self):
        self._bola_surface()
        [path] = propose_attack_paths(self.graph)
        detail = path["authorization_characterisation"]
        self.assertEqual(detail["escalation"], HORIZONTAL)
        self.assertEqual(detail["actor_privilege_level"], 1)

    def test_a_declared_tenant_crossing_is_named_and_raises_the_risk(self):
        self._bola_surface(actor_tenant="acme", owner_tenant="globex")
        [path] = propose_attack_paths(self.graph)
        self.assertTrue(path["authorization_characterisation"]["crosses_tenant_boundary"])
        [candidate] = self._bola_candidates()
        self.assertEqual(candidate.risk, "critical")
        self.assertTrue(any("tenant boundary" in note for note in candidate.preconditions))

    def test_the_same_tenant_is_stated_rather_than_left_blank(self):
        self._bola_surface(actor_tenant="acme", owner_tenant="acme")
        [path] = propose_attack_paths(self.graph)
        self.assertFalse(path["authorization_characterisation"]["crosses_tenant_boundary"])
        [candidate] = self._bola_candidates()
        self.assertTrue(any("same declared tenant" in note for note in candidate.preconditions))
        self.assertEqual(candidate.risk, "high")

    def test_an_undeclared_model_leaves_the_path_uncharacterised_and_says_why(self):
        self.ing.register_identity("alice")
        self.ing.register_identity("bob")
        endpoint = self.ing.register_endpoint("GET", ORIGIN, "/api/orders/{id}")
        obj = self.graph.upsert_node("object", "order-7", trust="control_plane")
        self.graph.upsert_edge(endpoint, "REFERENCES", obj, trust="observed")
        self.ing.declare_object_owner("order-7", "bob")
        self.ing.observe_access("alice", endpoint)
        [path] = propose_attack_paths(self.graph)
        detail = path["authorization_characterisation"]
        self.assertIsNone(detail["escalation"])
        self.assertIsNone(detail["crosses_tenant_boundary"])
        self.assertEqual(len(detail["undeclared"]), 2)
        [candidate] = self._bola_candidates()
        self.assertEqual(candidate.risk, "high")
        self.assertTrue(any("not characterised" in note for note in candidate.preconditions))

    def test_a_function_restricted_to_a_higher_role_is_vertical_escalation(self):
        self.ing.register_role("admin", privilege_level=10)
        self.ing.register_role("member", privilege_level=1)
        self.ing.grant_role("alice", "member")
        endpoint = self.ing.register_endpoint("GET", ORIGIN, "/admin/users")
        self.ing.authorize_role_access("admin", endpoint)
        self.ing.observe_access("alice", endpoint)
        [path] = [p for p in propose_attack_paths(self.graph)
                  if p["category"] == "function_level_privilege_escalation"]
        self.assertEqual(path["authorization_characterisation"]["escalation"], VERTICAL)
        [candidate] = [c for c in generate_candidates(self.graph, "eng") if c.category == "bfla"]
        self.assertEqual(candidate.risk, "critical")
        self.assertTrue(any("vertical" in note for note in candidate.preconditions))

    def test_a_lateral_role_the_actor_lacks_is_not_an_escalation(self):
        self.ing.register_role("support", privilege_level=1)
        self.ing.register_role("member", privilege_level=1)
        self.ing.grant_role("alice", "member")
        endpoint = self.ing.register_endpoint("GET", ORIGIN, "/support/queue")
        self.ing.authorize_role_access("support", endpoint)
        self.ing.observe_access("alice", endpoint)
        [path] = [p for p in propose_attack_paths(self.graph)
                  if p["category"] == "function_level_privilege_escalation"]
        self.assertEqual(path["authorization_characterisation"]["escalation"], HORIZONTAL)
        [candidate] = [c for c in generate_candidates(self.graph, "eng") if c.category == "bfla"]
        self.assertEqual(candidate.risk, "high")


class AuthOracleTests(unittest.TestCase):
    """The four new oracles, through the engine, on evidence resolved from the vault."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "state.sqlite3")
        migrate(self.db)
        self.store = StateStore(self.db)
        self.store.create_engagement("eng", "AUTH", SCOPE, {}, status="active")
        self.vault = EvidenceVault(self.store, self.root)
        self.records = ValidationRecordStore(self.store.connection, "eng")
        self.engine = ExploitValidationEngine(
            "eng", record_store=self.records,
            resolver=EvidenceResolver(self.vault, "eng"),
            facts=GraphFacts(AttackGraph(self.store.connection, "eng")))

    def tearDown(self):
        self.store.close()
        try:
            self.tmp.cleanup()
        except (PermissionError, OSError):
            pass

    def _response(self, name, payload):
        return self.vault.capture("eng", "http_response", name + ".json",
                                  json.dumps(payload).encode(), "recon-agent",
                                  redacted=True)["evidence_id"]

    def _request(self, name, payload):
        return self.vault.capture("eng", "http_request", name + ".json",
                                  json.dumps(payload).encode(), "recon-agent",
                                  redacted=True)["evidence_id"]

    def test_the_registry_carries_the_four_new_classes(self):
        for name in ("session_management", "jwt", "oauth2", "oidc"):
            self.assertIn(name, ORACLES)

    def test_a_missing_cookie_attribute_is_supported_and_a_present_one_refuted(self):
        evidence = self._response("login", {
            "url": ORIGIN + "/login", "status": 200, "headers": {"set-cookie": "[REDACTED]"},
            "cookie_security_flags": [["httponly"]], "body": ""})
        record = self.engine.validate({"vulnerability_class": "session_management",
                                       "evidence": {"response": evidence},
                                       "weakness": "missing_secure"})
        self.assertEqual(record.disposition, SUPPORTED)
        sound = self._response("login2", {
            "url": ORIGIN + "/login", "status": 200, "headers": {},
            "cookie_security_flags": [["httponly", "samesite=lax", "secure"]], "body": ""})
        record = self.engine.validate({"vulnerability_class": "session_management",
                                       "evidence": {"response": sound},
                                       "weakness": "missing_secure"})
        self.assertEqual(record.disposition, REFUTED)

    def test_a_response_that_sets_no_cookie_is_inconclusive_not_a_clean_bill(self):
        evidence = self._response("page", {"url": ORIGIN + "/", "status": 200, "headers": {},
                                           "cookie_security_flags": [], "body": "hello"})
        record = self.engine.validate({"vulnerability_class": "session_management",
                                       "evidence": {"response": evidence},
                                       "weakness": "missing_secure"})
        self.assertEqual(record.disposition, INCONCLUSIVE)
        self.assertTrue(record.evidence_requests)

    def test_an_artifact_without_recorded_flags_cannot_confirm_anything(self):
        # An artifact captured before cookie flags were recorded has None, not an empty list.
        evidence = self._response("old", {"url": ORIGIN + "/", "status": 200, "headers": {},
                                          "body": ""})
        record = self.engine.validate({"vulnerability_class": "session_management",
                                       "evidence": {"response": evidence},
                                       "weakness": "missing_secure"})
        self.assertEqual(record.disposition, INCONCLUSIVE)

    def test_an_unknown_weakness_is_refused_rather_than_guessed(self):
        evidence = self._response("login3", {
            "url": ORIGIN + "/login", "status": 200, "headers": {},
            "cookie_security_flags": [["httponly"]], "body": ""})
        with self.assertRaises((OracleError, ValidationError)):
            self.engine.validate({"vulnerability_class": "session_management",
                                  "evidence": {"response": evidence},
                                  "weakness": "cookie_is_bad"})

    def test_a_jwt_weakness_is_judged_from_the_response_and_the_token_is_not_recorded(self):
        secret = token({"alg": "HS256"}, {"sub": "do-not-record", "iss": "i", "aud": "a",
                                          "iat": 0, "exp": 60})
        evidence = self._response("token", {
            "url": ORIGIN + "/oauth/token", "status": 200, "headers": {},
            "body": json.dumps({"access_token": secret, "token_type": "Bearer"})})
        record = self.engine.validate({"vulnerability_class": "jwt",
                                       "evidence": {"response": evidence},
                                       "weakness": "symmetric_signature"})
        self.assertEqual(record.disposition, SUPPORTED)
        rendered = json.dumps(record.to_dict())
        self.assertNotIn(secret, rendered)
        self.assertNotIn("do-not-record", rendered)
        self.assertFalse(record.to_dict()["comparison"]["token_recorded"])

    def test_a_response_with_no_token_is_inconclusive(self):
        evidence = self._response("empty", {"url": ORIGIN + "/", "status": 200, "headers": {},
                                            "body": json.dumps({"token_type": "Bearer"})})
        record = self.engine.validate({"vulnerability_class": "jwt",
                                       "evidence": {"response": evidence},
                                       "weakness": "alg_none"})
        self.assertEqual(record.disposition, INCONCLUSIVE)

    def test_an_authorization_request_is_judged_from_the_url_the_broker_recorded(self):
        evidence = self._request("authorize", {
            "request_id": "r1", "method": "GET",
            "url": "https://app.local/authorize?response_type=code&client_id=app",
            "headers": {}, "body": None, "identity": "alice"})
        record = self.engine.validate({"vulnerability_class": "oauth2",
                                       "evidence": {"request": evidence},
                                       "weakness": "missing_state"})
        self.assertEqual(record.disposition, SUPPORTED)

    def test_discovery_metadata_is_judged_from_the_document(self):
        document = {"issuer": "https://app.local", "jwks_uri": "https://app.local/jwks",
                    "code_challenge_methods_supported": [], "response_types_supported": ["code"],
                    "id_token_signing_alg_values_supported": ["RS256"],
                    "token_endpoint_auth_methods_supported": ["private_key_jwt"]}
        evidence = self._response("meta", {
            "url": "https://app.local/.well-known/openid-configuration", "status": 200,
            "headers": {}, "body": json.dumps(document)})
        record = self.engine.validate({"vulnerability_class": "oidc",
                                       "evidence": {"response": evidence},
                                       "weakness": "pkce_unsupported"})
        self.assertEqual(record.disposition, SUPPORTED)
        self.assertTrue(record.evidence_verified)

    def test_an_issuer_mismatch_records_that_the_caller_declared_the_expectation(self):
        document = {"issuer": "https://elsewhere.local", "jwks_uri": "https://x/jwks",
                    "code_challenge_methods_supported": ["S256"],
                    "response_types_supported": ["code"],
                    "id_token_signing_alg_values_supported": ["RS256"],
                    "token_endpoint_auth_methods_supported": ["private_key_jwt"]}
        evidence = self._response("meta2", {
            "url": "https://app.local/.well-known/openid-configuration", "status": 200,
            "headers": {}, "body": json.dumps(document)})
        record = self.engine.validate({"vulnerability_class": "oidc",
                                       "evidence": {"response": evidence},
                                       "weakness": "issuer_mismatch",
                                       "expected_issuer": "https://app.local"})
        self.assertEqual(record.disposition, SUPPORTED)
        self.assertTrue(record.to_dict()["comparison"]["expected_issuer_declared_by_caller"])

    def test_inline_evidence_is_refused_for_every_new_class(self):
        evidence = self._response("inline", {"url": ORIGIN + "/", "status": 200, "headers": {},
                                             "cookie_security_flags": [["secure"]], "body": "{}"})
        for vulnerability_class, inline in (("session_management", "cookie_security_flags"),
                                            ("jwt", "response_body"),
                                            ("oidc", "response_body")):
            with self.assertRaises(ValidationError):
                self.engine.validate({"vulnerability_class": vulnerability_class,
                                      "evidence": {"response": evidence},
                                      "weakness": "missing_secure", inline: "anything"})

    def test_a_record_for_a_new_class_verifies_and_is_tamper_evident(self):
        evidence = self._response("login4", {
            "url": ORIGIN + "/login", "status": 200, "headers": {},
            "cookie_security_flags": [[]], "body": ""})
        record = self.engine.validate({"vulnerability_class": "session_management",
                                       "evidence": {"response": evidence},
                                       "weakness": "missing_httponly"})
        self.assertTrue(self.records.verify(record.record_id))
        self.store.connection.execute(
            "UPDATE validation_records SET disposition='REFUTED' WHERE record_id=?",
            (record.record_id,))
        self.store.connection.commit()
        self.assertFalse(self.records.verify(record.record_id))


if __name__ == "__main__":
    unittest.main()
