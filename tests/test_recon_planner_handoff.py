"""Recon-derived planner handoff tests."""
import tempfile
import unittest
from pathlib import Path

from scripts.migrate import migrate
from core.store import StateStore
from core.graph import AttackGraph
from core.planner import PolicyValidator, generate_candidates


class ReconPlannerHandoffTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "state.sqlite3")
        migrate(self.db)
        self.store = StateStore(self.db)
        self.store.create_engagement(
            "eng", "RECON-LAB",
            {"allowed_domains": ["app.local"], "allowed_http_ports": [443, 80],
             "allowed_applications": [], "allowed_ips": [], "allowed_cidrs": [],
             "excluded_assets": []},
            {"execution_enabled": True, "authorization_verified": True,
             "allowed_test_classes": ["web-authentication-session"],
             "prohibited_test_classes": [],
             "human_approval_required_for_state_changes": True},
            status="active")
        self.graph = AttackGraph(self.store.connection, "eng")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _endpoint(self, method="GET"):
        key = f"{method} https://app.local/login"
        return self.graph.upsert_node(
            "endpoint", key,
            attributes={"origin": "https://app.local", "path": "/login",
                        "method": method,
                        "recon_leads": [{"category": "authentication_session",
                                         "status": "investigation_lead_not_a_finding"}]},
            trust="observed")

    def test_login_route_generates_auth_candidate_but_requires_authorized_identity(self):
        endpoint_id = self._endpoint()
        candidates = generate_candidates(self.graph, "eng")
        auth = [candidate for candidate in candidates
                if candidate.category == "authentication_session"]
        self.assertEqual(len(auth), 1)
        validator = PolicyValidator(
            {"allowed_domains": ["app.local"], "allowed_http_ports": [443, 80],
             "allowed_applications": [], "allowed_ips": [], "allowed_cidrs": [],
             "excluded_assets": []},
            {"allowed_test_classes": ["web-authentication-session"],
             "prohibited_test_classes": [], "human_approval_required_for_state_changes": True},
            self.graph)
        self.assertEqual(validator.validate(auth[0]),
                         ("BLOCKED", "authentication_test_identity_required"))

        identity_id = self.graph.upsert_node("identity", "approved-test-user", trust="control_plane")
        self.graph.upsert_edge(identity_id, "OBSERVED_ACCESS", endpoint_id, trust="control_plane")
        candidates = generate_candidates(self.graph, "eng")
        auth = [candidate for candidate in candidates
                if candidate.category == "authentication_session"]
        self.assertEqual(len(auth), 1)
        self.assertEqual(auth[0].required_identity, "approved-test-user")
        self.assertEqual(validator.validate(auth[0]), ("READY", None))

    def test_post_login_auth_candidate_waits_for_state_change_approval(self):
        endpoint_id = self._endpoint("POST")
        identity_id = self.graph.upsert_node("identity", "approved-test-user", trust="control_plane")
        self.graph.upsert_edge(identity_id, "OBSERVED_ACCESS", endpoint_id, trust="control_plane")
        auth = [candidate for candidate in generate_candidates(self.graph, "eng")
                if candidate.category == "authentication_session"]
        self.assertEqual(len(auth), 1)
        validator = PolicyValidator(
            {"allowed_domains": ["app.local"], "allowed_http_ports": [443, 80],
             "allowed_applications": [], "allowed_ips": [], "allowed_cidrs": [],
             "excluded_assets": []},
            {"allowed_test_classes": ["web-authentication-session"],
             "prohibited_test_classes": [], "human_approval_required_for_state_changes": True},
            self.graph)
        self.assertEqual(validator.validate(auth[0]),
                         ("BLOCKED", "awaiting_operator_approval_for_state_change"))


if __name__ == "__main__":
    unittest.main()
