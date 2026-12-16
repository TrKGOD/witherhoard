"""Regression tests for opaque auth-session propagation into the adaptive executor."""
import unittest

from core.pipeline.executor import PipelineExecutor, _validated_auth_sessions


class _NoHeaderIdentities:
    def secret_headers(self, identity):
        return None


class AuthSessionPropagationTests(unittest.TestCase):
    def setUp(self):
        self.executor = PipelineExecutor.__new__(PipelineExecutor)
        self.executor.identities = _NoHeaderIdentities()
        self.executor.auth_sessions = {"tester": "sess_0123456789abcdef0123456789abcdef"}

    def test_single_identity_session_counts_as_provisioned_credentials(self):
        self.assertTrue(self.executor._has_credentials("tester"))
        self.assertFalse(self.executor._has_credentials("anonymous"))

    def test_session_is_attached_as_opaque_task_metadata_only(self):
        fields = self.executor._auth_task_fields("tester")
        self.assertEqual(fields, {
            "auth_identity_id": "tester",
            "auth_session_id": "sess_0123456789abcdef0123456789abcdef",
            "authorized_identity_ids": ["tester"],
        })
        self.assertNotIn("Authorization", fields)
        self.assertNotIn("Cookie", fields)

    def test_paired_identity_comparison_accepts_two_distinct_sessions(self):
        self.executor.auth_sessions["admin"] = "sess_abcdef0123456789abcdef0123456789"
        self.assertIsNone(self.executor._needs_credentials("tester", "admin"))
        self.assertTrue(self.executor._identities_distinct("tester", "admin"))

    def test_paired_session_and_header_identity_fails_closed(self):
        class HeaderIdentity:
            def secret_headers(self, identity):
                return {"Authorization": "synthetic"} if identity == "admin" else None
        self.executor.identities = HeaderIdentity()
        result = self.executor._needs_credentials("tester", "admin")
        self.assertEqual(result["reason"], "paired_session_and_header_credentials_cannot_be_compared_safely")
        self.assertTrue(result["needs"])

    def test_same_session_cannot_be_reused_for_two_identities(self):
        with self.assertRaisesRegex(ValueError, "cannot be reused"):
            _validated_auth_sessions({
                "tester": "sess_0123456789abcdef0123456789abcdef",
                "admin": "sess_0123456789abcdef0123456789abcdef",
            }, {"tester", "admin"})

    def test_missing_identity_session_remains_an_evidence_request(self):
        result = self.executor._needs_credentials("anonymous")
        self.assertEqual(result["reason"], "identity_credentials_not_provisioned")

    def test_session_map_must_use_pre_authorized_identity_and_opaque_id(self):
        allowed = {"tester"}
        self.assertEqual(
            _validated_auth_sessions({"tester": "sess_0123456789abcdef0123456789abcdef"}, allowed),
            {"tester": "sess_0123456789abcdef0123456789abcdef"},
        )
        with self.assertRaisesRegex(ValueError, "not pre-authorized"):
            _validated_auth_sessions({"admin": "sess_0123456789abcdef0123456789abcdef"}, allowed)
        with self.assertRaisesRegex(ValueError, "opaque session ID"):
            _validated_auth_sessions({"tester": "Bearer literal-secret"}, allowed)


if __name__ == "__main__":
    unittest.main()
