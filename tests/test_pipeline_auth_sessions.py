"""Regression tests for opaque auth-session propagation into the adaptive executor."""
import unittest

from core.pipeline.executor import PipelineExecutor


class _NoHeaderIdentities:
    def secret_headers(self, identity):
        return None


class AuthSessionPropagationTests(unittest.TestCase):
    def setUp(self):
        self.executor = PipelineExecutor.__new__(PipelineExecutor)
        self.executor.identities = _NoHeaderIdentities()
        self.executor.auth_sessions = {"tester": "sess_0123456789abcdef"}

    def test_single_identity_session_counts_as_provisioned_credentials(self):
        self.assertTrue(self.executor._has_credentials("tester"))
        self.assertFalse(self.executor._has_credentials("anonymous"))

    def test_session_is_attached_as_opaque_task_metadata_only(self):
        fields = self.executor._auth_task_fields("tester")
        self.assertEqual(fields, {
            "auth_identity_id": "tester",
            "auth_session_id": "sess_0123456789abcdef",
            "authorized_identity_ids": ["tester"],
        })
        self.assertNotIn("Authorization", fields)
        self.assertNotIn("Cookie", fields)

    def test_paired_identity_comparison_does_not_reuse_one_task_session(self):
        result = self.executor._needs_credentials("tester", "admin")
        self.assertEqual(result["reason"], "paired_session_auth_requires_two_independent_tasks")
        self.assertTrue(result["needs"])

    def test_missing_identity_session_remains_an_evidence_request(self):
        result = self.executor._needs_credentials("anonymous")
        self.assertEqual(result["reason"], "identity_credentials_not_provisioned")


if __name__ == "__main__":
    unittest.main()
