"""Regression tests for opaque auth-session propagation into the adaptive executor."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from core.pipeline.executor import PipelineExecutor, _validated_auth_sessions
from core.pipeline.runner import AssessmentPipeline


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

    def test_session_pair_creates_two_tasks_with_separate_auth_metadata(self):
        executor = PipelineExecutor.__new__(PipelineExecutor)
        executor.auth_sessions = {
            "owner": "sess_0123456789abcdef0123456789abcdef",
            "actor": "sess_abcdef0123456789abcdef0123456789",
        }
        executor.engagement_id = "eng"
        executor.AGENT = "pipeline"
        executor.workflow = Mock()
        executor.workflow.create_plan.return_value = [
            {"task_id": "task-owner"}, {"task_id": "task-actor"}]
        executor.store = SimpleNamespace(connection=object())
        executor._scope_subset = Mock(return_value=["https://app.example.test"])
        executor._manifest = Mock(side_effect=lambda name, plan, identity, hid: {"identity_label": identity})
        executor._pin = Mock(side_effect=lambda manifest: {"path": manifest["identity_label"] + ".json"})
        executor._close_task = Mock()
        executor._project = Mock()
        executor.audit = Mock()
        executor.engine = Mock()
        executor.engine.validate.return_value = SimpleNamespace(
            disposition="NOT_SUPPORTED", explanation="no difference", record_id="vr-1",
            evidence_requests=[])
        pair_result = {
            "status": "comparison_completed",
            "first_response": {"evidence_refs": ["owner-req", "owner-resp"], "execution_id": "exec-owner"},
            "second_response": {"evidence_refs": ["actor-req", "actor-resp"], "execution_id": "exec-actor"},
        }
        with (
            patch("core.pipeline.executor.execute_readonly_pair", return_value=pair_result) as pair_exec,
            patch("core.pipeline.executor.HypothesisStore.set_last_execution"),
        ):
            result = executor._execute_pair(
                {"hypothesis_id": "hyp-123456789"}, SimpleNamespace(
                    category="bfla", vulnerability_class="web-authorization-bac"),
                {"tool_id": "httpx"},
                {"url": "https://app.example.test/admin", "first_identity": "owner",
                 "second_identity": "actor", "baseline_role": "admin",
                 "comparison_role": "user", "function_reference": "GET /admin"})

        tasks = executor.workflow.create_plan.call_args.args[1]["tasks"]
        self.assertEqual(len(tasks), 2)
        self.assertEqual(tasks[0]["auth_identity_id"], "owner")
        self.assertEqual(tasks[0]["auth_session_id"], executor.auth_sessions["owner"])
        self.assertEqual(tasks[1]["auth_identity_id"], "actor")
        self.assertEqual(tasks[1]["auth_session_id"], executor.auth_sessions["actor"])
        self.assertEqual(pair_exec.call_args.kwargs["second_task_id"], "task-actor")
        self.assertEqual(pair_exec.call_args.kwargs["session_ids"],
                         (executor.auth_sessions["owner"], executor.auth_sessions["actor"]))
        self.assertEqual(result["task_ids"], ["task-owner", "task-actor"])

    def test_recovery_checks_both_task_ledgers_for_paired_session_execution(self):
        runner = AssessmentPipeline.__new__(AssessmentPipeline)
        runner.engagement_id = "eng"
        runner.ledger = Mock()
        runner.ledger.list.side_effect = [
            [{"status": "COMPLETED"}],
            [{"status": "RUNNING"}],
        ]
        self.assertEqual(
            runner._execution_status({"last_execution_id": "tasks:task-owner,task-actor"}),
            "RUNNING")
        runner.ledger.list.side_effect = [
            [{"status": "COMPLETED"}],
            [{"status": "COMPLETED"}],
        ]
        self.assertEqual(
            runner._execution_status({"last_execution_id": "tasks:task-owner,task-actor"}),
            "COMPLETED")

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
