"""CLI authorization gates for operator-managed authentication identities."""
import json
import sqlite3
import unittest

from scripts.auth import _authorized_identity


class _Store:
    def __init__(self, connection):
        self.connection = connection


class _Workflow:
    def __init__(self, connection):
        self.store = _Store(connection)


class AuthCliAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.execute("""CREATE TABLE engagements (
            engagement_id TEXT PRIMARY KEY, status TEXT, scope_json TEXT,
            rules_json TEXT, authorization_reference TEXT
        )""")
        self.db.execute(
            "INSERT INTO engagements VALUES(?,?,?,?,?)",
            ("eng-approved", "active", json.dumps({"allowed_ips": ["127.0.0.1"]}),
             json.dumps({"execution_enabled": True, "authorization_verified": True,
                         "authorized_identity_ids": ["tester"]}),
             "WRITTEN-AUTHORIZATION-001"),
        )
        self.db.commit()
        self.workflow = _Workflow(self.db)

    def tearDown(self):
        self.db.close()

    def test_pre_authorized_active_identity_is_accepted(self):
        scope, rules = _authorized_identity(self.workflow, "eng-approved", "tester")
        self.assertEqual(scope["allowed_ips"], ["127.0.0.1"])
        self.assertIn("tester", rules["authorized_identity_ids"])

    def test_identity_not_in_engagement_allowlist_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "not pre-authorized"):
            _authorized_identity(self.workflow, "eng-approved", "admin")

    def test_draft_engagement_cannot_create_authentication_session(self):
        self.db.execute("UPDATE engagements SET status='draft' WHERE engagement_id='eng-approved'")
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "already-approved active"):
            _authorized_identity(self.workflow, "eng-approved", "tester")

    def test_missing_engagement_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unknown engagement"):
            _authorized_identity(self.workflow, "missing", "tester")


if __name__ == "__main__":
    unittest.main()
