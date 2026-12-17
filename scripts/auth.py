#!/usr/bin/env python3
"""Operator CLI for engagement-scoped authentication identities and sessions."""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.auth import AuthenticationManager, SessionStore
from core.auth.broker_transport import BrokerAuthTransport
from core.auth.playwright_runner import PlaywrightAuthRunner
from core.active_executor import _resolve_and_authorize
from core.orchestration import Workflow


def _authorized_identity(workflow, engagement_id, identity_id):
    row = workflow.store.connection.execute(
        "SELECT status,scope_json,rules_json,authorization_reference FROM engagements WHERE engagement_id=?",
        (engagement_id,),
    ).fetchone()
    if row is None:
        raise ValueError("Unknown engagement: " + engagement_id)
    rules = json.loads(row["rules_json"])
    if (row["status"] != "active" or rules.get("execution_enabled") is not True
            or rules.get("authorization_verified") is not True
            or not row["authorization_reference"]
            or "REQUIRED" in row["authorization_reference"].upper()):
        raise ValueError("Authentication requires an already-approved active engagement")
    if identity_id not in set(rules.get("authorized_identity_ids") or []):
        raise ValueError("Identity is not pre-authorized by this engagement")
    return json.loads(row["scope_json"]), rules


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=".local/state.sqlite3")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("genkey")
    sub.add_parser("rotate-keys", help="re-encrypt every stored session under the FIRST key of "
                                       "WITHERHOARD_AUTH_VAULT_KEY (comma-separated: new key first, old keys after)")
    register = sub.add_parser("register")
    register.add_argument("--engagement-id", required=True)
    register.add_argument("--identity-id", required=True)
    register.add_argument("--adapter", required=True,
                          choices=["form", "oauth2", "oidc", "cookie", "jwt", "api_key", "browser"])
    register.add_argument("--config", required=True, help="JSON config containing env-var references only")
    auth = sub.add_parser("authenticate")
    auth.add_argument("--engagement-id", required=True)
    auth.add_argument("--identity-id", required=True)
    auth.add_argument("--scope-asset", action="append", help="Explicit in-scope asset for network-backed authentication")
    refresh = sub.add_parser("refresh", help="Force safe session refresh/reauthentication")
    refresh.add_argument("--engagement-id", required=True)
    refresh.add_argument("--identity-id", required=True)
    refresh.add_argument("--session-id", required=True)
    refresh.add_argument("--scope-asset", action="append",
                         help="Explicit in-scope asset for network-backed authentication")
    listing = sub.add_parser("list")
    listing.add_argument("--engagement-id", required=True)
    listing.add_argument("--identity-id", required=True)
    revoke = sub.add_parser("revoke")
    revoke.add_argument("--engagement-id", required=True)
    revoke.add_argument("--identity-id", required=True)
    revoke.add_argument("--session-id", required=True)
    args = parser.parse_args()

    if args.command == "genkey":
        from cryptography.fernet import Fernet
        print(Fernet.generate_key().decode())
        return

    with Workflow(args.db) as workflow:
        store = SessionStore(workflow.store.db_path)
        try:
            manager = AuthenticationManager(store, args.engagement_id) if hasattr(args, "engagement_id") else None
            if args.command == "register":
                _authorized_identity(workflow, args.engagement_id, args.identity_id)
                config = json.loads(Path(args.config).read_text(encoding="utf-8"))
                if not isinstance(config, dict):
                    raise ValueError("Identity config must be a JSON object")
                manager.register_identity(args.identity_id, args.adapter, config)
                print(json.dumps({"identity_id": args.identity_id, "adapter": args.adapter, "registered": True}))
            elif args.command == "authenticate":
                scope, rules = _authorized_identity(workflow, args.engagement_id, args.identity_id)
                identity = store.identity(args.engagement_id, args.identity_id)
                transport = None
                browser_runner = None
                if identity["adapter"] in {"form", "oauth2", "oidc"}:
                    if not args.scope_asset:
                        raise ValueError("Network-backed authentication requires at least one --scope-asset")
                    if "authentication-http" not in set(rules.get("allowed_test_classes", [])):
                        raise ValueError("Engagement does not explicitly allow authentication-http")
                    transport = BrokerAuthTransport(
                        workflow, args.engagement_id, args.scope_asset,
                        identity["config"].get("base_url", ""),
                    )
                elif identity["adapter"] == "browser":
                    if not args.scope_asset:
                        raise ValueError("Browser authentication requires at least one --scope-asset")
                    if "authentication-http" not in set(rules.get("allowed_test_classes", [])):
                        raise ValueError("Engagement does not explicitly allow authentication-http")
                    browser_runner = PlaywrightAuthRunner(scope_guard=lambda login_url: _resolve_and_authorize(
                        login_url, scope, args.scope_asset)[2])
                manager = AuthenticationManager(
                    store, args.engagement_id, transport=transport, browser_runner=browser_runner)
                session_id = manager.authenticate(args.identity_id, transport=transport)
                print(json.dumps({"identity_id": args.identity_id, "session_id": session_id,
                                  "authenticated": True}))
            elif args.command == "refresh":
                scope, rules = _authorized_identity(workflow, args.engagement_id, args.identity_id)
                identity = store.identity(args.engagement_id, args.identity_id)
                transport = None
                browser_runner = None
                if identity["adapter"] in {"form", "oauth2", "oidc"}:
                    if not args.scope_asset:
                        raise ValueError("Network-backed authentication requires at least one --scope-asset")
                    if "authentication-http" not in set(rules.get("allowed_test_classes", [])):
                        raise ValueError("Engagement does not explicitly allow authentication-http")
                    transport = BrokerAuthTransport(
                        workflow, args.engagement_id, args.scope_asset,
                        identity["config"].get("base_url", ""),
                    )
                elif identity["adapter"] == "browser":
                    if not args.scope_asset:
                        raise ValueError("Browser authentication requires at least one --scope-asset")
                    if "authentication-http" not in set(rules.get("allowed_test_classes", [])):
                        raise ValueError("Engagement does not explicitly allow authentication-http")
                    browser_runner = PlaywrightAuthRunner(scope_guard=lambda login_url: _resolve_and_authorize(
                        login_url, scope, args.scope_asset)[2])
                manager = AuthenticationManager(
                    store, args.engagement_id, transport=transport, browser_runner=browser_runner)
                result = manager.refresh_session(args.session_id, args.identity_id, transport=transport)
                print(json.dumps(result))
            elif args.command == "list":
                _authorized_identity(workflow, args.engagement_id, args.identity_id)
                current = store.latest(args.engagement_id, args.identity_id)
                details = store.get(current, args.engagement_id, args.identity_id) if current else None
                print(json.dumps({
                    "identity_id": args.identity_id,
                    "latest_session_id": current,
                    "state": details["state"] if details else None,
                    "expires_at": details["expires_at"] if details else None,
                }))
            elif args.command == "revoke":
                _authorized_identity(workflow, args.engagement_id, args.identity_id)
                manager.revoke(args.session_id, args.identity_id)
                print(json.dumps({"session_id": args.session_id, "status": "locally_revoked",
                                  "provider_revocation": "not_attempted"}))
            elif args.command == "rotate-keys":
                # All-or-nothing: one undecryptable row aborts the transaction and nothing is rewritten.
                print(json.dumps({"sessions_re_encrypted": store.rotate_keys()}))
        finally:
            store.close()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, RuntimeError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        raise SystemExit(2)
