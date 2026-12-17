"""Session lifecycle and safe reauthentication orchestration."""
import os
import time
import uuid
from dataclasses import dataclass
from enum import Enum

from core.auth.adapters import (FormAuthAdapter, OAuth2Adapter, OIDCAdapter,
    CookieSessionAdapter, JWTAdapter, APIKeyAdapter, BrowserAuthAdapter)
from core.auth.session_store import SessionStoreError

class AuthError(RuntimeError): pass
class AuthState(str, Enum):
    UNAUTHENTICATED="UNAUTHENTICATED"
    AUTHENTICATING="AUTHENTICATING"
    AUTHENTICATED="AUTHENTICATED"
    EXPIRING="EXPIRING"
    EXPIRED="EXPIRED"
    REVOKED="REVOKED"
    CHALLENGE_REQUIRED="CHALLENGE_REQUIRED"
    RECOVERY_FAILED="RECOVERY_FAILED"

@dataclass(frozen=True)
class AuthPolicy:
    refresh_skew_seconds: int = 60
    automatic_reauth: bool = True
    retry_read_only_once: bool = True

class AuthenticationManager:
    ADAPTERS = {item.name:item for item in (FormAuthAdapter(),OAuth2Adapter(),OIDCAdapter(),
        CookieSessionAdapter(),JWTAdapter(),APIKeyAdapter(),BrowserAuthAdapter())}
    def __init__(self, store, engagement_id, policy=None, secret_resolver=None, audit=None,
                 transport=None, browser_runner=None):
        self.store, self.engagement_id = store, engagement_id
        self.policy = policy or AuthPolicy()
        self.secret_resolver = secret_resolver or self._env_secret
        self.audit = audit or (lambda event, details: None)
        self.transport = transport
        self.adapters = dict(self.ADAPTERS)
        self.adapters["browser"] = BrowserAuthAdapter(browser_runner)

    @staticmethod
    def _env_secret(name):
        value=os.environ.get(name)
        if not value: raise AuthError("Required credential environment variable is unavailable: "+str(name))
        return value

    @staticmethod
    def _expires_at(result):
        """Absolute expiry (epoch seconds) from a token response.

        RFC 6749 token responses carry a *relative* ``expires_in``; the adapters only read an
        absolute ``expires_at`` that real servers do not send, so sessions never expired or
        refreshed proactively. Either field is now honoured.
        """
        now=time.time()
        absolute=result.get("expires_at")
        if absolute is not None:
            try: return float(absolute)
            except (TypeError, ValueError): return None
        relative=result.get("expires_in")
        if relative is not None:
            try:
                relative=float(relative)
            except (TypeError, ValueError):
                return None
            return now+relative if relative > 0 else now
        return None

    # States in which stored credential material must not be handed to the broker.
    _UNUSABLE_STATES=frozenset({AuthState.UNAUTHENTICATED.value,AuthState.AUTHENTICATING.value,
        AuthState.REVOKED.value,AuthState.CHALLENGE_REQUIRED.value,AuthState.RECOVERY_FAILED.value})

    def register_identity(self, identity_id, adapter, config):
        if adapter not in self.adapters: raise AuthError("Unsupported authentication adapter")
        self.store.register_identity(self.engagement_id, identity_id, adapter, config)
        self.audit("auth.identity_registered", {"identity_id":identity_id,"adapter":adapter})

    def authenticate(self, identity_id, transport=None):
        identity=self.store.identity(self.engagement_id, identity_id)
        adapter=self.adapters[identity["adapter"]]
        result=adapter.authenticate(identity["config"], self.secret_resolver, transport or self.transport)
        if result.get("challenge_required"):
            self.audit("auth.challenge_required", {"identity_id":identity_id,"adapter":identity["adapter"]})
            raise AuthError("Human authentication step required (MFA/CAPTCHA/passkey/approval); automation paused")
        session_id="sess_"+uuid.uuid4().hex
        expires_at=self._expires_at(result)
        self.store.put(session_id,self.engagement_id,identity_id,AuthState.AUTHENTICATED.value,result,expires_at)
        self.audit("auth.session_authenticated", {"identity_id":identity_id,"session_id":session_id,"adapter":identity["adapter"]})
        return session_id

    def _recover(self, session_id, identity_id, transport=None):
        identity=self.store.identity(self.engagement_id, identity_id)
        current=self.store.get(session_id,self.engagement_id,identity_id)
        adapter=self.adapters[identity["adapter"]]
        self.store.set_state(session_id,self.engagement_id,identity_id,AuthState.EXPIRING.value)
        result=adapter.refresh(current["material"],identity["config"],self.secret_resolver,transport or self.transport)
        if result is None and self.policy.automatic_reauth:
            result=adapter.authenticate(identity["config"],self.secret_resolver,transport or self.transport)
        if not result or result.get("challenge_required"):
            self.store.set_state(session_id,self.engagement_id,identity_id,AuthState.CHALLENGE_REQUIRED.value if result and result.get("challenge_required") else AuthState.RECOVERY_FAILED.value)
            raise AuthError("Session recovery requires operator action")
        expires_at=self._expires_at(result)
        self.store.put(session_id,self.engagement_id,identity_id,AuthState.AUTHENTICATED.value,result,expires_at)
        self.audit("auth.session_recovered", {"identity_id":identity_id,"session_id":session_id,"method":"refresh_or_login"})
        return result

    def material_for_broker(self, session_id, identity_id, transport=None):
        """Internal broker-only method. Never serialize its return value to an agent."""
        current=self.store.get(session_id,self.engagement_id,identity_id)
        state=current["state"]
        if state in self._UNUSABLE_STATES:
            # Previously only the expiry was checked, so a session parked in
            # CHALLENGE_REQUIRED / RECOVERY_FAILED kept yielding credentials.
            self.audit("auth.session_unusable", {"identity_id":identity_id,"session_id":session_id,"state":state})
            raise AuthError("Session is not usable (state="+state+"); operator action or re-authentication is required")
        expires=current["expires_at"]
        expiring=state in (AuthState.EXPIRING.value,AuthState.EXPIRED.value)
        if expiring or (expires is not None and expires <= time.time()+self.policy.refresh_skew_seconds):
            self._recover(session_id,identity_id,transport)
            current=self.store.get(session_id,self.engagement_id,identity_id)
        identity=self.store.identity(self.engagement_id,identity_id)
        adapter=self.adapters[identity["adapter"]]
        return adapter.headers(current["material"],identity["config"])

    def handle_response(self, session_id, identity_id, status_code, method, transport=None):
        # 403 is authorization denial, not proof of expiry. Only 401 triggers recovery.
        if status_code != 401: return {"retry":False,"reason":"not_auth_expired_or_access_denied"}
        if method.upper() not in {"GET","HEAD","OPTIONS"}:
            self.audit("auth.recovery_blocked_state_change", {"identity_id":identity_id,"method":method.upper()})
            return {"retry":False,"reason":"state_changing_request_never_retried"}
        if not self.policy.retry_read_only_once:
            return {"retry":False,"reason":"automatic_retry_disabled"}
        self._recover(session_id,identity_id,transport)
        return {"retry":True,"reason":"reauthenticated_read_only_request_once"}

    def refresh_session(self, session_id, identity_id, transport=None):
        """Force the normal refresh/reauth path and return metadata only, never credentials."""
        current = self.store.get(session_id, self.engagement_id, identity_id)
        if current["state"] in self._UNUSABLE_STATES:
            raise AuthError("Session cannot be refreshed from state=" + current["state"])
        self._recover(session_id, identity_id, transport)
        refreshed = self.store.get(session_id, self.engagement_id, identity_id)
        return {"session_id": session_id, "state": refreshed["state"],
                "expires_at": refreshed["expires_at"]}

    def revoke(self, session_id, identity_id):
        self.store.revoke(session_id,self.engagement_id,identity_id)
        self.audit("auth.session_revoked", {"identity_id":identity_id,"session_id":session_id})
