"""Scope-enforced HTTP execution broker for explicitly approved engagements.

The broker deliberately supports a narrow HTTP surface. It is not a sandbox:
run it inside an isolated environment with outbound network policy as well.
"""
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from core.errors import classify_exception
from core.evidence import EvidenceVault
from core.execution_ledger import ExecutionError, ExecutionLedger
from core.budget import BudgetError, BudgetExhausted, BudgetLedger
from core.execution_policy import ExecutionLimitError, load_limits, validate_execution_limits
from core.redaction import is_sensitive_name, redact
from core.netpolicy import DestinationDenied, EgressPolicy, parse_host
from core.pathsafe import is_link_like

ROOT = Path(__file__).resolve().parents[1]
REQUEST_SCHEMA = json.loads((ROOT / "templates/active-http-request.schema.json").read_text(encoding="utf-8"))


class ActiveExecutionError(RuntimeError):
    """Raised when an active request violates engagement policy or cannot execute."""


def _safe_asset_host(asset):
    value = str(asset).strip().lower()
    if "://" in value:
        parsed = urlsplit(value)
        return (parsed.hostname or "").rstrip(".")
    return value.rstrip(".")


def _host_matches(host, entry):
    candidate = _safe_asset_host(entry)
    if not candidate:
        return False
    if candidate.startswith("*."):
        suffix = candidate[2:]
        return host != suffix and host.endswith("." + suffix)
    return host == candidate


def _ip_in_scope(address, scope):
    ip = ipaddress.ip_address(address)
    for item in scope.get("allowed_ips", []):
        try:
            if ip == ipaddress.ip_address(str(item)):
                return True
        except ValueError:
            continue
    for item in scope.get("allowed_cidrs", []):
        try:
            if ip in ipaddress.ip_network(str(item), strict=False):
                return True
        except ValueError:
            continue
    return False


def _is_excluded(host, addresses, scope):
    for item in scope.get("excluded_assets", []):
        value = str(item).strip()
        try:
            network = ipaddress.ip_network(value, strict=False)
            if any(ipaddress.ip_address(address) in network for address in addresses):
                return True
            continue
        except ValueError:
            pass
        if _host_matches(host, value):
            return True
    return False


def _application_match(url, applications):
    parsed = urlsplit(url)
    origin = (parsed.scheme.lower(), (parsed.hostname or "").lower(), parsed.port or (443 if parsed.scheme == "https" else 80))
    for item in applications:
        candidate = urlsplit(str(item))
        if not candidate.scheme or not candidate.hostname:
            continue
        candidate_origin = (
            candidate.scheme.lower(), candidate.hostname.lower(),
            candidate.port or (443 if candidate.scheme == "https" else 80),
        )
        if candidate_origin != origin:
            continue
        prefix = candidate.path.rstrip("/")
        if not prefix or parsed.path == prefix or parsed.path.startswith(prefix + "/"):
            return True
    return False


def _is_ip_literal(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _validate_request_scope(url, scope, task_scope):
    """Validate the URL against allowlists without performing DNS or network activity."""
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ActiveExecutionError("Only absolute HTTP/HTTPS URLs are permitted")
    if parsed.username or parsed.password or parsed.fragment:
        raise ActiveExecutionError("URL userinfo and fragments are not permitted")
    host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    try:
        # Rejects non-canonical IP notation (2130706433, 0x7f.1, 0177.0.0.1, 127.1) and
        # scoped IPv6 literals: resolvers turn them into addresses the allow-list never saw.
        parse_host(host)
    except DestinationDenied as exc:
        raise ActiveExecutionError("Destination host is not permitted: " + exc.reason) from exc
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    domain_allowed = any(_host_matches(host, item) for item in scope.get("allowed_domains", []))
    app_allowed = _application_match(url, scope.get("allowed_applications", []))
    literal_allowed = _ip_in_scope(host, scope) if _is_ip_literal(host) else False
    allowed_ports = {int(item) for item in scope.get("allowed_http_ports", [])}
    if port not in {80, 443} and port not in allowed_ports and not app_allowed:
        raise ActiveExecutionError("Destination port is not explicitly allowed")
    if not (domain_allowed or app_allowed or literal_allowed):
        raise ActiveExecutionError("Target hostname/IP is not explicitly in the engagement allowlist")
    literal_addresses = [host] if _is_ip_literal(host) else []
    if _is_excluded(host, literal_addresses, scope):
        raise ActiveExecutionError("Target matches an excluded asset")
    task_host_allowed = any(
        _application_match(url, [item]) if "://" in str(item) else _host_matches(host, item)
        for item in task_scope
    )
    task_ip_allowed = any(
        _ip_in_scope(address, {"allowed_ips": list(task_scope), "allowed_cidrs": list(task_scope)})
        for address in literal_addresses
    )
    if not (task_host_allowed or task_ip_allowed):
        raise ActiveExecutionError("Target is outside this task's assigned scope subset")
    return host, port, parsed


def _resolve_and_authorize(url, scope, task_scope):
    host, port, parsed = _validate_request_scope(url, scope, task_scope)

    try:
        literal_ip = ipaddress.ip_address(host)
        addresses = [str(literal_ip)]
    except ValueError:
        try:
            answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ActiveExecutionError("DNS resolution failed for in-scope hostname") from exc
        addresses = sorted({answer[4][0] for answer in answers})
    if not addresses:
        raise ActiveExecutionError("Hostname did not resolve to an address")

    if _is_excluded(host, addresses, scope):
        raise ActiveExecutionError("Target matches an excluded asset")
    try:
        # Every resolved address must pass: one private/metadata record in an otherwise public
        # answer (split-horizon / DNS-rebinding style) rejects the whole destination.
        EgressPolicy.from_scope(scope).check_resolved(addresses)
    except DestinationDenied as exc:
        raise ActiveExecutionError(
            "DNS resolved to a non-public IP that is not explicitly in scope (" + exc.reason + ")") from exc
    task_host_allowed = any(
        _application_match(url, [item]) if "://" in str(item) else _host_matches(host, item)
        for item in task_scope
    )
    task_ip_allowed = any(
        _ip_in_scope(address, {"allowed_ips": list(task_scope), "allowed_cidrs": list(task_scope)})
        for address in addresses
    )
    if not (task_host_allowed or task_ip_allowed):
        raise ActiveExecutionError("Target is outside this task's assigned scope subset")
    return host, port, addresses[0], parsed


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, pinned_ip, timeout, ssl_context=None):
        super().__init__(host=host, port=port, timeout=timeout)
        self.pinned_ip = pinned_ip
        self.ssl_context = ssl_context

    def connect(self):
        raw = socket.create_connection((self.pinned_ip, self.port), self.timeout)
        if self.ssl_context is not None:
            self.sock = self.ssl_context.wrap_socket(raw, server_hostname=self.host)
        else:
            self.sock = raw


# Redaction and sensitive-name detection live in core.redaction (one implementation).
# The underscore names are kept because other modules and tests import them from here.
_redact_text = redact


def _cookie_security_flags(headers):
    """Expose cookie attributes only; never return cookie names or values."""
    result = []
    for key, value in headers.items():
        if str(key).lower() != "set-cookie":
            continue
        parts = [part.strip() for part in str(value).split(";")[1:]]
        flags = []
        for part in parts:
            name, _, setting = part.partition("=")
            normalized = name.strip().lower()
            if normalized in {"secure", "httponly"}:
                flags.append(normalized)
            elif normalized == "samesite":
                flags.append("samesite=" + setting.strip().lower())
        result.append(sorted(set(flags)))
    return result


_is_sensitive_name = is_sensitive_name


def _strip_sensitive_query(url):
    parsed = urlsplit(url)
    query = [(key, value) for key, value in parse_qsl(parsed.query, keep_blank_values=True) if not _is_sensitive_name(key)]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), ""))


def _safe_url(url):
    parsed = urlsplit(url)
    query = [(key, "[REDACTED]" if _is_sensitive_name(key) else value) for key, value in parse_qsl(parsed.query, keep_blank_values=True)]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), ""))


def _safe_headers(headers):
    result = {}
    for key, value in headers.items():
        if _is_sensitive_name(key) or key.lower() == "set-cookie":
            result[key] = "[REDACTED]"
        else:
            result[key] = _redact_text(str(value))
    return result


# An identity label is recorded, never sent, and the schema bounds it rather than shaping it: a
# narrower rule here would make a legitimately named identity (`alice+test@example.com`,
# `svc account`, `_internal`) unable to run a single authorization comparison. Control characters
# are the one thing refused -- they have no place in an identity key and are the only way this
# value could disturb an audit line -- and `fullmatch` admits no trailing newline, which the
# schema's own `$` would.
_IDENTITY_LABEL = re.compile(r"[^\x00-\x1f\x7f]{1,512}")

_AUTH_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}")
_AUTH_FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "upgrade",
                           "te", "trailer", "proxy-authorization", "proxy-connection", "accept-encoding"}


def _safe_auth_headers(material):
    """Vet header material produced by an authentication adapter before it is sent.

    Adapter output is configuration-derived (environment variables, a browser session), so it
    is treated as untrusted for framing purposes: no line breaks/NUL in names or values, a
    valid token name, and no header that controls routing or message framing.
    """
    if not isinstance(material, dict):
        raise ActiveExecutionError("Authentication material must be a header mapping")
    for name, value in material.items():
        if (not isinstance(name, str) or not _AUTH_HEADER_NAME.fullmatch(name)
                or name.lower() in _AUTH_FORBIDDEN_HEADERS):
            raise ActiveExecutionError("Authentication material contains a forbidden header name")
        if not isinstance(value, str) or not value or any(ch in value for ch in "\r\n\x00"):
            raise ActiveExecutionError("Authentication material contains an unsafe header value")
    return material


def _validate_request(request):
    from jsonschema import Draft202012Validator
    errors = list(Draft202012Validator(REQUEST_SCHEMA).iter_errors(request))
    if errors:
        raise ActiveExecutionError("Invalid request file: " + "; ".join(error.message for error in errors))
    # Refused here, before the request is sent, rather than dropped when the evidence is written:
    # a label the broker cannot record verbatim would leave the response unattributable, and the
    # comparison would fail only later, as an inconclusive result with no explanation of why.
    if request.get("identity_label") is not None and _identity_label(request) is None:
        raise ActiveExecutionError(
            "identity_label must be a single-line string of at most 512 characters: it is recorded "
            "verbatim and compared for equality with the identity the comparison is attributed to")
    method = request["method"].upper()
    if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
        raise ActiveExecutionError("HTTP method is not permitted by the active broker")
    upload = request.get("upload")
    state_changing = method in {"POST", "PUT", "PATCH", "DELETE"} or upload is not None
    if state_changing:
        approval = request.get("operator_approval", {})
        try:
            approved_at = datetime.fromisoformat(approval.get("approved_at", "").replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            approved_at = None
        if not (
            approval.get("approved") is True
            and isinstance(approval.get("approved_by"), str) and approval["approved_by"].strip()
            and approved_at is not None and approved_at.tzinfo is not None
            and approved_at <= datetime.now(timezone.utc)
            and isinstance(approval.get("reason"), str) and len(approval["reason"].strip()) >= 10
        ):
            raise ActiveExecutionError(method + " requires a timestamped, explicit operator approval in the request manifest")
    if upload is not None:
        try:
            payload = base64.b64decode(upload["content_base64"], validate=True)
        except (ValueError, KeyError, TypeError) as exc:
            raise ActiveExecutionError("Upload content must be valid base64") from exc
        if len(payload) > 262144:
            raise ActiveExecutionError("Upload exceeds the strict 256 KiB limit")
        if method not in {"POST", "PUT"} or request.get("body") not in (None, ""):
            raise ActiveExecutionError("Multipart upload requires POST or PUT and cannot be combined with body")
    elif request.get("body") is not None and method not in {"POST", "PUT", "PATCH"}:
        raise ActiveExecutionError("Request body is permitted only for POST, PUT, or PATCH")
    forbidden_headers = {
        "host", "content-length", "transfer-encoding", "connection",
        "proxy-authorization", "proxy-connection", "upgrade", "te", "trailer", "accept-encoding",
    }
    sensitive_headers = {"authorization", "proxy-authorization", "cookie", "x-api-key"}
    for key, value in request.get("headers", {}).items():
        if key.lower() in forbidden_headers or key.lower() in sensitive_headers or _is_sensitive_name(key):
            raise ActiveExecutionError("Sensitive or broker-controlled headers must not be stored as plaintext; use secret_headers")
        if "\r" in key or "\n" in key or "\r" in str(value) or "\n" in str(value):
            raise ActiveExecutionError("HTTP headers must not contain line breaks")
    for key, env_name in request.get("secret_headers", {}).items():
        if key.lower() in forbidden_headers or not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", env_name):
            raise ActiveExecutionError("Invalid secret header name or environment-variable reference")
        if key.lower() in {item.lower() for item in request.get("headers", {})}:
            raise ActiveExecutionError("A header cannot be defined in both headers and secret_headers")
    body = request.get("body")
    if body is not None and (not isinstance(body, str) or len(body.encode("utf-8")) > 32768):
        raise ActiveExecutionError("Request text body exceeds the strict 32 KiB limit")
    return method


def _resolve_request_headers(request):
    headers = dict(request.get("headers", {}))
    for header_name, env_name in request.get("secret_headers", {}).items():
        value = os.environ.get(env_name)
        if not value:
            raise ActiveExecutionError("Required secret header environment variable is missing: " + env_name)
        if "\r" in value or "\n" in value:
            raise ActiveExecutionError("Secret header environment value contains a line break")
        headers[header_name] = value
    headers["Accept-Encoding"] = "identity"
    return headers


def _identity_label(request) -> str | None:
    """The identity label the pinned manifest declared, verbatim, or ``None`` if unusable.

    A label, not a credential: it names which synthetic identity the operator approved this
    request for. It is recorded in evidence so that an authorization comparison cannot be
    attributed to an identity that did not make the request. It never reaches the wire -- only
    ``headers`` and ``secret_headers`` do.

    Returned unchanged or not at all. The resolver compares this recorded value for EQUALITY with
    the identity key a comparison is attributed to, so trimming or truncating it here would not
    narrow the label, it would silently break the comparison: an identity directory key is any
    non-empty string, and ``" alice "`` and ``"alice"`` are two different keys. The only
    requirements are therefore that it be a single-line string and bounded; ``_validate_request``
    refuses a manifest whose label fails them, before anything is sent.
    """
    label = request.get("identity_label")
    if not isinstance(label, str) or not _IDENTITY_LABEL.fullmatch(label):
        return None
    return label


def _credential_fingerprint(request) -> str | None:
    """SHA-256 over the sorted ``header: env-var-name`` pairs this request authenticated with.

    Names only. The point is comparability, not disclosure: two requests whose fingerprints are
    equal used the same credential references, so they cannot be two different identities however
    they are labelled.
    """
    refs = request.get("secret_headers") or {}
    if not isinstance(refs, dict) or not refs:
        return None
    material = chr(0).join(f"{name}={refs[name]}" for name in sorted(refs))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _check_window(rules):
    window = rules.get("testing_window") or {}
    start, end = window.get("start"), window.get("end")
    if not start and not end:
        return
    if not start or not end:
        raise ActiveExecutionError("Testing window must define both start and end")
    try:
        now = datetime.now(timezone.utc)
        start_dt = datetime.fromisoformat(start.replace("Z", "+00:00"))
        end_dt = datetime.fromisoformat(end.replace("Z", "+00:00"))
    except (ValueError, AttributeError) as exc:
        raise ActiveExecutionError("Testing window timestamps must be ISO-8601 with timezone") from exc
    if start_dt.tzinfo is None or end_dt.tzinfo is None or not start_dt <= now <= end_dt:
        raise ActiveExecutionError("Current time is outside the authorized testing window")


def _acquire_slot(connection, engagement_id, requests_per_second, lease_seconds=30,
                  concurrency=1, deadline_seconds=120.0):
    """Claim one engagement execution slot, honouring rate and concurrency limits.

    The slot is a *database* lease, so the limit holds across threads and processes: however
    many agents run in parallel, at most ``concurrency`` broker requests are in flight against
    one engagement and they are spaced by ``1/requests_per_second``. Expired leases (a worker
    that died) are reclaimed, so a crash cannot permanently consume capacity.

    ``concurrency`` comes from :func:`core.execution_policy.load_limits`; it defaults to 1,
    which is the historical single-request behaviour.
    """
    interval = 1.0 / float(requests_per_second)
    limit = max(1, int(concurrency))
    token = uuid.uuid4().hex
    give_up_at = time.monotonic() + float(deadline_seconds)
    while True:
        if time.monotonic() > give_up_at:
            raise ActiveExecutionError(
                "Timed out waiting for an engagement execution slot; another request is still "
                "holding the rate-limit lease")
        now = time.time()
        connection.execute("BEGIN IMMEDIATE")
        try:
            connection.execute("DELETE FROM execution_slots WHERE expires_epoch<=?", (now,))
            held = connection.execute(
                "SELECT COUNT(*) AS n FROM execution_slots WHERE engagement_id=?",
                (engagement_id,)).fetchone()["n"]
            row = connection.execute(
                "SELECT last_started_epoch FROM active_execution_state WHERE engagement_id=?",
                (engagement_id,)).fetchone()
            if held >= limit:
                connection.commit()        # keep the expiry sweep; wait for a slot to free
                time.sleep(0.05)
                continue
            # Rate limiting is engagement-wide and independent of concurrency: raising
            # target_concurrency lets requests overlap, never exceed requests_per_second.
            wait = max(0.0, interval - (now - (row["last_started_epoch"] if row else 0.0)))
            if wait > 0:
                connection.commit()
                time.sleep(min(wait, 0.25))
                continue
            connection.execute(
                """INSERT INTO active_execution_state(engagement_id,last_started_epoch,lock_token,lock_expires_epoch)
                   VALUES(?,?,?,?) ON CONFLICT(engagement_id) DO UPDATE SET
                   last_started_epoch=excluded.last_started_epoch,lock_token=excluded.lock_token,
                   lock_expires_epoch=excluded.lock_expires_epoch""",
                (engagement_id, now, token, now + lease_seconds),
            )
            connection.execute(
                """INSERT INTO execution_slots(slot_token,engagement_id,owner,acquired_epoch,expires_epoch)
                   VALUES(?,?,?,?,?)""",
                (token, engagement_id, f"pid{os.getpid()}", now, now + lease_seconds),
            )
            connection.commit()
            return token
        except Exception:
            connection.rollback()
            raise


def _release_slot(connection, engagement_id, token):
    with connection:
        connection.execute(
            "DELETE FROM execution_slots WHERE engagement_id=? AND slot_token=?",
            (engagement_id, token),
        )
        connection.execute(
            "UPDATE active_execution_state SET lock_token=NULL,lock_expires_epoch=0 WHERE engagement_id=? AND lock_token=?",
            (engagement_id, token),
        )


def _send_once(url, method, headers, body, timeout, max_response_bytes, pinned_ip):
    parsed = urlsplit(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    context = ssl.create_default_context() if parsed.scheme == "https" else None
    connection = _PinnedHTTPConnection(host, port, pinned_ip, min(timeout, 3), context)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    try:
        deadline = time.monotonic() + timeout
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        chunks = []
        total = 0
        while total <= max_response_bytes:
            if time.monotonic() > deadline:
                raise TimeoutError("HTTP response exceeded the total request timeout")
            chunk = response.read1(min(8192, max_response_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        payload = b"".join(chunks)
        truncated = len(payload) > max_response_bytes
        payload = payload[:max_response_bytes]
        response_headers = {key: value for key, value in response.getheaders()}
        content_type = next((value for key, value in response_headers.items() if key.lower() == "content-type"), "")
        content_encoding = next((value for key, value in response_headers.items() if key.lower() == "content-encoding"), "identity")
        text_body = None
        if content_encoding.lower() in {"", "identity"} and any(kind in content_type.lower() for kind in ("text/", "json", "xml", "javascript", "x-www-form-urlencoded")):
            text_body = _redact_text(payload.decode("utf-8", errors="replace"))
        return response.status, response_headers, text_body, truncated, response.getheader("Location")
    finally:
        connection.close()


class ActiveHTTPExecutor:
    def __init__(self, workflow, project_root=ROOT):
        self.workflow = workflow
        self.project_root = Path(project_root).resolve()
        self.vault = EvidenceVault(workflow.store, self.project_root)
        # Every broker request is also an execution in the unified ledger: state machine,
        # evidence association and crash reconciliation (see core/execution_ledger.py).
        self.ledger = ExecutionLedger(workflow.store.connection, lease_seconds=180)

    def execute_request_file(self, engagement_id, task_id, request_file):
        task_row = self.workflow.store.connection.execute(
            """SELECT t.agent,t.status,t.input_json,e.status AS engagement_status,
                      e.scope_json,e.rules_json,e.authorization_reference
               FROM tasks t JOIN engagements e ON e.engagement_id=t.engagement_id
               WHERE t.task_id=? AND t.engagement_id=?""",
            (task_id, engagement_id),
        ).fetchone()
        if task_row is None:
            raise ActiveExecutionError("Task does not belong to the requested engagement")
        allowed_agents = {"active-testing-agent", "exploitation-agent", "validation-agent", "recon-agent", "enumeration-agent", "vulnerability-agent"}
        if task_row["agent"] not in allowed_agents or task_row["status"] != "running":
            raise ActiveExecutionError("Only a running scoped assessment specialist can invoke the broker")
        task = json.loads(task_row["input_json"])
        if task.get("active_testing") is not True:
            raise ActiveExecutionError("Task is not marked for active testing")
        rules = json.loads(task_row["rules_json"])
        if (
            task_row["engagement_status"] != "active"
            or rules.get("execution_mode", "active") != "active"
            or rules.get("execution_enabled") is not True
            or rules.get("authorization_verified") is not True
            or not task_row["authorization_reference"]
            or "REQUIRED" in task_row["authorization_reference"].upper()
        ):
            raise ActiveExecutionError("Engagement is not explicitly approved for active execution")
        try:
            limits = load_limits(rules)
        except ExecutionLimitError as exc:
            raise ActiveExecutionError(str(exc)) from exc
        rps = limits.requests_per_second
        _check_window(rules)

        request_path = Path(request_file)
        if request_path.is_absolute() or ".." in request_path.parts or request_path.parts[:2] != (".local", "requests"):
            raise ActiveExecutionError("Request files must be confined to .local/requests/")
        candidate = self.project_root / request_path
        if is_link_like(candidate):
            raise ActiveExecutionError("Request file must not be a symlink")
        resolved = candidate.resolve(strict=True)
        local_root = self.project_root / ".local"
        if is_link_like(local_root) or is_link_like((self.project_root / ".local" / "requests")):
            raise ActiveExecutionError(".local and .local/requests must not be symlinks")
        requests_root = (self.project_root / ".local" / "requests").resolve(strict=True)
        if not requests_root.is_relative_to(self.project_root) or not resolved.is_file() or not resolved.is_relative_to(requests_root):
            raise ActiveExecutionError("Request file is not a regular file inside .local/requests/")
        if resolved.stat().st_size > 65536:
            raise ActiveExecutionError("Request manifest exceeds 64 KiB")
        relative = request_path.as_posix()
        pinned = next(
            (item for item in task.get("request_files", []) + task.get("generated_request_files", [])
             if item.get("path") == relative),
            None,
        )
        if not pinned:
            raise ActiveExecutionError("Request file was not pinned in the approved plan or generated by the bounded discovery tool")
        raw_manifest = resolved.read_bytes()
        digest = hashlib.sha256(raw_manifest).hexdigest()
        if digest != pinned.get("sha256"):
            raise ActiveExecutionError("Request file changed after the plan was approved")
        try:
            request = json.loads(raw_manifest)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ActiveExecutionError("Request file must contain valid UTF-8 JSON") from exc
        method = _validate_request(request)

        scope = json.loads(task_row["scope_json"])
        rules_classes = set(rules.get("allowed_test_classes", []))
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            if task_row["agent"] not in {"active-testing-agent", "exploitation-agent"}:
                raise ActiveExecutionError("State-changing requests are unavailable to recon, enumeration, vulnerability, and validation specialists")
            if "state-changing-http" not in rules_classes or rules.get("human_approval_required_for_state_changes") is not True:
                raise ActiveExecutionError("State-changing HTTP is not authorized by engagement rules")
        elif "http-read-only" not in rules_classes:
            raise ActiveExecutionError("http-read-only is not an allowed test class")
        if request.get("upload") is not None:
            if "upload-http" not in rules_classes or rules.get("uploads_enabled") is not True:
                raise ActiveExecutionError("Uploads are disabled unless upload-http is explicitly allowed and uploads_enabled is true")
            if rules.get("human_approval_required_for_state_changes") is not True:
                raise ActiveExecutionError("Uploads require explicit state-change approval")

        task_scope = task.get("scope_subset", [])
        url = request["url"]
        request_id = request["request_id"]
        host, port, pinned_ip, parsed = _resolve_and_authorize(url, scope, task_scope)
        existing = self.workflow.store.connection.execute(
            "SELECT 1 FROM active_request_log WHERE engagement_id=? AND request_id=?",
            (engagement_id, request_id),
        ).fetchone()
        if existing:
            raise ActiveExecutionError("Request ID has already been executed; create a new reviewed manifest")

        connection = self.workflow.store.connection
        # The broker is the only place a request is charged, so manual runs, the planner's
        # view and every parallel agent all spend one budget. Reserved before the slot so a
        # spent quota is refused without first occupying rate-limit capacity.
        budget = BudgetLedger(connection)
        try:
            reservation = budget.reserve(engagement_id, limits, task_id=task_id)
        except BudgetExhausted as exc:
            raise ActiveExecutionError(str(exc)) from exc
        except BudgetError as exc:
            raise ActiveExecutionError("Request budget accounting failed: " + str(exc)) from exc
        try:
            token = _acquire_slot(connection, engagement_id, rps,
                                  lease_seconds=max(30, request.get("timeout_seconds", 8) + 10),
                                  concurrency=limits.target_concurrency)
        except Exception:
            budget.release(reservation)
            raise
        started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        log_execution_id = uuid.uuid4().hex
        state_changing = method in {"POST", "PUT", "PATCH", "DELETE"} or request.get("upload") is not None
        ledger_id = None
        try:
            ledger_id = self.ledger.create(
                engagement_id=engagement_id, kind="http", tool_id="active-http",
                execution_profile="active_controlled" if state_changing else "safe", task_id=task_id,
                request={"request_id": request_id, "method": method, "target_host": host},
                side_effect_risk="state_changing" if state_changing else "read_only",
                external_ref=log_execution_id, actor=task_row["agent"])
            self.ledger.authorize(ledger_id, {
                "decision": "allow", "source": "active_executor.policy", "agent": task_row["agent"],
                "manifest_sha256": digest, "test_classes": sorted(rules_classes)}, actor="active_executor")
            self.ledger.start(ledger_id, actor="active_executor")
            with connection:
                connection.execute(
                    """INSERT INTO active_request_log
                       (execution_id,engagement_id,task_id,request_id,target_host,method,started_at,outcome,evidence_refs_json)
                       VALUES(?,?,?,?,?,?,?,'running','[]')""",
                    (log_execution_id, engagement_id, task_id, request_id, host, method, started_at),
                )
        except Exception as exc:
            if ledger_id is not None:
                try:
                    self.ledger.fail(ledger_id, failure_class=classify_exception(exc), message=str(exc),
                                     uncertain_outcome=False)
                except ExecutionError:
                    pass
            _release_slot(connection, engagement_id, token)
            # Nothing was sent, so the reservation returns to the pool.
            budget.release(reservation)
            raise
        try:
            headers = _resolve_request_headers(request)
            auth_manager = None
            auth_identity_id = task.get("auth_identity_id")
            auth_session_id = task.get("auth_session_id")
            if bool(auth_identity_id) != bool(auth_session_id):
                raise ActiveExecutionError("Authenticated tasks require both auth_identity_id and auth_session_id")
            if auth_identity_id:
                if auth_identity_id not in set(task.get("authorized_identity_ids", [])):
                    raise ActiveExecutionError("Task identity is not in its explicitly authorized identity set")
                try:
                    from core.auth import AuthenticationManager, SessionStore
                    from core.auth.broker_transport import BrokerAuthTransport
                    from core.auth.playwright_runner import PlaywrightAuthRunner
                    auth_store = SessionStore(self.workflow.store.db_path)
                    identity = auth_store.identity(engagement_id, auth_identity_id)
                    auth_config = identity["config"]
                    transport = None
                    if identity["adapter"] in {"form", "oauth2", "oidc"}:
                        transport = BrokerAuthTransport(
                            self.workflow, engagement_id, task.get("scope_subset", []),
                            auth_config.get("base_url", ""), acquire_slot=False,
                        )
                    browser_runner = PlaywrightAuthRunner(scope_guard=lambda login_url: _resolve_and_authorize(
                        login_url, scope, task.get("scope_subset", []))[2])
                    auth_manager = AuthenticationManager(
                        auth_store, engagement_id, transport=transport, browser_runner=browser_runner,
                        audit=lambda event, details: self.workflow.store.append_audit(
                            engagement_id, "authentication-manager", event, details
                        ),
                    )
                    headers.update(_safe_auth_headers(auth_manager.material_for_broker(
                        auth_session_id, auth_identity_id, transport=transport)))
                except Exception as exc:
                    raise ActiveExecutionError("Authentication manager could not provide the configured session") from exc
            headers.setdefault("User-Agent", "PentestAgentFramework/0.1 (+authorized-security-testing)")
            body = request.get("body")
            upload = request.get("upload")
            if upload is not None:
                boundary = "PentestAgent-" + hashlib.sha256(request_id.encode()).hexdigest()[:24]
                file_bytes = base64.b64decode(upload["content_base64"], validate=True)
                disposition = 'form-data; name="file"; filename="' + upload["filename"] + '"'
                # CRLF (not the two characters backslash, r): the multipart framing must be valid.
                body = (("--" + boundary + "\r\nContent-Disposition: " + disposition +
                         "\r\nContent-Type: " + upload["content_type"] + "\r\n\r\n").encode("ascii")
                        + file_bytes + ("\r\n--" + boundary + "--\r\n").encode("ascii"))
                headers["Content-Type"] = "multipart/form-data; boundary=" + boundary
            current_url = url
            redirects = 0
            self.ledger.mark_dispatched(ledger_id)
            # The request may now have reached the target, so its budget is owed even if
            # what follows fails. This mirrors the ledger's own dispatch reasoning.
            budget.mark_dispatched(reservation)
            while True:
                status, response_headers, response_body, truncated, location = _send_once(
                    current_url, method, headers, body,
                    request.get("timeout_seconds", 8),
                    request.get("max_response_bytes", 131072),
                    pinned_ip,
                )
                if status == 401 and auth_manager is not None:
                    recovery = auth_manager.handle_response(auth_session_id, auth_identity_id, status, method, transport=transport)
                    if recovery.get("retry"):
                        headers = _resolve_request_headers(request)
                        headers.update(_safe_auth_headers(auth_manager.material_for_broker(
                            auth_session_id, auth_identity_id)))
                        headers.setdefault("User-Agent", "PentestAgentFramework/0.1 (+authorized-security-testing)")
                        status, response_headers, response_body, truncated, location = _send_once(
                            current_url, method, headers, body,
                            request.get("timeout_seconds", 8),
                            request.get("max_response_bytes", 131072),
                            pinned_ip,
                        )
                if status not in {301, 302, 303, 307, 308} or not location or not request.get("follow_redirects", True):
                    break
                if method in {"POST", "PUT", "PATCH", "DELETE"}:
                    # A 307/308 would re-send the state-changing request (and its body) to a new
                    # target: that is a second state change nobody approved.
                    raise ActiveExecutionError(method + " redirects are disabled: a state-changing request is never re-sent")
                if redirects >= 2:
                    raise ActiveExecutionError("Redirect limit exceeded")
                next_url = urljoin(current_url, location)
                next_host, next_port, next_ip, next_parsed = _resolve_and_authorize(next_url, scope, task_scope)
                if parsed.scheme == "https" and next_parsed.scheme != "https":
                    raise ActiveExecutionError("HTTPS-to-HTTP redirect downgrade blocked")
                previous_origin = (parsed.scheme, host, port)
                next_origin = (next_parsed.scheme, next_host, next_port)
                if next_parsed.scheme == "http" and parsed.scheme == "https":
                    raise ActiveExecutionError("HTTPS-to-HTTP redirect downgrade blocked")
                if next_origin != previous_origin:
                    headers = {key: value for key, value in headers.items() if not _is_sensitive_name(key)}
                    next_url = _strip_sensitive_query(next_url)
                current_url, host, port, pinned_ip, parsed = next_url, next_host, next_port, next_ip, next_parsed
                redirects += 1

            safe_request = {
                "request_id": request_id, "method": method, "url": _safe_url(url),
                "headers": _safe_headers(headers),
                "body": _redact_text(body) if isinstance(body, str) else ({"upload": True, "filename": upload["filename"], "content_type": upload["content_type"], "size_bytes": len(file_bytes)} if upload is not None else None),
                # Which identity this request went out as, and a fingerprint of the credential
                # references it used. Both come from the SHA-256-pinned manifest, never from a
                # later caller, so the validation layer can require that the response it is about
                # to compare really was fetched as the identity it is being attributed to. The
                # fingerprint is over the environment-variable *names* only -- no secret value is
                # read here, and two identities that share credentials produce the same
                # fingerprint, which is what lets the resolver refuse such a pair.
                "identity": _identity_label(request),
                "credential_fingerprint": _credential_fingerprint(request),
            }
            safe_response = {
                "url": _safe_url(current_url), "status": status,
                "headers": _safe_headers(response_headers),
                "cookie_security_flags": _cookie_security_flags(response_headers),
                "body": response_body, "body_truncated": truncated,
                "note": "Text body and sensitive headers were best-effort redacted before evidence storage.",
            }
            request_artifact = self.vault.capture(
                engagement_id, "http_request", request_id + "-request.json",
                json.dumps(safe_request, ensure_ascii=False, indent=2).encode(),
                task_row["agent"], redacted=True, execution_id=ledger_id, task_id=task_id,
            )
            response_artifact = self.vault.capture(
                engagement_id, "http_response", request_id + "-response.json",
                json.dumps(safe_response, ensure_ascii=False, indent=2).encode(),
                task_row["agent"], redacted=True, execution_id=ledger_id, task_id=task_id,
            )
            evidence_refs = [request_artifact["evidence_id"], response_artifact["evidence_id"]]
            finished_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            with connection:
                connection.execute(
                    """UPDATE active_request_log SET status_code=?,finished_at=?,outcome='completed',evidence_refs_json=?
                       WHERE engagement_id=? AND request_id=?""",
                    (status, finished_at, json.dumps(evidence_refs), engagement_id, request_id),
                )
                self.workflow.store.append_audit(
                    engagement_id, task_row["agent"], "active_http.request_completed",
                    {"task_id": task_id, "request_id": request_id, "method": method,
                     "target_host": host, "status_code": status, "evidence_refs": evidence_refs,
                     "request_manifest_sha256": digest, "ledger_execution_id": ledger_id},
                )
            self.ledger.complete(ledger_id, evidence_refs=evidence_refs, exit_status=status,
                                 resource_usage={"redirects": redirects, "response_truncated": bool(truncated)},
                                 actor="active_executor")
            return {
                "request_id": request_id, "method": method, "target": host,
                "status_code": status, "redirects": redirects,
                "response_headers": _safe_headers(response_headers),
                "cookie_security_flags": _cookie_security_flags(response_headers),
                "response_excerpt": (response_body or "")[:65536],
                "response_body_truncated": truncated,
                "evidence_refs": evidence_refs,
                "execution_id": ledger_id,
            }
        except Exception as exc:
            with connection:
                connection.execute(
                    "UPDATE active_request_log SET finished_at=?,outcome='failed' WHERE engagement_id=? AND request_id=?",
                    (datetime.now(timezone.utc).isoformat(timespec="seconds"), engagement_id, request_id),
                )
                self.workflow.store.append_audit(
                    engagement_id, task_row["agent"], "active_http.request_failed",
                    {"task_id": task_id, "request_id": request_id, "target_host": host,
                     "reason": str(exc)[:300]},
                )
            try:
                # FAILED if the request provably never left (or was read-only); a state-changing
                # request that may already have been sent becomes RECONCILIATION_REQUIRED.
                self.ledger.fail(ledger_id, failure_class=classify_exception(exc), message=str(exc),
                                 actor="active_executor")
            except ExecutionError:
                pass
            raise
        finally:
            if "auth_store" in locals():
                auth_store.close()
            _release_slot(connection, engagement_id, token)
            try:
                budget.release(reservation)   # charges it when already dispatched
            except BudgetError:
                pass                          # already settled on the success path
