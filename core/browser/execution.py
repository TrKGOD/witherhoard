"""DOM execution producer: the only thing that can confirm reflected XSS.

``core.html_context`` establishes whether a probe's markup *survived*; that is injection, not
execution. A Content-Security-Policy, a sandbox attribute, a trusted-types policy or the sink's own
escaping can each let markup through and still stop it running. Confirming reflected XSS therefore
needs evidence that script the probe introduced **actually ran**, and this module is what produces
it: a ``dom_execution`` artifact for the vault, consumed by the existing
:func:`core.validation_engine.oracles.reflected_input` oracle through its existing optional
``execution`` evidence role. No second evidence system, no second oracle.

How execution is detected, and why it is not reflection in disguise:

* the driver installs a **beacon** -- a uniquely named function bound from the host into the page
  (``window.<beacon>``) -- before navigation;
* the payload's only effect is to call that beacon with the probe's marker;
* the observation records the marker **the page actually passed**, never the one that was asked
  for, so a page that calls the beacon with something else cannot confirm this probe.

The beacon exists only in the automation context: nothing is written to the target, nothing is
exfiltrated, and the payload performs no state change. It is still an *executing* payload, so it
runs only behind the engagement's scope check, and only once markup injection has already been
established -- the pipeline never fires it speculatively.

Browser traffic is the one network path that does not go through the HTTP broker
(``docs/BROWSER_INTELLIGENCE.md``), so this module carries the broker's own guards: the shared
:class:`~core.browser.scope.OriginScope` allowlist is checked before a browser is started and again
on the post-navigation URL, and every request the page makes outside scope is aborted.

Browser I/O lives behind :class:`ExecutionDriver`, so the surrounding logic -- association,
timeouts, crashes, provenance -- is tested deterministically, while the real-browser path is
verified against a local lab application by an end-to-end test that CI runs with
``WITHERHOARD_REQUIRE_BROWSER=1`` and therefore cannot pass by skipping.
"""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit, urlunsplit

from core.browser.scope import OriginScope
from core.redaction import is_sensitive_name, redact
from core.store import utc_now

# A JS identifier, unique per probe, so one page's beacon call can never satisfy another probe.
_BEACON = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}\Z")
MAX_HTML_CHARS = 200_000
DEFAULT_TIMEOUT_MS = 10_000

# Dispositions this module reports. They are *observations*, not validation dispositions: the
# oracle decides what each is worth.
EXECUTED = "executed"
NOT_EXECUTED = "not_executed"
TIMED_OUT = "timed_out"
FAILED = "failed"
REFUSED = "refused_out_of_scope"


class ExecutionProbeError(ValueError):
    """The probe could not be built or the request was refused before any browser started."""


@dataclass(frozen=True)
class ExecutionProbe:
    """A marker, the beacon it must call, and the payload that would make it call it."""
    marker: str
    beacon: str
    payload: str

    @property
    def injected_element(self) -> str:
        return "svg"


def new_execution_probe(nonce: str | None = None) -> ExecutionProbe:
    """Build a probe whose only effect, if it executes, is to call its own beacon.

    The payload closes a quoted attribute value and its tag, then opens an ``svg`` whose ``onload``
    calls the beacon. ``svg``/``onload`` fires on parse, so detection does not depend on a network
    request succeeding or failing, and the handler does nothing else: no navigation, no storage, no
    outbound request, no state change.
    """
    token = (nonce or uuid.uuid4().hex)[:12].lower()
    marker = "wh" + token
    beacon = "whx" + token
    if not _BEACON.fullmatch(beacon):           # unreachable with a hex token; checked, not assumed
        raise ExecutionProbeError("the beacon name is not a valid JavaScript identifier")
    payload = f"\"><svg onload=\"{beacon}('{marker}')\">"
    return ExecutionProbe(marker=marker, beacon=beacon, payload=payload)


@dataclass
class ExecutionObservation:
    """What a driver reports after loading one probe URL.

    Every field except ``outcome`` comes from untrusted page content. ``reported_marker`` is what
    the page passed to the beacon -- deliberately separate from the marker that was requested, so
    the caller compares them instead of trusting them.
    """
    requested_url: str
    outcome: str = NOT_EXECUTED
    final_url: str = ""
    reported_marker: str = ""
    beacon_calls: tuple = ()
    status: int | None = None
    html: str = ""
    content_type: str = ""
    detail: str = ""

    @property
    def executed(self) -> bool:
        return self.outcome == EXECUTED

    @property
    def conclusive(self) -> bool:
        """False when the browser never got far enough to say anything either way."""
        return self.outcome in (EXECUTED, NOT_EXECUTED)


class ExecutionDriver:
    """Interface a concrete execution backend must implement."""

    def observe(self, url: str, *, beacon: str, timeout_ms: int) -> ExecutionObservation:  # pragma: no cover
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - interface
        return None


def build_probe_url(origin: str, path: str, parameter: str, payload: str) -> str:
    """Put ``payload`` in ``parameter`` of ``origin+path``, dropping any existing query."""
    if not parameter or is_sensitive_name(parameter):
        # A credential parameter must never carry a payload, and `_safe_url` would redact its value
        # out of the evidence anyway, leaving nothing for the oracle to read.
        raise ExecutionProbeError("refusing to probe a sensitive parameter name: " + str(parameter))
    base = urlsplit((origin or "").rstrip("/") + (path or "/"))
    if base.scheme not in {"http", "https"} or not base.hostname:
        raise ExecutionProbeError("the probe target must be an absolute http(s) URL")
    return urlunsplit((base.scheme, base.netloc, base.path or "/",
                       urlencode({parameter: payload}), ""))


class DomExecutionProber:
    """Runs one execution probe and returns an observation. Opens no socket itself."""

    def __init__(self, driver: ExecutionDriver, origin_scope: OriginScope, *,
                 timeout_ms: int = DEFAULT_TIMEOUT_MS, audit=None) -> None:
        self.driver = driver
        self.scope = origin_scope
        self.timeout_ms = min(max(int(timeout_ms), 1000), 60_000)
        self.audit = audit or (lambda event, details: None)

    def probe(self, url: str, probe: ExecutionProbe) -> ExecutionObservation:
        allowed, reason = self.scope.check(url)
        if not allowed:
            # Refused before a browser is started, not after.
            self.audit("browser.execution_refused", {"reason": redact(str(reason))[:200]})
            return ExecutionObservation(requested_url=url, outcome=REFUSED,
                                        detail="out_of_scope: " + str(reason)[:200])
        try:
            observation = self.driver.observe(url, beacon=probe.beacon, timeout_ms=self.timeout_ms)
        except Exception as exc:  # noqa: BLE001 - a driver crash must not crash the pipeline
            self.audit("browser.execution_driver_error", {"error": type(exc).__name__})
            return ExecutionObservation(requested_url=url, outcome=FAILED,
                                        detail="driver_error: " + type(exc).__name__)
        observation.requested_url = url
        # A driver that navigated out of scope cannot contribute evidence, whatever it reports.
        if observation.final_url and not self.scope.allows(observation.final_url):
            self.audit("browser.execution_left_scope", {"outcome": observation.outcome})
            return ExecutionObservation(requested_url=url, outcome=REFUSED,
                                        final_url=observation.final_url,
                                        detail="navigation left the engagement scope")
        # The page must have called the beacon with THIS probe's marker. A call carrying anything
        # else is recorded and refused: one probe's execution can never confirm another's.
        if observation.outcome == EXECUTED and observation.reported_marker != probe.marker:
            self.audit("browser.execution_marker_mismatch",
                       {"expected": probe.marker, "reported": observation.reported_marker[:64]})
            observation.outcome = NOT_EXECUTED
            observation.detail = ("the beacon was called with a marker this probe did not send: "
                                 + str(observation.reported_marker)[:64])
        return observation


def execution_artifact(observation: ExecutionObservation, probe: ExecutionProbe, *,
                       parameter: str, observed_by: str) -> dict:
    """The ``dom_execution`` payload, in the shape the evidence resolver reads.

    ``executed`` is true only for a conclusive, marker-matched execution. ``request_url`` ties the
    artifact to the exact URL that produced it, so the resolver can refuse a set of artifacts that
    do not describe the same test.
    """
    return {
        "marker": probe.marker,
        "executed": observation.outcome == EXECUTED and observation.reported_marker == probe.marker,
        "outcome": observation.outcome,
        "request_url": observation.requested_url,
        "final_url": observation.final_url or observation.requested_url,
        "parameter": parameter,
        "payload": probe.payload,
        "beacon": probe.beacon,
        "reported_marker": observation.reported_marker,
        "beacon_calls": list(observation.beacon_calls),
        "observed_by": observed_by,
        "detail": redact(str(observation.detail))[:300],
        "observed_at": utc_now(),
        "note": "Execution was observed in an automation browser. The beacon is bound from the "
                "host and exists only in that context; the payload performed no state change.",
    }


def capture_execution_evidence(vault, engagement_id: str, name: str, observation: ExecutionObservation,
                               probe: ExecutionProbe, *, parameter: str, captured_by: str,
                               execution_id: str | None = None, task_id: str | None = None) -> dict:
    """Store the browser's request, response and execution record as three vault artifacts.

    All three describe the same navigation, so a validation request built from them cannot mix one
    test's response with another's execution record. Returns the role -> evidence id mapping the
    validation engine expects.
    """
    artifact = execution_artifact(observation, probe, parameter=parameter, observed_by=captured_by)
    request = {"request_id": name, "method": "GET", "url": observation.requested_url,
               "headers": {}, "body": None,
               "note": "Issued by the automation browser, not the HTTP broker; scope was checked "
                       "before navigation and again on the post-navigation URL."}
    response = {"url": observation.final_url or observation.requested_url,
                "status": observation.status, "headers": {"Content-Type": observation.content_type},
                "cookie_security_flags": [],
                "body": redact(str(observation.html))[:MAX_HTML_CHARS],
                "body_truncated": len(str(observation.html)) > MAX_HTML_CHARS,
                "note": "Rendered DOM as the automation browser saw it; best-effort redacted."}

    def store(kind, payload, suffix):
        return vault.capture(engagement_id, kind, f"{name}-{suffix}.json",
                             json.dumps(payload, sort_keys=True, ensure_ascii=False).encode(),
                             captured_by, redacted=True, execution_id=execution_id,
                             task_id=task_id)["evidence_id"]

    return {"request": store("http_request", request, "request"),
            "response": store("http_response", response, "response"),
            "execution": store("dom_execution", artifact, "execution")}
