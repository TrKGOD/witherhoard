"""Which hypotheses the pipeline can execute and validate on its own — and which it cannot.

The honest state of this release:

* **Authorization comparisons** (object-level and function-level) have an automated,
  broker-mediated executor and a deterministic oracle working on vault-resolved evidence. They
  can reach a confirmed finding.
* **Reflection** has an automated executor that sends one benign, non-executing markup probe and
  a sound oracle. On its own it can only reach INCONCLUSIVE: establishing that markup survived is
  not proof that it executes. It escalates to a real browser execution observation — never
  speculatively, only once markup injection is already established, and only when the pipeline was
  given an ``execution_driver`` — which is the one thing that can carry it to a confirmed finding.
* **SQL injection** has an automated executor that sends one well-known, non-destructive
  technique — a quote-delimited boolean pair — against the endpoint's first query (or GET-form)
  parameter, judged by the existing differential oracle. A reflection-confound check declines to
  trust the differential when the endpoint simply echoes the payload back (raw or HTML-escaped),
  which the oracle alone cannot tell apart from a genuine SQL-logic difference.
* **Server-side request forgery** has an automated executor that orchestrates an operator-run
  callback listener (``rules_of_engagement.ssrf_callback_url``, scope-validated) already running
  outside this framework — it never stands up or hosts one itself. Absence of a callback never
  reaches REFUTED: it does not rule out blind or asynchronous SSRF.
* **Open redirect, template injection and path traversal** have automated executors and
  deterministic oracles that judge one verified response each, and can reach a confirmed finding.
  Each oracle is built around the specific false positive its class attracts; see
  ``core/validation_engine/oracles.py``.

Every automated class above is deliberately narrower than "test this endpoint": one parameter of
one endpoint, and the exact technique named with it. SQL injection and reflection take the first
(alphabetically) parameter; the probe classes take the first parameter whose *name* carries their
signal (``core.probes``); SSRF takes the first URL-fetch parameter.

The probe is placed in the parameter's own **input location** (``core.request_shape``): a query
parameter is a read-only GET exactly as before, and -- since CAPABILITY_AUDIT #9 -- a form or JSON
**body** parameter is sent with the endpoint's body method (POST/PUT/PATCH). A body probe is
state-changing, so it runs only against an endpoint the operator has individually approved in
``rules_of_engagement.approved_active_probes`` (and with the ``state-changing-http`` class allowed);
absent that, it fails closed with an evidence request. Headers, cookies, path segments and
multipart are the remainder of #9 and are still not probed, because a marker placed in a header or
cookie would not appear in the vaulted request evidence the resolver checks. No class tries a second
technique or an encoding variant.

``shape`` says how the executor drives a strategy:

* ``pair`` — send the same request as two approved identities and compare.
* ``single`` — send one request and judge the response on its own. ``probe`` names the builder in
  :mod:`core.probes` that supplies the payload, and the executor plans every ``single`` strategy
  the same way: one probe, in one non-sensitive query parameter, of one read-only endpoint.
  Reflection (``probe=""``) is the one that escalates to a real browser execution observation, as
  described above; the probe classes judge their one response and stop.
* ``single_response`` — send one request and judge it with no escalation and no "was this request
  itself echoed" check (SSRF, which judges an out-of-band callback log instead).
* ``triple`` — send three requests (a baseline and a true/false boolean pair) and compare them
  (SQL injection).

Adding a ``single`` class is therefore a declaration here plus a probe and an oracle — not a new
executor.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Strategy:
    category: str                 # planner hypothesis category
    capability: str               # capability the tool selector must resolve
    vulnerability_class: str      # validation oracle that judges the evidence
    max_profile: str              # highest execution profile this strategy may use
    automated: bool               # True only when an executor + oracle exist and are tested
    title: str
    note: str = ""
    shape: str = "pair"           # "pair" | "single" | "single_response" | "triple" -- see above
    probe: str = ""               # core.probes builder for a "single" strategy; "" = reflection


STRATEGIES = {
    "idor_bola": Strategy(
        "idor_bola", "authorization_comparison", "object_authorization", "active_controlled", True,
        "Broken object-level authorization",
        "Paired read-only requests for the same object as its declared owner and as another identity."),
    "bfla": Strategy(
        "bfla", "authorization_comparison", "function_authorization", "active_controlled", True,
        "Broken function-level authorization",
        "Paired read-only requests to a role-restricted function as a privileged and an unprivileged identity."),
    "sqli": Strategy(
        "sqli", "injection_testing", "sqli", "active_controlled", True, "SQL injection",
        "One quote-delimited boolean pair against the endpoint's first parameter, in its own input "
        "location (a query GET, or an operator-approved form/JSON body); no numeric-context, UNION, "
        "stacked, time-based or error-extraction technique. A reflection-confound check declines to "
        "trust the differential when the endpoint simply echoes the payload back.", shape="triple"),
    "xss": Strategy(
        "xss", "reflection_testing", "reflected_input", "active_controlled", True, "Reflected input",
        "One benign, non-executing markup probe in a single non-sensitive query parameter of a "
        "read-only endpoint. Establishes whether markup survives, and escalates to a real browser "
        "execution observation -- never speculatively -- only once that is established and only "
        "when an execution_driver was configured; otherwise it reaches INCONCLUSIVE at best.",
        shape="single"),
    "ssrf": Strategy(
        "ssrf", "outbound_request_testing", "ssrf", "active_controlled", True,
        "Server-side request forgery",
        "Requires an operator-run, scope-listed callback already configured as "
        "rules_of_engagement.ssrf_callback_url; this framework never hosts the listener itself. "
        "Only targets a query parameter whose name matches a URL-fetch hint. Absence of a "
        "callback never reaches REFUTED.", shape="single_response"),
    "open_redirect": Strategy(
        "open_redirect", "redirect_testing", "open_redirect", "active_controlled", True,
        "Open redirect",
        "One probe naming a reserved .invalid host in a redirect-like parameter, sent without "
        "following redirects. Confirmed only when the response's Location HOSTNAME becomes that "
        "host; the payload echoed inside a same-origin Location is a refutation.",
        shape="single", probe="open_redirect"),
    "ssti": Strategy(
        "ssti", "template_injection_testing", "ssti", "active_controlled", True,
        "Server-side template injection",
        "One probe asking the server to multiply two caller-chosen primes, fenced per engine "
        "family. Confirmed only when the product replaces the expression; an echoed expression is "
        "a refutation. Reflected sinks only -- blind template injection is not covered.",
        shape="single", probe="ssti"),
    "path_traversal": Strategy(
        "path_traversal", "traversal_testing", "path_traversal", "active_controlled", True,
        "Path traversal",
        "One read-only traversal probe in a path-like parameter. Confirmed only by the target "
        "file's content signature, never by status code or by the path being echoed back. One "
        "canonical ../ form only: no encoding or filter-bypass variants.",
        shape="single", probe="path_traversal"),
}
