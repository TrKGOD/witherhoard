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

Each of the three above is deliberately narrower than "test this endpoint": only the first
(alphabetically) query-string or GET-form parameter, GET/HEAD only, and the exact techniques
named above. Form POST bodies, JSON bodies, headers and a second query parameter on the same
endpoint are not probed.

``shape`` says how the executor drives a strategy: ``pair`` sends the same request as two
identities and compares; ``single`` sends one request and judges the response on its own
(reflection, escalating to a browser as above); ``single_response`` sends one request and judges
it with no escalation and no "was this request itself echoed" check (SSRF, which judges an
out-of-band callback log instead); ``triple`` sends three requests (a baseline and a true/false
boolean pair) and compares them (SQL injection).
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
        "One quote-delimited boolean pair against the endpoint's first query parameter, GET-only; "
        "no numeric-context, UNION, stacked, time-based or error-extraction technique. A "
        "reflection-confound check declines to trust the differential when the endpoint simply "
        "echoes the payload back.", shape="triple"),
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
}
