"""Which hypotheses the pipeline can execute and validate on its own — and which it cannot.

The honest state of this release:

* **Authorization comparisons** (object-level and function-level) have an automated,
  broker-mediated executor and a deterministic oracle working on vault-resolved evidence. They
  can reach a confirmed finding.
* **Reflection** has an automated executor that sends one benign, non-executing markup probe and
  a sound oracle, but it can only reach INCONCLUSIVE: establishing that markup survived is not
  proof that it executes, and nothing in this release observes execution. It produces prioritised
  leads, which is what it claims to produce.
* **Injection and outbound-request** families still need specialist-built, operator-pinned
  request manifests. The pipeline does not pretend to test them; it returns an explicit,
  actionable evidence request instead of a fabricated result, so the gap is visible in the report
  and never silent.

* **Open redirect, template injection and path traversal** have automated executors and
  deterministic oracles that judge one verified response each, and can reach a confirmed finding.
  Each oracle is built around the specific false positive its class attracts; see
  ``core/validation_engine/oracles.py``.

``shape`` says how the executor drives a strategy:

* ``pair`` — send the same request as two approved identities and compare.
* ``single`` — send one request and judge the response on its own. ``probe`` names the builder in
  :mod:`core.probes` that supplies the payload, and the executor plans every ``single`` strategy
  the same way: one probe, in one non-sensitive query parameter, of one read-only endpoint.

Adding a class is therefore a declaration here plus a probe and an oracle — not a new executor.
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
    shape: str = "pair"           # "pair" (two identities, compared) or "single" (one request)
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
        "sqli", "injection_testing", "sqli", "active_controlled", False, "SQL injection",
        "Requires specialist-built, operator-pinned request manifests; no automated executor in this release."),
    "xss": Strategy(
        "xss", "reflection_testing", "reflected_input", "active_controlled", True, "Reflected input",
        "One benign, non-executing markup probe in a single non-sensitive query parameter of a "
        "read-only endpoint. Establishes whether markup survives; cannot confirm execution, so it "
        "reaches INCONCLUSIVE at best and never a confirmed finding.", shape="single"),
    "ssrf": Strategy(
        "ssrf", "outbound_request_testing", "ssrf", "active_controlled", False, "Server-side request forgery",
        "Requires explicitly authorized callback infrastructure; no automated executor or oracle in this release."),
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
