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

``shape`` says how the executor drives a strategy: ``pair`` sends the same request as two
identities and compares, ``single`` sends one request and judges the response on its own.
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
}
