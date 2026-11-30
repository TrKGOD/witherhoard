"""Deterministic validation oracles, one per vulnerability class.

Each oracle maps observed evidence to a disposition using a deterministic rule, not the
proposer's claim and not "the payload was accepted". Where a sound analyzer already exists
it is reused (object/function authorization, SQLi differential); reflected-input and
security-header oracles are added here. Every oracle returns
``{"disposition", "explanation", "comparison"}``.
"""
from __future__ import annotations

from core.authorization_testing import compare_function_access, compare_object_access
from core.html_context import analyze
from core.protocol_testing import analyze_sqli_pair
from core.validation_engine.records import INCONCLUSIVE, REFUTED, SUPPORTED


class OracleError(ValueError):
    pass


def evidence_request(kind: str, reason: str, **detail) -> dict:
    """A structured statement of what further evidence would settle an inconclusive result.

    The planner turns these into follow-up work *only when the facts they ask for change*, so
    an inconclusive test is never simply repeated.
    """
    return {"kind": kind, "reason": reason, "detail": detail}


def object_authorization(request: dict) -> dict:
    """BOLA/IDOR: reuse the object-access comparison; access by a non-owner confirms it."""
    comparison = compare_object_access(
        request["owner_response"], request["other_response"],
        owner_identity=request["owner_identity"], other_identity=request["other_identity"],
        object_reference=request["object_reference"])
    classification = comparison["classification"]
    ownership_confirmed = bool(request.get("ownership_confirmed"))
    requests: list = []
    if classification == "potential_bola_same_object_representation":
        disposition = SUPPORTED
        explanation = ("A non-owner identity received the owner's exact normalized object "
                       "representation — broken object-level authorization.")
    elif classification == "potential_bola_access_granted" and ownership_confirmed:
        disposition = SUPPORTED
        explanation = ("A non-owner identity received a successful response for an object "
                       "confirmed to belong to another identity.")
    elif classification == "potential_bola_access_granted":
        disposition = INCONCLUSIVE
        explanation = ("A non-owner received a success response, but object ownership was not "
                       "confirmed (could be public or shared); confirm ownership to validate.")
        requests = [evidence_request(
            "confirm_object_ownership", "ownership of the object is not declared by the control plane",
            object=request["object_reference"], owner_identity=request["owner_identity"])]
    elif classification == "access_denial_observed":
        disposition = REFUTED
        explanation = "The non-owner identity was denied; object-level authorization held."
    else:
        disposition = INCONCLUSIVE
        explanation = comparison.get("rationale", "The comparison did not establish an authorization decision.")
        kind = {"inconclusive_truncated_response": "retest_with_complete_response",
                "invalid_owner_baseline": "establish_valid_owner_baseline"}.get(classification, "additional_comparison")
        requests = [evidence_request(kind, comparison.get("rationale", explanation),
                                     object=request["object_reference"])]
    return {"disposition": disposition, "explanation": explanation, "comparison": comparison,
            "evidence_requests": requests}


def function_authorization(request: dict) -> dict:
    """BFLA: reuse the function-access comparison across approved roles."""
    comparison = compare_function_access(
        request["baseline_response"], request["lower_privilege_response"],
        baseline_role=request["baseline_role"], comparison_role=request["comparison_role"],
        function_reference=request["function_reference"])
    classification = comparison["classification"]
    policy_confirms_restriction = bool(request.get("role_restriction_confirmed"))
    requests: list = []
    if classification == "potential_function_level_authorization_gap" and policy_confirms_restriction:
        disposition = SUPPORTED
        explanation = ("A lower-privilege role invoked a function documented as restricted — "
                       "broken function-level authorization.")
    elif classification == "potential_function_level_authorization_gap":
        disposition = INCONCLUSIVE
        explanation = ("A lower-privilege role received success, but the function's role "
                       "restriction was not confirmed; confirm the policy to validate.")
        requests = [evidence_request(
            "confirm_function_role_restriction", "the control plane does not declare the function restricted",
            function=request["function_reference"], role=request["baseline_role"])]
    elif classification == "access_denial_observed":
        disposition = REFUTED
        explanation = "The lower-privilege role was denied; function-level authorization held."
    else:
        disposition = INCONCLUSIVE
        explanation = comparison.get("rationale", "The role comparison was inconclusive.")
        requests = [evidence_request("additional_comparison", explanation, function=request["function_reference"])]
    return {"disposition": disposition, "explanation": explanation, "comparison": comparison,
            "evidence_requests": requests}


def sqli(request: dict) -> dict:
    """SQL injection: reuse the differential analyzer; a boolean differential validates."""
    comparison = analyze_sqli_pair(request["samples"])
    requests: list = []
    if comparison["boolean_pair_differs"]:
        disposition = SUPPORTED
        explanation = ("True/false payloads produced a reproducible, controlled response "
                       "difference consistent with SQL injection (no data extracted).")
    elif comparison["findings"]:
        disposition = INCONCLUSIVE
        explanation = ("A SQL signal was observed (error string or timing) but no reproducible "
                       "boolean differential; gather controlled samples before confirming.")
        requests = [evidence_request("additional_controlled_samples", explanation,
                                     signals=list(comparison["findings"]))]
    else:
        disposition = REFUTED
        explanation = "No SQL-injection signal was established across the samples."
    return {"disposition": disposition, "explanation": explanation, "comparison": comparison,
            "evidence_requests": requests}


def reflected_input(request: dict) -> dict:
    """Reflected XSS: *echoed* is not *injected*, and *injected* is not *executed*.

    The rule this replaces treated a marker reflected in an "executable context" (HTML body, an
    HTML attribute, or a JavaScript string) as a confirmation. That is unsound, and in the common
    case trivially so: a probe marker is alphanumeric, so it comes back byte-identical whether the
    application escaped the payload around it or not. ``<p>MARKER</p>`` was therefore read as
    confirmed XSS, which almost every application that echoes a search term would have produced.

    What this oracle judges instead, from :mod:`core.html_context`:

    * **SUPPORTED** only when an independent execution observation for this marker was resolved
      from evidence -- a browser recording the injected script actually running. A response body
      alone can never reach this disposition, because a Content-Security-Policy, a sandbox or the
      sink's own escaping can all stop injected markup from executing.
    * **INCONCLUSIVE, injection established** when the HTML parser saw an element or an attribute
      that only the probe could have created. Tag names and attribute names are never
      entity-decoded, so this is a deterministic proof of *markup injection* -- a strong,
      prioritisable lead, and still not a confirmed finding.
    * **INCONCLUSIVE, echo only** when the marker came back but produced no structure. The sinks
      it landed in are named so the next cycle can choose a context-appropriate payload rather
      than repeat the same probe.
    * **REFUTED** when the marker did not come back, or every occurrence arrived entity-encoded.

    No component in this release produces an execution observation, so in practice this oracle is
    lead-generating: it is wired to accept one rather than to pretend it has one.
    """
    marker = str(request.get("marker", "")).strip()
    if not marker:
        raise OracleError("reflected_input requires a unique marker")
    try:
        report = analyze(request.get("response_body", ""), marker)
    except ValueError as exc:
        raise OracleError("reflected_input requires a parser-safe marker: " + str(exc)) from exc

    # Resolved from a verified execution-observation artifact; the resolver refuses it inline, so
    # a proposer cannot assert its own execution.
    observation = request.get("execution_observation") or {}
    observed = bool(observation.get("executed")) and observation.get("marker") == marker
    # Markup injection is only meaningful in a response a browser actually parses as markup. A JSON
    # or text/plain body that echoes the probe contains no injected *element*, however the HTML
    # parser reads its bytes, so the structural signal must be gated on the served content type.
    content_type = str(request.get("content_type") or "").lower()
    renders_as_html = "html" in content_type or "xml" in content_type
    comparison = {**report.as_dict(), "execution_observed": observed,
                  "execution_observation": observation or None,
                  "content_type": content_type or None, "renders_as_html": renders_as_html,
                  "structural_injection": report.structural_injection and renders_as_html}
    requests: list = []

    if observed:
        disposition = SUPPORTED
        explanation = ("An independent browser observation recorded the injected script executing "
                       "for this marker" + (" (markup injection also established by the parser)."
                                            if report.structural_injection else "."))
    elif report.structural_injection and not renders_as_html:
        disposition = INCONCLUSIVE
        explanation = (f"The probe's markup survived in the body, but the response is served as "
                       f"'{content_type or 'an unspecified type'}', which a browser does not parse "
                       "as markup, so no element was injected. This matters only if the response's "
                       "content type can be influenced or a client renders it as HTML.")
        requests = [evidence_request(
            "confirm_response_is_rendered_as_html",
            "the probe survived but the response is not served as HTML",
            marker=marker, content_type=content_type or None, contexts=list(report.contexts))]
    elif report.structural_injection:
        disposition = INCONCLUSIVE
        injected = ", ".join(sorted(f"{i.kind}:{i.name}" for i in report.injections))
        explanation = ("Markup injection is established -- the response's parsed structure contains "
                       f"[{injected}], which only the probe could have created -- but no execution "
                       "was observed, so this is a prioritised lead and not a confirmed finding.")
        requests = [evidence_request(
            "observe_execution_in_browser",
            "markup injection is proven; execution must be observed before this can be confirmed",
            marker=marker, injections=[i.kind + ":" + i.name for i in report.injections],
            contexts=list(report.contexts))]
    elif not report.reflected:
        disposition = REFUTED
        explanation = "The marker was not reflected in the response."
    elif report.fully_neutralised:
        disposition = REFUTED
        explanation = ("Every reflection of the marker arrived entity-encoded; the output is "
                       "contextually escaped at each sink observed.")
    else:
        disposition = INCONCLUSIVE
        explanation = ("The marker was echoed into " + ", ".join(report.contexts) +
                       " but changed no document structure, so nothing about execution is "
                       "established; a context-appropriate breakout probe is required.")
        requests = [evidence_request(
            "probe_sink_with_context_payload",
            "the marker is echoed but no markup was injected; the sink needs its own breakout probe",
            marker=marker, contexts=list(report.contexts),
            sinks=sorted({o.detail for o in report.occurrences if o.detail}))]
    return {"disposition": disposition, "explanation": explanation, "comparison": comparison,
            "evidence_requests": requests}


def ssrf(request: dict) -> dict:
    """SSRF: an operator-verified out-of-band callback confirms; reflection alone does not.

    Deliberately has no REFUTED outcome: one check that observed neither a callback nor a
    reflection does not rule out blind or asynchronous SSRF (the same limitation
    ``core.security_testing.analyze_ssrf_probe`` already states), so it can only ever be
    SUPPORTED or INCONCLUSIVE.
    """
    marker = str(request.get("marker", "")).strip()
    if not marker:
        raise OracleError("ssrf requires a unique marker")
    callback_matched = bool(request.get("callback_matched"))
    reflected = bool(request.get("marker_reflected"))
    comparison = {"marker": marker, "callback_matched": callback_matched, "marker_reflected": reflected}
    requests: list = []
    if callback_matched:
        disposition = SUPPORTED
        explanation = ("An out-of-band callback bearing the unique marker was received by the "
                       "operator's own listener, consistent with the target issuing a request to "
                       "an external destination it was asked to fetch.")
    elif reflected:
        disposition = INCONCLUSIVE
        explanation = ("The marker was reflected in the application's own response, but no "
                       "operator-observed callback was supplied; reflection alone does not "
                       "establish that the target fetched the URL.")
        requests = [evidence_request("confirm_outbound_fetch", explanation, marker=marker)]
    else:
        disposition = INCONCLUSIVE
        explanation = ("Neither a callback nor a reflection was observed; this does not rule out "
                       "blind or asynchronous SSRF.")
        requests = [evidence_request("extend_observation_window", explanation, marker=marker)]
    return {"disposition": disposition, "explanation": explanation, "comparison": comparison,
            "evidence_requests": requests}


_SECURITY_HEADERS = {
    "content-security-policy", "strict-transport-security", "x-content-type-options",
    "referrer-policy", "permissions-policy", "x-frame-options",
}


def security_header(request: dict) -> dict:
    """Security misconfiguration: a required header is absent (deterministic, low severity)."""
    headers = {str(k).lower() for k in (request.get("response_headers") or {})}
    required = str(request.get("required_header", "")).lower()
    if required not in _SECURITY_HEADERS:
        raise OracleError("security_header requires a known required_header")
    comparison = {"required_header": required, "present": required in headers,
                  "observed_security_headers": sorted(headers & _SECURITY_HEADERS)}
    if required in headers:
        disposition = REFUTED
        explanation = f"The required security header '{required}' is present."
    else:
        disposition = SUPPORTED
        explanation = f"The required security header '{required}' is absent (misconfiguration)."
    return {"disposition": disposition, "explanation": explanation, "comparison": comparison}


ORACLES = {
    "object_authorization": object_authorization,
    "function_authorization": function_authorization,
    "sqli": sqli,
    "reflected_input": reflected_input,
    "ssrf": ssrf,
    "security_header": security_header,
}
