"""Deterministic validation oracles, one per vulnerability class.

Each oracle maps observed evidence to a disposition using a deterministic rule, not the
proposer's claim and not "the payload was accepted". Where a sound analyzer already exists
it is reused (object/function authorization, SQLi differential); reflected-input and
security-header oracles are added here. Every oracle returns
``{"disposition", "explanation", "comparison"}``.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from core.authorization_testing import compare_function_access, compare_object_access
from core.html_context import analyze
from core.probes import ProbeError, traversal_signatures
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


def open_redirect(request: dict) -> dict:
    """Open redirect: the response's ``Location`` *hostname* must become the probe's host.

    The false positive this oracle exists to reject is the common one: an application that echoes
    the supplied URL back inside its own redirect, as in
    ``Location: /login?next=https://wh….invalid/``. The payload is present in the header, the
    status is a redirect, and nothing is wrong — the browser stays on the application's origin.
    Substring matching on the header would confirm it. So the header is parsed and the hostname is
    compared for EQUALITY with the probe's host -- not for containing the marker, which would also
    confirm ``Location: https://wh….invalid.cdn.example.com/``, a name the application built around
    the input that resolves under its own domain and not the probe's.
    """
    marker = str(request.get("marker", "")).strip()
    if not marker:
        raise OracleError("open_redirect requires a unique marker")
    status = request.get("status_code")
    headers = {str(k).lower(): str(v) for k, v in (request.get("response_headers") or {}).items()}
    location = headers.get("location", "")
    probe_host = str(request.get("probe_host") or (marker + ".invalid")).lower()
    application_host = (urlsplit(str(request.get("request_url") or "")).hostname or "").lower()
    # The verdict turns on comparing the redirect's host with this one, so an unrelated value here
    # decides the answer by itself. The resolver ties it to the executed request; this is the same
    # check at the oracle, so a direct call cannot be given the application's own host and have a
    # benign same-origin redirect confirmed.
    if marker not in probe_host:
        raise OracleError("open_redirect requires a probe host carrying the probe's marker")
    if probe_host == application_host:
        raise OracleError("the probe host cannot be the application's own host")
    try:
        target = urlsplit(location)
        target_host = (target.hostname or "").lower()
    except ValueError:
        target, target_host = None, ""
    # Deliberately NOT the raw Location header. `ValidationRecordStore.persist` writes this dict
    # verbatim, and `core/validation_engine/records.py` states that a record stores "references
    # and a comparison summary -- never raw bodies, secrets or tokens". A redirect-shaped
    # parameter (`next`, `returnTo`, `redirect_uri`) is overwhelmingly part of an authentication
    # flow, so when the application ignores the probe and redirects to its real destination the
    # header routinely carries an OAuth authorization code, a `state`, or a password-reset token
    # -- and `core/redaction.py` does not strip a query parameter, so storing the header would
    # put that in the engagement database permanently. Nothing is lost: the verdict turns on the
    # hostname and on where the marker landed, which is all recorded below. `location_present`
    # separates "a 3xx with no Location at all" from "a relative Location", which both leave
    # `redirect_host` empty. Every sibling oracle holds the same line -- ssti records engine
    # tags, path_traversal records signature names, never the content that matched.
    comparison = {"status_code": status, "location_present": bool(location),
                  "probe_host": probe_host,
                  "redirect_host": target_host, "application_host": application_host,
                  "marker_in_location": marker in location,
                  "marker_in_redirect_host": bool(target_host) and marker in target_host}
    requests: list = []

    if not isinstance(status, int) or not 300 <= status < 400:
        disposition = REFUTED
        explanation = (f"The response was {status}, not a redirect; the parameter does not drive a "
                       "redirect at all.")
    elif not location:
        disposition = INCONCLUSIVE
        explanation = "The response is a redirect but carries no Location header to judge."
        requests = [evidence_request("capture_redirect_header",
                                     "a 3xx without a Location header settles nothing", status=status)]
    elif target_host == probe_host:
        disposition = SUPPORTED
        explanation = (f"The application redirected to '{target_host}', the host supplied entirely "
                       "by the probe — the redirect destination is attacker-controlled.")
    elif marker in target_host:
        # The marker reached the hostname but the hostname is not the probe's host, so the
        # application built a name of its own around the input -- as in
        # ``Location: https://wh….invalid.cdn.example.com/``, which resolves under the
        # application's own domain, not the probe's. Partial influence over a hostname is not a
        # redirect to a host the attacker chooses, so this is never a confirmation.
        disposition = INCONCLUSIVE
        explanation = (f"The probe's marker reached the redirect hostname ('{target_host}') but the "
                       f"host is not the probe's own ('{probe_host}'): the application embedded the "
                       "input in a name it constructed, so the destination is not attacker-chosen.")
        requests = [evidence_request(
            "probe_redirect_with_a_second_host",
            "the marker influences the hostname without becoming it; a second, differently shaped "
            "probe host distinguishes a prefix/suffix template from a controllable destination",
            observed_host=target_host, probe_host=probe_host)]
    elif not target_host:
        disposition = REFUTED
        explanation = ("The redirect target is relative, so it stays on the application's own "
                       "origin however the parameter is echoed.")
    elif target_host == application_host:
        disposition = REFUTED
        explanation = (f"The redirect stays on the application's own host ('{target_host}'); the "
                       "probe URL is only echoed inside it, which is not a redirect to it.")
    else:
        disposition = INCONCLUSIVE
        explanation = (f"The application redirects off-origin to '{target_host}', which the probe "
                       "did not supply; the destination may be fixed rather than controllable.")
        requests = [evidence_request(
            "probe_redirect_with_a_second_host",
            "the redirect leaves the origin but not to the probe's host; a second, different probe "
            "host distinguishes a fixed destination from a controllable one",
            observed_host=target_host)]
    return {"disposition": disposition, "explanation": explanation, "comparison": comparison,
            "evidence_requests": requests}


def ssti(request: dict) -> dict:
    """Server-side template injection: the server returned arithmetic the probe asked for.

    Decided by *evaluation*, never by reflection. Each expression is fenced by its own marker, so
    the product has to appear exactly where the expression was; a page that merely contains the
    number elsewhere does not match, and an expression echoed back unchanged is an explicit
    refutation rather than a weak signal.
    """
    marker = str(request.get("marker", "")).strip()
    body = str(request.get("response_body", ""))
    expected = request.get("expected") or {}
    literals = request.get("literals") or {}
    if not isinstance(literals, dict):
        raise OracleError("ssti literal forms must be a mapping of engine to expression")
    if not marker or not isinstance(expected, dict) or not expected:
        raise OracleError("ssti requires a marker and the expected evaluated forms")
    # Every needle must be fenced by the marker, or a response merely containing some common word
    # would confirm evaluation. The fence is the whole reason this class is decidable from one
    # response, so it is enforced rather than assumed.
    if any(marker not in str(needle) for needle in list(expected.values()) + list(literals.values())):
        raise OracleError("every ssti expected and literal form must be fenced by the marker")
    evaluated = sorted(tag for tag, needle in expected.items() if str(needle) in body)
    echoed = sorted(tag for tag, needle in (literals or {}).items() if str(needle) in body)
    comparison = {"marker_present": marker in body, "evaluated_engines": evaluated,
                  "echoed_engines": echoed, "product": request.get("product"),
                  "factors": request.get("factors")}
    requests: list = []

    if evaluated:
        disposition = SUPPORTED
        explanation = ("The server evaluated an expression the probe supplied and returned its "
                       f"product in place of the expression ({', '.join(evaluated)} syntax) — "
                       "server-side template injection.")
    elif echoed:
        disposition = REFUTED
        explanation = (f"The expression came back unchanged ({', '.join(echoed)} syntax): the input "
                       "reaches the output but is not evaluated as a template.")
    elif marker not in body:
        disposition = REFUTED
        explanation = ("The probe was not reflected, so no template sink is observable here. This "
                       "oracle judges reflected output only and does not cover blind SSTI.")
        requests = [evidence_request(
            "blind_template_injection_requires_a_side_channel",
            "nothing was reflected; a blind template sink needs a timing or out-of-band probe",
            marker=marker)]
    else:
        disposition = INCONCLUSIVE
        explanation = ("The probe was reflected but neither the evaluated nor the literal form "
                       "survived intact, so the expression was transformed in transit or on "
                       "output; nothing about evaluation is established.")
        requests = [evidence_request(
            "probe_template_sink_with_engine_specific_syntax",
            "the fence was broken by output transformation; a syntax matched to the observed "
            "engine is required", marker=marker)]
    return {"disposition": disposition, "explanation": explanation, "comparison": comparison,
            "evidence_requests": requests}


def path_traversal(request: dict) -> dict:
    """Path traversal: the response body carries the *content signature* of the target file.

    The false positive this rejects is an application that reports the path it refused, as in
    ``404: ../../../../../../etc/passwd not found``. The payload is in the body and the request
    looks accepted; nothing was read. Only a signature of the file's content counts, and the
    record keeps the signature's name, never the content.
    """
    body = str(request.get("response_body", ""))
    target = str(request.get("target") or "")
    payload = str(request.get("payload") or "")
    try:
        patterns = traversal_signatures(target)
    except ProbeError as exc:
        raise OracleError(str(exc)) from exc
    matched = [pattern.pattern for pattern in patterns if pattern.search(body)]
    truncated = bool(request.get("response_body_truncated"))
    echoed = bool(payload) and payload in body
    comparison = {"target": target, "signature_matched": bool(matched),
                  "signatures": matched, "payload_echoed": echoed,
                  "response_truncated": truncated, "status_code": request.get("status_code")}
    requests: list = []

    if matched:
        disposition = SUPPORTED
        explanation = (f"The response carries the content signature of '{target}', so the "
                       "application read a file outside its document root.")
    elif truncated:
        # Checked BEFORE the echo, because a body the oracle only partly saw cannot support a
        # confident "no file was read" either way: an application can echo the path it was given
        # and still disclose the file further down, past the broker's size limit. Fail closed.
        disposition = INCONCLUSIVE
        explanation = ("No signature matched, but the response body was truncated before the "
                       "oracle could see all of it, so nothing is established — an echoed path in "
                       "the part that was captured does not rule out disclosure in the rest.")
        requests = [evidence_request("retest_with_complete_response",
                                     "the body was truncated at the broker's size limit",
                                     target=target, payload_echoed=echoed)]
    elif echoed:
        disposition = REFUTED
        explanation = ("The traversal path was echoed back without the target file's content — the "
                       "application reported the path rather than reading it.")
    else:
        disposition = REFUTED
        explanation = f"The response carries no content signature for '{target}'; no file was read."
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


# -- authentication and session configuration ------------------------------------------------
# These four follow `security_header`'s shape: the caller names which weakness is under test and
# the oracle says whether the evidence carries it. One claim per record, deterministic, and no
# secret in the verdict -- `core/auth/analysis.py` returns structure and attribute flags only.


def _weakness_outcome(analysis, weakness, vocabulary, *, subject: str) -> dict:
    if weakness not in vocabulary:
        raise OracleError(f"{subject} requires a weakness from " + ", ".join(sorted(vocabulary)))
    present = weakness in analysis["weaknesses"]
    comparison = {"weakness": weakness, "present": present,
                  "weaknesses_observed": analysis["weaknesses"], "analysis": analysis}
    if present:
        return {"disposition": SUPPORTED, "comparison": comparison,
                "explanation": f"The evidence carries '{weakness}'. " + analysis["note"]}
    return {"disposition": REFUTED, "comparison": comparison,
            "explanation": f"The evidence does not carry '{weakness}'. " + analysis["note"]}


def session_management(request: dict) -> dict:
    """Session cookie configuration, from the attribute flags the broker recorded."""
    from core.auth.analysis import SESSION_WEAKNESSES, AuthAnalysisError, analyze_session_cookies
    try:
        analysis = analyze_session_cookies(request.get("cookie_security_flags"))
    except AuthAnalysisError as exc:
        return {"disposition": INCONCLUSIVE, "explanation": str(exc), "comparison": {},
                "evidence_requests": [evidence_request(
                    "capture_response_with_cookies",
                    "a response artifact recording Set-Cookie attribute flags is required")]}
    if not analysis["cookies"]:
        return {"disposition": INCONCLUSIVE,
                "explanation": "This response sets no cookie, so it says nothing about session "
                               "configuration.",
                "comparison": {"analysis": analysis},
                "evidence_requests": [evidence_request(
                    "capture_session_establishing_response",
                    "capture the response that establishes the session")]}
    return _weakness_outcome(analysis, str(request.get("weakness", "")),
                             SESSION_WEAKNESSES, subject="session_management")


def jwt(request: dict) -> dict:
    """JWT structure as issued. The signature is neither verified nor forged."""
    from core.auth.analysis import JWT_WEAKNESSES, analyze_jwt, find_jwt
    token = find_jwt(request.get("response_body"))
    if token is None:
        return {"disposition": INCONCLUSIVE,
                "explanation": "No JWT-shaped token is present in this response.",
                "comparison": {},
                "evidence_requests": [evidence_request(
                    "capture_token_response",
                    "capture a response that carries the token (for example the token "
                    "endpoint's), so its structure can be read from evidence")]}
    analysis = analyze_jwt(token)
    outcome = _weakness_outcome(analysis, str(request.get("weakness", "")), JWT_WEAKNESSES,
                                subject="jwt")
    # The token itself is deliberately absent from the comparison: a validation record is read
    # by people and quoted in reports, and a bearer token in one is a credential leak.
    outcome["comparison"]["token_recorded"] = False
    return outcome


def oauth2(request: dict) -> dict:
    """OAuth 2.0 authorization request parameters, from the URL the broker recorded."""
    from core.auth.analysis import (OAUTH_REQUEST_WEAKNESSES, AuthAnalysisError,
                                    analyze_oauth_authorization_request)
    try:
        analysis = analyze_oauth_authorization_request(request.get("request_url"))
    except AuthAnalysisError as exc:
        return {"disposition": INCONCLUSIVE, "explanation": str(exc), "comparison": {},
                "evidence_requests": [evidence_request(
                    "capture_authorization_request",
                    "a request artifact for the authorization endpoint is required")]}
    return _weakness_outcome(analysis, str(request.get("weakness", "")),
                             OAUTH_REQUEST_WEAKNESSES, subject="oauth2")


def oidc(request: dict) -> dict:
    """OAuth 2.0 / OpenID Connect discovery metadata (public, no credential involved)."""
    from core.auth.analysis import (METADATA_WEAKNESSES, AuthAnalysisError,
                                    analyze_authorization_server_metadata)
    try:
        analysis = analyze_authorization_server_metadata(
            request.get("response_body"), expected_issuer=request.get("expected_issuer"))
    except AuthAnalysisError as exc:
        return {"disposition": INCONCLUSIVE, "explanation": str(exc), "comparison": {},
                "evidence_requests": [evidence_request(
                    "capture_discovery_document",
                    "a response artifact holding the authorization server's discovery "
                    "document is required")]}
    outcome = _weakness_outcome(analysis, str(request.get("weakness", "")),
                                METADATA_WEAKNESSES, subject="oidc")
    if request.get("weakness") == "issuer_mismatch":
        outcome["comparison"]["expected_issuer_declared_by_caller"] = bool(
            request.get("expected_issuer"))
    return outcome


ORACLES = {
    "object_authorization": object_authorization,
    "function_authorization": function_authorization,
    "sqli": sqli,
    "reflected_input": reflected_input,
    "ssrf": ssrf,
    "open_redirect": open_redirect,
    "ssti": ssti,
    "path_traversal": path_traversal,
    "security_header": security_header,
    "session_management": session_management,
    "jwt": jwt,
    "oauth2": oauth2,
    "oidc": oidc,
}
