"""Evidence-driven candidate generation.

Derives testable hypotheses from what the graph actually shows, so tests are selected by
context rather than sprayed. Attack-path proposals (BOLA/BFLA) become hypotheses; per-
endpoint families are generated only when the enabling evidence exists (a parameter for
injection, an object reference or dynamic id for IDOR, a URL-like parameter for SSRF).

An external proposer (e.g. an LLM) can supply additional candidates via
``candidate_from_proposal``; they flow through the same deterministic policy and scoring,
so a proposal can never widen scope or authorization.
"""
from __future__ import annotations

from core.graph.paths import propose_attack_paths
from core.graph.store import AttackGraph
from core.planner.hypothesis import Hypothesis
from core.probes import MAX_PROBED_PARAMETERS, probe_parameters, probeable_parameter

FAMILIES = {
    "idor_bola": {"test_class": "web-authorization-idor", "skill": "web-authorization-idor", "risk": "high"},
    "bfla": {"test_class": "web-authorization-bac", "skill": "web-authorization-bac", "risk": "high"},
    "sqli": {"test_class": "web-sqli", "skill": "web-sqli", "risk": "high"},
    "xss": {"test_class": "web-xss", "skill": "web-xss", "risk": "medium"},
    "ssrf": {"test_class": "web-ssrf", "skill": "web-ssrf", "risk": "high"},
    "open_redirect": {"test_class": "web-open-redirect", "skill": "web-remaining-classes", "risk": "medium"},
    "ssti": {"test_class": "web-ssti", "skill": "web-injection-csrf", "risk": "high"},
    "path_traversal": {"test_class": "web-path-traversal", "skill": "web-remaining-classes", "risk": "high"},
    "authentication_session": {"test_class": "web-authentication-session",
                                "skill": "web-authentication", "risk": "high"},
}

_STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_SSRF_HINTS = ("url", "uri", "callback", "webhook", "redirect", "next", "dest", "target", "link", "fetch", "feed")


def _is_state_changing(endpoint: dict) -> bool:
    attrs = endpoint.get("attributes", {})
    return str(attrs.get("method", "GET")).upper() in _STATE_CHANGING_METHODS or bool(attrs.get("state_changing"))


def accessing_identity(graph: AttackGraph, endpoint_id: str) -> str | None:
    """The identity a test against this endpoint should run as, from the graph.

    Public because three callers need exactly this answer and three copies of it would
    drift: candidate generation, experience-driven leads and coverage-gap proposals.
    """
    for edge_type in ("CAN_ACCESS", "OBSERVED_ACCESS"):
        for edge in graph.edges(edge_type, dst_id=endpoint_id):
            node = graph.get_node_by_id(edge["src"])
            if node and node["node_type"] in ("identity", "user"):
                return node["key"]
    return None


def _endpoint_parameters(graph: AttackGraph, endpoint_id: str) -> list[dict]:
    params = []
    for edge in graph.edges("ACCEPTS", src_id=endpoint_id):
        node = graph.get_node_by_id(edge["dst"])
        if node:
            params.append(node)
    return params


def _hyp(engagement_id, category, endpoint, *, required_identity=None, proposed_test, expected,
         supporting=(), state_changing=False, confidence=0.2, preconditions=(), parameter=None,
         risk=None):
    meta = FAMILIES[category]
    return Hypothesis(
        parameter=parameter,
        engagement_id=engagement_id, category=category, test_class=meta["test_class"],
        skill=meta["skill"], risk=risk or meta["risk"], target_node_id=endpoint["node_id"],
        target_label=endpoint.get("label") or endpoint.get("key"),
        required_identity=required_identity, proposed_test=proposed_test, expected_outcomes=expected,
        supporting_evidence=list(supporting), state_changing=state_changing, confidence=confidence,
        preconditions=list(preconditions))


def _characterisation_notes(path: dict) -> list[str]:
    """What the control plane says about this path, as preconditions the operator can read.

    ``core/graph/authz.py`` characterises a BOLA path as horizontal escalation or a tenant
    crossing, and a BFLA path as vertical or lateral. The test executed is the same paired
    comparison either way, so this changes no request -- it records what the comparison means,
    and says plainly when the control plane has not declared enough to mean anything.
    """
    detail = path.get("authorization_characterisation") or {}
    notes = []
    escalation = detail.get("escalation")
    if escalation:
        notes.append("privilege relation between the two sides: " + str(escalation))
    if detail.get("crosses_tenant_boundary"):
        notes.append(f"crosses the declared tenant boundary "
                     f"{detail.get('actor_tenant')} -> {detail.get('other_tenant')}")
    elif detail.get("crosses_tenant_boundary") is False:
        notes.append("both identities are in the same declared tenant")
    for reason in detail.get("undeclared") or ():
        notes.append("not characterised: " + str(reason))
    return notes


def _characterised_risk(path: dict, default: str) -> str:
    """A vertical escalation or a tenant crossing is worse than a lateral one, when declared."""
    detail = path.get("authorization_characterisation") or {}
    if detail.get("escalation") == "vertical" or detail.get("crosses_tenant_boundary"):
        return "critical"
    return default


def generate_candidates(graph: AttackGraph, engagement_id: str) -> list[Hypothesis]:
    candidates: list[Hypothesis] = []

    # 1. Attack-path proposals (BOLA / BFLA), grounded in graph evidence.
    for path in propose_attack_paths(graph):
        if path["category"] == "cross_identity_object_access":
            endpoint_key = path["intermediate"][0]["endpoint"]
            endpoint = graph.get_node("endpoint", endpoint_key) or graph.get_node("route", endpoint_key)
            if endpoint is None:
                continue
            candidates.append(_hyp(
                engagement_id, "idor_bola", endpoint,
                required_identity=path["start"]["identity"],
                proposed_test=path["proposed_test"], expected=path["expected_observation"],
                supporting=path["supporting_evidence"], state_changing=_is_state_changing(endpoint),
                confidence=path["confidence"],
                preconditions=[f"object {path['target'].get('object')} owned by "
                               f"{path['target'].get('owner')}"] + _characterisation_notes(path),
                risk=_characterised_risk(path, "high")))
        elif path["category"] == "function_level_privilege_escalation":
            endpoint_key = path["target"]["endpoint"]
            endpoint = graph.get_node("endpoint", endpoint_key) or graph.get_node("route", endpoint_key)
            if endpoint is None:
                continue
            candidates.append(_hyp(
                engagement_id, "bfla", endpoint,
                required_identity=path["start"]["identity"],
                proposed_test=path["proposed_test"], expected=path["expected_observation"],
                supporting=path["supporting_evidence"], state_changing=_is_state_changing(endpoint),
                confidence=path["confidence"],
                preconditions=[f"restricted to role "
                               f"{path['target'].get('restricted_to_role')}"]
                              + _characterisation_notes(path),
                risk=_characterised_risk(path, "high")))

    # 2. Per-endpoint families, gated by the evidence that makes each test meaningful.
    for endpoint in graph.nodes("endpoint"):
        eid = endpoint["node_id"]
        params = _endpoint_parameters(graph, eid)
        identity = accessing_identity(graph, eid)
        state_changing = _is_state_changing(endpoint)
        attrs = endpoint.get("attributes", {})
        path_text = str(attrs.get("path", endpoint.get("label", "")))
        recon_leads = {lead.get("category") for lead in (attrs.get("recon_leads") or [])
                       if isinstance(lead, dict)}

        if "authentication_session" in recon_leads:
            candidates.append(_hyp(
                engagement_id, "authentication_session", endpoint,
                required_identity=identity,
                proposed_test=f"Using only the operator-approved test identity, assess session creation, cookie attributes, session rotation, logout invalidation and recovery controls at {endpoint['key']}; do not guess credentials or perform account enumeration.",
                expected="Weak session lifecycle or authentication control is reproducibly observed with the approved test account.",
                supporting=["reconnaissance classified this as an authentication/session route"],
                state_changing=state_changing, confidence=0.35,
                preconditions=["operator-approved test account and session",
                               "no password guessing, brute force or account enumeration"]))

        if params:
            names = ", ".join(sorted(p.get("label") or p["key"] for p in params))
            # `state_changing` must describe the ENDPOINT, not the intent of the probe. It was
            # hardcoded False here while being computed above and honoured for the ssrf and
            # idor_bola families, so an injection or reflection probe against a POST/PUT/PATCH/
            # DELETE endpoint reached READY without the operator approval that
            # `PolicyValidator.validate` exists to require.
            # Injection has no name signal either: any parameter reaching a query is a candidate,
            # so each non-sensitive one is its own hypothesis under the same cap. Probing the
            # alphabetically first was the documented narrowness of this class -- one parameter
            # per endpoint, chosen by sort order, with no reason behind the choice.
            #
            # Sorted and de-duplicated BEFORE the cap, which is load-bearing now that the cap
            # decides *which* parameters get probed and the parameter is part of the hypothesis id
            # (migration 015). `_endpoint_parameters` returns the rows of
            # `graph.edges("ACCEPTS", src_id=...)`, and that query orders by `edge_type` alone --
            # a constant here -- so the row order is whatever SQLite happens to return, in
            # practice insertion order. Slicing that unsorted would make the tested subset depend
            # on the order discovery registered the parameters in: after a re-crawl the same
            # endpoint could mint ids for a different subset, the planner would stop recognising
            # the tests it had already run, and the target would be probed again for parameters
            # already covered. `probe_parameters` sorts for exactly this reason; sqli and xss have
            # no hint list, so it returns nothing for them and they sort here instead. The two
            # classes share one list because they select on the same rule -- and that rule is
            # `probeable_parameter`, the executor's own, so a hypothesis named here can always
            # be carried out. Two copies of either could only ever drift apart; they did.
            probeable = sorted({label for label in (str(p.get("label") or p["key"]) for p in params)
                                if probeable_parameter(label)})[:MAX_PROBED_PARAMETERS]
            for label in probeable:
                candidates.append(_hyp(
                    engagement_id, "sqli", endpoint, required_identity=identity, parameter=label,
                    proposed_test=f"Send a non-destructive quote-delimited boolean pair to "
                                  f"'{label}' of {endpoint['key']}, with a baseline to control "
                                  "for a parameter that simply echoes its input.",
                    expected="Differential or error behavior indicating unsafe query construction.",
                    supporting=[f"endpoint accepts parameter: {label}"],
                    state_changing=state_changing, confidence=0.25))
            if not probeable:
                candidates.append(_hyp(
                    engagement_id, "sqli", endpoint, required_identity=identity,
                    proposed_test=f"Probe {endpoint['key']} for SQL injection; no parameter it "
                                  "accepts can safely carry a probe.",
                    expected="Differential or error behavior indicating unsafe query construction.",
                    supporting=[f"endpoint accepts parameters: {names}"],
                    state_changing=state_changing, confidence=0.25))
            # Reflection has no name signal -- any parameter rendered back into a page is a
            # candidate sink -- so every non-sensitive one is its own hypothesis, capped by
            # `MAX_PROBED_PARAMETERS`. Probing only the alphabetically first was a recall ceiling
            # with nothing behind it: the parameter that happened to sort first is not the one
            # most likely to reflect. Same selection rule as injection, so the same list.
            for label in probeable:
                candidates.append(_hyp(
                    engagement_id, "xss", endpoint, required_identity=identity, parameter=label,
                    proposed_test=f"Probe parameter '{label}' of {endpoint['key']} for reflected "
                                  "XSS, confirmed only by observed browser execution.",
                    expected="Injected marker reaches an executable sink.",
                    supporting=[f"endpoint accepts parameter: {label}"],
                    state_changing=state_changing, confidence=0.2))
            if not probeable:
                # Every parameter here is sensitive, so none can carry a probe. Propose the class
                # anyway, without a parameter: the executor then records `no_probeable_parameter`
                # against it. Proposing nothing would be quieter and worse -- the operator would
                # see no evidence that reflection had been considered at this endpoint at all,
                # and coverage reporting would count the endpoint as untested rather than as
                # tested-and-not-probeable.
                candidates.append(_hyp(
                    engagement_id, "xss", endpoint, required_identity=identity,
                    proposed_test=f"Probe {endpoint['key']} for reflected XSS; no parameter it "
                                  "accepts can safely carry a probe.",
                    expected="Injected marker reaches an executable sink.",
                    supporting=[f"endpoint accepts parameters: {names}"],
                    state_changing=state_changing, confidence=0.2))
            for param in params:
                label = str(param.get("label") or param["key"])
                name = label.lower()
                # Deliberately NOT gated on `probeable_parameter`: an ssrf hypothesis names no
                # parameter, so the executor picks one itself and records
                # `no_probeable_parameter` when the hinted name is sensitive. Filtering here
                # would propose nothing at all, and the operator would see no evidence that
                # SSRF had been considered at this endpoint -- the same reason sqli and xss
                # below propose a parameterless hypothesis rather than staying silent.
                if any(hint in name for hint in _SSRF_HINTS):
                    candidates.append(_hyp(
                        engagement_id, "ssrf", endpoint, required_identity=identity,
                        proposed_test=f"Test URL-like parameter '{param.get('label')}' of {endpoint['key']} for SSRF with out-of-band/destination checks.",
                        expected="Server issues a request to an operator-controlled destination.",
                        supporting=[f"url-like parameter: {param.get('label')}"],
                        state_changing=state_changing, confidence=0.3))

            # -- parameter-shaped classes. One hypothesis per (class, PARAMETER): the hypothesis
            # id now includes the parameter (migration 015), so candidates no longer collapse into
            # one per endpoint with the probed parameter decided by ranking alone. Each parameter
            # is its own test with its own evidence and its own finding; `probe_parameters` ranks
            # them and caps how many of a wide endpoint get probed.
            labels = [label for label in (str(p.get("label") or p["key"]) for p in params)
                      if probeable_parameter(label)]
            for category, test, expectation in (
                ("open_redirect",
                 "Send a reserved .invalid destination in '{param}' of {endpoint} without "
                 "following redirects, then compare the response's Location hostname.",
                 "The Location hostname becomes the probe's host."),
                ("path_traversal",
                 "Send one canonical ../ traversal in '{param}' of {endpoint} and look for the "
                 "target file's content signature.",
                 "The response carries the target file's content signature."),
                ("ssti",
                 "Ask the server to evaluate arithmetic supplied in '{param}' of {endpoint}, "
                 "fenced per template-engine family.",
                 "The product replaces the expression in the response."),
            ):
                for param, hint in probe_parameters(labels, category):
                    candidates.append(_hyp(
                        engagement_id, category, endpoint, required_identity=identity,
                        parameter=param,
                        proposed_test=test.format(param=param, endpoint=endpoint["key"]),
                        expected=expectation,
                        supporting=[f"parameter '{param}' selected for {category} "
                                    f"(matched '{hint}')"],
                        state_changing=state_changing,
                        confidence=0.3 if category != "ssti" else 0.2))

        references_object = bool(graph.edges("REFERENCES", src_id=eid))
        if references_object or "{id}" in path_text:
            candidates.append(_hyp(
                engagement_id, "idor_bola", endpoint, required_identity=identity,
                proposed_test=f"As an authorized identity, vary the object identifier in {endpoint['key']} to another identity's object.",
                expected="Access to an object the identity does not own (broken object-level authorization).",
                supporting=["endpoint references an object or carries a dynamic id"],
                state_changing=state_changing, confidence=0.3))

    return candidates


def candidate_from_proposal(engagement_id: str, proposal: dict) -> Hypothesis:
    """Build a hypothesis from an external (e.g. LLM) proposal. Still subject to policy.

    ``parameter`` is carried through when the proposal names one. Without it a proposal about a
    specific input collapsed onto the endpoint-level hypothesis id (migration 015 made the
    parameter part of that identity), so a coverage-gap proposal for the fifth parameter of an
    endpoint silently became a duplicate of the first parameter's hypothesis and was never run.
    """
    category = proposal.get("category")
    if category not in FAMILIES:
        from core.planner.hypothesis import PlannerError
        raise PlannerError("Unknown hypothesis category: " + str(category))
    meta = FAMILIES[category]
    parameter = proposal.get("parameter")
    return Hypothesis(
        engagement_id=engagement_id, category=category, test_class=meta["test_class"], skill=meta["skill"],
        parameter=str(parameter) if parameter else None,
        risk=meta["risk"], target_node_id=proposal.get("target_node_id"),
        target_label=proposal.get("target_label"), required_identity=proposal.get("required_identity"),
        proposed_test=proposal.get("proposed_test", "operator-defined test"),
        expected_outcomes=proposal.get("expected_outcomes"),
        supporting_evidence=list(proposal.get("supporting_evidence", [])),
        state_changing=bool(proposal.get("state_changing")), confidence=float(proposal.get("confidence", 0.2)))
