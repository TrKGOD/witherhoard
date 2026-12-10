"""Resolve validation evidence from the vault — never from the caller.

Before this layer the oracles ran on whatever response bodies the *caller* put in the request;
the ``*_refs`` lists were recorded but never loaded, never integrity-checked and never even
checked to exist. An agent could therefore "validate" its own claim by passing fabricated
bodies next to plausible-looking ids.

With a resolver configured the engine accepts **only references**. For every role the resolver

* loads the evidence row and requires it to belong to *this* engagement,
* requires the expected evidence type,
* reads the artifact once through the vault (SHA-256 verified, decrypted if encrypted),
* rebuilds the oracle input from those verified bytes, and
* returns a descriptor (role, id, SHA-256, producing execution) that is written into the
  validation record, so the record proves *which* bytes it was computed from.

Inline raw inputs are refused outright. Policy facts (object ownership, role restrictions) come
from :mod:`core.validation_engine.facts`, not from the request.
"""
from __future__ import annotations

import json
from urllib.parse import unquote, urlsplit

from core.authorization_testing import response_fingerprint
from core.evidence import EvidenceError
from core.probes import (ProbeError, open_redirect_probe_host, ssti_expectations,
                         traversal_target_for_payload)
from core.validation_engine.errors import EvidenceResolutionError, ValidationError

RESPONSE = "http_response"
REQUEST = "http_request"
# A browser's record that an injected script actually ran. It is the only thing that can carry a
# reflected-input hypothesis to SUPPORTED, so it must be an artifact in the vault like any other
# evidence -- never a flag the proposer sets on the request.
DOM_EXECUTION = "dom_execution"
# An operator-maintained out-of-band callback log (SSRF). Non-HTTP, so it gets its own type rather
# than being squeezed into RESPONSE/REQUEST.
OTHER = "other"

# vulnerability class -> required evidence roles, optional roles, raw inline inputs that are
# refused, and caller context keys
SPECS = {
    # Each side of an authorization comparison needs its *request* as well as its response. The
    # response alone says what came back; only the request artifact says which identity asked, and
    # without that the two sides are told apart by caller-supplied labels alone -- so two responses
    # that are both the owner's own could be presented as a cross-identity pair.
    "object_authorization": {
        "roles": {"owner_request": REQUEST, "owner_response": RESPONSE,
                  "other_request": REQUEST, "other_response": RESPONSE},
        "inline": ("owner_response", "other_response", "ownership_confirmed"),
        "context": ("owner_identity", "other_identity", "object_reference")},
    "function_authorization": {
        "roles": {"baseline_request": REQUEST, "baseline_response": RESPONSE,
                  "lower_privilege_request": REQUEST, "lower_privilege_response": RESPONSE},
        "inline": ("baseline_response", "lower_privilege_response", "role_restriction_confirmed"),
        "context": ("baseline_role", "comparison_role", "function_reference")},
    "sqli": {
        "roles": {"baseline": RESPONSE, "true_case": RESPONSE, "false_case": RESPONSE},
        "inline": ("samples", "timing_samples_ms"),
        "context": ()},
    "reflected_input": {
        "roles": {"request": REQUEST, "response": RESPONSE},
        "optional": {"execution": DOM_EXECUTION},
        "inline": ("response_body", "response_headers", "context", "execution_observation"),
        "context": ("marker",)},
    "ssrf": {
        "roles": {"request": REQUEST, "response": RESPONSE},
        "optional": {"callback_log": OTHER},
        "inline": ("marker_reflected", "callback_matched", "callback_events"),
        "context": ("marker",)},
    # The three probe classes share a shape: one request carrying a probe, one response judged on
    # its own. Each refuses inline response data, and takes only the probe's own description
    # (marker, payload, expected forms) as caller context -- which the resolver then checks really
    # was sent, so a caller cannot describe a probe it did not execute.
    "open_redirect": {
        "roles": {"request": REQUEST, "response": RESPONSE},
        "inline": ("status_code", "response_headers", "response_body", "request_url",
                   "probe_host"),
        "context": ("marker",)},
    # Both of these take the marker/payload and NOTHING else that bears on the verdict: the forms
    # the oracle compares against are derived from `core.probes`, so a caller cannot nominate them.
    "ssti": {
        "roles": {"request": REQUEST, "response": RESPONSE},
        "inline": ("response_body", "status_code", "expected", "literals", "product", "factors"),
        "context": ("marker",)},
    "path_traversal": {
        "roles": {"request": REQUEST, "response": RESPONSE},
        "inline": ("response_body", "response_body_truncated", "status_code", "target"),
        "context": ("marker", "payload")},
    "security_header": {
        "roles": {"response": RESPONSE},
        "inline": ("response_headers",),
        "context": ("required_header",)},
    # Authentication and session configuration. Each judges ONE named weakness of one artifact,
    # the same shape as security_header: the caller says which weakness is under test and the
    # oracle reads the answer out of the evidence. `weakness` is a name from a closed vocabulary
    # in core/auth/analysis.py, never a verdict, and the artifact is the only source of fact.
    "session_management": {
        "roles": {"response": RESPONSE},
        "inline": ("cookie_security_flags", "response_headers"),
        "context": ("weakness",)},
    "jwt": {
        "roles": {"response": RESPONSE},
        "inline": ("response_body", "token"),
        "context": ("weakness",)},
    "oauth2": {
        "roles": {"request": REQUEST},
        "inline": ("request_url",),
        "context": ("weakness",)},
    # `expected_issuer` is an operator-declared expectation, which is why the oracle records that
    # the caller supplied it rather than treating a mismatch as self-evident.
    "oidc": {
        "roles": {"response": RESPONSE},
        "inline": ("response_body",),
        "context": ("weakness", "expected_issuer")},
}



def validation_context_keys(vulnerability_class: str) -> tuple:
    """The context keys this class's validation still takes from its caller.

    SPECS is the one place that decides what a caller may describe, so the pipeline asks here
    rather than keeping its own list: a key moved out of `context` (because the resolver derives
    it now) stops being sent, instead of being sent and refused.
    """
    return tuple(SPECS.get(str(vulnerability_class), {}).get("context", ()))


class EvidenceResolver:
    def __init__(self, vault, engagement_id: str):
        self.vault = vault
        self.engagement_id = engagement_id

    # -- loading --------------------------------------------------------------------------
    def _load(self, evidence_id, role: str, evidence_type: str):
        row = self.vault.store.connection.execute(
            "SELECT evidence_id,engagement_id,evidence_type,sha256,execution_id FROM evidence WHERE evidence_id=?",
            (evidence_id,)).fetchone() if isinstance(evidence_id, str) and evidence_id else None
        if row is None or row["engagement_id"] != self.engagement_id:
            # A foreign engagement's evidence is indistinguishable from a missing one.
            raise EvidenceResolutionError(f"Evidence for role '{role}' is unknown or not part of this engagement")
        if row["evidence_type"] != evidence_type:
            raise EvidenceResolutionError(
                f"Evidence for role '{role}' must be of type '{evidence_type}', not '{row['evidence_type']}'")
        try:
            data = self.vault.read(evidence_id)
        except EvidenceError as exc:
            raise EvidenceResolutionError(f"Evidence for role '{role}' failed integrity verification") from exc
        try:
            payload = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EvidenceResolutionError(f"Evidence for role '{role}' is not a structured HTTP artifact") from exc
        if not isinstance(payload, dict):
            raise EvidenceResolutionError(f"Evidence for role '{role}' is not a structured HTTP artifact")
        descriptor = {"role": role, "evidence_id": evidence_id, "sha256": row["sha256"],
                      "evidence_type": row["evidence_type"], "execution_id": row["execution_id"]}
        return payload, descriptor

    def response(self, evidence_id, role: str):
        payload, descriptor = self._load(evidence_id, role, RESPONSE)
        status = payload.get("status")
        if not isinstance(status, int) or isinstance(status, bool):
            raise EvidenceResolutionError(f"Response evidence for role '{role}' has no HTTP status")
        result = {"status_code": status, "response_headers": payload.get("headers") or {},
                  "response_excerpt": payload.get("body"),
                  "response_body_truncated": bool(payload.get("body_truncated")),
                  # Cookie ATTRIBUTE flags, which the broker records because it redacts
                  # Set-Cookie itself. Read here, never asserted: an artifact captured before
                  # this field existed has None, and the session oracle then stays inconclusive
                  # rather than reporting a cookie with no flags as insecure.
                  "cookie_security_flags": payload.get("cookie_security_flags"),
                  "url": payload.get("url"), "evidence_refs": [evidence_id]}
        return result, descriptor

    def request(self, evidence_id, role: str):
        payload, descriptor = self._load(evidence_id, role, REQUEST)
        # ``identity`` and ``credential_fingerprint`` are written by the broker from the
        # SHA-256-pinned manifest (``core/active_executor.py``). They are read here, never
        # asserted: an artifact captured before this field existed simply has ``None``.
        return {"method": payload.get("method"), "url": payload.get("url"), "body": payload.get("body"),
                "identity": payload.get("identity"),
                "credential_fingerprint": payload.get("credential_fingerprint"),
                "evidence_refs": [evidence_id]}, descriptor

    def observation(self, evidence_id, role: str):
        """A browser's execution record. ``executed`` is read from the artifact, never asserted."""
        payload, descriptor = self._load(evidence_id, role, DOM_EXECUTION)
        return {"executed": payload.get("executed") is True, "marker": payload.get("marker"),
                "detail": payload.get("detail"), "observed_by": payload.get("observed_by"),
                "outcome": payload.get("outcome"), "request_url": payload.get("request_url"),
                "payload": payload.get("payload"), "evidence_refs": [evidence_id]}, descriptor

    def other(self, evidence_id, role: str):
        """A non-HTTP JSON artifact. Only its ``events`` array is read by any current builder."""
        payload, descriptor = self._load(evidence_id, role, OTHER)
        events = payload.get("events")
        return {"events": events if isinstance(events, list) else [], "evidence_refs": [evidence_id]}, descriptor

    def _loader(self, evidence_type: str):
        return {RESPONSE: self.response, REQUEST: self.request,
                DOM_EXECUTION: self.observation, OTHER: self.other}[evidence_type]

    # -- building oracle input ---------------------------------------------------------------
    def materialize(self, vulnerability_class: str, request: dict, facts=None):
        """Return ``(oracle_request, descriptors)`` built only from verified evidence."""
        spec = SPECS.get(vulnerability_class)
        if spec is None:
            raise ValidationError("No evidence specification for vulnerability class: " + str(vulnerability_class))
        for key in spec["inline"]:
            if key in request:
                raise ValidationError(
                    f"Inline '{key}' is not accepted when evidence is resolved from the vault; "
                    "supply evidence references (and let policy facts come from the control plane)")
        references = request.get("evidence")
        if not isinstance(references, dict):
            raise ValidationError("Validation requires an 'evidence' mapping of role -> evidence id")
        optional = spec.get("optional", {})
        unknown_roles = set(references) - set(spec["roles"]) - set(optional)
        missing_roles = set(spec["roles"]) - set(references)
        if unknown_roles or missing_roles:
            allowed = sorted(spec["roles"]) + [role + " (optional)" for role in sorted(optional)]
            raise ValidationError(
                f"Evidence roles for {vulnerability_class} must be exactly {allowed}"
                + (f" (missing: {sorted(missing_roles)})" if missing_roles else ""))
        present = [role for role in list(spec["roles"]) + list(optional) if role in references]
        if len({references[role] for role in present}) != len(present):
            raise ValidationError("Each evidence role must reference a distinct artifact")

        loaded, descriptors, executions = {}, [], {}
        for role, evidence_type in list(spec["roles"].items()) + list(optional.items()):
            if role not in references:
                continue
            loaded[role], descriptor = self._loader(evidence_type)(references[role], role)
            descriptors.append(descriptor)
            executions[role] = descriptor.get("execution_id")
        context = {key: request[key] for key in spec["context"] if key in request}
        builder = getattr(self, "_build_" + vulnerability_class)
        return builder(loaded, context, facts, executions), descriptors

    # -- binding an authorization pair to the identities that really made it -------------------
    def _one_execution(self, executions, request_role: str, response_role: str, what: str) -> None:
        """Each side's request and response must come from the *same* brokered execution.

        Without this, a caller could take the non-owner's request artifact and pair it with the
        owner's response: both are genuine, vault-verified artifacts of this engagement, and the
        identity recorded in the request would then describe a response it never produced.
        """
        executions = executions or {}
        request_execution, response_execution = executions.get(request_role), executions.get(response_role)
        if not request_execution or not response_execution:
            raise ValidationError(
                f"The {what} evidence must record which execution produced it; "
                f"'{request_role}' and '{response_role}' do not both name one")
        if request_execution != response_execution:
            raise ValidationError(
                f"The {what} request and response come from different executions "
                f"('{request_role}', '{response_role}'), so the response cannot be attributed to "
                "the identity that made that request")

    def _attributed_to(self, loaded, request_role: str, claimed: str, what: str) -> str:
        """The identity the broker recorded for ``request_role``, required to be ``claimed``."""
        recorded = loaded[request_role].get("identity")
        if not recorded:
            raise ValidationError(
                f"The {what} request evidence records no identity, so the comparison cannot be "
                f"attributed; re-run it through the broker (role '{request_role}')")
        if not str(claimed or "").strip():
            raise ValidationError(f"A {what} identity must be named for the comparison")
        if recorded != claimed:
            raise ValidationError(
                f"The {what} request was made as '{recorded}', not as '{claimed}'; a response "
                "cannot be attributed to an identity that did not fetch it")
        return recorded

    def _distinct_credentials(self, loaded, first_role: str, second_role: str) -> None:
        """The two sides must have authenticated as genuinely different principals.

        The fingerprints are over the credential *references* the pinned manifests named, so two
        sides that used the same credentials are refused however they are labelled -- which is the
        case the identity check alone cannot see, because a manifest declares its own label.
        """
        first = loaded[first_role].get("credential_fingerprint")
        second = loaded[second_role].get("credential_fingerprint")
        if not first or not second:
            raise ValidationError(
                "Both sides of an authorization comparison must record the credentials they used "
                f"('{first_role}', '{second_role}')")
        if first == second:
            raise ValidationError(
                "Both sides of the comparison authenticated with the same credentials, so they are "
                "not two identities whatever they are labelled")

    def _build_object_authorization(self, loaded, context, facts, executions=None):
        owner_identity = context.get("owner_identity")
        other_identity = context.get("other_identity")
        self._one_execution(executions, "owner_request", "owner_response", "owner-side")
        self._one_execution(executions, "other_request", "other_response", "non-owner-side")
        self._attributed_to(loaded, "owner_request", owner_identity, "owner-side")
        self._attributed_to(loaded, "other_request", other_identity, "non-owner-side")
        self._distinct_credentials(loaded, "owner_request", "other_request")
        owner_of_object = facts.object_owner(context.get("object_reference", "")) if facts is not None else None
        return {**context, "owner_response": loaded["owner_response"], "other_response": loaded["other_response"],
                # policy fact from the control plane, never from the caller
                "ownership_confirmed": bool(owner_of_object) and owner_of_object == owner_identity}

    def _build_function_authorization(self, loaded, context, facts, executions=None):
        self._one_execution(executions, "baseline_request", "baseline_response", "privileged-side")
        self._one_execution(executions, "lower_privilege_request", "lower_privilege_response",
                            "lower-privilege-side")
        self._distinct_credentials(loaded, "baseline_request", "lower_privilege_request")
        baseline_role = context.get("baseline_role", "")
        # Which identity fetched each side is recorded in evidence; whether that identity holds the
        # restricted role is a control-plane fact. Both are needed: the privileged side must have
        # been fetched by an identity the operator declared as holding the role, and the other side
        # by one that does not -- otherwise two responses fetched by the same privileged identity
        # could be presented as a privilege comparison.
        privileged = loaded["baseline_request"].get("identity")
        lower = loaded["lower_privilege_request"].get("identity")
        if not privileged or not lower:
            raise ValidationError(
                "Both sides of a function-level comparison must record the identity that made the "
                "request; re-run it through the broker")
        privileged_roles = facts.identity_roles(privileged) if facts is not None else frozenset()
        lower_roles = facts.identity_roles(lower) if facts is not None else frozenset()
        if baseline_role not in privileged_roles:
            raise ValidationError(
                f"The privileged side was fetched as '{privileged}', which the control plane does "
                f"not declare as holding '{baseline_role}'")
        if baseline_role in lower_roles:
            raise ValidationError(
                f"The lower-privilege side was fetched as '{lower}', which the control plane "
                f"declares as holding '{baseline_role}', so the two sides are not a privilege "
                "comparison")
        confirmed = facts is not None and facts.role_restriction(
            context.get("function_reference", ""), baseline_role, context.get("comparison_role", ""))
        return {**context, "baseline_response": loaded["baseline_response"],
                "lower_privilege_response": loaded["lower_privilege_response"],
                "role_restriction_confirmed": bool(confirmed)}

    def _build_sqli(self, loaded, context, facts, executions=None):
        samples = {}
        for role in ("baseline", "true_case", "false_case"):
            body = loaded[role]["response_excerpt"] or ""
            samples[role] = {"status_code": loaded[role]["status_code"], "body_excerpt": body,
                             # computed here from verified bytes, not asserted by the caller
                             "normalized_fingerprint": response_fingerprint(body),
                             "evidence_refs": loaded[role]["evidence_refs"]}
        return {"samples": samples}

    def _build_reflected_input(self, loaded, context, facts, executions=None):
        marker = str(context.get("marker", "")).strip()
        self._sent(loaded, marker, what="marker")
        content_type = next((str(v) for k, v in loaded["response"]["response_headers"].items()
                             if str(k).lower() == "content-type"), "")
        built = {"marker": marker, "response_body": loaded["response"]["response_excerpt"] or "",
                 "content_type": content_type}
        # Only a resolved artifact can carry an execution observation. Absent one the oracle cannot
        # reach SUPPORTED, which is the point: a response body never proves execution.
        if "execution" in loaded:
            observation = loaded["execution"]
            # The three artifacts must describe the SAME navigation, or one test's execution record
            # could confirm another test's response. Compare the URL the execution record names
            # against the request that was actually executed, and the marker against this request's.
            executed_url = str(loaded["request"].get("url") or "")
            observed_url = str(observation.get("request_url") or "")
            if observed_url and executed_url and observed_url != executed_url:
                raise ValidationError(
                    "The execution observation describes a different request than the one supplied "
                    "as evidence; execution evidence must belong to the test it is validating")
            if observation.get("marker") and observation["marker"] != marker:
                raise ValidationError(
                    "The execution observation carries a different marker than the request; "
                    "one probe's execution cannot validate another's")
            built["execution_observation"] = observation
        return built

    def _build_ssrf(self, loaded, context, facts, executions=None):
        marker = str(context.get("marker", "")).strip()
        # The marker is what a callback event is matched against, so it decides the verdict. It is
        # caller context, so it is checked against the request that was actually executed: a
        # callback earned by one probe must not be presentable as evidence for a different one.
        self._sent(loaded, marker, what="callback marker")
        body = loaded["response"]["response_excerpt"] or ""
        # Absent entirely when no callback log was ever configured for this engagement; present
        # (possibly empty) once one is. Either way, re-checked here from the verified artifact's
        # own bytes, rather than trusting that whoever captured it already filtered it correctly.
        events = loaded["callback_log"]["events"] if "callback_log" in loaded else []
        matched = any(isinstance(event, dict) and event.get("marker") == marker for event in events)
        return {"marker": marker, "marker_reflected": marker in body, "callback_matched": matched}

    def _sent(self, loaded, needle: str, *, what: str) -> str:
        """Confirm ``needle`` really was in the executed request, and return that request's URL.

        A probe carrying markup or path characters is percent-encoded in a correctly built URL, so
        the raw comparison alone would reject every real probe; the unquoted form is compared too.
        """
        url = str(loaded["request"].get("url") or "")
        body = str(loaded["request"].get("body") or "")
        sent = url + " " + body
        if not needle or (needle not in sent and needle not in unquote(sent)):
            raise ValidationError(
                f"The {what} was not part of the executed request recorded as evidence")
        return url

    def _build_open_redirect(self, loaded, context, facts, executions=None):
        """The host the `Location` header is compared against is derived, never declared.

        It is the value that decides this verdict on its own. As caller context it was a false
        positive waiting to happen: declaring the application's own host confirmed a benign
        same-origin redirect, because the oracle's equality check is reached before its
        same-origin refutation. Deriving it from the marker -- and requiring that the derived host
        really was in the executed request -- leaves nothing to declare.
        """
        marker = str(context.get("marker", "")).strip()
        try:
            probe_host = open_redirect_probe_host(marker)
        except ProbeError as exc:
            raise ValidationError("open_redirect validation needs this probe's own marker: "
                                  + str(exc))
        url = self._sent(loaded, probe_host, what="redirect probe host")
        application_host = (urlsplit(url).hostname or "").lower()
        if probe_host == application_host:
            raise ValidationError(
                "The redirect probe host is the application's own host; a redirect to the "
                "application itself can never be an open redirect")
        response = loaded["response"]
        return {"marker": marker, "probe_host": probe_host,
                "status_code": response["status_code"],
                "response_headers": response["response_headers"], "request_url": url}

    def _build_ssti(self, loaded, context, facts, executions=None):
        """Judge the probe that was sent, against forms this layer derives for itself.

        `expected` and `literals` used to be caller context, checked only for being fenced by the
        marker. That let a caller nominate the LITERAL form as the expected one: it is fenced, so
        the check passed, and any page that merely echoed the payload then matched it -- pure
        reflection confirmed as template injection, with the product nowhere in the body. Both
        forms now come from `ssti_expectations`, a pure function of the marker, and every
        engine-specific expression must appear in the stored request. There is nothing left for a
        caller to describe.
        """
        marker = str(context.get("marker", "")).strip()
        try:
            derived = ssti_expectations(marker)
        except ProbeError as exc:
            raise ValidationError("ssti validation needs this probe's own marker: " + str(exc))
        # Each family's expression is space-free and fenced, so it survives URL encoding intact and
        # can be matched against the request one engine at a time.
        for tag, literal in derived["literals"].items():
            self._sent(loaded, literal, what=f"ssti {tag} expression")
        return {"marker": marker, "expected": derived["expected"], "literals": derived["literals"],
                "product": derived["product"], "factors": derived["factors"],
                "response_body": loaded["response"]["response_excerpt"] or "",
                "status_code": loaded["response"]["status_code"]}

    def _build_path_traversal(self, loaded, context, facts, executions=None):
        """The signature judged is the signature of the file the request actually asked for.

        `target` used to be caller context, validated only as a *known* target name. A payload
        asking for `etc/passwd` could therefore be judged against the Windows-ini signature, and
        any page containing a line like `[fonts]` confirmed disclosure of a file the request never
        requested. The target is now derived from the payload, which is itself checked against the
        stored request, so the two cannot disagree.
        """
        payload = str(context.get("payload", "")).strip()
        self._sent(loaded, payload, what="traversal payload")
        try:
            target = traversal_target_for_payload(payload)
        except ProbeError as exc:
            raise ValidationError("traversal validation needs a payload that names a known "
                                  "target: " + str(exc))
        response = loaded["response"]
        return {"marker": context.get("marker"), "target": target, "payload": payload,
                "response_body": response["response_excerpt"] or "",
                "response_body_truncated": response["response_body_truncated"],
                "status_code": response["status_code"]}

    def _build_security_header(self, loaded, context, facts, executions=None):
        return {**context, "response_headers": loaded["response"]["response_headers"]}

    def _build_session_management(self, loaded, context, facts, executions=None):
        # The flags come from the artifact, which is the only place they exist: the broker
        # redacts Set-Cookie itself, so no cookie name or value is available to anyone here.
        return {**context, "cookie_security_flags": loaded["response"]["cookie_security_flags"]}

    def _build_jwt(self, loaded, context, facts, executions=None):
        return {**context, "response_body": loaded["response"]["response_excerpt"]}

    def _build_oauth2(self, loaded, context, facts, executions=None):
        return {**context, "request_url": loaded["request"]["url"]}

    def _build_oidc(self, loaded, context, facts, executions=None):
        return {**context, "response_body": loaded["response"]["response_excerpt"]}
