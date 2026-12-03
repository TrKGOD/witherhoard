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
    "object_authorization": {
        "roles": {"owner_response": RESPONSE, "other_response": RESPONSE},
        "inline": ("owner_response", "other_response", "ownership_confirmed"),
        "context": ("owner_identity", "other_identity", "object_reference")},
    "function_authorization": {
        "roles": {"baseline_response": RESPONSE, "lower_privilege_response": RESPONSE},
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
        "inline": ("status_code", "response_headers", "response_body", "request_url"),
        "context": ("marker", "probe_host")},
    "ssti": {
        "roles": {"request": REQUEST, "response": RESPONSE},
        "inline": ("response_body", "status_code"),
        "context": ("marker", "expected", "literals", "product", "factors")},
    "path_traversal": {
        "roles": {"request": REQUEST, "response": RESPONSE},
        "inline": ("response_body", "response_body_truncated", "status_code"),
        "context": ("marker", "target", "payload")},
    "security_header": {
        "roles": {"response": RESPONSE},
        "inline": ("response_headers",),
        "context": ("required_header",)},
}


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
                  "url": payload.get("url"), "evidence_refs": [evidence_id]}
        return result, descriptor

    def request(self, evidence_id, role: str):
        payload, descriptor = self._load(evidence_id, role, REQUEST)
        return {"method": payload.get("method"), "url": payload.get("url"), "body": payload.get("body"),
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

        loaded, descriptors = {}, []
        for role, evidence_type in list(spec["roles"].items()) + list(optional.items()):
            if role not in references:
                continue
            loaded[role], descriptor = self._loader(evidence_type)(references[role], role)
            descriptors.append(descriptor)
        context = {key: request[key] for key in spec["context"] if key in request}
        builder = getattr(self, "_build_" + vulnerability_class)
        return builder(loaded, context, facts), descriptors

    def _build_object_authorization(self, loaded, context, facts):
        owner_identity = context.get("owner_identity")
        owner_of_object = facts.object_owner(context.get("object_reference", "")) if facts is not None else None
        return {**context, "owner_response": loaded["owner_response"], "other_response": loaded["other_response"],
                # policy fact from the control plane, never from the caller
                "ownership_confirmed": bool(owner_of_object) and owner_of_object == owner_identity}

    def _build_function_authorization(self, loaded, context, facts):
        confirmed = facts is not None and facts.role_restriction(
            context.get("function_reference", ""), context.get("baseline_role", ""), context.get("comparison_role", ""))
        return {**context, "baseline_response": loaded["baseline_response"],
                "lower_privilege_response": loaded["lower_privilege_response"],
                "role_restriction_confirmed": bool(confirmed)}

    def _build_sqli(self, loaded, context, facts):
        samples = {}
        for role in ("baseline", "true_case", "false_case"):
            body = loaded[role]["response_excerpt"] or ""
            samples[role] = {"status_code": loaded[role]["status_code"], "body_excerpt": body,
                             # computed here from verified bytes, not asserted by the caller
                             "normalized_fingerprint": response_fingerprint(body),
                             "evidence_refs": loaded[role]["evidence_refs"]}
        return {"samples": samples}

    def _build_reflected_input(self, loaded, context, facts):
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

    def _build_ssrf(self, loaded, context, facts):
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

    def _build_open_redirect(self, loaded, context, facts):
        marker = str(context.get("marker", "")).strip()
        url = self._sent(loaded, marker, what="redirect probe marker")
        probe_host = str(context.get("probe_host") or (marker + ".invalid")).strip().lower()
        # The host is what the oracle COMPARES AGAINST, so it is the one piece of caller context
        # that decides the verdict on its own. Tying it to the marker -- the only thing confirmed
        # to have been in the executed request -- is what makes it evidence rather than an
        # assertion. Without this a caller could declare the application's own host as its probe
        # host and a benign same-origin redirect would be confirmed as an open redirect, because
        # the oracle's equality check is reached before its same-origin refutation.
        if marker not in probe_host:
            raise ValidationError(
                "The declared redirect probe host does not carry this probe's marker, so it is "
                "not a host the probe can be shown to have supplied")
        self._sent(loaded, probe_host, what="redirect probe host")
        application_host = (urlsplit(url).hostname or "").lower()
        if probe_host == application_host:
            raise ValidationError(
                "The declared redirect probe host is the application's own host; a redirect to "
                "the application itself can never be an open redirect")
        response = loaded["response"]
        return {"marker": marker, "probe_host": probe_host,
                "status_code": response["status_code"],
                "response_headers": response["response_headers"], "request_url": url}

    def _build_ssti(self, loaded, context, facts):
        marker = str(context.get("marker", "")).strip()
        self._sent(loaded, marker, what="template probe marker")
        expected = context.get("expected")
        if not isinstance(expected, dict) or not expected:
            raise ValidationError("ssti validation requires the probe's expected evaluated forms")
        # Each expected form is a needle the oracle searches the response for, so an unfenced one
        # would confirm template injection from any page containing that string -- "Welcome" as an
        # expected form makes every welcome page a finding. The fence IS the marker, which is the
        # part confirmed to have been sent, so requiring it here is what keeps the needle tied to
        # the probe. The literal forms are held to the same rule: they decide a REFUTED verdict.
        literals = context.get("literals") or {}
        if not isinstance(literals, dict):
            raise ValidationError("ssti literal forms must be a mapping of engine to expression")
        for label, forms in (("expected", expected), ("literal", literals)):
            for tag, needle in forms.items():
                if marker not in str(needle):
                    raise ValidationError(
                        f"The {label} form for '{tag}' is not fenced by this probe's marker, so a "
                        "response matching it would say nothing about the probe that was sent")
        return {"marker": marker, "expected": expected, "literals": literals,
                "product": context.get("product"), "factors": context.get("factors"),
                "response_body": loaded["response"]["response_excerpt"] or "",
                "status_code": loaded["response"]["status_code"]}

    def _build_path_traversal(self, loaded, context, facts):
        payload = str(context.get("payload", "")).strip()
        self._sent(loaded, payload, what="traversal payload")
        response = loaded["response"]
        return {"marker": context.get("marker"), "target": context.get("target"), "payload": payload,
                "response_body": response["response_excerpt"] or "",
                "response_body_truncated": response["response_body_truncated"],
                "status_code": response["status_code"]}

    def _build_security_header(self, loaded, context, facts):
        return {**context, "response_headers": loaded["response"]["response_headers"]}
