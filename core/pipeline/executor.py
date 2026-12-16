"""Deterministic execution of a planner hypothesis, end to end.

``PipelineExecutor`` is the planner's executor. The planner proposes and prioritises; this class
is the layer that actually *does* the work, and it adds no authority of its own:

    hypothesis
      -> tool selection      registry + execution-profile policy (RESTRICTED is never auto-selected)
      -> plan                inputs come from control-plane graph facts, never from the proposer
      -> task + pinned manifests, created through Workflow.create_plan (scope re-checked there)
      -> execution           ONLY through the scope-enforcing HTTP broker (DNS pinning, rate limit,
                             request pinning, ledger entry, evidence capture with execution link)
      -> validation          ExploitValidationEngine on evidence it resolves and hashes itself
      -> finding lifecycle   an independent validator run; proposer != validator
      -> graph               observed access, finding node, validation edges

Nothing here opens a socket or starts a process. Every failure is returned as an explicit
INCONCLUSIVE result carrying a structured *evidence request* telling the operator (or the next
planning cycle) what is missing — it is never converted into a confirmation or hidden.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import uuid
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

from core.active_executor import (ActiveExecutionError, ActiveHTTPExecutor, _application_match,
                                  _host_matches, _ip_in_scope)
from core.artifacts import ArtifactStore
from core.authorization_execution import execute_object_access_comparison
from core.browser.execution import (DomExecutionProber, ExecutionProbeError, build_probe_url,
                                    capture_execution_evidence, new_execution_probe)
from core.browser.scope import OriginScope
from core.errors import classify_exception
from core.evidence import EvidenceError
from core.graph.ingest import GraphIngestor, IngestError
from core.html_context import new_probe
from core.orchestration import WorkflowError, _scope_assets
from core.pathsafe import is_link_like
from core.probes import PROBES, ProbeError, choose_probe_parameter, probeable_parameter
from core.pipeline.identities import IdentityDirectory
from core.pipeline.strategies import STRATEGIES
from core.pipeline.tools import build_pipeline_registry
from core.planner.candidates import _SSRF_HINTS
from core.planner.hypothesis import HypothesisStore
from core.redaction import redact
from core.security_testing import (execute_readonly_pair, load_marker_matched_callback_events,
                                   redact_callback_events, validate_scoped_callback_url)
from core.store import new_id
from core.tools.profiles import ProfilePolicy
from core.tools.selection import CapabilityRequest, ToolSelector
from core.validation_engine import (EvidenceResolver, ExploitValidationEngine, FindingValidator,
                                    GraphFacts, SUPPORTED, ValidationError, ValidationRecordStore,
                                    validation_context_keys)
from core.validation_engine.oracles import evidence_request

_READ_METHODS = ("GET", "HEAD")
# One well-known, non-destructive boolean-pair technique -- see core.pipeline.strategies for what
# this executor can and cannot establish with it.
_SQLI_BASELINE_VALUE = "1"
_SQLI_TRUE_VALUE = "1' OR '1'='1"
_SQLI_FALSE_VALUE = "1' OR '1'='2"


def _validated_auth_sessions(mapping, authorized_identity_ids):
    """Accept only opaque session references for identities approved by the engagement."""
    if mapping is None:
        return {}
    if not isinstance(mapping, dict):
        raise ValueError("auth_sessions must be an identity -> opaque session ID mapping")
    allowed = set(authorized_identity_ids or [])
    checked = {}
    for identity, session_id in mapping.items():
        if not isinstance(identity, str) or identity not in allowed:
            raise ValueError("Authentication session identity is not pre-authorized by the engagement")
        if not isinstance(session_id, str) or not re.fullmatch(r"sess_[0-9a-f]{32}", session_id):
            raise ValueError("Authentication session must be an opaque session ID, not credential material")
        if session_id in checked.values():
            raise ValueError("An authentication session cannot be reused across identities")
        checked[identity] = session_id
    return checked


class PipelineExecutor:
    AGENT = "active-testing-agent"
    PROPOSER = "adaptive-planner"
    VALIDATOR = "exploit-validation-engine"

    def __init__(self, workflow, engagement_id: str, graph, identities: IdentityDirectory, *,
                 registry=None, project_root=None, audit=None, execution_driver=None,
                 auth_sessions: dict | None = None):
        self.workflow = workflow
        self.engagement_id = engagement_id
        self.graph = graph
        self.identities = identities
        self.auth_sessions = dict(auth_sessions or {})
        self.store = workflow.store
        self.project_root = Path(project_root) if project_root is not None else workflow.project_root
        self.audit = audit or (lambda event, details: None)
        # Optional. Absent, reflection stops at established markup injection (INCONCLUSIVE) --
        # which is exactly what it should do, because nothing has observed execution.
        self.execution_driver = execution_driver
        self.http = ActiveHTTPExecutor(workflow, self.project_root)
        self.vault = self.http.vault
        self.registry = registry or build_pipeline_registry()
        self.registry.declare("http_broker", True)        # we hold a broker for this engagement
        row = self.store.connection.execute(
            "SELECT scope_json,rules_json FROM engagements WHERE engagement_id=?", (engagement_id,)).fetchone()
        if row is None:
            raise ValueError("Unknown engagement: " + str(engagement_id))
        self.scope = json.loads(row["scope_json"])
        self.rules = json.loads(row["rules_json"])
        self.auth_sessions = _validated_auth_sessions(
            self.auth_sessions, self.rules.get("authorized_identity_ids", [])
        )
        self.selector = ToolSelector(self.registry, ProfilePolicy(self.rules))
        self.facts = GraphFacts(graph)
        self.ingestor = GraphIngestor(graph)
        self.engine = ExploitValidationEngine(
            engagement_id, record_store=ValidationRecordStore(self.store.connection, engagement_id),
            resolver=EvidenceResolver(self.vault, engagement_id), facts=self.facts)
        self.finding_validator = FindingValidator(self.store, self.vault, validator_id=self.VALIDATOR)

    # ---------------------------------------------------------------------------------------
    def __call__(self, hypothesis: dict) -> dict:
        strategy = STRATEGIES.get(hypothesis["category"])
        if strategy is None or not strategy.automated:
            note = strategy.note if strategy else "unknown hypothesis category"
            return self._inconclusive("no_automated_executor:" + str(hypothesis["category"]), [
                evidence_request("specialist_testing_required", note, category=hypothesis["category"])])
        selection = self.selector.select(CapabilityRequest(
            capability=strategy.capability, max_profile=strategy.max_profile, auto_selected=True))
        if not selection["selected"]:
            return self._inconclusive("no_authorized_tool", [evidence_request(
                "tool_unavailable", "no available, authorized tool provides " + strategy.capability,
                rejected=selection["rejected"], deferred=selection["deferred"])])
        tool = selection["selected"][0]
        if strategy.shape == "single":
            plan = self._plan_parameter_probe(hypothesis, strategy)
            if "needs" in plan:
                return self._inconclusive(plan["reason"], plan["needs"])
            return self._execute_single(hypothesis, strategy, tool, plan)
        plan = getattr(self, "_plan_" + strategy.category)(hypothesis)
        if "needs" in plan:
            return self._inconclusive(plan["reason"], plan["needs"])
        if strategy.shape == "single_response":
            return self._execute_ssrf(hypothesis, strategy, tool, plan)
        if strategy.shape == "triple":
            return self._execute_sqli(hypothesis, strategy, tool, plan)
        return self._execute_pair(hypothesis, strategy, tool, plan)

    # -- results -----------------------------------------------------------------------------
    @staticmethod
    def _inconclusive(reason: str, requests: list, **extra) -> dict:
        # ``executed`` is False unless the caller says a request really reached the target.
        return {"disposition": "INCONCLUSIVE", "reason": reason, "evidence_refs": [], "executed": False,
                "evidence_requests": requests, **extra}

    # -- planning: inputs from control-plane facts -------------------------------------------------
    def _endpoint(self, hypothesis):
        node = self.graph.get_node_by_id(hypothesis["target_node_id"]) if hypothesis.get("target_node_id") else None
        if node is None or node["node_type"] not in ("endpoint", "route"):
            return None
        attrs = node["attributes"]
        if not attrs.get("origin") or not attrs.get("path"):
            return None
        return node

    def _has_credentials(self, identity):
        return (self.identities.secret_headers(identity) is not None
                or identity in self.auth_sessions)

    def _auth_task_fields(self, identity):
        session_id = self.auth_sessions.get(identity)
        if not session_id:
            return {}
        return {
            "auth_identity_id": identity,
            "auth_session_id": session_id,
            "authorized_identity_ids": [identity],
        }

    def _identities_distinct(self, first, second):
        if first == second:
            return False
        first_session = self.auth_sessions.get(first)
        second_session = self.auth_sessions.get(second)
        if first_session or second_session:
            # Mixed session/header comparisons cannot prove the underlying credentials differ.
            return bool(first_session and second_session and first_session != second_session)
        return self.identities.distinct(first, second)

    def _needs_credentials(self, *identities):
        # One task carries one session identity. Never reuse a session for the other side
        # of a paired authorization comparison.
        if len(identities) > 1 and any(i in self.auth_sessions for i in identities):
            if not all(i in self.auth_sessions for i in identities):
                return {"reason": "paired_session_and_header_credentials_cannot_be_compared_safely",
                        "needs": [evidence_request(
                            "consistent_pair_credential_types",
                            "paired comparisons with sessions require two separately provisioned auth sessions",
                            identities=list(identities))]}
            if len({self.auth_sessions[i] for i in identities}) != len(identities):
                return {"reason": "paired_identities_must_use_distinct_sessions",
                        "needs": [evidence_request(
                            "distinct_auth_sessions",
                            "each identity must use a different engagement-bound session",
                            identities=list(identities))]}
        missing = [i for i in identities if not self._has_credentials(i)]
        if missing:
            return {"reason": "identity_credentials_not_provisioned", "needs": [evidence_request(
                "provision_identity_credentials", "no credential reference is registered for the identity",
                identities=missing)]}
        return None

    def _plan_idor_bola(self, hypothesis) -> dict:
        node = self._endpoint(hypothesis)
        actor = hypothesis.get("required_identity")
        if node is None or not actor:
            return {"reason": "target_or_identity_missing", "needs": [evidence_request(
                "select_actor_identity", "an in-scope endpoint and an authorized identity are required")]}
        attrs = node["attributes"]
        method = str(attrs.get("method", "GET")).upper()
        if method not in _READ_METHODS:
            return {"reason": "not_a_read_only_endpoint", "needs": [evidence_request(
                "operator_pinned_manifests", "only read-only comparisons run automatically", method=method)]}
        references = self.graph.edges("REFERENCES", src_id=node["node_id"]) + self.graph.edges("RETURNS", src_id=node["node_id"])
        candidates, undeclared = [], False
        for edge in references:
            obj = self.graph.get_node_by_id(edge["dst"])
            if obj is None or obj["node_type"] != "object":
                continue
            owner = self.facts.object_owner(obj["key"])     # control-plane declaration or nothing
            if owner is None:
                undeclared = True
            elif owner != actor:
                candidates.append((obj, owner))
        if not candidates:
            return {"reason": "object_ownership_not_declared" if (undeclared or not references)
                    else "no_cross_identity_object",
                    "needs": [evidence_request("confirm_object_ownership",
                                               "no object with an operator-declared owner other than the actor is referenced",
                                               endpoint=node["key"], actor=actor)]}
        obj, owner = sorted(candidates, key=lambda item: item[0]["key"])[0]
        missing = self._needs_credentials(actor, owner)
        if missing:
            return missing
        if not self._identities_distinct(owner, actor):
            return {"reason": "identities_share_credentials", "needs": [evidence_request(
                "distinct_identity_credentials", "the two identities must use different credential references")]}
        path = attrs["path"]
        if "{id}" in path:
            identifier = obj["attributes"].get("identifier")
            if identifier is None:
                return {"reason": "object_identifier_not_declared", "needs": [evidence_request(
                    "declare_object_identifier", "the path template needs a concrete identifier for the object",
                    object=obj["key"])]}
            path = path.replace("{id}", quote(str(identifier), safe=""))
        return {"url": attrs["origin"].rstrip("/") + path, "method": method, "endpoint": node,
                "first_identity": owner, "second_identity": actor, "object_reference": obj["key"]}

    def _plan_bfla(self, hypothesis) -> dict:
        node = self._endpoint(hypothesis)
        actor = hypothesis.get("required_identity")
        if node is None or not actor:
            return {"reason": "target_or_identity_missing", "needs": [evidence_request(
                "select_actor_identity", "an in-scope endpoint and an authorized identity are required")]}
        attrs = node["attributes"]
        method = str(attrs.get("method", "GET")).upper()
        if method not in _READ_METHODS:
            return {"reason": "not_a_read_only_endpoint", "needs": [evidence_request(
                "operator_pinned_manifests", "only read-only comparisons run automatically", method=method)]}

        # One definition of which roles an identity holds, shared with the validator that has
        # to agree with it (`GraphFacts.identity_roles`). They did not: this planner checked
        # the HAS_ROLE *edge*'s trust, while the validator also requires the identity NODE to
        # be control-plane and the destination to really be a role. `core/graph/schema.py`
        # constrains the edge and says nothing about the node, so a control-plane HAS_ROLE out
        # of an `observed` identity is a legal graph state -- and one that let a plan be built
        # and two live requests be sent to the target, only for the comparison to be refused
        # at validation with an evidence request asking the operator to reproduce evidence
        # that would be refused again. The stricter rule is the right one, and it belongs
        # here, at the front: an identity the control plane does not describe now holds no
        # roles, so planning stops at `no_baseline_identity`, which names what to declare.
        roles_of = self.facts.identity_roles

        granted = sorted({self.graph.get_node_by_id(e["src"])["key"]
                          for e in self.graph.edges("CAN_ACCESS", dst_id=node["node_id"])
                          if e["trust"] == "control_plane" and self.graph.get_node_by_id(e["src"])
                          and self.graph.get_node_by_id(e["src"])["node_type"] == "role"})
        # Sorted here, not in `identity_roles`: a set is the right type for the membership
        # tests above, and `comparison_role` below needs ONE name, deterministically.
        actor_roles = sorted(roles_of(actor))
        restricted = [role for role in granted if role not in actor_roles]
        if not restricted:
            return {"reason": "function_restriction_not_declared", "needs": [evidence_request(
                "confirm_function_role_restriction", "the control plane does not restrict this function to a role "
                "the actor lacks", function=node["key"], actor=actor)]}
        # The most privileged restricted role, not whichever sorts first: comparing against the
        # highest-privilege role the actor lacks is what makes the result a vertical-escalation
        # answer rather than a lateral one. With no declared privilege levels this returns the
        # alphabetically first role, exactly as before.
        baseline_role = self.facts.highest_privilege_role(restricted) or restricted[0]
        baseline = next((i["key"] for i in self.graph.nodes("identity") + self.graph.nodes("user")
                         if baseline_role in roles_of(i["key"])
                         and self._has_credentials(i["key"])), None)
        if baseline is None:
            return {"reason": "no_baseline_identity", "needs": [evidence_request(
                "provision_identity_credentials", "no identity holding the restricted role has credentials",
                role=baseline_role)]}
        missing = self._needs_credentials(actor, baseline)
        if missing:
            return missing
        if not self._identities_distinct(baseline, actor):
            return {"reason": "identities_share_credentials", "needs": [evidence_request(
                "distinct_identity_credentials", "the two identities must use different credential references")]}
        return {"url": attrs["origin"].rstrip("/") + attrs["path"], "method": method, "endpoint": node,
                "first_identity": baseline, "second_identity": actor, "function_reference": node["key"],
                "baseline_role": baseline_role, "comparison_role": (actor_roles or ["unprivileged"])[0]}

    def _plan_parameter_probe(self, hypothesis, strategy) -> dict:
        """One probe in one query parameter of one read-only endpoint, for any ``single`` strategy.

        Deliberately narrow, and the narrowness is shared: whichever class is being tested, the
        endpoint must be read-only, the path must be concrete, and the parameter must not be one
        whose value the evidence pipeline redacts -- probing a credential parameter would both be
        wrong and destroy the evidence the oracle needs, because ``_safe_url`` replaces a
        sensitive parameter's value before storage.

        ``strategy.probe`` selects the payload from :mod:`core.probes`; reflection keeps its own
        builder in :mod:`core.html_context` because the analysis there has to recognise the marker
        inside a parsed tag name.
        """
        node = self._endpoint(hypothesis)
        if node is None:
            return {"reason": "target_or_identity_missing", "needs": [evidence_request(
                "select_target_endpoint", "an in-scope endpoint with an origin and path is required")]}
        attrs = node["attributes"]
        method = str(attrs.get("method", "GET")).upper()
        if method not in _READ_METHODS:
            # Load-bearing in the executor, not only in planner policy: a reflection probe must
            # never be sent to an endpoint that changes state.
            return {"reason": "not_a_read_only_endpoint", "needs": [evidence_request(
                "operator_pinned_manifests", "only read-only probes run automatically", method=method)]}
        path = str(attrs.get("path", ""))
        if "{" in path:
            return {"reason": "templated_path_needs_a_concrete_identifier", "needs": [evidence_request(
                "declare_object_identifier", "the path template has no concrete value to probe",
                endpoint=node["key"])]}
        names = []
        for edge in self.graph.edges("ACCEPTS", src_id=node["node_id"]):
            parameter = self.graph.get_node_by_id(edge["dst"])
            if parameter is None or parameter["node_type"] != "parameter":
                continue
            name = str(parameter.get("label") or "").strip()
            if probeable_parameter(name):
                names.append(name)
        parameter, failure = self._select_parameter(
            hypothesis, node, names, kind=strategy.probe,
            request_kind="identify_reflected_parameter")
        if failure is not None:
            return failure
        if strategy.probe:
            try:
                built = PROBES[strategy.probe]()
            except (KeyError, ProbeError) as exc:
                return {"reason": "probe_unavailable", "needs": [evidence_request(
                    "probe_unavailable", redact(str(exc))[:200], probe=strategy.probe)]}
            probe = {"marker": built.marker, "payload": built.payload, "detail": dict(built.detail)}
        else:
            reflection = new_probe()
            probe = {"marker": reflection["marker"], "payload": reflection["payload"], "detail": {}}
        base = urlsplit(attrs["origin"].rstrip("/") + path)
        url = urlunsplit((base.scheme, base.netloc, base.path or "/",
                          urlencode({parameter: probe["payload"]}), ""))
        # A probe is meaningful unauthenticated, so a named identity without provisioned
        # credentials degrades to an anonymous probe rather than blocking. ``identity`` records who
        # the request was actually sent as -- never who the hypothesis hoped for -- because the
        # graph projection attributes observed access to it.
        named = hypothesis.get("required_identity")
        headers = self.identities.secret_headers(named) if named else None
        has_identity = bool(named and self._has_credentials(named))
        return {"url": url, "method": "GET", "endpoint": node, "marker": probe["marker"],
                "payload": probe["payload"], "probe_detail": probe["detail"], "parameter": parameter,
                "secret_headers": headers or {}, "identity": named if has_identity else None,
                "requested_identity": named}

    def _select_parameter(self, hypothesis, node, names, *, kind, request_kind):
        """The parameter this hypothesis is about, or the error dict explaining why there is none.

        Shared by every parameter-shaped class so the rule exists once. The hypothesis names its
        parameter and its identity includes it (migration 015), so the request probes that one and
        no other. Falling back to the shared ranking keeps hypotheses proposed before that column
        existed -- and any an operator submits by hand without naming a parameter -- executable on
        exactly the rule the planner would have applied.
        """
        if not names:
            return None, {"reason": "no_probeable_parameter", "needs": [evidence_request(
                request_kind,
                "the endpoint has no observed, non-sensitive parameter that can carry a probe",
                endpoint=node["key"])]}
        wanted = str(hypothesis.get("parameter") or "").strip()
        if wanted:
            if wanted not in names:
                return None, {"reason": "hypothesis_parameter_not_observed", "needs": [
                    evidence_request(
                        "identify_candidate_parameter",
                        "the parameter this hypothesis is about is not one of the endpoint's "
                        "observed parameters that can carry a probe: it is no longer observed, "
                        "or its value is redacted, or its name cannot be placed in a query "
                        "string. The planner applies the same rule, so a hypothesis it "
                        "proposed reaching this means the surface changed under it",
                        endpoint=node["key"], parameter=wanted, observed=sorted(names))]}
            return wanted, None
        if kind:
            chosen = choose_probe_parameter(names, kind)
            if chosen is None:
                return None, {"reason": "no_parameter_carries_this_classes_signal", "needs": [
                    evidence_request(
                        "identify_candidate_parameter",
                        f"no observed parameter's name suggests it carries a {kind} signal",
                        endpoint=node["key"], observed=sorted(names))]}
            return chosen[0], None
        return sorted(names)[0], None

    def _plan_sqli(self, hypothesis) -> dict:
        """A baseline and a quote-delimited true/false boolean pair against one query parameter.

        As narrow as ``_plan_parameter_probe``: read-only endpoints only, no templated path, and only the
        first alphabetical, non-sensitive, safely-named parameter. The baseline uses an ordinary
        value so the executor can later tell a genuine boolean differential apart from a
        parameter whose value always changes the response for reasons having nothing to do with
        SQL (see the reflection-confound check in ``_execute_sqli``).
        """
        node = self._endpoint(hypothesis)
        if node is None:
            return {"reason": "target_or_identity_missing", "needs": [evidence_request(
                "select_target_endpoint", "an in-scope endpoint with an origin and path is required")]}
        attrs = node["attributes"]
        method = str(attrs.get("method", "GET")).upper()
        if method not in _READ_METHODS:
            return {"reason": "not_a_read_only_endpoint", "needs": [evidence_request(
                "operator_pinned_manifests", "only read-only probes run automatically", method=method)]}
        path = str(attrs.get("path", ""))
        if "{" in path:
            return {"reason": "templated_path_needs_a_concrete_identifier", "needs": [evidence_request(
                "declare_object_identifier", "the path template has no concrete value to probe",
                endpoint=node["key"])]}
        names = []
        for edge in self.graph.edges("ACCEPTS", src_id=node["node_id"]):
            parameter = self.graph.get_node_by_id(edge["dst"])
            if parameter is None or parameter["node_type"] != "parameter":
                continue
            name = str(parameter.get("label") or "").strip()
            if probeable_parameter(name):
                names.append(name)
        parameter, failure = self._select_parameter(
            hypothesis, node, names, kind="", request_kind="identify_injectable_parameter")
        if failure is not None:
            return failure
        base = urlsplit(attrs["origin"].rstrip("/") + path)

        def url_for(value):
            return urlunsplit((base.scheme, base.netloc, base.path or "/",
                               urlencode({parameter: value}), ""))

        named = hypothesis.get("required_identity")
        headers = self.identities.secret_headers(named) if named else None
        has_identity = bool(named and self._has_credentials(named))
        return {"urls": {"baseline": url_for(_SQLI_BASELINE_VALUE), "true_case": url_for(_SQLI_TRUE_VALUE),
                         "false_case": url_for(_SQLI_FALSE_VALUE)},
                "payloads": {"true_case": _SQLI_TRUE_VALUE, "false_case": _SQLI_FALSE_VALUE},
                "method": "GET", "endpoint": node, "parameter": parameter, "secret_headers": headers or {},
                "identity": named if has_identity else None, "requested_identity": named}

    def _plan_ssrf(self, hypothesis) -> dict:
        """One request carrying a unique marker in an operator-configured callback URL.

        Requires ``rules_of_engagement.ssrf_callback_url`` to already be configured and scoped --
        this framework never stands up or hosts a listener itself. Only targets a parameter whose
        name matches the same URL-fetch hints the planner uses to propose the hypothesis
        (``core.planner.candidates._SSRF_HINTS``), so the executor never probes a parameter the
        operator has not already seen evidence for.
        """
        node = self._endpoint(hypothesis)
        if node is None:
            return {"reason": "target_or_identity_missing", "needs": [evidence_request(
                "select_target_endpoint", "an in-scope endpoint with an origin and path is required")]}
        attrs = node["attributes"]
        method = str(attrs.get("method", "GET")).upper()
        if method not in _READ_METHODS:
            return {"reason": "not_a_read_only_endpoint", "needs": [evidence_request(
                "operator_pinned_manifests", "only read-only probes run automatically", method=method)]}
        path = str(attrs.get("path", ""))
        if "{" in path:
            return {"reason": "templated_path_needs_a_concrete_identifier", "needs": [evidence_request(
                "declare_object_identifier", "the path template has no concrete value to probe",
                endpoint=node["key"])]}
        callback_url = self.rules.get("ssrf_callback_url")
        if not callback_url:
            return {"reason": "ssrf_callback_not_configured", "needs": [evidence_request(
                "configure_ssrf_callback", "rules_of_engagement.ssrf_callback_url must name an operator-run, "
                "scope-listed callback before this pipeline can test for SSRF")]}
        try:
            validate_scoped_callback_url(callback_url, self.scope)
        except ActiveExecutionError as exc:
            return {"reason": "ssrf_callback_out_of_scope", "needs": [evidence_request(
                "configure_ssrf_callback", redact(str(exc))[:200])]}
        names = []
        for edge in self.graph.edges("ACCEPTS", src_id=node["node_id"]):
            parameter = self.graph.get_node_by_id(edge["dst"])
            if parameter is None or parameter["node_type"] != "parameter":
                continue
            name = str(parameter.get("label") or "").strip()
            if probeable_parameter(name) and any(hint in name.lower() for hint in _SSRF_HINTS):
                names.append(name)
        if not names:
            return {"reason": "no_probeable_parameter", "needs": [evidence_request(
                "identify_url_fetch_parameter",
                "the endpoint has no observed, non-sensitive parameter whose name suggests a URL fetch",
                endpoint=node["key"])]}
        parameter = sorted(names)[0]
        # Derived from the hypothesis, not randomised per attempt: an out-of-band callback is
        # inherently asynchronous and may be logged well after this attempt's request/response has
        # already completed. A fresh marker each attempt would make an operator's later-arriving
        # callback unmatchable against any future recheck of this same hypothesis.
        marker = hashlib.sha256(hypothesis["hypothesis_id"].encode()).hexdigest()[:20]
        probe_url = f"{callback_url}{'&' if '?' in callback_url else '?'}wh={marker}"
        base = urlsplit(attrs["origin"].rstrip("/") + path)
        url = urlunsplit((base.scheme, base.netloc, base.path or "/",
                          urlencode({parameter: probe_url}), ""))
        named = hypothesis.get("required_identity")
        headers = self.identities.secret_headers(named) if named else None
        has_identity = bool(named and self._has_credentials(named))
        return {"url": url, "method": "GET", "endpoint": node, "marker": marker, "parameter": parameter,
                "callback_events_path": self.rules.get("ssrf_callback_events_path"),
                "secret_headers": headers or {}, "identity": named if has_identity else None,
                "requested_identity": named}

    # -- execution ---------------------------------------------------------------------------------
    def _scope_subset(self, url: str) -> list:
        host = (urlsplit(url).hostname or "").lower()
        for asset in sorted(_scope_assets(self.scope)):
            if "://" in asset:
                if _application_match(url, [asset]):
                    return [asset]
            elif _host_matches(host, asset) or asset == host:
                return [asset]
            else:
                try:
                    if _ip_in_scope(host, {"allowed_ips": [asset], "allowed_cidrs": [asset]}):
                        return [asset]
                except ValueError:
                    continue
        return []

    def _pin(self, request: dict) -> dict:
        root = self.project_root
        directory = root / ".local" / "requests"
        directory.mkdir(parents=True, exist_ok=True)
        if is_link_like(root / ".local") or is_link_like(directory):
            raise ActiveExecutionError(".local/requests must not be a symlink or junction")
        raw = json.dumps(request, sort_keys=True).encode()
        name = request["request_id"] + ".json"
        descriptor = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # never overwrite
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        return {"path": ".local/requests/" + name, "sha256": hashlib.sha256(raw).hexdigest()}

    def _manifest(self, request_id: str, plan: dict, identity: str, hypothesis_id: str) -> dict:
        """One side of an authorization pair.

        ``identity_label`` names the identity this request goes out as. It is not part of the
        request -- only ``headers`` and ``secret_headers`` reach the wire -- but the broker records
        it in the vaulted request artifact, so the validation layer can refuse to attribute a
        response to an identity that did not fetch it. The label alone proves nothing: the resolver
        checks it against the control plane (object ownership, declared roles) and against the
        credential fingerprint the broker recorded alongside it.
        """
        return {"request_id": request_id, "method": plan["method"], "url": plan["url"],
                "purpose": f"Authorized read-only authorization comparison for hypothesis {hypothesis_id[4:16]} "
                           "(deterministic pipeline)",
                "identity_label": identity,
                "secret_headers": self.identities.secret_headers(identity), "timeout_seconds": 8,
                "max_response_bytes": 65536, "follow_redirects": False}

    def _close_task(self, task_id: str, scope_subset: list, *, ok: bool, evidence_refs: list, summary: str):
        handoff = {"task_id": task_id, "engagement_id": self.engagement_id, "agent": self.AGENT,
                   "status": "completed" if ok else "blocked", "scope_subset": scope_subset,
                   "summary": summary, "observations": [], "hypotheses": [],
                   "evidence_refs": list(dict.fromkeys(evidence_refs)),
                   "limitations": ["Executed by the deterministic pipeline through the scope-enforcing broker; "
                                   "no language model took part in this task."]}
        try:
            self.workflow.accept_handoff(task_id, handoff)
        except WorkflowError as exc:
            # Never leave the task row 'running': record why the handoff was refused and fail it.
            self.audit("pipeline.handoff_rejected", {"task_id": task_id, "reason": redact(str(exc))[:200]})
            self.store.update_task(task_id, "failed", {"handoff_error": redact(str(exc))[:200]})
        self._register_artifacts(task_id, evidence_refs)

    def _register_artifacts(self, task_id: str, evidence_refs: list) -> None:
        """Catalogue what this task captured -- the artifact-registration step of the flow.

        Every execution path reaches ``_close_task``, so this is the one place the pipeline
        needs it. It reads back from the vault rather than being told what was captured, which
        is why the catalogue cannot disagree with the evidence table, and it is idempotent.

        A cataloguing failure is recorded and never propagated: evidence is already stored and
        hashed, the task's handoff is already accepted, and losing a brokered request's result
        because its *metadata* could not be filed would be the worse outcome. An uncatalogued
        artifact is visible to ``backfill_from_evidence`` and to the reporting context.
        """
        try:
            catalogue = ArtifactStore(self.store.connection, self.engagement_id, vault=self.vault)
            result = catalogue.catalogue_task(task_id, source="deterministic-pipeline")
            extra = catalogue.catalogue_evidence(evidence_refs, source="deterministic-pipeline")
        except Exception as exc:  # noqa: BLE001 - never lose captured evidence over metadata
            self.audit("pipeline.artifact_registration_failed",
                       {"task_id": task_id, "reason": redact(str(exc))[:200]})
            return
        if result["catalogued"] or extra["catalogued"]:
            self.audit("pipeline.artifacts_registered",
                       {"task_id": task_id,
                        "artifacts": result["catalogued"] + extra["catalogued"]})

    def _send_single_probe(self, hypothesis, strategy, plan) -> dict:
        """Send one brokered read-only probe and return the validation request it produced.

        Everything up to, and not including, the oracle's judgement: scope subset, pinned
        manifest, task, broker execution, evidence check, and the validation request built from
        the two artifacts the broker stored. Returns either ``{"inconclusive": result}`` -- the
        caller returns that unchanged -- or the request and its context.

        Factored out of :meth:`_execute_single` because a *retest* needs exactly this and nothing
        else: fresh evidence, collected the only way this framework collects any, with the verdict
        left to the independent validator that judges every other claim. A second copy of the
        manifest, the task and the evidence check would be a second set of controls to keep in
        step with these.
        """
        hid = hypothesis["hypothesis_id"]
        subset = self._scope_subset(plan["url"])
        if not subset:
            return {"inconclusive": self._inconclusive(
                "target_outside_engagement_assets", [evidence_request(
                    "scope_review", "the target is not covered by an explicit engagement asset")])}
        nonce = uuid.uuid4().hex[:10]
        manifest = {
            "request_id": f"pl-{nonce}-r", "method": plan["method"], "url": plan["url"],
            "purpose": f"Authorized read-only {strategy.title.lower()} probe for hypothesis "
                       f"{hid[4:16]} (deterministic pipeline; benign probe, no executing payload "
                       "and no state change)",
            "secret_headers": plan.get("secret_headers") or {}, "timeout_seconds": 8,
            "max_response_bytes": 65536, "follow_redirects": False}
        try:
            pinned = [self._pin(manifest)]
            created = self.workflow.create_plan(self.engagement_id, {"tasks": [{
                "task_key": f"pipeline-{hid[4:16]}-{nonce}", "agent": self.AGENT,
                "objective": f"Probe {plan['parameter']} of {plan['endpoint']['key']} for {strategy.title}",
                "completion_criteria": ["The probe was executed through the broker with evidence"],
                "scope_subset": subset, "domain": "web", "skill_tags": ["http-read-only"],
                "active_testing": True, "request_files": pinned,
                **self._auth_task_fields(plan.get("identity"))}]})
            task_id = created[0]["task_id"]
            self.workflow.start_task(task_id, model="deterministic-pipeline")
            HypothesisStore(self.store.connection, self.engagement_id).set_last_execution(hid, "task:" + task_id)
        except (WorkflowError, ActiveExecutionError, OSError) as exc:
            return {"inconclusive": self._inconclusive("plan_refused", [evidence_request(
                "plan_refused", redact(str(exc))[:200], failure_class=classify_exception(exc))])}

        try:
            result = self.http.execute_request_file(self.engagement_id, task_id, pinned[0]["path"])
        except ActiveExecutionError as exc:
            self._close_task(task_id, subset, ok=False, evidence_refs=[],
                             summary="Execution was refused: " + redact(str(exc))[:160])
            return {"inconclusive": self._inconclusive("execution_refused", [evidence_request(
                "execution_refused", redact(str(exc))[:200], failure_class=classify_exception(exc))],
                task_id=task_id)}

        refs = list(result.get("evidence_refs") or [])
        if len(refs) < 2:
            self._close_task(task_id, subset, ok=False, evidence_refs=refs,
                             summary="The probe did not produce both request and response evidence.")
            return {"inconclusive": self._inconclusive("incomplete_evidence", [evidence_request(
                "reconcile_partial_execution", "the broker did not record both artifacts; the execution "
                "ledger shows its state and an operator must decide whether to re-plan", task_id=task_id)],
                evidence_refs=refs, execution_id=result.get("execution_id"), task_id=task_id,
                executed=True)}

        # Only the part of the probe's description that the validation contract still accepts from
        # a caller travels with the request -- the contract names those keys, and derives the rest
        # from the probe itself. It also re-checks that the probe really was in the executed
        # request, so a caller cannot describe a probe it did not send.
        accepted = validation_context_keys(strategy.vulnerability_class)
        detail = {key: value for key, value in (plan.get("probe_detail") or {}).items()
                  if key in accepted}
        request = {"vulnerability_class": strategy.vulnerability_class, "hypothesis_id": hid,
                   "marker": plan["marker"], "payload": plan["payload"], **detail,
                   "evidence": {"request": refs[0], "response": refs[1]}}
        return {"request": request, "evidence_refs": refs, "result": result, "task_id": task_id,
                "subset": subset}

    def retest_probe(self, hypothesis: dict) -> dict:
        """Collect fresh evidence for a ``single``-shape hypothesis, through the broker, and stop.

        This is the retest evidence path the regression engine needed and the framework did not
        have: ``RegressionTester.retest`` takes a validation request, and before this nothing but
        a test could build one. The probe is planned, authorized and sent exactly as an ordinary
        pipeline probe is -- same policy, same pinned manifest, same scope-enforcing broker, same
        vault -- and then it stops. No oracle is consulted, no finding is proposed and no
        lifecycle transition happens here: judging the evidence is the independent validator's
        job, which is the whole point of a retest.

        Returns ``{"request": <validation request>, "evidence_refs": [...],
        "execution_ids": [...], "task_id": ...}``, or ``{"blocked": <reason>, ...}`` when no probe
        could be sent.
        """
        strategy = STRATEGIES.get(hypothesis.get("category"))
        if strategy is None or not strategy.automated or strategy.shape != "single":
            return {"blocked": "no_single_request_retest_for:" + str(hypothesis.get("category"))}
        plan = self._plan_parameter_probe(dict(hypothesis), strategy)
        if "needs" in plan:
            return {"blocked": plan["reason"], "evidence_requests": plan["needs"]}
        sent = self._send_single_probe(dict(hypothesis), strategy, plan)
        if "inconclusive" in sent:
            outcome = sent["inconclusive"]
            return {"blocked": outcome["reason"], "evidence_requests": outcome["evidence_requests"],
                    "task_id": outcome.get("task_id")}
        execution_id = sent["result"].get("execution_id")
        self._close_task(sent["task_id"], sent["subset"], ok=True,
                         evidence_refs=sent["evidence_refs"],
                         summary=f"Retest evidence collected for {strategy.title.lower()}; the "
                                 "verdict is the independent validator's.")
        return {"request": sent["request"], "evidence_refs": sent["evidence_refs"],
                "execution_ids": [execution_id] if execution_id else [],
                "execution_id": execution_id, "task_id": sent["task_id"],
                "url": plan["url"], "parameter": plan["parameter"]}

    def _execute_single(self, hypothesis, strategy, tool, plan) -> dict:
        """Send one brokered read-only request and let the oracle judge the response alone."""
        hid = hypothesis["hypothesis_id"]
        sent = self._send_single_probe(hypothesis, strategy, plan)
        if "inconclusive" in sent:
            return sent["inconclusive"]
        request, refs, result = sent["request"], sent["evidence_refs"], sent["result"]
        task_id, subset = sent["task_id"], sent["subset"]
        try:
            record = self.engine.validate(request)
        except ValidationError as exc:
            self._close_task(task_id, subset, ok=False, evidence_refs=refs, summary="Validation could not run.")
            return self._inconclusive("validation_error", [evidence_request(
                "reproduce_evidence", redact(str(exc))[:200])], evidence_refs=refs,
                execution_id=result.get("execution_id"), task_id=task_id, executed=True)

        # Evidence-led escalation. Only once the parser has established that markup survived is an
        # *executing* payload justified, and only if a driver was configured. Firing one
        # speculatively would be the behaviour this framework exists not to have.
        if (record.comparison.get("structural_injection") and self.execution_driver is not None
                and strategy.vulnerability_class == "reflected_input"):
            escalated = self._observe_execution(plan, task_id, hid, strategy)
            if escalated is not None:
                # The independent validator must re-judge the evidence that actually supported the
                # finding, so the request is replaced along with the record -- stage one's inert
                # probe evidence could never confirm anything, and re-using it here would quietly
                # leave the finding unvalidated.
                record = escalated["record"]
                request = escalated["request"]
                refs = refs + escalated["evidence_refs"]

        finding_id = finding_status = None
        if record.disposition == SUPPORTED:
            finding_id, finding_status = self._confirm(hypothesis, strategy, plan, record, request, refs)
        self._project(plan, result, None)
        self._close_task(task_id, subset, ok=True, evidence_refs=refs,
                         summary=f"{strategy.title} probe validated as {record.disposition}.")
        self.audit("pipeline.hypothesis_executed", {"hypothesis_id": hid, "tool_id": tool["tool_id"],
                                                    "disposition": record.disposition, "task_id": task_id,
                                                    "task_ids": task_ids})
        return {"disposition": record.disposition, "reason": record.explanation, "evidence_refs": refs,
                "validation_record_id": record.record_id, "evidence_requests": record.evidence_requests,
                "execution_id": result.get("execution_id"),
                "execution_ids": [result.get("execution_id")], "task_id": task_id,
                "tool_id": tool["tool_id"], "finding_id": finding_id, "finding_status": finding_status}

    def _observe_execution(self, plan, task_id, hypothesis_id, strategy):
        """Second stage: does the established markup injection actually execute?

        Returns ``None`` when the browser could not settle the question, which leaves the first
        stage's INCONCLUSIVE in place -- a browser that times out or crashes must never downgrade a
        proven injection, and must never upgrade anything either. Its own request, response and
        execution artifacts all describe the same navigation, so the resolver's association check
        cannot be satisfied by mixing stages.
        """
        probe = new_execution_probe()
        try:
            url = build_probe_url(plan["endpoint"]["attributes"]["origin"],
                                  plan["endpoint"]["attributes"].get("path", "/"),
                                  plan["parameter"], probe.payload)
        except ExecutionProbeError as exc:
            self.audit("pipeline.execution_probe_refused", {"reason": redact(str(exc))[:200]})
            return None
        prober = DomExecutionProber(self.execution_driver,
                                    OriginScope(self.scope, self._scope_subset(url)),
                                    audit=self.audit)
        observation = prober.probe(url, probe)
        self.audit("pipeline.execution_observed", {"hypothesis_id": hypothesis_id,
                                                   "outcome": observation.outcome,
                                                   "task_id": task_id})
        if not observation.conclusive:
            return None
        try:
            roles = capture_execution_evidence(
                self.vault, self.engagement_id, f"dom-{probe.marker}", observation, probe,
                parameter=plan["parameter"], captured_by=self.AGENT, task_id=task_id)
            request = {"vulnerability_class": strategy.vulnerability_class,
                       "hypothesis_id": hypothesis_id, "marker": probe.marker, "evidence": roles}
            record = self.engine.validate(dict(request))
        except (ValidationError, EvidenceError, OSError) as exc:
            self.audit("pipeline.execution_validation_failed", {"error": redact(str(exc))[:200]})
            return None
        return {"record": record, "request": request,
                "evidence_refs": [roles["request"], roles["response"], roles["execution"]]}

    def _execute_pair(self, hypothesis, strategy, tool, plan) -> dict:
        hid = hypothesis["hypothesis_id"]
        subset = self._scope_subset(plan["url"])
        if not subset:
            return self._inconclusive("target_outside_engagement_assets", [evidence_request(
                "scope_review", "the target is not covered by an explicit engagement asset")])
        nonce = uuid.uuid4().hex[:10]
        first = self._manifest(f"pl-{nonce}-a", plan, plan["first_identity"], hid)
        second = self._manifest(f"pl-{nonce}-b", plan, plan["second_identity"], hid)
        paired_session_mode = bool(self.auth_sessions.get(plan["first_identity"]) or
                                   self.auth_sessions.get(plan["second_identity"]))
        session_ids = ((self.auth_sessions[plan["first_identity"]],
                        self.auth_sessions[plan["second_identity"]]) if paired_session_mode else None)
        task_ids = []
        second_task_id = None
        try:
            pinned = [self._pin(first), self._pin(second)]
            if paired_session_mode:
                task_specs = []
                for suffix, identity, request_file in (
                        ("a", plan["first_identity"], pinned[0]),
                        ("b", plan["second_identity"], pinned[1])):
                    task_specs.append({
                        "task_key": f"pipeline-{hid[4:16]}-{nonce}-{suffix}", "agent": self.AGENT,
                        "objective": f"Compare access to {plan['url']} as an approved test identity",
                        "completion_criteria": ["One read-only broker request completed with evidence"],
                        "scope_subset": subset, "domain": "web", "skill_tags": ["http-read-only"],
                        "active_testing": True, "request_files": [request_file],
                        **self._auth_task_fields(identity)})
            else:
                task_specs = [{
                    "task_key": f"pipeline-{hid[4:16]}-{nonce}", "agent": self.AGENT,
                    "objective": f"Compare access to {plan['url']} between two approved identities",
                    "completion_criteria": ["Both requests executed through the broker with evidence"],
                    "scope_subset": subset, "domain": "web", "skill_tags": ["http-read-only"],
                    "active_testing": True, "request_files": pinned,
                }]
            created = self.workflow.create_plan(self.engagement_id, {"tasks": task_specs})
            task_ids = [item["task_id"] for item in created]
            if len(task_ids) != len(task_specs):
                raise WorkflowError("Workflow did not create every comparison task")
            task_id = task_ids[0]
            second_task_id = task_ids[1] if paired_session_mode else None
            for current_task_id in task_ids:
                self.workflow.start_task(current_task_id, model="deterministic-pipeline")
            # Link every task before sending either request so crash recovery can find both sides.
            execution_link = ("tasks:" + ",".join(task_ids)) if paired_session_mode else ("task:" + task_id)
            HypothesisStore(self.store.connection, self.engagement_id).set_last_execution(hid, execution_link)
        except (WorkflowError, ActiveExecutionError, OSError) as exc:
            for current_task_id in task_ids:
                self._close_task(current_task_id, subset, ok=False, evidence_refs=[],
                                 summary="Comparison plan was refused before execution.")
            result = self._inconclusive("plan_refused", [evidence_request(
                "plan_refused", redact(str(exc))[:200], failure_class=classify_exception(exc))])
            if task_ids:
                result["task_ids"] = task_ids
            return result

        try:
            if strategy.category == "idor_bola":
                outcome = execute_object_access_comparison(
                    self.http, self.engagement_id, task_id, pinned[0]["path"], pinned[1]["path"],
                    owner_identity=plan["first_identity"], other_identity=plan["second_identity"],
                    object_reference=plan["object_reference"], second_task_id=second_task_id,
                    session_ids=session_ids)
                first_result, second_result = outcome.get("owner_response"), outcome.get("other_response")
            else:
                outcome = execute_readonly_pair(
                    self.http, self.engagement_id, task_id, pinned[0]["path"], pinned[1]["path"],
                    identity_mode="two_identities", first_label=plan["first_identity"],
                    second_label=plan["second_identity"], second_task_id=second_task_id,
                    session_ids=session_ids)
                first_result, second_result = outcome.get("first_response"), outcome.get("second_response")
        except ActiveExecutionError as exc:
            for current_task_id in task_ids:
                self._close_task(current_task_id, subset, ok=False, evidence_refs=[],
                                 summary="Execution was refused: " + redact(str(exc))[:160])
            result = self._inconclusive("execution_refused", [evidence_request(
                "execution_refused", redact(str(exc))[:200], failure_class=classify_exception(exc))],
                task_id=task_id)
            if task_ids:
                result["task_ids"] = task_ids
            return result

        all_refs = [ref for result in (first_result, second_result) if result for ref in result.get("evidence_refs", [])]
        if outcome.get("status") != "comparison_completed" or not first_result or not second_result:
            if paired_session_mode:
                self._close_task(task_ids[0], subset, ok=bool(first_result),
                                 evidence_refs=list((first_result or {}).get("evidence_refs") or []),
                                 summary="First identity request completed; pair is partial.")
                self._close_task(task_ids[1], subset, ok=bool(second_result),
                                 evidence_refs=list((second_result or {}).get("evidence_refs") or []),
                                 summary="Second identity request did not complete; pair is partial.")
            else:
                self._close_task(task_id, subset, ok=False, evidence_refs=all_refs,
                                 summary="Only part of the comparison completed.")
            result = self._inconclusive("partial_execution", [evidence_request(
                "reconcile_partial_execution", "one request of the pair did not complete; the execution ledger "
                "shows its state and an operator must decide whether to re-plan", task_id=task_id)],
                evidence_refs=all_refs, execution_id=(first_result or {}).get("execution_id"), task_id=task_id,
                executed=True)
            if task_ids:
                result["task_ids"] = task_ids
            return result

        # The broker vaults the request as refs[0] and the response as refs[1]. Both go to the
        # resolver: the response says what came back, and only the request says which identity
        # asked, which is what lets the resolver refuse a mislabelled pair.
        first_request_ev, first_response_ev = first_result["evidence_refs"][0], first_result["evidence_refs"][1]
        second_request_ev, second_response_ev = second_result["evidence_refs"][0], second_result["evidence_refs"][1]
        if strategy.category == "idor_bola":
            request = {"vulnerability_class": strategy.vulnerability_class, "hypothesis_id": hid,
                       "evidence": {"owner_request": first_request_ev, "owner_response": first_response_ev,
                                    "other_request": second_request_ev, "other_response": second_response_ev},
                       "owner_identity": plan["first_identity"], "other_identity": plan["second_identity"],
                       "object_reference": plan["object_reference"]}
        else:
            request = {"vulnerability_class": strategy.vulnerability_class, "hypothesis_id": hid,
                       "evidence": {"baseline_request": first_request_ev,
                                    "baseline_response": first_response_ev,
                                    "lower_privilege_request": second_request_ev,
                                    "lower_privilege_response": second_response_ev},
                       "baseline_role": plan["baseline_role"], "comparison_role": plan["comparison_role"],
                       "function_reference": plan["function_reference"]}
        try:
            record = self.engine.validate(request)
        except ValidationError as exc:
            if paired_session_mode:
                self._close_task(task_ids[0], subset, ok=False,
                                 evidence_refs=list(first_result.get("evidence_refs") or []),
                                 summary="Validation could not run.")
                self._close_task(task_ids[1], subset, ok=False,
                                 evidence_refs=list(second_result.get("evidence_refs") or []),
                                 summary="Validation could not run.")
            else:
                self._close_task(task_id, subset, ok=False, evidence_refs=all_refs,
                                 summary="Validation could not run.")
            result = self._inconclusive("validation_error", [evidence_request(
                "reproduce_evidence", redact(str(exc))[:200])], evidence_refs=all_refs,
                execution_id=second_result.get("execution_id"), task_id=task_id, executed=True)
            result["task_ids"] = task_ids
            return result

        finding_id = finding_status = None
        if record.disposition == SUPPORTED:
            finding_id, finding_status = self._confirm(hypothesis, strategy, plan, record, request, all_refs)
        self._project(plan, first_result, second_result)
        if paired_session_mode:
            self._close_task(task_ids[0], subset, ok=True,
                             evidence_refs=list(first_result.get("evidence_refs") or []),
                             summary=f"Comparison validated as {record.disposition}.")
            self._close_task(task_ids[1], subset, ok=True,
                             evidence_refs=list(second_result.get("evidence_refs") or []),
                             summary=f"Comparison validated as {record.disposition}.")
        else:
            self._close_task(task_id, subset, ok=True, evidence_refs=all_refs,
                             summary=f"Comparison validated as {record.disposition}.")
        self.audit("pipeline.hypothesis_executed", {"hypothesis_id": hid, "tool_id": tool["tool_id"],
                                                    "disposition": record.disposition, "task_id": task_id})
        return {"disposition": record.disposition, "reason": record.explanation, "evidence_refs": all_refs,
                "validation_record_id": record.record_id, "evidence_requests": record.evidence_requests,
                "execution_id": second_result.get("execution_id"),
                "execution_ids": [first_result.get("execution_id"), second_result.get("execution_id")],
                "task_id": task_id, "task_ids": task_ids,
                "tool_id": tool["tool_id"], "finding_id": finding_id,
                "finding_status": finding_status}

    def _execute_sqli(self, hypothesis, strategy, tool, plan) -> dict:
        """Send a baseline and a quote-delimited true/false boolean pair, then compare responses.

        Before trusting the oracle's differential, check whether the endpoint simply echoes the
        raw or HTML-escaped payload back: an endpoint that reflects input differs between
        true_case and false_case for reasons having nothing to do with SQL, and the oracle alone
        cannot tell the two apart from a genuine logic difference.
        """
        hid = hypothesis["hypothesis_id"]
        subset = self._scope_subset(plan["urls"]["baseline"])
        if not subset:
            return self._inconclusive("target_outside_engagement_assets", [evidence_request(
                "scope_review", "the target is not covered by an explicit engagement asset")])
        nonce = uuid.uuid4().hex[:10]
        roles = ("baseline", "true_case", "false_case")
        tags = {"baseline": "b", "true_case": "t", "false_case": "f"}
        manifests = {role: {
            "request_id": f"pl-{nonce}-{tags[role]}", "method": "GET", "url": plan["urls"][role],
            "purpose": f"Authorized read-only SQL-injection boolean probe for hypothesis {hid[4:16]} "
                       "(deterministic pipeline; non-destructive quote-delimited technique)",
            "secret_headers": plan.get("secret_headers") or {}, "timeout_seconds": 8,
            "max_response_bytes": 65536, "follow_redirects": False} for role in roles}
        try:
            pinned = {role: self._pin(manifests[role]) for role in roles}
            created = self.workflow.create_plan(self.engagement_id, {"tasks": [{
                "task_key": f"pipeline-{hid[4:16]}-{nonce}", "agent": self.AGENT,
                "objective": f"Probe {plan['parameter']} of {plan['endpoint']['key']} for SQL injection",
                "completion_criteria": ["The baseline and boolean pair were executed through the broker with evidence"],
                "scope_subset": subset, "domain": "web", "skill_tags": ["http-read-only"],
                "active_testing": True, "request_files": [pinned[role] for role in roles],
                **self._auth_task_fields(plan.get("identity"))}]})
            task_id = created[0]["task_id"]
            self.workflow.start_task(task_id, model="deterministic-pipeline")
            HypothesisStore(self.store.connection, self.engagement_id).set_last_execution(hid, "task:" + task_id)
        except (WorkflowError, ActiveExecutionError, OSError) as exc:
            return self._inconclusive("plan_refused", [evidence_request(
                "plan_refused", redact(str(exc))[:200], failure_class=classify_exception(exc))])

        results, all_refs = {}, []
        try:
            for role in roles:
                results[role] = self.http.execute_request_file(self.engagement_id, task_id, pinned[role]["path"])
                all_refs.extend(results[role].get("evidence_refs") or [])
        except ActiveExecutionError as exc:
            self._close_task(task_id, subset, ok=False, evidence_refs=all_refs,
                             summary="Execution was refused: " + redact(str(exc))[:160])
            return self._inconclusive("execution_refused", [evidence_request(
                "execution_refused", redact(str(exc))[:200], failure_class=classify_exception(exc))],
                evidence_refs=all_refs, task_id=task_id)

        if any(len(results[role].get("evidence_refs") or []) < 2 for role in roles):
            self._close_task(task_id, subset, ok=False, evidence_refs=all_refs,
                             summary="The boolean pair did not produce both request and response evidence.")
            return self._inconclusive("incomplete_evidence", [evidence_request(
                "reconcile_partial_execution", "the broker did not record both artifacts for every probe; "
                "the execution ledger shows its state and an operator must decide whether to re-plan",
                task_id=task_id)], evidence_refs=all_refs, task_id=task_id, executed=True)

        def reflects(role):
            body = str(results[role].get("response_excerpt") or "")
            payload = plan["payloads"][role]
            return payload in body or html.escape(payload) in body

        if reflects("true_case") or reflects("false_case"):
            self._close_task(task_id, subset, ok=True, evidence_refs=all_refs,
                             summary="Declined: the endpoint echoes the injected payload, which the "
                                     "differential oracle cannot distinguish from a genuine SQL-logic difference.")
            self.audit("pipeline.hypothesis_executed", {"hypothesis_id": hid, "tool_id": tool["tool_id"],
                                                        "disposition": "INCONCLUSIVE", "task_id": task_id})
            return self._inconclusive("reflection_confound", [evidence_request(
                "possible_reflection_confound", "the endpoint reflects the injected payload back in its "
                "response; a response differential here would not establish a SQL-logic difference",
                parameter=plan["parameter"])], evidence_refs=all_refs, task_id=task_id,
                # Three requests really went out, so the outcome names them. Reporting none left
                # the coverage ledger with a task reference where an execution id belongs, and
                # the surface facets this test exercised with nothing named at all.
                execution_id=results["false_case"].get("execution_id"),
                execution_ids=[results[role].get("execution_id") for role in roles],
                executed=True)

        request = {"vulnerability_class": strategy.vulnerability_class, "hypothesis_id": hid,
                   "evidence": {role: results[role]["evidence_refs"][1] for role in roles}}
        try:
            record = self.engine.validate(request)
        except ValidationError as exc:
            self._close_task(task_id, subset, ok=False, evidence_refs=all_refs, summary="Validation could not run.")
            return self._inconclusive("validation_error", [evidence_request(
                "reproduce_evidence", redact(str(exc))[:200])], evidence_refs=all_refs,
                task_id=task_id, executed=True)

        finding_id = finding_status = None
        if record.disposition == SUPPORTED:
            finding_id, finding_status = self._confirm(hypothesis, strategy, plan, record, request, all_refs)
        self._project(plan, results["baseline"], None)
        self._close_task(task_id, subset, ok=True, evidence_refs=all_refs,
                         summary=f"SQL-injection boolean pair validated as {record.disposition}.")
        self.audit("pipeline.hypothesis_executed", {"hypothesis_id": hid, "tool_id": tool["tool_id"],
                                                    "disposition": record.disposition, "task_id": task_id})
        return {"disposition": record.disposition, "reason": record.explanation, "evidence_refs": all_refs,
                "validation_record_id": record.record_id, "evidence_requests": record.evidence_requests,
                "execution_id": results["false_case"].get("execution_id"),
                "execution_ids": [results[role].get("execution_id") for role in roles], "task_id": task_id,
                "tool_id": tool["tool_id"], "finding_id": finding_id, "finding_status": finding_status}

    def _execute_ssrf(self, hypothesis, strategy, tool, plan) -> dict:
        """Send one request embedding the marker in the configured callback URL.

        Judged only by an operator-observed out-of-band callback, never by a response
        reflection alone -- the oracle (``core.validation_engine.oracles.ssrf``) treats a
        reflection-only result as INCONCLUSIVE, not SUPPORTED.
        """
        hid = hypothesis["hypothesis_id"]
        subset = self._scope_subset(plan["url"])
        if not subset:
            return self._inconclusive("target_outside_engagement_assets", [evidence_request(
                "scope_review", "the target is not covered by an explicit engagement asset")])
        nonce = uuid.uuid4().hex[:10]
        manifest = {
            "request_id": f"pl-{nonce}-r", "method": plan["method"], "url": plan["url"],
            "purpose": f"Authorized read-only SSRF callback probe for hypothesis {hid[4:16]} "
                       "(deterministic pipeline; orchestrates an operator-run callback already "
                       "configured for this engagement)",
            "secret_headers": plan.get("secret_headers") or {}, "timeout_seconds": 8,
            "max_response_bytes": 65536, "follow_redirects": False}
        try:
            pinned = [self._pin(manifest)]
            created = self.workflow.create_plan(self.engagement_id, {"tasks": [{
                "task_key": f"pipeline-{hid[4:16]}-{nonce}", "agent": self.AGENT,
                "objective": f"Probe {plan['parameter']} of {plan['endpoint']['key']} for SSRF",
                "completion_criteria": ["The probe was executed through the broker with evidence"],
                "scope_subset": subset, "domain": "web", "skill_tags": ["http-read-only"],
                "active_testing": True, "request_files": pinned,
                **self._auth_task_fields(plan.get("identity"))}]})
            task_id = created[0]["task_id"]
            self.workflow.start_task(task_id, model="deterministic-pipeline")
            HypothesisStore(self.store.connection, self.engagement_id).set_last_execution(hid, "task:" + task_id)
        except (WorkflowError, ActiveExecutionError, OSError) as exc:
            return self._inconclusive("plan_refused", [evidence_request(
                "plan_refused", redact(str(exc))[:200], failure_class=classify_exception(exc))])

        try:
            result = self.http.execute_request_file(self.engagement_id, task_id, pinned[0]["path"])
        except ActiveExecutionError as exc:
            self._close_task(task_id, subset, ok=False, evidence_refs=[],
                             summary="Execution was refused: " + redact(str(exc))[:160])
            return self._inconclusive("execution_refused", [evidence_request(
                "execution_refused", redact(str(exc))[:200], failure_class=classify_exception(exc))],
                task_id=task_id)

        refs = list(result.get("evidence_refs") or [])
        if len(refs) < 2:
            self._close_task(task_id, subset, ok=False, evidence_refs=refs,
                             summary="The probe did not produce both request and response evidence.")
            return self._inconclusive("incomplete_evidence", [evidence_request(
                "reconcile_partial_execution", "the broker did not record both artifacts; the execution "
                "ledger shows its state and an operator must decide whether to re-plan", task_id=task_id)],
                evidence_refs=refs, execution_id=result.get("execution_id"), task_id=task_id, executed=True)

        evidence = {"request": refs[0], "response": refs[1]}
        events_path = plan.get("callback_events_path")
        if events_path:
            callback_ref = None
            try:
                events = load_marker_matched_callback_events(events_path, self.project_root, plan["marker"])
                if events:
                    artifact = self.vault.capture(
                        self.engagement_id, "other",
                        "ssrf-callback-" + hashlib.sha256(plan["marker"].encode()).hexdigest()[:16] + ".json",
                        json.dumps({"events": redact_callback_events(events)}, ensure_ascii=False).encode(),
                        self.AGENT, redacted=True, execution_id=result.get("execution_id"), task_id=task_id)
                    callback_ref = artifact["evidence_id"]
            except (ActiveExecutionError, OSError, ValueError, EvidenceError) as exc:
                self._close_task(task_id, subset, ok=False, evidence_refs=refs,
                                 summary="The configured callback log could not be read.")
                return self._inconclusive("callback_log_unreadable", [evidence_request(
                    "reconcile_callback_log", redact(str(exc))[:200])], evidence_refs=refs,
                    execution_id=result.get("execution_id"), task_id=task_id, executed=True)
            if callback_ref:
                evidence["callback_log"] = callback_ref
                refs = refs + [callback_ref]

        request = {"vulnerability_class": strategy.vulnerability_class, "hypothesis_id": hid,
                   "marker": plan["marker"], "evidence": evidence}
        try:
            record = self.engine.validate(request)
        except ValidationError as exc:
            self._close_task(task_id, subset, ok=False, evidence_refs=refs, summary="Validation could not run.")
            return self._inconclusive("validation_error", [evidence_request(
                "reproduce_evidence", redact(str(exc))[:200])], evidence_refs=refs,
                execution_id=result.get("execution_id"), task_id=task_id, executed=True)

        finding_id = finding_status = None
        if record.disposition == SUPPORTED:
            finding_id, finding_status = self._confirm(hypothesis, strategy, plan, record, request, refs)
        self._project(plan, result, None)
        self._close_task(task_id, subset, ok=True, evidence_refs=refs,
                         summary=f"SSRF callback probe validated as {record.disposition}.")
        self.audit("pipeline.hypothesis_executed", {"hypothesis_id": hid, "tool_id": tool["tool_id"],
                                                    "disposition": record.disposition, "task_id": task_id})
        return {"disposition": record.disposition, "reason": record.explanation, "evidence_refs": refs,
                "validation_record_id": record.record_id, "evidence_requests": record.evidence_requests,
                "execution_id": result.get("execution_id"),
                "execution_ids": [result.get("execution_id")], "task_id": task_id,
                "tool_id": tool["tool_id"], "finding_id": finding_id, "finding_status": finding_status}

    # -- lifecycle and graph ---------------------------------------------------------------------------
    def _confirm(self, hypothesis, strategy, plan, record, request, evidence_refs):
        """A supported hypothesis becomes a finding that an *independent* validator must confirm."""
        finding_id = new_id("finding")
        node = plan["endpoint"]
        self.store.record_finding({
            "finding_id": finding_id, "engagement_id": self.engagement_id,
            "title": f"{strategy.title}: {node['key']}", "status": "hypothesis",
            "severity": hypothesis.get("risk", "unknown"), "asset": node["attributes"]["origin"],
            "method": plan["method"], "description": record.explanation,
            "preconditions": list(hypothesis.get("preconditions", [])),
            "proposed_by": self.PROPOSER, "evidence_refs": list(evidence_refs)})
        self.store.transition_finding(finding_id, "validation_pending", self.PROPOSER)
        result = self.finding_validator.validate_finding(finding_id, dict(request), self.VALIDATOR)
        if result["finding_status"] == "validated":
            graph_finding = self.graph.upsert_node(
                "finding", finding_id, label=strategy.title, trust="observed",
                attributes={"status": "validated", "category": strategy.category},
                provenance=[{"source": "validation-engine", "record": record.record_id}], confidence=0.9)
            self.graph.upsert_edge(graph_finding, "TARGETS", node["node_id"], trust="observed",
                                   provenance=[{"source": "validation-engine"}])
            for ref in evidence_refs:
                evidence = self.graph.upsert_node("evidence", str(ref), trust="observed",
                                                  provenance=[{"source": "pipeline"}], confidence=0.6)
                self.graph.upsert_edge(graph_finding, "VALIDATED_BY", evidence, trust="observed",
                                       provenance=[{"source": "validation-engine", "record": record.record_id}],
                                       evidence_refs=[str(ref)])
        return finding_id, result["finding_status"]

    def _project(self, plan, first_result, second_result):
        """Fold what was actually observed back into the graph (evidence-linked, observed trust).

        A single-request strategy has one result and may have no identity at all (an anonymous
        probe), in which case there is no access to attribute to anyone and nothing is projected.
        """
        node = plan["endpoint"]
        if "first_identity" in plan:
            observed = ((plan["first_identity"], first_result), (plan["second_identity"], second_result))
        else:
            observed = ((plan.get("identity"), first_result),)
        for identity, result in observed:
            if not identity or not result:
                continue
            status = result.get("status_code")
            if isinstance(status, int) and 200 <= status < 300:
                try:
                    self.ingestor.observe_access(identity, node["node_id"],
                                                 evidence_refs=result.get("evidence_refs", []), source="pipeline")
                except IngestError:
                    self.audit("pipeline.identity_not_in_graph", {"identity": identity})
