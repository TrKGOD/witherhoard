"""The caller the tool catalog never had.

Everything needed to run a catalogued tool already existed, and nothing invoked it. `CATALOG`
held seven real adapters with real, tested parsers; `ToolSelector` decided deterministically
which of them could run; `ProfilePolicy` authorized the profile; `WorkerManager` ran a command
under a registered-tool allowlist, an injection-safe argv, an isolated workdir and resource
bounds; `normalize_tool_result` turned output into observations. The registry was therefore
honest but *inert* -- a rich catalog nothing could reach, which is the precise failure mode
`docs/CAPABILITY_AUDIT.md` exists to prevent, and it reported `adapter_implemented` for years
because that was true.

This module is that caller, and it is a **gate stack**, not a convenience wrapper. A catalogued
tool is a subprocess, and a subprocess does its own networking: it never passes through
`core/active_executor.py`, so none of the scope resolution, DNS pinning or `EgressPolicy`
checking that makes the HTTP broker safe applies to it. Two consequences, both refusals rather
than warnings:

* **Every target argument is resolved and checked against engagement scope here**, with the same
  `EgressPolicy` the broker uses, before the process is launched. That is the strongest check
  available in code: the tool starts on an in-scope target whose every resolved address is
  egress-legal.
* **A tool that touches the network requires container isolation**, because checking an argument
  cannot bound where the process goes *next* -- a crawler follows links, a scanner loads
  templates, a resolver asks whoever it likes. `docs/ISOLATED_EXECUTION.md` already names the
  nftables default-deny ruleset a deployment prerequisite "whenever a tool is allowed any network
  access", and `WorkerManager(require_isolation=True)` already refuses to fall back to an
  unsandboxed subprocess. The operator attests to that deployment once per engagement
  (``tool_egress_controls_attested``), exactly as they attest to authorization before any active
  HTTP runs. Without the attestation this module runs nothing at all.

A tool's output is never a finding. `normalize_tool_result` records it as DETECTED structure or a
CANDIDATE lead; confirmation stays the validation engine's job, on its own evidence, because the
proposer cannot be the sole validator (CLAUDE.md rules 7 and 9).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from core.active_executor import _application_match, _host_matches, _ip_in_scope, _is_sensitive_name
from core.evidence import EvidenceError, EvidenceVault
from core.netpolicy import DestinationDenied, EgressPolicy, resolve_all
from core.orchestration import _scope_assets
from core.redaction import redact
from core.tools.catalog import adapter_for, build_default_catalog
from core.tools.environments import (ContainerImageEnvironment, ExecutionEnvironments,
                                     touches_network)
from core.tools.observations import ObservationStore, normalize_tool_result
from core.tools.profiles import PASSIVE, ProfilePolicy
from core.tools.selection import CapabilityRequest, ToolSelector
from core.workers.manager import WorkerError, WorkerManager
from core.workers.tools import ToolSpec

#: The engagement test class that authorizes running a catalogued tool at all. A separate class
#: from `http-read-only` on purpose: approving brokered read-only HTTP is a different decision
#: from approving third-party binaries that make their own connections, and an operator who
#: approved the first has not thereby approved the second.

_SENSITIVE_HEADERS = frozenset({
    "cookie", "set-cookie", "authorization", "proxy-authorization",
    "x-api-key", "x-auth-token", "x-csrf-token",
})
_SAFE_HEADERS = frozenset({
    "server", "content-type", "cache-control", "strict-transport-security",
    "x-content-type-options", "x-frame-options", "content-security-policy",
    "access-control-allow-origin", "access-control-allow-methods",
    "access-control-allow-headers", "referrer-policy", "permissions-policy",
    "location",
})


def _safe_artifact_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return ""
        host = parsed.hostname.lower()
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"
        port = parsed.port
        netloc = host + ((":" + str(port)) if port else "")
        names = []
        try:
            pairs = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=100)
        except ValueError:
            pairs = []
        for name, _ in pairs:
            if name and not _is_sensitive_name(name):
                names.append(quote(name, safe="[]"))
        query = "&".join(name + "=" for name in sorted(set(names)))
        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path, query, ""))
    except (TypeError, ValueError):
        # On malformed URLs, discard the query rather than risk retaining secret values.
        try:
            parsed = urlsplit(value)
            return urlunsplit((parsed.scheme, parsed.netloc.split("@")[-1], parsed.path, "", ""))
        except Exception:
            return value


def _sanitize_artifact_value(value, key=""):
    lowered = str(key).lower().replace("_", "-")
    if lowered in _SENSITIVE_HEADERS or _is_sensitive_name(lowered):
        return "[REDACTED]"
    if isinstance(value, dict):
        cleaned = {}
        for name, item in value.items():
            normalized = str(name).lower().replace("_", "-")
            if normalized in _SENSITIVE_HEADERS or _is_sensitive_name(normalized):
                continue
            if lowered in {"header", "headers", "response-header", "response-headers"}:
                if normalized not in _SAFE_HEADERS:
                    continue
                if normalized == "location" and isinstance(item, str):
                    cleaned[name] = _safe_artifact_url(item)
                else:
                    cleaned[name] = _sanitize_artifact_value(item, name)
            elif normalized in {"url", "matched-at", "matched-at-url", "redirect"} and isinstance(item, str):
                cleaned[name] = _safe_artifact_url(item)
            else:
                cleaned[name] = _sanitize_artifact_value(item, name)
        return cleaned
    if isinstance(value, list):
        return [_sanitize_artifact_value(item, key) for item in value]
    if isinstance(value, str):
        return re.sub(r"https?://[^\s\"'<>]+",
                      lambda match: _safe_artifact_url(match.group(0).rstrip(".,);")),
                      value)
    return value


def _sanitize_artifact_text(raw: bytes) -> bytes:
    text = raw.decode("utf-8", "replace")
    lines = []
    for line in text.splitlines():
        try:
            parsed = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            safe = re.sub(
                r"(?im)^(set-cookie|cookie|authorization|proxy-authorization|x-api-key|x-auth-token):.*$",
                r"\1: [REDACTED]", line)
            safe = re.sub(r"https?://[^\s\"'<>]+",
                          lambda match: _safe_artifact_url(match.group(0).rstrip(".,);")), safe)
            lines.append(safe)
        else:
            lines.append(json.dumps(_sanitize_artifact_value(parsed), sort_keys=True))
    return ("\n".join(lines)).encode("utf-8")


TOOL_EXECUTION_CLASS = "tool-assisted-discovery"
REQUEST_BUDGET_ATTESTATION = "tool_request_budget_attested"

#: The rules key by which an operator attests that worker egress is actually contained on this
#: host -- the nftables ruleset from `core.netpolicy.render_egress_firewall`, or an equivalent.
#: The framework cannot verify a host firewall from inside a process, so this is an attestation
#: like `authorization_verified`; what it is not is a default.
EGRESS_ATTESTATION = "tool_egress_controls_attested"


class ToolRunError(RuntimeError):
    """The run could not be attempted. Distinct from a tool that ran and found nothing."""


@dataclass
class ToolRun:
    """One tool's outcome: it ran, or it was refused, and in both cases why."""
    tool_id: str
    ran: bool = False
    reason: str | None = None
    profile: str | None = None
    exit_status: int | None = None
    artifact: str | None = None
    observation_ids: list = field(default_factory=list)
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"tool_id": self.tool_id, "ran": self.ran, "reason": self.reason,
                "profile": self.profile, "exit_status": self.exit_status,
                "artifact": self.artifact, "observation_ids": list(self.observation_ids),
                "detail": dict(self.detail)}


def _extract_tool_version(output: str) -> str | None:
    match = re.search(
        r"(?i)\b(?:version\s*[:=]?\s*v?|v)([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][a-z0-9.-]+)?)\b",
        str(output or "")[:4096])
    return match.group(1) if match else None


class CapabilityRunner:
    """Run the catalogued tools that satisfy a capability, under every existing control.

    The engagement's own rules build the `ProfilePolicy`, so this class adds no authorization of
    its own beyond the two gates a subprocess makes necessary (scope on the argument, isolation
    for the process). It decides nothing an LLM could influence: the capability is a string, and
    everything after it is deterministic.
    """

    AGENT = "tool-execution-runner"

    def __init__(self, workflow, engagement_id: str, *, project_root=None, registry=None,
                 backend=None, audit=None, worker_manager=None, vault=None):
        self.workflow = workflow
        self.engagement_id = engagement_id
        self.store = workflow.store
        self.project_root = Path(project_root) if project_root is not None else workflow.project_root
        self.audit = audit or (lambda event, details: None)
        row = self.store.connection.execute(
            "SELECT scope_json,rules_json FROM engagements WHERE engagement_id=?",
            (engagement_id,)).fetchone()
        if row is None:
            raise ToolRunError("Unknown engagement: " + str(engagement_id))
        self.scope = json.loads(row["scope_json"])
        self.rules = json.loads(row["rules_json"])
        self.registry = registry or build_default_catalog()
        self.policy = ProfilePolicy(self.rules)
        self._backend = backend
        self._worker_manager = worker_manager
        self.environments = self._build_environments()
        self.selector = ToolSelector(self.registry, self.policy, environments=self.environments)
        self._version_cache = {}
        self.observations = ObservationStore(self.store.connection, engagement_id)
        #: A worker's directory is deleted when it is torn down, and a worker must be torn
        #: down or its engagement runs out of slots. The output therefore has to leave the
        #: worker before the worker does: the vault is where the rest of the framework
        #: keeps artifacts, hashed and owned by the engagement.
        self.vault = vault if vault is not None else EvidenceVault(self.store, self.project_root)
        #: One manager per isolation requirement, built on first use. A tool needing the network
        #: gets a manager that refuses to exist without a container backend.
        self._managers: dict = {}

    def _build_environments(self) -> ExecutionEnvironments:
        """Which machine to ask about each tool's binary.

        A containerized tool's binary has to be in the worker image; asking the orchestrator's
        PATH about it was audit gap #15 -- a confident answer to a question nobody asked. The
        image is asked only through a backend that really isolates: a subprocess backend
        answering a probe would just be the host's answer wearing an image label, which is the
        same defect with better manners, so it is refused the role.
        """
        backend = self._backend
        if backend is None:
            backend = getattr(self._worker_manager, "backend", None)
        if getattr(backend, "isolation", None) != "container":
            return ExecutionEnvironments()
        return ExecutionEnvironments(image=ContainerImageEnvironment(
            backend, workdir=self.project_root / ".local" / "tool-probes",
            audit=lambda event, details: self.audit(event, details)))

    # -- gates -----------------------------------------------------------------------------
    #: The stricter-of-two network rule, shared with `core.tools.environments` because the
    #: same question decides two things: whether this tool must be contained, and therefore
    #: which machine has to hold its binary. Kept as a method so the gate reads as one.
    _touches_network = staticmethod(touches_network)

    def _engagement_gate(self, definition=None) -> str | None:
        """Why no tool may run for this engagement at all, or None.

        Checked once, up front, and reported once. The same condition was previously discovered
        per manifest deep inside plan validation, which turned one missing test class into a
        line of output per URL and buried the thing the operator actually had to fix.
        """
        if self.rules.get("execution_enabled") is not True:
            return "engagement_execution_not_enabled"
        if self.rules.get("authorization_verified") is not True:
            return "engagement_authorization_not_verified"
        if TOOL_EXECUTION_CLASS not in set(self.rules.get("allowed_test_classes", [])):
            return "tool_execution_not_an_allowed_test_class:" + TOOL_EXECUTION_CLASS
        if definition is not None and self._touches_network(definition):
            if self.rules.get(REQUEST_BUDGET_ATTESTATION) is not True:
                return "tool_request_budget_not_attested"
        return None

    def _scope_asset_gate(self, target: str) -> str | None:
        """Check engagement asset membership without DNS or any network activity."""
        text = str(target or "").strip()
        if not text:
            return "no_target_given"
        parsed = urlsplit(text if "://" in text else "//" + text)
        host = (parsed.hostname or "").lower()
        if not host:
            return "target_has_no_host"
        assets = sorted(_scope_assets(self.scope))
        if not assets:
            return "engagement_declares_no_assets"
        for asset in assets:
            if "://" in asset:
                if "://" in text and _application_match(text, [asset]):
                    return None
            elif _host_matches(host, asset) or asset == host:
                return None
        return "target_outside_engagement_assets"

    def _scope_gate(self, target: str) -> str | None:
        """Why ``target`` is not a legal destination for a tool, or None.

        Two independent questions, both of which must answer yes. Is the target one of the
        engagement's declared assets -- the same `_scope_assets` / `_application_match` /
        `_host_matches` rules the HTTP broker applies? And is every address it resolves to
        egress-legal under the same `EgressPolicy`, so a tool cannot be pointed at a metadata
        service or a private range by a name that looks public?
        """
        text = str(target or "").strip()
        if not text:
            return "no_target_given"
        parsed = urlsplit(text if "://" in text else "//" + text)
        host = (parsed.hostname or "").lower()
        if not host:
            return "target_has_no_host"
        assets = sorted(_scope_assets(self.scope))
        if not assets:
            return "engagement_declares_no_assets"
        matched = False
        for asset in assets:
            if "://" in asset:
                if "://" in text and _application_match(text, [asset]):
                    matched = True
                    break
                continue
            if _host_matches(host, asset) or asset == host:
                matched = True
                break
            try:
                if _ip_in_scope(host, {"allowed_ips": [asset], "allowed_cidrs": [asset]}):
                    matched = True
                    break
            except ValueError:
                continue
        if not matched:
            return "target_outside_engagement_assets"
        # Resolve once, check every answer: a split or rebinding answer must reject the whole
        # destination, which is `check_resolved`'s own rule rather than a new one here.
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            EgressPolicy.from_scope(self.scope).check_resolved(resolve_all(host, port))
        except DestinationDenied as exc:
            return "destination_denied:" + str(getattr(exc, "category", None) or exc)
        return None

    def _isolation_gate(self, definition) -> str | None:
        """Why this tool may not run without container isolation, or None.

        A tool whose definition *and* worker spec both say ``network="none"`` computes locally
        and needs no containment for the network's sake. Every tool in the default catalog
        declares ``egress_allowlist``, so in practice this gate decides the whole catalog --
        which is the honest position: without a contained worker, nothing bounds where a crawler
        or a scanner connects next.
        """
        if not self._touches_network(definition):
            return None
        if self.rules.get(EGRESS_ATTESTATION) is not True:
            return "egress_controls_not_attested:" + EGRESS_ATTESTATION
        return None

    # -- execution -------------------------------------------------------------------------
    def _manager(self, definition) -> WorkerManager:
        """A manager whose isolation requirement matches what this tool actually needs.

        `require_isolation=True` is the enforcement, not a check of this module's own: the
        manager refuses to construct over a non-container backend rather than degrading to an
        unsandboxed subprocess. It is demanded for any tool that touches the network and not for
        one that computes locally -- and note what that means on a host with no container
        runtime: attesting to egress controls does not conjure one, so a network tool is still
        refused here. The attestation is necessary, never sufficient.
        """
        needs_isolation = self._touches_network(definition)
        if self._worker_manager is not None:
            return self._worker_manager
        cached = self._managers.get(needs_isolation)
        if cached is None:
            cached = WorkerManager(
                self.store, self.project_root / ".local", backend=self._backend,
                require_isolation=needs_isolation,
                audit=lambda event, details: self.audit(event, details))
            self._managers[needs_isolation] = cached
        return cached

    def _params_for(self, definition, target: str, *, wordlist: str | None, overrides=None) -> dict:
        """The tool's own declared parameters, filled from the target. Nothing extra is passed.

        `ToolSpec.build_argv` validates each value against the parameter's pattern, so a value
        this method gets wrong is refused there rather than reaching a command line.
        """
        params = {}
        overrides = dict(overrides or {})
        allowed_names = {param.name for param in definition.spec.params}
        if set(overrides) - allowed_names:
            raise ToolRunError("Unsupported tool options: " + ", ".join(sorted(set(overrides) - allowed_names)))
        defaults = {"depth": 2, "concurrency": 2, "rate_limit": 2,
                    "timeout": 5, "threads": 2}
        for param in definition.spec.params:
            if param.name == "url":
                params["url"] = target if "://" in target else "https://" + target
            elif param.name == "domain":
                parsed = urlsplit(target if "://" in target else "//" + target)
                params["domain"] = (parsed.hostname or target).lower()
            elif param.name in overrides:
                params[param.name] = overrides[param.name]
            elif param.name in defaults:
                params[param.name] = defaults[param.name]
            elif param.name == "scope":
                parsed = urlsplit(target if "://" in target else "https://" + target)
                host = parsed.hostname or ""
                params["scope"] = rf"^https?://{re.escape(host)}(?::[0-9]+)?/"
            elif param.name == "wordlist":
                if not wordlist:
                    raise ToolRunError(
                        definition.tool_id + " needs an operator-provided wordlist; this "
                        "framework ships none, and guessing a path would be a silent no-op")
                params["wordlist"] = wordlist
            else:
                raise ToolRunError(
                    "No value is known for parameter '" + str(param.name) + "' of "
                    + definition.tool_id + "; refusing to invent one")
        return params

    def _vault_artifact(self, worker, definition, result, *, task_id) -> dict:
        """Move the tool's output out of the worker and into the evidence vault.

        Returns what the run should report about it, including why not when the capture failed:
        evidence that quietly did not persist is worse than evidence that says it did not.
        """
        if not result.artifact:
            return {"evidence": None, "evidence_error": "the tool produced no artifact"}
        source = Path(worker.workdir) / result.artifact
        try:
            payload = _sanitize_artifact_text(source.read_bytes())
        except OSError as exc:
            return {"evidence": None, "evidence_error": "artifact unreadable: " + str(exc)[:120]}
        if not payload:
            # The vault refuses empty artifacts, and a tool that printed nothing is a result.
            return {"evidence": None, "evidence_error": "the tool produced no output"}
        try:
            stored = self.vault.capture(
                self.engagement_id, "tool_output", result.artifact, payload,
                captured_by=self.AGENT, redacted=True, task_id=task_id)
        except (EvidenceError, OSError) as exc:
            return {"evidence": None, "evidence_error": "capture failed: " + redact(str(exc))[:120]}
        return {"evidence": {"evidence_id": stored["evidence_id"],
                             "sha256": stored["sha256"],
                             "size_bytes": stored["size_bytes"]}}

    def detect_version(self, tool_id: str, *, task_id: str) -> dict:
        """Probe a binary's version inside the same worker image used for its execution.

        The probe is a fixed argv suffix from the catalog, has no network, and never invokes a
        shell. Tools without a reliable version flag report that limitation instead of a guess.
        """
        definition = self.registry.get(tool_id)
        refusal = self._engagement_gate()
        if refusal is not None:
            return {"tool_id": tool_id, "status": "blocked", "reason": refusal}
        if tool_id in self._version_cache:
            return dict(self._version_cache[tool_id])
        if not definition.version_args:
            report = {"tool_id": tool_id, "status": "version_probe_unsupported"}
            self._version_cache[tool_id] = report
            return dict(report)
        try:
            environment = self.environments.for_tool(definition)
            presence = environment.locate(definition.binary or tool_id)
        except Exception as exc:
            return {"tool_id": tool_id, "status": "requires_operator_configuration",
                    "detail": redact(str(exc))[:200]}
        if presence.state != "present":
            return {"tool_id": tool_id, "status": "requires_operator_configuration",
                    "presence": presence.state, "detail": presence.detail}
        manager = worker = None
        probe_id = "version-" + definition.tool_id
        try:
            manager = self._manager(definition)
            manager.registry.unregister(probe_id)
            manager.registry.register(ToolSpec(
                probe_id, probe_id, "catalog-version-probe", "fixed no-network version query",
                command=(definition.binary or tool_id, *definition.version_args),
                network="none", timeout_seconds=10, max_output_bytes=4096))
            worker = manager.provision(self.engagement_id, task_id)
            result = manager.execute(
                worker, probe_id, {}, allowed_tools=[probe_id],
                execution_profile=definition.execution_profile)
            output = str(result.get("output") or "")[:4096]
            detected = _extract_tool_version(output)
            if detected:
                self.registry.update(tool_id, version=detected)
                status = "detected"
            else:
                status = "version_unreported"
            report = {"tool_id": tool_id, "status": status, "version": detected,
                      "exit_status": result.get("exit_status"), "output": output}
            self._version_cache[tool_id] = report
            return dict(report)
        except (WorkerError, OSError, RuntimeError) as exc:
            return {"tool_id": tool_id, "status": "requires_operator_configuration",
                    "detail": redact(str(exc))[:200]}
        finally:
            if manager is not None:
                try:
                    manager.registry.unregister(probe_id)
                except Exception:
                    pass
                if worker is not None:
                    try:
                        manager.teardown(worker)
                    except Exception as exc:
                        self.audit("tools.version_probe_teardown_failed",
                                   {"tool_id": tool_id, "error": redact(str(exc))[:160]})

    def run(self, capability: str, *, target: str, task_id: str, vulnerability_class=None,
            max_profile=None, wordlist: str | None = None, operator_approved: bool = False,
            covered_capabilities=(), stdin_data: bytes | str | dict | None = None,
            tool_options: dict | None = None, tool_ids=None) -> dict:
        """Run every authorized, available tool for ``capability`` against ``target``.

        Returns the decision for each tool, whether it ran or not and why, so a refusal is
        reportable rather than an empty result that reads like "nothing found".
        """
        refusal = self._engagement_gate()
        if refusal is not None:
            self.audit("tools.run_refused", {"reason": refusal, "capability": capability})
            return {"capability": capability, "target": target, "ran": [], "refused": refusal,
                    "runs": [], "note": "No tool was attempted: the engagement does not "
                                        "authorize tool execution."}
        scope_refusal = self._scope_asset_gate(target)
        if scope_refusal is not None:
            self.audit("tools.run_refused", {"reason": scope_refusal, "capability": capability})
            return {"capability": capability, "target": target, "ran": [],
                    "refused": scope_refusal, "runs": [],
                    "note": "No tool was attempted: the target is not an authorized engagement asset."}

        selection = self.selector.select(CapabilityRequest(
            capability=capability, vulnerability_class=vulnerability_class,
            max_profile=max_profile, auto_selected=not operator_approved,
            operator_approved=operator_approved, covered_capabilities=tuple(covered_capabilities)))
        if tool_ids is not None:
            enabled = set(tool_ids)
            disabled = [item for item in selection["selected"] if item["tool_id"] not in enabled]
            selection["rejected"].extend(
                {"tool_id": item["tool_id"], "reason": "disabled_by_recon_configuration"}
                for item in disabled)
            selection["selected"] = [
                item for item in selection["selected"] if item["tool_id"] in enabled]
        network_selected = [
            self.registry.get(item["tool_id"]) for item in selection["selected"]
            if self._touches_network(self.registry.get(item["tool_id"]))
        ]
        if network_selected and self.rules.get(REQUEST_BUDGET_ATTESTATION) is not True:
            rejected = [{"tool_id": definition.tool_id,
                         "reason": "tool_request_budget_not_attested"}
                        for definition in network_selected]
            self.audit("tools.run_refused", {"reason": "tool_request_budget_not_attested",
                                              "capability": capability})
            return {"capability": capability, "target": target, "ran": [],
                    "refused": "tool_request_budget_not_attested", "runs": [],
                    "rejected": rejected,
                    "note": "No network tool was attempted: per-engagement request-budget enforcement is not attested."}
        if network_selected:
            network_scope_refusal = self._scope_gate(target)
            if network_scope_refusal is not None:
                self.audit("tools.run_refused", {"reason": network_scope_refusal,
                                                  "capability": capability})
                return {"capability": capability, "target": target, "ran": [],
                        "refused": network_scope_refusal, "runs": [],
                        "note": "No network tool was attempted: target or destination failed scope policy."}
        runs = []
        for chosen in selection["selected"]:
            definition = self.registry.get(chosen["tool_id"])
            run = ToolRun(tool_id=definition.tool_id, profile=definition.execution_profile)
            tool_refusal = self._engagement_gate(definition)
            if tool_refusal is not None:
                run.reason = tool_refusal
                selection["rejected"].append({"tool_id": definition.tool_id, "reason": tool_refusal})
                runs.append(run)
                continue
            isolation_refusal = self._isolation_gate(definition)
            if isolation_refusal is not None:
                run.reason = isolation_refusal
                runs.append(run)
                continue
            try:
                params = self._params_for(definition, target, wordlist=wordlist,
                                          overrides=(tool_options or {}).get(definition.tool_id, {}))
            except ToolRunError as exc:
                run.reason = "parameters_unavailable"
                run.detail = {"error": redact(str(exc))[:200]}
                runs.append(run)
                continue
            manager = worker = None
            try:
                manager = self._manager(definition)
                worker = manager.provision(self.engagement_id, task_id)
                tool_stdin = (stdin_data.get(definition.tool_id) if isinstance(stdin_data, dict)
                              else stdin_data)
                result = adapter_for(definition).execute(
                    manager, worker, definition, params,
                    allowed_tools=[definition.spec.tool_id], policy=self.policy,
                    auto_selected=not operator_approved, operator_approved=operator_approved,
                    stdin_data=tool_stdin)
                captured = self._vault_artifact(worker, definition, result, task_id=task_id)
            except (WorkerError, RuntimeError, OSError) as exc:
                run.reason = "execution_refused"
                run.detail = {"error": redact(str(exc))[:200]}
                runs.append(run)
                continue
            finally:
                # A worker that is never torn down holds one of the engagement's two slots for
                # the life of the process: the third run used to be refused for good. Teardown
                # also deletes the workdir, which is why the artifact was vaulted just above.
                if manager is not None and worker is not None:
                    try:
                        manager.teardown(worker)
                    except Exception as exc:                     # never mask the tool's result
                        self.audit("tools.worker_teardown_failed",
                                   {"worker_id": getattr(worker, "worker_id", None),
                                    "error": redact(str(exc))[:200]})
            run.ran = True
            run.exit_status = result.exit_status
            run.artifact = result.artifact
            run.observation_ids = normalize_tool_result(
                self.observations, definition, result, task_id=task_id, asset=target)
            run.detail = {"timed_out": result.timed_out, "truncated": result.truncated,
                          "observations": len(run.observation_ids), **captured}
            self.audit("tools.run_completed", {
                "tool_id": definition.tool_id, "profile": definition.execution_profile,
                "capability": capability, "task_id": task_id,
                "exit_status": result.exit_status, "observations": len(run.observation_ids)})
            runs.append(run)
        return {"capability": capability, "target": target,
                "ran": [run.tool_id for run in runs if run.ran],
                "refused": None, "runs": [run.to_dict() for run in runs],
                "deferred": selection["deferred"], "rejected": selection["rejected"],
                "note": "Tool output is DETECTED structure or a CANDIDATE lead, never a "
                        "confirmed finding: confirmation is the validation engine's job on its "
                        "own evidence."}


__all__ = ["CapabilityRunner", "ToolRun", "ToolRunError", "TOOL_EXECUTION_CLASS",
           "EGRESS_ATTESTATION", "PASSIVE"]
