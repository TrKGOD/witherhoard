"""Extended Tool Registry.

Builds on the Phase 5 worker tool contract (`core/workers/tools.ToolSpec`, which already
gives injection-safe argv and resource bounds) with the richer metadata the Intelligence
Layer needs: category, capabilities, vulnerability classes, execution profile, adapter,
parser, and honest availability status. A registry entry is **not** proof a tool is
installed — `check_availability` says so truthfully. Execution always goes through the
Phase 5 worker broker (see `adapter.py`); the registry never runs anything itself.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from core.tools.environments import HOST, INDETERMINATE, ExecutionEnvironments
from core.tools.parsers import PARSERS
from core.tools.profiles import ProfilePolicy, validate_profile
from core.workers.tools import ToolSpec

# Honest integration status (directive §12).
STATUSES = ("planned", "registered", "adapter_implemented", "lab_tested", "integrated",
            "available", "disabled", "requires_operator_configuration")


class ToolRegistryError(ValueError):
    pass


@dataclass
class ToolDefinition:
    tool_id: str
    name: str
    category: str
    version: str
    spec: ToolSpec                      # Phase 5 execution contract (argv/params/limits)
    capabilities: tuple = ()
    vulnerability_classes: tuple = ()
    execution_profile: str = "safe"
    state_changing: bool = False
    risk: str = "low"
    network: str = "none"               # none | egress_allowlist
    supported_os: tuple = ("linux", "darwin", "windows")
    binary: str | None = None           # executable checked for availability; None = built-in
    adapter: str = "brokered-command"
    parser: str = "passthrough"
    status: str = "registered"
    documentation: str | None = None
    description: str = ""
    requires: tuple = ()                # named prerequisites the runtime must declare (e.g. "http_broker")
    version_args: tuple = ()            # safe, fixed argv suffix for worker-side version detection

    def validate(self) -> "ToolDefinition":
        if not self.tool_id or not isinstance(self.spec, ToolSpec):
            raise ToolRegistryError("A tool_id and a worker ToolSpec are required")
        if self.spec.tool_id != self.tool_id:
            raise ToolRegistryError("ToolDefinition.tool_id must match its spec.tool_id")
        validate_profile(self.execution_profile)
        if self.network not in ("none", "egress_allowlist"):
            raise ToolRegistryError("network must be 'none' or 'egress_allowlist'")
        if self.status not in STATUSES:
            raise ToolRegistryError("Unknown status: " + str(self.status))
        return self

    def to_dict(self) -> dict:
        return {"tool_id": self.tool_id, "name": self.name, "category": self.category,
                "version": self.version, "capabilities": list(self.capabilities),
                "vulnerability_classes": list(self.vulnerability_classes),
                "execution_profile": self.execution_profile, "state_changing": self.state_changing,
                "risk": self.risk, "network": self.network, "adapter": self.adapter,
                "parser": self.parser, "status": self.status, "requires": list(self.requires),
                "version_args": list(self.version_args)}


class ToolRegistry:
    def __init__(self):
        self._tools: dict[str, ToolDefinition] = {}
        # Prerequisites the *runtime* has actually established (name -> bool). A built-in tool that
        # needs the HTTP broker is not "available" merely because it is registered.
        self.environment: dict[str, bool] = {}

    def declare(self, prerequisite: str, ok: bool) -> None:
        self.environment[str(prerequisite)] = bool(ok)

    def register(self, definition: ToolDefinition) -> None:
        self._tools[definition.validate().tool_id] = definition

    def unregister(self, tool_id: str) -> None:
        self._tools.pop(tool_id, None)

    def update(self, tool_id: str, **fields) -> ToolDefinition:
        definition = self.get(tool_id)
        for key, value in fields.items():
            if not hasattr(definition, key):
                raise ToolRegistryError("Unknown field: " + key)
            setattr(definition, key, value)
        return definition.validate()

    def get(self, tool_id: str) -> ToolDefinition:
        definition = self._tools.get(tool_id)
        if definition is None:
            raise ToolRegistryError("Unregistered tool: " + str(tool_id))
        return definition

    def __contains__(self, tool_id: str) -> bool:
        return tool_id in self._tools

    def list(self, *, category: str | None = None) -> list[ToolDefinition]:
        tools = [t for t in self._tools.values() if category is None or t.category == category]
        return sorted(tools, key=lambda t: t.tool_id)

    def search(self, text: str) -> list[ToolDefinition]:
        text = str(text).lower()
        return sorted(
            (t for t in self._tools.values()
             if text in t.tool_id.lower() or text in t.name.lower()
             or any(text in c.lower() for c in t.capabilities)
             or any(text in v.lower() for v in t.vulnerability_classes)),
            key=lambda t: t.tool_id)

    def by_capability(self, capability: str) -> list[ToolDefinition]:
        return sorted((t for t in self._tools.values() if capability in t.capabilities),
                      key=lambda t: t.tool_id)

    def by_vulnerability_class(self, vulnerability_class: str) -> list[ToolDefinition]:
        return sorted((t for t in self._tools.values() if vulnerability_class in t.vulnerability_classes),
                      key=lambda t: t.tool_id)

    def availability_report(self, tool_id: str, *, environment=None) -> dict:
        """Evidence for a tool's availability, check by check — never an assumption.

        Checks: operating-system support, executable presence and permissions, declared runtime
        prerequisites, and that the named parser actually exists (``get_parser`` silently falls
        back to a passthrough parser for an unknown id, which would hide a typo). The detected
        *version* is reported as unverified: probing it means executing the tool, which only the
        worker broker may do.

        ``environment`` says **which machine to ask**, and it matters: this method used to call
        `shutil.which` on the orchestrator host for every tool, while a tool declaring
        `network="egress_allowlist"` executes inside the operator-provisioned worker image,
        whose only path onto the host is a read-only `/evidence` mount. Asking the host about a
        containerized tool produced a confident answer to a question nobody had asked (audit
        gap #15). On its own it defaults to the host, which is the right machine for a
        caller holding one tool and no execution context; `select_tools` instead asks an
        `ExecutionEnvironments` per tool, and `core/tools/runner.py` gives that one an image.

        A presence answer has three values, not two. ``indeterminate`` -- no container backend,
        no image under ``--pull never``, no ``which`` inside it -- is reported in the checks as
        the reason it is not an answer, because "your image lacks httpx" and "I could not look"
        call for different things from the operator.
        """
        definition = self.get(tool_id)
        env = environment if environment is not None else HOST
        checks = [{"check": "os_supported", "ok": env.platform in definition.supported_os,
                   "detail": env.platform}]
        located = None
        presence = None
        if definition.binary is not None:
            presence = env.locate(definition.binary)
            located = presence.path
            checks.append({"check": "binary_present", "ok": presence.ok,
                           "detail": presence.path or presence.detail or presence.state})
            if presence.state == INDETERMINATE:
                checks.append({"check": "presence_determined", "ok": False,
                               "detail": presence.detail or "the probe could not run"})
        for prerequisite in definition.requires:
            checks.append({"check": "prerequisite:" + prerequisite,
                           "ok": bool(self.environment.get(prerequisite)), "detail": None})
        parser_known = definition.parser == "passthrough" or definition.parser in PARSERS
        checks.append({"check": "parser_registered", "ok": parser_known, "detail": definition.parser})
        if definition.status == "disabled":
            state = "disabled"
        elif not checks[0]["ok"]:
            state = "unsupported_platform"
        elif all(item["ok"] for item in checks):
            state = "available"
        else:
            state = "requires_operator_configuration"
        return {"tool_id": tool_id, "state": state, "checks": checks,
                "environment": {"kind": env.kind, "label": env.label},
                # The presence state, separately from the state, because `absent` and
                # `indeterminate` ask different things of an operator and a caller must be able
                # to tell them apart without reading prose. None when there is no binary.
                "presence": None if presence is None else {"state": presence.state,
                                                           "detail": presence.detail},
                "version": {"declared": definition.version, "detected": None, "verified": False}}

    def check_availability(self, tool_id: str, *, environment=None) -> str:
        """Truthful availability state (see :meth:`availability_report` for the evidence)."""
        return self.availability_report(tool_id, environment=environment)["state"]

    def check_version(self, tool_id: str) -> dict:
        definition = self.get(tool_id)
        return {"tool_id": tool_id, "declared_version": definition.version,
                "detected_version": None,
                "note": "Runtime version detection runs the tool through the broker; not performed here."}

    def select_tools(self, *, capability: str | None = None, vulnerability_class: str | None = None,
                     policy: ProfilePolicy | None = None, auto_selected: bool = True,
                     operator_approved: bool = False, environments=None) -> dict:
        """Deterministic baseline selection: available tools matching the request whose profile
        is authorized. RESTRICTED tools are never returned for an auto-selection.

        ``environments`` is consulted **per tool**, because a containerized tool and a local
        one do not live on the same machine: see :meth:`availability_report`. The default has a
        host environment and *no* image, so a local tool is answered as before and a
        containerized one comes back `indeterminate` -- "I could not look", which is true,
        rather than the host's confident answer to a question about the image. A caller that
        wants those tools decided must supply the backend that would run them.
        """
        environments = environments if environments is not None else ExecutionEnvironments()
        candidates = list(self._tools.values())
        if capability is not None:
            candidates = [t for t in candidates if capability in t.capabilities]
        if vulnerability_class is not None:
            candidates = [t for t in candidates if vulnerability_class in t.vulnerability_classes]
        policy = policy or ProfilePolicy()
        selected, rejected = [], []
        for definition in sorted(candidates, key=lambda t: t.tool_id):
            report = self.availability_report(
                definition.tool_id, environment=environments.for_tool(definition))
            if report["state"] != "available":
                # The state says what the operator must do; the failed check says why, which is
                # the part a bare "requires_operator_configuration" per tool never carried.
                why = next((item for item in report["checks"] if not item["ok"]), None)
                rejected.append({"tool_id": definition.tool_id, "reason": report["state"],
                                 "detail": (str(why["check"]) + ": " + str(why["detail"]))
                                 if why else None,
                                 "looked_in": report["environment"]["label"],
                                 "presence": (report["presence"] or {}).get("state")})
                continue
            allowed, reason = policy.authorize(
                tool_id=definition.tool_id, profile=definition.execution_profile,
                state_changing=definition.state_changing, auto_selected=auto_selected,
                operator_approved=operator_approved)
            (selected if allowed else rejected).append(
                definition if allowed else {"tool_id": definition.tool_id, "reason": reason})
        return {"selected": [t.to_dict() for t in selected], "rejected": rejected}
