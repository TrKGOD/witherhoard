"""Built-in, broker-mediated tool definitions.

The CLI catalog (subfinder, httpx, ...) runs through the worker broker. The pipeline's
authorization comparison runs through the *HTTP* broker (``ActiveHTTPExecutor``), which already
enforces scope, DNS pinning, rate limits, request pinning and evidence capture. It is registered
in the same :class:`ToolRegistry` so tool selection, execution-profile policy, honest availability
and redundancy control apply to it exactly as they do to an external binary — one selection
architecture, two execution backends.
"""
from __future__ import annotations

from core.tools.catalog import build_default_catalog
from core.tools.registry import ToolDefinition, ToolRegistry
from core.workers.tools import ToolSpec

BROKER_AUTHZ_COMPARE = "broker-authz-compare"
BROKER_REFLECTION_PROBE = "broker-reflection-probe"
# One brokered read-only request each, judged by a class-specific deterministic oracle.
BROKER_PROBES = (
    ("broker-redirect-probe", "Brokered redirect probe", "redirect_testing", "open_redirect",
     "Sends one probe naming a reserved .invalid host without following redirects; the oracle "
     "compares the response's Location hostname, never the header as a substring."),
    ("broker-template-probe", "Brokered template-injection probe", "template_injection_testing", "ssti",
     "Sends one arithmetic expression per template-engine family, fenced per family; the oracle "
     "confirms only when the product replaces the expression."),
    ("broker-traversal-probe", "Brokered traversal probe", "traversal_testing", "path_traversal",
     "Sends one canonical ../ traversal read-only; the oracle confirms only on the target file's "
     "content signature, and records the signature's name rather than the content."),
)


def _broker_spec(tool_id, name, description):
    return ToolSpec(
        tool_id, name, "1", description, command=("<in-process:ActiveHTTPExecutor>",),
        network="egress_allowlist", risk="medium", timeout_seconds=120, max_output_bytes=1_000_000)


def broker_tool_definitions() -> list[ToolDefinition]:
    return [ToolDefinition(
        tool_id=BROKER_AUTHZ_COMPARE, name="Brokered authorization comparison", category="validation",
        version="1", capabilities=("authorization_comparison",),
        spec=_broker_spec(BROKER_AUTHZ_COMPARE, "Brokered authorization comparison",
                          "Paired read-only requests as two approved identities through the "
                          "scope-enforcing HTTP broker"),
        vulnerability_classes=("object_authorization", "function_authorization"),
        execution_profile="active_controlled", state_changing=False, risk="medium",
        network="egress_allowlist", binary=None, adapter="broker-http", parser="passthrough",
        status="lab_tested", requires=("http_broker",),
        description="Read-only GET comparison across identities; judged by the validation engine on vault evidence."
    ), ToolDefinition(
        tool_id=BROKER_REFLECTION_PROBE, name="Brokered reflection probe", category="validation",
        version="1", capabilities=("reflection_testing",),
        spec=_broker_spec(BROKER_REFLECTION_PROBE, "Brokered reflection probe",
                          "One read-only request carrying a benign, non-executing markup probe "
                          "through the scope-enforcing HTTP broker"),
        vulnerability_classes=("reflected_input",),
        execution_profile="active_controlled", state_changing=False, risk="medium",
        network="egress_allowlist", binary=None, adapter="broker-http", parser="passthrough",
        status="lab_tested", requires=("http_broker",),
        description="Sends an inert marker element, never an executing payload; the oracle judges whether "
                    "markup survived. Cannot confirm execution.")] + [
        ToolDefinition(
            tool_id=tool_id, name=name, category="validation", version="1",
            capabilities=(capability,), spec=_broker_spec(tool_id, name, description),
            vulnerability_classes=(vulnerability_class,), execution_profile="active_controlled",
            state_changing=False, risk="medium", network="egress_allowlist", binary=None,
            adapter="broker-http", parser="passthrough", status="lab_tested",
            requires=("http_broker",), description=description)
        for tool_id, name, capability, vulnerability_class, description in BROKER_PROBES]


def build_pipeline_registry(*, include_catalog: bool = True) -> ToolRegistry:
    registry = build_default_catalog() if include_catalog else ToolRegistry()
    for definition in broker_tool_definitions():
        registry.register(definition)
    return registry
