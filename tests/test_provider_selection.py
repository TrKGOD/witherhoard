"""Mandatory test 16: the provider abstraction, and the planner under different models.

Phase 9 asks for a standardized interface, per-agent configuration, model selection per task,
failure handling, and the model used recorded in the logs — without fictional backends. These
tests exercise the real registry and the real planner; the only substituted piece is the
reasoning call itself.
"""
from __future__ import annotations

import json
import unittest

from core.providers.base import (Provider, ProviderError, ProviderRequest, ProviderResult,
                                 ProviderUnavailable)
from core.providers.claude_cli import ClaudeCLIProvider
from core.providers.registry import (BUILTIN_PROVIDERS, ProviderConfigError, ProviderRegistry,
                                     load_config)
from core.providers.scripted import ScriptedProvider
from tests.scheduler_lab import EngagementLab, handoff_for


class _Named(ScriptedProvider):
    """A scripted provider under a chosen name, so per-agent routing can be observed."""

    def __init__(self, name, responder=None, **kwargs):
        super().__init__(responder or (lambda request: handoff_for(request)), **kwargs)
        self._name = name
        self.calls: list = []

    @property
    def name(self):
        return self._name

    def complete(self, request):
        self.calls.append({"agent": request.agent, "model": request.model})
        return super().complete(request)


class RegistryConfigurationTests(unittest.TestCase):

    def test_only_implemented_providers_are_registered(self):
        """No stub entries: a name here means the backend has actually run."""
        self.assertEqual(set(BUILTIN_PROVIDERS), {"claude-code-cli"})
        self.assertNotIn("scripted-test-provider", BUILTIN_PROVIDERS)

    def test_the_shipped_configuration_is_valid(self):
        config = load_config()
        self.assertEqual(config.get("default_provider"), "claude-code-cli")
        self.assertIn("agents", config)

    def test_an_unknown_provider_name_is_a_configuration_error(self):
        """Never a silent fallback: a typo must fail loudly before an engagement starts."""
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "models.json"
            path.write_text(json.dumps({"providers": {"gpt-9-turbo": {}}}), encoding="utf-8")
            with self.assertRaises(ProviderConfigError) as caught:
                load_config(path)
            self.assertIn("gpt-9-turbo", str(caught.exception))

    def test_an_agent_pointing_at_an_unimplemented_provider_is_rejected(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "models.json"
            path.write_text(json.dumps(
                {"agents": {"recon-agent": {"provider": "imaginary-llm"}}}), encoding="utf-8")
            with self.assertRaises(ProviderConfigError) as caught:
                load_config(path)
            self.assertIn("imaginary-llm", str(caught.exception))

    def test_per_agent_provider_and_model_are_honoured(self):
        fast = _Named("fast-provider")
        deep = _Named("deep-provider")
        registry = ProviderRegistry(
            config={"default_provider": "fast-provider",
                    "agents": {"recon-agent": {"provider": "fast-provider",
                                               "model": "fast-1"},
                               "vulnerability-agent": {"provider": "deep-provider",
                                                       "model": "deep-1"}}},
            overrides={"fast-provider": fast, "deep-provider": deep})

        provider, model = registry.for_agent("recon-agent")
        self.assertIs(provider, fast)
        self.assertEqual(model, "fast-1")
        provider, model = registry.for_agent("vulnerability-agent")
        self.assertIs(provider, deep)
        self.assertEqual(model, "deep-1")

    def test_a_model_can_be_selected_per_task_complexity(self):
        deep = _Named("deep-provider")
        registry = ProviderRegistry(
            config={"default_provider": "deep-provider",
                    "agents": {"vulnerability-agent": {
                        "provider": "deep-provider", "model": "deep-1",
                        "model_by_complexity": {"high": "deep-max", "low": "deep-mini"}}}},
            overrides={"deep-provider": deep, "other": _Named("other")})

        _, model = registry.for_agent("vulnerability-agent", task={"complexity": "high"})
        self.assertEqual(model, "deep-max")
        _, model = registry.for_agent("vulnerability-agent", task={"complexity": "low"})
        self.assertEqual(model, "deep-mini")
        # No complexity declared falls back to the agent's configured model, not to nothing.
        _, model = registry.for_agent("vulnerability-agent", task={})
        self.assertEqual(model, "deep-1")

    def test_an_explicit_routed_model_wins_over_configuration(self):
        deep = _Named("deep-provider")
        registry = ProviderRegistry(
            config={"default_provider": "deep-provider",
                    "agents": {"vulnerability-agent": {"model": "deep-1"}}},
            overrides={"deep-provider": deep, "other": _Named("other")})
        _, model = registry.for_agent("vulnerability-agent", model="operator-choice")
        self.assertEqual(model, "operator-choice")

    def test_an_active_task_refuses_a_provider_that_cannot_run_tools(self):
        """Phase 8: a passive backend must not be handed an active HTTP task."""
        reasoning_only = _Named("reasoning-only", supports_tools=False)
        registry = ProviderRegistry(config={"default_provider": "reasoning-only"},
                                    overrides={"reasoning-only": reasoning_only,
                                               "other": _Named("other")})
        with self.assertRaises(ProviderUnavailable) as caught:
            registry.require_tool_capable("active-testing-agent")
        self.assertIn("cannot execute tools", str(caught.exception))

    def test_a_tool_capable_provider_is_accepted_for_an_active_task(self):
        capable = _Named("capable", supports_tools=True)
        registry = ProviderRegistry(config={"default_provider": "capable"},
                                    overrides={"capable": capable, "other": _Named("other")})
        provider, _ = registry.require_tool_capable("active-testing-agent")
        self.assertIs(provider, capable)

    def test_describe_reports_what_is_available_without_raising(self):
        registry = ProviderRegistry(config={}, overrides={"fast": _Named("fast")})
        described = registry.describe()
        self.assertIn("claude-code-cli", described["providers"])
        self.assertIn("fast", described["providers"])


class ProviderContractTests(unittest.TestCase):
    """The interface every backend implements, so adding one touches no core code."""

    def test_the_real_cli_provider_implements_the_interface(self):
        provider = ClaudeCLIProvider("claude")
        self.assertIsInstance(provider, Provider)
        self.assertTrue(provider.supports_tools)
        described = provider.describe()
        self.assertEqual(described["provider"], provider.name)

    def test_a_result_reports_its_own_provenance(self):
        result = ProviderResult(text="{}", provider="scripted-test-provider", model="scripted-1",
                                input_tokens=10, output_tokens=20, elapsed_seconds=0.5)
        provenance = result.provenance()
        self.assertEqual(provenance["provider"], "scripted-test-provider")
        self.assertEqual(provenance["model"], "scripted-1")

    def test_a_request_carries_the_prompt_and_the_tool_grant(self):
        request = ProviderRequest(instructions="do the thing", context="CONTEXT",
                                  agent="recon-agent", model="m-1", allowed_tools=("Bash",))
        self.assertIn("do the thing", request.prompt)
        self.assertIn("CONTEXT", request.prompt)
        self.assertEqual(request.allowed_tools, ("Bash",))

    def test_a_provider_failure_surfaces_as_a_provider_error(self):
        def explode(_request):
            raise RuntimeError("backend is down")
        provider = ScriptedProvider(explode)
        with self.assertRaises(ProviderError):
            provider.complete(ProviderRequest(instructions="x", context="y",
                                              agent="recon-agent", model="m"))


class PlannerAcrossModelsTests(unittest.TestCase):
    """Mandatory test 16: the planner produces a valid plan whichever model answers."""

    PLAN = {
        "plan_rationale": "Verify authorization before any enumeration.",
        "tasks": [
            {"task_key": "scope", "agent": "scope-analyst", "domain": "web",
             "skill_tags": ["authorization"], "objective": "Verify written authorization",
             "completion_criteria": ["Authorization confirmed"], "priority": 1,
             "scope_subset": ["app.example.test"]},
        ],
    }

    def _lab(self, engagement_id):
        lab = EngagementLab(engagement_id=engagement_id)
        self.addCleanup(lab.close)
        lab.approve()
        return lab

    def _plan_with(self, model, lab):
        from core.llm_orchestrator import generate_plan
        provider = _Named("scripted-planner",
                          responder=lambda request: json.dumps(self.PLAN))
        registry = ProviderRegistry(config={"default_provider": "scripted-planner"},
                                    overrides={"scripted-planner": provider,
                                               "second": _Named("second")})
        result = generate_plan(lab.workflow, lab.engagement_id, model,
                               provider_registry=registry)
        return provider, result

    def test_two_different_models_both_produce_an_accepted_plan(self):
        for model in ("scripted-fast", "scripted-deep"):
            with self.subTest(model=model):
                # A fresh engagement per model, so neither run inherits the other's tasks.
                lab = self._lab("eng-models-" + model)
                provider, result = self._plan_with(model, lab)
                self.assertEqual([task["task_key"] for task in result["created_tasks"]],
                                 ["scope"])
                self.assertEqual(result["model"], model)
                self.assertEqual(result["provider"], "scripted-planner")
                self.assertEqual(result["corrections_used"], 0)
                self.assertEqual(provider.calls[-1]["model"], model,
                                 "the planner did not pass the requested model through")

    def test_the_model_that_produced_the_plan_is_recorded_for_audit(self):
        lab = self._lab("eng-models-audit")
        self._plan_with("scripted-deep", lab)
        events = [event for event in lab.workflow.store.audit_events(lab.engagement_id)
                  if event["event_type"] == "planner.attempt"]
        self.assertTrue(events, "no planner.attempt audit event was written")
        details = [event["details"] for event in events]
        self.assertTrue(any(item.get("model") == "scripted-deep" for item in details),
                        f"the model used was not recorded: {details}")
        self.assertTrue(any(item.get("provider") == "scripted-planner" for item in details),
                        "the provider used was not recorded")


if __name__ == "__main__":
    unittest.main()


class CLIEnvelopeFailureTests(unittest.TestCase):
    """A zero-exit CLI envelope can still describe a failure; it must not pass for an answer."""

    def setUp(self):
        import tempfile
        from pathlib import Path
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _cli(self, envelope):
        import sys
        from tests.support import finalize_fake_cli
        fake = self.root / "claude-fake"
        fake.write_text(
            "#!" + sys.executable + "\n"
            "import json\n"
            "print(json.dumps(" + repr(envelope) + "))\n", encoding="utf-8")
        return finalize_fake_cli(fake)

    def _complete(self, envelope):
        provider = ClaudeCLIProvider(str(self._cli(envelope)), project_root=self.root)
        return provider.complete(ProviderRequest(
            instructions="plan", context="", agent="scope-analyst", model="m-1",
            timeout_seconds=60, allowed_tools=()))

    def test_an_authentication_failure_is_raised_not_returned_as_text(self):
        with self.assertRaises(ProviderError) as caught:
            self._complete({"is_error": True, "api_error_status": 401,
                            "result": "Failed to authenticate. OAuth access token is invalid."})
        message = str(caught.exception)
        self.assertIn("401", message)
        self.assertIn("authenticate", message)

    def test_an_error_envelope_without_a_status_is_still_an_error(self):
        with self.assertRaises(ProviderError):
            self._complete({"is_error": True, "subtype": "error_during_execution",
                            "result": "something went wrong"})

    def test_a_successful_envelope_is_still_accepted(self):
        result = self._complete({"is_error": False, "result": '{"tasks": []}',
                                 "usage": {"input_tokens": 11, "output_tokens": 7},
                                 "total_cost_usd": 0.001})
        self.assertEqual(result.text, '{"tasks": []}')
        self.assertEqual(result.input_tokens, 11)
        self.assertEqual(result.provenance()["provider"], "claude-code-cli")

    def test_a_non_zero_exit_still_reports_what_the_cli_said_on_stdout(self):
        """The real failure mode: the 401 envelope goes to stdout and the CLI exits 1."""
        import sys
        from pathlib import Path
        from tests.support import finalize_fake_cli
        fake = self.root / "claude-exit1"
        envelope = {"is_error": True, "api_error_status": 401,
                    "result": "Failed to authenticate. OAuth access token is invalid."}
        fake.write_text(
            "#!" + sys.executable + "\n"
            "import json, sys\n"
            "print(json.dumps(" + repr(envelope) + "))\n"
            "sys.exit(1)\n", encoding="utf-8")
        provider = ClaudeCLIProvider(str(finalize_fake_cli(fake)), project_root=self.root)
        with self.assertRaises(ProviderError) as caught:
            provider.complete(ProviderRequest(
                instructions="plan", context="", agent="scope-analyst", model="m-1",
                timeout_seconds=60, allowed_tools=()))
        message = str(caught.exception)
        self.assertIn("401", message)
        self.assertIn("authenticate", message)
        self.assertNotEqual(message.rstrip().rstrip(":"), "Claude Code failed",
                            "the diagnostic was discarded")
