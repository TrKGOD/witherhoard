"""Provider selection: per-agent configuration, per-task model, no fictional backends.

``config/models.json`` describes which provider each agent uses and which model it gets.
Adding a provider means adding a class and one registry entry — the scheduler, broker and
validation engine are untouched, which is the point of the abstraction.

Only providers that are genuinely implemented and tested are registered here. There are
deliberately no stub entries for backends that have never run: a configuration naming an
unknown provider is an error, not a silent fallback.
"""
from __future__ import annotations

import json
from pathlib import Path

from core.providers.base import Provider, ProviderError, ProviderUnavailable
from core.providers.claude_cli import ClaudeCLIProvider

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = ROOT / "config" / "models.json"

#: Providers that actually exist and have been exercised against their real backend.
#: ``scripted-test-provider`` is intentionally absent: it must be injected explicitly.
BUILTIN_PROVIDERS = {
    "claude-code-cli": ClaudeCLIProvider,
}


class ProviderConfigError(ValueError):
    pass


def load_config(path=DEFAULT_CONFIG) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as exc:
        raise ProviderConfigError(f"Cannot read provider config {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ProviderConfigError("Provider config must be a JSON object")
    providers = data.get("providers", {})
    if not isinstance(providers, dict):
        raise ProviderConfigError("'providers' must be an object")
    for name, settings in providers.items():
        if name not in BUILTIN_PROVIDERS:
            raise ProviderConfigError(
                f"Unknown provider {name!r}; implemented providers: "
                + ", ".join(sorted(BUILTIN_PROVIDERS)))
        if not isinstance(settings, dict):
            raise ProviderConfigError(f"providers.{name} must be an object")
    agents = data.get("agents", {})
    if not isinstance(agents, dict):
        raise ProviderConfigError("'agents' must be an object")
    for agent, settings in agents.items():
        if not isinstance(settings, dict):
            raise ProviderConfigError(f"agents.{agent} must be an object")
        provider = settings.get("provider")
        if provider is not None and provider not in BUILTIN_PROVIDERS:
            raise ProviderConfigError(
                f"agents.{agent}.provider names an unimplemented provider: {provider!r}")
    return data


class ProviderRegistry:
    """Resolves (agent, task) to a provider instance and a model."""

    def __init__(self, config=None, *, project_root=ROOT, claude_bin=None,
                 overrides=None):
        self.config = config if config is not None else load_config()
        self.project_root = project_root
        self.claude_bin = claude_bin
        #: Explicitly injected instances, e.g. a ScriptedProvider in a test.
        self.overrides = dict(overrides or {})
        self._cache: dict = {}

    @property
    def default_provider_name(self) -> str:
        return self.config.get("default_provider", "claude-code-cli")

    def _instance(self, name: str) -> Provider:
        if name in self.overrides:
            return self.overrides[name]
        if name in self._cache:
            return self._cache[name]
        factory = BUILTIN_PROVIDERS.get(name)
        if factory is None:
            raise ProviderConfigError(f"Unknown provider: {name!r}")
        settings = (self.config.get("providers") or {}).get(name, {})
        if name == "claude-code-cli":
            # An explicit caller/operator binary wins over the configured one: `--claude-bin`
            # on the command line must not be silently replaced by config/models.json.
            instance = factory(self.claude_bin or settings.get("binary") or "claude",
                               project_root=self.project_root,
                               default_model=settings.get("default_model"))
        else:  # pragma: no cover - guarded by BUILTIN_PROVIDERS
            instance = factory()
        self._cache[name] = instance
        return instance

    def for_agent(self, agent: str, *, model: str | None = None,
                  task: dict | None = None) -> tuple:
        """Return ``(provider, model)`` for one agent, honouring per-agent configuration.

        Precedence: an explicit ``model`` argument (the caller's routed model) wins, then the
        agent's configured model, then the provider's own default.
        """
        agent_config = (self.config.get("agents") or {}).get(agent, {})
        name = agent_config.get("provider") or self.default_provider_name
        if self.overrides and name not in self.overrides and len(self.overrides) == 1:
            # A single injected provider stands in for whatever the config names, so a test
            # (or a demonstration) can swap the reasoning backend without rewriting config.
            name = next(iter(self.overrides))
        provider = self._instance(name)
        chosen = model or agent_config.get("model")
        if task is not None:
            per_task = (agent_config.get("model_by_complexity") or {}).get(
                task.get("complexity"))
            chosen = model or per_task or agent_config.get("model")
        return provider, chosen

    def require_tool_capable(self, agent: str, **kwargs) -> tuple:
        """Resolve a provider for an *active* task, refusing one that cannot execute tools."""
        provider, model = self.for_agent(agent, **kwargs)
        if not provider.supports_tools:
            raise ProviderUnavailable(
                f"Provider {provider.name!r} cannot execute tools, so it cannot run an active "
                f"task for {agent}. Configure a tool-capable provider or make the task passive.")
        return provider, model

    def describe(self) -> dict:
        described = {}
        for name in sorted(set(BUILTIN_PROVIDERS) | set(self.overrides)):
            try:
                described[name] = self._instance(name).describe()
            except ProviderError as exc:
                described[name] = {"provider": name, "error": str(exc)}
        return {"default_provider": self.default_provider_name, "providers": described,
                "agents": self.config.get("agents", {})}
