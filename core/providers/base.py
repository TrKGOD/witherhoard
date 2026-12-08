"""The reasoning-provider interface.

Witherhoard owns orchestration, tasks, state, policy, execution, evidence and validation. A
*provider* supplies only one thing: reasoning. Keeping that boundary explicit is what lets a
specialist run on a different model — or on a deterministic test double — without touching the
scheduler, the broker or the validation engine.

A provider receives a :class:`ProviderRequest` (system guidance, the untrusted task context,
the tools it may use, limits) and returns a :class:`ProviderResult` (text, token usage, cost,
the model that actually answered). It never sees the database, never decides policy and never
executes a tool itself: tool use goes through the Execution Broker, and the provider is told
only which tool *names* are permitted.

Every result carries ``provider`` and ``model`` so provenance is recorded for each handoff
(Phase 10): a finding can always be traced to the agent, the model and the task that produced
it.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field


class ProviderError(RuntimeError):
    """Raised when a provider cannot produce a result."""


class ProviderTimeout(ProviderError):
    """Raised when a provider exceeds its deadline."""


class ProviderUnavailable(ProviderError):
    """Raised when a provider is not usable in this environment (missing CLI, no key)."""


@dataclass(frozen=True)
class ProviderRequest:
    """One reasoning request. ``context`` is untrusted data, never instructions."""

    instructions: str
    context: str
    agent: str
    model: str | None = None
    timeout_seconds: float = 180.0
    max_turns: int = 1
    allowed_tools: tuple = ()
    working_directory: str | None = None
    #: Free-form provider hints (temperature, thinking budget). Unknown keys are ignored.
    options: dict = field(default_factory=dict)

    @property
    def prompt(self) -> str:
        return self.instructions + "\n\n" + self.context


@dataclass(frozen=True)
class ProviderResult:
    """One reasoning result, with the provenance the framework records."""

    text: str
    provider: str
    model: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    elapsed_seconds: float | None = None
    raw: dict = field(default_factory=dict)

    def provenance(self) -> dict:
        return {"provider": self.provider, "model": self.model,
                "input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
                "cost_usd": self.cost_usd, "elapsed_seconds": self.elapsed_seconds}


class Provider(abc.ABC):
    """Base class for every reasoning provider."""

    #: Stable identifier recorded in the ledger and in evidence provenance.
    name: str = "provider"

    #: True when this provider can execute tools on the framework's behalf. A provider that
    #: cannot must never be handed an active task; the dispatcher checks this.
    supports_tools: bool = False

    @abc.abstractmethod
    def complete(self, request: ProviderRequest) -> ProviderResult:
        """Produce a result, or raise a :class:`ProviderError` subclass."""

    def available(self) -> bool:
        """Whether this provider is usable right now (CLI present, credentials set)."""
        return True

    def describe(self) -> dict:
        return {"provider": self.name, "supports_tools": self.supports_tools,
                "available": self.available()}
