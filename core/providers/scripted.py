"""A deterministic in-process provider for tests and controlled demonstrations.

This exists so the framework's *own* behaviour — concurrency, scheduling, dependency
ordering, budget atomicity, failure isolation, cancellation — can be proved without paid model
calls and without pretending a mock is a model. It is a test double for the reasoning step
only: every other control (scope, Skill Binding, schema validation, the broker, validation
records) runs exactly as it does in production, which is what makes the resulting evidence
meaningful.

It is deliberately *not* registered as a default provider. :func:`build_provider` refuses to
construct it unless the caller passes it explicitly, so it can never be selected by
configuration alone during a real engagement.

Two features make it useful for concurrency tests:

* ``delay`` makes each call take real wall-clock time, so overlapping calls produce
  overlapping timestamps that can be asserted on;
* ``concurrency_probe`` records the maximum number of simultaneously-active calls, which is
  direct evidence of parallelism rather than an inference from total runtime.
"""
from __future__ import annotations

import threading
import time

from core.providers.base import Provider, ProviderError, ProviderRequest, ProviderResult


class ConcurrencyProbe:
    """Thread-safe record of how many provider calls were in flight at once."""

    def __init__(self):
        self._lock = threading.Lock()
        self.active = 0
        self.max_active = 0
        self.total = 0
        #: ``(agent, started_monotonic, finished_monotonic)`` per call, in completion order.
        self.windows: list[tuple] = []

    def enter(self) -> float:
        with self._lock:
            self.active += 1
            self.total += 1
            self.max_active = max(self.max_active, self.active)
        return time.monotonic()

    def exit(self, agent: str, started: float) -> None:
        finished = time.monotonic()
        with self._lock:
            self.active -= 1
            self.windows.append((agent, started, finished))

    def overlapping_pairs(self) -> list[tuple]:
        """Pairs of calls whose execution windows genuinely overlapped in time."""
        pairs = []
        for index, (agent_a, start_a, end_a) in enumerate(self.windows):
            for agent_b, start_b, end_b in self.windows[index + 1:]:
                if start_a < end_b and start_b < end_a:
                    pairs.append((agent_a, agent_b))
        return pairs

    def summary(self) -> dict:
        return {"calls": self.total, "max_concurrent": self.max_active,
                "overlapping_pairs": len(self.overlapping_pairs())}


class ScriptedProvider(Provider):
    """Answers from a caller-supplied script. Never contacts a network service."""

    name = "scripted-test-provider"
    supports_tools = False

    def __init__(self, responder, *, delay: float = 0.0, model: str = "scripted-1",
                 probe: ConcurrencyProbe | None = None, supports_tools: bool = False):
        """``responder`` is either a mapping of agent name to reply, or a callable.

        A callable receives the :class:`ProviderRequest` and returns the reply text; raising
        from it is how a test simulates a provider failure.
        """
        self.responder = responder
        self.delay = float(delay)
        self.model = model
        self.probe = probe
        self.supports_tools = supports_tools
        self.calls: list[dict] = []
        self._lock = threading.Lock()

    def complete(self, request: ProviderRequest) -> ProviderResult:
        started_wall = time.monotonic()
        probe_started = self.probe.enter() if self.probe else started_wall
        try:
            if self.delay > 0:
                time.sleep(self.delay)
            if callable(self.responder):
                try:
                    text = self.responder(request)
                except ProviderError:
                    raise
                except Exception as exc:
                    # The contract is that a backend failure reaches the caller as a
                    # ProviderError, whichever backend it was: see ClaudeCLIProvider.
                    raise ProviderError(
                        f"Scripted backend failed: {type(exc).__name__}: {exc}") from exc
            elif isinstance(self.responder, dict):
                if request.agent not in self.responder:
                    raise ProviderError(
                        f"ScriptedProvider has no reply for agent {request.agent!r}")
                text = self.responder[request.agent]
                if callable(text):
                    text = text(request)
            else:
                raise ProviderError("responder must be a mapping or a callable")
            if not isinstance(text, str):
                raise ProviderError("ScriptedProvider replies must be strings")
            with self._lock:
                self.calls.append({"agent": request.agent, "model": request.model,
                                   "prompt_length": len(request.prompt)})
            return ProviderResult(
                text=text, provider=self.name, model=request.model or self.model,
                input_tokens=len(request.prompt) // 4, output_tokens=len(text) // 4,
                cost_usd=0.0, elapsed_seconds=round(time.monotonic() - started_wall, 3),
                raw={"scripted": True},
            )
        finally:
            if self.probe:
                self.probe.exit(request.agent, probe_started)
