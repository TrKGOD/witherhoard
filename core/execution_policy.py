"""Single source of truth for every active-execution limit in the framework.

Three *different* limits were previously spread across modules that disagreed with each
other and with the operating contract. They are now defined once, here, and every caller —
manual broker runs, the planner, the orchestrator, the scheduler and the agent workers —
reads them from :func:`load_limits`:

``requests_per_second``
    Engagement-wide HTTP throughput against the target. Hard ceiling
    :data:`MAX_REQUESTS_PER_SECOND`. Enforced by the broker's rate-limit slot, which is a
    database lease, so it holds across threads *and* processes.

``target_concurrency``
    How many broker requests may be in flight against one engagement at a time. Default 1.
    Raising it is an explicit operator decision bounded by :data:`MAX_TARGET_CONCURRENCY`;
    the broker's slot lease enforces it no matter how many agents ask at once.

``agent_concurrency``
    How many *specialists* may reason at the same time. This is deliberately independent of
    the two limits above: parallel agents are a scheduling property, while traffic against
    the target stays bounded by ``requests_per_second`` and ``target_concurrency``. Bounded
    by :data:`MAX_AGENT_CONCURRENCY`.

``max_requests_per_engagement``
    An **optional** cumulative quota. The operating contract (``CLAUDE.md``) states there is
    no cumulative per-engagement quota, so the default is ``None`` — unlimited. It previously
    defaulted to 20 inside the planner only, which blocked planning once manual
    reconnaissance had spent it. When an operator *does* set an integer the quota is real and
    is spent atomically through :mod:`core.budget`, by manual and orchestrated execution
    alike; it is never re-derived by counting rows at a check site.

Nothing here relaxes a control: throughput, scope, method, window, approval, response-size
and evidence controls are unchanged. The quota simply stopped being a planning precondition
that contradicted the contract, and became a configurable, atomically-spent budget.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, asdict

MAX_REQUESTS_PER_SECOND = 5.0
MAX_TARGET_CONCURRENCY = 4
MAX_AGENT_CONCURRENCY = 12
DEFAULT_TARGET_CONCURRENCY = 1
DEFAULT_AGENT_CONCURRENCY = 4

# Back-compatible alias: code and tests written against the previous single-slot broker.
MAX_CONCURRENCY = MAX_TARGET_CONCURRENCY


class ExecutionLimitError(ValueError):
    """Raised when operator-configured execution limits are missing or out of range."""


@dataclass(frozen=True)
class ExecutionLimits:
    """Validated, immutable view of one engagement's execution limits."""

    requests_per_second: float
    target_concurrency: int
    agent_concurrency: int
    max_requests_per_engagement: int | None

    @property
    def has_request_quota(self) -> bool:
        return self.max_requests_per_engagement is not None

    def as_dict(self) -> dict:
        return asdict(self)


def _positive_int(value, field, *, minimum, maximum, default):
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ExecutionLimitError(f"{field} must be an integer between {minimum} and {maximum}")
    if not minimum <= value <= maximum:
        raise ExecutionLimitError(f"{field} must be between {minimum} and {maximum}")
    return value


def load_limits(rules) -> ExecutionLimits:
    """Validate ``rules_of_engagement`` and return the limits every subsystem must honour."""
    if rules is None:
        rules = {}
    if not isinstance(rules, dict):
        raise ExecutionLimitError("rules_of_engagement must be an object")

    rps = rules.get("requests_per_second", 1)
    # Range first: an int too large for a float (10**1000) compares fine but overflows
    # math.isfinite, so the cheap comparison has to short-circuit before the float check.
    if isinstance(rps, bool) or not isinstance(rps, (int, float)) \
            or not 0 < rps <= MAX_REQUESTS_PER_SECOND or not math.isfinite(rps):
        raise ExecutionLimitError(
            f"requests_per_second must be greater than 0 and at most {MAX_REQUESTS_PER_SECOND:g}")

    # ``max_concurrency`` is the historical name for target concurrency; keep accepting it.
    target_raw = rules.get("target_concurrency", rules.get("max_concurrency"))
    target = _positive_int(target_raw, "target_concurrency", minimum=1,
                           maximum=MAX_TARGET_CONCURRENCY, default=DEFAULT_TARGET_CONCURRENCY)

    agents = _positive_int(rules.get("agent_concurrency"), "agent_concurrency", minimum=1,
                           maximum=MAX_AGENT_CONCURRENCY, default=DEFAULT_AGENT_CONCURRENCY)

    quota = rules.get("max_requests_per_engagement")
    if quota is not None:
        # An explicit quota is honoured exactly as configured; there is no implicit default.
        quota = _positive_int(quota, "max_requests_per_engagement", minimum=1,
                              maximum=100000, default=None)

    return ExecutionLimits(requests_per_second=float(rps), target_concurrency=target,
                           agent_concurrency=agents, max_requests_per_engagement=quota)


def validate_execution_limits(rules):
    """Back-compatible entry point: returns ``(target_concurrency, requests_per_second)``."""
    limits = load_limits(rules)
    return limits.target_concurrency, limits.requests_per_second
