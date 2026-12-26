"""Coverage vocabulary: dimensions, subjects, states and what counts as covered.

Two rules are encoded here and nowhere else, because every consumer must agree on them:

**A conclusion needs an execution.** ``SUPPORTED``, ``REFUTED`` and ``TESTED`` may only be set
on a cell whose test actually reached the target. ``PLANNED`` is intent, ``BLOCKED`` and
``NEEDS_OPERATOR`` are refusals, ``INCONCLUSIVE`` is an honest non-answer -- all four stay on
the gap register. The database enforces the same rule (migration 020).

**State moves by rank, not by assertion.** A cell that reached a conclusion is not pushed back
to ``NOT_TESTED`` because a later pass re-declared the surface. :func:`advances` says whether a
transition is a real advance; a caller that wants to move backwards has to say so explicitly,
and that is recorded as its own event.
"""
from __future__ import annotations

from core.pipeline.strategies import STRATEGIES


class CoverageError(ValueError):
    pass


# -- dimensions and subjects --------------------------------------------------------------

ATTACK_SURFACE = "attack_surface"
IDENTITY = "identity"
VULNERABILITY_CLASS = "vulnerability_class"
BUSINESS_LOGIC = "business_logic"

#: dimension -> the subject types it may carry. Taken from the directive's four coverage
#: dimensions; a subject type belongs to exactly one dimension so a cell cannot be filed twice.
DIMENSIONS: dict[str, tuple] = {
    ATTACK_SURFACE: ("host", "service", "origin", "route", "endpoint", "method", "parameter",
                     "input_location", "technology", "form", "api_operation"),
    IDENTITY: ("identity", "role", "privilege_level", "auth_state", "tenant",
               "object_ownership", "function_access"),
    VULNERABILITY_CLASS: ("endpoint", "parameter", "api_operation", "function_access",
                          "object_ownership", "workflow"),
    BUSINESS_LOGIC: ("business_function", "workflow", "trust_boundary",
                     "high_value_operation", "state_transition"),
}

SUBJECT_TYPES = frozenset(subject for subjects in DIMENSIONS.values() for subject in subjects)

#: Input locations a parameter can live in. The pipeline probes ``query`` and -- since
#: CAPABILITY_AUDIT.md §5 #9 was partly closed -- operator-approved ``form_body`` and ``json_body``
#: (``core.request_shape``). ``path``, ``header``, ``cookie`` and ``multipart`` are still tracked
#: but not probed, so they are visible as gaps rather than silently absent from the coverage picture.
INPUT_LOCATIONS = ("query", "path", "header", "cookie", "form_body", "json_body", "multipart")

#: Planner hypothesis category -> the oracle's vulnerability class, read straight from the
#: existing strategy table so the two vocabularies cannot drift. ``core.pipeline.strategies`` is
#: the single place that decides which classes have an executor and an oracle.
CATEGORY_CLASSES = {name: strategy.vulnerability_class for name, strategy in STRATEGIES.items()}

#: Classes an automated executor and a deterministic oracle exist for. Derived, never listed:
#: hardcoding it would let coverage claim a class is testable after the strategy was withdrawn.
AUTOMATED_CLASSES = tuple(sorted({strategy.vulnerability_class
                                  for strategy in STRATEGIES.values() if strategy.automated}))

#: Classes the directive names that have no executor or oracle here. A cell for one of these can
#: only ever be NOT_TESTED or NEEDS_OPERATOR; listing them is how the gap becomes visible to an
#: operator, and is not a claim that the framework can test them.
MANUAL_CLASSES = tuple(sorted(
    {"authentication", "session_management", "oauth2", "oidc", "jwt",
     "multi_tenant_isolation", "horizontal_privilege_escalation",
     "vertical_privilege_escalation", "mfa_workflow", "xxe", "nosql_injection",
     "file_upload", "mass_assignment", "security_header"} - set(AUTOMATED_CLASSES)))

VULNERABILITY_CLASSES = AUTOMATED_CLASSES + MANUAL_CLASSES


def class_for_category(category) -> str | None:
    """The oracle class a planner category is judged by, or None for an unknown category."""
    return CATEGORY_CLASSES.get(str(category)) if category else None


def is_automated(vulnerability_class: str) -> bool:
    return vulnerability_class in AUTOMATED_CLASSES

# -- states -------------------------------------------------------------------------------

NOT_TESTED = "NOT_TESTED"
PLANNED = "PLANNED"
RUNNING = "RUNNING"
TESTED = "TESTED"
SUPPORTED = "SUPPORTED"
REFUTED = "REFUTED"
INCONCLUSIVE = "INCONCLUSIVE"
BLOCKED = "BLOCKED"
NEEDS_OPERATOR = "NEEDS_OPERATOR"

STATES = (NOT_TESTED, PLANNED, RUNNING, TESTED, SUPPORTED, REFUTED, INCONCLUSIVE, BLOCKED,
          NEEDS_OPERATOR)

#: States that may only be reached by a test that really ran.
STATES_REQUIRING_EXECUTION = frozenset({TESTED, SUPPORTED, REFUTED})

#: States that settle the question. Everything else is a gap, including INCONCLUSIVE: an
#: inconclusive test consumed effort and answered nothing, which is exactly a gap.
CONCLUSIVE_STATES = frozenset({SUPPORTED, REFUTED})

#: States that are gaps for planning purposes, in the order they should be offered.
GAP_STATES = (NOT_TESTED, INCONCLUSIVE, BLOCKED, NEEDS_OPERATOR, PLANNED)

#: States an operator must resolve before the cell can progress at all.
OPERATOR_STATES = frozenset({BLOCKED, NEEDS_OPERATOR})

#: Monotonic rank. A higher rank is a later point in a cell's life; `advances` compares these.
_RANK = {NOT_TESTED: 0, PLANNED: 1, BLOCKED: 2, NEEDS_OPERATOR: 2, RUNNING: 3,
         INCONCLUSIVE: 4, TESTED: 5, REFUTED: 6, SUPPORTED: 6}


def validate_dimension(dimension: str) -> str:
    if dimension not in DIMENSIONS:
        raise CoverageError("Unknown coverage dimension: " + str(dimension))
    return dimension


def validate_subject(dimension: str, subject_type: str) -> str:
    validate_dimension(dimension)
    if subject_type not in DIMENSIONS[dimension]:
        raise CoverageError(f"Subject type {subject_type!r} does not belong to dimension "
                            f"{dimension!r} (expected one of: "
                            + ", ".join(DIMENSIONS[dimension]) + ")")
    return subject_type


def validate_state(state: str) -> str:
    if state not in STATES:
        raise CoverageError("Unknown coverage state: " + str(state))
    return state


def rank(state: str) -> int:
    return _RANK[validate_state(state)]


def advances(current: str, proposed: str) -> bool:
    """Is moving from ``current`` to ``proposed`` a real advance in this cell's life?

    Re-running a test that was INCONCLUSIVE is an advance (back to RUNNING is handled by the
    caller asking explicitly). Re-declaring the surface after a conclusion is not.
    """
    return rank(proposed) > rank(current)


def requires_execution(state: str) -> bool:
    return validate_state(state) in STATES_REQUIRING_EXECUTION


def is_gap(state: str, executed: bool) -> bool:
    """A cell is a gap unless a test ran and reached a conclusion."""
    return not (bool(executed) and validate_state(state) in CONCLUSIVE_STATES)


def disposition_to_state(disposition: str) -> str:
    """Map a validation/oracle disposition onto a coverage state.

    The three dispositions the validation engine produces are the three outcomes coverage
    cares about. Anything else is treated as inconclusive rather than guessed at.
    """
    return {"SUPPORTED": SUPPORTED, "REFUTED": REFUTED,
            "INCONCLUSIVE": INCONCLUSIVE}.get(str(disposition).upper(), INCONCLUSIVE)
