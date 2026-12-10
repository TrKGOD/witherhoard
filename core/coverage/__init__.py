"""Granular testing coverage: what was actually tested, at the grain tests are chosen.

Coverage used to be four views that could not answer the same question --
``core/subsystem_coverage.py`` (operator inventory folded over audit events),
``AdaptivePlanner.coverage()`` (hypotheses per test class), ``GraphQuery.low_coverage_endpoints()``
(TARGETS edges) and ``ReportContext.investigation()`` (a third derivation). None of them could
say *which parameters of this endpoint were examined for SQL injection, as which identity, and
which of those attempts actually reached the target*.

A coverage item is one testable cell: ``(dimension, subject, vulnerability class, identity)``.
Two distinctions are load-bearing, and both are enforced in the database as well as here
(migration 020):

* **A conclusion needs an execution.** ``executed`` is 1 only when a test really reached the
  target. A planned test, a test refused by policy and a class with no automated executor are
  all gaps, and stay visible as gaps.
* **State is the outcome of testing, not of intent.** ``SUPPORTED``/``REFUTED`` are conclusions;
  ``INCONCLUSIVE``, ``BLOCKED`` and ``NEEDS_OPERATOR`` are honest non-conclusions that remain on
  the gap register.

This layer proposes; it never decides. Gap-driven proposals go through the existing
``candidate_from_proposal`` constructor, the existing deterministic ``PolicyValidator`` and the
existing scoring, so coverage cannot widen scope, choose an identity or authorize a test.

See ``docs/COVERAGE_INTELLIGENCE.md``.
"""
from core.coverage.intelligence import CoverageIntelligence
from core.coverage.model import (AUTOMATED_CLASSES, CONCLUSIVE_STATES, DIMENSIONS,
                                 MANUAL_CLASSES, STATES, VULNERABILITY_CLASSES, CoverageError,
                                 class_for_category, is_automated, is_gap)
from core.coverage.store import CoverageLedger

__all__ = ["CoverageLedger", "CoverageIntelligence", "CoverageError", "DIMENSIONS", "STATES",
           "AUTOMATED_CLASSES", "MANUAL_CLASSES", "VULNERABILITY_CLASSES", "CONCLUSIVE_STATES",
           "class_for_category", "is_automated", "is_gap"]
