"""Regression testing: retesting a finding after remediation, with the history kept.

Built on the existing retest path, not beside it: :class:`RegressionTester` wraps
``FindingValidator.retest_finding``, which still performs the validation and drives the one
finding state machine in ``core/validation.py``. There is no second lifecycle here.

The five outcomes:

``FIX_VERIFIED``
    Fresh, vault-verified evidence was refuted by the same oracle that supported the finding.
``STILL_PRESENT``
    The finding was never fixed.
``REGRESSION_DETECTED``
    A fix that *was* verified has broken again. Telling this apart from STILL_PRESENT is the
    reason the history exists -- it needs the earlier FIX_VERIFIED to still be on record.
``INCONCLUSIVE``
    A retest ran and answered nothing. For a finding that was already resolved, the verified
    fix stands: an inconclusive result is not evidence that it failed.
``BLOCKED``
    No retest ran. The asset left the engagement's scope, the reproduction package no longer
    verifies, a state-changing request lacks operator approval, or the previous retest's
    execution is unresolved and may already have been sent. The finding is untouched.

``regression_tests`` (migration 021) is append-only, and a row references the reproduction
package version and validation record that were current at the time instead of copying them.
The original proof is never overwritten.

:class:`RetestStage` is the caller: it decides which findings are due, collects the fresh evidence
through the ordinary brokered probe path and hands it to the tester. Without it the engine judged
a retest correctly and never noticed a fix, because nothing in the engagement flow asked -- the
gap the lab engagement exposed.

See ``docs/REGRESSION_TESTING.md``.
"""
from core.regression.engine import (BLOCK_REASONS, PRESENT_OUTCOMES, RegressionError,
                                    RegressionTester)
from core.regression.stage import (AUTOMATIC_STATUS, DEFAULT_LIMIT, RETEST_VALIDATOR, RetestStage)
from core.validation_engine.lifecycle import (FIX_VERIFIED, REGRESSION_DETECTED, RETEST_BLOCKED,
                                              RETEST_INCONCLUSIVE, RETEST_OUTCOMES,
                                              RETESTABLE_STATUSES, STILL_PRESENT)

__all__ = ["RegressionTester", "RegressionError", "BLOCK_REASONS", "PRESENT_OUTCOMES",
           "RetestStage", "RETEST_VALIDATOR", "AUTOMATIC_STATUS", "DEFAULT_LIMIT",
           "RETEST_OUTCOMES", "RETESTABLE_STATUSES", "FIX_VERIFIED", "STILL_PRESENT",
           "REGRESSION_DETECTED", "RETEST_INCONCLUSIVE", "RETEST_BLOCKED"]
