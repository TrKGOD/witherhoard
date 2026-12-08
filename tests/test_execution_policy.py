import unittest

from core.execution_policy import (
    DEFAULT_AGENT_CONCURRENCY,
    DEFAULT_TARGET_CONCURRENCY,
    MAX_AGENT_CONCURRENCY,
    MAX_REQUESTS_PER_SECOND,
    MAX_TARGET_CONCURRENCY,
    ExecutionLimitError,
    load_limits,
    validate_execution_limits,
)


class ExecutionPolicyTests(unittest.TestCase):
    def test_safe_defaults_are_preserved(self):
        self.assertEqual(validate_execution_limits({}), (1, 1.0))

    def test_defaults_are_conservative(self):
        limits = load_limits({})
        self.assertEqual(limits.target_concurrency, DEFAULT_TARGET_CONCURRENCY)
        self.assertEqual(limits.requests_per_second, 1.0)
        self.assertEqual(limits.agent_concurrency, DEFAULT_AGENT_CONCURRENCY)

    def test_cumulative_request_quota_is_absent_by_default(self):
        # CLAUDE.md: there is no cumulative per-engagement HTTP request quota. The planner
        # used to invent a default of 20 and refuse to plan once it was spent.
        limits = load_limits({"max_concurrency": 1, "requests_per_second": 4.5})
        self.assertIsNone(limits.max_requests_per_engagement)
        self.assertFalse(limits.has_request_quota)
        self.assertEqual(validate_execution_limits(
            {"max_concurrency": 1, "requests_per_second": 4.5}), (1, 4.5))

    def test_explicitly_configured_quota_is_honoured_exactly(self):
        limits = load_limits({"max_requests_per_engagement": 7})
        self.assertEqual(limits.max_requests_per_engagement, 7)
        self.assertTrue(limits.has_request_quota)

    def test_hard_rate_limit_ceiling_is_enforced(self):
        with self.assertRaisesRegex(ValueError, "requests_per_second"):
            validate_execution_limits({"requests_per_second": MAX_REQUESTS_PER_SECOND + 0.01})

    def test_non_finite_and_boolean_values_are_rejected(self):
        for value in (True, False, float("nan"), float("inf"), -float("inf")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate_execution_limits({"requests_per_second": value})
        with self.assertRaisesRegex(ValueError, "requests_per_second"):
            validate_execution_limits({"requests_per_second": 10 ** 1000})

    def test_target_concurrency_is_configurable_but_bounded(self):
        # Concurrency is now an explicit operator setting rather than a hard-coded 1, but it
        # still cannot exceed the framework ceiling and still defaults to 1.
        self.assertEqual(load_limits({"target_concurrency": 2}).target_concurrency, 2)
        self.assertEqual(load_limits({"max_concurrency": 3}).target_concurrency, 3)
        with self.assertRaisesRegex(ValueError, "target_concurrency"):
            load_limits({"target_concurrency": MAX_TARGET_CONCURRENCY + 1})
        with self.assertRaisesRegex(ValueError, "target_concurrency"):
            load_limits({"target_concurrency": 0})

    def test_agent_concurrency_is_separate_from_target_concurrency(self):
        # Parallel specialists are a scheduling property; traffic against the target stays
        # bounded by requests_per_second and target_concurrency.
        limits = load_limits({"agent_concurrency": 6, "target_concurrency": 1})
        self.assertEqual(limits.agent_concurrency, 6)
        self.assertEqual(limits.target_concurrency, 1)
        with self.assertRaisesRegex(ValueError, "agent_concurrency"):
            load_limits({"agent_concurrency": MAX_AGENT_CONCURRENCY + 1})

    def test_malformed_limit_types_are_rejected(self):
        for rules in ({"target_concurrency": True}, {"target_concurrency": "2"},
                      {"agent_concurrency": 1.5}, {"max_requests_per_engagement": -1},
                      {"max_requests_per_engagement": "20"}):
            with self.subTest(rules=rules):
                with self.assertRaises(ExecutionLimitError):
                    load_limits(rules)

    def test_rules_must_be_a_mapping(self):
        with self.assertRaises(ExecutionLimitError):
            load_limits(["requests_per_second"])


if __name__ == "__main__":
    unittest.main()
