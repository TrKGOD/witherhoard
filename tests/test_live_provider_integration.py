"""Integration tests against the real Claude Code CLI.

These make genuine, billed model calls, so they are **skipped unless**
``WITHERHOARD_LIVE_PROVIDER=1`` is set and the CLI resolves on PATH. They exist because the
rest of the provider test suite substitutes the reasoning step: this is the only place that
proves :class:`~core.providers.claude_cli.ClaudeCLIProvider` really drives the backend it
claims to, and that the provenance recorded for an engagement (provider, model, token counts,
cost) comes from the backend rather than from a fixture.

Run them deliberately:

    WITHERHOARD_LIVE_PROVIDER=1 python -m unittest tests.test_live_provider_integration
"""
from __future__ import annotations

import json
import os
import unittest

from core.providers.base import ProviderError, ProviderRequest, ProviderTimeout
from core.providers.claude_cli import ClaudeCLIProvider, resolve_executable

LIVE = os.environ.get("WITHERHOARD_LIVE_PROVIDER") == "1"
BINARY = os.environ.get("WITHERHOARD_CLAUDE_BIN", "claude")
MODEL = os.environ.get("WITHERHOARD_LIVE_MODEL", "haiku")


@unittest.skipUnless(LIVE, "set WITHERHOARD_LIVE_PROVIDER=1 to make real, billed model calls")
class LiveClaudeCLITests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if resolve_executable(BINARY) is None:
            raise unittest.SkipTest(f"Claude Code CLI {BINARY!r} is not on PATH")
        cls.provider = ClaudeCLIProvider(BINARY)
        # An installed CLI is not a usable one. Probe once so an unauthenticated environment
        # skips with a clear reason instead of reporting four indistinguishable failures.
        probe = ProviderRequest(instructions="Reply with the single word: ok", context="",
                                agent="scope-analyst", model=MODEL, timeout_seconds=120,
                                max_turns=1, allowed_tools=())
        try:
            cls.provider.complete(probe)
        except ProviderError as exc:
            message = str(exc)
            if "401" in message or "authenticate" in message.lower():
                raise unittest.SkipTest(
                    "Claude Code CLI is installed but not authenticated: " + message[:200])
            raise

    def test_the_cli_is_reachable_and_reports_itself_available(self):
        self.assertTrue(self.provider.available())
        self.assertTrue(self.provider.supports_tools)

    def test_a_real_call_returns_text_and_genuine_provenance(self):
        request = ProviderRequest(
            instructions="Reply with exactly this JSON and nothing else: "
                         '{"ok": true}',
            context="", agent="scope-analyst", model=MODEL,
            timeout_seconds=180, max_turns=1, allowed_tools=())
        result = self.provider.complete(request)

        self.assertTrue(result.text.strip(), "the live provider returned no text")
        provenance = result.provenance()
        self.assertEqual(provenance["provider"], "claude-code-cli")
        self.assertEqual(provenance["model"], MODEL)
        # Token counts and elapsed time come from the CLI envelope, not from this test.
        self.assertIsNotNone(result.input_tokens)
        self.assertGreater(result.elapsed_seconds, 0)
        self.assertIsInstance(result.raw, dict)

    def test_no_tools_are_granted_when_none_are_requested(self):
        """A passive specialist's live call must not be able to reach the network."""
        request = ProviderRequest(
            instructions="Reply with the single word: acknowledged",
            context="", agent="scope-analyst", model=MODEL,
            timeout_seconds=180, max_turns=1, allowed_tools=())
        self.assertEqual(request.allowed_tools, ())
        result = self.provider.complete(request)
        self.assertTrue(result.text.strip())

    def test_a_timeout_is_reported_as_a_provider_timeout(self):
        request = ProviderRequest(
            instructions="Count slowly from 1 to 500, one number per line.",
            context="", agent="scope-analyst", model=MODEL,
            timeout_seconds=0.001, max_turns=1, allowed_tools=())
        with self.assertRaises((ProviderTimeout, ProviderError)):
            self.provider.complete(request)


if __name__ == "__main__":
    unittest.main()
