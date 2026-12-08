"""The Claude Code CLI provider: the framework's initial, working reasoning backend.

This is the exact subprocess invocation the dispatcher and planner used inline, moved behind
the :class:`~core.providers.base.Provider` interface so the rest of the framework no longer
names a vendor. Behaviour is unchanged: ``-p`` (non-interactive), an explicit ``--agent``,
``--output-format json``, ``--max-turns``, and ``--tools`` restricted to what the caller
authorised — empty for passive tasks.

Nothing here decides policy. The caller has already determined whether the task may use tools
at all; this provider only passes that decision to the CLI.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time

from core.providers.base import (
    Provider,
    ProviderError,
    ProviderRequest,
    ProviderResult,
    ProviderTimeout,
    ProviderUnavailable,
)
from core.runtime import CHILD_TEXT_ENCODING, resolve_executable


def _failure_message(proc, envelope) -> str:
    """The most informative description of a CLI failure available, wherever it was written."""
    parts = [f"Claude Code failed (exit {proc.returncode})"]
    if isinstance(envelope, dict):
        status = envelope.get("api_error_status")
        if status:
            parts.append(f"HTTP {status}")
        detail = envelope.get("result") or envelope.get("error") or envelope.get("subtype")
        if detail:
            parts.append(str(detail)[:500])
    stderr = (proc.stderr or "").strip()
    if stderr:
        parts.append(stderr[-1000:])
    elif not isinstance(envelope, dict):
        stdout = (proc.stdout or "").strip()
        if stdout:
            parts.append("stdout: " + stdout[-500:])
    return ": ".join(parts)


def strip_code_fence(text: str) -> str:
    """Remove a ```json fence a model wrapped its JSON in."""
    return re.sub(r"^\s*```(?:json)?\s*|\s*```\s*$", "", text.strip(), flags=re.I)


class ClaudeCLIProvider(Provider):
    name = "claude-code-cli"
    supports_tools = True

    def __init__(self, binary: str = "claude", *, project_root=None,
                 default_model: str | None = None):
        self.binary = binary
        self.project_root = project_root
        self.default_model = default_model

    def available(self) -> bool:
        return resolve_executable(self.binary) is not None

    def complete(self, request: ProviderRequest) -> ProviderResult:
        resolved = resolve_executable(self.binary)
        if not resolved:
            raise ProviderUnavailable("Claude Code CLI not found")
        model = request.model or self.default_model
        if not model:
            raise ProviderError("A model must be selected for the Claude Code CLI provider")
        command = [
            resolved, "-p", "--agent", request.agent, "--model", model,
            "--output-format", "json", "--max-turns", str(max(1, int(request.max_turns))),
            "--tools", ",".join(request.allowed_tools),
        ]
        started = time.monotonic()
        try:
            proc = subprocess.run(
                command, input=request.prompt, capture_output=True, text=True,
                **CHILD_TEXT_ENCODING, timeout=request.timeout_seconds, check=False,
                cwd=request.working_directory or self.project_root,
                env=dict(os.environ, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1"),
            )
        except subprocess.TimeoutExpired as exc:
            raise ProviderTimeout(
                f"Claude Code CLI exceeded {request.timeout_seconds:g}s") from exc
        elapsed = round(time.monotonic() - started, 3)

        # Parse before judging. The CLI writes its *error* envelope to stdout and may still
        # exit non-zero, so reading only the exit code and stderr threw away the entire
        # diagnostic: an expired OAuth token surfaced as "Claude Code failed:" with nothing
        # after the colon. And the converse happens too — some failures come back inside a
        # zero-exit envelope as {"is_error": true, "api_error_status": 401, ...}, which, taken
        # at face value, handed the planner an error message as if it were the model's answer.
        envelope = None
        if (proc.stdout or "").strip():
            try:
                envelope = json.loads(proc.stdout.strip())
            except json.JSONDecodeError:
                envelope = None

        failed = proc.returncode != 0 or (
            isinstance(envelope, dict) and envelope.get("is_error"))
        if failed:
            raise ProviderError(_failure_message(proc, envelope))

        if envelope is None:
            raise ProviderError("Claude CLI did not return its JSON output envelope")
        if not isinstance(envelope, dict) or "result" not in envelope:
            raise ProviderError("Claude CLI output envelope has no result")
        result = envelope["result"]
        text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False)
        usage = envelope.get("usage") or {}
        input_tokens = usage.get("input_tokens")
        output_tokens = usage.get("output_tokens")
        cost = envelope.get("total_cost_usd")
        return ProviderResult(
            text=text, provider=self.name, model=model,
            input_tokens=input_tokens if isinstance(input_tokens, int) else None,
            output_tokens=output_tokens if isinstance(output_tokens, int) else None,
            cost_usd=cost if isinstance(cost, (int, float)) else None,
            elapsed_seconds=elapsed, raw=envelope,
        )
