"""Render the files of a reproduction package.

Everything here is a pure function from recorded evidence to text. Nothing in this module
opens a socket, and nothing it writes can run by itself:

* **Placeholders, never credentials.** The broker already stores request artifacts with
  sensitive header values replaced (``core.active_executor._safe_headers``). Those are turned
  into named environment-variable placeholders, and any value that still looks like a secret
  goes through :mod:`core.redaction` before it reaches a file. A rendered package therefore
  carries the *shape* of the authentication it needs and none of the material.
* **Read-only by default.** A request whose method is not GET/HEAD/OPTIONS is rendered with
  its send step commented out and an explicit refusal in its place, because a state-changing
  reproduction needs the operator approval the broker demands and a generated file cannot
  carry that approval.
* **No automatic execution.** Every executable artifact refuses to run until it is invoked
  with ``--confirm-authorized``, and prints what it is about to do first. Being generated is
  not being authorized.
"""
from __future__ import annotations

import json
import shlex
from urllib.parse import urlsplit

from core.redaction import REDACTED, is_sensitive_name, redact
from core.reproduction.requirements import BASH, CURL, HTTP_RAW, PYTHON

SAFE_METHODS = ("GET", "HEAD", "OPTIONS")

#: Header names whose value is supplied from the environment at run time rather than written
#: into the package. The name is kept so the request's shape stays reproducible.
_PLACEHOLDER_ENV = {
    "authorization": "WITHERHOARD_AUTHORIZATION",
    "cookie": "WITHERHOARD_COOKIE",
    "x-api-key": "WITHERHOARD_API_KEY",
}
_DEFAULT_ENV = "WITHERHOARD_CREDENTIAL"

AUTHORIZATION_BANNER = (
    "Authorized penetration-testing artifact. Run this only against the asset named in the\n"
    "engagement's written authorization, inside its agreed test window, and only while that\n"
    "authorization is current. This file proves nothing on its own: it was generated from\n"
    "recorded evidence and has not been executed."
)


def env_placeholder(header_name: str) -> str:
    return _PLACEHOLDER_ENV.get(str(header_name).lower(), _DEFAULT_ENV)


def sanitize_headers(headers: dict) -> tuple[dict, dict]:
    """Split headers into literal ones and ones supplied from the environment.

    Returns ``(literal, placeholders)`` where ``placeholders`` maps header name to the
    environment-variable name the package reads it from. A header the broker already redacted,
    and any header whose *name* marks it as credential-bearing, becomes a placeholder.
    """
    literal, placeholders = {}, {}
    for name, value in sorted((headers or {}).items()):
        text = value if isinstance(value, str) else json.dumps(value)
        if is_sensitive_name(name) or REDACTED in text:
            placeholders[name] = env_placeholder(name)
        else:
            literal[name] = redact(text)
    return literal, placeholders


def render_raw_request(request: dict) -> str:
    """A raw HTTP/1.1 request suitable for Burp Repeater, with placeholders for secrets."""
    method = str(request.get("method", "GET")).upper()
    url = str(request.get("url", ""))
    parsed = urlsplit(url)
    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query
    literal, placeholders = sanitize_headers(request.get("headers") or {})
    lines = [f"{method} {target} HTTP/1.1", f"Host: {parsed.netloc}"]
    for name, value in literal.items():
        if name.lower() == "host":
            continue
        lines.append(f"{name}: {value}")
    for name, variable in placeholders.items():
        lines.append(f"{name}: <<{variable}>>")
    body = request.get("body")
    text = ["# Replace every <<NAME>> with the value of that environment variable before sending.",
            "# Generated from recorded evidence; never executed by the generator.", ""]
    text.extend(lines)
    text.append("")
    if isinstance(body, str) and body:
        text.append(redact(body))
    return "\n".join(text) + "\n"


def render_curl(request: dict, *, read_only: bool) -> str:
    """A curl reproduction. A state-changing request is rendered refused, not armed."""
    method = str(request.get("method", "GET")).upper()
    url = str(request.get("url", ""))
    literal, placeholders = sanitize_headers(request.get("headers") or {})
    parts = ["curl", "--silent", "--show-error", "--include", "--max-time", "15",
             "--request", method]
    for name, value in literal.items():
        parts += ["--header", f"{name}: {value}"]
    for name, variable in placeholders.items():
        parts += ["--header", f"{name}: ${{{variable}:?set {variable} before running}}"]
    body = request.get("body")
    if isinstance(body, str) and body and method not in SAFE_METHODS:
        parts += ["--data-binary", redact(body)]
    parts.append(url)
    command = " ".join(shlex.quote(part) for part in parts)
    lines = [
        "#!/usr/bin/env bash",
        "# " + AUTHORIZATION_BANNER.replace("\n", "\n# "),
        "set -euo pipefail",
        "",
        'if [ "${1:-}" != "--confirm-authorized" ]; then',
        '  echo "Refusing to send: re-run with --confirm-authorized once you have confirmed" >&2',
        '  echo "written authorization, exact scope and an open test window." >&2',
        '  echo "" >&2',
        '  echo "The request this would send:" >&2',
        f'  echo {shlex.quote(command)} >&2',
        "  exit 2",
        "fi",
        "",
    ]
    if read_only:
        lines += [command]
    else:
        lines += [
            'echo "This reproduction sends a state-changing request." >&2',
            'echo "Send it only through the framework broker, which requires per-request" >&2',
            'echo "operator approval (rules: state-changing-http +" >&2',
            'echo "human_approval_required_for_state_changes). The command is printed, not run." >&2',
            f"echo {shlex.quote(command)}",
            "exit 3",
        ]
    return "\n".join(lines) + "\n"


def _python_request_literal(request: dict, label: str) -> str:
    method = str(request.get("method", "GET")).upper()
    literal, placeholders = sanitize_headers(request.get("headers") or {})
    return json.dumps({
        "label": label,
        "method": method,
        "url": str(request.get("url", "")),
        "headers": literal,
        "header_env": placeholders,
    }, indent=4, sort_keys=True)


def render_python(requests: list, *, vulnerability_class: str, comparison: str,
                  read_only: bool) -> str:
    """A Python reproduction for a comparison-shaped class (paired identities, boolean triple).

    The comparison is the point: the script performs each recorded request and reports the
    differences a human must judge. It deliberately does *not* decide whether the result
    confirms the finding -- that is the validation engine's job, on evidence, and a script
    that printed a verdict would be exactly the "generated PoC as proof" failure.
    """
    literals = ",\n    ".join(_python_request_literal(request, request.get("label") or f"request-{index + 1}")
                              for index, request in enumerate(requests))
    guard = "" if read_only else '''
    if any(step["method"] not in SAFE_METHODS for step in REQUESTS):
        sys.exit("This reproduction contains a state-changing request. Send it only through "
                 "the framework broker, which requires per-request operator approval.")
'''
    return f'''#!/usr/bin/env python3
"""Reproduction for a {vulnerability_class} finding.

{AUTHORIZATION_BANNER}

What this script does: it performs the recorded requests and prints what differs between
them. It does not decide whether the difference confirms the finding. Independent validation
of the collected evidence is what confirms anything; a script's output is not a verdict.

Comparison this class depends on:
{comparison}
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import urllib.error
import urllib.request

SAFE_METHODS = {{"GET", "HEAD", "OPTIONS"}}
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 65536
OUTPUT_NOTE = "This output is an observation, not a validated finding. Compare it against the evidence referenced in manifest.json."

REQUESTS = [
    {literals},
]


def resolve_headers(step):
    """Literal headers plus any supplied from the environment. No secret is stored here."""
    headers = dict(step["headers"])
    for name, variable in sorted(step["header_env"].items()):
        value = os.environ.get(variable)
        if not value:
            sys.exit("Set " + variable + " to the value for the '" + name + "' header "
                     "of step '" + step["label"] + "' before running.")
        headers[name] = value
    return headers


def send(step):
    request = urllib.request.Request(step["url"], method=step["method"],
                                     headers=resolve_headers(step))
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            body = response.read(MAX_RESPONSE_BYTES)
            status = response.status
    except urllib.error.HTTPError as error:         # a 4xx/5xx is a result, not a failure
        body = error.read(MAX_RESPONSE_BYTES)
        status = error.code
    return {{"label": step["label"], "status": status, "bytes": len(body),
            "sha256": hashlib.sha256(body).hexdigest()}}


def main(argv):
    if "--confirm-authorized" not in argv:
        print(__doc__)
        print("Refusing to send. Re-run with --confirm-authorized once you have confirmed "
              "written authorization, exact scope and an open test window.", file=sys.stderr)
        return 2{guard}
    results = [send(step) for step in REQUESTS]
    print(json.dumps({{"results": results, "note": OUTPUT_NOTE}}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
'''


def render_bash_callback(request: dict, *, callback_note: str, read_only: bool) -> str:
    """A Bash reproduction for an out-of-band class: send one probe, then read the listener.

    The listener is the operator's. This script never starts one, and says so, because a
    framework that stood up its own callback service would be doing infrastructure work nobody
    authorized.
    """
    probe = render_curl(request, read_only=read_only).splitlines()
    command = next((line for line in probe if line.startswith("curl ")), "")
    return "\n".join([
        "#!/usr/bin/env bash",
        "# " + AUTHORIZATION_BANNER.replace("\n", "\n# "),
        "set -euo pipefail",
        "",
        "# Out-of-band reproduction. The callback listener is yours, already running and",
        "# already listed in the engagement scope; this script neither starts nor hosts one.",
        "# " + callback_note.replace("\n", "\n# "),
        "",
        ': "${WITHERHOARD_CALLBACK_URL:?set WITHERHOARD_CALLBACK_URL to your running listener}"',
        ': "${WITHERHOARD_CALLBACK_LOG:?set WITHERHOARD_CALLBACK_LOG to that listener\'s log path}"',
        "",
        'if [ "${1:-}" != "--confirm-authorized" ]; then',
        '  echo "Refusing to send: re-run with --confirm-authorized once you have confirmed" >&2',
        '  echo "written authorization, exact scope and an open test window." >&2',
        "  exit 2",
        "fi",
        "",
        'echo "1. Recording the listener log position before the probe." >&2',
        'before=$(wc -c < "$WITHERHOARD_CALLBACK_LOG")',
        "",
        'echo "2. Sending the probe." >&2',
        command if command else 'echo "No probe request was recoverable from the evidence." >&2',
        "",
        'echo "3. Reading what arrived at the listener after the probe." >&2',
        'tail -c "+$((before + 1))" "$WITHERHOARD_CALLBACK_LOG"',
        "",
        'echo "" >&2',
        'echo "A callback bearing this probe\'s marker is the signal. Its absence does NOT" >&2',
        'echo "refute the finding: blind and asynchronous variants leave no immediate trace." >&2',
    ]) + "\n"


def render_readme(context: dict) -> str:
    """The human-facing document. Every section the evidence can fill, and gaps where it cannot."""
    def block(title, body):
        return ["## " + title, "", body if body else "_Not recorded in the evidence._", ""]

    def bullets(items, empty="_None recorded._"):
        return "\n".join("- " + str(item) for item in items) if items else empty

    state = context["reproduction_state"]
    state_sentence = {
        "generated": ("**Generated, not executed.** These files were produced from recorded "
                      "evidence. Nothing here has been run, and this package is not evidence "
                      "that the vulnerability was reproduced."),
        "executed": ("**Executed.** The requests in this package were executed through the "
                     "framework's scope-enforcing broker; the resulting evidence is referenced "
                     "below. Execution is not validation."),
        "independently_validated": ("**Independently validated.** An independent validation "
                                    "record, computed on vault-verified evidence by a validator "
                                    "other than the finding's proposer, judged this "
                                    "reproduction's evidence."),
    }[state]

    lines = [
        "# Reproduction: " + context["title"],
        "",
        state_sentence,
        "",
        AUTHORIZATION_BANNER,
        "",
        "| Field | Value |",
        "|---|---|",
        "| Finding ID | `" + context["finding_id"] + "` |",
        "| Engagement ID | `" + context["engagement_id"] + "` |",
        "| Package ID | `" + context["package_id"] + "` |",
        "| Version | " + str(context["version"]) + " |",
        "| Vulnerability class | " + str(context["vulnerability_class"]) + " |",
        "| Affected asset | " + str(context["asset"]) + " |",
        "| Severity | " + str(context["severity"]) + " |",
        "| Finding status | " + str(context["finding_status"]) + " |",
        "| Reproduction state | " + state + " |",
        "| Output format | " + str(context["output_format"]) + " |",
        "| Evidence sufficient | " + ("yes" if context["evidence_sufficient"] else "no") + " |",
        "",
    ]
    lines += block("Preconditions", bullets(context.get("preconditions")))
    lines += block("Required identity or role", bullets(context.get("required_identities")))
    lines += block("Required configuration", bullets(context.get("required_configuration")))
    lines += block("Reproduction steps", "\n".join(
        f"{index + 1}. {step}" for index, step in enumerate(context.get("steps", []))))
    lines += block("Expected behavior", context.get("expected_behavior"))
    lines += block("Observed behavior", context.get("observed_behavior"))
    lines += block("Evidence references", bullets(
        [f"`{item['artifact_id']}` -- {item['artifact_type']} -- "
         f"sha256 `{item.get('sha256') or 'not stored'}` ({item['collection_status']})"
         for item in context.get("evidence_references", [])]))
    lines += block("Cleanup", bullets(context.get("cleanup")))
    lines += block("Known limitations", bullets(context.get("limitations")))
    if context.get("missing_evidence"):
        lines += block("Missing evidence",
                       bullets(context["missing_evidence"]) + "\n\nThe steps above are "
                       "incomplete because this evidence was not collected. Nothing has been "
                       "inferred to fill the gap.")
    lines += ["---", "",
              "Secrets are never stored in this package. Every credential is read from the "
              "environment variable named beside the header that needs it, and every "
              "executable file refuses to run until invoked with `--confirm-authorized`.", ""]
    return "\n".join(lines)


def render_plan(context: dict) -> str:
    return json.dumps({
        "plan_version": "1.0",
        "package_id": context["package_id"],
        "finding_id": context["finding_id"],
        "engagement_id": context["engagement_id"],
        "vulnerability_class": context["vulnerability_class"],
        "reproduction_state": context["reproduction_state"],
        "output_format": context["output_format"],
        "evidence_sufficient": context["evidence_sufficient"],
        "missing_evidence": context.get("missing_evidence", []),
        "shape": context.get("shape"),
        "steps": context.get("steps", []),
        "requests": context.get("plan_requests", []),
        "preconditions": context.get("preconditions", []),
        "required_identities": context.get("required_identities", []),
        "required_configuration": context.get("required_configuration", []),
        "expected_behavior": context.get("expected_behavior"),
        "observed_behavior": context.get("observed_behavior"),
        "cleanup": context.get("cleanup", []),
        "limitations": context.get("limitations", []),
        "safety": {
            "read_only": context.get("read_only", True),
            "state_changing_requires_operator_approval": True,
            "auto_execution": False,
            "prohibited": ["denial of service", "persistence", "stealth or evasion",
                           "bulk data extraction", "destructive operations",
                           "credential guessing", "unapproved state changes"],
        },
        "note": "A plan is what would be done. It is not a record of anything having been done.",
    }, indent=2, sort_keys=True)


def render_references(context: dict) -> str:
    return json.dumps({
        "package_id": context["package_id"],
        "finding_id": context["finding_id"],
        "engagement_id": context["engagement_id"],
        "source_artifacts": context.get("evidence_references", []),
        "note": ("References only. Artifact bytes stay in the content-addressed Evidence "
                 "Vault; this package never carries a second copy of them."),
    }, indent=2, sort_keys=True)


def render_config_example(context: dict) -> str:
    """The configuration template. Placeholders only -- never a resolved value."""
    environment = {variable: "<set this in your environment; never commit a value>"
                   for variable in sorted(context.get("environment_variables", []))}
    return json.dumps({
        "comment": ["Copy to config.json and fill in locally. Never commit a filled copy.",
                    "Credentials are read from the environment, not from this file."],
        "target_base_url": context.get("asset"),
        "environment_variables": environment,
        "identities": {name: {"environment_variable": env_placeholder(name)}
                       for name in context.get("required_identity_labels", [])},
    }, indent=2, sort_keys=True)


FORMAT_SCRIPT_NAMES = {
    PYTHON: "reproduce.py",
    BASH: "reproduce.sh",
    CURL: "curl.sh",
    HTTP_RAW: "request.txt",
}
