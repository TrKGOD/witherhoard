#!/usr/bin/env python3
"""Default-deny command guard; the only network path is the approved HTTP broker."""
import hashlib
import json
import os
import re
import shlex
import sqlite3
import stat
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config/engagement.local.json"
DB = ".local/state.sqlite3"
KB_DB = ".local/knowledge-base.sqlite3"
KB_ALLOWED_SUBCOMMANDS = {"search", "search-patterns", "show"}

# Repository QA: the exact commands README "Local checks" documents. These are *engineering*
# commands, not engagement commands -- CLAUDE.md keeps the two workflows separate -- so they are
# permitted only while no engagement is active, and they are refused (not skipped) whenever that
# cannot be established. They need no engagement config, because there is no engagement.
QA_SCRIPT_COMMANDS = frozenset({
    ("scripts/validate_config.py",),
    ("scripts/validate_contracts.py",),
    ("scripts/validate_agent_tools.py",),
    ("scripts/validate_agent_contracts.py",),
    ("scripts/validate_agent_contracts.py", "--check-docs"),
    ("scripts/skill_registry.py", "validate"),
})
QA_MODULE_COMMANDS = frozenset({
    ("-m", "compileall", "-q", "core", "scripts", "tests", "hooks"),
    ("-m", "tests.test_pipeline_metrics"),
})
# The vulnerability-discovery benchmark. It starts its own loopback lab and builds the
# engagement's scope from that server's ephemeral port, so the broker it drives cannot reach
# anything else; like every QA command it is still refused while an engagement is active.
QA_BENCHMARK = "scripts/run_discovery_benchmark.py"
# The lab engagement that measures the evidence & artifact program (docs/LAB_ENGAGEMENT.md). Same
# shape as the benchmark above: it starts its own loopback lab, builds the engagement's scope from
# that server's ephemeral port, and is refused while any engagement is active. It also writes an
# engagement database, reports and a rendered package, so its output directory is confined to
# `.local/` -- which is both where engagement evidence belongs and out of Git.
QA_LAB_ENGAGEMENT = "scripts/run_lab_engagement.py"
_QA_CATEGORY = re.compile(r"[a-z][a-z0-9_]{1,31}\Z")
# tests.test_x, tests.test_x.ClassName, tests.test_x.ClassName.test_method
_QA_TEST_TARGET = re.compile(r"tests\.[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){0,2}\Z")

# Publishing code is an engineering workflow, separate from an engagement (CLAUDE.md), so git is
# permitted under exactly the same engagement gate as repository QA above. Read-only inspection
# plus the commands needed to commit and push a development branch -- nothing that rewrites
# history, changes a remote, runs a hook-bypassing flag or reaches a path outside the repository.
_GIT_READ_ONLY = frozenset({
    ("status",), ("status", "--short"), ("status", "--porcelain"),
    ("diff",), ("diff", "--stat"), ("diff", "--cached"), ("diff", "--cached", "--stat"),
    ("branch",), ("branch", "--show-current"), ("rev-parse", "HEAD"), ("rev-parse", "--abbrev-ref", "HEAD"),
    ("log", "--oneline", "-10"), ("log", "--oneline", "-20"), ("log", "-1", "--stat"),
    ("add", "-A"), ("add", "--all"),
})
# A branch name: no option-looking value, no refspec punctuation, no traversal.
_GIT_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,99}\Z")
# This hook's publishing allowance exists to let an agent commit and push its OWN new branch for a
# human to open as a PR -- never to land a change directly on the integration branch. Nothing else
# here checks which branch is currently out: `add`/`commit` stay local until pushed, so the target
# of `push` (and, defensively, of `checkout -b`, in case this repository's default branch is ever
# anything else) is the one place that must be refused by name, case-insensitively, regardless of
# engagement state or of what the ambient checkout happened to be when the command ran.
_PROTECTED_BRANCHES = frozenset({"main", "master"})
# Flags that would defeat a hook, a signature, a path restriction or the working tree. The exact
# command shapes above are the real control -- nothing outside them is recognised at all -- so this
# is defence in depth against a shape that looks right with a hostile flag inside it.
_GIT_FORBIDDEN = ("--no-verify", "-n", "--force", "-f", "--hard", "--exec", "--upload-pack",
                  "--receive-pack", "-c", "--config-env", "-C", "--git-dir", "--work-tree",
                  "--amend", "--allow-empty", "--exec-path", "--namespace", "--bare",
                  "--no-index", "--literal-pathspecs")


def _is_link_like(path):
    """True for a symbolic link *or* a Windows directory junction.

    ``Path.is_symlink()`` is False for an NTFS junction, which any user can create (``mklink /J``), so a
    junction at ``.local`` or ``config`` used to pass every guard below. This is deliberately a
    self-contained copy of ``core.pathsafe.is_link_like``: the hook must not import project code, because
    an import failure would crash it and a crashed hook is a non-blocking error in Claude Code (the tool
    call would proceed). ``tests/test_command_guard.py`` pins the two implementations to the same behaviour.
    """
    candidate = Path(path)
    try:
        if candidate.is_symlink():
            return True
        if os.name == "nt":
            info = os.lstat(candidate)
            if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                # only mount points (junctions) and symlinks redirect resolution; OneDrive placeholders do not
                return getattr(info, "st_reparse_tag", 0) in (0xA0000003, 0xA000000C)
        return False
    except OSError:
        return False


def deny(message):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": message,
    }}))
    raise SystemExit(0)


def allow():
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "allow",
    }}))


def safe_local_dir(path):
    """A relative directory under ``.local/``: where engagement output is allowed to land."""
    candidate = Path(path)
    return (
        not candidate.is_absolute()
        and ".." not in candidate.parts
        and candidate.parts[:1] == (".local",)
        and len(candidate.parts) > 1
        and not candidate.suffix
    )


def safe_local_json(path):
    candidate = Path(path)
    return (
        not candidate.is_absolute()
        and ".." not in candidate.parts
        and candidate.parts[:1] == (".local",)
        and candidate.suffix.lower() == ".json"
    )


def safe_request_manifest(path):
    candidate = Path(path)
    return (
        not candidate.is_absolute()
        and ".." not in candidate.parts
        and candidate.parts[:2] == (".local", "requests")
        and candidate.suffix.lower() == ".json"
        and len(candidate.parts) == 3
        and re.fullmatch(r"[A-Za-z0-9._-]+\.json", candidate.name) is not None
    )


def engagement_paths(db_arg):
    """Resolve only the default engagement paths or a strict per-engagement pair."""
    if db_arg == DB:
        return CONFIG, ROOT / DB
    match = re.fullmatch(r"\.local/engagements/([A-Za-z0-9][A-Za-z0-9._-]{0,63})/state\.sqlite3", db_arg)
    if not match:
        return None
    slug = match.group(1)
    return ROOT / "config" / ("engagement." + slug + ".local.json"), ROOT / db_arg


def safe_db_argument(value):
    paths = engagement_paths(value)
    if paths is None:
        return False
    config_path, db_path = paths
    local = ROOT / ".local"
    engagements = local / "engagements"
    engagement_dir = db_path.parent
    config_dir = ROOT / "config"
    if (_is_link_like(local) or _is_link_like(config_dir)
            or (value != DB and (_is_link_like(engagements) or _is_link_like(engagement_dir)))):
        return False
    if _is_link_like(config_path) or _is_link_like(db_path):
        return False
    return True


#: A URL argument that is safe to put in a command STRING. This hook validates the command the
#: way a shell will run it, so a value containing `$(...)`, a backtick, `|`, `;` or `&` is a
#: command-substitution vector even though those characters are legal in a URL: the expansion
#: happens before the script it is handed to ever sees the value. `startswith("https://")` was
#: the whole check for `--target-url` and `--callback-url`, so both admitted `https://a$(id)`.
#: One definition for every entrypoint that takes a URL, because three copies of a rule drift.
_SAFE_URL = re.compile(r"https?://[A-Za-z0-9._:-]{1,253}(/[A-Za-z0-9._~:/?#%@!+,=-]{0,2000})?")


def safe_url_argument(value, *, require_https=False):
    """True if ``value`` is a URL this guard will allow inside a command string."""
    text = str(value or "")
    if require_https and not text.startswith("https://"):
        return False
    return _SAFE_URL.fullmatch(text) is not None


# The capabilities and profile ceilings `scripts/run_tool_capability.py` accepts. Kept here as
# well as in the script so the guard does not have to import it to validate a command.
TOOL_CAPABILITIES = frozenset({
    "subdomain_discovery", "asset_discovery", "dns_resolution", "http_probing",
    "technology_fingerprinting", "crawling", "route_discovery", "content_discovery",
    "parameter_discovery", "vulnerability_scanning", "xss_testing"})
TOOL_PROFILES = frozenset({"passive", "safe", "active_controlled"})


def active_http_args(argv):
    if len(argv) != 10 or argv[1] != "scripts/active_http.py":
        return None
    if argv[2] != "--db" or not safe_db_argument(argv[3]):
        return None
    if argv[4] != "--engagement-id" or not argv[5]:
        return None
    if argv[6] != "--task-id" or not argv[7]:
        return None
    if argv[8] != "--request-file" or not safe_request_manifest(argv[9]):
        return None
    return {"db": argv[3], "engagement_id": argv[5], "task_id": argv[7], "request_file": argv[9]}


def run_tool_capability_args(argv):
    """Exact argv for the tool-capability runner: fixed order, closed sets, bounded values.

    The script itself decides nothing -- `core.tools.runner` holds the gate stack -- but the
    guard still pins the shape, because a specialist reaching this entrypoint must not be able
    to pass a capability, a profile or a wordlist path the operator never approved. The
    capability and profile are closed sets here as well as in the script, so a typo cannot
    become a run that selects nothing and reports success.
    """
    if len(argv) not in (12, 14, 16) or argv[1] != "scripts/run_tool_capability.py":
        return None
    if argv[2] != "--db" or not safe_db_argument(argv[3]):
        return None
    if argv[4] != "--engagement-id" or not argv[5]:
        return None
    if argv[6] != "--task-id" or not argv[7]:
        return None
    if argv[8] != "--capability" or argv[9] not in TOOL_CAPABILITIES:
        return None
    if argv[10] != "--target":
        return None
    target = argv[11]
    # A bare hostname is allowed here (passive tools take a domain), so the scheme is
    # optional -- but the character rule is the shared one either way.
    probe = target if "://" in target else "https://" + target
    if not safe_url_argument(probe):
        return None
    index = 12
    seen = set()
    while index + 1 < len(argv):
        flag, value = argv[index], argv[index + 1]
        if flag in seen:
            return None
        seen.add(flag)
        if flag == "--max-profile":
            if value not in TOOL_PROFILES:
                return None
        elif flag == "--wordlist":
            # An operator-provided path, bounded like any other file argument and never a link.
            if not re.fullmatch(r"[A-Za-z0-9._/-]{1,1000}", value) or _is_link_like(value):
                return None
        else:
            return None
        index += 2
    return {"db": argv[3], "engagement_id": argv[5], "task_id": argv[7],
            "capability": argv[9], "target": target}


def active_surface_args(argv):
    if len(argv) < 14 or argv[1] != "scripts/active_surface.py":
        return None
    if argv[2] != "--db" or not safe_db_argument(argv[3]):
        return None
    if argv[4] != "--engagement-id" or not argv[5]:
        return None
    if argv[6] != "--task-id" or not argv[7]:
        return None
    if argv[8] != "--target-url" or not safe_url_argument(argv[9]):
        return None
    if argv[10] != "--max-pages" or not argv[11].isdigit() or not 1 <= int(argv[11]) <= 25:
        return None
    if argv[12] != "--max-depth" or not argv[13].isdigit() or not 0 <= int(argv[13]) <= 3:
        return None
    index = 14
    seen_headers = set()
    seen_ua = False
    while index < len(argv):
        if argv[index] == "--secret-header" and index + 1 < len(argv):
            name, sep, env_name = argv[index + 1].partition("=")
            if not sep or not re.fullmatch(r"[!#$%&'*+.^_|~0-9A-Za-z-]{1,64}", name):
                return None
            if not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", env_name) or name.lower() in seen_headers:
                return None
            if name.lower() in {"host", "content-length", "transfer-encoding", "connection"}:
                return None
            seen_headers.add(name.lower())
            index += 2
            continue
        if argv[index] == "--user-agent" and index + 1 < len(argv) and not seen_ua:
            value = argv[index + 1]
            if not value or len(value) > 512 or "\r" in value or "\n" in value:
                return None
            seen_ua = True
            index += 2
            continue
        return None
    return {"db": argv[3], "engagement_id": argv[5], "task_id": argv[7], "target_url": argv[9]}


def orchestrator_args(argv):
    if len(argv) != 8 or argv[1] != "scripts/run_orchestrator.py":
        return None
    if argv[2] != "--db" or not safe_db_argument(argv[3]):
        return None
    if argv[4] != "--engagement-id" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,79}", argv[5]):
        return None
    if argv[6] != "--model" or not re.fullmatch(r"[A-Za-z0-9._:-]{2,120}", argv[7]):
        return None
    return {"db": argv[3], "engagement_id": argv[5]}


def passive_framing_args(argv):
    if argv[0] not in {"python", "python3"}:
        return None
    if len(argv) == 4 and argv[1] in {"scripts/analyze_http_framing.py", "scripts/analyze_race_capture.py"}:
        if argv[2] != "--input" or not safe_local_json(argv[3]):
            return None
        return {"input": argv[3]}
    if len(argv) == 5 and argv[1] == "scripts/analyze_protocol_artifacts.py":
        if argv[2] not in {"oidc-discovery", "oauth-flow", "jwt", "sqli-pair"}:
            return None
        if argv[3] != "--input" or not safe_local_json(argv[4]):
            return None
        return {"input": argv[4], "kind": argv[2]}
    return None


def active_security_args(argv):
    """Strict argument parser for specialist read-only broker workflows."""
    if len(argv) < 2 or argv[0] not in {"python", "python3"}:
        return None
    script = argv[1]
    if script == "scripts/active_ssrf_probe.py":
        if len(argv) not in {14, 16}:
            return None
        if argv[2] != "--db" or not safe_db_argument(argv[3]):
            return None
        if argv[4] != "--engagement-id" or not argv[5] or argv[6] != "--task-id" or not argv[7]:
            return None
        if argv[8] != "--request-file" or not safe_request_manifest(argv[9]):
            return None
        if argv[10] != "--callback-url" or not safe_url_argument(argv[11], require_https=True):
            return None
        if argv[12] != "--marker" or not re.fullmatch(r"[A-Za-z0-9._-]{8,96}", argv[13]):
            return None
        if len(argv) == 16 and (argv[14] != "--callback-events" or not safe_local_json(argv[15])):
            return None
        return {"db": argv[3], "engagement_id": argv[5], "task_id": argv[7],
                "request_files": [argv[9]]}
    if script == "scripts/active_authentication_check.py":
        if len(argv) != 14:
            return None
        if argv[2] != "--db" or not safe_db_argument(argv[3]):
            return None
        if argv[4] != "--engagement-id" or not argv[5] or argv[6] != "--task-id" or not argv[7]:
            return None
        if argv[8] != "--authenticated-request-file" or not safe_request_manifest(argv[9]):
            return None
        if argv[10] != "--anonymous-request-file" or not safe_request_manifest(argv[11]):
            return None
        if argv[12] != "--protected-resource" or not argv[13]:
            return None
        return {"db": argv[3], "engagement_id": argv[5], "task_id": argv[7],
                "request_files": [argv[9], argv[11]]}
    if script == "scripts/active_cache_check.py":
        if len(argv) != 16:
            return None
        if argv[2] != "--db" or not safe_db_argument(argv[3]):
            return None
        if argv[4] != "--engagement-id" or not argv[5] or argv[6] != "--task-id" or not argv[7]:
            return None
        if argv[8] != "--first-request-file" or not safe_request_manifest(argv[9]):
            return None
        if argv[10] != "--second-request-file" or not safe_request_manifest(argv[11]):
            return None
        if argv[12] != "--first-private-marker" or not re.fullmatch(r"[A-Za-z0-9._-]{4,128}", argv[13]):
            return None
        if argv[14] != "--second-private-marker" or not re.fullmatch(r"[A-Za-z0-9._-]{4,128}", argv[15]):
            return None
        return {"db": argv[3], "engagement_id": argv[5], "task_id": argv[7],
                "request_files": [argv[9], argv[11]]}
    return None


def _qa_benchmark_flags(flags) -> bool:
    """True if every benchmark flag is recognised and its value confined.

    The two path-taking flags are held to the same ``.local/*.json`` confinement as every other
    operator-supplied path in this hook, so the benchmark cannot be used to read or write
    somewhere else.
    """
    index = 0
    seen: set = set()
    while index < len(flags):
        flag = flags[index]
        if flag in seen:
            return False
        seen.add(flag)
        if flag in ("--json-out", "--compare"):
            if index + 1 >= len(flags) or not safe_local_json(flags[index + 1]):
                return False
            index += 2
        elif flag == "--max-cycles":
            if index + 1 >= len(flags) or not flags[index + 1].isdigit():
                return False
            if not 1 <= int(flags[index + 1]) <= 20:
                return False
            index += 2
        elif flag == "--categories":
            index += 1
            start = index
            while index < len(flags) and not flags[index].startswith("--"):
                if not _QA_CATEGORY.fullmatch(flags[index]):
                    return False
                index += 1
            if index == start:
                return False
        elif flag in ("--fail-on-false-positive", "--browser", "--require-browser"):
            index += 1
        else:
            return False
    return True


def _qa_lab_engagement_flags(flags) -> bool:
    """True if every lab-engagement flag is recognised and its value confined."""
    index = 0
    seen: set = set()
    while index < len(flags):
        flag = flags[index]
        if flag in seen:
            return False
        seen.add(flag)
        if flag == "--json-out":
            if index + 1 >= len(flags) or not safe_local_json(flags[index + 1]):
                return False
            index += 2
        elif flag == "--out-dir":
            if index + 1 >= len(flags) or not safe_local_dir(flags[index + 1]):
                return False
            index += 2
        elif flag == "--max-cycles":
            if index + 1 >= len(flags) or not flags[index + 1].isdigit():
                return False
            if not 1 <= int(flags[index + 1]) <= 20:
                return False
            index += 2
        elif flag in ("--browser", "--require-all-claims"):
            index += 1
        else:
            return False
    return True


def qa_args(argv):
    """Repository QA commands from README "Local checks", or ``None``.

    Recognition only: :func:`main` still refuses these while an engagement is active. Nothing here
    takes a path or a pattern from the caller, so there is no argument to confine -- the command is
    either one of the fixed forms below or it is not a QA command.
    """
    if len(argv) < 2 or argv[0] not in {"python", "python3"}:
        return None
    rest = tuple(argv[1:])
    if rest in QA_SCRIPT_COMMANDS:
        return {"kind": "validator"}
    if rest in QA_MODULE_COMMANDS:
        return {"kind": rest[1]}
    if rest[:1] == (QA_BENCHMARK,):
        return {"kind": "benchmark"} if _qa_benchmark_flags(rest[1:]) else None
    if rest[:1] == (QA_LAB_ENGAGEMENT,):
        return {"kind": "lab-engagement"} if _qa_lab_engagement_flags(rest[1:]) else None
    if rest[:2] == ("-m", "unittest"):
        flags = [arg for arg in rest[2:] if arg == "-v"]
        targets = [arg for arg in rest[2:] if arg != "-v"]
        if len(flags) > 1:
            return None
        if targets == ["discover", "-s", "tests"]:
            return {"kind": "unittest-discover"}
        if targets and all(_QA_TEST_TARGET.fullmatch(arg) for arg in targets):
            return {"kind": "unittest-targets"}
    return None


def git_args(argv):
    """Allowlisted git commands from the publishing workflow, or ``None``.

    Recognition only: :func:`main` refuses these while an engagement is active, exactly as it does
    for :func:`qa_args`. ``git push`` is network-capable, which is why the engagement gate applies
    to it too -- but it reaches only this repository's own remote, never a target.
    """
    if not argv or argv[0] != "git":
        return None
    rest = tuple(argv[1:])
    if not rest or any(arg in _GIT_FORBIDDEN for arg in rest):
        return None
    if rest in _GIT_READ_ONLY:
        return {"kind": rest[0]}
    if rest[:2] == ("commit", "-F") and len(rest) == 3 and safe_local_text(rest[2]):
        # The message is a file under .local/ so it never has to survive shell quoting.
        return {"kind": "commit"}
    # Only branch CREATION. Plain `git checkout <name>` is deliberately absent: when no branch of
    # that name exists git falls back to restoring a *path*, so `git checkout core/store.py` would
    # silently discard uncommitted work, and the hook cannot tell the two apart without resolving
    # refs itself.
    if rest[:2] == ("checkout", "-b") and len(rest) == 3 and _GIT_BRANCH.fullmatch(rest[2]) \
            and rest[2].lower() not in _PROTECTED_BRANCHES:
        return {"kind": "checkout"}
    # The documented recovery when a push is rejected because the remote has commits we lack:
    # fetch and merge, never rebase and never force. A merge commit adds history; it cannot
    # rewrite or discard any, which is why exactly these two shapes are permitted and
    # `pull`, `rebase` and `reset` remain absent. The remote is pinned to `origin`.
    if rest[:2] == ("fetch", "origin") and len(rest) == 3 and _GIT_BRANCH.fullmatch(rest[2]):
        return {"kind": "fetch"}
    if rest == ("merge", "--no-edit", "FETCH_HEAD"):
        return {"kind": "merge"}
    if rest[:1] == ("push",) and rest[1:3] == ("-u", "origin") and len(rest) == 4 \
            and _GIT_BRANCH.fullmatch(rest[3]) and rest[3].lower() not in _PROTECTED_BRANCHES:
        return {"kind": "push"}
    return None


def safe_local_text(path):
    """A commit-message file confined to ``.local/``, reached without a link.

    The link check matters here specifically: the file's *contents* become a commit message, so a
    symlink at ``.local`` or at the file itself would copy whatever it points at into a commit and
    then push it. Every other ``.local`` consumer in this hook makes the same check.
    """
    candidate = Path(path)
    if (candidate.is_absolute() or ".." in candidate.parts
            or candidate.parts[:1] != (".local",)
            or candidate.suffix.lower() not in {".txt", ".msg"}):
        return False
    return not (_is_link_like(ROOT / ".local") or _is_link_like(ROOT / candidate))


def _any_engagement_active():
    """``True``/``False`` if that could be established across every known engagement database,
    ``None`` if it could not -- the caller treats ``None`` as deny."""
    local = ROOT / ".local"
    engagements = local / "engagements"
    if _is_link_like(local) or _is_link_like(engagements):
        return None
    candidates = [ROOT / DB]
    try:
        if engagements.is_dir():
            for child in sorted(engagements.iterdir()):
                if _is_link_like(child):
                    return None
                candidates.append(child / "state.sqlite3")
    except OSError:
        return None
    for path in candidates:
        if _is_link_like(path):
            return None
        try:
            if not path.is_file():
                continue
            with closing(sqlite3.connect(path)) as connection:
                row = connection.execute(
                    "SELECT 1 FROM engagements WHERE status='active' LIMIT 1").fetchone()
        except (OSError, sqlite3.Error):
            return None
        if row:
            return True
    return False


def allowed_argv(argv):
    if git_args(argv) is not None:
        return True
    if len(argv) < 2 or argv[0] not in {"python", "python3"}:
        return False
    if qa_args(argv) is not None:
        return True
    script = argv[1]
    if script in {"scripts/analyze_http_framing.py", "scripts/analyze_race_capture.py", "scripts/analyze_protocol_artifacts.py"}:
        return passive_framing_args(argv) is not None
    if script in {"scripts/active_ssrf_probe.py", "scripts/active_authentication_check.py", "scripts/active_cache_check.py"}:
        return active_security_args(argv) is not None
    if script == "scripts/run_orchestrator.py":
        return orchestrator_args(argv) is not None
    if script == "scripts/active_surface.py":
        return active_surface_args(argv) is not None
    if script == "scripts/active_http.py":
        return active_http_args(argv) is not None
    if script == "scripts/run_tool_capability.py":
        return run_tool_capability_args(argv) is not None
    if script == "scripts/migrate.py":
        return argv == [argv[0], script, "--db", DB]
    if script == "scripts/knowledge_base.py":
        args = argv[2:]
        if len(args) < 3 or args[:2] != ["--db", KB_DB] or args[2] not in KB_ALLOWED_SUBCOMMANDS:
            return False
        if len(args) == 7 and args[:3] == ["--db", KB_DB, "search"] and args[3] == "--query" and re.fullmatch(r"[A-Za-z0-9 _.-]{1,160}", args[4]) and args[5] == "--limit" and args[6].isdigit():
            return 1 <= int(args[6]) <= 10
        if len(args) == 7 and args[:3] == ["--db", KB_DB, "search-patterns"] and args[3] == "--query" and re.fullmatch(r"[A-Za-z0-9 _.-]{1,160}", args[4]) and args[5] == "--limit" and args[6].isdigit():
            return 1 <= int(args[6]) <= 10
        if len(args) == 5 and args[:3] == ["--db", KB_DB, "show"] and args[3] == "--document-id" and re.fullmatch(r"KB-[A-F0-9]{16}", args[4]):
            return True
        return False
    if script != "scripts/workflow.py":
        return False
    args = argv[2:]
    if len(args) < 3 or args[:2] != ["--db", DB]:
        return False
    command = args[2:]
    if len(command) == 3 and command[0] == "status" and command[1] == "--engagement-id" and bool(command[2]):
        return True
    if len(command) == 3 and command[0] == "init" and command[1] == "--engagement" and command[2] == "config/engagement.local.json":
        return True
    if len(command) == 5 and command[0] == "plan" and command[1] == "--engagement-id" and bool(command[2]) and command[3] == "--file" and safe_local_json(command[4]):
        return True
    if len(command) == 3 and command[0] == "start" and command[1] == "--task-id" and bool(command[2]):
        return True
    if len(command) == 5 and command[0] == "handoff" and command[1] == "--task-id" and bool(command[2]) and command[3] == "--file" and safe_local_json(command[4]):
        return True
    if len(command) == 5 and command[0] == "finding" and command[1] == "--file" and safe_local_json(command[2]) and command[3] == "--engagement-id" and bool(command[4]):
        return True
    return False


def _active_request_is_approved(args, config):
    config_path, db_path = engagement_paths(args["db"])
    if not config_path.is_file() or _is_link_like(config_path) or config.get("engagement_id") != args["engagement_id"]:
        return False
    manifest_path = ROOT / args["request_file"]
    if _is_link_like(manifest_path) or not manifest_path.is_file():
        return False
    try:
        manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        with closing(sqlite3.connect(db_path)) as connection:
            connection.row_factory = sqlite3.Row
            engagement = connection.execute(
                "SELECT status,rules_json FROM engagements WHERE engagement_id=?",
                (args["engagement_id"],),
            ).fetchone()
            task = connection.execute(
                "SELECT agent,status,input_json FROM tasks WHERE task_id=? AND engagement_id=?",
                (args["task_id"], args["engagement_id"]),
            ).fetchone()
        if not engagement or not task:
            return False
        rules = json.loads(engagement["rules_json"])
        task_input = json.loads(task["input_json"])
        pinned = next(
            (item for item in task_input.get("request_files", []) + task_input.get("generated_request_files", [])
             if item.get("path") == args["request_file"]),
            None,
        )
        return bool(
            engagement["status"] == "active"
            and rules.get("execution_mode", "active") == "active"
            and rules.get("execution_enabled") is True
            and rules.get("authorization_verified") is True
            and task["agent"] in {"active-testing-agent", "exploitation-agent", "validation-agent", "recon-agent", "enumeration-agent", "vulnerability-agent"}
            and task["status"] == "running"
            and task_input.get("active_testing") is True
            and pinned and pinned.get("sha256") == manifest_hash
        )
    except (OSError, sqlite3.Error, ValueError, TypeError, json.JSONDecodeError):
        return False


def _active_surface_is_approved(args, config):
    config_path, db_path = engagement_paths(args["db"])
    if not config_path.is_file() or _is_link_like(config_path) or config.get("engagement_id") != args["engagement_id"]:
        return False
    try:
        with closing(sqlite3.connect(db_path)) as connection:
            connection.row_factory = sqlite3.Row
            engagement = connection.execute(
                "SELECT status,rules_json,scope_json FROM engagements WHERE engagement_id=?",
                (args["engagement_id"],),
            ).fetchone()
            task = connection.execute(
                "SELECT agent,status,input_json FROM tasks WHERE task_id=? AND engagement_id=?",
                (args["task_id"], args["engagement_id"]),
            ).fetchone()
        if not engagement or not task:
            return False
        rules = json.loads(engagement["rules_json"])
        task_input = json.loads(task["input_json"])
        if engagement["status"] != "active" or rules.get("execution_enabled") is not True or rules.get("authorization_verified") is not True:
            return False
        if task["status"] != "running" or task_input.get("active_testing") is not True or not task_input.get("scope_subset"):
            return False
        from core.active_executor import ActiveExecutionError, _validate_request_scope
        try:
            _validate_request_scope(args["target_url"], json.loads(engagement["scope_json"]), task_input["scope_subset"])
        except (ActiveExecutionError, ValueError):
            return False
        return bool(
            engagement["status"] == "active"
            and rules.get("execution_mode", "active") == "active"
            and rules.get("execution_enabled") is True
            and rules.get("authorization_verified") is True
            and task["agent"] in {"recon-agent", "enumeration-agent", "vulnerability-agent", "active-testing-agent"}
            and task["status"] == "running"
            and task_input.get("active_testing") is True
            and task_input.get("scope_subset")
        )
    except (OSError, sqlite3.Error, ValueError, TypeError, json.JSONDecodeError):
        return False


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        deny("Unable to parse tool input; default deny.")
    command = str(payload.get("tool_input", {}).get("command", "")).strip()
    if not command or any(char in command for char in (";", "|", "&", ">", "<", "\n", "\r", "$", chr(96))):
        deny("Only one allowlisted local workflow/KB command or the active HTTP broker is permitted.")
    try:
        argv = shlex.split(command)
    except ValueError:
        deny("Unable to parse command; default deny.")
    if not allowed_argv(argv):
        deny("Command is not in the workflow/KB allowlist or approved active HTTP broker.")
    if qa_args(argv) is not None or git_args(argv) is not None:
        workflow = "Repository QA" if qa_args(argv) is not None else "Publishing (git)"
        active = _any_engagement_active()
        if active is None:
            deny(f"Unable to establish that no engagement is active; {workflow.lower()} commands are refused.")
        if active:
            deny(f"{workflow} commands are refused while an engagement is active: assessment work "
                 "and engineering workflows are separate. Pause the engagement first.")
        allow()
        return
    if passive_framing_args(argv):
        allow()
        return
    active_args = active_http_args(argv)
    surface_args = active_surface_args(argv)
    orchestration_args = orchestrator_args(argv)
    security_args = active_security_args(argv)
    db_arg = active_args["db"] if active_args else surface_args["db"] if surface_args else security_args["db"] if security_args else orchestration_args["db"] if orchestration_args else DB
    config_path, db_path = engagement_paths(db_arg)
    if config_path is None or not config_path.is_file() or _is_link_like(config_path):
        deny("The engagement-specific local config is required for agent runtime commands.")
    try:
        engagement = json.loads(config_path.read_text(encoding="utf-8"))
    except Exception:
        deny("Invalid local engagement config.")
    if orchestration_args and engagement.get("engagement_id") != orchestration_args["engagement_id"]:
        deny("Orchestrator engagement ID does not match the selected isolated database/config pair.")
    if security_args:
        for request_file in security_args["request_files"]:
            if not _active_request_is_approved({
                "db": security_args["db"], "engagement_id": security_args["engagement_id"],
                "task_id": security_args["task_id"], "request_file": request_file,
            }, engagement):
                deny("Specialist security test requires an active approved task and every request manifest SHA-256-pinned in that task.")
        allow()
        return
    if active_args:
        if not _active_request_is_approved(active_args, engagement):
            deny("Active HTTP request is not authorized by the approved engagement, running task, and pinned manifest.")
        allow()
        return
    if surface_args:
        if not _active_surface_is_approved(surface_args, engagement):
            deny("Surface discovery requires an active, explicitly approved engagement and running scoped discovery task.")
        allow()
        return
    db_status = None
    try:
        with closing(sqlite3.connect(db_path)) as connection:
            row = connection.execute(
                "SELECT status FROM engagements WHERE engagement_id=?",
                (engagement.get("engagement_id"),),
            ).fetchone()
            db_status = row[0] if row else None
    except sqlite3.Error:
        deny("Unable to verify engagement state; default deny.")
    if db_status == "active":
        safe_read_only = (
            orchestration_args is not None
            or argv[1] == "scripts/knowledge_base.py"
            or (
                argv[1] == "scripts/workflow.py"
                and len(argv) == 7
                and argv[4] == "status"
                and argv[5] == "--engagement-id"
                and argv[6] == engagement.get("engagement_id")
            )
        )
        if not safe_read_only:
            deny("Only the active HTTP broker and allowlisted read-only status/KB commands are permitted during active execution.")
    elif engagement.get("rules_of_engagement", {}).get("execution_enabled") is not False:
        deny("Local config cannot enable active execution; operator approval must be recorded in the engagement database.")
    allow()


if __name__ == "__main__":
    main()
