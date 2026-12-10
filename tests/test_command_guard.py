import ast
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing, redirect_stdout
from unittest.mock import patch

from hooks.command_guard import (KB_ALLOWED_SUBCOMMANDS, TOOL_CAPABILITIES, TOOL_PROFILES,
                                 active_surface_args, active_security_args, git_args,
                                 passive_framing_args, allowed_argv, main,
                                 orchestrator_args, qa_args, run_tool_capability_args,
                                 safe_url_argument,
                                 safe_local_json, safe_db_argument)


class CommandGuardTests(unittest.TestCase):
    def test_allows_local_workflow_commands(self):
        self.assertTrue(allowed_argv(["python3", "scripts/migrate.py", "--db", ".local/state.sqlite3"]))
        self.assertTrue(allowed_argv(["python3", "scripts/workflow.py", "--db", ".local/state.sqlite3", "start", "--task-id", "task_1"]))
        self.assertTrue(allowed_argv(["python3", "scripts/workflow.py", "--db", ".local/state.sqlite3", "handoff", "--task-id", "task_1", "--file", ".local/handoff.json"]))

    def test_active_http_broker_is_the_only_network_command(self):
        valid = ["python3", "scripts/active_http.py", "--db", ".local/state.sqlite3",
                 "--engagement-id", "eng-1", "--task-id", "task-1",
                 "--request-file", ".local/requests/request-1.json"]
        self.assertTrue(allowed_argv(valid))
        self.assertFalse(allowed_argv(valid[:-1] + [".local/other/request.json"]))
        self.assertFalse(allowed_argv(valid + ["--extra", "value"]))

    def test_surface_discovery_is_an_explicit_guarded_command(self):
        command = ["python3", "scripts/active_surface.py", "--db", ".local/state.sqlite3",
                   "--engagement-id", "eng-1", "--task-id", "task-1",
                   "--target-url", "https://app.example.test/", "--max-pages", "20", "--max-depth", "2"]
        self.assertTrue(allowed_argv(command))
        self.assertIsNotNone(active_surface_args(command))
        self.assertFalse(allowed_argv(command + ["--extra"]))

    def test_surface_discovery_accepts_only_environment_backed_auth_references(self):
        command = ["python3", "scripts/active_surface.py", "--db", ".local/state.sqlite3",
                   "--engagement-id", "eng-1", "--task-id", "task-1",
                   "--target-url", "https://app.example.test/", "--max-pages", "20", "--max-depth", "2",
                   "--secret-header", "Cookie=TEST_COOKIE", "--secret-header", "X-CSRF-Token=TEST_CSRF",
                   "--user-agent", "Synthetic Browser/1.0"]
        self.assertTrue(allowed_argv(command))
        self.assertFalse(allowed_argv(command + ["--secret-header", "Cookie=OTHER_COOKIE"]))
        bad = command.copy()
        bad[15] = "Cookie=literal-secret"
        self.assertFalse(allowed_argv(bad))

    def test_specialist_security_commands_are_allowlisted_only_with_strict_pinned_manifest_shapes(self):
        ssrf = ["python3", "scripts/active_ssrf_probe.py", "--db", ".local/state.sqlite3",
                "--engagement-id", "eng-123", "--task-id", "task-123",
                "--request-file", ".local/requests/ssrf-001.json",
                "--callback-url", "https://callback.example.test/canary",
                "--marker", "marker-unique-1234"]
        auth = ["python3", "scripts/active_authentication_check.py", "--db", ".local/state.sqlite3",
                "--engagement-id", "eng-123", "--task-id", "task-123",
                "--authenticated-request-file", ".local/requests/auth-001.json",
                "--anonymous-request-file", ".local/requests/auth-002.json",
                "--protected-resource", "/account"]
        cache = ["python3", "scripts/active_cache_check.py", "--db", ".local/state.sqlite3",
                 "--engagement-id", "eng-123", "--task-id", "task-123",
                 "--first-request-file", ".local/requests/cache-001.json",
                 "--second-request-file", ".local/requests/cache-002.json",
                 "--first-private-marker", "private-a", "--second-private-marker", "private-b"]
        for command in (ssrf, auth, cache):
            self.assertTrue(allowed_argv(command))
            self.assertIsNotNone(active_security_args(command))
        self.assertFalse(allowed_argv(ssrf[:-2] + ["--marker", "short"]))
        self.assertFalse(allowed_argv(auth[:-3] + ["--protected-resource", "/account", "--extra"]))
        self.assertFalse(allowed_argv(cache[:-5] + ["--first-private-marker", "a", "--second-private-marker", "private-b"]))

    def test_specialist_security_commands_reject_unpinned_paths_and_non_https_callback(self):
        command = ["python3", "scripts/active_ssrf_probe.py", "--db", ".local/state.sqlite3",
                   "--engagement-id", "eng-123", "--task-id", "task-123",
                   "--request-file", "../request.json", "--callback-url", "http://callback.example.test/",
                   "--marker", "marker-unique-1234"]
        self.assertFalse(allowed_argv(command))
        command[9] = ".local/requests/ssrf-001.json"
        self.assertFalse(allowed_argv(command))


    def test_passive_framing_review_only_reads_local_json(self):
        command = ["python3", "scripts/analyze_http_framing.py", "--input", ".local/http-capture.json"]
        self.assertTrue(allowed_argv(command))
        self.assertEqual(passive_framing_args(command), {"input": ".local/http-capture.json"})
        self.assertFalse(allowed_argv(command[:-1] + ["/etc/passwd"]))
        self.assertFalse(allowed_argv(command[:-1] + ["../capture.json"]))
        race = ["python3", "scripts/analyze_race_capture.py", "--input", ".local/race-capture.json"]
        self.assertTrue(allowed_argv(race))
        self.assertFalse(allowed_argv(race[:-1] + ["/tmp/race.json"]))


    def test_per_engagement_database_paths_are_strictly_mapped(self):
        self.assertTrue(safe_db_argument(".local/state.sqlite3"))
        self.assertTrue(safe_db_argument(".local/engagements/vinted/state.sqlite3"))
        self.assertFalse(safe_db_argument(".local/engagements/../state.sqlite3"))
        self.assertFalse(safe_db_argument("/tmp/state.sqlite3"))

    def test_orchestrator_entrypoint_is_allowlisted_with_exact_arguments(self):
        command = ["python3", "scripts/run_orchestrator.py", "--db", ".local/state.sqlite3",
                   "--engagement-id", "eng-123", "--model", "claude-sonnet-4-5"]
        self.assertTrue(allowed_argv(command))
        self.assertEqual(orchestrator_args(command)["engagement_id"], "eng-123")
        self.assertFalse(allowed_argv(command + ["--extra"]))

    def test_rejects_arbitrary_commands(self):
        self.assertFalse(allowed_argv(["python3", "-c", "import os"]))
        self.assertFalse(allowed_argv(["nmap", "app.example.test"]))
        self.assertFalse(allowed_argv(["python3", "scripts/workflow.py", "--db", "/tmp/db", "status", "--engagement-id", "e"]))

    def test_active_database_state_blocks_workflow_mutations_even_if_local_config_is_false(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".local").mkdir()
            config = root / "engagement.local.json"
            config.write_text(json.dumps({
                "engagement_id": "eng-active",
                "rules_of_engagement": {"execution_enabled": False},
            }), encoding="utf-8")
            # sqlite3's own context manager only commits; it never closes the connection, which
            # on Windows keeps the file locked and breaks temp-dir cleanup. Close explicitly.
            with closing(sqlite3.connect(root / ".local" / "state.sqlite3")) as connection:
                connection.execute(
                    "CREATE TABLE engagements (engagement_id TEXT PRIMARY KEY, status TEXT)"
                )
                connection.execute(
                    "INSERT INTO engagements VALUES (?, ?)", ("eng-active", "active")
                )
                connection.commit()
            payload = {"tool_input": {
                "command": "python3 scripts/workflow.py --db .local/state.sqlite3 start --task-id task_1"
            }}
            output = io.StringIO()
            with patch("hooks.command_guard.ROOT", root), \
                 patch("hooks.command_guard.CONFIG", config), \
                 patch("hooks.command_guard.DB", ".local/state.sqlite3"), \
                 patch("sys.stdin", io.StringIO(json.dumps(payload))):
                with redirect_stdout(output):
                    with self.assertRaises(SystemExit):
                        main()
            self.assertIn('"permissionDecision": "deny"', output.getvalue())

    def test_hook_defaults_to_deny_on_unparseable_input(self):
        output = io.StringIO()
        with patch("sys.stdin", io.StringIO("not-json")):
            with redirect_stdout(output):
                with self.assertRaises(SystemExit) as raised:
                    main()
        self.assertEqual(raised.exception.code, 0)
        self.assertIn('"permissionDecision": "deny"', output.getvalue())

    def test_local_json_paths_are_confined(self):
        self.assertTrue(safe_local_json(".local/plan.json"))
        self.assertFalse(safe_local_json("../plan.json"))
        self.assertFalse(safe_local_json("/tmp/plan.json"))

    def test_every_allowlisted_kb_command_exists_in_cli(self):
        source = (Path(__file__).resolve().parents[1] / 'scripts' / 'knowledge_base.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        cli = {node.args[0].value for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'add_parser' and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)}
        self.assertEqual(KB_ALLOWED_SUBCOMMANDS, cli.intersection(KB_ALLOWED_SUBCOMMANDS))
        self.assertTrue(allowed_argv(['python3', 'scripts/knowledge_base.py', '--db', '.local/knowledge-base.sqlite3', 'show', '--document-id', 'KB-' + 'A'*16]))


class ToolCapabilityCommandTests(unittest.TestCase):
    """The third guarded entrypoint. A specialist reaching it still never reaches a binary.

    `scripts/run_tool_capability.py` makes the tool catalog callable, so its argv is pinned the
    same way `active_surface.py` and `active_http.py` are: fixed order, closed sets, bounded
    values, no unknown flags.
    """

    def _argv(self, *extra):
        return ["python", "scripts/run_tool_capability.py", "--db", ".local/state.sqlite3",
                "--engagement-id", "eng_1", "--task-id", "task_1",
                "--capability", "http_probing", "--target", "https://app.example.com/x",
                *extra]

    def _allowed(self, argv):
        with patch("hooks.command_guard.DB", ".local/state.sqlite3"):
            return allowed_argv(argv)

    def test_the_documented_form_is_allowed(self):
        self.assertTrue(self._allowed(self._argv()))
        self.assertTrue(self._allowed(self._argv("--max-profile", "safe")))

    def test_a_capability_outside_the_closed_set_is_refused(self):
        argv = self._argv()
        argv[9] = "shell_access"
        self.assertFalse(self._allowed(argv))

    def test_a_restricted_profile_cannot_be_requested(self):
        """RESTRICTED is never auto-selected, so it is not even spellable here."""
        self.assertFalse(self._allowed(self._argv("--max-profile", "restricted")))
        self.assertNotIn("restricted", TOOL_PROFILES)

    def test_a_target_carrying_shell_metacharacters_is_refused(self):
        for target in ("https://a;rm -rf /", "https://a$(id)", "https://a`id`",
                       "https://a|nc 1 1", "https://a" + chr(10) + "b"):
            argv = self._argv()
            argv[11] = target
            with self.subTest(target=target):
                self.assertFalse(self._allowed(argv))

    def test_unknown_and_duplicated_flags_are_refused(self):
        self.assertFalse(self._allowed(self._argv("--rce", "1")))
        self.assertFalse(self._allowed(self._argv("--max-profile", "safe",
                                                  "--max-profile", "passive")))

    def test_a_wordlist_outside_the_bounded_shape_is_refused(self):
        self.assertTrue(self._allowed(self._argv("--wordlist", "wordlists/common.txt")))
        for value in ("../../etc/passwd;id",
                      "C:" + chr(92) + "Windows" + chr(92) + "win.ini",
                      "list$(id).txt"):
            with self.subTest(value=value):
                self.assertFalse(self._allowed(self._argv("--wordlist", value)))

    def test_the_guard_and_the_script_agree_on_the_closed_sets(self):
        """Two copies of one rule drift. Three of the last review's findings were exactly that.

        The guard cannot import the script to validate a command, so it holds its own copy of
        the capability and profile sets. This reads the script's AST and requires equality, so
        the copies cannot disagree without failing here.
        """
        source = (Path(__file__).resolve().parents[1] / "scripts"
                  / "run_tool_capability.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        literals = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1                     and isinstance(node.targets[0], ast.Name)                     and node.targets[0].id in ("CAPABILITIES", "PROFILES"):
                literals[node.targets[0].id] = {
                    element.value for element in node.value.elts
                    if isinstance(element, ast.Constant)}
        self.assertEqual(literals["CAPABILITIES"], set(TOOL_CAPABILITIES))
        self.assertEqual(literals["PROFILES"], set(TOOL_PROFILES))

    def test_the_capabilities_are_ones_the_catalog_actually_declares(self):
        """A capability no tool offers would be a run that selects nothing and exits 0."""
        from core.tools.catalog import build_default_catalog
        declared = set()
        for tool in build_default_catalog().list():
            declared.update(tool.capabilities)
        self.assertEqual(set(TOOL_CAPABILITIES) - declared, set(),
                         "every allowlisted capability must be offered by a catalogued tool")


class UrlArgumentGuardTests(unittest.TestCase):
    """This hook validates a command STRING, so a URL argument is a shell-expansion surface.

    `--target-url` and `--callback-url` were checked with `startswith` alone, which admitted
    `https://a$(id)`: legal URL characters, and command substitution that bash performs before
    the script is handed the value. The rule is now one function used by every entrypoint that
    takes a URL, so a fourth cannot be added without it.
    """

    SHELL = ("$(id)", chr(96) + "id" + chr(96), "|nc 1 1", ";id", "&id", "&&id")

    def test_a_url_carrying_a_shell_construct_is_refused(self):
        for suffix in self.SHELL:
            with self.subTest(suffix=suffix):
                self.assertFalse(safe_url_argument("https://app.example.com/" + suffix))
                self.assertFalse(safe_url_argument("https://app" + suffix + ".example.com"))

    def test_ordinary_urls_are_still_accepted(self):
        for url in ("https://app.example.com", "https://app.example.com/",
                    "http://127.0.0.1:8080/a/b", "https://app.example.com/a?x=1,2#f",
                    "https://sub.domain.example.com/path/to~file.json"):
            with self.subTest(url=url):
                self.assertTrue(safe_url_argument(url))

    def test_https_can_be_required(self):
        self.assertTrue(safe_url_argument("https://cb.example.com", require_https=True))
        self.assertFalse(safe_url_argument("http://cb.example.com", require_https=True))

    def test_every_entrypoint_taking_a_url_refuses_a_shell_construct(self):
        """The regression test for the gap itself, driven through the validators, not the helper."""
        with patch("hooks.command_guard.DB", ".local/state.sqlite3"):
            surface = ["python", "scripts/active_surface.py", "--db", ".local/state.sqlite3",
                       "--engagement-id", "e", "--task-id", "t",
                       "--target-url", "https://app.local/", "--max-pages", "5",
                       "--max-depth", "1"]
            self.assertTrue(allowed_argv(surface), "the legitimate form must still pass")
            for suffix in self.SHELL:
                argv = list(surface)
                argv[9] = "https://app.local/" + suffix
                with self.subTest(entrypoint="active_surface.py", suffix=suffix):
                    self.assertFalse(allowed_argv(argv))

            tool = ["python", "scripts/run_tool_capability.py", "--db", ".local/state.sqlite3",
                    "--engagement-id", "e", "--task-id", "t",
                    "--capability", "http_probing", "--target", "https://app.local/"]
            self.assertTrue(allowed_argv(tool))
            for suffix in self.SHELL:
                argv = list(tool)
                argv[11] = "https://app.local/" + suffix
                with self.subTest(entrypoint="run_tool_capability.py", suffix=suffix):
                    self.assertFalse(allowed_argv(argv))


class RepositoryQaCommandTests(unittest.TestCase):
    """Repository QA is an *engineering* workflow, separate from an engagement (CLAUDE.md). The
    guard recognises exactly the commands README "Local checks" documents, and refuses even those
    whenever an engagement is active or that cannot be established."""

    DISCOVER = ["python3", "-m", "unittest", "discover", "-s", "tests"]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / ".local").mkdir()

    def engagements_db(self, status, *, path=None, schema=True):
        target = path or (self.root / ".local" / "state.sqlite3")
        target.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(target)) as connection:
            if schema:
                connection.execute("CREATE TABLE engagements (engagement_id TEXT PRIMARY KEY, status TEXT)")
                if status is not None:
                    connection.execute("INSERT INTO engagements VALUES (?, ?)", ("eng-1", status))
            connection.commit()
        return target

    def decide(self, command):
        payload = {"tool_input": {"command": command}}
        output = io.StringIO()
        with patch("hooks.command_guard.ROOT", self.root), \
             patch("hooks.command_guard.DB", ".local/state.sqlite3"), \
             patch("sys.stdin", io.StringIO(json.dumps(payload))):
            with redirect_stdout(output):
                try:
                    main()
                except SystemExit:
                    pass
        return output.getvalue()

    def test_the_documented_local_checks_are_recognised(self):
        for command in (
            self.DISCOVER, self.DISCOVER + ["-v"],
            ["python3", "-m", "unittest", "-v", "tests.test_command_guard"],
            ["python3", "-m", "unittest", "tests.test_core.CoreTests.test_x", "tests.test_evidence"],
            ["python3", "-m", "compileall", "-q", "core", "scripts", "tests", "hooks"],
            ["python3", "-m", "tests.test_pipeline_metrics"],
            ["python3", "scripts/run_discovery_benchmark.py"],
            ["python3", "scripts/run_discovery_benchmark.py", "--fail-on-false-positive"],
            ["python3", "scripts/run_discovery_benchmark.py", "--json-out", ".local/after.json"],
            ["python3", "scripts/run_discovery_benchmark.py", "--json-out", ".local/a.json",
             "--compare", ".local/b.json", "--max-cycles", "6"],
            ["python3", "scripts/run_discovery_benchmark.py", "--categories", "ssti", "xss"],
            ["python3", "scripts/run_lab_engagement.py"],
            ["python3", "scripts/run_lab_engagement.py", "--browser", "--require-all-claims"],
            ["python3", "scripts/run_lab_engagement.py", "--out-dir", ".local/lab-engagement",
             "--json-out", ".local/lab-engagement/record.json", "--max-cycles", "6"],
            ["python3", "scripts/validate_config.py"],
            ["python3", "scripts/validate_contracts.py"],
            ["python3", "scripts/validate_agent_tools.py"],
            ["python3", "scripts/validate_agent_contracts.py", "--check-docs"],
            ["python3", "scripts/skill_registry.py", "validate"],
        ):
            with self.subTest(command=" ".join(command)):
                self.assertIsNotNone(qa_args(command))
                self.assertTrue(allowed_argv(command))

    def test_nothing_outside_the_documented_set_becomes_a_qa_command(self):
        for command in (
            ["python3", "-c", "import os"],                                  # arbitrary code
            ["python3", "-m", "pytest"],                                     # a different runner
            ["python3", "-m", "unittest", "discover", "-s", "/etc"],         # a different tree
            ["python3", "-m", "unittest", "discover", "-s", "tests", "-p", "*.py"],
            ["python3", "-m", "unittest", "core.store"],                     # not a tests module
            ["python3", "-m", "unittest", "tests.test_x", "--", "-c"],
            ["python3", "-m", "unittest", "-v", "-v", "tests.test_x"],
            ["python3", "-m", "compileall", "-q", "/"],
            ["python3", "-m", "tests.lab"],
            ["python3", "scripts/skill_registry.py", "select"],              # mutating subcommand
            ["python3", "scripts/validate_config.py", "--db", ".local/state.sqlite3"],
            ["python3", "-m", "unittest", "tests.test_x.A.b.c.d"],           # beyond module.class.method
            # The benchmark's path-taking flags are confined like every other .local path here.
            ["python3", "scripts/run_discovery_benchmark.py", "--json-out", "/etc/out.json"],
            ["python3", "scripts/run_discovery_benchmark.py", "--json-out", "../out.json"],
            ["python3", "scripts/run_discovery_benchmark.py", "--compare", ".local/../x.json"],
            ["python3", "scripts/run_discovery_benchmark.py", "--json-out", ".local/out.txt"],
            ["python3", "scripts/run_discovery_benchmark.py", "--json-out"],   # value missing
            ["python3", "scripts/run_discovery_benchmark.py", "--max-cycles", "999"],
            ["python3", "scripts/run_discovery_benchmark.py", "--max-cycles", "x"],
            ["python3", "scripts/run_discovery_benchmark.py", "--categories"],  # no value
            ["python3", "scripts/run_discovery_benchmark.py", "--categories", "../etc"],
            ["python3", "scripts/run_discovery_benchmark.py", "--unknown-flag"],
            ["python3", "scripts/run_discovery_benchmark.py", "--json-out", ".local/a.json",
             "--json-out", ".local/b.json"],                                   # repeated flag
            # The lab engagement writes an engagement database and reports, so its output
            # directory is confined to `.local/` as tightly as the benchmark's JSON paths.
            ["python3", "scripts/run_lab_engagement.py", "--out-dir", "/tmp/out"],
            ["python3", "scripts/run_lab_engagement.py", "--out-dir", "reports"],
            ["python3", "scripts/run_lab_engagement.py", "--out-dir", ".local/../out"],
            ["python3", "scripts/run_lab_engagement.py", "--out-dir", ".local"],   # the root itself
            ["python3", "scripts/run_lab_engagement.py", "--out-dir"],             # value missing
            ["python3", "scripts/run_lab_engagement.py", "--json-out", ".local/record.txt"],
            ["python3", "scripts/run_lab_engagement.py", "--max-cycles", "0"],
            ["python3", "scripts/run_lab_engagement.py", "--compare", ".local/a.json"],
            ["python3", "scripts/run_lab_engagement.py", "--browser", "--browser"],
        ):
            with self.subTest(command=" ".join(command)):
                self.assertIsNone(qa_args(command))

    def test_qa_runs_without_any_engagement_config_or_database(self):
        decision = self.decide(" ".join(self.DISCOVER))
        self.assertIn('"permissionDecision": "allow"', decision)

    def test_qa_is_refused_while_an_engagement_is_active(self):
        self.engagements_db("active")
        decision = self.decide(" ".join(self.DISCOVER))
        self.assertIn('"permissionDecision": "deny"', decision)
        self.assertIn("Repository QA", decision)
        self.assertIn("engineering workflows are separate", decision)

    def test_qa_is_allowed_when_every_engagement_is_inactive(self):
        self.engagements_db("paused")
        self.assertIn('"permissionDecision": "allow"', self.decide(" ".join(self.DISCOVER)))

    def test_an_active_per_engagement_database_also_refuses_qa(self):
        self.engagements_db("paused")
        self.engagements_db("active", path=self.root / ".local" / "engagements" / "client" / "state.sqlite3")
        self.assertIn('"permissionDecision": "deny"', self.decide(" ".join(self.DISCOVER)))

    def test_an_unreadable_engagement_database_denies_rather_than_skips(self):
        self.engagements_db(None, schema=False)        # exists, but holds no engagements table
        decision = self.decide(" ".join(self.DISCOVER))
        self.assertIn('"permissionDecision": "deny"', decision)
        self.assertIn("Unable to establish", decision)

    def test_a_linked_state_directory_denies_qa(self):
        from tests.support import make_dir_link
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        (self.root / ".local").rmdir()
        make_dir_link(self.root / ".local", elsewhere)
        self.assertIn('"permissionDecision": "deny"', self.decide(" ".join(self.DISCOVER)))

    def test_qa_recognition_still_refuses_shell_metacharacters(self):
        self.assertIn('"permissionDecision": "deny"',
                      self.decide("python3 -m unittest discover -s tests; curl http://x/"))
        self.assertIn('"permissionDecision": "deny"',
                      self.decide("python3 -m unittest discover -s tests | tee /tmp/out"))


class PublishingCommandTests(unittest.TestCase):
    """Publishing code is an engineering workflow, separate from an engagement (CLAUDE.md), so git
    sits behind the same engagement gate as repository QA. `git push` is network-capable, which is
    why the gate applies to it too -- it reaches this repository's own remote, never a target."""

    BRANCH = "claude/witherhoard-capability-overhaul-qwnghy"

    def test_the_publishing_commands_are_recognised(self):
        for command in (
            ["git", "status", "--short"], ["git", "diff", "--stat"], ["git", "diff", "--cached"],
            ["git", "branch", "--show-current"], ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            ["git", "log", "--oneline", "-20"], ["git", "add", "-A"],
            ["git", "commit", "-F", ".local/commit-message.txt"],
            ["git", "checkout", "-b", "claude/x-y"],
            ["git", "push", "-u", "origin", "claude/x-y"],
            ["git", "fetch", "origin", "claude/x-y"],
            ["git", "merge", "--no-edit", "FETCH_HEAD"],
        ):
            with self.subTest(command=" ".join(command)):
                self.assertIsNotNone(git_args(command))
                self.assertTrue(allowed_argv(command))

    def test_plain_checkout_is_not_allowed_because_it_can_discard_work(self):
        """When no branch of that name exists git restores a PATH instead, so
        `git checkout core/store.py` would silently discard uncommitted changes. The hook cannot
        tell a branch from a path without resolving refs, so only `-b` is permitted."""
        for command in (["git", "checkout", "main"], ["git", "checkout", "core/store.py"],
                        ["git", "checkout", "README.md"], ["git", "checkout", "."]):
            with self.subTest(command=" ".join(command)):
                self.assertIsNone(git_args(command))
                self.assertFalse(allowed_argv(command))

    def test_push_or_branch_creation_cannot_target_main_or_master(self):
        """Nothing here checks which branch is currently out, and `add`/`commit` stay local until
        pushed -- so `push` (and, defensively, `checkout -b`) is the one place that must refuse the
        integration branch by name, case-insensitively, even with no force flag and even with no
        engagement active. Without this, an agent starting from the ambient `main` checkout could
        `add -A`, `commit -F`, then `push -u origin main` as a clean fast-forward -- landing a
        change directly on `main` without ever opening a PR for a human to review."""
        for command in (
            ["git", "push", "-u", "origin", "main"], ["git", "push", "-u", "origin", "Main"],
            ["git", "push", "-u", "origin", "MASTER"], ["git", "push", "-u", "origin", "master"],
            ["git", "checkout", "-b", "main"], ["git", "checkout", "-b", "Master"],
        ):
            with self.subTest(command=" ".join(command)):
                self.assertIsNone(git_args(command))
                self.assertFalse(allowed_argv(command))
        # A differently-named branch is still fine: this is about the two protected names, not
        # about disabling push/branch-creation generally.
        self.assertIsNotNone(git_args(["git", "push", "-u", "origin", "claude/some-branch"]))
        self.assertIsNotNone(git_args(["git", "checkout", "-b", "claude/some-branch"]))

    def test_a_linked_commit_message_file_is_refused(self):
        """The file's contents become a commit message and are then pushed, so a symlink at
        `.local` or at the file would copy whatever it points at into a published commit."""
        from tests.support import make_dir_link
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            elsewhere = root / "elsewhere"
            elsewhere.mkdir()
            (elsewhere / "m.txt").write_text("secret", encoding="utf-8")
            command = ["git", "commit", "-F", ".local/m.txt"]
            with patch("hooks.command_guard.ROOT", root):
                (root / ".local").mkdir()
                (root / ".local" / "m.txt").write_text("real", encoding="utf-8")
                self.assertIsNotNone(git_args(command))
                (root / ".local" / "m.txt").unlink()
                (root / ".local").rmdir()
                make_dir_link(root / ".local", elsewhere)
                self.assertIsNone(git_args(command), "a junction at .local must not pass")

    def test_history_rewriting_and_hook_bypassing_git_is_refused(self):
        for command in (
            ["git", "commit", "--no-verify", "-F", ".local/m.txt"],   # bypasses the pre-commit hook
            ["git", "commit", "--amend", "-F", ".local/m.txt"],       # rewrites history
            ["git", "push", "-u", "origin", "--force"],
            ["git", "push", "--force", "-u", "origin", "main"],
            ["git", "reset", "--hard", "HEAD~1"],
            ["git", "rebase", "-i", "main"],
            ["git", "remote", "add", "evil", "https://example.test/x.git"],
            ["git", "config", "core.hooksPath", "/dev/null"],
            ["git", "-c", "core.hooksPath=/dev/null", "commit", "-F", ".local/m.txt"],
            ["git", "-C", "/etc", "status"],
            ["git", "--git-dir", "/tmp/x", "status"],
            ["git", "clean", "-fdx"],
            ["git", "checkout", "--", "."],
            ["git", "push", "-u", "upstream", "main"],                # a different remote
            ["git", "push"],                                          # unqualified
            ["git", "commit", "-m", "inline message"],                # not a confined file
            ["git", "commit", "-F", "/etc/passwd"],
            ["git", "commit", "-F", "../m.txt"],
            ["git", "commit", "-F", ".local/m.json"],                 # wrong suffix
            ["git", "add", "/etc/passwd"],
            ["git", "checkout", "-b", "--help"],
            ["git"],
            ["git", "--exec-path=/tmp/evil", "status"],       # relocates git's subcommands
            ["git", "status", "--exec-path"],
            ["git", "commit", "--no-verify", "-F", ".local/m.txt"],
            ["git", "commit", "-n", "-F", ".local/m.txt"],    # the short form of --no-verify
            ["git", "push", "-u", "origin", "--force-with-lease"],
            ["git", "push", "-u", "origin", "main:main"],     # a refspec, not a branch
            ["git", "push", "-u", "origin", "-b"],
            ["git", "stash", "drop"],
            # The rejected-push recovery is fetch + merge only: anything that could rewrite or
            # discard history stays out, including the conveniences that wrap it.
            ["git", "pull"],
            ["git", "pull", "origin", "main"],
            ["git", "rebase", "origin/main"],
            ["git", "reset", "origin/main"],
            ["git", "merge", "origin/main"],                  # not the FETCH_HEAD shape
            ["git", "merge", "--no-edit", "main"],
            ["git", "merge", "--squash", "FETCH_HEAD"],
            ["git", "merge", "--no-edit", "FETCH_HEAD", "--strategy=ours"],
            ["git", "fetch", "origin"],                       # must name the branch
            ["git", "fetch", "upstream", "main"],             # a different remote
            ["git", "fetch", "--all"],
            ["git", "update-ref", "refs/heads/main", "HEAD"],
            ["git", "symbolic-ref", "HEAD", "refs/heads/x"],
            ["git", "filter-branch"],
            ["git", "checkout", "-b", "/absolute"],
        ):
            with self.subTest(command=" ".join(command)):
                self.assertIsNone(git_args(command))
                self.assertFalse(allowed_argv(command))

    def test_git_is_refused_while_an_engagement_is_active(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".local").mkdir()
            with closing(sqlite3.connect(root / ".local" / "state.sqlite3")) as connection:
                connection.execute("CREATE TABLE engagements (engagement_id TEXT, status TEXT)")
                connection.execute("INSERT INTO engagements VALUES (?, ?)", ("e", "active"))
                connection.commit()
            output = io.StringIO()
            payload = {"tool_input": {"command": "git push -u origin " + self.BRANCH}}
            with patch("hooks.command_guard.ROOT", root), \
                 patch("hooks.command_guard.DB", ".local/state.sqlite3"), \
                 patch("sys.stdin", io.StringIO(json.dumps(payload))):
                with redirect_stdout(output):
                    try:
                        main()
                    except SystemExit:
                        pass
            self.assertIn('"permissionDecision": "deny"', output.getvalue())
            self.assertIn("Publishing (git)", output.getvalue())


class LinkAndJunctionGuardTests(unittest.TestCase):
    """``Path.is_symlink()`` is False for a Windows junction (``mklink /J``, no privilege needed), so a junction at
    ``.local`` used to pass the guard. The hook keeps a self-contained copy of the helper (it must not import project
    code: a crashed hook does not block the call), and these tests pin that copy to ``core.pathsafe``."""

    VALID = ["python3", "scripts/active_http.py", "--db", ".local/state.sqlite3", "--engagement-id", "eng-1",
             "--task-id", "task-1", "--request-file", ".local/requests/request-1.json"]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.elsewhere = self.root / "elsewhere"
        self.elsewhere.mkdir()
        self.config = self.root / "engagement.local.json"
        self.config.write_text("{}", encoding="utf-8")

    def patched(self):
        from contextlib import ExitStack
        stack = ExitStack()
        stack.enter_context(patch("hooks.command_guard.ROOT", self.root))
        stack.enter_context(patch("hooks.command_guard.CONFIG", self.config))
        stack.enter_context(patch("hooks.command_guard.DB", ".local/state.sqlite3"))
        return stack

    def test_the_hooks_copy_agrees_with_the_core_helper(self):
        from core.pathsafe import is_link_like
        from hooks.command_guard import _is_link_like
        from tests.support import make_dir_link
        regular_dir = self.root / "dir"
        regular_dir.mkdir()
        regular_file = self.root / "file.txt"
        regular_file.write_text("x", encoding="utf-8")
        link = self.root / "link"
        make_dir_link(link, self.elsewhere)
        for path in (regular_dir, regular_file, link, self.root / "missing", self.root / "link" / "child"):
            with self.subTest(path=path.name):
                self.assertEqual(_is_link_like(path), is_link_like(path))
        self.assertTrue(_is_link_like(link))
        self.assertFalse(_is_link_like(regular_dir))

    def test_a_linked_state_directory_is_refused_and_a_real_one_is_accepted(self):
        from hooks.command_guard import safe_db_argument
        from tests.support import make_dir_link
        with self.patched():
            (self.root / ".local").mkdir()
            self.assertTrue(safe_db_argument(".local/state.sqlite3"))
            self.assertTrue(allowed_argv(self.VALID))
        (self.root / ".local").rmdir()
        make_dir_link(self.root / ".local", self.elsewhere)
        with self.patched():
            self.assertFalse(safe_db_argument(".local/state.sqlite3"))
            self.assertFalse(allowed_argv(self.VALID), "a junction at .local must not pass the broker command guard")

    def test_a_linked_config_directory_is_refused(self):
        from hooks.command_guard import safe_db_argument
        from tests.support import make_dir_link
        (self.root / ".local").mkdir()
        make_dir_link(self.root / "config", self.elsewhere)
        with self.patched():
            self.assertFalse(safe_db_argument(".local/state.sqlite3"))


if __name__ == "__main__":
    unittest.main()
