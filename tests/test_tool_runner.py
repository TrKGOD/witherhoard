"""The caller that makes the tool catalog reachable, and the gates that make it safe.

The catalog, the adapters, the parsers, the profile policy and the worker broker were all real
and all tested; nothing invoked them, so the registry's breadth bought no capability. These
tests cover the caller -- and they lean on the refusals rather than the happy path, because a
catalogued tool is a subprocess that does its own networking and therefore sits outside every
control `core/active_executor.py` applies.
"""
import json
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from core.store import StateStore
from core.tools.catalog import build_default_catalog
from core.tools import ACTIVE_CONTROLLED, ProfilePolicy, SAFE, ToolDefinition
from core.tools.registry import ToolRegistry
from core.tools.runner import (EGRESS_ATTESTATION, REQUEST_BUDGET_ATTESTATION,
                               TOOL_EXECUTION_CLASS, CapabilityRunner, ToolRunError,
                               _extract_tool_version)
from core.workers import ContainerWorkerBackend
from core.workers.tools import ToolSpec
from scripts.migrate import migrate
from tests.support import finalize_fake_cli

PY = sys.executable
DIGEST = "sha256:" + "ab" * 32

#: Loopback, explicitly in scope as a single address, so `EgressPolicy` admits it and the tests
#: never touch DNS or a network. The egress rule being exercised is the real one.
LOOPBACK_SCOPE = {"allowed_domains": [], "allowed_http_ports": [80, 443],
                  "allowed_applications": [], "allowed_ips": ["127.0.0.1"],
                  "allowed_cidrs": [], "excluded_assets": []}

APPROVED = {"execution_enabled": True, "authorization_verified": True,
            "allowed_test_classes": ["http-read-only", TOOL_EXECUTION_CLASS],
            EGRESS_ATTESTATION: True, REQUEST_BUDGET_ATTESTATION: True}


def _rules(**overrides):
    merged = dict(APPROVED)
    merged.update(overrides)
    return merged


class ToolVersionProbeTests(unittest.TestCase):
    def test_common_explicit_version_formats(self):
        self.assertEqual(_extract_tool_version("httpx version v1.2.3"), "1.2.3")
        self.assertEqual(_extract_tool_version("ffuf version: 2.1.0"), "2.1.0")
        self.assertEqual(_extract_tool_version("v3.4.5"), "3.4.5")
        self.assertIsNone(_extract_tool_version("usage: tool --version"))


class RunnerBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self.tmp.name)
        db = str(self.root / "state.sqlite3")
        migrate(db)
        self.store = StateStore(db)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self._close)

    def _close(self):
        try:
            self.store.close()
        except Exception:
            pass

    def vaulted(self, evidence_id) -> str:
        """The vault's copy of a run's output, read back the way any consumer would."""
        from core.evidence import EvidenceVault
        payload = EvidenceVault(self.store, self.root).read(evidence_id)
        return payload.decode("utf-8", "replace") if isinstance(payload, bytes) else str(payload)

    def runner(self, *, scope=None, rules=None, registry=None, worker_manager=None,
               backend=None):
        """A runner over one engagement. `workflow` is a stub of exactly what it reads."""
        engagement = "eng"
        self.store.create_engagement(
            engagement, "AUTH", scope if scope is not None else LOOPBACK_SCOPE,
            rules if rules is not None else _rules(), status="active")
        workflow = types.SimpleNamespace(store=self.store, project_root=self.root)
        return CapabilityRunner(workflow, engagement, project_root=self.root,
                                registry=registry, worker_manager=worker_manager,
                                backend=backend)


class EngagementGateTests(RunnerBase):
    """One refusal, at engagement level, naming the thing the operator has to change.

    The equivalent condition for brokered HTTP is discovered per request manifest, deep inside
    plan validation, and reported as `Invalid or out-of-scope active request manifest <path>:
    ...` -- so one missing test class reads as a wall of per-URL failures and hides the single
    fix. These assert the shape of the message as much as the refusal.
    """

    def test_nothing_runs_until_execution_is_enabled(self):
        result = self.runner(rules=_rules(execution_enabled=False)).run(
            "http_probing", target="127.0.0.1", task_id="t1")
        self.assertEqual(result["refused"], "engagement_execution_not_enabled")
        self.assertEqual(result["runs"], [], "no tool may be attempted")

    def test_nothing_runs_until_authorization_is_verified(self):
        result = self.runner(rules=_rules(authorization_verified=False)).run(
            "http_probing", target="127.0.0.1", task_id="t1")
        self.assertEqual(result["refused"], "engagement_authorization_not_verified")

    def test_running_a_tool_needs_its_own_test_class(self):
        """Approving brokered read-only HTTP is not approving third-party binaries."""
        result = self.runner(rules=_rules(allowed_test_classes=["http-read-only"])).run(
            "http_probing", target="127.0.0.1", task_id="t1")
        self.assertEqual(result["refused"],
                         "tool_execution_not_an_allowed_test_class:" + TOOL_EXECUTION_CLASS)
        self.assertIn(TOOL_EXECUTION_CLASS, result["refused"],
                      "the refusal must name the class the operator has to add")


class ScopeGateTests(RunnerBase):
    """A subprocess never reaches `_resolve_and_authorize`, so scope is enforced here instead."""

    def test_a_target_outside_the_declared_assets_is_refused(self):
        scope = dict(LOOPBACK_SCOPE, allowed_domains=["app.local"], allowed_ips=[])
        result = self.runner(scope=scope).run(
            "http_probing", target="https://evil.example/x", task_id="t1")
        self.assertEqual(result["refused"], "target_outside_engagement_assets")

    def test_an_engagement_with_no_assets_can_target_nothing(self):
        scope = dict(LOOPBACK_SCOPE, allowed_ips=[], allowed_domains=[])
        result = self.runner(scope=scope).run("http_probing", target="127.0.0.1", task_id="t1")
        self.assertEqual(result["refused"], "engagement_declares_no_assets")

    def test_a_covering_cidr_does_not_authorize_a_metadata_address(self):
        """`EgressPolicy`'s own rule, reached through the runner rather than restated in it.

        A metadata service is reachable only by an exact single-address entry. A tool pointed at
        one by a covering CIDR is the cloud-credential theft path, and it is refused here before
        any process starts.
        """
        scope = dict(LOOPBACK_SCOPE, allowed_ips=[], allowed_cidrs=["169.254.0.0/16"])
        result = self.runner(scope=scope).run(
            "http_probing", target="169.254.169.254", task_id="t1")
        self.assertTrue(str(result["refused"]).startswith("destination_denied:"), result["refused"])
        self.assertEqual(result["runs"], [])

    def test_a_target_with_no_host_is_refused(self):
        result = self.runner().run("http_probing", target="   ", task_id="t1")
        self.assertEqual(result["refused"], "no_target_given")


class IsolationGateTests(RunnerBase):
    """Checking the argument cannot bound where the process goes next."""

    def _network_registry(self):
        """A synthetic tool declaring the network, so the gate is tested and not an install."""
        registry = ToolRegistry()
        registry.register(ToolDefinition(
            tool_id="synth-net", name="synthetic", category="recon", version="x",
            spec=ToolSpec("synth-net", "x", "x", "x", command=(PY, "-c", "print('x')"),
                          timeout_seconds=15, max_output_bytes=10000),
            capabilities=("http_probing",), execution_profile=SAFE, binary=None,
            network="egress_allowlist", parser="httpx", status="lab_tested"))
        return registry

    def test_a_network_tool_is_refused_without_a_request_budget_attestation(self):
        runner = self.runner(rules=_rules(**{REQUEST_BUDGET_ATTESTATION: False}),
                             registry=self._network_registry())
        result = runner.run("http_probing", target="127.0.0.1", task_id="t1")
        self.assertEqual(result["ran"], [])
        self.assertEqual(result["refused"], "tool_request_budget_not_attested")
        self.assertEqual(result["rejected"][0]["reason"], "tool_request_budget_not_attested")

    def test_a_network_tool_is_refused_without_an_egress_attestation(self):
        """Every tool in the default catalog declares `egress_allowlist`, so this is all of them.

        `docs/ISOLATED_EXECUTION.md` already names the default-deny ruleset a deployment
        prerequisite whenever a tool gets any network access. The framework cannot verify a host
        firewall from inside a process, so the operator attests to it -- and the absence of an
        attestation is a refusal, not a warning.
        """
        runner = self.runner(rules=_rules(**{EGRESS_ATTESTATION: False}),
                             registry=self._network_registry())
        result = runner.run("http_probing", target="127.0.0.1", task_id="t1")
        self.assertIsNone(result["refused"], "the engagement and target gates both passed")
        self.assertTrue(result["runs"], "the tool was selected, then refused by the gate")
        for run in result["runs"]:
            self.assertFalse(run["ran"])
            self.assertEqual(run["reason"], "egress_controls_not_attested:" + EGRESS_ATTESTATION)

    def test_the_attestation_does_not_substitute_for_a_container(self):
        """Necessary, never sufficient -- and this is the honest end state on a host without one.

        With the attestation present the gate passes, and `WorkerManager(require_isolation=True)`
        then refuses to construct over the subprocess backend. So on a machine with no container
        runtime a network tool still does not run, and says so, rather than quietly executing
        unsandboxed because an operator ticked a box.
        """
        runner = self.runner(rules=_rules(), registry=self._network_registry())
        result = runner.run("http_probing", target="127.0.0.1", task_id="t1")
        self.assertIsNone(result["refused"])
        run = result["runs"][0]
        self.assertFalse(run["ran"])
        self.assertEqual(run["reason"], "execution_refused")
        self.assertIn("container", run["detail"]["error"].lower())

    def test_only_url_normalization_is_local_only(self):
        """Network tools require container egress controls; URO is a local stdin filter."""
        from core.tools.catalog import build_default_catalog
        registry = build_default_catalog()
        locals_only = [tool.tool_id for tool in registry.list() if tool.network == "none"]
        self.assertEqual(locals_only, ["uro"])
        self.assertEqual(registry.get("uro").spec.network, "none")

    def test_a_local_only_tool_needs_no_attestation(self):
        """`network="none"` computes locally; there is no egress to contain."""
        registry = ToolRegistry()
        registry.register(ToolDefinition(
            tool_id="local-calc", name="local", category="recon", version="x",
            spec=ToolSpec("local-calc", "x", "x", "x", command=(PY, "-c", "print('api.app')"),
                          timeout_seconds=15, max_output_bytes=10000),
            capabilities=("subdomain_discovery",), execution_profile=SAFE, binary=None,
            network="none", parser="subfinder", status="lab_tested"))
        runner = self.runner(rules=_rules(**{EGRESS_ATTESTATION: False}), registry=registry)
        self.assertIsNone(runner._isolation_gate(registry.get("local-calc")))


class SyntheticRunTests(RunnerBase):
    """The whole path, with a local stand-in: selected, run, parsed, stored as an observation.

    The stand-in declares `network="none"` and really does need no network, so this proves the
    wiring without weakening the gate that the catalogued tools face.
    """

    def _registry(self, program, *, parser="httpx", profile=SAFE, params=()):
        registry = ToolRegistry()
        registry.register(ToolDefinition(
            tool_id="synth", name="synthetic", category="recon", version="x",
            spec=ToolSpec("synth", "x", "x", "x", command=(PY, "-c", program), params=tuple(params),
                          timeout_seconds=15, max_output_bytes=100000),
            capabilities=("http_probing",), execution_profile=profile, binary=None,
            network="none", parser=parser, status="lab_tested"))
        return registry

    def test_output_becomes_an_observation_and_never_a_finding(self):
        program = ("import json; print(json.dumps({'url':'https://127.0.0.1/','status_code':200,"
                   "'title':'API','tech':['nginx']}))")
        runner = self.runner(registry=self._registry(program))
        result = runner.run("http_probing", target="127.0.0.1", task_id="t1")
        self.assertIsNone(result["refused"])
        self.assertEqual(result["ran"], ["synth"])
        run = result["runs"][0]
        self.assertEqual(run["exit_status"], 0)
        self.assertEqual(len(run["observation_ids"]), 1)

        rows = self.store.connection.execute(
            "SELECT observation_type,disposition,vulnerability_class FROM tool_observations "
            "WHERE engagement_id=?", ("eng",)).fetchall()
        self.assertEqual([r["observation_type"] for r in rows], ["http_service"])
        self.assertEqual([r["disposition"] for r in rows], ["DETECTED"],
                         "structure is DETECTED; a tool cannot mint a confirmed finding")
        findings = self.store.connection.execute(
            "SELECT COUNT(*) FROM findings WHERE engagement_id=?", ("eng",)).fetchone()[0]
        self.assertEqual(findings, 0, "no tool run may create a finding row")

    def test_a_scanner_lead_is_stored_as_a_candidate(self):
        program = ("import json; print(json.dumps({'template-id':'exposed-env',"
                   "'info':{'severity':'high'},'matched-at':'https://127.0.0.1/.env'}))")
        registry = self._registry(program, parser="nuclei", profile=ACTIVE_CONTROLLED)
        registry.get("synth").vulnerability_classes = ("exposure",)
        result = self.runner(registry=registry).run(
            "http_probing", target="127.0.0.1", task_id="t1")
        rows = self.store.connection.execute(
            "SELECT disposition,vulnerability_class,severity_candidate FROM tool_observations "
            "WHERE engagement_id=?", ("eng",)).fetchall()
        self.assertTrue(result["ran"])
        self.assertEqual([r["disposition"] for r in rows], ["CANDIDATE"],
                         "a scanner lead is a candidate, and confirmation is a separate job")
        self.assertEqual(rows[0]["severity_candidate"], "high")

    def test_a_parameter_with_no_known_value_is_refused_not_guessed(self):
        """ffuf needs a wordlist this framework does not ship. Guessing a path is a silent no-op."""
        from core.workers.tools import ToolParam
        registry = self._registry("print('x')", params=(
            ToolParam("wordlist", pattern=r"[A-Za-z0-9._/\\-]{1,1000}"),))
        runner = self.runner(registry=registry)
        with self.assertRaises(ToolRunError) as caught:
            runner._params_for(registry.get("synth"), "127.0.0.1", wordlist=None)
        self.assertIn("wordlist", str(caught.exception))
        result = runner.run("http_probing", target="127.0.0.1", task_id="t1")
        self.assertEqual([r["reason"] for r in result["runs"]], ["parameters_unavailable"])

    def test_the_target_reaches_the_tool_as_its_declared_parameter(self):
        """A url parameter gets a URL, a domain parameter gets the host. No other value is passed."""
        from core.workers.tools import ToolParam
        registry = self._registry("print('x')", params=(
            ToolParam("domain", pattern=r"[A-Za-z0-9._-]{1,253}"),))
        params = self.runner(registry=registry)._params_for(
            registry.get("synth"), "https://127.0.0.1:8443/path?q=1", wordlist=None)
        self.assertEqual(params, {"domain": "127.0.0.1"})


#: A fake ``docker`` that records the argv it was given and answers the subcommands the backend
#: uses. ``run`` emits one recorded real httpx ``-json`` line, so the output travels through the
#: real registered httpx parser rather than a stand-in of one.
#:
#: The log path and the canned output are baked into the script's own source rather than passed
#: in the environment, because `SubprocessWorkerBackend` runs every child under
#: `_scrubbed_env`: PATH, HOME, TMPDIR and a few OS variables survive and everything else is
#: dropped, by design. An env-carried fake therefore logged nothing and printed nothing, and a
#: happy-path assertion on `ran` would not have noticed.
FAKE_DOCKER = """#!%(python)s
import json, sys
LOG = %(log)s
OUT = %(out)s
PRESENT = %(present)s
args = sys.argv[1:]
with open(LOG, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + chr(10))
command = args[0] if args else ""
if command == "version":
    print("27.0.1")
elif command == "run":
    # A presence probe is the only run whose argv contains "which"; the tool's own argv never
    # does. The fake answers for the IMAGE, which is the question the registry now asks.
    if "which" in args:
        wanted = args[args.index("which") + 1]
        if wanted in PRESENT:
            print("/usr/local/bin/" + wanted)
        else:
            sys.exit(1)
    else:
        sys.stdout.write(OUT + chr(10))
elif command == "image":
    print("[]")
elif command == "ps":
    print("")
"""

#: One line of real httpx ``-json`` output, trimmed to the keys the parser reads.
HTTPX_LINE = json.dumps({"url": "http://127.0.0.1", "status_code": 200, "title": "Example API",
                         "webserver": "nginx/1.24.0", "tech": ["nginx", "PHP"],
                         "content_length": 1256})


class ContainerizedRunTests(RunnerBase):
    """The path a catalogued tool really takes, which nothing exercised until now.

    Every other test here asserts a refusal, and `SyntheticRunTests` runs a `network="none"`
    stand-in on the subprocess backend. Neither touches the containerized path: the one the
    whole gate stack exists to funnel tools into, and the one that was therefore asserted
    nowhere -- not here, and not in CI, whose `container-isolation` job ran only
    `tests.test_container_integration` and `tests.test_worker_hardening`.

    Docker itself is faked, exactly as `tests/test_worker_hardening.py` fakes it: that proves
    our command construction, execution, parsing and storage. What the kernel and the runtime
    really do with those flags is `tests/test_tool_runner_container.py`, against a real runtime.
    """

    EGRESS_NET = "wh-egress-under-test"

    #: What the fake image has on its PATH. The point of gap #15 is that this, and not the
    #: orchestrator's PATH, is what decides whether a containerized tool can run.
    IMAGE_TOOLS = ("httpx",)

    def setUp(self):
        super().setUp()
        self.log = self.root / "docker-calls.log"
        self.write_fake(self.IMAGE_TOOLS)

    def write_fake(self, present):
        fake = self.root / "docker"
        fake.write_text(FAKE_DOCKER % {"python": PY, "log": json.dumps(str(self.log)),
                                       "out": json.dumps(HTTPX_LINE),
                                       "present": json.dumps(list(present))}, encoding="utf-8")
        self.docker = finalize_fake_cli(fake)

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()
                if line.strip()]

    def runs(self):
        return [call for call in self.calls() if call and call[0] == "run"]

    def probes(self):
        """Presence probes: `which <binary>`, which is how the image is asked about a tool."""
        return [call for call in self.runs() if "which" in call]

    def tool_runs(self):
        return [call for call in self.runs() if "which" not in call]

    def docker_run(self):
        """The one container that ran the tool, asserted to be the only one."""
        runs = self.tool_runs()
        self.assertEqual(len(runs), 1, "exactly one tool container should have been started")
        return runs[0]

    def backend(self, **kwargs):
        kwargs.setdefault("egress_network", self.EGRESS_NET)
        kwargs.setdefault("docker_bin", self.docker)
        return ContainerWorkerBackend("witherhoard/tool@" + DIGEST, **kwargs)

    def catalog_runner(self, *, backend=None, rules=None):
        """A runner over the REAL default catalog, with httpx present **in the image**.

        Nothing is patched to arrange that. The registry asks the image, the image is the fake
        docker, and `IMAGE_TOOLS` is its inventory -- so the fixture answers the question gap
        #15 says is the right one, and the whole path from selection to parsing is the real one.
        """
        return self.runner(registry=build_default_catalog(), rules=rules,
                           backend=backend if backend is not None else self.backend())

    # -- the whole path --------------------------------------------------------------------
    def test_a_catalogued_tool_runs_in_a_container_and_its_output_becomes_an_observation(self):
        """Gates passed -> container started -> real argv -> real parser -> DETECTED, no finding."""
        result = self.catalog_runner().run("http_probing", target="http://127.0.0.1",
                                           task_id="t1")
        self.assertIsNone(result["refused"])
        self.assertEqual(result["ran"], ["httpx"], result["runs"])
        run = result["runs"][0]
        self.assertEqual(run["exit_status"], 0)
        self.assertEqual(run["reason"], None)
        # The worker is torn down after every run -- its directory, and the artifact in it,
        # are gone. The output has to have left for the vault before that, with a digest.
        evidence = run["detail"]["evidence"]
        self.assertTrue(evidence and evidence["evidence_id"], run["detail"])
        self.assertEqual(len(evidence["sha256"]), 64)
        self.assertIn("nginx", self.vaulted(evidence["evidence_id"]))

        rows = self.store.connection.execute(
            "SELECT observation_type,disposition,asset_reference,data_json FROM "
            "tool_observations WHERE engagement_id=?", ("eng",)).fetchall()
        self.assertEqual([r["observation_type"] for r in rows], ["http_service"])
        self.assertEqual([r["disposition"] for r in rows], ["DETECTED"],
                         "a tool that ran in a container still cannot mint a finding")
        # The container's stdout really did reach the registered httpx parser: these values
        # exist nowhere but in the recorded line the fake printed.
        data = json.loads(rows[0]["data_json"])
        self.assertEqual(data.get("status"), 200, data)
        self.assertEqual(data.get("title"), "Example API", data)
        self.assertEqual(data.get("technologies"), ["nginx", "PHP"], data)
        findings = self.store.connection.execute(
            "SELECT COUNT(*) FROM findings WHERE engagement_id=?", ("eng",)).fetchone()[0]
        self.assertEqual(findings, 0, "no tool run may create a finding row")

    def test_the_container_carries_the_isolation_flags_and_the_operator_egress_network(self):
        """The flags are the isolation. A run that silently dropped them would still pass above."""
        self.catalog_runner().run("http_probing", target="http://127.0.0.1", task_id="t1")
        argv = self.docker_run()
        for flag in ("--rm", "--init", "--read-only", "--cap-drop=ALL", "no-new-privileges",
                     "--user", "--pids-limit", "--memory"):
            self.assertIn(flag, argv, flag + " is part of the isolation and must be present")
        self.assertEqual(argv[argv.index("--pull") + 1], "never",
                         "an image is never pulled at execution time")
        self.assertEqual(argv[argv.index("--network") + 1], self.EGRESS_NET,
                         "a network tool must run on the operator-provisioned egress network")
        self.assertEqual(argv.count("--network"), 1, "one network decision, not two")
        mount = argv[argv.index("--mount") + 1]
        self.assertTrue(mount.endswith(",dst=/evidence,ro"), mount)

    def test_the_tool_sees_exactly_its_own_argv_after_the_image(self):
        """No shell, no extra arguments, and the target reaches it as one argv element."""
        self.catalog_runner().run("http_probing", target="http://127.0.0.1", task_id="t1")
        argv = self.docker_run()
        image_at = next(i for i, token in enumerate(argv) if token.startswith("witherhoard/tool@"))
        self.assertEqual(argv[image_at + 1:],
                         ["httpx", "-json", "-silent", "-u", "http://127.0.0.1", "-sc", "-cl",
                          "-title", "-server", "-td", "-location", "-ip", "-rt", "-ct", "-irh",
                          "-tls-grab", "-threads", "2", "-timeout", "5", "-retries", "1", "-rl", "2"])

    # -- what the container path must still refuse -----------------------------------------
    def test_a_plain_bridge_network_is_never_used_as_a_substitute(self):
        """No operator-provisioned egress network -> refused, not "well, bridge then".

        Default bridge networking is unrestricted, so accepting it would make the attestation
        and this whole gate cosmetic: the tool would have the host's full outbound reach.
        """
        result = self.catalog_runner(backend=self.backend(egress_network=None)).run(
            "http_probing", target="http://127.0.0.1", task_id="t1")
        self.assertIsNone(result["refused"], "the refusal belongs to the tool, not the target")
        run = result["runs"][0]
        self.assertFalse(run["ran"])
        self.assertEqual(run["reason"], "execution_refused")
        self.assertIn("egress network", run["detail"]["error"])
        self.assertEqual(self.tool_runs(), [],
                         "no tool may be started when the network cannot be contained")
        self.assertTrue(self.probes(), "the presence probe itself needs no egress and still ran")

    def test_a_mismatched_registration_cannot_escape_the_isolation_gate(self):
        """`ToolDefinition.network` and `ToolSpec.network` are two fields, and one of them wins.

        `WorkerManager` hands the backend `spec.network`. A definition declaring "none" over a
        spec declaring "egress_allowlist" used to skip the attestation and the container
        requirement, then run on `SubprocessWorkerBackend` -- which accepts the network argument
        and ignores it -- so a typo bought unbounded host network access. The gate now takes the
        stricter of the two.
        """
        registry = ToolRegistry()
        registry.register(ToolDefinition(
            tool_id="mismatched", name="mismatched", category="recon", version="x",
            spec=ToolSpec("mismatched", "x", "x", "x", command=(PY, "-c", "print('x')"),
                          network="egress_allowlist", timeout_seconds=15, max_output_bytes=10000),
            capabilities=("http_probing",), execution_profile=SAFE, binary=None,
            network="none", parser="httpx", status="lab_tested"))
        definition = registry.get("mismatched")
        self.assertTrue(CapabilityRunner._touches_network(definition))

        runner = self.runner(registry=registry, rules=_rules(**{EGRESS_ATTESTATION: False}))
        result = runner.run("http_probing", target="127.0.0.1", task_id="t1")
        self.assertEqual([r["reason"] for r in result["runs"]],
                         ["egress_controls_not_attested:" + EGRESS_ATTESTATION],
                         "the spec's network access must be gated like any other")

    def test_every_run_releases_its_worker_and_keeps_its_evidence(self):
        """Two runs used to be the lifetime maximum for an engagement.

        `run` provisioned a worker per tool and never tore it down, so after
        `max_active_workers_per_engagement` (2) every further run was refused for good with
        "Per-engagement active worker limit reached" -- the feature worked twice. Tearing the
        worker down deletes its directory, so the two halves of this are one fix: the output
        must reach the vault before the worker goes.
        """
        runner = self.catalog_runner()
        evidence = []
        for index in range(4):
            result = runner.run("http_probing", target="http://127.0.0.1",
                                task_id="t" + str(index))
            run = result["runs"][0]
            self.assertTrue(run["ran"], (index, run))
            evidence.append(run["detail"]["evidence"]["evidence_id"])

        self.assertEqual(len(set(evidence)), 4, "each run's output is its own evidence")
        for evidence_id in evidence:
            self.assertIn("nginx", self.vaulted(evidence_id),
                          "the artifact outlives the worker that produced it")
        held = self.store.connection.execute(
            "SELECT COUNT(*) FROM worker_executions WHERE engagement_id=? "
            "AND status IN ('provisioned','running')", ("eng",)).fetchone()[0]
        self.assertEqual(held, 0, "no worker may still hold a slot once its run has finished")

    # -- gap #15: availability is a question about the machine that will run the tool ------
    def test_the_image_is_asked_about_a_containerized_tool_not_the_host(self):
        """The probe runs `which` on the image, with no network, before anything is selected."""
        self.catalog_runner().run("http_probing", target="http://127.0.0.1", task_id="t1")
        probes = self.probes()
        self.assertEqual(len(probes), 1, probes)
        argv = probes[0]
        image_at = next(i for i, token in enumerate(argv) if token.startswith("witherhoard/tool@"))
        self.assertEqual(argv[image_at + 1:], ["which", "httpx"])
        self.assertEqual(argv[argv.index("--network") + 1], "none",
                         "asking what is on a filesystem must not need the network")

    def test_a_tool_absent_from_the_image_is_rejected_and_says_where_it_looked(self):
        """The case that used to be a false positive: installed on the host, not in the image."""
        self.write_fake(present=())            # the image has nothing
        result = self.catalog_runner().run("http_probing", target="http://127.0.0.1",
                                           task_id="t1")
        self.assertEqual(result["ran"], [])
        self.assertEqual(self.tool_runs(), [], "a tool that is not in the image must not start")
        rejected = {entry["tool_id"]: entry for entry in result["rejected"]}
        self.assertIn("httpx", rejected)
        self.assertEqual(rejected["httpx"]["reason"], "requires_operator_configuration")
        self.assertIn("image:witherhoard/tool@", rejected["httpx"]["looked_in"])
        self.assertIn("image's PATH", rejected["httpx"]["detail"])
        self.assertEqual(rejected["httpx"]["presence"], "absent")

    def test_a_probe_that_cannot_run_is_undetermined_rather_than_absent(self):
        """"Your image lacks httpx" and "I could not look" are different operator problems."""
        broken = self.root / "no-such-docker"
        result = self.catalog_runner(backend=self.backend(docker_bin=str(broken))).run(
            "http_probing", target="http://127.0.0.1", task_id="t1")
        rejected = {entry["tool_id"]: entry for entry in result["rejected"]}
        self.assertEqual(rejected["httpx"]["reason"], "requires_operator_configuration")
        self.assertEqual(rejected["httpx"]["presence"], "indeterminate",
                         "an undetermined probe must be reported as such, not as an absence")
        self.assertIn("ContainerRuntimeUnavailable", rejected["httpx"]["detail"])

    def test_the_image_is_probed_once_per_binary_however_often_it_is_asked(self):
        """A container per selection per tool would be a silly price for a cached fact."""
        runner = self.catalog_runner()
        for index in range(3):
            runner.run("http_probing", target="http://127.0.0.1", task_id="t" + str(index))
        self.assertEqual(len(self.probes()), 1, "the answer is cached for the runner's lifetime")
        self.assertEqual(len(self.tool_runs()), 3)

    def test_a_local_tool_is_still_asked_of_the_host(self):
        """`network="none"` runs in the orchestrator's own process tree, so the host decides."""
        registry = ToolRegistry()
        registry.register(ToolDefinition(
            tool_id="local-bin", name="local", category="recon", version="x",
            spec=ToolSpec("local-bin", "x", "x", "x", command=(PY, "-c", "print('x')"),
                          timeout_seconds=15, max_output_bytes=10000),
            capabilities=("http_probing",), execution_profile=SAFE,
            binary="definitely-not-installed-xyz", network="none", parser="httpx",
            status="lab_tested"))
        runner = self.runner(registry=registry, backend=self.backend())
        report = registry.availability_report(
            "local-bin", environment=runner.environments.for_tool(registry.get("local-bin")))
        self.assertEqual(report["environment"]["kind"], "host")
        self.assertEqual(report["state"], "requires_operator_configuration")
        self.assertEqual(self.probes(), [], "a local tool's binary is not an image question")

    def test_a_subprocess_backend_is_not_allowed_to_answer_for_the_image(self):
        """It would be the host's answer wearing an image label: the same defect, politer."""
        from core.workers import SubprocessWorkerBackend
        runner = self.runner(registry=build_default_catalog(),
                             backend=SubprocessWorkerBackend())
        environment = runner.environments.for_tool(self.registry_httpx())
        self.assertEqual(environment.label, "image:not-configured")
        self.assertIn("no container backend", environment.locate("httpx").detail)

    def registry_httpx(self):
        return build_default_catalog().get("httpx")

    def test_a_tool_local_in_both_fields_still_needs_no_container(self):
        """The stricter-of-two rule must not over-constrain a genuinely local tool."""
        registry = ToolRegistry()
        registry.register(ToolDefinition(
            tool_id="local-both", name="local", category="recon", version="x",
            spec=ToolSpec("local-both", "x", "x", "x", command=(PY, "-c", "print('x')"),
                          timeout_seconds=15, max_output_bytes=10000),
            capabilities=("http_probing",), execution_profile=SAFE, binary=None,
            network="none", parser="httpx", status="lab_tested"))
        runner = self.runner(registry=registry, rules=_rules(**{EGRESS_ATTESTATION: False}))
        self.assertFalse(CapabilityRunner._touches_network(registry.get("local-both")))
        self.assertIsNone(runner._isolation_gate(registry.get("local-both")))


if __name__ == "__main__":
    unittest.main()
