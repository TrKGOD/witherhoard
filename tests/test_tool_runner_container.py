"""Run a tool through `CapabilityRunner` against a REAL container runtime.

What this closes
----------------
`tests/test_tool_runner.py` proves the caller's logic, including the containerized path, through
a fake ``docker``: the argv we build, the output we parse, the rows we store. What it cannot
prove is that a container really starts with those flags, that a non-root process under a
read-only root can still do the job, or that a tool on an operator-provisioned egress network
reaches the target and nothing else.

Nothing proved that anywhere. The ``container-isolation`` CI job -- the only place with a real
runtime -- ran `tests.test_container_integration` and `tests.test_worker_hardening`, neither of
which knows the tool runner exists. So the gate stack that funnels every catalogued tool into a
container was verified only in its *refusing* direction, and "a tool actually ran inside a
container" was asserted by no test on any machine. This module is that assertion.

The contained target
--------------------
The tool must reach something, and it must not reach anything else. So the test provisions a
``docker network create --internal`` network -- which has no route off the host -- and a target
container serving one known body on it. The tool container joins the same network as its
``egress_allowlist`` network and fetches that body by IP, so no DNS is involved and no packet
can leave. The engagement scope lists that IP, which is what `EgressPolicy` then admits: the
real scope gate on a real address, not a loopback stand-in.

The tool is a synthetic definition running busybox ``wget``, because the image a catalogued
tool needs is the operator's to build. It declares that binary, which also makes this module the
place where gap #15's fix is verified for real: `availability_report` asks the **image** whether
`wget` is there, by running ``which`` in a container on it, and a second tool naming a binary
that is not in the image comes back `absent` -- from the image, with the image named. The host's
PATH is not consulted for either, which is the whole point.

Gate
----
``WITHERHOARD_CONTAINER_TESTS=1`` turns the class on, matching
`tests/test_container_integration.py`:

* gate unset -> skipped with a reason (a default run needs no runtime);
* gate set   -> a missing runtime or image is a hard FAILURE, never a skip, so "the tool
  execution path was not verified" can never be reported as green.

Prerequisites: a Docker-compatible runtime and ``WITHERHOARD_CONTAINER_TEST_IMAGE`` (default
``busybox:1.36``) already present locally -- the backend runs with ``--pull never`` by design.
Every container and network this module creates carries a unique name and is removed again.
"""
import json
import os
import tempfile
import types
import unittest
import uuid
from pathlib import Path

from core.evidence import EvidenceVault
from core.store import StateStore
from core.tools import SAFE, ToolDefinition
from core.tools.registry import ToolRegistry
from core.tools.runner import EGRESS_ATTESTATION, REQUEST_BUDGET_ATTESTATION, TOOL_EXECUTION_CLASS, CapabilityRunner
from core.workers import ContainerRuntimeUnavailable, ContainerWorkerBackend
from core.workers.tools import ToolParam, ToolSpec
from scripts.migrate import migrate
from tests.support import wait_until

GATE = "WITHERHOARD_CONTAINER_TESTS"
IMAGE = os.environ.get("WITHERHOARD_CONTAINER_TEST_IMAGE", "busybox:1.36")
ENABLED = os.environ.get(GATE) == "1"

#: Served by the target container and by nothing else, so finding it in an observation proves
#: the bytes travelled target -> tool container -> parser -> store.
BODY = "witherhoard-contained-target-" + "0123456789abcdef"

TARGET_PORT = 8080
TARGET_SCRIPT = ("mkdir -p /www && echo " + BODY + " > /www/index.html && "
                 "exec httpd -f -p " + str(TARGET_PORT) + " -h /www")

#: The same URL pattern the catalog uses, so the synthetic tool is validated like a real one.
URL_PARAM = ToolParam("url", pattern=r"https?://[A-Za-z0-9._~:/?#%@!$&'()*+,;=\-]{1,2000}")


def _tool_registry(*, absent_binary=False) -> ToolRegistry:
    """One synthetic tool: busybox ``wget`` to stdout, declared as needing the network.

    ``binary="wget"`` is deliberate: the registry must satisfy itself that the binary is in the
    **image**, by probing it, before the tool is selected. Everything else is the real contract:
    an injection-safe argv built from a validated ``url`` parameter, ``egress_allowlist`` on both
    the definition and the spec, and the bounded passthrough parser -- wget output is not httpx
    output, and claiming a parser it does not match would be the dishonest shortcut here.

    ``absent_binary`` adds a second tool for the same capability naming something no image has,
    so one selection shows both answers the probe can give.
    """
    registry = ToolRegistry()
    registry.register(ToolDefinition(
        tool_id="contained-fetch", name="contained fetch", category="recon", version="busybox",
        spec=ToolSpec("contained-fetch", "contained fetch", "busybox",
                      "fetch one in-scope URL from inside the container",
                      command=("wget", "-q", "-O", "-", "{url}"), params=(URL_PARAM,),
                      network="egress_allowlist", timeout_seconds=30,
                      max_output_bytes=100_000),
        capabilities=("http_probing",), execution_profile=SAFE, binary="wget",
        network="egress_allowlist", parser="passthrough", status="lab_tested"))
    if absent_binary:
        registry.register(ToolDefinition(
            tool_id="not-in-the-image", name="absent", category="recon", version="x",
            spec=ToolSpec("not-in-the-image", "absent", "x", "x",
                          command=("witherhoard-no-such-tool", "{url}"), params=(URL_PARAM,),
                          network="egress_allowlist", timeout_seconds=15,
                          max_output_bytes=10_000),
            capabilities=("http_probing",), execution_profile=SAFE,
            binary="witherhoard-no-such-tool", network="egress_allowlist",
            parser="passthrough", status="lab_tested"))
    return registry


@unittest.skipUnless(ENABLED, GATE + " is not 1: a default run needs no container runtime")
class ContainedToolExecutionTests(unittest.TestCase):
    """A catalogued-shaped tool, run for real, inside a real container, on a contained network."""

    @classmethod
    def setUpClass(cls):
        cls.suffix = uuid.uuid4().hex[:12]
        cls.network = "wh-test-egress-" + cls.suffix
        cls.target = "wh-test-target-" + cls.suffix
        # A backend used only as a docker client here; the one under test is built per test.
        cls.client = ContainerWorkerBackend(IMAGE)
        try:
            cls.client.preflight()
        except ContainerRuntimeUnavailable as exc:
            raise AssertionError(GATE + "=1 but no usable container runtime: " + str(exc)) from exc
        if cls.client._docker("image", "inspect", IMAGE).returncode != 0:
            raise AssertionError(
                GATE + "=1 but image '" + IMAGE + "' is not present locally and the backend never "
                "pulls. Provision it first: docker pull " + IMAGE)

        # LIFO: the network must be removed LAST, because docker refuses to remove one that
        # still has an attached endpoint -- which would leak a network per CI run.
        cls.addClassCleanup(cls._remove_network)
        cls.addClassCleanup(cls._remove_target)
        created = cls.client._docker("network", "create", "--internal", cls.network, timeout=60)
        if created.returncode != 0:
            raise AssertionError("could not create the contained test network: " + created.stderr)
        started = cls.client._docker(
            "run", "-d", "--name", cls.target, "--network", cls.network,
            "--label", "witherhoard.test=tool-runner", IMAGE, "sh", "-c", TARGET_SCRIPT,
            timeout=60)
        if started.returncode != 0:
            raise AssertionError("could not start the contained target: " + started.stderr)
        cls.target_ip = cls._target_ip()
        if not wait_until(cls._target_serving, timeout=30, interval=0.25):
            logs = cls.client._docker("logs", cls.target).stdout
            raise AssertionError("the contained target never served " + BODY + "; logs: " + logs)

    # -- provisioning helpers ---------------------------------------------------------------
    @classmethod
    def _target_ip(cls) -> str:
        shown = cls.client._docker(
            "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            cls.target)
        address = (shown.stdout or "").strip()
        if not address:
            raise AssertionError("the contained target has no address: " + shown.stderr)
        return address

    @classmethod
    def _target_serving(cls) -> bool:
        probe = cls.client._docker(
            "exec", cls.target, "wget", "-q", "-O", "-",
            "http://127.0.0.1:" + str(TARGET_PORT) + "/", timeout=10)
        return BODY in (probe.stdout or "")

    @classmethod
    def _remove_target(cls):
        cls.client._docker("rm", "-f", cls.target, timeout=30)

    @classmethod
    def _remove_network(cls):
        cls.client._docker("network", "rm", cls.network, timeout=30)

    # -- per-test state ---------------------------------------------------------------------
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        db = str(self.root / "state.sqlite3")
        migrate(db)
        self.store = StateStore(db)
        self.addCleanup(self._close)
        self.url = "http://" + self.target_ip + ":" + str(TARGET_PORT) + "/"

    def _close(self):
        try:
            self.store.close()
        except Exception:
            pass

    def runner(self, *, allowed_ips=None, rules=None, absent_binary=False):
        scope = {"allowed_domains": [], "allowed_http_ports": [TARGET_PORT],
                 "allowed_applications": [],
                 "allowed_ips": [self.target_ip] if allowed_ips is None else allowed_ips,
                 "allowed_cidrs": [], "excluded_assets": []}
        approved = {"execution_enabled": True, "authorization_verified": True,
                    "allowed_test_classes": [TOOL_EXECUTION_CLASS], EGRESS_ATTESTATION: True,
                    REQUEST_BUDGET_ATTESTATION: True}
        self.store.create_engagement("eng", "AUTH", scope, rules or approved, status="active")
        workflow = types.SimpleNamespace(store=self.store, project_root=self.root)
        backend = ContainerWorkerBackend(IMAGE, egress_network=self.network)
        return CapabilityRunner(workflow, "eng", project_root=self.root,
                                registry=_tool_registry(absent_binary=absent_binary),
                                backend=backend)

    # -- the run ----------------------------------------------------------------------------
    def test_a_tool_runs_inside_a_container_and_reaches_the_in_scope_target(self):
        """The whole path, for real: gates -> container -> wget -> parser -> stored observation."""
        result = self.runner().run("http_probing", target=self.url, task_id="t1")
        self.assertIsNone(result["refused"], result)
        self.assertEqual(result["ran"], ["contained-fetch"], result["runs"])
        run = result["runs"][0]
        self.assertEqual(run["exit_status"], 0, run)
        self.assertFalse(run["detail"]["timed_out"], run)

        rows = self.store.connection.execute(
            "SELECT observation_type,disposition,data_json FROM tool_observations "
            "WHERE engagement_id=?", ("eng",)).fetchall()
        self.assertEqual([r["disposition"] for r in rows], ["DETECTED"],
                         "a tool that really ran still cannot mint a confirmed finding")
        self.assertIn(BODY, json.dumps([json.loads(r["data_json"]) for r in rows]),
                      "the bytes the target served must arrive as the observation's content")

    def test_the_run_captures_its_output_as_evidence_that_outlives_the_worker(self):
        """A stage is complete only when its output is captured, not merely parsed.

        And the capture has to survive the worker: a worker is torn down after every run (or
        its engagement runs out of slots) and teardown deletes its directory. So the real
        assertion is that the bytes the container produced are readable from the vault, by
        digest, after the worker that produced them is gone.
        """
        run = self.runner().run("http_probing", target=self.url, task_id="t2")["runs"][0]
        evidence = run["detail"]["evidence"]
        self.assertTrue(evidence and evidence["evidence_id"], run["detail"])
        payload = EvidenceVault(self.store, self.root).read(evidence["evidence_id"])
        self.assertIn(BODY, payload.decode("utf-8", "replace"))
        self.assertEqual(len(evidence["sha256"]), 64)
        held = self.store.connection.execute(
            "SELECT COUNT(*) FROM worker_executions WHERE engagement_id=? "
            "AND status IN ('provisioned','running')", ("eng",)).fetchone()[0]
        self.assertEqual(held, 0, "the worker must not still hold a slot")

    def test_no_finding_row_is_created_by_a_real_tool_run(self):
        """CLAUDE.md rules 7 and 9 hold on the real path too, not only in the unit tests."""
        self.runner().run("http_probing", target=self.url, task_id="t3")
        findings = self.store.connection.execute(
            "SELECT COUNT(*) FROM findings WHERE engagement_id=?", ("eng",)).fetchone()[0]
        self.assertEqual(findings, 0)

    # -- gap #15: the image answers for its own binaries ----------------------------------
    def test_the_image_answers_whether_the_binary_is_there(self):
        """`which` really runs in a container on the real image, and the host is not asked.

        Nothing on the orchestrator is consulted, which is the fix: `availability_report` used
        to call `shutil.which` on the host for a tool that executes out of the image.
        """
        runner = self.runner()
        definition = runner.registry.get("contained-fetch")
        report = runner.registry.availability_report(
            "contained-fetch", environment=runner.environments.for_tool(definition))
        self.assertEqual(report["environment"]["kind"], "image")
        self.assertEqual(report["environment"]["label"], "image:" + IMAGE)
        self.assertEqual(report["presence"]["state"], "present", report)
        found = next(c for c in report["checks"] if c["check"] == "binary_present")
        self.assertTrue(str(found["detail"]).endswith("wget"), found)
        self.assertEqual(report["state"], "available")

    def test_a_binary_missing_from_the_image_is_absent_from_the_image(self):
        """Both answers from one selection, each attributed to the image it came from."""
        result = self.runner(absent_binary=True).run(
            "http_probing", target=self.url, task_id="t6")
        self.assertEqual(result["ran"], ["contained-fetch"], result["runs"])
        rejected = {entry["tool_id"]: entry for entry in result["rejected"]}
        self.assertIn("not-in-the-image", rejected)
        self.assertEqual(rejected["not-in-the-image"]["presence"], "absent")
        self.assertEqual(rejected["not-in-the-image"]["looked_in"], "image:" + IMAGE)

    # -- and what it must still refuse, with a runtime genuinely available ------------------
    def test_the_same_reachable_target_is_refused_when_it_is_out_of_scope(self):
        """The address the tool just fetched is refused once the engagement stops declaring it.

        The interesting case, and the one a mocked test cannot make: the destination is real,
        reachable and one hop away. Only the scope says no -- and the scope is enough.
        """
        result = self.runner(allowed_ips=["203.0.113.7"]).run(
            "http_probing", target=self.url, task_id="t4")
        self.assertEqual(result["refused"], "target_outside_engagement_assets")
        self.assertEqual(result["runs"], [], "nothing may be started for an out-of-scope target")
        observations = self.store.connection.execute(
            "SELECT COUNT(*) FROM tool_observations WHERE engagement_id=?", ("eng",)).fetchone()[0]
        self.assertEqual(observations, 0)

    def test_a_tool_is_refused_when_the_operator_has_not_attested_to_egress_controls(self):
        """With a real runtime present, the attestation is still what decides -- not the runtime."""
        rules = {"execution_enabled": True, "authorization_verified": True,
                 "allowed_test_classes": [TOOL_EXECUTION_CLASS], EGRESS_ATTESTATION: False,
                 REQUEST_BUDGET_ATTESTATION: True}
        result = self.runner(rules=rules).run("http_probing", target=self.url, task_id="t5")
        self.assertIsNone(result["refused"])
        self.assertEqual([r["reason"] for r in result["runs"]],
                         ["egress_controls_not_attested:" + EGRESS_ATTESTATION])


if __name__ == "__main__":
    unittest.main()
