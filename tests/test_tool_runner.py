"""The caller that makes the tool catalog reachable, and the gates that make it safe.

The catalog, the adapters, the parsers, the profile policy and the worker broker were all real
and all tested; nothing invoked them, so the registry's breadth bought no capability. These
tests cover the caller -- and they lean on the refusals rather than the happy path, because a
catalogued tool is a subprocess that does its own networking and therefore sits outside every
control `core/active_executor.py` applies.
"""
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

from core.store import StateStore
from core.tools import ACTIVE_CONTROLLED, ProfilePolicy, SAFE, ToolDefinition
from core.tools.registry import ToolRegistry
from core.tools.runner import (EGRESS_ATTESTATION, TOOL_EXECUTION_CLASS, CapabilityRunner,
                               ToolRunError)
from core.workers.tools import ToolSpec
from scripts.migrate import migrate

PY = sys.executable

#: Loopback, explicitly in scope as a single address, so `EgressPolicy` admits it and the tests
#: never touch DNS or a network. The egress rule being exercised is the real one.
LOOPBACK_SCOPE = {"allowed_domains": [], "allowed_http_ports": [80, 443],
                  "allowed_applications": [], "allowed_ips": ["127.0.0.1"],
                  "allowed_cidrs": [], "excluded_assets": []}

APPROVED = {"execution_enabled": True, "authorization_verified": True,
            "allowed_test_classes": ["http-read-only", TOOL_EXECUTION_CLASS],
            EGRESS_ATTESTATION: True}


def _rules(**overrides):
    merged = dict(APPROVED)
    merged.update(overrides)
    return merged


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

    def runner(self, *, scope=None, rules=None, registry=None, worker_manager=None):
        """A runner over one engagement. `workflow` is a stub of exactly what it reads."""
        engagement = "eng"
        self.store.create_engagement(
            engagement, "AUTH", scope if scope is not None else LOOPBACK_SCOPE,
            rules if rules is not None else _rules(), status="active")
        workflow = types.SimpleNamespace(store=self.store, project_root=self.root)
        return CapabilityRunner(workflow, engagement, project_root=self.root,
                                registry=registry, worker_manager=worker_manager)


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

    def test_the_default_catalog_is_entirely_network_bound(self):
        """So the gate above governs all seven, which is why it is the one that matters."""
        from core.tools.catalog import build_default_catalog
        registry = build_default_catalog()
        locals_only = [tool.tool_id for tool in registry.list() if tool.network == "none"]
        self.assertEqual(locals_only, [], "a local-only catalogued tool would need its own test")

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


if __name__ == "__main__":
    unittest.main()
