"""Properties every ``single``-shape probe must have, whatever class is added next.

`core/pipeline/executor.py::_plan_parameter_probe` is shared by every `single` strategy, so the
guards that used to belong to the reflection probe alone now protect open redirect, SSTI and path
traversal too -- and will protect whatever class is declared next. Each of these is a property a
future refactor could silently lose, and losing any of them is a security or correctness defect
rather than a cosmetic one:

* the payload must be confined to the query string. A traversal payload placed in the URL *path*
  would change which resource the request addresses, which is a scope question, not a probing one;
* redirects must not be followed. Open redirect is decided from the `Location` header, so a
  follower both destroys the evidence and sends a request the scope check never saw;
* a credential-shaped parameter must never carry a probe -- the evidence pipeline redacts its
  value, so the oracle would judge a redacted request, and probing it is wrong anyway;
* only a read-only method, and only a concrete path, is ever probed automatically;
* the browser escalation belongs to reflection alone. The probe classes judge one response; a
  class reaching the browser would be an executing payload sent on an oracle's behalf without the
  markup-survival evidence that justifies it.
"""
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from core.pipeline.executor import PipelineExecutor
from core.pipeline.strategies import STRATEGIES
from core.probes import PROBES, SSTI_EXCLUDED, probeable_parameter
from core.redaction import is_sensitive_name

SINGLE = {name: strategy for name, strategy in STRATEGIES.items()
          if strategy.shape == "single" and strategy.automated}


class PayloadConfinementTests(unittest.TestCase):
    """A probe payload belongs in the query string and nowhere else."""

    ORIGIN = "http://app.local:8080"
    PATH = "/files/view"

    def built(self, payload, parameter="file"):
        """The exact construction `_plan_parameter_probe` performs."""
        base = urlsplit(self.ORIGIN.rstrip("/") + self.PATH)
        return urlsplit(urlunsplit((base.scheme, base.netloc, base.path or "/",
                                    urlencode({parameter: payload}), "")))

    def test_no_probe_payload_can_reach_the_url_path(self):
        for kind, builder in PROBES.items():
            with self.subTest(kind=kind):
                url = self.built(builder().payload)
                self.assertEqual(url.path, self.PATH,
                                 "the payload changed which resource the request addresses")
                self.assertNotIn("..", url.path)

    def test_the_traversal_payload_is_percent_encoded_in_the_query(self):
        """`../` must survive as DATA, not as path syntax."""
        probe = PROBES["path_traversal"]()
        url = self.built(probe.payload)
        self.assertNotIn("../", url.query, "the traversal separators are not encoded")
        self.assertEqual(parse_qs(url.query)["file"], [probe.payload],
                         "and the server must still receive the payload intact")

    def test_no_probe_payload_can_reach_the_host_or_the_scheme(self):
        for kind, builder in PROBES.items():
            with self.subTest(kind=kind):
                url = self.built(builder().payload)
                self.assertEqual(url.netloc, "app.local:8080")
                self.assertEqual(url.scheme, "http")

    def test_no_probe_payload_can_inject_a_second_parameter(self):
        for kind, builder in PROBES.items():
            with self.subTest(kind=kind):
                url = self.built(builder().payload)
                self.assertEqual(list(parse_qs(url.query)), ["file"],
                                 "the payload introduced another query parameter")

    def test_no_probe_payload_can_add_a_fragment(self):
        for kind, builder in PROBES.items():
            with self.subTest(kind=kind):
                self.assertEqual(self.built(builder().payload).fragment, "")


class RedirectPolicyTests(unittest.TestCase):
    """Every manifest the pipeline builds itself refuses to follow redirects."""

    def test_the_executor_never_builds_a_redirect_following_manifest(self):
        import inspect
        source = inspect.getsource(PipelineExecutor)
        self.assertIn('"follow_redirects": False', source)
        self.assertNotIn('"follow_redirects": True', source,
                         "a pipeline manifest that follows redirects both destroys the open-redirect "
                         "evidence and sends a request the scope check never saw")


class StrategyGuardTests(unittest.TestCase):
    """The declarations the shared planner relies on."""

    def test_every_single_strategy_names_a_probe_or_is_reflection(self):
        for name, strategy in SINGLE.items():
            with self.subTest(name=name):
                if strategy.probe:
                    self.assertIn(strategy.probe, PROBES,
                                  "strategies.py names a probe core.probes does not build")
                else:
                    self.assertEqual(name, "xss",
                                     "reflection is the only probe-less single strategy; a new one "
                                     "would silently send the reflection payload")

    def test_only_reflection_can_escalate_to_a_browser(self):
        """The escalation is gated on the vulnerability class, not on the shape."""
        import inspect
        source = inspect.getsource(PipelineExecutor._execute_single)
        self.assertIn('strategy.vulnerability_class == "reflected_input"', source,
                      "the browser escalation must be gated on the reflection class; gating it on "
                      "the shape would send an executing payload for every probe class")
        for name, strategy in SINGLE.items():
            if name == "xss":
                continue
            with self.subTest(name=name):
                self.assertNotEqual(strategy.vulnerability_class, "reflected_input",
                                    "a probe class must not borrow reflection's oracle, which "
                                    "would put it on the browser escalation path")

    def test_no_probe_class_is_declared_state_changing_or_above_its_profile(self):
        for name, strategy in SINGLE.items():
            with self.subTest(name=name):
                self.assertEqual(strategy.max_profile, "active_controlled",
                                 "a read-only probe needs no higher execution profile")


class SensitiveParameterTests(unittest.TestCase):
    """A credential-shaped parameter must never be chosen to carry a probe."""

    def test_the_redaction_rule_rejects_the_obvious_credential_names(self):
        for name in ("password", "passwd", "token", "access_token", "api_key", "apikey",
                     "secret", "authorization", "session", "cookie"):
            with self.subTest(name=name):
                self.assertTrue(is_sensitive_name(name),
                                "a probe placed here would be judged on a redacted request")

    def test_the_planner_never_proposes_a_probe_for_a_sensitive_parameter(self):
        """Asserted on the hypotheses the planner actually produces, not on its source text.

        This used to grep `generate_candidates` for the names of the two functions it called,
        which stopped meaning anything the moment the selection function was renamed -- the test
        failed while the behaviour it cared about was intact. The rule is about output: whatever
        the planner calls, no hypothesis may name a credential-shaped parameter.
        """
        import tempfile
        from pathlib import Path

        from core.graph import AttackGraph, GraphIngestor
        from core.planner.candidates import generate_candidates
        from core.store import StateStore
        from scripts.migrate import migrate

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory:
            db = str(Path(directory) / "s.sqlite3")
            migrate(db)
            store = StateStore(db)
            try:
                store.create_engagement("eng", "AUTH", {}, {}, status="active")
                graph = AttackGraph(store.connection, "eng")
                ingest = GraphIngestor(graph)
                node = ingest.register_endpoint("GET", "https://app.local", "/search",
                                                trust="observed", provenance="discovery")
                for label in ("q", "file", "session_token", "api_key"):
                    param = graph.upsert_node("parameter", f"GET https://app.local/search?{label}",
                                              label=label, trust="observed",
                                              provenance=[{"source": "discovery"}])
                    graph.upsert_edge(node, "ACCEPTS", param, trust="observed",
                                      provenance=[{"source": "discovery"}])
                named = {hyp.parameter for hyp in generate_candidates(graph, "eng") if hyp.parameter}
                self.assertTrue(named, "the planner must propose parameter-specific hypotheses")
                self.assertNotIn("session_token", named)
                self.assertNotIn("api_key", named)
                self.assertIn("q", named, "a safe parameter must still be probed")
                self.assertIn("file", named)
            finally:
                store.close()

    def test_the_executor_filters_sensitive_names_too(self):
        """Independently of the planner: the executor re-checks rather than trusting it.

        The sensitivity half is now asserted on the RULE rather than on the call site's text.
        The executor used to spell both checks out inline, and this test pinned the name
        `is_sensitive_name` appearing in that function -- so it failed the moment the two checks
        moved behind one shared predicate, while the behaviour it cares about was intact. That is
        the same brittleness `test_the_planner_never_proposes_a_probe_for_a_sensitive_parameter`
        above was rewritten to escape. What is worth pinning is that the rule the executor gates
        on really does reject a credential-shaped name, and that the executor gates on it itself.

        The gating now lives in the helpers `_plan_parameter_probe` calls -- `probeable_parameter`
        in `_endpoint_probe_parameters`, `_READ_METHODS` in `_probe_gate` (CAPABILITY_AUDIT #9 made
        a probe's input location decide its method, so the read-only gate moved behind one gate
        method). So the pin follows the executor's own selection+gating code rather than one
        function's literal body, while still proving the executor applies each rule itself.
        """
        import inspect
        for name in ("password", "access_token", "api_key", "authorization", "session", "cookie"):
            with self.subTest(name=name):
                self.assertFalse(probeable_parameter(name),
                                 "a probe placed here would be judged on a redacted request")
        gating = "".join(inspect.getsource(method) for method in (
            PipelineExecutor._plan_parameter_probe,
            PipelineExecutor._endpoint_probe_parameters,
            PipelineExecutor._probe_gate))
        self.assertIn("probeable_parameter", gating,
                      "the executor must apply the shared rule itself, not trust the planner")
        self.assertIn("_READ_METHODS", gating,
                      "only a read-only method may be probed automatically")

    def test_structural_parameters_are_excluded_from_template_probing(self):
        for name in ("id", "page", "limit", "offset", "cursor"):
            with self.subTest(name=name):
                self.assertIn(name, SSTI_EXCLUDED)
