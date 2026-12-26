"""End-to-end acceptance: observation -> hypothesis -> policy -> tool -> execution -> evidence ->
independent validation -> graph/coverage -> next cycle, against a local synthetic fixture.

The target is a tiny *access-control policy fixture* on loopback (synthetic records, bearer
credentials from environment variables). A switch decides whether it enforces ownership, so every
scenario has a positive case (the fixture grants cross-identity access) and a negative case (it
denies) — false positives are measured, not assumed away. Nothing here leaves the machine.

Everything below the fixture is the real stack: the scope-enforcing HTTP broker, the evidence
vault, the execution ledger, the validation engine, the finding lifecycle, the attack graph and
the adaptive planner. The only test double is the fixture target itself.
"""
import hashlib
import json
import os
import unittest
from html import escape
from http.server import BaseHTTPRequestHandler
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from core.benchmark.vulnerable_lab import _PASSWD_FIXTURE, _evaluate_template
from core.browser.execution import EXECUTED, NOT_EXECUTED, ExecutionObservation
from core.coverage import CoverageLedger
from core.execution_ledger import ExecutionLedger
from core.graph import AttackGraph, GraphIngestor
from core.pipeline import AssessmentPipeline, IdentityDirectory, build_pipeline_registry
from core.pipeline.executor import (PipelineExecutor, _SQLI_BASELINE_VALUE,
                                   _SQLI_FALSE_VALUE, _SQLI_TRUE_VALUE)
from core.pipeline.strategies import STRATEGIES
from core.planner import PlannerBudget
from core.regression import REGRESSION_DETECTED, RegressionTester
from core.regression.stage import RETEST_VALIDATOR
from core.validation_engine import ValidationRecordStore
from tests.lab import LabEngagement

CLASSES = ["http-read-only", "web-authorization-idor", "web-authorization-bac", "web-sqli", "web-xss", "web-ssrf"]
ENV = {"WH_TOK_ALICE": "Bearer tok-alice", "WH_TOK_BOB": "Bearer tok-bob", "WH_TOK_ADMIN": "Bearer tok-admin"}
IDENTITIES = {"alice": {"Authorization": "WH_TOK_ALICE"}, "bob": {"Authorization": "WH_TOK_BOB"},
              "admin": {"Authorization": "WH_TOK_ADMIN"}}


class AccessPolicyFixture(BaseHTTPRequestHandler):
    """Synthetic records behind bearer credentials; ``enforce_ownership`` / ``protect_admin`` pick the policy."""
    tokens = {"Bearer tok-alice": "alice", "Bearer tok-bob": "bob", "Bearer tok-admin": "admin"}
    orders = {"7": {"id": 7, "owner": "bob", "item": "synthetic item 7"},
              "8": {"id": 8, "owner": "alice", "item": "synthetic item 8"}}
    enforce_ownership = False
    protect_admin = False
    # How /search treats the `q` parameter: "raw" echoes it into the HTML unchanged (markup
    # survives), "escaped" contextually escapes it, "echo" returns it as plain text in a non-HTML
    # body. Gives the reflection executor a real positive, negative and ambiguous case.
    reflect = "escaped"
    # /items simulates a naive, concatenated `WHERE id = '<value>'` query when True, and an exact
    # (parameterized-equivalent) key lookup when False -- a real boolean differential vs. none.
    sqli_vulnerable = False
    items = {"1": {"id": 1, "name": "synthetic widget"}, "2": {"id": 2, "name": "synthetic gadget"}}
    # Whether /fetch echoes the url-fetch parameter back in its body (to exercise the oracle's
    # reflection-only INCONCLUSIVE path, distinct from a matched out-of-band callback).
    ssrf_reflect = False
    hits: list = []

    def _send(self, status, body, content_type="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        who = self.tokens.get(self.headers.get("Authorization", ""))
        # The full raw path, query string included: several deliberately different-valued probes
        # (e.g. the sqli baseline/true/false triple) hit the same route and must not look like the
        # same request to duplicate-detection just because their query values aren't compared.
        type(self).hits.append((self.path, who))
        if path == "/":
            self._send(200, b'<html><body><a href="/api/orders/7">order</a> <a href="/api/admin/users">users</a>'
                            b'<form action="/search" method="get"><input name="q"></form></body></html>',
                       "text/html")
        elif path.startswith("/api/orders/"):
            order = self.orders.get(path.rsplit("/", 1)[1])
            if who is None:
                self._send(401, {"error": "unauthenticated"})
            elif order is None:
                self._send(404, {"error": "not found"})
            elif type(self).enforce_ownership and order["owner"] != who and who != "admin":
                self._send(403, {"error": "forbidden"})
            else:
                self._send(200, order)
        elif path == "/api/admin/users":
            if who is None:
                self._send(401, {"error": "unauthenticated"})
            elif type(self).protect_admin and who != "admin":
                self._send(403, {"error": "forbidden"})
            else:
                self._send(200, [{"user": "alice"}, {"user": "bob"}])
        elif path == "/search":
            query = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
            mode = type(self).reflect
            if mode == "raw":
                self._send(200, f"<html><body><p>Results for {query}</p></body></html>".encode(),
                           "text/html")
            elif mode == "escaped":
                self._send(200, f"<html><body><p>Results for {escape(query)}</p></body></html>".encode(),
                           "text/html")
            else:
                self._send(200, {"query": query})
        elif path == "/items":
            value = parse_qs(urlsplit(self.path).query).get("id", [""])[0]
            if type(self).sqli_vulnerable and "'1'='1" in value:
                rows = list(type(self).items.values())
            elif type(self).sqli_vulnerable and "'1'='2" in value:
                rows = [v for k, v in type(self).items.items() if k == "1"]
            else:
                rows = [v for k, v in type(self).items.items() if k == value]
            self._send(200, {"items": rows})
        elif path == "/fetch":
            # Never actually fetches anything -- a real target's own outbound request, if any,
            # happens out-of-band and is never observed here. The fixture only models whether the
            # feature's own response happens to echo the url parameter back.
            url = parse_qs(urlsplit(self.path).query).get("url", [""])[0]
            if type(self).ssrf_reflect:
                self._send(200, f"<html><body>fetching {url}</body></html>".encode(), "text/html")
            else:
                self._send(200, {"status": "queued"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        # Non-query input locations (CAPABILITY_AUDIT #9): a probe arriving in a form body or a
        # JSON document, not the query string. The routes below are read-only in effect -- they
        # evaluate or look up the submitted value and return a result; nothing is stored -- which
        # is why an operator can legitimately approve them for automated probing. The raw body is
        # recorded in `hits` so a test can prove the probe travelled in the body, not the URL.
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        who = self.tokens.get(self.headers.get("Authorization", ""))
        type(self).hits.append((f"{path} [POST body={raw}]", who))
        if "application/json" in self.headers.get("Content-Type", ""):
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {}
            values = {str(k): str(v) for k, v in parsed.items()} if isinstance(parsed, dict) else {}
        else:
            values = {k: (v[0] if v else "") for k, v in parse_qs(raw, keep_blank_values=True).items()}

        if path == "/api/render":
            # Vulnerable: the JSON-body `template` field is evaluated as a template, so an SSTI
            # probe's arithmetic comes back as its product between the probe's own fences.
            self._send(200, f"<html><body><p>{_evaluate_template(values.get('template', ''))}</p></body></html>".encode(),
                       "text/html")
        elif path == "/api/safe-render":
            # Safe: the same field is escaped and never evaluated -- a true negative for SSTI.
            self._send(200, f"<html><body><p>{escape(values.get('template', ''))}</p></body></html>".encode(),
                       "text/html")
        elif path == "/api/lookup":
            # Vulnerable: the form-body `doc` field reaches a file read, so a traversal to the
            # fixture returns its content signature.
            if "etc/passwd" in values.get("doc", ""):
                self._send(200, _PASSWD_FIXTURE.encode(), "text/plain; charset=utf-8")
            else:
                self._send(404, {"error": "not found"})
        else:
            self._send(404, {"error": "not found"})

    def log_message(self, *_):
        pass


class _RecordingExecutionDriver:
    """Stands in for a real browser at the pipeline seam.

    What it decides is only *whether the beacon was called* -- the one thing a browser reports and
    the pipeline cannot know by itself. Everything the pipeline does with that answer (scope, marker
    association, evidence capture, validation, lifecycle) is the real implementation.
    ``tests/test_dom_execution.py::LabExecutionTests`` is what proves the browser answers correctly.
    """

    def __init__(self, *, executes: bool = False, raises: BaseException | None = None):
        self.executes = executes
        self.raises = raises
        self.calls: list = []

    def observe(self, url, *, beacon, timeout_ms):
        from urllib.parse import parse_qs, urlsplit
        self.calls.append(url)
        if self.raises is not None:
            raise self.raises
        payload = parse_qs(urlsplit(url).query).get("q", [""])[0]
        marker = ""
        if self.executes:
            # Mimic the browser: the marker comes from the payload the page received, so a
            # mismatched association is still caught by the real code path.
            start = payload.find("('")
            marker = payload[start + 2:payload.find("')", start)] if start != -1 else ""
        return ExecutionObservation(
            requested_url=url, outcome=EXECUTED if self.executes else NOT_EXECUTED,
            final_url=url, reported_marker=marker, beacon_calls=(marker,) if marker else (),
            status=200, html=f"<html><body><p>{payload}</p></body></html>",
            content_type="text/html")

    def close(self):
        return None


class PipelineBase(unittest.TestCase):
    enforce_ownership = False
    protect_admin = False

    reflect = "escaped"
    sqli_vulnerable = False
    ssrf_reflect = False

    def setUp(self):
        AccessPolicyFixture.hits = []
        AccessPolicyFixture.enforce_ownership = self.enforce_ownership
        AccessPolicyFixture.protect_admin = self.protect_admin
        AccessPolicyFixture.reflect = self.reflect
        AccessPolicyFixture.sqli_vulnerable = self.sqli_vulnerable
        AccessPolicyFixture.ssrf_reflect = self.ssrf_reflect
        self.env = patch.dict(os.environ, ENV)
        self.env.start()
        self.lab = LabEngagement(AccessPolicyFixture, allowed_classes=CLASSES, extra_rules=self.rules(),
                                 extra_scope=self.extra_scope()).open()
        self.connection = self.lab.workflow.store.connection
        self.graph = AttackGraph(self.connection, self.lab.engagement_id)
        self.ingest = GraphIngestor(self.graph)
        self.origin = self.lab.server.origin
        self.ledger = ExecutionLedger(self.connection)

    def tearDown(self):
        self.lab.close()
        self.env.stop()

    def rules(self):
        return {}

    def extra_scope(self):
        return {}

    def pipeline(self, *, identities=None, registry=None, budget=None, execution_driver=None):
        return AssessmentPipeline(
            self.lab.workflow, self.lab.engagement_id, IdentityDirectory(identities or IDENTITIES),
            registry=registry, project_root=self.lab.root, execution_driver=execution_driver,
            budget=budget or PlannerBudget(max_cycles=4, max_tasks=30, select_per_cycle=10))

    def endpoint_id(self, path):
        return self.graph.get_node("endpoint", f"GET {self.origin}{path}")["node_id"]

    def seed_endpoints_without_traffic(self):
        for path in ("/api/orders/{id}", "/api/admin/users"):
            self.ingest.register_endpoint("GET", self.origin, path, trust="observed", provenance="discovery")

    def seed_control_plane(self, *, declare_owner: bool, bfla: bool = False):
        for who in ("alice", "bob", "admin"):
            self.ingest.register_identity(who)
        self.ingest.grant_role("admin", "admin-role")
        self.ingest.grant_role("alice", "user-role")
        self.ingest.grant_role("bob", "user-role")
        orders = self.endpoint_id("/api/orders/{id}")
        self.ingest.authorize_access("alice", orders)
        order = self.graph.upsert_node("object", "order-7", attributes={"identifier": "7"}, trust="control_plane",
                                       provenance=[{"source": "operator"}], confidence=1.0)
        self.graph.upsert_edge(orders, "REFERENCES", order, trust="observed", provenance=[{"source": "traffic-capture"}])
        if declare_owner:
            self.ingest.declare_object_owner("order-7", "bob")
        if bfla:
            admin = self.endpoint_id("/api/admin/users")
            self.ingest.authorize_role_access("admin-role", admin)
            self.ingest.observe_access("alice", admin)       # a previously captured, authenticated visit

    def hypothesis(self, planner_report_or_none=None, category="idor_bola"):
        rows = self.connection.execute(
            "SELECT * FROM planner_hypotheses WHERE engagement_id=? AND category=?",
            (self.lab.engagement_id, category)).fetchall()
        return rows[0] if rows else None

    def http_executions(self):
        return [e for e in self.ledger.list(self.lab.engagement_id) if e["kind"] == "http"]

    def target_requests(self, path_prefix):
        return [h for h in AccessPolicyFixture.hits if h[0].startswith(path_prefix)]

    def seed_parameterized_endpoint(self, path, *, parameter):
        node = self.ingest.register_endpoint("GET", self.origin, path, trust="observed",
                                             provenance="discovery")
        param = self.graph.upsert_node("parameter", f"GET {self.origin}{path}?{parameter}",
                                       label=parameter, trust="observed",
                                       provenance=[{"source": "discovery"}], confidence=0.5)
        self.graph.upsert_edge(node, "ACCEPTS", param, trust="observed",
                               provenance=[{"source": "discovery"}])
        self.ingest.register_identity("alice")
        self.ingest.authorize_access("alice", node)
        return node

    def seed_search(self, *, parameter="q"):
        return self.seed_parameterized_endpoint("/search", parameter=parameter)


class TenStepAcceptanceTests(PipelineBase):
    """The mission's ten acceptance steps, in order, on one engagement."""

    def test_full_lifecycle_against_a_permissive_fixture(self):
        pipeline = self.pipeline()

        # 1. OBSERVATION -> graph. The guarded discovery runner crawls through the broker.
        discovered = pipeline.discover(self.origin + "/")
        self.assertGreaterEqual(discovered["projected"]["endpoints"], 2)
        orders = self.graph.get_node_by_id(self.endpoint_id("/api/orders/{id}"))
        self.assertEqual(orders["trust"], "observed")                      # observation is not authorization
        self.assertEqual(orders["provenance"][0]["source"], "discovery")
        self.assertEqual(self.graph.edges("CAN_ACCESS"), [])               # discovery asserted no authorization
        discovery_executions = len(self.http_executions())
        self.assertGreater(discovery_executions, 0)

        # 2. HYPOTHESIS from graph facts + 3. PRIORITISATION + 4. POLICY
        self.seed_control_plane(declare_owner=False, bfla=True)
        first = pipeline.run()
        categories = {h["category"]: h for h in map(dict, self.connection.execute(
            "SELECT * FROM planner_hypotheses WHERE engagement_id=?", (self.lab.engagement_id,)))}
        self.assertIn("idor_bola", categories)
        self.assertIn("bfla", categories)
        self.assertIn("sqli", categories)                                  # from the discovered form parameter
        self.assertGreater(categories["idor_bola"]["score"], 0)            # scored, transparently
        self.assertIn("impact", json.loads(categories["idor_bola"]["score_breakdown_json"])["factors"])

        # Nothing was sent for idor_bola: object ownership is undeclared, so the executor never had
        # a cross-identity object to compare against.
        self.assertEqual(self.target_requests("/api/orders/7"), [])
        idor = self.hypothesis(category="idor_bola")
        self.assertEqual(idor["status"], "INCONCLUSIVE")
        self.assertEqual(json.loads(idor["evidence_requests_json"])[0]["kind"], "confirm_object_ownership")
        self.assertEqual(idor["executed"], 0)                                # an unexecuted attempt is not coverage
        # sqli DOES have an automated executor and the probe is sent, but this fixture echoes the
        # query parameter back (the discovered /search form), so the reflection-confound check
        # declines to trust the differential rather than call the oracle on reflected-input noise.
        sqli = self.hypothesis(category="sqli")
        self.assertEqual(sqli["status_reason"], "reflection_confound")
        self.assertEqual(json.loads(sqli["evidence_requests_json"])[0]["kind"], "possible_reflection_confound")
        self.assertEqual(sqli["executed"], 1)                                # a sent, judged probe IS coverage
        # ...while the BFLA hypothesis, whose role restriction the operator DID declare, ran this cycle.
        self.assertEqual(self.hypothesis(category="bfla")["status"], "SUPPORTED")
        self.assertEqual({who for _, who in self.target_requests("/api/admin/users") if who}, {"admin", "alice"})
        self.assertEqual(self.connection.execute("SELECT COUNT(*) c FROM findings WHERE status='validated'").fetchone()["c"], 1)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"], 1)
        after_first_run = len(self.http_executions())

        # 10. NEXT CYCLE uses newly acquired information: the operator declares who owns the object.
        self.ingest.declare_object_owner("order-7", "bob")
        second = pipeline.run()

        # 5. TOOL SELECTION and 6. EXECUTION through the broker
        idor = self.hypothesis(category="idor_bola")
        self.assertEqual(idor["status"], "SUPPORTED")
        decisions = [json.loads(r["result_json"]) for r in self.connection.execute(
            "SELECT result_json FROM planner_decisions WHERE hypothesis_id=? AND selected=1", (idor["hypothesis_id"],))]
        self.assertEqual(decisions[-1]["tool_id"], "broker-authz-compare")
        self.assertEqual(self.target_requests("/api/orders/7")[-2:], [("/api/orders/7", "bob"), ("/api/orders/7", "alice")])
        new_executions = self.http_executions()[after_first_run:]
        pair = [e for e in new_executions if e["request"].get("target_host") and e["status"] == "COMPLETED"
                and e["execution_profile"] == "safe"]
        self.assertGreaterEqual(len(pair), 2)

        # 7. EVIDENCE persisted, SHA-256 verified, linked to the execution that produced it
        pair_ids = {e["execution_id"] for e in new_executions}
        linked = self.connection.execute(
            "SELECT evidence_id,execution_id,sha256 FROM evidence WHERE execution_id IN (%s)" % ",".join("?" * len(pair_ids)),
            tuple(pair_ids)).fetchall()
        self.assertGreaterEqual(len(linked), 4)                                   # request + response per execution
        for row in linked:
            self.assertTrue(self.pipeline_vault().verify(row["evidence_id"])["valid"])

        # 8. INDEPENDENT VALIDATION: a verified record, then a finding confirmed by a different party
        records = ValidationRecordStore(self.connection, self.lab.engagement_id)
        record = records.for_hypothesis(idor["hypothesis_id"])[0]
        self.assertEqual(record["disposition"], "SUPPORTED")
        self.assertTrue(record["evidence_verified"])
        self.assertTrue(records.verify(record["record_id"]))
        # All four roles, not just the two responses: a comparison is only attributable if the
        # record proves which identity made each request, so the requests are evidence too.
        self.assertEqual({d["role"] for d in record["evidence_hashes"]},
                         {"owner_request", "owner_response", "other_request", "other_response"})
        by_role = {d["role"]: d for d in record["evidence_hashes"]}
        self.assertEqual(by_role["owner_request"]["execution_id"], by_role["owner_response"]["execution_id"])
        self.assertEqual(by_role["other_request"]["execution_id"], by_role["other_response"]["execution_id"])
        self.assertNotEqual(by_role["owner_request"]["execution_id"], by_role["other_request"]["execution_id"])
        findings = self.connection.execute("SELECT * FROM findings WHERE status='validated' ORDER BY created_at").fetchall()
        self.assertEqual(len(findings), 2)                                        # BFLA (cycle 1) + BOLA (cycle 2)
        for finding in findings:
            self.assertEqual((finding["proposed_by"], finding["validated_by"]),
                             ("adaptive-planner", "exploit-validation-engine"))
            self.assertNotEqual(finding["proposed_by"], finding["validated_by"])
        finding = next(f for f in findings if "orders" in f["title"])

        # 9. GRAPH and COVERAGE updated
        finding_node = self.graph.get_node("finding", finding["finding_id"])
        self.assertEqual(finding_node["attributes"]["status"], "validated")
        self.assertTrue(self.graph.edges("VALIDATED_BY", src_id=finding_node["node_id"]))
        observed = {self.graph.get_node_by_id(e["src"])["key"] for e in self.graph.edges("OBSERVED_ACCESS")}
        self.assertTrue({"alice", "bob"} <= observed)
        idor_class = second["coverage"]["by_test_class"]["web-authorization-idor"]
        self.assertEqual((idor_class["attempted"], idor_class["SUPPORTED"]), (1, 1))
        sqli_class = second["coverage"]["by_test_class"]["web-sqli"]
        # Generated AND attempted now, but the fixture's own echo makes the differential untrustworthy,
        # so it stays INCONCLUSIVE rather than reaching a disposition the oracle cannot actually support.
        self.assertEqual((sqli_class["hypotheses"], sqli_class["attempted"]), (1, 1))
        self.assertEqual(sqli_class.get("SUPPORTED", 0), 0)
        # Reflection now has an executor, so /search is probed rather than listed as a gap -- but
        # it can only reach INCONCLUSIVE: markup surviving is not proof that it executes.
        xss_class = second["coverage"]["by_test_class"]["web-xss"]
        self.assertEqual((xss_class["hypotheses"], xss_class["attempted"]), (1, 1))
        self.assertEqual(xss_class.get("SUPPORTED", 0), 0,
                         "a reflection probe must never reach a confirmed finding on its own")
        untested = second["coverage"]["untested_endpoints"]
        self.assertFalse(any("/api/orders/" in key for key in untested))

        # BFLA on the permissive fixture: the unprivileged identity reached the restricted function.
        self.assertEqual(self.hypothesis(category="bfla")["status"], "SUPPORTED")

        # 10 (again). A further cycle repeats nothing: no new request, nothing newly ready.
        before = len(self.http_executions())
        third = pipeline.run()
        self.assertEqual(len(self.http_executions()), before)
        self.assertEqual(third["stop_reason"], "no_ready_candidates")
        self.assertEqual(third["pending_operator_reconciliation"], [])

    def pipeline_vault(self):
        from core.evidence import EvidenceVault
        return EvidenceVault(self.lab.workflow.store, self.lab.root)


class CoverageLedgerWiringTests(PipelineBase):
    """The granular coverage ledger on the *ordinary* entrypoint, not an opt-in a test supplies.

    `AdaptivePlanner` has accepted a ledger since the coverage subsystem landed and nothing in
    production passed one, so no real engagement ever wrote a coverage cell -- the subsystem was
    reachable from its tests alone. These tests pin the wiring and the one property that makes a
    written cell worth reading: every cell that claims a test ran names an execution that
    resolves in the execution ledger.
    """
    reflect = "raw"
    sqli_vulnerable = True

    def test_the_ordinary_entrypoint_carries_a_coverage_ledger(self):
        self.assertIsInstance(self.pipeline().coverage_ledger, CoverageLedger)
        self.assertIsNone(AssessmentPipeline(
            self.lab.workflow, self.lab.engagement_id, IdentityDirectory(IDENTITIES),
            project_root=self.lab.root, coverage=False).coverage_ledger)

    def test_a_real_run_writes_cells_that_name_the_executions_behind_them(self):
        pipeline = self.pipeline()
        pipeline.discover(self.origin + "/")
        self.seed_control_plane(declare_owner=True)
        report = pipeline.run()
        self.assertGreater(report["cycles_run"], 0)

        cells = [dict(row) for row in self.connection.execute(
            "SELECT * FROM coverage_items WHERE engagement_id=?", (self.lab.engagement_id,))]
        self.assertTrue(cells)
        executed = [cell for cell in cells if cell["executed"]]
        self.assertTrue(executed, "a run that sent probes recorded no executed coverage")

        # Every executed cell names a ledger execution of this engagement -- no task
        # pseudo-reference, no dangling id, nothing from another engagement.
        owned = {row["execution_id"] for row in self.connection.execute(
            "SELECT execution_id FROM executions WHERE engagement_id=?", (self.lab.engagement_id,))}
        self.assertEqual([cell["subject_key"] for cell in executed
                          if cell["last_execution_id"] not in owned], [])

        # And a conclusion still requires an execution, on the live path as in the unit tests.
        self.assertEqual(self.connection.execute(
            "SELECT COUNT(*) AS n FROM coverage_items WHERE engagement_id=? AND executed=0 "
            "AND state IN ('SUPPORTED','REFUTED')", (self.lab.engagement_id,)).fetchone()["n"], 0)

    def test_a_coverage_failure_never_costs_the_engagement_an_outcome(self):
        # Bookkeeping is not the assessment: a broken ledger is audited and the run goes on.
        class Broken(CoverageLedger):
            def declare_surface(self, *_args, **_kwargs):
                raise RuntimeError("coverage unavailable")

            def sync_from_hypotheses(self, *_args, **_kwargs):
                raise RuntimeError("coverage unavailable")

        audited = []
        pipeline = AssessmentPipeline(
            self.lab.workflow, self.lab.engagement_id, IdentityDirectory(IDENTITIES),
            project_root=self.lab.root, audit=lambda event, details: audited.append(event),
            budget=PlannerBudget(max_cycles=1, max_tasks=10, select_per_cycle=5))
        pipeline.coverage_ledger = Broken(self.connection, self.lab.engagement_id,
                                          graph=pipeline.graph)
        pipeline.discover(self.origin + "/")
        self.seed_control_plane(declare_owner=True)
        report = pipeline.run()
        self.assertGreater(report["cycles_run"], 0)
        self.assertIn("planner.coverage_failed", audited)
        self.assertGreater(len(self.http_executions()), 0)


class RetestProbeTests(PipelineBase):
    """`PipelineExecutor.retest_probe`: fresh evidence for a retest, and no second verdict.

    A regression retest needs evidence collected now, through the broker, against a finding that
    was judged earlier. It must not re-adjudicate: the retest's own validator decides, from the
    evidence this returns. Only the one-request shapes can be retested this way, and a shape that
    cannot says so rather than returning something a caller might mistake for evidence.
    """
    reflect = "raw"

    def _hypothesis(self, category="xss"):
        pipeline = self.pipeline()
        pipeline.discover(self.origin + "/")
        pipeline.run()
        row = self.hypothesis(category=category)
        self.assertIsNotNone(row, "the fixture produced no " + category + " hypothesis")
        return pipeline, dict(row)

    def test_a_retest_collects_fresh_evidence_through_the_broker(self):
        pipeline, row = self._hypothesis()
        before = len(self.http_executions())
        probe = pipeline.executor.retest_probe(row)
        self.assertNotIn("blocked", probe)
        self.assertEqual(probe["execution_ids"], [probe["execution_id"]])
        self.assertGreater(len(self.http_executions()), before)      # it really sent one
        self.assertTrue(probe["evidence_refs"])
        for ref in probe["evidence_refs"]:
            self.assertTrue(pipeline.executor.vault.verify(ref)["valid"], ref)
        self.assertIn(self.origin, probe["url"])

    def test_a_retest_records_no_second_verdict_of_its_own(self):
        pipeline, row = self._hypothesis()
        findings = self.connection.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"]
        status = self.connection.execute(
            "SELECT status FROM planner_hypotheses WHERE hypothesis_id=?",
            (row["hypothesis_id"],)).fetchone()["status"]
        pipeline.executor.retest_probe(row)
        self.assertEqual(self.connection.execute(
            "SELECT COUNT(*) AS n FROM findings").fetchone()["n"], findings)
        self.assertEqual(self.connection.execute(
            "SELECT status FROM planner_hypotheses WHERE hypothesis_id=?",
            (row["hypothesis_id"],)).fetchone()["status"], status)

    def test_a_shape_that_cannot_be_retested_this_way_says_so(self):
        pipeline, row = self._hypothesis()
        for category in ("idor_bola", "sqli", "ssrf", "telepathy"):
            probe = pipeline.executor.retest_probe({**row, "category": category})
            self.assertIn("blocked", probe)
            self.assertIn(str(category), probe["blocked"])
            self.assertNotIn("evidence_refs", probe)


class RetestStageWiringTests(PipelineBase):
    """The retest stage, reached from the ordinary entrypoint, against the live fixture.

    `tests/test_retest_stage.py` covers what the stage selects and refuses, and
    `tests/test_lab_engagement.py` drives a retest that really sends a request. What can only be
    shown here is that the stage is *wired*: `AssessmentPipeline.run` reaches it, it recovers the
    hypothesis behind a real finding, and it calls the real executor. Before this the engine
    judged retests correctly and nothing ever asked, so a fix went unnoticed
    (`docs/CAPABILITY_AUDIT.md` section 3 item 5).

    The finding here is a BOLA one, whose shape has no single-request retest. That makes it the
    useful case for wiring: the stage must reach the executor and then record *why* it could not
    retest, rather than reporting an outcome it never established.

    The fixture is the permissive one -- cross-identity access succeeds -- because a BOLA finding
    is what this test needs and an enforcing fixture correctly produces none.
    """
    enforce_ownership = False

    def _engagement(self):
        pipeline = self.pipeline()
        pipeline.discover(self.origin + "/")
        self.seed_control_plane(declare_owner=True)
        report = pipeline.run()
        return pipeline, report

    def _resolved_finding(self):
        """Walk a validated finding to `resolved`, as an operator claiming a fix would."""
        row = self.connection.execute(
            "SELECT finding_id,proposed_by FROM findings WHERE engagement_id=? AND status=? "
            "ORDER BY created_at LIMIT 1", (self.lab.engagement_id, "validated")).fetchone()
        self.assertIsNotNone(row, "the fixture confirmed no finding to resolve")
        self.store = self.lab.workflow.store
        self.store.transition_finding(row["finding_id"], "reported", "report-agent")
        self.store.transition_finding(row["finding_id"], "resolved", "report-agent")
        return row["finding_id"]

    def test_the_ordinary_entrypoint_runs_the_retest_stage(self):
        _pipeline, report = self._engagement()
        self.assertIn("retests", report)
        self.assertIn("considered", report["retests"])
        # Nothing is resolved yet, so there is nothing to retest and nothing was sent.
        self.assertEqual(report["retests"]["considered"], 0)
        self.assertEqual(report["retests"]["retested"], [])

    def test_a_claimed_fix_is_picked_up_without_being_asked(self):
        pipeline, _report = self._engagement()
        finding_id = self._resolved_finding()
        report = pipeline.run()
        retests = report["retests"]
        self.assertEqual(retests["considered"], 1)
        [entry] = retests["skipped"]
        self.assertEqual(entry["finding_id"], finding_id)
        # It reached the real executor and recovered the hypothesis the finding came from.
        self.assertTrue(entry["hypothesis_id"])
        self.assertEqual(self.connection.execute(
            "SELECT category FROM planner_hypotheses WHERE hypothesis_id=?",
            (entry["hypothesis_id"],)).fetchone()["category"], "idor_bola")
        # And then said why it could not retest, rather than reporting an outcome.
        self.assertEqual(entry["reason"], "no_single_request_retest_for:idor_bola")
        self.assertNotIn("outcome", entry)
        self.assertEqual(self.connection.execute(
            "SELECT status FROM findings WHERE finding_id=?",
            (finding_id,)).fetchone()["status"], "resolved")
        self.assertEqual(RegressionTester(
            self.lab.workflow.store, self.lab.engagement_id,
            pipeline.executor.vault).history(finding_id), [])

    def test_a_retest_that_cannot_run_sends_nothing(self):
        pipeline, _report = self._engagement()
        self._resolved_finding()
        before = len(self.http_executions())
        hits = len(AccessPolicyFixture.hits)
        pipeline.run()
        self.assertEqual(len(self.http_executions()), before)
        self.assertEqual(len(AccessPolicyFixture.hits), hits)

    def test_the_retest_is_not_judged_by_the_agent_that_proposed_the_finding(self):
        pipeline, _report = self._engagement()
        finding_id = self._resolved_finding()
        proposer = self.connection.execute(
            "SELECT proposed_by FROM findings WHERE finding_id=?",
            (finding_id,)).fetchone()["proposed_by"]
        self.assertEqual(proposer, pipeline.executor.PROPOSER)
        self.assertNotEqual(RETEST_VALIDATOR, proposer)
        pipeline.run()

    def test_a_finding_the_stage_could_not_retest_stays_visible_as_a_gap(self):
        # A skip writes no history, so the finding is still due next run. That is the right side
        # to err on for a *blocked* retest: an unretestable claimed fix is a gap an operator has
        # to see, and re-selecting it costs nothing because no request is sent.
        pipeline, _report = self._engagement()
        self._resolved_finding()
        self.assertEqual(pipeline.run()["retests"]["considered"], 1)
        again = pipeline.run()["retests"]
        self.assertEqual(again["considered"], 1)
        self.assertEqual(again["retested"], [])
        self.assertTrue(again["skipped"][0]["reason"])

    def test_the_stage_can_be_turned_off(self):
        pipeline = AssessmentPipeline(
            self.lab.workflow, self.lab.engagement_id, IdentityDirectory(IDENTITIES),
            project_root=self.lab.root, retest=False,
            budget=PlannerBudget(max_cycles=1, max_tasks=4, select_per_cycle=2))
        self.assertFalse(pipeline.retest_enabled)
        self.assertNotIn("retests", pipeline.run())


class NegativeCaseTests(PipelineBase):
    enforce_ownership = True
    protect_admin = True

    def test_an_enforcing_fixture_yields_refutations_and_no_findings(self):
        self.seed_endpoints_without_traffic()
        self.seed_control_plane(declare_owner=True, bfla=True)
        report = self.pipeline().run()
        self.assertEqual(self.hypothesis(category="idor_bola")["status"], "REFUTED")
        self.assertEqual(self.hypothesis(category="bfla")["status"], "REFUTED")
        self.assertEqual(self.connection.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"], 0)
        self.assertEqual(report["supported"], [])
        # the refutation is as evidence-backed as a confirmation would have been
        record = ValidationRecordStore(self.connection, self.lab.engagement_id).for_hypothesis(
            self.hypothesis(category="idor_bola")["hypothesis_id"])[0]
        self.assertTrue(record["evidence_verified"])
        self.assertEqual(record["disposition"], "REFUTED")


class ReflectionProbeTests(PipelineBase):
    """The reflection executor sends one inert markup probe and reports what it established.

    The probe is an unknown element, so it cannot execute; a browser builds an inert
    ``HTMLUnknownElement``. The point of the strategy is to find out whether markup *survives*
    without firing a payload to find out whether a payload fires. The ceiling is therefore
    INCONCLUSIVE, and these tests pin that ceiling as hard as they pin the detection.
    """

    def run_probe(self):
        self.pipeline().run()
        return self.hypothesis(category="xss")

    def probe_requests(self):
        return [h for h in AccessPolicyFixture.hits if h[0].startswith("/search")]

    def record(self, hypothesis):
        return ValidationRecordStore(self.connection, self.lab.engagement_id).for_hypothesis(
            hypothesis["hypothesis_id"])[0]

    def test_surviving_markup_is_established_but_never_confirmed(self):
        AccessPolicyFixture.reflect = "raw"
        self.seed_search()
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        record = self.record(hypothesis)
        self.assertTrue(record["evidence_verified"])
        self.assertTrue(record["comparison"]["structural_injection"],
                        "a raw echo of the probe must be detected as markup injection")
        self.assertEqual(record["disposition"], "INCONCLUSIVE")
        self.assertEqual(record["evidence_requests"][0]["kind"], "observe_execution_in_browser")
        self.assertEqual(self.connection.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"], 0,
                         "markup injection alone must not create a finding")
        # The same parameter also carries a sqli hypothesis now; filter to this probe's own marker
        # so the sibling hypothesis sharing the endpoint doesn't count towards this assertion.
        marker = record["comparison"]["marker"]
        self.assertEqual(sum(1 for h in self.probe_requests() if marker in h[0]), 1, "exactly one probe request")

    def test_contextual_escaping_is_refuted(self):
        AccessPolicyFixture.reflect = "escaped"
        self.seed_search()
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "REFUTED")
        record = self.record(hypothesis)
        self.assertFalse(record["comparison"]["structural_injection"])
        self.assertTrue(record["comparison"]["fully_neutralised"])

    def test_a_json_echo_is_not_markup_injection(self):
        """A JSON body that echoes the probe contains no injected element, however the HTML parser
        reads its bytes -- a browser does not parse `application/json` as markup."""
        AccessPolicyFixture.reflect = "echo"
        self.seed_search()
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        record = self.record(hypothesis)
        self.assertFalse(record["comparison"]["structural_injection"])
        self.assertFalse(record["comparison"]["renders_as_html"])
        self.assertEqual(record["evidence_requests"][0]["kind"],
                         "confirm_response_is_rendered_as_html")

    def test_the_probe_sent_is_inert_and_carries_no_executing_payload(self):
        AccessPolicyFixture.reflect = "raw"
        self.seed_search()
        hypothesis = self.run_probe()
        marker = self.record(hypothesis)["comparison"]["marker"]
        # The same parameter also carries a sqli hypothesis, pinning its own manifests alongside
        # this one's; find the one this probe actually sent by its marker, not just the first file.
        manifests = [json.loads(p.read_text(encoding="utf-8"))
                    for p in (self.lab.root / ".local" / "requests").glob("*.json")]
        sent = next(m for m in manifests if marker in m["url"])
        self.assertIn(marker, sent["url"])
        for forbidden in ("<script", "javascript:", "onerror", "onload", "alert(", "fetch("):
            self.assertNotIn(forbidden, sent["url"].lower(), "the probe must not carry a live payload")
        self.assertEqual(sent["method"], "GET")

    def test_a_state_changing_endpoint_is_refused_by_the_executor(self):
        """Refused in the executor, not only by planner policy: the two guards are independent."""
        node = self.ingest.register_endpoint("POST", self.origin, "/search", trust="observed",
                                             provenance="discovery")
        param = self.graph.upsert_node("parameter", f"POST {self.origin}/search?q", label="q",
                                       trust="observed", provenance=[{"source": "discovery"}])
        self.graph.upsert_edge(node, "ACCEPTS", param, trust="observed",
                               provenance=[{"source": "discovery"}])
        self.ingest.register_identity("alice")
        self.ingest.authorize_access("alice", node)
        self.pipeline().run()
        hypothesis = self.hypothesis(category="xss")
        # Planner policy stops it first; either way nothing reaches the target.
        self.assertIn(hypothesis["status"], ("BLOCKED", "INCONCLUSIVE"))
        self.assertEqual(self.probe_requests(), [])

    def test_a_credential_parameter_is_never_probed(self):
        """`_safe_url` redacts a sensitive parameter's value before evidence is stored, so probing
        one would both be wrong and destroy the evidence the oracle needs."""
        AccessPolicyFixture.reflect = "raw"
        self.seed_search(parameter="session_token")
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        self.assertEqual(hypothesis["status_reason"], "no_probeable_parameter")
        self.assertEqual(self.probe_requests(), [])

    def test_execution_is_only_attempted_once_markup_injection_is_established(self):
        """Evidence-led escalation: an *executing* payload is justified only after the parser has
        proven markup survived. On an escaped sink the driver must never be reached."""
        AccessPolicyFixture.reflect = "escaped"
        self.seed_search()
        driver = _RecordingExecutionDriver()
        self.pipeline(execution_driver=driver).run()
        self.assertEqual(self.hypothesis(category="xss")["status"], "REFUTED")
        self.assertEqual(driver.calls, [],
                         "no executing payload may be sent to a sink that escapes output")

    def test_an_observed_execution_confirms_and_creates_a_validated_finding(self):
        AccessPolicyFixture.reflect = "raw"
        self.seed_search()
        driver = _RecordingExecutionDriver(executes=True)
        self.pipeline(execution_driver=driver).run()
        hypothesis = self.hypothesis(category="xss")
        self.assertEqual(hypothesis["status"], "SUPPORTED")
        self.assertEqual(len(driver.calls), 1, "exactly one execution probe")
        records = ValidationRecordStore(self.connection, self.lab.engagement_id).for_hypothesis(
            hypothesis["hypothesis_id"])
        confirmed = [r for r in records if r["disposition"] == "SUPPORTED"]
        self.assertTrue(confirmed, "an execution observation must produce a SUPPORTED record")
        self.assertTrue(confirmed[0]["evidence_verified"])
        finding = self.connection.execute(
            "SELECT * FROM findings WHERE status='validated'").fetchone()
        self.assertIsNotNone(finding, "a confirmed execution must reach a validated finding")
        self.assertNotEqual(finding["proposed_by"], finding["validated_by"])

    def test_a_browser_that_cannot_settle_the_question_leaves_the_lead_intact(self):
        """A timeout or crash must neither confirm nor refute an already-proven injection."""
        AccessPolicyFixture.reflect = "raw"
        self.seed_search()
        driver = _RecordingExecutionDriver(raises=RuntimeError("browser crashed"))
        self.pipeline(execution_driver=driver).run()
        hypothesis = self.hypothesis(category="xss")
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        self.assertEqual(len(driver.calls), 1)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"], 0)

    def test_an_inconclusive_probe_is_not_repeated_on_the_next_cycle(self):
        AccessPolicyFixture.reflect = "raw"
        self.seed_search()
        pipeline = self.pipeline()
        pipeline.run()
        before = len(self.probe_requests())
        pipeline.run()
        self.assertEqual(len(self.probe_requests()), before,
                         "an inconclusive result must not be retried without new facts")


class SqliProbeTests(PipelineBase):
    """The sqli executor sends a baseline and a quote-delimited true/false boolean pair.

    A genuine boolean differential confirms; no differential refutes; an endpoint that simply
    echoes the payload back is declined before the oracle ever sees it -- the oracle alone
    cannot tell reflected-input noise apart from a real SQL-logic difference.
    """

    def seed_items(self, *, parameter="id"):
        return self.seed_parameterized_endpoint("/items", parameter=parameter)

    def run_probe(self):
        self.pipeline().run()
        return self.hypothesis(category="sqli")

    def sqli_requests(self):
        """Just this probe's own baseline/true/false triple -- ``/items`` with a plain ``id``
        parameter also carries an xss hypothesis, which sends its own, differently-valued probe."""
        values = {_SQLI_BASELINE_VALUE, _SQLI_TRUE_VALUE, _SQLI_FALSE_VALUE}
        return [h for h in self.target_requests("/items")
               if parse_qs(urlsplit(h[0]).query).get("id", [""])[0] in values]

    def test_a_genuine_boolean_differential_is_supported(self):
        AccessPolicyFixture.sqli_vulnerable = True
        self.seed_items()
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "SUPPORTED")
        self.assertEqual(len(self.sqli_requests()), 3, "baseline + true + false, exactly once")
        record = ValidationRecordStore(self.connection, self.lab.engagement_id).for_hypothesis(
            hypothesis["hypothesis_id"])[0]
        self.assertTrue(record["evidence_verified"])
        finding = self.connection.execute("SELECT * FROM findings WHERE status='validated'").fetchone()
        self.assertIsNotNone(finding, "a confirmed boolean differential must reach a validated finding")
        self.assertNotEqual(finding["proposed_by"], finding["validated_by"])

    def test_no_differential_is_refuted(self):
        AccessPolicyFixture.sqli_vulnerable = False
        self.seed_items()
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "REFUTED")
        self.assertEqual(self.connection.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"], 0)

    def test_an_endpoint_that_echoes_the_payload_is_declined_not_misread(self):
        """A /search-style endpoint that reflects the query parameter would otherwise fingerprint
        true_case and false_case as different for reasons having nothing to do with SQL."""
        AccessPolicyFixture.reflect = "raw"
        self.seed_search()
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        self.assertEqual(hypothesis["status_reason"], "reflection_confound")
        self.assertEqual(json.loads(hypothesis["evidence_requests_json"])[0]["kind"],
                         "possible_reflection_confound")
        self.assertEqual(self.connection.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"], 0)

    def test_a_credential_parameter_is_never_probed(self):
        AccessPolicyFixture.sqli_vulnerable = True
        self.seed_items(parameter="session_token")
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        self.assertEqual(hypothesis["status_reason"], "no_probeable_parameter")
        self.assertEqual(self.target_requests("/items"), [])

    def test_a_state_changing_endpoint_is_refused_by_the_executor(self):
        """Refused in the executor, not only by planner policy: the two guards are independent."""
        node = self.ingest.register_endpoint("POST", self.origin, "/items", trust="observed",
                                             provenance="discovery")
        param = self.graph.upsert_node("parameter", f"POST {self.origin}/items?id", label="id",
                                       trust="observed", provenance=[{"source": "discovery"}])
        self.graph.upsert_edge(node, "ACCEPTS", param, trust="observed",
                               provenance=[{"source": "discovery"}])
        self.ingest.register_identity("alice")
        self.ingest.authorize_access("alice", node)
        self.pipeline().run()
        hypothesis = self.hypothesis(category="sqli")
        self.assertIn(hypothesis["status"], ("BLOCKED", "INCONCLUSIVE"))
        self.assertEqual(self.target_requests("/items"), [])

    def test_an_inconclusive_probe_is_not_repeated_on_the_next_cycle(self):
        AccessPolicyFixture.reflect = "raw"
        self.seed_search()
        pipeline = self.pipeline()
        pipeline.run()
        before = len(self.target_requests("/search"))
        pipeline.run()
        self.assertEqual(len(self.target_requests("/search")), before,
                         "an inconclusive result must not be retried without new facts")


class SsrfProbeTests(PipelineBase):
    """The ssrf executor orchestrates an operator-run callback already configured for the
    engagement; it never stands up or hosts a listener itself, and absence of a callback never
    reaches REFUTED -- it does not rule out blind or asynchronous SSRF.
    """
    CALLBACK_HOST = "callback.example.test"
    CALLBACK_URL = "https://callback.example.test/hook"
    EVENTS_PATH = ".local/ssrf-events.json"

    def rules(self):
        return {"ssrf_callback_url": self.CALLBACK_URL, "ssrf_callback_events_path": self.EVENTS_PATH}

    def extra_scope(self):
        return {"allowed_domains": [self.CALLBACK_HOST]}

    def seed_fetch(self, *, parameter="url"):
        return self.seed_parameterized_endpoint("/fetch", parameter=parameter)

    def run_probe(self):
        self.pipeline().run()
        return self.hypothesis(category="ssrf")

    def callback_requests(self):
        return [h for h in AccessPolicyFixture.hits if self.CALLBACK_HOST in h[0]]

    def write_events(self, events):
        path = self.lab.root / self.EVENTS_PATH
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(events), encoding="utf-8")

    def reset_for_retry(self, hypothesis_id):
        """Simulate an operator asking the pipeline to recheck a hypothesis once a callback they
        are watching for has arrived -- nothing about the graph changes just because time passed,
        so a fresh cycle on its own would not consider it eligible again."""
        self.connection.execute(
            "UPDATE planner_hypotheses SET status='READY', attempts=0 WHERE hypothesis_id=?",
            (hypothesis_id,))
        self.connection.commit()

    def test_a_matched_callback_confirms_and_creates_a_validated_finding(self):
        self.write_events([])
        self.seed_fetch()
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        self.assertEqual(len(self.callback_requests()), 1)
        # The marker is derived from the hypothesis id (not randomised per attempt), precisely so
        # that a callback the operator logs after this attempt can still be matched on a recheck.
        marker = hashlib.sha256(hypothesis["hypothesis_id"].encode()).hexdigest()[:20]
        self.write_events([{"marker": marker, "source_ip": "203.0.113.9"}])
        self.reset_for_retry(hypothesis["hypothesis_id"])
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "SUPPORTED")
        # The recheck legitimately re-sends the probe (same stable marker, same read-only request);
        # what matters is that both attempts targeted the identical, marker-matching URL.
        self.assertEqual(len(self.callback_requests()), 2)
        self.assertEqual(len({h[0] for h in self.callback_requests()}), 1,
                         "both attempts must embed the exact same marker")
        record = ValidationRecordStore(self.connection, self.lab.engagement_id).for_hypothesis(
            hypothesis["hypothesis_id"])[0]
        self.assertTrue(record["evidence_verified"])
        finding = self.connection.execute("SELECT * FROM findings WHERE status='validated'").fetchone()
        self.assertIsNotNone(finding, "a matched callback must reach a validated finding")
        self.assertNotEqual(finding["proposed_by"], finding["validated_by"])

    def test_an_unmatched_or_absent_callback_log_is_inconclusive_never_refuted(self):
        self.write_events([])
        self.seed_fetch()
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        self.assertNotEqual(hypothesis["status"], "REFUTED")

    def test_an_unreadable_callback_log_is_inconclusive_not_crashed(self):
        """``ssrf_callback_events_path`` is configured but the file does not exist: a misconfigured
        or not-yet-created log must be reported honestly, never mistaken for a settled REFUTED."""
        self.seed_fetch()
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        self.assertEqual(hypothesis["status_reason"], "callback_log_unreadable")

    def test_a_reflection_without_a_callback_is_inconclusive_with_its_own_reason(self):
        AccessPolicyFixture.ssrf_reflect = True
        self.write_events([])
        self.seed_fetch()
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        self.assertEqual(json.loads(hypothesis["evidence_requests_json"])[0]["kind"], "confirm_outbound_fetch")

    def test_only_a_url_fetch_hinted_parameter_is_probed(self):
        self.seed_fetch(parameter="webhook_token")    # matches an SSRF hint, but is also sensitive
        hypothesis = self.run_probe()
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        self.assertEqual(hypothesis["status_reason"], "no_probeable_parameter")
        self.assertEqual(self.callback_requests(), [])

    def test_a_state_changing_endpoint_is_refused_by_the_executor(self):
        node = self.ingest.register_endpoint("POST", self.origin, "/fetch", trust="observed",
                                             provenance="discovery")
        param = self.graph.upsert_node("parameter", f"POST {self.origin}/fetch?url", label="url",
                                       trust="observed", provenance=[{"source": "discovery"}])
        self.graph.upsert_edge(node, "ACCEPTS", param, trust="observed",
                               provenance=[{"source": "discovery"}])
        self.ingest.register_identity("alice")
        self.ingest.authorize_access("alice", node)
        self.pipeline().run()
        hypothesis = self.hypothesis(category="ssrf")
        self.assertIn(hypothesis["status"], ("BLOCKED", "INCONCLUSIVE"))
        self.assertEqual(self.callback_requests(), [])


class SsrfWithoutConfiguredCallbackTests(PipelineBase):
    """No ``ssrf_callback_url`` at all: this framework never hosts a listener itself, so without
    one already configured by the operator, nothing is sent."""

    def test_nothing_is_sent_without_an_operator_configured_callback(self):
        # A plain "url" parameter also carries sqli/xss hypotheses, which DO execute (and send
        # their own, unrelated probes to /fetch) -- the point here is only that ssrf's own planning
        # never gets far enough to build or send anything.
        self.seed_parameterized_endpoint("/fetch", parameter="url")
        self.pipeline().run()
        hypothesis = self.hypothesis(category="ssrf")
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        self.assertEqual(hypothesis["status_reason"], "ssrf_callback_not_configured")
        self.assertEqual(hypothesis["executed"], 0)

    def test_an_out_of_scope_callback_host_is_refused(self):
        self.lab.workflow.store.connection.execute(
            "UPDATE engagements SET rules_json=? WHERE engagement_id=?",
            (json.dumps({**json.loads(self.connection.execute(
                "SELECT rules_json FROM engagements WHERE engagement_id=?", (self.lab.engagement_id,)).fetchone()["rules_json"]),
                "ssrf_callback_url": "https://outside.test/hook"}), self.lab.engagement_id))
        self.connection.commit()
        self.seed_parameterized_endpoint("/fetch", parameter="url")
        self.pipeline().run()
        hypothesis = self.hypothesis(category="ssrf")
        self.assertEqual(hypothesis["status"], "INCONCLUSIVE")
        self.assertEqual(hypothesis["status_reason"], "ssrf_callback_out_of_scope")


class PolicyAndSelectionTests(PipelineBase):
    def test_a_test_class_the_engagement_does_not_allow_is_rejected_before_anything_runs(self):
        self.lab.workflow.store.connection.execute(
            "UPDATE engagements SET rules_json=? WHERE engagement_id=?",
            (json.dumps({**json.loads(self.connection.execute(
                "SELECT rules_json FROM engagements WHERE engagement_id=?", (self.lab.engagement_id,)).fetchone()["rules_json"]),
                "allowed_test_classes": ["http-read-only"]}), self.lab.engagement_id))
        self.connection.commit()
        self.seed_endpoints_without_traffic()
        self.seed_control_plane(declare_owner=True)
        self.pipeline().run()
        idor = self.hypothesis(category="idor_bola")
        self.assertEqual((idor["status"], idor["status_reason"]), ("BLOCKED", "test_class_not_allowed"))
        rejected = [json.loads(r["rationale_json"]) for r in self.connection.execute(
            "SELECT rationale_json FROM planner_decisions WHERE hypothesis_id=? AND selected=0", (idor["hypothesis_id"],))]
        self.assertEqual(rejected[0]["reason"], "test_class_not_allowed")
        self.assertEqual(self.target_requests("/api/orders/"), [])

    def test_an_unavailable_tool_is_reported_not_faked(self):
        registry = build_pipeline_registry()
        registry.update("broker-authz-compare", status="disabled")
        self.seed_endpoints_without_traffic()
        self.seed_control_plane(declare_owner=True)
        self.pipeline(registry=registry).run()
        idor = self.hypothesis(category="idor_bola")
        self.assertEqual(idor["status_reason"], "no_authorized_tool")
        requests = json.loads(idor["evidence_requests_json"])
        self.assertEqual(requests[0]["kind"], "tool_unavailable")
        self.assertEqual(requests[0]["detail"]["rejected"][0]["reason"], "disabled")
        self.assertEqual(self.target_requests("/api/orders/"), [])

    def test_the_engagements_maximum_profile_bounds_tool_selection(self):
        connection = self.connection
        rules = json.loads(connection.execute("SELECT rules_json FROM engagements WHERE engagement_id=?",
                                              (self.lab.engagement_id,)).fetchone()["rules_json"])
        rules["max_execution_profile"] = "safe"
        connection.execute("UPDATE engagements SET rules_json=? WHERE engagement_id=?",
                           (json.dumps(rules), self.lab.engagement_id))
        connection.commit()
        self.seed_endpoints_without_traffic()
        self.seed_control_plane(declare_owner=True)
        self.pipeline().run()
        idor = self.hypothesis(category="idor_bola")
        self.assertEqual(idor["status_reason"], "no_authorized_tool")
        self.assertEqual(json.loads(idor["evidence_requests_json"])[0]["detail"]["rejected"][0]["reason"],
                         "exceeds_engagement_max_profile")

    def test_availability_of_the_builtin_tool_depends_on_a_real_prerequisite(self):
        registry = build_pipeline_registry()
        report = registry.availability_report("broker-authz-compare")
        self.assertEqual(report["state"], "requires_operator_configuration")
        self.assertIn("prerequisite:http_broker", [c["check"] for c in report["checks"] if not c["ok"]])
        registry.declare("http_broker", True)
        self.assertEqual(registry.availability_report("broker-authz-compare")["state"], "available")

    def test_missing_credentials_for_an_identity_block_the_comparison_visibly(self):
        self.seed_endpoints_without_traffic()
        self.seed_control_plane(declare_owner=True)
        self.pipeline(identities={"alice": {"Authorization": "WH_TOK_ALICE"}}).run()      # no credentials for bob
        idor = self.hypothesis(category="idor_bola")
        self.assertEqual(idor["status_reason"], "identity_credentials_not_provisioned")
        self.assertEqual(self.target_requests("/api/orders/"), [])

    def test_the_directory_accepts_only_environment_references_never_secret_values(self):
        from core.pipeline import IdentityDirectoryError
        for bad in ({"a": {"Authorization": "Bearer abc123"}}, {"a": {"Host": "WH_TOK"}}, {"a": {}}, {"": {"X-Key": "WH_X"}}):
            with self.assertRaises(IdentityDirectoryError, msg=repr(bad)):
                IdentityDirectory(bad)


class CrashRecoveryTests(PipelineBase):
    def test_a_crash_mid_comparison_is_held_for_an_operator_and_nothing_is_resent(self):
        from core import active_executor
        self.seed_endpoints_without_traffic()
        self.seed_control_plane(declare_owner=True)
        pipeline = self.pipeline()
        real_send = active_executor._send_once
        calls = {"n": 0}

        def die_on_the_second_request(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise KeyboardInterrupt          # models SIGKILL: no `except Exception` cleanup runs
            return real_send(*args, **kwargs)

        with patch.object(active_executor, "_send_once", die_on_the_second_request):
            with self.assertRaises(KeyboardInterrupt):
                pipeline.run()
        idor = self.hypothesis(category="idor_bola")
        self.assertEqual(idor["status"], "RUNNING")                       # exactly what a kill leaves behind
        self.assertTrue(idor["last_execution_id"].startswith("task:"))
        hits_before = len(self.target_requests("/api/orders/7"))
        self.assertEqual(hits_before, 1)                                  # only the first request reached the target

        # "Restart": the lease of the dead process lapses, a new pipeline starts.
        self.connection.execute("UPDATE executions SET lease_expires_at=1 WHERE status IN ('RUNNING','AUTHORIZED')")
        self.connection.commit()
        restarted = self.pipeline()
        report = restarted.run()
        stuck = [e for e in self.ledger.list(self.lab.engagement_id) if e["status"] == "RECONCILIATION_REQUIRED"]
        self.assertEqual(len(stuck), 1)
        self.assertEqual(report["pending_operator_reconciliation"][0]["execution_id"], stuck[0]["execution_id"])
        idor = self.hypothesis(category="idor_bola")
        self.assertEqual((idor["status"], idor["status_reason"]), ("BLOCKED", "awaiting_reconciliation"))
        restarted.run()
        self.assertEqual(len(self.target_requests("/api/orders/7")), hits_before, "a held execution was re-sent")

        # Only an explicit operator decision releases it, and then exactly one bounded retry is allowed.
        self.ledger.resolve(stuck[0]["execution_id"], operator="lab-operator", resolution="failed_no_effect",
                            reason="Verified in the fixture's own log that the second request never arrived")
        restarted.run()
        self.assertEqual(self.hypothesis(category="idor_bola")["status"], "SUPPORTED")
        self.assertEqual(len(self.target_requests("/api/orders/7")), hits_before + 2)


class BflaRoleTrustTests(PipelineBase):
    """The planner's "which roles does this identity hold" must match the validator's.

    `GraphFacts.identity_roles` requires the identity NODE to be control-plane; the planner used
    to check only the HAS_ROLE edge's trust, and `core/graph/schema.py` constrains the edge while
    saying nothing about the node -- so a control-plane HAS_ROLE out of an `observed` identity is
    a legal graph state. It let a plan be built and two live requests be sent to the target, only
    for the comparison to be refused at validation with an evidence request telling the operator
    to reproduce evidence that would be refused again. One definition now, applied at the front.
    """
    protect_admin = True

    def executor(self):
        return PipelineExecutor(self.lab.workflow, self.lab.engagement_id, self.graph,
                                IdentityDirectory(IDENTITIES), project_root=self.lab.root)

    def seed(self, *, declare_admin: bool):
        self.ingest.register_endpoint("GET", self.origin, "/api/admin/users", trust="observed",
                                      provenance="discovery")
        endpoint = self.endpoint_id("/api/admin/users")
        self.ingest.grant_role("alice", "user-role")
        role = self.graph.upsert_node("role", "admin-role", trust="control_plane",
                                      provenance=[{"source": "operator"}], confidence=1.0)
        if declare_admin:
            self.ingest.grant_role("admin", "admin-role")
        else:
            # Legal, and exactly the state that used to slip through: the ROLE EDGE is
            # control-plane while the identity node it starts at is only observed.
            node = self.graph.upsert_node("identity", "admin", trust="observed",
                                          provenance=[{"source": "discovery"}], confidence=0.5)
            self.graph.upsert_edge(node, "HAS_ROLE", role, trust="control_plane",
                                   provenance=[{"source": "operator"}], confidence=1.0)
        self.ingest.authorize_role_access("admin-role", endpoint)
        self.ingest.observe_access("alice", endpoint)
        return endpoint

    def hypothesis(self, endpoint):
        return {"hypothesis_id": "hyp-" + "a" * 12, "category": "bfla",
                "target_node_id": endpoint, "required_identity": "alice", "parameter": None}

    def test_an_identity_the_control_plane_does_not_declare_holds_no_roles(self):
        endpoint = self.seed(declare_admin=False)
        self.assertEqual(self.executor().facts.identity_roles("admin"), frozenset())
        plan = self.executor()._plan_bfla(self.hypothesis(endpoint))
        self.assertEqual(plan.get("reason"), "no_baseline_identity")
        self.assertNotIn("url", plan)
        self.assertEqual(AccessPolicyFixture.hits, [],
                         "a plan that could not be validated must not reach the target")

    def test_a_declared_identity_still_plans_the_comparison(self):
        endpoint = self.seed(declare_admin=True)
        self.assertEqual(self.executor().facts.identity_roles("admin"), frozenset({"admin-role"}))
        plan = self.executor()._plan_bfla(self.hypothesis(endpoint))
        self.assertNotIn("reason", plan)
        self.assertEqual(plan["first_identity"], "admin")
        self.assertEqual(plan["second_identity"], "alice")
        self.assertEqual(plan["baseline_role"], "admin-role")


class NonQueryInputLocationTests(PipelineBase):
    """CAPABILITY_AUDIT #9: a probe carried in a POST body -- a form field or a JSON document --
    rather than the query string, executed through the broker and judged by the same oracle.

    Each body probe is a POST, which the broker treats as state-changing and refuses without a
    timestamped operator approval (CLAUDE.md rule 6). The operator approves these specific
    read-only-in-effect endpoints in ``rules_of_engagement.approved_active_probes``; nothing here
    auto-fires a POST the operator did not individually approve, which the fail-closed test proves.
    """

    APPROVED_AT = "2026-06-01T00:00:00+00:00"

    def rules(self):
        def approve(path):
            return {"method": "POST", "path": path, "approved_by": "lab-operator",
                    "approved_at": self.APPROVED_AT,
                    "reason": "Lab endpoint approved for automated benign read-only body probing"}
        # "state-changing-http" is what authorizes POST at the broker's plan gate at all
        # (core/orchestration.create_plan); the methodology classes authorize the hypotheses; and
        # human_approval_required_for_state_changes stays True so every POST manifest must still
        # carry the per-request operator approval approved_active_probes supplies.
        return {"allowed_test_classes": CLASSES + ["web-ssti", "web-path-traversal",
                                                   "web-open-redirect", "state-changing-http"],
                "approved_active_probes": [approve("/api/render"), approve("/api/safe-render"),
                                           approve("/api/lookup")]}

    def seed_body_endpoint(self, path, *, parameter, location, method="POST", authorize="alice"):
        verb = method.upper()
        node = self.ingest.register_endpoint(verb, self.origin, path, trust="observed",
                                             provenance="discovery")
        param = self.graph.upsert_node(
            "parameter", f"{verb} {self.origin}{path}#{parameter}", label=parameter,
            attributes={"name": parameter, "location": location}, trust="observed",
            provenance=[{"source": "discovery"}], confidence=0.5)
        self.graph.upsert_edge(node, "ACCEPTS", param, trust="observed",
                               provenance=[{"source": "discovery"}])
        if authorize:
            self.ingest.register_identity(authorize)
            self.ingest.authorize_access(authorize, node)
        return node

    def _hyp(self, endpoint_id, category, parameter):
        return {"hypothesis_id": "hyp-" + (category[:3] + "a" * 12)[:12], "category": category,
                "target_node_id": endpoint_id, "required_identity": "alice", "parameter": parameter}

    def _validated_findings(self):
        return self.connection.execute(
            "SELECT COUNT(*) c FROM findings WHERE status='validated'").fetchone()["c"]

    def test_json_body_ssti_is_confirmed_through_the_broker(self):
        self.seed_body_endpoint("/api/render", parameter="template", location="json")
        self.pipeline().run()

        ssti = self.hypothesis(category="ssti")
        self.assertEqual(ssti["status"], "SUPPORTED")
        # The probe travelled in the JSON body, not the URL: the recorded request line carries the
        # probe's arithmetic in its POST body.
        posts = self.target_requests("/api/render")
        self.assertTrue(posts, "a POST reached the render endpoint")
        self.assertTrue(any("POST body=" in line and "7919" in line for line, _who in posts),
                        "the SSTI probe's arithmetic must be in the request body, not the query")
        # The broker executed it as a POST -- GET could not have carried the body.
        self.assertIn("POST", {e["request"].get("method") for e in self.http_executions()})
        self.assertGreaterEqual(self._validated_findings(), 1)

    def test_form_body_traversal_is_confirmed_through_the_broker(self):
        self.seed_body_endpoint("/api/lookup", parameter="doc", location="form")
        self.pipeline().run()

        traversal = self.hypothesis(category="path_traversal")
        self.assertEqual(traversal["status"], "SUPPORTED")
        posts = self.target_requests("/api/lookup")
        self.assertTrue(any("POST body=" in line and "etc" in line for line, _who in posts),
                        "the traversal probe must travel in the form body")
        self.assertIn("POST", {e["request"].get("method") for e in self.http_executions()})
        self.assertGreaterEqual(self._validated_findings(), 1)

    def test_a_safe_json_render_is_refuted_not_a_false_positive(self):
        # The same JSON-body shape, correctly defended (escaped, never evaluated): the oracle must
        # REFUTE it, so the body path does not manufacture a finding where there is none.
        self.seed_body_endpoint("/api/safe-render", parameter="template", location="json")
        self.pipeline().run()
        self.assertEqual(self.hypothesis(category="ssti")["status"], "REFUTED")
        self.assertEqual(self._validated_findings(), 0)

    def test_a_body_probe_without_operator_approval_fails_closed(self):
        # /api/unapproved is a body endpoint that is NOT in approved_active_probes. The executor
        # must refuse to plan it, and the whole pipeline must send it nothing.
        endpoint = self.seed_body_endpoint("/api/unapproved", parameter="template", location="json")
        executor = PipelineExecutor(self.lab.workflow, self.lab.engagement_id, self.graph,
                                    IdentityDirectory(IDENTITIES), project_root=self.lab.root)
        plan = executor._plan_parameter_probe(self._hyp(endpoint, "ssti", "template"),
                                              STRATEGIES["ssti"])
        self.assertEqual(plan.get("reason"), "operator_approval_required_for_body_probe")
        self.assertNotIn("url", plan)

        self.pipeline().run()
        self.assertEqual(self.target_requests("/api/unapproved"), [],
                         "an unapproved body endpoint must never be probed")
        self.assertEqual(self._validated_findings(), 0)

    def test_the_scope_gate_rejects_an_out_of_scope_body_target_like_a_get(self):
        # The scope gate every manifest passes through (core/orchestration.create_plan ->
        # _validate_request_scope) takes no method, so a body POST is confined to exactly the same
        # assets as a GET. An in-scope target is accepted; an out-of-scope one is refused the same.
        from core.active_executor import ActiveExecutionError, _validate_request_scope
        scope = json.loads(self.connection.execute(
            "SELECT scope_json FROM engagements WHERE engagement_id=?",
            (self.lab.engagement_id,)).fetchone()["scope_json"])
        _validate_request_scope(self.origin + "/api/render", scope, ["127.0.0.1"])  # in scope: ok
        with self.assertRaises(ActiveExecutionError):
            _validate_request_scope("http://10.10.10.10/api/render", scope, ["127.0.0.1"])


if __name__ == "__main__":
    unittest.main()
