"""The DOM execution producer: the only evidence that can confirm reflected XSS.

Two layers, and the split is deliberate:

* ``LabExecutionTests`` drive a **real Chromium** against a local lab application
  (:class:`XssLabFixture`) that serves a vulnerable page, an escaped page, a JavaScript-string
  sink and an attribute sink. They are the authority on the question "does execution detection
  actually work" -- a scripted driver could not answer it, because it would be asserting the thing
  under test. They skip when Playwright is absent and **fail** when ``WITHERHOARD_REQUIRE_BROWSER``
  is set, which is how CI runs them, so they can never pass by skipping.
* ``ProberLogicTests`` and ``EvidenceAssociationTests`` drive a scripted driver, because what they
  test is the *surrounding* logic -- scope refusal, timeout, crash, marker mismatch, evidence
  association. Those outcomes are the driver's inputs, not its findings, so scripting them tests
  real behaviour rather than mocking it away.

The invariant every layer shares: a reflection-only result is never a confirmed XSS.
"""
import json
import tempfile
import threading
import unittest
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from core.browser.execution import (EXECUTED, FAILED, NOT_EXECUTED, REFUSED, TIMED_OUT,
                                    DomExecutionProber, ExecutionObservation,
                                    ExecutionProbeError, build_probe_url,
                                    capture_execution_evidence, execution_artifact,
                                    new_execution_probe)
from core.browser.scope import OriginScope
from core.evidence import EvidenceVault
from core.graph import AttackGraph
from core.store import StateStore
from core.validation_engine import (EvidenceResolver, ExploitValidationEngine, GraphFacts,
                                    REFUTED, SUPPORTED, ValidationError, ValidationRecordStore)
from scripts.migrate import migrate
from tests.support import require_browser_or_skip


# --------------------------------------------------------------------------------------------
# A local lab application with one page per sink. Nothing here leaves the machine.
# --------------------------------------------------------------------------------------------
class XssLabFixture(BaseHTTPRequestHandler):
    """Synthetic sinks: `/raw` is vulnerable, `/escaped` is not, `/js` and `/attr` are contexts
    where a reflected marker is not executable."""

    def _send(self, body, content_type="text/html; charset=utf-8", status=200):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query).get("q", [""])[0]
        if parsed.path == "/raw":
            # Unescaped into HTML body text: the payload's markup becomes real markup.
            self._send(f"<html><body><h1>Search</h1><p>Results for {query}</p></body></html>")
        elif parsed.path == "/escaped":
            self._send(f"<html><body><p>Results for {escape(query)}</p></body></html>")
        elif parsed.path == "/attr":
            # Reflected into a quoted attribute with the quote escaped: no breakout.
            self._send(f'<html><body><input name="q" value="{escape(query, quote=True)}">'
                       f"</body></html>")
        elif parsed.path == "/js":
            # Reflected inside a JavaScript string with quotes escaped: not executable.
            safe = query.replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\u003c")
            self._send(f'<html><body><script>var q = "{safe}";</script></body></html>')
        elif parsed.path == "/json":
            self._send(json.dumps({"q": query}), "application/json")
        else:
            self._send("<html><body>not found</body></html>", status=404)

    def log_message(self, *_):
        pass


class LabServer:
    """Threading, so a deliberately stalled handler cannot block shutdown of the lab."""

    def __init__(self, handler=XssLabFixture):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def origin(self):
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}"


def lab_scope(origin):
    """The engagement scope shape the broker actually enforces, for one loopback port.

    ``allowed_http_ports`` is load-bearing and was missing from the first version of this helper:
    the lab binds an ephemeral port, and the broker's allowlist refuses a destination port it was
    not explicitly given ("Destination port is not explicitly allowed"). The scope guard was right
    and the fixture was wrong -- mirrored from ``tests/lab.py``, which is what production uses.
    """
    parsed = urlsplit(origin)
    return OriginScope({"allowed_domains": [], "allowed_ips": [parsed.hostname],
                        "allowed_cidrs": [], "allowed_http_ports": [parsed.port],
                        "excluded_assets": [], "allowed_applications": []},
                       [parsed.hostname])


# --------------------------------------------------------------------------------------------
# Scripted driver: for outcomes that are a driver's INPUTS, not its findings.
# --------------------------------------------------------------------------------------------
class ScriptedDriver:
    def __init__(self, observation=None, raises=None):
        self.observation = observation
        self.raises = raises
        self.calls: list = []

    def observe(self, url, *, beacon, timeout_ms):
        self.calls.append({"url": url, "beacon": beacon, "timeout_ms": timeout_ms})
        if self.raises is not None:
            raise self.raises
        return self.observation

    def close(self):
        return None


class LabScopeFixtureTests(unittest.TestCase):
    """The lab scope must actually allow the lab, verified without needing a browser.

    This exists because the first version of ``lab_scope`` omitted ``allowed_http_ports``, so every
    real-browser test below failed with ``refused_out_of_scope`` -- the scope guard behaving
    correctly against a wrong fixture. Checking the fixture here means that mistake surfaces as one
    clear failure on every platform, instead of seven confusing ones only where Chromium exists.
    """

    def test_the_lab_scope_allows_the_lab_origin_and_refuses_everything_else(self):
        with LabServer() as server:
            scope = lab_scope(server.origin)
            allowed, reason = scope.check(server.origin + "/raw?q=1")
            self.assertTrue(allowed, reason)
            port = urlsplit(server.origin).port
            self.assertFalse(scope.allows(f"http://127.0.0.1:{port + 1}/raw"), "a different port")
            self.assertFalse(scope.allows("http://10.0.0.1/raw"), "a different host")
            self.assertFalse(scope.allows("https://example.invalid/raw"))


class ProbeConstructionTests(unittest.TestCase):
    def test_a_probe_is_unique_and_its_payload_only_calls_its_own_beacon(self):
        first, second = new_execution_probe(), new_execution_probe()
        self.assertNotEqual(first.marker, second.marker)
        self.assertNotEqual(first.beacon, second.beacon)
        self.assertIn(first.beacon, first.payload)
        self.assertIn(first.marker, first.payload)
        self.assertNotIn(second.beacon, first.payload)

    def test_the_payload_does_nothing_but_call_the_beacon(self):
        probe = new_execution_probe()
        lowered = probe.payload.lower()
        for forbidden in ("fetch(", "xmlhttprequest", "document.cookie", "localstorage",
                          "location=", "location.href", "eval(", "import(", "navigator.send",
                          "<script", "srcdoc", "http://", "https://"):
            self.assertNotIn(forbidden, lowered, f"the probe payload must not contain {forbidden}")

    def test_a_sensitive_parameter_is_refused_before_a_url_is_built(self):
        probe = new_execution_probe()
        for parameter in ("session_token", "api_key", "password", "authorization"):
            with self.subTest(parameter=parameter):
                with self.assertRaises(ExecutionProbeError):
                    build_probe_url("http://lab.test", "/s", parameter, probe.payload)

    def test_a_non_http_target_is_refused(self):
        probe = new_execution_probe()
        for origin in ("file:///etc", "ftp://lab.test", "", "not-a-url"):
            with self.subTest(origin=origin):
                with self.assertRaises(ExecutionProbeError):
                    build_probe_url(origin, "/s", "q", probe.payload)

    def test_the_payload_is_percent_encoded_into_the_query(self):
        probe = new_execution_probe()
        url = build_probe_url("http://lab.test", "/s", "q", probe.payload)
        self.assertTrue(url.startswith("http://lab.test/s?q="))
        self.assertNotIn("<", url)
        self.assertIn(probe.marker, url)


class ProberLogicTests(unittest.TestCase):
    """Scope, timeout, crash and mismatch: a browser's outcomes, handled deterministically."""

    def setUp(self):
        self.scope = OriginScope({"allowed_domains": ["lab.test"]}, ["lab.test"])
        self.probe = new_execution_probe()
        self.events: list = []

    def prober(self, driver):
        return DomExecutionProber(driver, self.scope,
                                  audit=lambda e, d: self.events.append((e, d)))

    def test_an_out_of_scope_target_is_refused_before_any_browser_starts(self):
        driver = ScriptedDriver(ExecutionObservation(requested_url="x", outcome=EXECUTED,
                                                     reported_marker=self.probe.marker))
        observation = self.prober(driver).probe("https://not-authorized.example/s?q=1", self.probe)
        self.assertEqual(observation.outcome, REFUSED)
        self.assertFalse(observation.executed)
        self.assertEqual(driver.calls, [], "the driver must never be reached for an out-of-scope URL")
        self.assertIn("browser.execution_refused", [name for name, _ in self.events])

    def test_a_timeout_is_inconclusive_not_a_refutation(self):
        driver = ScriptedDriver(ExecutionObservation(requested_url="u", outcome=TIMED_OUT,
                                                     detail="navigation_timed_out: TimeoutError"))
        observation = self.prober(driver).probe("https://lab.test/raw?q=1", self.probe)
        self.assertEqual(observation.outcome, TIMED_OUT)
        self.assertFalse(observation.executed)
        self.assertFalse(observation.conclusive,
                         "a timeout settles nothing; it must not refute a proven injection")

    def test_a_driver_crash_is_contained_and_inconclusive(self):
        observation = self.prober(ScriptedDriver(raises=RuntimeError("browser crashed"))).probe(
            "https://lab.test/raw?q=1", self.probe)
        self.assertEqual(observation.outcome, FAILED)
        self.assertFalse(observation.conclusive)
        self.assertIn("RuntimeError", observation.detail)
        self.assertIn("browser.execution_driver_error", [name for name, _ in self.events])

    def test_navigation_that_leaves_scope_cannot_contribute_evidence(self):
        driver = ScriptedDriver(ExecutionObservation(
            requested_url="https://lab.test/raw?q=1", outcome=EXECUTED,
            final_url="https://elsewhere.example/landed", reported_marker=self.probe.marker))
        observation = self.prober(driver).probe("https://lab.test/raw?q=1", self.probe)
        self.assertEqual(observation.outcome, REFUSED)
        self.assertFalse(observation.executed)

    def test_a_beacon_call_carrying_another_probes_marker_does_not_confirm(self):
        driver = ScriptedDriver(ExecutionObservation(
            requested_url="https://lab.test/raw?q=1", outcome=EXECUTED,
            final_url="https://lab.test/raw?q=1", reported_marker="wh-some-other-probe"))
        observation = self.prober(driver).probe("https://lab.test/raw?q=1", self.probe)
        self.assertEqual(observation.outcome, NOT_EXECUTED)
        self.assertFalse(observation.executed)
        self.assertIn("did not send", observation.detail)
        self.assertIn("browser.execution_marker_mismatch", [name for name, _ in self.events])

    def test_a_matched_beacon_call_is_an_execution(self):
        driver = ScriptedDriver(ExecutionObservation(
            requested_url="https://lab.test/raw?q=1", outcome=EXECUTED,
            final_url="https://lab.test/raw?q=1", reported_marker=self.probe.marker,
            beacon_calls=(self.probe.marker,)))
        observation = self.prober(driver).probe("https://lab.test/raw?q=1", self.probe)
        self.assertTrue(observation.executed)
        self.assertTrue(observation.conclusive)
        self.assertEqual(driver.calls[0]["beacon"], self.probe.beacon)

    def test_the_artifact_never_claims_execution_without_a_marker_match(self):
        for outcome, reported in ((EXECUTED, "other"), (NOT_EXECUTED, ""), (TIMED_OUT, ""),
                                  (FAILED, ""), (REFUSED, "")):
            with self.subTest(outcome=outcome):
                artifact = execution_artifact(
                    ExecutionObservation(requested_url="u", outcome=outcome, reported_marker=reported),
                    self.probe, parameter="q", observed_by="test")
                self.assertFalse(artifact["executed"])
                self.assertEqual(artifact["marker"], self.probe.marker)


class _VaultBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        db = str(self.root / "s.sqlite3")
        migrate(db)
        self.store = StateStore(db)
        self.addCleanup(self.store.close)
        self.store.create_engagement("eng", "AUTH", {}, {}, status="active")
        self.vault = EvidenceVault(self.store, self.root)
        self.graph = AttackGraph(self.store.connection, "eng")

    def engine(self):
        return ExploitValidationEngine(
            "eng", record_store=ValidationRecordStore(self.store.connection, "eng"),
            resolver=EvidenceResolver(self.vault, "eng"), facts=GraphFacts(self.graph))

    def validate(self, roles, marker):
        return self.engine().validate({"vulnerability_class": "reflected_input",
                                       "marker": marker, "evidence": roles})


class EvidenceAssociationTests(_VaultBase):
    """Evidence from one test must never confirm another."""

    def capture(self, probe, *, url, html, outcome=EXECUTED, reported=None, name=None):
        observation = ExecutionObservation(
            requested_url=url, outcome=outcome, final_url=url,
            reported_marker=probe.marker if reported is None else reported,
            beacon_calls=(probe.marker,) if outcome == EXECUTED else (),
            status=200, html=html, content_type="text/html")
        return capture_execution_evidence(self.vault, "eng", name or ("dom-" + probe.marker),
                                          observation, probe, parameter="q", captured_by="test")

    def test_a_matched_execution_confirms(self):
        probe = new_execution_probe()
        url = build_probe_url("http://lab.test", "/raw", "q", probe.payload)
        roles = self.capture(probe, url=url, html=f"<p>a <svg onload=x></svg>{probe.marker}</p>")
        record = self.validate(roles, probe.marker)
        self.assertEqual(record.disposition, SUPPORTED)
        self.assertTrue(record.comparison["execution_observed"])
        self.assertIn("dom_execution", [d["evidence_type"] for d in record.evidence_hashes])

    def test_an_execution_record_for_another_url_is_refused(self):
        probe = new_execution_probe()
        roles = self.capture(probe, url=build_probe_url("http://lab.test", "/raw", "q", probe.payload),
                             html="<p>x</p>")
        other = new_execution_probe()
        other_roles = self.capture(other, url=build_probe_url("http://lab.test", "/other", "q",
                                                              other.payload),
                                   html="<p>x</p>", name="dom-other")
        mixed = {"request": roles["request"], "response": roles["response"],
                 "execution": other_roles["execution"]}
        with self.assertRaisesRegex(ValidationError, "different request"):
            self.validate(mixed, probe.marker)

    def test_an_execution_record_for_another_marker_is_refused(self):
        probe = new_execution_probe()
        url = build_probe_url("http://lab.test", "/raw", "q", probe.payload)
        roles = self.capture(probe, url=url, html="<p>x</p>")
        # Same URL, but validated against a different marker than the artifacts carry.
        with self.assertRaises(ValidationError):
            self.validate(roles, new_execution_probe().marker)

    def test_the_execution_role_must_carry_the_execution_type(self):
        probe = new_execution_probe()
        url = build_probe_url("http://lab.test", "/raw", "q", probe.payload)
        roles = self.capture(probe, url=url, html="<p>x</p>")
        with self.assertRaises(Exception):
            self.validate({**roles, "execution": roles["response"]}, probe.marker)

    def test_a_non_execution_outcome_does_not_confirm(self):
        for outcome in (NOT_EXECUTED, TIMED_OUT, FAILED):
            with self.subTest(outcome=outcome):
                probe = new_execution_probe()
                url = build_probe_url("http://lab.test", "/raw", "q", probe.payload)
                roles = self.capture(probe, url=url, outcome=outcome,
                                     html=f"<p>a <{probe.marker}-x></p>")
                self.assertNotEqual(self.validate(roles, probe.marker).disposition, SUPPORTED)

    def test_evidence_provenance_is_preserved_across_all_three_artifacts(self):
        probe = new_execution_probe()
        url = build_probe_url("http://lab.test", "/raw", "q", probe.payload)
        roles = self.capture(probe, url=url, html="<p>x</p>")
        for role, evidence_id in roles.items():
            with self.subTest(role=role):
                self.assertTrue(self.vault.verify(evidence_id)["valid"],
                                "every artifact must verify against its recorded digest")
        stored = json.loads(self.vault.read(roles["execution"]).decode())
        self.assertEqual(stored["request_url"], url)
        self.assertEqual(stored["parameter"], "q")
        self.assertEqual(stored["beacon"], probe.beacon)
        self.assertEqual(stored["observed_by"], "test")


class LabExecutionTests(_VaultBase):
    """A real Chromium against a local lab. These answer "does detection actually work".

    ``require_browser_or_skip`` probes an actual browser launch rather than merely importing the
    package -- the ``compatibility`` CI jobs install the pip package *without* a Chromium binary,
    so an import check would let these run and fail there. Where ``WITHERHOARD_REQUIRE_BROWSER=1``
    (the CI ``test`` job, which does install Chromium) it raises instead of skipping, so "the
    browser tests did not run" can never be reported as green.
    """

    @classmethod
    def setUpClass(cls):
        require_browser_or_skip()

    def driver(self, origin):
        from core.browser.playwright_driver import PlaywrightExecutionDriver
        driver = PlaywrightExecutionDriver(lab_scope(origin))
        self.addCleanup(driver.close)
        return driver

    def observe(self, server, path, probe=None):
        probe = probe or new_execution_probe()
        url = build_probe_url(server.origin, path, "q", probe.payload)
        prober = DomExecutionProber(self.driver(server.origin), lab_scope(server.origin))
        return probe, url, prober.probe(url, probe)

    def test_a_vulnerable_sink_is_a_confirmed_execution(self):
        with LabServer() as server:
            probe, url, observation = self.observe(server, "/raw")
            self.assertEqual(observation.outcome, EXECUTED, observation.detail)
            self.assertEqual(observation.reported_marker, probe.marker)
            roles = capture_execution_evidence(self.vault, "eng", "dom-" + probe.marker,
                                               observation, probe, parameter="q", captured_by="lab")
            record = self.validate(roles, probe.marker)
            self.assertEqual(record.disposition, SUPPORTED)

    def test_an_escaped_sink_does_not_execute_and_is_refuted(self):
        with LabServer() as server:
            probe, url, observation = self.observe(server, "/escaped")
            self.assertEqual(observation.outcome, NOT_EXECUTED, observation.detail)
            roles = capture_execution_evidence(self.vault, "eng", "dom-" + probe.marker,
                                               observation, probe, parameter="q", captured_by="lab")
            record = self.validate(roles, probe.marker)
            self.assertEqual(record.disposition, REFUTED)

    def test_a_quoted_attribute_sink_without_breakout_does_not_execute(self):
        with LabServer() as server:
            probe, url, observation = self.observe(server, "/attr")
            self.assertEqual(observation.outcome, NOT_EXECUTED, observation.detail)
            roles = capture_execution_evidence(self.vault, "eng", "dom-" + probe.marker,
                                               observation, probe, parameter="q", captured_by="lab")
            self.assertNotEqual(self.validate(roles, probe.marker).disposition, SUPPORTED)

    def test_a_javascript_string_sink_without_breakout_does_not_execute(self):
        with LabServer() as server:
            probe, url, observation = self.observe(server, "/js")
            self.assertEqual(observation.outcome, NOT_EXECUTED, observation.detail)
            roles = capture_execution_evidence(self.vault, "eng", "dom-" + probe.marker,
                                               observation, probe, parameter="q", captured_by="lab")
            self.assertNotEqual(self.validate(roles, probe.marker).disposition, SUPPORTED)

    def test_a_json_response_that_echoes_the_payload_does_not_execute(self):
        with LabServer() as server:
            probe, url, observation = self.observe(server, "/json")
            self.assertEqual(observation.outcome, NOT_EXECUTED, observation.detail)

    def test_a_navigation_failure_is_reported_not_raised(self):
        with LabServer() as server:
            origin = server.origin
        # The server is now closed: connecting to the port fails.
        probe = new_execution_probe()
        url = build_probe_url(origin, "/raw", "q", probe.payload)
        observation = DomExecutionProber(self.driver(origin), lab_scope(origin)).probe(url, probe)
        self.assertIn(observation.outcome, (FAILED, TIMED_OUT))
        self.assertFalse(observation.conclusive)

    def test_a_navigation_timeout_is_reported_as_a_timeout(self):
        class Stalling(XssLabFixture):
            def do_GET(self):
                import time
                time.sleep(3)
                self._send("<html><body>late</body></html>")

        with LabServer(Stalling) as server:
            probe = new_execution_probe()
            url = build_probe_url(server.origin, "/raw", "q", probe.payload)
            from core.browser.playwright_driver import PlaywrightExecutionDriver
            driver = PlaywrightExecutionDriver(lab_scope(server.origin))
            self.addCleanup(driver.close)
            observation = DomExecutionProber(driver, lab_scope(server.origin),
                                             timeout_ms=1000).probe(url, probe)
            self.assertEqual(observation.outcome, TIMED_OUT, observation.detail)
            self.assertFalse(observation.conclusive)

    def test_an_out_of_scope_target_never_starts_a_browser(self):
        with LabServer() as server:
            probe = new_execution_probe()
            url = build_probe_url(server.origin, "/raw", "q", probe.payload)
            narrow = OriginScope({"allowed_domains": ["other.invalid"]}, ["other.invalid"])
            observation = DomExecutionProber(self.driver(server.origin), narrow).probe(url, probe)
            self.assertEqual(observation.outcome, REFUSED)


if __name__ == "__main__":
    unittest.main()
