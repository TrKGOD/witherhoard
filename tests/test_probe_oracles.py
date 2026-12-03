"""The three probe classes: probe construction, and the oracles' false-positive resistance.

Each oracle here exists to reject one specific false positive that a careless implementation would
report, and each of those is tested by name:

* open redirect -- the supplied URL echoed inside a *same-origin* ``Location``;
* SSTI -- the expected product appearing in the page but not where the expression was;
* path traversal -- the refused path echoed back in an error, with no file content.

``tests/test_discovery_benchmark.py`` then drives the same oracles through the real broker against
a lab that serves exactly these traps, so the rejections are verified end to end as well as here.
"""
import json
import unittest

from core.probes import (PARAMETER_HINTS, PROBES, SSTI_FACTORS, SSTI_PRODUCT, ProbeError,
                         choose_probe_parameter, new_marker, open_redirect_probe,
                         parameter_hint, path_traversal_probe, ssti_probe, traversal_signatures)
from core.validation_engine import INCONCLUSIVE, REFUTED, SUPPORTED
from core.validation_engine.oracles import OracleError, open_redirect, path_traversal, ssti

APP = "https://app.local/go?next=x"


class CallerSuppliedContextTests(unittest.TestCase):
    """A caller must not be able to decide a verdict by describing the probe differently.

    The oracles take some context from the caller rather than from evidence -- the redirect probe's
    host, and the template probe's expected and literal forms. Those are precisely the values the
    verdict is computed against, so an unconstrained one decides the answer on its own. Both were
    unconstrained:

    * ``open_redirect`` with ``probe_host`` set to the application's own host confirmed a benign
      same-origin redirect, because the equality check is reached before the same-origin
      refutation;
    * ``ssti`` with ``expected={"jinja": "Welcome"}`` confirmed template injection from any page
      containing the word "Welcome".

    Neither was reachable through the pipeline, whose only caller builds both from
    :mod:`core.probes` -- but the resolver is documented as the boundary where a caller "cannot
    describe a probe it did not execute", and for these two values it was not. The marker is the
    one piece confirmed to have been in the executed request, so everything the oracle trusts is
    now tied to it, at the oracle as well as at the resolver.
    """
    MARKER = "wh0123456789"

    def test_a_redirect_probe_host_without_the_marker_is_refused(self):
        with self.assertRaises(OracleError):
            open_redirect({"marker": self.MARKER, "probe_host": "app.local", "status_code": 302,
                           "request_url": "https://app.local/login?next=x",
                           "response_headers": {"Location": "https://app.local/dashboard"}})

    def test_a_redirect_probe_host_equal_to_the_application_is_refused(self):
        """Even carrying the marker: a redirect to the application cannot be an open redirect."""
        host = self.MARKER + ".invalid"
        with self.assertRaises(OracleError):
            open_redirect({"marker": self.MARKER, "probe_host": host, "status_code": 302,
                           "request_url": f"https://{host}/go?next=x",
                           "response_headers": {"Location": f"https://{host}/dashboard"}})

    def test_the_real_redirect_probe_still_confirms(self):
        host = self.MARKER + ".invalid"
        result = open_redirect({"marker": self.MARKER, "probe_host": host, "status_code": 302,
                                "request_url": "https://app.local/go?next=x",
                                "response_headers": {"Location": f"https://{host}/cb"}})
        self.assertEqual(result["disposition"], SUPPORTED)

    def test_an_unfenced_expected_form_is_refused(self):
        with self.assertRaises(OracleError):
            ssti({"marker": self.MARKER, "expected": {"jinja": "Welcome"}, "literals": {},
                  "response_body": f"<p>Welcome back</p><p>{self.MARKER}</p>"})

    def test_an_unfenced_literal_form_is_refused(self):
        """The literal forms decide a REFUTED verdict, so they are held to the same rule."""
        fence = self.MARKER + "jinja"
        with self.assertRaises(OracleError):
            ssti({"marker": self.MARKER,
                  "expected": {"jinja": f"{fence}-{SSTI_PRODUCT}-{fence}"},
                  "literals": {"jinja": "Welcome"},
                  "response_body": "<p>Welcome back</p>"})

    def test_the_real_template_probe_still_confirms(self):
        probe = ssti_probe()
        body = "<p>" + probe.detail["expected"]["jinja"] + "</p>"
        result = ssti({"marker": probe.marker, "expected": probe.detail["expected"],
                       "literals": probe.detail["literals"], "response_body": body})
        self.assertEqual(result["disposition"], SUPPORTED)

    def test_every_probe_builder_produces_context_the_oracles_accept(self):
        """The real builders must satisfy the constraint, or the pipeline would break."""
        redirect = open_redirect_probe()
        self.assertIn(redirect.marker, redirect.detail["probe_host"])
        template = ssti_probe()
        for forms in (template.detail["expected"], template.detail["literals"]):
            for needle in forms.values():
                self.assertIn(template.marker, needle)


class TraversalTruncationTests(unittest.TestCase):
    """A body the oracle only partly saw cannot support a confident refutation."""

    def judge(self, body, *, truncated, payload="../../../../../../etc/passwd"):
        return path_traversal({"target": "unix_passwd", "payload": payload,
                               "response_body": body, "response_body_truncated": truncated,
                               "status_code": 200})

    def test_an_echoed_path_in_a_truncated_body_is_inconclusive_not_refuted(self):
        """The echo is visible, the rest of the body is not: disclosure is not ruled out.

        An application can report the path it was given and still disclose the file lower down,
        past the broker's size limit. Refuting on the echo alone would be a confident answer about
        bytes the oracle never saw.
        """
        payload = "../../../../../../etc/passwd"
        result = self.judge(f"Could not open requested file: {payload}", truncated=True)
        self.assertEqual(result["disposition"], INCONCLUSIVE)
        self.assertTrue(result["comparison"]["payload_echoed"])
        self.assertTrue(result["comparison"]["response_truncated"])
        self.assertTrue(result["evidence_requests"],
                        "the operator must be told to retest with a complete response")

    def test_an_echoed_path_in_a_complete_body_is_refuted(self):
        payload = "../../../../../../etc/passwd"
        result = self.judge(f"Could not open requested file: {payload}", truncated=False)
        self.assertEqual(result["disposition"], REFUTED)

    def test_a_signature_in_a_truncated_body_still_confirms(self):
        """Truncation never downgrades evidence the oracle did see."""
        result = self.judge("root:x:0:0:lab:/root:/bin/sh", truncated=True)
        self.assertEqual(result["disposition"], SUPPORTED)


class ProbeConstructionTests(unittest.TestCase):
    def test_markers_are_unique_and_transport_stable(self):
        markers = {new_marker() for _ in range(50)}
        self.assertEqual(len(markers), 50)
        for marker in markers:
            self.assertTrue(marker.islower())
            self.assertTrue(marker.isalnum())

    def test_the_redirect_probe_names_a_reserved_host(self):
        probe = open_redirect_probe()
        self.assertTrue(probe.detail["probe_host"].endswith(".invalid"),
                        "the probe host must be in a reserved TLD so it can never be a real party")
        self.assertIn(probe.marker, probe.detail["probe_host"])

    def test_the_documented_product_is_the_real_one(self):
        """The comments named 62616133; 7919 * 7907 is 62615533.

        The constant is computed, so the code was right and only the prose was wrong -- but the
        prose is what a reader checks the lab's trap against, and `/trap/render` is built to print
        exactly this number. Pinned so the two cannot disagree again.
        """
        self.assertEqual(SSTI_PRODUCT, 62615533)
        self.assertEqual(SSTI_FACTORS, (7919, 7907))
        for module in ("core/probes.py", "core/benchmark/vulnerable_lab.py"):
            with self.subTest(module=module):
                import pathlib
                source = (pathlib.Path(__file__).resolve().parents[1] / module).read_text(
                    encoding="utf-8")
                self.assertNotIn("62616133", source, "the stale product is back in a comment")

    def test_the_template_probe_asks_for_a_product_it_chose(self):
        probe = ssti_probe()
        self.assertEqual(SSTI_PRODUCT, SSTI_FACTORS[0] * SSTI_FACTORS[1])
        for tag, needle in probe.detail["expected"].items():
            self.assertIn(str(SSTI_PRODUCT), needle)
            self.assertIn(probe.marker + tag, needle)
        # Every syntax must also have a literal form, or an echo could not be distinguished.
        self.assertEqual(set(probe.detail["expected"]), set(probe.detail["literals"]))

    def test_the_traversal_probe_targets_a_file_with_a_signature(self):
        probe = path_traversal_probe()
        self.assertTrue(probe.payload.startswith("../"))
        self.assertTrue(probe.payload.endswith("etc/passwd"))
        self.assertTrue(traversal_signatures(probe.detail["target"]))
        with self.assertRaises(ProbeError):
            path_traversal_probe("no-such-target")
        with self.assertRaises(ProbeError):
            path_traversal_probe(depth=99)

    def test_no_probe_payload_carries_a_destructive_or_outbound_effect(self):
        for name, build in PROBES.items():
            with self.subTest(probe=name):
                lowered = build().payload.lower()
                for forbidden in ("drop ", "delete ", "truncate", "shutdown", "__import__",
                                  "os.system", "subprocess", "http://", "https://evil",
                                  "file://", "gopher://", "dict://"):
                    self.assertNotIn(forbidden, lowered)

    def test_parameter_selection_is_by_name_and_deterministic(self):
        names = ["q", "next", "filename", "id"]
        self.assertEqual(choose_probe_parameter(names, "open_redirect")[0], "next")
        self.assertEqual(choose_probe_parameter(names, "path_traversal")[0], "filename")
        # Priority order decides, not alphabetical order.
        self.assertEqual(choose_probe_parameter(["url", "redirect_uri"], "open_redirect")[0],
                         "redirect_uri")
        self.assertIsNone(choose_probe_parameter(["id", "limit"], "open_redirect"))
        # Repeat calls on the same surface pick the same parameter.
        for _ in range(5):
            self.assertEqual(choose_probe_parameter(names, "open_redirect")[0], "next")

    def test_structural_parameters_are_not_template_sinks(self):
        self.assertIsNone(parameter_hint("id", "ssti"))
        self.assertIsNone(parameter_hint("limit", "ssti"))
        self.assertEqual(parameter_hint("greeting", "ssti"), "rendered-parameter")

    def test_every_hint_list_is_lower_case_and_deduplicated(self):
        for kind, hints in PARAMETER_HINTS.items():
            with self.subTest(kind=kind):
                self.assertEqual(list(hints), [h.lower() for h in hints])
                self.assertEqual(len(hints), len(set(hints)))


class OpenRedirectOracleTests(unittest.TestCase):
    def judge(self, status, location, marker="wh0123456789"):
        return open_redirect({"marker": marker, "status_code": status, "request_url": APP,
                              "probe_host": marker + ".invalid",
                              "response_headers": {"Location": location} if location else {}})

    def test_a_redirect_to_the_probe_host_is_confirmed(self):
        outcome = self.judge(302, "https://wh0123456789.invalid/cb")
        self.assertEqual(outcome["disposition"], SUPPORTED)
        self.assertTrue(outcome["comparison"]["marker_in_redirect_host"])

    def test_the_probe_url_echoed_inside_a_same_origin_location_is_refuted(self):
        """The false positive this oracle exists for: the payload IS in the header, the status IS a
        redirect, and the browser never leaves the application's origin."""
        outcome = self.judge(302, "/login?next=https%3A%2F%2Fwh0123456789.invalid%2Fcb")
        self.assertEqual(outcome["disposition"], REFUTED)
        self.assertIn("relative", outcome["explanation"])
        outcome = self.judge(302, "https://app.local/login?next=https://wh0123456789.invalid/cb")
        self.assertEqual(outcome["disposition"], REFUTED)
        self.assertTrue(outcome["comparison"]["marker_in_location"],
                        "the marker is in the header - and that is exactly why substring matching fails")
        self.assertFalse(outcome["comparison"]["marker_in_redirect_host"])

    def test_a_protocol_relative_redirect_to_the_probe_host_is_confirmed(self):
        self.assertEqual(self.judge(302, "//wh0123456789.invalid/cb")["disposition"], SUPPORTED)

    def test_a_non_redirect_is_refuted(self):
        for status in (200, 404, 500):
            with self.subTest(status=status):
                self.assertEqual(self.judge(status, "https://wh0123456789.invalid/")["disposition"],
                                 REFUTED)

    def test_a_redirect_elsewhere_off_origin_is_inconclusive_not_confirmed(self):
        outcome = self.judge(302, "https://cdn.example.test/login")
        self.assertEqual(outcome["disposition"], INCONCLUSIVE)
        self.assertEqual(outcome["evidence_requests"][0]["kind"], "probe_redirect_with_a_second_host")

    def test_a_redirect_without_a_location_is_inconclusive(self):
        self.assertEqual(self.judge(302, "")["disposition"], INCONCLUSIVE)

    def test_a_marker_is_required(self):
        with self.assertRaises(OracleError):
            open_redirect({"status_code": 302, "response_headers": {}})


    def test_a_hostname_the_application_built_around_the_marker_is_not_a_confirmation(self):
        """Partial influence over a hostname is not a redirect to a host the attacker chose.

        ``https://wh….invalid.cdn.example.com/`` contains the marker in its hostname, but it
        resolves under the application's own domain. Confirming on "the marker is in the host"
        would call this an open redirect; only equality with the probe's host does not.
        """
        marker = "wh0123456789"
        result = self.judge(302, f"https://{marker}.invalid.cdn.example.com/x", marker=marker)
        self.assertEqual(result["disposition"], INCONCLUSIVE)
        self.assertEqual(result["comparison"]["redirect_host"],
                         f"{marker}.invalid.cdn.example.com")
        self.assertNotEqual(result["comparison"]["redirect_host"],
                            result["comparison"]["probe_host"])
        self.assertTrue(result["evidence_requests"], "a second probe host is the way to decide it")

    def test_the_probes_own_host_is_the_only_confirmation(self):
        marker = "wh0123456789"
        result = self.judge(302, f"https://{marker}.invalid/cb", marker=marker)
        self.assertEqual(result["disposition"], SUPPORTED)
        self.assertEqual(result["comparison"]["redirect_host"],
                         result["comparison"]["probe_host"])


class SstiOracleTests(unittest.TestCase):
    def setUp(self):
        self.probe = ssti_probe()
        self.request = {"marker": self.probe.marker, "expected": self.probe.detail["expected"],
                        "literals": self.probe.detail["literals"], "product": SSTI_PRODUCT,
                        "factors": list(SSTI_FACTORS)}

    def judge(self, body):
        return ssti({**self.request, "response_body": body})

    def test_an_evaluated_expression_is_confirmed(self):
        for tag, needle in self.probe.detail["expected"].items():
            with self.subTest(engine=tag):
                outcome = self.judge(f"<p>Hello {needle}</p>")
                self.assertEqual(outcome["disposition"], SUPPORTED)
                self.assertIn(tag, outcome["comparison"]["evaluated_engines"])

    def test_an_echoed_expression_is_refuted(self):
        body = "<p>" + " ".join(self.probe.detail["literals"].values()) + "</p>"
        outcome = self.judge(body)
        self.assertEqual(outcome["disposition"], REFUTED)
        self.assertIn("not evaluated", outcome["explanation"])

    def test_the_product_elsewhere_in_the_page_is_not_a_confirmation(self):
        """The false positive this oracle exists for: the number is in the body, but not where the
        expression was, so nothing was evaluated."""
        outcome = self.judge(f"<p>Order total: {SSTI_PRODUCT}</p><p>{self.probe.marker}</p>")
        self.assertNotEqual(outcome["disposition"], SUPPORTED)
        self.assertEqual(outcome["comparison"]["evaluated_engines"], [])

    def test_no_reflection_is_refuted_and_names_the_blind_limitation(self):
        outcome = self.judge("<p>nothing here</p>")
        self.assertEqual(outcome["disposition"], REFUTED)
        self.assertEqual(outcome["evidence_requests"][0]["kind"],
                         "blind_template_injection_requires_a_side_channel")

    def test_a_broken_fence_is_inconclusive(self):
        outcome = self.judge(f"<p>{self.probe.marker}jinja- mangled -</p>")
        self.assertEqual(outcome["disposition"], INCONCLUSIVE)
        self.assertEqual(outcome["evidence_requests"][0]["kind"],
                         "probe_template_sink_with_engine_specific_syntax")

    def test_expected_forms_are_required(self):
        with self.assertRaises(OracleError):
            ssti({"marker": self.probe.marker, "response_body": "x"})


class PathTraversalOracleTests(unittest.TestCase):
    def setUp(self):
        self.probe = path_traversal_probe()

    def judge(self, body, *, truncated=False, payload=None):
        return path_traversal({"marker": self.probe.marker, "target": self.probe.detail["target"],
                               "payload": self.probe.payload if payload is None else payload,
                               "response_body": body, "response_body_truncated": truncated,
                               "status_code": 200})

    def test_a_content_signature_is_confirmed(self):
        outcome = self.judge("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:...")
        self.assertEqual(outcome["disposition"], SUPPORTED)
        self.assertTrue(outcome["comparison"]["signature_matched"])

    def test_the_path_echoed_in_an_error_is_refuted(self):
        """The false positive this oracle exists for: 200, the path present, nothing read."""
        outcome = self.judge("Could not open requested file: " + self.probe.payload)
        self.assertEqual(outcome["disposition"], REFUTED)
        self.assertTrue(outcome["comparison"]["payload_echoed"])
        self.assertIn("reported the path", outcome["explanation"])

    def test_an_unrelated_body_is_refuted(self):
        self.assertEqual(self.judge("<html><body>welcome</body></html>")["disposition"], REFUTED)

    def test_a_truncated_body_without_a_signature_is_inconclusive(self):
        outcome = self.judge("x" * 50, truncated=True)
        self.assertEqual(outcome["disposition"], INCONCLUSIVE)
        self.assertEqual(outcome["evidence_requests"][0]["kind"], "retest_with_complete_response")

    def test_a_windows_signature_is_recognised(self):
        probe = path_traversal_probe("windows_ini")
        outcome = path_traversal({"marker": probe.marker, "target": probe.detail["target"],
                                  "payload": probe.payload, "status_code": 200,
                                  "response_body": "; for 16-bit app support\r\n[fonts]\r\n"})
        self.assertEqual(outcome["disposition"], SUPPORTED)

    def test_the_record_keeps_the_signature_not_the_file(self):
        outcome = self.judge("root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:")
        serialised = str(outcome["comparison"])
        self.assertNotIn("alice", serialised, "the file's content must not enter the record")
        self.assertNotIn("/home/", serialised)

    def test_an_unknown_target_is_an_oracle_error(self):
        with self.assertRaises(OracleError):
            path_traversal({"target": "nope", "response_body": "", "payload": "x"})


if __name__ == "__main__":
    unittest.main()


class ComparisonSummaryTests(unittest.TestCase):
    """A validation record stores a comparison summary, never a raw response value.

    `ValidationRecordStore.persist` writes the oracle's `comparison` dict verbatim, and
    `core/validation_engine/records.py` states a record holds "references and a comparison
    summary -- never raw bodies, secrets or tokens". The redirect oracle stored the raw
    `Location` header, which on the auth-flow endpoints a redirect-shaped parameter names is
    routinely where an OAuth authorization code or a reset token lives.
    """
    MARKER = "wh0123456789"

    def comparison(self, location):
        host = self.MARKER + ".invalid"
        return open_redirect({"marker": self.MARKER, "probe_host": host, "status_code": 302,
                              "request_url": APP,
                              "response_headers": {"Location": location}})["comparison"]

    def test_the_raw_location_header_is_not_part_of_the_comparison(self):
        secret = "https://app.local/callback?code=4/0AY-authorization-code&state=opaque"
        comparison = self.comparison(secret)
        serialized = json.dumps(comparison, sort_keys=True)
        self.assertNotIn("authorization-code", serialized)
        self.assertNotIn("code=", serialized)
        self.assertNotIn(secret, serialized)
        # What the verdict actually turns on is still recorded.
        self.assertEqual(comparison["redirect_host"], "app.local")
        self.assertIs(comparison["location_present"], True)
        self.assertIs(comparison["marker_in_location"], False)

    def test_a_missing_location_is_distinguishable_from_a_relative_one(self):
        """Both leave `redirect_host` empty, and they are different findings: no Location at all
        is inconclusive, while a relative one refutes. `location_present` is what separates them
        once the raw header is no longer stored."""
        absent, relative = self.comparison(""), self.comparison("/login?next=x")
        self.assertEqual(absent["redirect_host"], relative["redirect_host"])
        self.assertIs(absent["location_present"], False)
        self.assertIs(relative["location_present"], True)
