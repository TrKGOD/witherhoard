"""Unit tests for the probe-placement helper (``core.request_shape``).

These pin the request SHAPE -- method, url, body, Content-Type -- for each input location without
a broker, so the executor's manifest-building can rely on one tested definition. The end-to-end
proof that a placed POST body actually reaches a lab target through the broker and is validated is
in ``tests/test_pipeline_e2e.py``; this is the layer below it.
"""
import json
import unittest
from urllib.parse import parse_qs, urlsplit

from core.request_shape import (BODY_LOCATIONS, FORM_BODY, JSON_BODY, QUERY, PlacedRequest,
                                RequestShapeError, is_body_location, normalize_location,
                                place_probe)


class NormalizeLocationTests(unittest.TestCase):
    def test_canonical_names_pass_through(self):
        for name in (QUERY, FORM_BODY, JSON_BODY):
            self.assertEqual(normalize_location(name), name)

    def test_none_and_empty_are_the_query_string(self):
        # A parameter with no recorded location is a query parameter -- the common case, and what
        # keeps every pre-existing hypothesis executable unchanged.
        self.assertEqual(normalize_location(None), QUERY)
        self.assertEqual(normalize_location(""), QUERY)

    def test_discovery_aliases_map_to_canonical(self):
        # core.graph.ingest labels form fields "form" and query params "query".
        self.assertEqual(normalize_location("form"), FORM_BODY)
        self.assertEqual(normalize_location("json"), JSON_BODY)
        self.assertEqual(normalize_location("QUERY"), QUERY)

    def test_unknown_location_is_refused(self):
        with self.assertRaises(RequestShapeError):
            normalize_location("header")
        with self.assertRaises(RequestShapeError):
            normalize_location("cookie")

    def test_is_body_location(self):
        self.assertFalse(is_body_location(QUERY))
        self.assertTrue(is_body_location(FORM_BODY))
        self.assertTrue(is_body_location(JSON_BODY))
        for loc in BODY_LOCATIONS:
            self.assertTrue(is_body_location(loc))


class QueryPlacementTests(unittest.TestCase):
    def test_query_probe_is_a_get_with_the_value_in_the_query_string(self):
        placed = place_probe(origin="http://127.0.0.1:8080", path="/search",
                             endpoint_method="GET", location=QUERY, parameter="q", value="mark123")
        self.assertEqual(placed.method, "GET")
        self.assertIsNone(placed.body)
        self.assertEqual(placed.headers, {})
        self.assertEqual(placed.location, QUERY)
        parsed = urlsplit(placed.url)
        self.assertEqual(parsed.path, "/search")
        self.assertEqual(parse_qs(parsed.query), {"q": ["mark123"]})

    def test_query_probe_stays_a_get_even_on_a_post_endpoint(self):
        # A query-located probe is read-only whatever the endpoint's declared method: the value
        # goes in the query string and the method is GET, so this never becomes a state change.
        placed = place_probe(origin="http://127.0.0.1:8080", path="/x", endpoint_method="POST",
                             location=QUERY, parameter="a", value="v")
        self.assertEqual(placed.method, "GET")
        self.assertIsNone(placed.body)

    def test_the_probed_parameter_is_the_only_one_in_the_query(self):
        # Matches the executor's long-standing behaviour: the probe replaces the whole query.
        placed = place_probe(origin="http://h", path="/p", endpoint_method="GET",
                             location=QUERY, parameter="only", value="1")
        self.assertEqual(parse_qs(urlsplit(placed.url).query), {"only": ["1"]})


class FormBodyPlacementTests(unittest.TestCase):
    def test_form_body_is_urlencoded_with_the_right_content_type(self):
        placed = place_probe(origin="http://127.0.0.1:8080", path="/login", endpoint_method="POST",
                             location=FORM_BODY, parameter="username", value="a' OR '1'='1")
        self.assertEqual(placed.method, "POST")
        self.assertEqual(placed.headers, {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(placed.location, FORM_BODY)
        self.assertEqual(urlsplit(placed.url).query, "")  # the value is in the body, not the query
        self.assertEqual(parse_qs(placed.body), {"username": ["a' OR '1'='1"]})

    def test_form_body_keeps_the_endpoints_body_method(self):
        placed = place_probe(origin="http://h", path="/p", endpoint_method="PATCH",
                             location=FORM_BODY, parameter="x", value="y")
        self.assertEqual(placed.method, "PATCH")


class JsonBodyPlacementTests(unittest.TestCase):
    def test_json_body_is_a_one_key_document_with_the_json_content_type(self):
        placed = place_probe(origin="http://127.0.0.1:8080", path="/api/render",
                             endpoint_method="POST", location=JSON_BODY, parameter="template",
                             value="{{7919*7907}}")
        self.assertEqual(placed.method, "POST")
        self.assertEqual(placed.headers, {"Content-Type": "application/json"})
        self.assertEqual(json.loads(placed.body), {"template": "{{7919*7907}}"})
        self.assertEqual(urlsplit(placed.url).query, "")

    def test_json_body_value_survives_round_trip_including_quotes(self):
        placed = place_probe(origin="http://h", path="/p", endpoint_method="POST",
                             location="json", parameter="q", value='he said "hi" & <b>')
        self.assertEqual(json.loads(placed.body), {"q": 'he said "hi" & <b>'})


class BodyOnReadMethodIsRefusedTests(unittest.TestCase):
    def test_a_body_location_on_a_get_endpoint_raises(self):
        # The caller turns this into an INCONCLUSIVE evidence request: a form/JSON parameter was
        # recorded on an endpoint whose method cannot carry a body, which is a surface
        # contradiction, not something to paper over by sending a GET.
        for loc in (FORM_BODY, JSON_BODY):
            with self.assertRaises(RequestShapeError):
                place_probe(origin="http://h", path="/p", endpoint_method="GET",
                            location=loc, parameter="x", value="y")

    def test_an_unknown_location_raises(self):
        with self.assertRaises(RequestShapeError):
            place_probe(origin="http://h", path="/p", endpoint_method="POST",
                        location="header", parameter="x", value="y")


if __name__ == "__main__":
    unittest.main()
