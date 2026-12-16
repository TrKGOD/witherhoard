import unittest

from core.pipeline.discovery import compare_identity_discovery_reports


class IdentityDiscoveryComparisonTests(unittest.TestCase):
    def test_compares_normalized_endpoints_and_parameter_names_only(self):
        alice = {
            "observed_endpoints": ["https://app.example/api/users/123"],
            "inferred_javascript_endpoints": [],
            "api_operations": [{"url": "https://app.example/api/orders", "method": "POST",
                                "parameters": [{"name": "orderId", "in": "body"}]}],
            "endpoint_parameters": [{"url": "https://app.example/api/users/123",
                                     "method": "GET", "parameter_names": ["page", "ownerId"]}],
            "observations": [{"type": "form-observed", "url": "https://app.example/search",
                              "method": "POST", "parameter_names": ["filter"]}],
            "observations": [{"type": "form-observed", "url": "https://app.example/search",
                              "method": "POST", "parameter_names": ["filter"]}],
        }
        bob = {
            "observed_endpoints": ["https://app.example/api/users/987"],
            "inferred_javascript_endpoints": ["https://app.example/api/profile"],
            "api_operations": [{"url": "https://app.example/api/orders", "method": "POST",
                                "parameters": []}],
            "endpoint_parameters": [{"url": "https://app.example/api/users/987",
                                     "method": "GET", "parameter_names": ["page"]}],
        }
        diff = compare_identity_discovery_reports("alice", alice, "bob", bob)
        self.assertEqual(diff["endpoints_only_a"], [])
        self.assertEqual(diff["endpoints_only_b"], [["GET", "https://app.example", "/api/profile"]])
        self.assertEqual(diff["parameters_only_a"], [
            ["GET", "https://app.example", "/api/users/{id}", "query", "ownerId"],
            ["POST", "https://app.example", "/api/orders", "body", "orderId"],
            ["POST", "https://app.example", "/search", "form", "filter"],
            ["POST", "https://app.example", "/search", "form", "filter"],
        ])
        self.assertEqual(diff["endpoints_shared"], [
            ["GET", "https://app.example", "/api/users/{id}"],
            ["POST", "https://app.example", "/api/orders"],
        ])
        self.assertIn("not confirmed", diff["note"])

    def test_does_not_accept_malformed_or_unqualified_urls(self):
        diff = compare_identity_discovery_reports(
            "a", {"observed_endpoints": ["javascript:alert(1)"]},
            "b", {"observed_endpoints": []},
        )
        self.assertEqual(diff["endpoints_only_a"], [])


class _FakeGraph:
    def __init__(self):
        self.nodes = []
        self.edges = []

    def upsert_node(self, kind, key, **kwargs):
        self.nodes.append((kind, key, kwargs))
        return key

    def upsert_edge(self, source, relation, target, **kwargs):
        self.edges.append((source, relation, target, kwargs))


class _FakeIngestor:
    def __init__(self):
        self.graph = _FakeGraph()

    def register_endpoint(self, method, origin, template, **kwargs):
        return f"{method} {origin}{template}"


class DiscoveryProjectionTests(unittest.TestCase):
    def test_parameter_locations_remain_distinct_in_the_attack_graph(self):
        from core.pipeline.discovery import project_discovery

        ingestor = _FakeIngestor()
        report = {
            "api_operations": [{"url": "https://app.example/api/items", "method": "POST",
                                "status": "documented_operation_not_executed",
                                "parameters": [{"name": "id", "in": "query"},
                                               {"name": "id", "in": "body"}]}],
            "observations": [{"type": "form-observed", "url": "https://app.example/search",
                              "method": "POST", "parameter_names": ["id"]}],
        }
        project_discovery(ingestor, report, origin="https://app.example")
        keys = {key for kind, key, _ in ingestor.graph.nodes if kind == "parameter"}
        self.assertIn("POST https://app.example/api/items?id", keys)
        self.assertIn("POST https://app.example/api/items#body:id", keys)
        self.assertIn("POST https://app.example/search#form:id", keys)
        body_node = next(kwargs for kind, key, kwargs in ingestor.graph.nodes
                         if kind == "parameter" and key.endswith("#body:id"))
        self.assertEqual(body_node["trust"], "inferred")

    def test_sensitive_parameter_names_are_not_projected(self):
        from core.pipeline.discovery import project_discovery

        ingestor = _FakeIngestor()
        project_discovery(ingestor, {
            "endpoint_parameters": [{"url": "https://app.example/search",
                                     "method": "GET", "parameter_names": ["page", "password"]}],
        }, origin="https://app.example")
        keys = {key for kind, key, _ in ingestor.graph.nodes if kind == "parameter"}
        self.assertTrue(any(key.endswith("?page") for key in keys))
        self.assertFalse(any("password" in key for key in keys))


if __name__ == "__main__":
    unittest.main()
