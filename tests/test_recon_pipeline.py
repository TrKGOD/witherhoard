"""Unit coverage for the integrated reconnaissance pipeline's deterministic boundaries."""
import unittest

from core.graph.schema import validate_edge
from core.recon.pipeline import ReconConfig, ReconError, _domain, _in_domain, _parameter_names, _safe_url, classify_endpoint, ReconnaissancePipeline
from core.intelligence.bus import DiscoveryBus
from core.tools.runner import _sanitize_artifact_text


class ReconNormalizationTests(unittest.TestCase):
    def test_domain_normalization_and_boundary(self):
        self.assertEqual(_domain("HTTPS://API.Example.COM:443/path"), "api.example.com")
        self.assertTrue(_in_domain("a.api.example.com", "example.com"))
        self.assertFalse(_in_domain("notexample.com", "example.com"))
        with self.assertRaises(ReconError):
            _domain("127.0.0.1")

    def test_safe_url_drops_all_values_and_fragment(self):
        self.assertEqual(_safe_url("https://app.example.com/a?x=1&token=secret#frag"),
                         "https://app.example.com/a")

    def test_parameter_names_exclude_sensitive_fields(self):
        self.assertEqual(_parameter_names("https://app.example.com/a?id=1&token=abc&q=hello"),
                         ["id", "q"])

    def test_endpoint_classification_is_leads_only(self):
        leads = classify_endpoint("https://app.example.com/admin/search?url=x&q=y", ["url", "q"])
        categories = {item["category"] for item in leads}
        self.assertIn("authorization_bola_bfla", categories)
        self.assertIn("ssrf_open_redirect", categories)
        self.assertIn("injection_reflection", categories)
        self.assertTrue(all(item["status"] == "investigation_lead_not_a_finding" for item in leads))

    def test_config_bounds_and_tool_allowlist(self):
        self.assertEqual(ReconConfig().validate().max_crawl_depth, 2)
        with self.assertRaises(ReconError):
            ReconConfig(max_concurrency=9).validate()
        with self.assertRaises(ReconError):
            ReconConfig(enabled_tools=("httpx", "httpx")).validate()
        with self.assertRaises(ReconError):
            ReconConfig(enabled_tools=("arbitrary-command",)).validate()

    def test_url_dedup_merges_provenance_and_prefers_current_observation(self):
        items = ReconnaissancePipeline._dedupe_urls([
            {"url": "https://app.example.com/a?token=1", "parameter_names": ["id"],
             "source": "gau", "state": "historical_only", "evidence_refs": ["ev-old"]},
            {"url": "https://app.example.com/a?token=2", "parameter_names": ["q"],
             "source": "katana", "state": "currently_observed", "evidence_refs": ["ev-live"]},
        ])
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["url"], "https://app.example.com/a")
        self.assertEqual(items[0]["state"], "currently_observed")
        self.assertEqual(items[0]["parameter_names"], ["id", "q"])
        self.assertEqual(items[0]["evidence_refs"], ["ev-live", "ev-old"])

    def test_raw_artifact_redacts_query_values_and_sensitive_headers(self):
        raw = (b'{"url":"https://app.example.com/item?id=42&token=secret",'
               b'"header":{"Content-Type":"application/json","Set-Cookie":"sid=private"}}')
        safe = _sanitize_artifact_text(raw).decode()
        self.assertIn("id=", safe)
        self.assertNotIn("42", safe)
        self.assertNotIn("secret", safe)
        self.assertNotIn("sid=private", safe)
        self.assertIn("application/json", safe)

    def test_host_asset_bus_projection_reuses_canonical_host_node_type(self):
        class Graph:
            def __init__(self):
                self.nodes = []
            def upsert_node(self, node_type, key, **kwargs):
                self.nodes.append((node_type, key, kwargs))
                return f"{node_type}:{key}"
            def upsert_edge(self, *args, **kwargs):
                return "edge"

        bus = DiscoveryBus.__new__(DiscoveryBus)
        bus.graph = Graph()
        bus._project({
            "kind": "asset", "key": "api.example.com", "trust": "observed",
            "confidence": 0.8, "discovery_id": "disc-1", "published_by": "recon",
            "payload": {"asset_type": "host", "surface_state": "discovered"},
        })
        self.assertEqual(bus.graph.nodes[0][0], "host")
        self.assertEqual(bus.graph.nodes[0][1], "api.example.com")

    def test_graph_supports_recon_relationships_without_authorization_edges(self):
        validate_edge("SUBDOMAIN_OF", "host", "host")
        validate_edge("RESOLVES_TO", "host", "service")
        validate_edge("EXPOSES", "service", "endpoint")
        validate_edge("DISCOVERED_BY", "route", "tool")


if __name__ == "__main__":
    unittest.main()
