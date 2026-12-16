"""Orchestration tests with synthetic tool outputs; no network or external binaries are used."""
import unittest

from core.recon.pipeline import ReconConfig, ReconnaissancePipeline


class FakeGraph:
    def __init__(self):
        self.nodes_by_id = {}
        self.edges = []

    def node_id(self, node_type, key):
        return f"{node_type}:{key}"

    def get_node_by_id(self, node_id):
        return self.nodes_by_id.get(node_id)

    def upsert_node(self, node_type, key, label=None, attributes=None, trust="observed",
                    provenance=None, confidence=0.5):
        node_id = self.node_id(node_type, key)
        old = self.nodes_by_id.get(node_id, {"attributes": {}, "provenance": []})
        old["attributes"].update(attributes or {})
        old["provenance"].extend(provenance or [])
        old.update({"node_type": node_type, "key": key, "label": label or key,
                    "trust": trust, "confidence": confidence})
        self.nodes_by_id[node_id] = old
        return node_id

    def upsert_edge(self, src, edge_type, dst, **kwargs):
        self.edges.append((src, edge_type, dst, kwargs))
        return len(self.edges)


class FakeBus:
    def __init__(self):
        self.events = []

    def publish(self, **kwargs):
        self.events.append(kwargs)
        return {"event_id": str(len(self.events))}


class FakeObservations:
    def __init__(self):
        self.items = []

    def list(self):
        return list(self.items)


class FakeTools:
    def __init__(self):
        self.observations = FakeObservations()
        self.calls = []
        self.next_id = 0

    def detect_version(self, tool_id, *, task_id):
        return {"tool_id": tool_id, "status": "version_unreported"}

    def _scope_asset_gate(self, target):
        from urllib.parse import urlsplit
        host = (urlsplit(target if "://" in target else "https://" + target).hostname or "").lower()
        return None if host == "example.com" or host.endswith(".example.com") else "target_outside_engagement_assets"

    def run(self, capability, *, target, task_id, max_profile=None, stdin_data=None,
            tool_options=None, tool_ids=None):
        self.calls.append((capability, target))
        items = []
        if capability == "subdomain_discovery":
            items = [
                {"observation_type": "subdomain", "tool_id": "subfinder",
                 "data": {"host": "api.example.com"}, "observation_id": "sub-1"},
                {"observation_type": "subdomain", "tool_id": "assetfinder",
                 "data": {"host": "outside.example.net"}, "observation_id": "sub-2"},
            ]
            ran = ["subfinder", "assetfinder"]
        elif capability == "historical_url_discovery":
            items = [
                {"observation_type": "historical_url", "tool_id": "waymore",
                 "data": {"url": "https://api.example.com/old?id=1&token=private",
                          "query_param_names": ["id"]}, "observation_id": "hist-1"},
                {"observation_type": "historical_url", "tool_id": "gau",
                 "data": {"url": "https://outside.example.net/archive",
                          "query_param_names": []}, "observation_id": "hist-2"},
            ]
            ran = ["waymore", "gau"]
        elif capability == "url_normalization":
            items = [
                {"observation_type": "route", "tool_id": "uro",
                 "data": {"url": "https://api.example.com/old", "query_param_names": ["id"]},
                 "observation_id": "uro-1"},
            ]
            ran = ["uro"]
        else:
            ran = []
        self.observations.items.extend(items)
        return {"capability": capability, "target": target, "ran": ran,
                "refused": None,
                "runs": [{"tool_id": tool_id, "observation_ids": [item["observation_id"] for item in items
                                                                     if item["tool_id"] == tool_id],
                          "detail": {}}
                         for tool_id in ran]}


class FakeAssessment:
    def __init__(self):
        self.graph = FakeGraph()
        self.observed = []
        self.workflow = None
        self.engagement_id = "eng-test"

    def observe(self, report, *, origin):
        self.observed.append((report, origin))
        return {"endpoints": len(report.get("observed_endpoints", []))}


class ReconOrchestrationTests(unittest.TestCase):
    def test_browser_forms_are_recorded_without_submission_and_sensitive_fields_are_filtered(self):
        tools = FakeTools()
        assessment = FakeAssessment()
        bus = FakeBus()
        pipeline = ReconnaissancePipeline(
            tools, assessment, config=ReconConfig(passive_only=True), discovery_bus=bus)
        graph = assessment.graph
        graph.upsert_node("host", "api.example.com")
        graph.upsert_node("service", "https://api.example.com")
        form = {
            "url": "https://api.example.com/login?token=secret",
            "method": "POST",
            "fields": [
                {"name": "username", "type": "text", "required": True},
                {"name": "password", "type": "password", "required": True},
            ],
            "hidden_field_names": ["csrf_token"],
            "state_changing": True,
            "destructive": False,
            "auto_submit_allowed": False,
            "evidence_refs": ["ev-form-1"],
        }
        result = pipeline._record_browser_form(
            form, origin="https://api.example.com", task_id="task-form")

        self.assertEqual(result["surface_state"], "form_observed")
        self.assertEqual(result["parameter_names"], ["username"])
        self.assertTrue(result["state_changing"])
        self.assertFalse(result["auto_submit_allowed"])
        self.assertEqual(tools.calls, [])
        endpoint = next(node for node in graph.nodes_by_id.values()
                        if node["node_type"] == "endpoint")
        self.assertEqual(endpoint["attributes"]["surface_state"], "form_observed")
        parameters = [node for node in graph.nodes_by_id.values()
                      if node["node_type"] == "parameter"]
        self.assertEqual(len(parameters), 1)
        self.assertEqual(parameters[0]["attributes"]["location"], "form")
        self.assertNotIn("password", str(graph.nodes_by_id))
        self.assertNotIn("csrf_token", str(graph.nodes_by_id))
        self.assertTrue(any(event.get("kind") == "parameter" for event in bus.events))

    def test_active_pipeline_projects_live_routes_and_keeps_scope_exclusions(self):
        class ActiveFakeTools(FakeTools):
            def run(self, capability, *, target, task_id, max_profile=None, stdin_data=None,
                    tool_options=None, tool_ids=None):
                if capability not in {"dns_resolution", "http_probing", "route_discovery",
                                       "url_normalization", "subdomain_discovery"}:
                    return super().run(capability, target=target, task_id=task_id,
                                       max_profile=max_profile, stdin_data=stdin_data,
                                       tool_options=tool_options, tool_ids=tool_ids)
                self.calls.append((capability, target))
                self.next_id += 1
                obs_id = "active-" + str(self.next_id)
                if capability == "dns_resolution":
                    observation = {"observation_type": "dns_record", "tool_id": "dnsx",
                                   "data": {"host": target, "a_records": ["203.0.113.10"]},
                                   "observation_id": obs_id}
                    ran = ["dnsx"]
                elif capability == "http_probing":
                    observation = {"observation_type": "http_service", "tool_id": "httpx",
                                   "data": {"url": target, "status": 200, "title": "App",
                                            "technologies": ["nginx"], "content_type": "text/html",
                                            "response_headers": {"server": "nginx"}},
                                   "observation_id": obs_id}
                    ran = ["httpx"]
                elif capability == "route_discovery":
                    host = target.split("://", 1)[-1]
                    path = "/login?next=%2Fdashboard" if host.startswith("example.com") else "/api/v1/users?id=42"
                    observation = {"observation_type": "route", "tool_id": "katana",
                                   "data": {"url": target.rstrip("/") + path,
                                            "query_param_names": ["next"] if "login" in path else ["id"]},
                                   "observation_id": obs_id}
                    ran = ["katana"]
                elif capability == "url_normalization":
                    urls = (stdin_data or {}).get("uro", "").splitlines()
                    observations = [
                        {"observation_type": "route", "tool_id": "uro",
                         "data": {"url": url}, "observation_id": f"{obs_id}-{index}"}
                        for index, url in enumerate(urls)
                    ]
                    self.observations.items.extend(observations)
                    ran = ["uro"]
                    return {"capability": capability, "target": target, "ran": ran,
                            "refused": None,
                            "runs": [{"tool_id": "uro",
                                      "observation_ids": [item["observation_id"] for item in observations],
                                      "detail": {}}]}
                else:
                    observation = {"observation_type": "subdomain", "tool_id": "subfinder",
                                   "data": {"host": "api.example.com"},
                                   "observation_id": obs_id}
                    ran = ["subfinder"]
                self.observations.items.append(observation)
                return {"capability": capability, "target": target, "ran": ran,
                        "refused": None,
                        "runs": [{"tool_id": ran[0], "observation_ids": [obs_id], "detail": {}}]}

        tools = ActiveFakeTools()
        assessment = FakeAssessment()
        bus = FakeBus()
        config = ReconConfig(
            passive_only=False,
            enabled_tools=("subfinder", "dnsx", "httpx", "katana", "uro"),
            historical_url_collection=False,
            javascript_crawling=False,
        )
        report = ReconnaissancePipeline(
            tools, assessment, config=config, discovery_bus=bus).run(
                "example.com", task_id="task-active")

        self.assertEqual(report["status"], "completed")
        self.assertGreaterEqual(len(report["services"]), 2)
        self.assertGreaterEqual(len(report["live_urls"]), 1)
        self.assertTrue(any("api/v1/users" in item["url"] for item in report["live_urls"]))
        self.assertTrue(any(item["category"] == "api_surface"
                            for item in report["endpoint_leads"]))
        self.assertTrue(assessment.observed)
        self.assertTrue(any(edge[1] == "EXPOSES" for edge in assessment.graph.edges))
        self.assertTrue(any(event.get("kind") == "endpoint" for event in bus.events))
        self.assertFalse(any("outside.example.net" in target for _, target in tools.calls))
        self.assertFalse(report["security_invariants"]["out_of_scope_assets_contacted"])

    def test_passive_pipeline_keeps_archive_urls_historical_and_records_exclusions(self):
        tools = FakeTools()
        assessment = FakeAssessment()
        bus = FakeBus()
        config = ReconConfig(
            passive_only=True,
            enabled_tools=("subfinder", "assetfinder", "waymore", "gau", "uro"),
            historical_url_collection=True,
            javascript_crawling=False,
        )
        report = ReconnaissancePipeline(
            tools, assessment, config=config, discovery_bus=bus).run(
                "example.com", task_id="task-recon")

        self.assertEqual(report["status"], "completed")
        self.assertEqual([item["host"] for item in report["assets"]],
                         ["api.example.com", "example.com"])
        self.assertEqual(len(report["historical_urls"]), 1)
        self.assertEqual(report["historical_urls"][0]["state"], "historical_only")
        self.assertEqual(report["live_urls"], [])
        self.assertEqual(report["endpoints"], [])
        self.assertTrue(any(item["host"] == "outside.example.net"
                            for item in report["excluded_assets"]))
        self.assertTrue(any(item["url"] == "https://outside.example.net/archive"
                            for item in report["excluded_urls"]))
        self.assertFalse(any(capability in {"http_probing", "route_discovery"}
                             for capability, _ in tools.calls))
        self.assertFalse(any("token=private" in str(event.get("payload"))
                             for event in bus.events))
        route_nodes = [node for node in assessment.graph.nodes_by_id.values()
                       if node["node_type"] == "route"]
        self.assertTrue(any(node["attributes"].get("surface_state") == "historical_only"
                            for node in route_nodes))
        self.assertTrue(any(node["attributes"].get("surface_state") == "scope_excluded"
                            for node in route_nodes))
        self.assertFalse(report["security_invariants"]["historical_urls_marked_live"])


if __name__ == "__main__":
    unittest.main()
