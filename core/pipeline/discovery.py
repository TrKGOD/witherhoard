"""Observation stage: project discovery metadata into the engagement graph.

All input is untrusted. Discovery can add endpoints and parameter nodes, but it cannot create
identities, roles or authorization edges. Documented-but-unexecuted API operations remain
inferred rather than being presented as live observations.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from core.browser.routes import normalize_route
from core.redaction import is_sensitive_name as _is_sensitive_name


def _origin_of(url: str) -> str:
    parsed = urlsplit(str(url))
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def project_discovery(ingestor, report: dict, *, origin: str) -> dict:
    """Fold a guarded discovery report into the graph; ignore malformed/cross-origin URLs."""
    graph = ingestor.graph
    created = {"endpoints": 0, "parameters": 0, "skipped_cross_origin": 0}
    nodes: dict = {}

    def endpoint(method: str, url: str, trust: str):
        if not isinstance(url, str) or not url:
            return None
        try:
            parsed = urlsplit(url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                return None
            if _origin_of(url) != origin.lower():
                created["skipped_cross_origin"] += 1
                return None
            template, _query = normalize_route(parsed.path or "/")
        except (TypeError, ValueError):
            return None
        method = str(method or "GET").upper()
        key = (method, template)
        if key not in nodes:
            nodes[key] = ingestor.register_endpoint(method, origin, template, trust=trust, provenance="discovery")
            created["endpoints"] += 1
        return nodes[key]

    def parameter(node_id: str, method: str, template: str, name: str,
                  location: str = "query", trust: str = "observed"):
        if not isinstance(name, str) or not name or _is_sensitive_name(name):
            return
        method = str(method or "GET").upper()
        location = str(location or "query").lower()
        if location == "formdata":
            location = "form"
        if location not in {"query", "path", "header", "cookie", "body", "form"}:
            location = "other"
        suffix = "?" if location == "query" else f"#{location}:"
        key = f"{method} {origin}{template}{suffix}{name}"
        param = graph.upsert_node("parameter", key, label=name, trust=trust,
                                  provenance=[{"source": "discovery"}], confidence=0.5)
        graph.upsert_edge(node_id, "ACCEPTS", param, trust=trust,
                          provenance=[{"source": "discovery"}], confidence=0.5)
        created["parameters"] += 1

    observed_endpoints = report.get("observed_endpoints", [])
    if isinstance(observed_endpoints, list):
        for url in observed_endpoints:
            endpoint("GET", url, "observed")
    inferred_endpoints = report.get("inferred_javascript_endpoints", [])
    if isinstance(inferred_endpoints, list):
        for url in inferred_endpoints:
            endpoint("GET", url, "inferred")

    operations = report.get("api_operations", [])
    if isinstance(operations, list):
        for operation in operations:
            if not isinstance(operation, dict):
                continue
            status = operation.get("status")
            operation_trust = "inferred" if status == "documented_operation_not_executed" else "observed"
            node = endpoint(operation.get("method", "GET"), operation.get("url", ""), operation_trust)
            if node is None:
                continue
            parsed = urlsplit(str(operation["url"]))
            template, _ = normalize_route(parsed.path or "/")
            parameters = operation.get("parameters", [])
            if not isinstance(parameters, list):
                continue
            for item in parameters:
                if isinstance(item, dict) and item.get("name"):
                    parameter(node, operation.get("method", "GET"), template, str(item["name"]),
                              location=item.get("in", "query"), trust=operation_trust)

    # Query keys discovered in links and JavaScript call sites; values never enter the graph.
    endpoint_parameters = report.get("endpoint_parameters", [])
    if isinstance(endpoint_parameters, list):
        for item in endpoint_parameters:
            if not isinstance(item, dict):
                continue
            method = str(item.get("method", "GET")).upper()
            url = str(item.get("url", ""))
            trust = "inferred" if item.get("trust") == "inferred" else "observed"
            node = endpoint(method, url, trust)
            if node is None:
                continue
            parsed = urlsplit(url)
            template, _ = normalize_route(parsed.path or "/")
            names = item.get("parameter_names", [])
            if isinstance(names, list):
                for name in names:
                    parameter(node, method, template, name, location="query", trust=trust)

    observations = report.get("observations", [])
    if isinstance(observations, list):
        for observation in observations:
            if not isinstance(observation, dict) or observation.get("type") != "form-observed":
                continue
            method = str(observation.get("method", "GET")).upper()
            url = str(observation.get("url", ""))
            node = endpoint(method, url, "observed")
            if node is None:
                continue
            parsed = urlsplit(url)
            template, _ = normalize_route(parsed.path or "/")
            names = observation.get("parameter_names", [])
            if isinstance(names, list):
                for name in names:
                    parameter(node, method, template, name, location="form")
    return created


def compare_identity_discovery_reports(identity_a: str, report_a: dict,
                                       identity_b: str, report_b: dict) -> dict:
    """Compare normalized surfaces for two pre-authorized identities.

    Differences are reachability observations only; they do not establish an authorization
    flaw. Query values are never compared or returned.
    """
    def surface(report):
        endpoints = set()
        parameters = set()

        def normalized(url):
            try:
                parsed = urlsplit(str(url))
                if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                    return None
                return _origin_of(str(url)), normalize_route(parsed.path or "/")[0]
            except (TypeError, ValueError):
                return None

        for key in ("observed_endpoints", "inferred_javascript_endpoints"):
            urls = report.get(key, [])
            if not isinstance(urls, list):
                continue
            for url in urls:
                normalized_url = normalized(url)
                if normalized_url:
                    origin, template = normalized_url
                    endpoints.add(("GET", origin, template))

        operations = report.get("api_operations", [])
        if isinstance(operations, list):
            for operation in operations:
                if not isinstance(operation, dict):
                    continue
                url = str(operation.get("url", ""))
                normalized_url = normalized(url)
                if not normalized_url:
                    continue
                origin, template = normalized_url
                method = str(operation.get("method", "GET")).upper()
                endpoints.add((method, origin, template))
                operation_parameters = operation.get("parameters", [])
                if not isinstance(operation_parameters, list):
                    continue
                for item in operation_parameters:
                    if not isinstance(item, dict):
                        continue
                    name = item.get("name")
                    if not isinstance(name, str) or not name or _is_sensitive_name(name):
                        continue
                    location = str(item.get("in") or "query").lower()
                    if location == "formdata":
                        location = "form"
                    parameters.add((method, origin, template, location, name))

        endpoint_parameters = report.get("endpoint_parameters", [])
        if isinstance(endpoint_parameters, list):
            for item in endpoint_parameters:
                if not isinstance(item, dict):
                    continue
                url = str(item.get("url", ""))
                normalized_url = normalized(url)
                if not normalized_url:
                    continue
                origin, template = normalized_url
                method = str(item.get("method", "GET")).upper()
                names = item.get("parameter_names", [])
                if not isinstance(names, list):
                    continue
                for name in names:
                    if isinstance(name, str) and name and not _is_sensitive_name(name):
                        parameters.add((method, origin, template, "query", name))

        observations = report.get("observations", [])
        if isinstance(observations, list):
            for observation in observations:
                if not isinstance(observation, dict) or observation.get("type") != "form-observed":
                    continue
                url = str(observation.get("url", ""))
                normalized_url = normalized(url)
                if not normalized_url:
                    continue
                origin, template = normalized_url
                method = str(observation.get("method", "GET")).upper()
                names = observation.get("parameter_names", [])
                if not isinstance(names, list):
                    continue
                for name in names:
                    if isinstance(name, str) and name and not _is_sensitive_name(name):
                        parameters.add((method, origin, template, "form", name))

        return endpoints, parameters

    endpoints_a, parameters_a = surface(report_a)
    endpoints_b, parameters_b = surface(report_b)
    return {
        "identity_a": identity_a,
        "identity_b": identity_b,
        "endpoints_only_a": [list(item) for item in sorted(endpoints_a - endpoints_b)],
        "endpoints_only_b": [list(item) for item in sorted(endpoints_b - endpoints_a)],
        "endpoints_shared": [list(item) for item in sorted(endpoints_a & endpoints_b)],
        "parameters_only_a": [list(item) for item in sorted(parameters_a - parameters_b)],
        "parameters_only_b": [list(item) for item in sorted(parameters_b - parameters_a)],
        "note": "Observed reachability differences are investigation leads, not confirmed authorization findings.",
    }
