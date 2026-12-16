"""Observation stage: project a discovery report into the engagement graph as *observed* structure.

The report comes from the guarded same-origin discovery runner (``scripts/active_surface.py``),
which already fetches only through the scope-enforcing broker. Everything projected here is
``observed`` (or ``inferred`` for endpoints that were only mentioned in JavaScript) with
provenance ``discovery`` and a confidence below the operator's own declarations. Discovery can
add structure, but it cannot create an identity, a role or an authorization edge: the graph's
trust boundary refuses those below control-plane trust, and nothing here attempts them.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from core.browser.routes import normalize_route
from core.redaction import is_sensitive_name as _is_sensitive_name


def _origin_of(url: str) -> str:
    parsed = urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def project_discovery(ingestor, report: dict, *, origin: str) -> dict:
    """Fold ``report`` into the graph; returns counts. Cross-origin URLs are ignored."""
    graph = ingestor.graph
    created = {"endpoints": 0, "parameters": 0, "skipped_cross_origin": 0}
    nodes: dict = {}

    def endpoint(method: str, url: str, trust: str):
        if _origin_of(url) != origin:
            created["skipped_cross_origin"] += 1
            return None
        template, _query = normalize_route(urlsplit(url).path or "/")
        key = (method.upper(), template)
        if key not in nodes:
            nodes[key] = ingestor.register_endpoint(method, origin, template, trust=trust, provenance="discovery")
            created["endpoints"] += 1
        return nodes[key]

    def parameter(node_id: str, method: str, template: str, name: str, location: str = "query", trust: str = "observed"):
        if not isinstance(name, str) or not name or _is_sensitive_name(name):
            return
        location = str(location or "query").lower()
        if location == "formdata":
            location = "form"
        if location not in {"query", "path", "header", "cookie", "body", "form"}:
            location = "other"
        suffix = "?" if location == "query" else f"#{location}:"
        key = f"{method.upper()} {origin}{template}{suffix}{name}"
        param = graph.upsert_node("parameter", key, label=name, trust=trust,
                                  provenance=[{"source": "discovery"}], confidence=0.5)
        graph.upsert_edge(node_id, "ACCEPTS", param, trust=trust,
                          provenance=[{"source": "discovery"}], confidence=0.5)
        created["parameters"] += 1

    for url in report.get("observed_endpoints", []):
        endpoint("GET", url, "observed")
    for url in report.get("inferred_javascript_endpoints", []):
        endpoint("GET", url, "inferred")
    for operation in report.get("api_operations", []):
        node = endpoint(operation.get("method", "GET"), operation.get("url", ""), "observed")
        if node is None:
            continue
        template, _ = normalize_route(urlsplit(operation["url"]).path or "/")
        for item in operation.get("parameters", []):
            if item.get("name"):
                parameter(node, operation.get("method", "GET"), template, str(item["name"]),
                          location=item.get("in", "query"), trust=operation_trust)
    # Query keys discovered in links and JavaScript call sites; values never enter the graph.
    for item in report.get("endpoint_parameters", []):
        method = str(item.get("method", "GET")).upper()
        url = str(item.get("url", ""))
        node = endpoint(method, url, item.get("trust", "observed"))
        if node is None:
            continue
        template, _ = normalize_route(urlsplit(url).path or "/")
        for name in item.get("parameter_names", []):
            if isinstance(name, str) and name:
                parameter(node, method, template, name, location="query", trust=item.get("trust", "observed"))
    for observation in report.get("observations", []):
        if observation.get("type") != "form-observed":
            continue
        node = endpoint(observation.get("method", "GET"), observation.get("url", ""), "observed")
        if node is None:
            continue
        template, _ = normalize_route(urlsplit(observation["url"]).path or "/")
        for name in observation.get("parameter_names", []):
            parameter(node, observation.get("method", "GET"), template, str(name), location="form")
    return created


def compare_identity_discovery_reports(identity_a: str, report_a: dict,
                                       identity_b: str, report_b: dict) -> dict:
    """Compare broker-observed surfaces for two pre-authorized identities.

    Differences are reachability observations only; they do not establish an authorization
    flaw. Endpoints are normalized so dynamic path identifiers do not inflate the diff.
    """
    def surface(report):
        endpoints = set()
        for key in ("observed_endpoints", "inferred_javascript_endpoints"):
            for url in report.get(key, []):
                parsed = urlsplit(str(url))
                if parsed.scheme and parsed.netloc:
                    endpoints.add(("GET", _origin_of(str(url)), normalize_route(parsed.path or "/")[0]))
        for operation in report.get("api_operations", []):
            url = str(operation.get("url", ""))
            parsed = urlsplit(url)
            if parsed.scheme and parsed.netloc:
                endpoints.add((str(operation.get("method", "GET")).upper(),
                               _origin_of(url), normalize_route(parsed.path or "/")[0]))
        parameters = set()
        for operation in report.get("api_operations", []):
            url = str(operation.get("url", ""))
            parsed = urlsplit(url)
            if not parsed.scheme or not parsed.netloc:
                continue
            method = str(operation.get("method", "GET")).upper()
            template = normalize_route(parsed.path or "/")[0]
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
                parameters.add((method, _origin_of(url), template, location, name))
        for item in report.get("endpoint_parameters", []):
            url = str(item.get("url", ""))
            parsed = urlsplit(url)
            if not parsed.scheme or not parsed.netloc:
                continue
            method = str(item.get("method", "GET")).upper()
            template = normalize_route(parsed.path or "/")[0]
            for name in item.get("parameter_names", []):
                if isinstance(name, str) and name and not _is_sensitive_name(name):
                    parameters.add((method, _origin_of(url), template, "query", name))
        for observation in report.get("observations", []):
            if not isinstance(observation, dict) or observation.get("type") != "form-observed":
                continue
            url = str(observation.get("url", ""))
            parsed = urlsplit(url)
            if not parsed.scheme or not parsed.netloc:
                continue
            method = str(observation.get("method", "GET")).upper()
            template = normalize_route(parsed.path or "/")[0]
            for name in observation.get("parameter_names", []):
                if isinstance(name, str) and name and not _is_sensitive_name(name):
                    parameters.add((method, _origin_of(url), template, "form", name))
        return endpoints, parameters

    endpoints_a, parameters_a = surface(report_a)    endpoints_b, parameters_b = surface(report_b)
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