"""Integrated, evidence-driven reconnaissance using Witherhoard's existing components.

The orchestrator composes the Tool Registry/CapabilityRunner, AttackGraph,
DiscoveryBus and AssessmentPipeline. It does not execute commands itself and
does not create a parallel HTTP or assessment architecture.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from core.intelligence.bus import DiscoveryBus
from core.browser.routes import normalize_route
from core.store import utc_now
from core.redaction import is_sensitive_name


_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SENSITIVE_NAMES = re.compile(
    r"(?:pass(?:word)?|secret|token|session|cookie|auth|api[_-]?key|credential|jwt|csrf)",
    re.I,
)


class ReconError(ValueError):
    pass


@dataclass(frozen=True)
class ReconConfig:
    """Safe operator bounds. Tool-level defaults are intentionally conservative."""

    enabled_tools: tuple[str, ...] = (
        "subfinder", "assetfinder", "amass", "waymore", "gau",
        "waybackurls", "httpx", "hakrawler", "katana", "uro", "dnsx",
    )
    passive_only: bool = False
    max_concurrency: int = 2
    request_timeout_seconds: int = 5
    rate_limit_per_second: int = 2
    max_hosts: int = 100
    max_probe_hosts: int = 10
    probe_discovered_subdomains: bool = False
    max_urls: int = 5000
    max_crawl_depth: int = 2
    max_pages: int = 30
    max_requests: int = 150
    historical_url_collection: bool = True
    javascript_crawling: bool = True

    def validate(self) -> "ReconConfig":
        if not 1 <= self.max_concurrency <= 4:
            raise ReconError("max_concurrency must be between 1 and 4")
        if not 1 <= self.request_timeout_seconds <= 60:
            raise ReconError("request_timeout_seconds must be between 1 and 60")
        if not 1 <= self.rate_limit_per_second <= 5:
            raise ReconError("rate_limit_per_second must be between 1 and 5")
        if not 1 <= self.max_hosts <= 500:
            raise ReconError("max_hosts must be between 1 and 500")
        if not 1 <= self.max_urls <= 20000:
            raise ReconError("max_urls must be between 1 and 20000")
        if not 1 <= self.max_crawl_depth <= 4:
            raise ReconError("max_crawl_depth must be between 1 and 4")
        if not 1 <= self.max_pages <= 100 or not 1 <= self.max_requests <= 500:
            raise ReconError("browser bounds are max_pages 1..100 and max_requests 1..500")
        known = {"subfinder", "assetfinder", "amass", "waymore", "gau", "waybackurls",
                 "httpx", "hakrawler", "katana", "uro", "dnsx"}
        if len(set(self.enabled_tools)) != len(self.enabled_tools) or set(self.enabled_tools) - known:
            raise ReconError("enabled_tools contains duplicates or unknown tool IDs")
        return self


def _normalize_hostname(value: str) -> str:
    host = str(value or "").strip().rstrip(".").lower()
    if not host:
        return ""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        try:
            return host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ReconError("Hostname is not valid IDNA") from exc


def _domain(value: str) -> str:
    raw = str(value or "").strip()
    parsed = urlsplit(raw if "://" in raw else "//" + raw)
    host = _normalize_hostname(parsed.hostname or "")
    if not host or len(host) > 253:
        raise ReconError("A valid root domain is required")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ReconError("Reconnaissance root must be a DNS domain, not an IP literal")
    labels = host.split(".")
    if len(labels) < 2 or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
        raise ReconError("Root domain is malformed")
    return host


def _in_domain(host: str, root: str) -> bool:
    try:
        host = _normalize_hostname(host)
    except ReconError:
        return False
    return host == root or host.endswith("." + root)


def _safe_url(value: str) -> str | None:
    try:
        parsed = urlsplit(str(value))
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return None
        if parsed.username or parsed.password:
            return None
        host = _normalize_hostname(parsed.hostname)
        if not host:
            return None
        try:
            is_ipv6 = ipaddress.ip_address(host).version == 6
        except ValueError:
            is_ipv6 = False
        netloc_host = "[" + host + "]" if is_ipv6 else host
        port = parsed.port
        netloc = netloc_host if port is None or (parsed.scheme == "https" and port == 443) or (
            parsed.scheme == "http" and port == 80) else f"{netloc_host}:{port}"
        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", "", ""))
    except (TypeError, ValueError):
        return None


def _parameter_names(value: str) -> list[str]:
    try:
        names = {
            name for name, _ in parse_qsl(urlsplit(value).query, keep_blank_values=True,
                                          max_num_fields=100)
            if name and not _SENSITIVE_NAMES.search(name)
        }
        return sorted(names)
    except ValueError:
        return []


def classify_endpoint(url: str, parameter_names=()) -> list[dict]:
    """Create investigation leads only; no hypothesis is executed here."""
    parsed = urlsplit(url)
    path = (parsed.path or "/").lower()
    names = {str(name).lower() for name in parameter_names}
    leads = []
    def add(category, rationale):
        leads.append({"category": category, "rationale": rationale,
                      "status": "investigation_lead_not_a_finding"})
    if re.search(r"/(login|signin|auth|oauth|sso|session)(/|$)", path):
        add("authentication_session", "Authentication or session-related route.")
    if re.search(r"/(admin|manage|dashboard|users|roles)(/|$)", path):
        add("authorization_bola_bfla", "Administrative or privileged route.")
    if re.search(r"/(upload|download|file|export|import)(/|$)", path):
        add("file_handling", "File-related route; investigate validation and storage controls.")
    if re.search(r"/(api|graphql|v[0-9]+)(/|$)", path):
        add("api_security", "API-shaped route; assess API-specific controls.")
    if re.search(r"/[^/]*[0-9a-f]{8,}[^/]*", path):
        add("object_identifier", "Path contains a dynamic-looking identifier.")
    if names & {"url", "uri", "callback", "webhook", "redirect", "next", "dest", "target", "link", "fetch"}:
        add("ssrf_open_redirect", "URL-like parameter name; generate a controlled hypothesis.")
    if names & {"q", "query", "search", "filter", "sort", "name"}:
        add("injection_reflection", "Search/filter input may warrant injection and reflection review.")
    if path.endswith((".js", ".mjs")):
        add("client_side_discovery", "JavaScript bundle may reveal client-side routes and API calls.")
    return leads


class ReconnaissancePipeline:
    """Orchestrate existing brokered policy, tools, graph, bus and adaptive planner inputs."""

    def __init__(self, capability_runner, assessment_pipeline, *, config: ReconConfig | None = None,
                 discovery_bus: DiscoveryBus | None = None, audit=None):
        self.tools = capability_runner
        self.assessment = assessment_pipeline
        self.config = (config or ReconConfig()).validate()
        self.graph = assessment_pipeline.graph
        self.bus = discovery_bus or DiscoveryBus(
            assessment_pipeline.workflow.store.connection,
            assessment_pipeline.engagement_id, graph=self.graph)
        self.audit = audit or (lambda event, details: None)
        self._observations = {}

    def _run(self, capability, *, target, task_id, stdin_data=None, tool_options=None):
        result = self.tools.run(
            capability, target=target, task_id=task_id,
            max_profile="safe" if self.config.passive_only else None,
            stdin_data=stdin_data, tool_options=tool_options,
            tool_ids=self.config.enabled_tools)
        by_id = {item["observation_id"]: item for item in self.tools.observations.list()}
        observations = []
        for item in result.get("runs", []):
            detail = item.get("detail") or {}
            evidence = detail.get("evidence") or {}
            refs = set(item.get("evidence_refs") or [])
            if isinstance(evidence, dict) and evidence.get("evidence_id"):
                refs.add(evidence["evidence_id"])
            for observation_id in item.get("observation_ids", []):
                stored = by_id.get(observation_id)
                if stored:
                    observation = dict(stored)
                    observation["evidence_refs"] = sorted(
                        set(observation.get("evidence_refs") or []) | refs)
                    observations.append(observation)
                    self._observations[observation_id] = observation
        self.audit("recon.capability_completed", {
            "capability": capability, "target": target,
            "ran": result.get("ran", []), "refused": result.get("refused"),
            "observation_count": len(observations)})
        return result, observations

    def _scope_reason(self, target: str) -> str | None:
        # This is a metadata-only membership check. CapabilityRunner performs the full
        # DNS/EgressPolicy validation only after the request-budget attestation is present.
        return self.tools._scope_asset_gate(target)

    def _publish(self, *, kind, key, asset, payload, trust, evidence_refs=(), task_id):
        return self.bus.publish(
            kind=kind, key=key, asset=asset, payload=payload, trust=trust,
            confidence=0.65 if trust == "observed" else 0.35,
            published_by="reconnaissance-pipeline", evidence_refs=evidence_refs,
            task_id=task_id)

    def _seen_attributes(self, node_type: str, key: str, attributes: dict) -> dict:
        existing = self.graph.get_node_by_id(self.graph.node_id(node_type, key))
        previous = (existing or {}).get("attributes", {})
        now = utc_now()
        return {**attributes, "first_seen": previous.get("first_seen", now), "last_seen": now}

    @staticmethod
    def _evidence_refs(observations) -> list[str]:
        return sorted({ref for observation in observations
                       for ref in (observation.get("evidence_refs") or []) if ref})

    def _tool_node(self, tool_id: str) -> str:
        return self.graph.upsert_node("tool", tool_id, label=tool_id, trust="observed",
                                      provenance=[{"source": "tool-registry", "tool_id": tool_id}],
                                      confidence=1.0)

    def _record_external_asset(self, host: str, *, source: str, reason: str, task_id: str,
                               evidence_refs=()):
        host_id = self.graph.upsert_node(
            "host", host, label=host,
            attributes=self._seen_attributes("host", host, {
                "surface_state": "scope_excluded", "scope_exclusion_reason": reason}),
            trust="inferred", provenance=[{"source": source, "task_id": task_id,
                                             "evidence_refs": list(evidence_refs)}],
            confidence=0.2)
        tool_id = self._tool_node(source or "unknown")
        self.graph.upsert_edge(host_id, "DISCOVERED_BY", tool_id, trust="inferred",
                               provenance=[{"source": "recon", "task_id": task_id}])
        self._publish(kind="asset", key=host, asset=host,
                      payload={"asset_type": "host", "surface_state": "scope_excluded",
                               "scope_exclusion_reason": reason, "source": source},
                      trust="inferred", evidence_refs=evidence_refs, task_id=task_id)

    def _record_excluded_url(self, url: str, *, source: str, reason: str, task_id: str,
                             evidence_refs=()):
        route_id = self.graph.upsert_node(
            "route", url, label=url,
            attributes=self._seen_attributes("route", url, {
                "surface_state": "scope_excluded", "scope_exclusion_reason": reason,
                "method_observed": False}),
            trust="inferred", provenance=[{"source": source, "task_id": task_id,
                                             "evidence_refs": list(evidence_refs)}],
            confidence=0.25)
        tool_id = self._tool_node(source or "unknown")
        self.graph.upsert_edge(route_id, "DISCOVERED_BY", tool_id, trust="inferred",
                               provenance=[{"source": "recon", "task_id": task_id}])
        self._publish(kind="surface_note", key="scope-excluded:" + url,
                      asset=urlsplit(url).hostname or "unknown",
                      payload={"url": url, "surface_state": "scope_excluded",
                               "scope_exclusion_reason": reason, "source": source},
                      trust="inferred", evidence_refs=evidence_refs, task_id=task_id)

    def _record_asset(self, host: str, root: str, *, state: str, sources, task_id,
                      evidence_refs=(), reason=None):
        host_id = self.graph.upsert_node(
            "host", host, label=host,
            attributes=self._seen_attributes("host", host, {
                "surface_state": state, "parent_domain": root,
                **({"scope_exclusion_reason": reason} if reason else {})}),
            trust="observed" if state != "scope_excluded" else "inferred",
            provenance=[{"source": "recon", "tool_id": source, "task_id": task_id,
                          "evidence_refs": list(evidence_refs)}
                        for source in sorted(set(sources))],
            confidence=0.7 if state != "scope_excluded" else 0.3)
        if host != root:
            root_id = self.graph.upsert_node("host", root, attributes={"root_domain": True},
                                             trust="observed",
                                             provenance=[{"source": "recon-root", "task_id": task_id}],
                                             confidence=1.0)
            self.graph.upsert_edge(host_id, "SUBDOMAIN_OF", root_id, trust="observed",
                                   provenance=[{"source": "recon", "task_id": task_id}])
        for source in sorted(set(sources)):
            tool_id = self._tool_node(source)
            self.graph.upsert_edge(host_id, "DISCOVERED_BY", tool_id, trust="observed",
                                   provenance=[{"source": "recon", "task_id": task_id}])
        self._publish(kind="asset", key=host, asset=root,
                      payload={"surface_state": state, "sources": sorted(set(sources)),
                               "scope_exclusion_reason": reason},
                      trust="observed" if state != "scope_excluded" else "inferred",
                      evidence_refs=evidence_refs, task_id=task_id)
        return host_id

    def _record_dns(self, host_id: str, host: str, observations, *, task_id):
        ips = set()
        sources = set()
        for obs in observations:
            if obs.get("observation_type") != "dns_record":
                continue
            data = obs.get("data") or {}
            sources.add(obs.get("tool_id"))
            values = data.get("a_records") or []
            if isinstance(values, str):
                values = [values]
            for value in values:
                try:
                    ips.add(str(ipaddress.ip_address(str(value))))
                except ValueError:
                    continue
        for ip in sorted(ips):
            service_id = self.graph.upsert_node(
                "service", f"dns://{host}/{ip}", label=ip,
                attributes=self._seen_attributes("service", f"dns://{host}/{ip}", {
                    "service_type": "dns_address", "ip_address": ip,
                    "surface_state": "dns_resolved"}),
                trust="observed",
                provenance=[{"source": "dnsx", "task_id": task_id,
                              "evidence_refs": self._evidence_refs(observations)}], confidence=0.75)
            self.graph.upsert_edge(host_id, "RESOLVES_TO", service_id, trust="observed",
                                   provenance=[{"source": "dnsx", "task_id": task_id}])
        return sorted(ips)

    def _record_browser_form(self, form: dict, *, origin: str, task_id: str) -> dict | None:
        url = _safe_url(form.get("url") or "")
        if not url:
            return None
        parsed = urlsplit(url)
        method = str(form.get("method") or "GET").upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            return None
        template, _ = normalize_route(parsed.path or "/")
        endpoint_key = f"{method} {origin}{template}"
        evidence_refs = form.get("evidence_refs") or []
        existing = self.graph.get_node_by_id(self.graph.node_id("endpoint", endpoint_key)) or {}
        existing_state = (existing.get("attributes") or {}).get("surface_state")
        surface_state = "currently_observed" if existing_state == "currently_observed" else "form_observed"
        endpoint_id = self.graph.upsert_node(
            "endpoint", endpoint_key,
            attributes=self._seen_attributes("endpoint", endpoint_key, {
                "surface_state": surface_state, "method": method, "method_observed": True,
                "form_observed": True, "state_changing": bool(form.get("state_changing")),
                "destructive": bool(form.get("destructive")),
                "auto_submit_allowed": bool(form.get("auto_submit_allowed")),
                "source_route": form.get("source_route"),
                "recon_leads": classify_endpoint(url, _safe_parameter_names(
                    [field.get("name") for field in (form.get("fields") or []) if isinstance(field, dict)]
                    + list(form.get("hidden_field_names") or []))),
            }),
            trust="observed",
            provenance=[{"source": "browser-form", "task_id": task_id,
                         "evidence_refs": list(evidence_refs)}],
            confidence=0.85)
        host = parsed.hostname or ""
        host_id = self.graph.node_id("host", host)
        if self.graph.get_node_by_id(host_id) is None:
            self.graph.upsert_node(
                "host", host, attributes=self._seen_attributes("host", host, {
                    "surface_state": "discovered_unverified"}), trust="inferred",
                provenance=[{"source": "browser-form", "task_id": task_id,
                             "evidence_refs": list(evidence_refs)}], confidence=0.5)
        service_id = self.graph.node_id("service", origin)
        if self.graph.get_node_by_id(service_id) is None:
            self.graph.upsert_node(
                "service", origin, attributes=self._seen_attributes("service", origin, {
                    "service_type": "http", "hostname": host, "scheme": parsed.scheme,
                    "port": parsed.port, "surface_state": "discovered_unverified"}),
                trust="inferred", provenance=[{"source": "browser-form", "task_id": task_id,
                                               "evidence_refs": list(evidence_refs)}], confidence=0.5)
            self.graph.upsert_edge(host_id, "HOSTS", service_id, trust="inferred",
                                   provenance=[{"source": "browser-form", "task_id": task_id}],
                                   evidence_refs=evidence_refs)
        self.graph.upsert_edge(service_id, "EXPOSES", endpoint_id, trust="observed",
                               provenance=[{"source": "browser-form", "task_id": task_id}],
                               evidence_refs=evidence_refs)
        tool_id = self._tool_node("browser")
        self.graph.upsert_edge(endpoint_id, "DISCOVERED_BY", tool_id, trust="observed",
                               provenance=[{"source": "browser-form", "task_id": task_id}],
                               evidence_refs=evidence_refs)
        self._publish(
            kind="endpoint", key=endpoint_key, asset=parsed.hostname,
            payload={"url": url, "method": method, "surface_state": surface_state,
                     "form_observed": True, "state_changing": bool(form.get("state_changing")),
                     "destructive": bool(form.get("destructive")),
                     "auto_submit_allowed": bool(form.get("auto_submit_allowed")),
                     "source_route": form.get("source_route"),
                     "recon_leads": classify_endpoint(url, _safe_parameter_names(
                         [field.get("name") for field in (form.get("fields") or []) if isinstance(field, dict)]
                         + list(form.get("hidden_field_names") or [])))},
            trust="observed", evidence_refs=evidence_refs, task_id=task_id)

        fields = list(form.get("fields") or [])
        fields.extend({"name": name, "type": "hidden", "required": False}
                      for name in (form.get("hidden_field_names") or []))
        for field in fields:
            if not isinstance(field, dict):
                continue
            name = _safe_parameter_names([field.get("name")])
            if not name:
                continue
            name = name[0]
            parameter_key = f"{endpoint_key}#form:{name}"
            attributes = self._seen_attributes("parameter", parameter_key, {
                "name": name, "location": "form",
                "input_type": str(field.get("type") or "text")[:32],
                "required": bool(field.get("required")),
            })
            parameter_id = self.graph.upsert_node(
                "parameter", parameter_key, attributes=attributes, trust="observed",
                provenance=[{"source": "browser-form", "task_id": task_id,
                             "evidence_refs": list(evidence_refs)}],
                confidence=0.85)
            self.graph.upsert_edge(endpoint_id, "ACCEPTS", parameter_id, trust="observed",
                                   provenance=[{"source": "browser-form", "task_id": task_id}],
                                   evidence_refs=evidence_refs)
            self._publish(
                kind="parameter", key=parameter_key, asset=parsed.hostname,
                payload={"name": name, "location": "form", "input_type": str(field.get("type") or "text")[:32],
                         "required": bool(field.get("required")), "endpoint": endpoint_key},
                trust="observed", evidence_refs=evidence_refs, task_id=task_id)
        return {"url": url, "method": method, "surface_state": surface_state,
                "state_changing": bool(form.get("state_changing")),
                "destructive": bool(form.get("destructive")),
                "auto_submit_allowed": bool(form.get("auto_submit_allowed")),
                "parameter_names": sorted({name for field in fields if isinstance(field, dict)
                                            for name in _safe_parameter_names([field.get("name")])}),
                "evidence_refs": evidence_refs}

    def _service_summary(self, service_key: str) -> dict:
        node = self.graph.get_node_by_id(self.graph.node_id("service", service_key)) or {}
        attributes = node.get("attributes", {})
        return {
            "url": service_key,
            "hostname": attributes.get("hostname"),
            "status": attributes.get("status_code"),
            "title": attributes.get("title"),
            "ip_addresses": attributes.get("ip_addresses") or [],
            "content_length": attributes.get("content_length"),
            "content_type": attributes.get("content_type"),
            "server": attributes.get("server"),
            "technologies": attributes.get("technologies") or [],
            "redirect_destination": attributes.get("redirect_destination"),
            "response_headers": attributes.get("response_headers") or {},
            "tls": attributes.get("tls"),
            "response_time": attributes.get("response_time"),
        }

    def _record_http_service(self, host_id: str, observation, *, task_id):
        data = observation.get("data") or {}
        url = _safe_url(data.get("url") or observation.get("endpoint_reference") or "")
        if not url:
            return None
        parsed = urlsplit(url)
        service_key = f"{parsed.scheme}://{parsed.netloc}"
        raw_ips = data.get("ip") or []
        if isinstance(raw_ips, str):
            raw_ips = [raw_ips]
        ip_addresses = []
        for value in raw_ips:
            try:
                ip_addresses.append(str(ipaddress.ip_address(str(value))))
            except ValueError:
                continue
        attributes = self._seen_attributes("service", service_key, {
            "service_type": "http", "hostname": parsed.hostname, "scheme": parsed.scheme,
            "ip_addresses": sorted(set(ip_addresses)),
            "port": parsed.port or (443 if parsed.scheme == "https" else 80),
            "status_code": data.get("status"), "title": data.get("title"),
            "content_length": data.get("content_length"), "server": data.get("server"),
            "technologies": data.get("technologies") or [],
            "redirect_destination": _safe_url(data.get("redirect") or "") if data.get("redirect") else None,
            "response_time": data.get("response_time"), "content_type": data.get("content_type"),
            "response_headers": data.get("response_headers") or {},
            "tls": data.get("tls"), "surface_state": "http_reachable",
        })
        service_id = self.graph.upsert_node(
            "service", service_key, label=service_key, attributes=attributes,
            trust="observed", provenance=[{"source": observation.get("tool_id"),
                                           "observation_id": observation.get("observation_id"),
                                           "evidence_refs": observation.get("evidence_refs") or []}],
            confidence=0.8)
        self.graph.upsert_edge(host_id, "HOSTS", service_id, trust="observed",
                               provenance=[{"source": "httpx", "task_id": task_id}])
        tool_id = self._tool_node(observation.get("tool_id", "httpx"))
        self.graph.upsert_edge(service_id, "DISCOVERED_BY", tool_id, trust="observed",
                               provenance=[{"source": "recon", "task_id": task_id}])
        for tech in attributes["technologies"]:
            if not isinstance(tech, str) or not tech.strip():
                continue
            technology_id = self.graph.upsert_node(
                "technology", tech.strip(),
                attributes=self._seen_attributes("technology", tech.strip(), {}), trust="observed",
                provenance=[{"source": "httpx", "task_id": task_id}], confidence=0.7)
            self.graph.upsert_edge(service_id, "USES", technology_id, trust="observed",
                                   provenance=[{"source": "httpx", "task_id": task_id}])
            self._publish(kind="technology", key=tech.strip(),
                          asset=parsed.hostname, payload={"technology": tech.strip(),
                          "service": service_key}, trust="observed",
                          evidence_refs=observation.get("evidence_refs") or [], task_id=task_id)
        return service_key

    def run(self, domain: str, *, task_id: str, run_planner: bool = False) -> dict:
        root = _domain(domain)
        root_url = "https://" + root
        reason = self._scope_reason(root_url)
        if reason:
            raise ReconError("Root domain is not an authorized engagement asset: " + reason)

        started = datetime.now(timezone.utc).isoformat()
        tool_versions = {}
        for tool_id in self.config.enabled_tools:
            try:
                tool_versions[tool_id] = self.tools.detect_version(tool_id, task_id=task_id)
            except Exception as exc:
                tool_versions[tool_id] = {
                    "tool_id": tool_id, "status": "requires_operator_configuration",
                    "detail": str(exc)[:200],
                }
        report = {
            "status": "running", "root_domain": root, "task_id": task_id,
            "started_at": started, "tools": [], "tool_versions": tool_versions,
            "assets": [], "excluded_assets": [], "unprobed_assets": [],
            "historical_urls": [], "live_urls": [], "excluded_urls": [], "services": [], "endpoints": [],
            "form_endpoints": [], "endpoint_leads": [], "limitations": [],
        }

        # 1. Passive subdomain discovery: no active brute force or DNS probing here.
        sub_result, sub_obs = self._run(
            "subdomain_discovery", target=root, task_id=task_id,
            tool_options={"subfinder": {"timeout": self.config.request_timeout_seconds,
                                        "rate_limit": self.config.rate_limit_per_second,
                                        "concurrency": self.config.max_concurrency},
                          "amass": {"timeout": 5}})
        report["tools"].append(sub_result)
        candidates = {root: set()}
        candidate_evidence = {root: set()}
        for obs in sub_obs:
            if obs.get("observation_type") != "subdomain":
                continue
            try:
                host = _normalize_hostname((obs.get("data") or {}).get("host") or "")
            except ReconError:
                continue
            if not host:
                continue
            if not _in_domain(host, root):
                labels = host.split(".")
                if len(labels) >= 2 and all(_DOMAIN_LABEL.fullmatch(label) for label in labels):
                    reason = "outside_root_domain"
                    report["excluded_assets"].append({"host": host, "reason": reason})
                    self._record_external_asset(host, source=obs.get("tool_id") or "unknown",
                                                reason=reason, task_id=task_id,
                                                evidence_refs=obs.get("evidence_refs") or [])
                continue
            candidates.setdefault(host, set()).add(obs.get("tool_id") or "unknown")
            candidate_evidence.setdefault(host, set()).update(obs.get("evidence_refs") or [])
        in_scope_assets = []
        host_ids = {}
        ordered_hosts = [root] + sorted(host for host in candidates if host != root)
        for host in ordered_hosts[:self.config.max_hosts]:
            scope_reason = self._scope_reason(host)
            sources = candidates[host] or {"operator_scope"}
            if scope_reason:
                self._record_asset(host, root, state="scope_excluded", sources=sources,
                                   task_id=task_id, reason=scope_reason,
                                   evidence_refs=sorted(candidate_evidence.get(host, set())))
                report["excluded_assets"].append({"host": host, "reason": scope_reason})
                continue
            host_ids[host] = self._record_asset(
                host, root, state="discovered_unverified", sources=sources, task_id=task_id,
                evidence_refs=sorted(candidate_evidence.get(host, set())))
            in_scope_assets.append(host)
            report["assets"].append({"host": host, "state": "discovered_unverified",
                                     "sources": sorted(sources)})

        # 2. DNS resolution is a separate, bounded step; every host is rechecked against scope.
        dns_by_host = {}
        for host in in_scope_assets:
            if self.config.passive_only:
                dns_by_host[host] = []
                continue
            dns_result, dns_obs = self._run(
                "dns_resolution", target=host, task_id=task_id,
                tool_options={"dnsx": {"concurrency": self.config.max_concurrency}})
            report["tools"].append(dns_result)
            ips = self._record_dns(host_ids[host], host, dns_obs, task_id=task_id)
            dns_by_host[host] = ips
            if ips:
                self.graph.upsert_node("host", host, attributes={"surface_state": "dns_resolved"},
                                       trust="observed", provenance=[{"source": "dnsx"}], confidence=0.75)
            for item in report["assets"]:
                if item["host"] == host:
                    item.update({"surface_state": "dns_resolved" if ips else "unverified",
                                 "ip_addresses": ips})

        # 3. Historical URL intelligence remains historical; it is never proof of liveness.
        historical = []
        if self.config.historical_url_collection:
            hist_result, hist_obs = self._run(
                "historical_url_discovery", target=root, task_id=task_id,
                stdin_data={"waybackurls": root + "\n"},
                tool_options={"gau": {"threads": self.config.max_concurrency,
                                      "timeout": self.config.request_timeout_seconds}})
            report["tools"].append(hist_result)
            for obs in hist_obs:
                if obs.get("observation_type") != "historical_url":
                    continue
                data = obs.get("data") or {}
                safe = _safe_url(data.get("url") or "")
                if not safe:
                    continue
                host = (urlsplit(safe).hostname or "").lower()
                if not _in_domain(host, root):
                    reason = "historical_url_outside_root_domain"
                    report["excluded_urls"].append({"url": safe, "reason": reason})
                    self._record_excluded_url(safe, source=obs.get("tool_id") or "archive",
                                              reason=reason, task_id=task_id,
                                              evidence_refs=obs.get("evidence_refs") or [])
                    continue
                scope_reason = self._scope_reason(safe)
                if scope_reason:
                    report["excluded_urls"].append({"url": safe, "reason": scope_reason})
                    self._record_excluded_url(safe, source=obs.get("tool_id") or "archive",
                                              reason=scope_reason, task_id=task_id,
                                              evidence_refs=obs.get("evidence_refs") or [])
                    continue
                names = _safe_parameter_names(data.get("query_param_names"))
                historical.append({"url": safe, "parameter_names": names,
                                   "source": obs.get("tool_id"), "state": "historical_only",
                                   "evidence_refs": obs.get("evidence_refs") or []})
        historical = self._dedupe_urls(historical)[:self.config.max_urls]
        report["historical_urls"] = historical

        # 4. Active HTTP probing is opt-in via engagement policy and only for in-scope hosts.
        http_observations = []
        reachable = []
        browser_live_items = []
        browser_forms_by_origin = {}
        if self.config.passive_only:
            probe_hosts = []
            report["unprobed_assets"].extend(
                {"host": host, "reason": "passive_only"} for host in in_scope_assets)
        else:
            probe_candidates = [host for host in in_scope_assets if host == root]
            if self.config.probe_discovered_subdomains:
                probe_candidates.extend(host for host in in_scope_assets if host != root)
            probe_hosts = probe_candidates[:self.config.max_probe_hosts]
            for host in in_scope_assets:
                if host not in probe_hosts:
                    reason = ("subdomain_http_probing_not_enabled" if host != root
                              and not self.config.probe_discovered_subdomains
                              else "max_probe_hosts_reached")
                    report["unprobed_assets"].append({"host": host, "reason": reason})
        if not self.config.passive_only:
            for host in probe_hosts:
                probe_target = "https://" + host
                scope_reason = self._scope_reason(probe_target)
                if scope_reason:
                    report["excluded_assets"].append({"host": host, "reason": scope_reason})
                    continue
                http_result, http_obs = self._run(
                    "http_probing", target=probe_target, task_id=task_id,
                    tool_options={"httpx": {"timeout": self.config.request_timeout_seconds,
                                            "rate_limit": self.config.rate_limit_per_second,
                                            "concurrency": self.config.max_concurrency}})
                report["tools"].append(http_result)
                http_observations.extend(http_obs)
                found_status = False
                for obs in http_obs:
                    if obs.get("observation_type") != "http_service":
                        continue
                    data = obs.get("data") or {}
                    status = data.get("status")
                    service = (self._record_http_service(host_ids[host], obs, task_id=task_id)
                               if isinstance(status, int) and 100 <= status <= 599 else None)
                    if service:
                        found_status = True
                        reachable.append(service)
                        report["services"].append(self._service_summary(service))
                if http_result.get("ran") and not found_status:
                    http_fallback, fallback_obs = self._run(
                        "http_probing", target="http://" + host, task_id=task_id,
                        tool_options={"httpx": {"timeout": self.config.request_timeout_seconds,
                                                "rate_limit": self.config.rate_limit_per_second,
                                                "concurrency": self.config.max_concurrency}})
                    report["tools"].append(http_fallback)
                    http_observations.extend(fallback_obs)
                    for obs in fallback_obs:
                        if obs.get("observation_type") == "http_service":
                            data = obs.get("data") or {}
                            status = data.get("status")
                            service = (self._record_http_service(host_ids[host], obs, task_id=task_id)
                                       if isinstance(status, int) and 100 <= status <= 599 else None)
                            if service:
                                reachable.append(service)
                                report["services"].append(self._service_summary(service))

        # 5. Controlled route discovery runs only against services confirmed reachable above.
        live_observations = []
        if not self.config.passive_only:
            for service in sorted(set(reachable))[:self.config.max_hosts]:
                scope_reason = self._scope_reason(service)
                if scope_reason:
                    report["limitations"].append("A redirect or discovered service outside scope was not crawled.")
                    continue
                route_result, route_obs = self._run(
                    "route_discovery", target=service, task_id=task_id,
                    stdin_data={"hakrawler": service + "\n"},
                    tool_options={
                        "katana": {"depth": self.config.max_crawl_depth,
                                   "concurrency": self.config.max_concurrency,
                                   "rate_limit": self.config.rate_limit_per_second,
                                   **({"javascript_flag": "-jc"} if self.config.javascript_crawling else {})},
                        "hakrawler": {"depth": self.config.max_crawl_depth,
                                      "threads": self.config.max_concurrency,
                                      "timeout": self.config.request_timeout_seconds},
                    })
                report["tools"].append(route_result)
                live_observations.extend(route_obs)

                # Runtime JS discovery uses the existing Playwright + HTTP broker path.
                if self.config.javascript_crawling:
                    try:
                        browser_result = self.assessment.discover_browser(
                            service, max_pages=self.config.max_pages,
                            max_requests=self.config.max_requests)
                        report["tools"].append({"capability": "brokered_browser_discovery",
                                                "ran": True, "task_id": browser_result.get("task_id")})
                        browser_report = browser_result.get("report") or {}
                        browser_evidence = browser_report.get("evidence_refs") or []
                        for form in browser_report.get("forms", []):
                            if not isinstance(form, dict):
                                continue
                            form_origin = str(form.get("origin") or "").rstrip("/")
                            action_template = str(form.get("action_template") or "/")
                            candidate = form_origin + (action_template if action_template.startswith("/")
                                                       else "/" + action_template)
                            safe_form_url = _safe_url(candidate)
                            if not safe_form_url:
                                continue
                            form_host = (urlsplit(safe_form_url).hostname or "").lower()
                            reason = ("browser_form_outside_root_domain" if not _in_domain(form_host, root)
                                      else self._scope_reason(safe_form_url))
                            if reason:
                                report["excluded_urls"].append({"url": safe_form_url, "reason": reason})
                                self._record_excluded_url(
                                    safe_form_url, source="browser-form", reason=reason, task_id=task_id,
                                    evidence_refs=browser_evidence)
                                continue
                            parsed_form = urlsplit(safe_form_url)
                            canonical_origin = f"{parsed_form.scheme}://{parsed_form.netloc}"
                            browser_forms_by_origin.setdefault(canonical_origin, []).append({
                                **form, "url": safe_form_url, "evidence_refs": browser_evidence,
                            })
                        for network_item in browser_report.get("network_endpoints", []):
                            if not isinstance(network_item, dict):
                                continue
                            candidate = _safe_url(str(network_item.get("origin", "")) +
                                                  str(network_item.get("path_template", "")))
                            if not candidate:
                                continue
                            candidate_host = (urlsplit(candidate).hostname or "").lower()
                            if not _in_domain(candidate_host, root) or self._scope_reason(candidate):
                                reason = "browser_observation_out_of_scope"
                                report["excluded_urls"].append({"url": candidate, "reason": reason})
                                self._record_excluded_url(candidate, source="browser", reason=reason,
                                                          task_id=task_id, evidence_refs=browser_evidence)
                                continue
                            method = str(network_item.get("method") or "GET").upper()
                            names = [name for name in network_item.get("query_param_names", [])
                                     if isinstance(name, str) and not _SENSITIVE_NAMES.search(name)]
                            browser_live_items.append({"url": candidate, "parameter_names": sorted(set(names)),
                                                       "source": "browser", "state": "currently_observed",
                                                       "method": method,
                                                       "evidence_refs": browser_evidence})
                            self._publish(kind="endpoint", key=f"{method} {candidate}",
                                          asset=candidate_host,
                                          payload={"url": candidate, "method": method,
                                                   "parameter_names": sorted(set(names)),
                                                   "surface_state": "currently_observed",
                                                   "source": "brokered_browser"},
                                          trust="observed", evidence_refs=browser_evidence,
                                          task_id=task_id)
                    except Exception as exc:
                        report["limitations"].append(
                            "Browser JS discovery unavailable for " + service + ": " + type(exc).__name__)

        # 6. Merge URL sources, then invoke URO through the isolated worker using bounded stdin.
        all_urls = list(historical) + browser_live_items
        for obs in live_observations:
            if obs.get("observation_type") != "route":
                continue
            data = obs.get("data") or {}
            safe = _safe_url(data.get("url") or "")
            if not safe:
                continue
            host = (urlsplit(safe).hostname or "").lower()
            if not _in_domain(host, root):
                reason = "crawler_url_outside_root_domain"
                report["excluded_urls"].append({"url": safe, "reason": reason})
                self._record_excluded_url(safe, source=obs.get("tool_id") or "crawler",
                                          reason=reason, task_id=task_id,
                                          evidence_refs=obs.get("evidence_refs") or [])
                continue
            scope_reason = self._scope_reason(safe)
            if scope_reason:
                report["excluded_urls"].append({"url": safe, "reason": scope_reason})
                self._record_excluded_url(safe, source=obs.get("tool_id") or "crawler",
                                          reason=scope_reason, task_id=task_id,
                                          evidence_refs=obs.get("evidence_refs") or [])
                continue
            all_urls.append({"url": safe, "parameter_names": _safe_parameter_names(data.get("query_param_names")),
                             "source": obs.get("tool_id"), "state": "currently_observed",
                             "evidence_refs": obs.get("evidence_refs") or []})
        all_urls = self._dedupe_urls(all_urls)[:self.config.max_urls]
        uro_input = "".join(item["url"] + "\n" for item in all_urls)
        normalized = []
        if uro_input:
            uro_result, uro_obs = self._run(
                "url_normalization", target=root, task_id=task_id,
                stdin_data={"uro": uro_input})
            report["tools"].append(uro_result)
            normalized_urls = {
                _safe_url((obs.get("data") or {}).get("url") or "")
                for obs in uro_obs if obs.get("observation_type") == "route"
            }
            normalized_urls.discard(None)
            if normalized_urls:
                original = {item["url"]: item for item in all_urls}
                normalized = [original[url] for url in sorted(normalized_urls) if url in original]
            else:
                report["limitations"].append(
                    "URO did not produce normalized output; deterministic in-process deduplication was used and recorded.")
                normalized = all_urls
        else:
            normalized = all_urls
        normalized = normalized[:self.config.max_urls]

        # 7. Historical-only routes are graph context, not planner-ready live endpoints.
        for item in normalized:
            url = item["url"]
            if item["state"] == "historical_only":
                route_id = self.graph.upsert_node(
                    "route", url, label=url,
                    attributes=self._seen_attributes("route", url, {
                    "surface_state": "historical_only", "method_observed": False,
                    "parameter_names": item.get("parameter_names", [])}),
                    trust="inferred",
                    provenance=[{"source": source, "task_id": task_id,
                                  "evidence_refs": item.get("evidence_refs") or []}
                                for source in (item.get("sources") or [item.get("source")]) if source],
                    confidence=0.35)
                for source in (item.get("sources") or [item.get("source")]):
                    if not source:
                        continue
                    tool_id = self._tool_node(source)
                    self.graph.upsert_edge(route_id, "DISCOVERED_BY", tool_id, trust="inferred",
                                           provenance=[{"source": "recon", "task_id": task_id}])
                self._publish(kind="surface_note", key="historical:" + url, asset=root,
                              payload={"url": url, "surface_state": "historical_only",
                                       "parameter_names": item.get("parameter_names", []),
                                       "source": item.get("source"),
                                       "sources": item.get("sources") or [item.get("source")]},
                              trust="inferred", evidence_refs=item.get("evidence_refs") or [],
                              task_id=task_id)

        # 8. Project only currently observed crawler routes into the standard endpoint graph.
        live = [item for item in normalized if item["state"] == "currently_observed"]
        grouped = {}
        for item in live:
            parsed = urlsplit(item["url"])
            origin = f"{parsed.scheme}://{parsed.netloc}"
            grouped.setdefault(origin, []).append(item)
        for form_origin in browser_forms_by_origin:
            grouped.setdefault(form_origin, [])
        for origin, items in grouped.items():
            urls = [item["url"] for item in items]
            get_urls = [item["url"] for item in items if (item.get("method") or "GET") == "GET"]
            api_operations = [
                {"url": item["url"], "method": item.get("method"),
                 "parameters": [{"name": name, "in": "query"}
                                for name in item.get("parameter_names", [])]}
                for item in items if (item.get("method") or "GET") != "GET"
            ]
            endpoint_parameters = [
                {"url": item["url"], "method": item.get("method") or "GET",
                 "parameter_names": item.get("parameter_names", []), "trust": "observed"}
                for item in items if item.get("parameter_names")
            ]
            projected = self.assessment.observe({
                "observed_endpoints": get_urls,
                "inferred_javascript_endpoints": [],
                "endpoint_parameters": endpoint_parameters,
                "api_operations": api_operations,
                "observations": [
                    {"type": "form-observed", "url": form["url"],
                     "method": form.get("method") or "GET",
                     "parameter_names": _safe_parameter_names(
                         [field.get("name") for field in (form.get("fields") or []) if isinstance(field, dict)]
                         + list(form.get("hidden_field_names") or [])),
                     "state_changing": bool(form.get("state_changing")),
                     "destructive": bool(form.get("destructive")),
                     "auto_submit_allowed": bool(form.get("auto_submit_allowed"))}
                    for form in browser_forms_by_origin.get(origin, [])
                ],
            }, origin=origin)
            report["endpoints"].extend(urls)
            for form in browser_forms_by_origin.get(origin, []):
                form_record = self._record_browser_form(form, origin=origin, task_id=task_id)
                if form_record:
                    report["form_endpoints"].append(form_record)
                    form_leads = classify_endpoint(form_record["url"], form_record["parameter_names"])
                    report["endpoint_leads"].extend([
                        {"url": form_record["url"], "sources": ["browser-form"],
                         "surface_state": form_record["surface_state"], **lead}
                        for lead in form_leads
                    ])
            for item in items:
                parsed_item = urlsplit(item["url"])
                method = item.get("method") or "GET"
                template, _ = normalize_route(parsed_item.path or "/")
                endpoint_key = f"{method} {origin}{template}"
                endpoint_id = self.graph.upsert_node(
                    "endpoint", endpoint_key,
                    attributes=self._seen_attributes("endpoint", endpoint_key, {
                        "surface_state": "currently_observed", "method": method,
                        "content_types": item.get("content_types") or []}),
                    trust="observed",
                    provenance=[{"source": source, "task_id": task_id}
                                for source in (item.get("sources") or [item.get("source")]) if source],
                    confidence=0.75)
                service_id = self.graph.node_id("service", origin)
                self.graph.upsert_edge(service_id, "EXPOSES", endpoint_id, trust="observed",
                                       provenance=[{"source": source, "task_id": task_id}
                                                   for source in (item.get("sources") or [item.get("source")]) if source])
                for source in (item.get("sources") or [item.get("source")]):
                    source_tool = self._tool_node(source or "browser")
                    self.graph.upsert_edge(endpoint_id, "DISCOVERED_BY", source_tool, trust="observed",
                                           provenance=[{"source": "recon", "task_id": task_id}])
                leads = classify_endpoint(item["url"], item.get("parameter_names", []))
                if leads:
                    self.graph.upsert_node(
                        "endpoint", endpoint_key,
                        attributes=self._seen_attributes("endpoint", endpoint_key, {
                            "recon_leads": leads,
                            "recon_classification_status": "investigation_lead_not_a_finding"}),
                        trust="observed",
                        provenance=[{"source": "recon-classifier", "task_id": task_id,
                                     "evidence_refs": item.get("evidence_refs") or []}],
                        confidence=0.8)
                report["endpoint_leads"].extend(
                    [{"url": item["url"], "sources": item.get("sources") or [item.get("source")],
                      **lead} for lead in leads])
                parsed = urlsplit(item["url"])
                self._publish(kind="endpoint", key=endpoint_key, asset=parsed.hostname,
                              payload={"url": item["url"], "method": method,
                                       "parameter_names": item.get("parameter_names", []),
                                       "discovery_source": item.get("source"),
                                       "discovery_sources": item.get("sources") or [item.get("source")],
                                       "recon_leads": leads,
                                       "surface_state": "currently_observed",
                                       "planner_projection": projected},
                              trust="observed", evidence_refs=item.get("evidence_refs") or [],
                              task_id=task_id)
                for name in item.get("parameter_names", []):
                    parameter_key = f"{method} {origin}{template}?{name}"
                    self.graph.upsert_node(
                        "parameter", parameter_key,
                        attributes=self._seen_attributes("parameter", parameter_key, {}),
                        trust="observed", provenance=[{"source": source, "task_id": task_id,
                                                         "evidence_refs": item.get("evidence_refs") or []}
                                                      for source in (item.get("sources") or [item.get("source")]) if source],
                        confidence=0.7)
                    self._publish(kind="parameter", key=parameter_key,
                                  asset=parsed.hostname,
                                  payload={"name": name, "location": "query",
                                           "endpoint": endpoint_key,
                                           "sources": item.get("sources") or [item.get("source")],
                                           "content_types": item.get("content_types") or []},
                                  trust="observed", evidence_refs=item.get("evidence_refs") or [],
                                  task_id=task_id)

        report["live_urls"] = live
        evidence_refs = {ref for observation in self._observations.values()
                         for ref in (observation.get("evidence_refs") or []) if ref}
        evidence_refs.update(ref for item in normalized
                             for ref in (item.get("evidence_refs") or []) if ref)
        evidence_refs.update(ref for forms in browser_forms_by_origin.values() for form in forms
                             for ref in (form.get("evidence_refs") or []) if ref)
        report["evidence_refs"] = sorted(evidence_refs)
        report["endpoints"] = sorted(set(report["endpoints"]))
        report["endpoint_leads"] = self._dedupe_leads(report["endpoint_leads"])
        ran_any = any(item.get("ran") is True or bool(item.get("ran")) for item in report["tools"])
        if ran_any:
            report["status"] = "completed"
        elif any(item.get("refused") for item in report["tools"]):
            report["status"] = "blocked"
        elif any(item.get("rejected") for item in report["tools"]):
            report["status"] = "requires_operator_configuration"
        else:
            report["status"] = "no_tools_selected"
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        report["planner_input_ready"] = bool(report["endpoints"] or report["form_endpoints"])
        report["security_invariants"] = {
            "out_of_scope_assets_contacted": False,
            "historical_urls_marked_live": False,
            "query_values_persisted": False,
            "http_probes_require_engagement_policy": True,
            "network_tools_require_isolated_worker_and_egress_attestation": True,
            "network_tools_require_request_budget_attestation": True,
            "destructive_forms_submitted": False,
            "scanner_candidates_are_not_findings": True,
        }
        self.audit("recon.completed", {
            "domain": root, "assets": len(report["assets"]),
            "historical_urls": len(report["historical_urls"]),
            "live_urls": len(report["live_urls"]),
            "excluded_assets": len(report["excluded_assets"])})
        if run_planner:
            report["planner"] = (self.assessment.run() if report["planner_input_ready"]
                                 else {"status": "skipped_no_actionable_surface"})
        return report

    @staticmethod
    def _dedupe_urls(items):
        merged = {}
        for item in items:
            url = _safe_url(item.get("url") or "")
            if not url:
                continue
            key = url.lower()
            existing = merged.get(key)
            if existing is None:
                sources = item.get("sources") or ([item.get("source")] if item.get("source") else [])
                merged[key] = {**item, "url": url, "sources": sorted(set(sources)),
                               "evidence_refs": sorted(set(item.get("evidence_refs") or [])),
                               "parameter_names": _safe_parameter_names(item.get("parameter_names")),
                               "content_types": sorted(set(item.get("content_types") or []))}
            else:
                existing["parameter_names"] = sorted(
                    set(existing.get("parameter_names") or []) |
                    set(_safe_parameter_names(item.get("parameter_names"))))
                sources = item.get("sources") or ([item.get("source")] if item.get("source") else [])
                existing["sources"] = sorted(set(existing.get("sources") or []) | set(sources))
                existing["evidence_refs"] = sorted(
                    set(existing.get("evidence_refs") or []) | set(item.get("evidence_refs") or []))
                existing["content_types"] = sorted(
                    set(existing.get("content_types") or []) | set(item.get("content_types") or []))
                if existing.get("state") == "historical_only" and item.get("state") == "currently_observed":
                    existing["state"] = "currently_observed"
                    existing["source"] = item.get("source")
        return [merged[key] for key in sorted(merged)]

    @staticmethod
    def _dedupe_leads(items):
        seen, out = set(), []
        for item in items:
            key = (item.get("url"), item.get("category"))
            if key not in seen:
                seen.add(key)
                out.append(item)
        return out
