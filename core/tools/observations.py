"""Normalized tool observations and graph correlation (directive §7).

Every tool adapter result is normalized into `tool_observations` rows with an explicit
disposition, traceable to its tool/task/engagement/execution. Structure is `DETECTED`,
scanner leads are `CANDIDATE`, validation outcomes are `SUPPORTED`/`REFUTED`/`INCONCLUSIVE`,
and failures are `ERROR`. A `DETECTED`/`CANDIDATE` observation is never a confirmed finding —
confirmation is the validation engine's job. Values are redacted; raw output stays an
artifact reference.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from core.active_executor import _is_sensitive_name
from core.redaction import redact_value
from core.graph.store import AttackGraph
from core.store import new_id, utc_now

DISPOSITIONS = ("DETECTED", "CANDIDATE", "SUPPORTED", "REFUTED", "INCONCLUSIVE", "ERROR")

_DISPOSITION_BY_TYPE = {
    "subdomain": "DETECTED", "dns_record": "DETECTED", "http_service": "DETECTED",
    "route": "DETECTED", "historical_url": "DETECTED", "content": "DETECTED", "raw_output": "DETECTED",
    "vulnerability_candidate": "CANDIDATE", "xss_candidate": "CANDIDATE", "error": "ERROR",
}


_redact_value = redact_value  # key-aware: {"password": "x"} is redacted, not just string leaves

def _safe_url_metadata(value: str) -> tuple[str, list[str]]:
    """Keep URL identity and parameter names; never persist query values or fragments."""
    parsed = urlsplit(str(value))
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return str(value), []
    try:
        names = sorted({name for name, _ in parse_qsl(parsed.query, keep_blank_values=True,
                                                      max_num_fields=100)
                        if name and not _is_sensitive_name(name)})
    except ValueError:
        names = []
    host = parsed.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = "[" + host + "]"
    try:
        port = parsed.port
    except ValueError:
        return urlunsplit((parsed.scheme, host, parsed.path, "", "")), names
    netloc = host + ((":" + str(port)) if port else "")
    safe = urlunsplit((parsed.scheme.lower(), netloc, parsed.path, "", ""))
    return safe, names


def _sanitize_observation_payload(value):
    if isinstance(value, dict):
        cleaned = {}
        discovered_names = set()
        for key, item in value.items():
            if isinstance(item, str) and key in {"url", "matched_at", "redirect"}:
                safe, names = _safe_url_metadata(item)
                cleaned[key] = safe
                discovered_names.update(names)
            else:
                cleaned[key] = _sanitize_observation_payload(item)
        if discovered_names:
            existing_names = cleaned.get("query_param_names") or []
            if not isinstance(existing_names, (list, tuple, set)):
                existing_names = []
            cleaned["query_param_names"] = sorted(set(existing_names) | discovered_names)
        return _redact_value(cleaned)
    if isinstance(value, list):
        return [_sanitize_observation_payload(item) for item in value]
    if isinstance(value, str) and "://" in value:
        return _safe_url_metadata(value)[0]
    return value



@dataclass
class Observation:
    engagement_id: str
    tool_id: str
    observation_type: str
    disposition: str
    task_id: str | None = None
    execution_id: str | None = None
    tool_version: str | None = None
    target_reference: str | None = None
    asset_reference: str | None = None
    endpoint_reference: str | None = None
    vulnerability_class: str | None = None
    severity_candidate: str | None = None
    confidence: float = 0.0
    execution_profile: str | None = None
    raw_artifact_reference: str | None = None
    evidence_references: list = field(default_factory=list)
    source_provenance: dict = field(default_factory=dict)
    data: dict = field(default_factory=dict)
    observation_id: str = field(default_factory=lambda: new_id("obs"))


class ObservationStore:
    def __init__(self, connection, engagement_id: str):
        self.connection = connection
        self.engagement_id = engagement_id

    def add(self, observation: Observation) -> str:
        with self.connection:
            self.connection.execute(
                "INSERT INTO tool_observations(observation_id,engagement_id,task_id,execution_id,tool_id,"
                "tool_version,observation_type,disposition,target_reference,asset_reference,"
                "endpoint_reference,vulnerability_class,severity_candidate,confidence,execution_profile,"
                "raw_artifact_reference,evidence_references_json,source_provenance_json,data_json,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (observation.observation_id, self.engagement_id, observation.task_id,
                 observation.execution_id, observation.tool_id, observation.tool_version,
                 observation.observation_type, observation.disposition, observation.target_reference,
                 observation.asset_reference, observation.endpoint_reference, observation.vulnerability_class,
                 observation.severity_candidate, float(observation.confidence), observation.execution_profile,
                 observation.raw_artifact_reference, json.dumps(observation.evidence_references),
                 json.dumps(observation.source_provenance, sort_keys=True),
                 json.dumps(_redact_value(observation.data), sort_keys=True), utc_now()))
        return observation.observation_id

    def list(self, *, disposition: str | None = None) -> list[dict]:
        if disposition is None:
            rows = self.connection.execute(
                "SELECT * FROM tool_observations WHERE engagement_id=? ORDER BY created_at",
                (self.engagement_id,)).fetchall()
        else:
            rows = self.connection.execute(
                "SELECT * FROM tool_observations WHERE engagement_id=? AND disposition=? ORDER BY created_at",
                (self.engagement_id, disposition)).fetchall()
        return [self._row(r) for r in rows]

    def candidates(self) -> list[dict]:
        return self.list(disposition="CANDIDATE")

    @staticmethod
    def _row(row) -> dict:
        return {
            "observation_id": row["observation_id"], "task_id": row["task_id"],
            "execution_id": row["execution_id"], "tool_id": row["tool_id"],
            "tool_version": row["tool_version"], "observation_type": row["observation_type"],
            "disposition": row["disposition"], "target_reference": row["target_reference"],
            "asset_reference": row["asset_reference"], "endpoint_reference": row["endpoint_reference"],
            "vulnerability_class": row["vulnerability_class"], "severity_candidate": row["severity_candidate"],
            "confidence": row["confidence"], "execution_profile": row["execution_profile"],
            "raw_artifact_reference": row["raw_artifact_reference"],
            "evidence_references": json.loads(row["evidence_references_json"]),
            "source_provenance": json.loads(row["source_provenance_json"]),
            "data": json.loads(row["data_json"]), "created_at": row["created_at"],
        }


def normalize_tool_result(store: ObservationStore, definition, tool_result, *, task_id=None,
                          execution_id=None, asset=None) -> list[str]:
    """Normalize a Component E ToolResult's parsed observations into stored records."""
    ids = []
    for parsed in getattr(tool_result, "observations", []) or []:
        otype = parsed.get("type", "raw_output")
        disposition = _DISPOSITION_BY_TYPE.get(otype, "DETECTED")

        safe_data = _sanitize_observation_payload(parsed)
        url = safe_data.get("url") or safe_data.get("matched_at")
        target = url or safe_data.get("host") or safe_data.get("poc") or asset
        endpoint = url if disposition in ("DETECTED", "CANDIDATE") else None
        vuln_class = None
        if disposition == "CANDIDATE":
            vuln_class = (definition.vulnerability_classes[0] if definition.vulnerability_classes else None)
        observation = Observation(
            engagement_id=store.engagement_id, tool_id=definition.tool_id,
            tool_version=definition.version, observation_type=otype, disposition=disposition,
            task_id=task_id, execution_id=execution_id,
            target_reference=target, asset_reference=asset, endpoint_reference=endpoint,
            vulnerability_class=vuln_class, severity_candidate=parsed.get("severity"),
            confidence=0.5 if disposition == "DETECTED" else (0.3 if disposition == "CANDIDATE" else 0.0),
            execution_profile=definition.execution_profile,
            raw_artifact_reference=getattr(tool_result, "artifact", None),
            source_provenance={"tool_id": definition.tool_id, "profile": definition.execution_profile,
                               "parser": definition.parser,
                               "collection_method": definition.execution_profile},
            data=safe_data)
        ids.append(store.add(observation))
    return ids


def correlate_to_graph(graph: AttackGraph, observations) -> dict:
    """Project DETECTED structure observations into the graph as observed nodes.

    Only structure is projected (hosts/routes), with `observed` trust and provenance.
    CANDIDATE observations are **not** projected as structure — they are leads for the
    planner/validation engine, never confirmed facts or authorization.
    """
    created = {"hosts": 0, "routes": 0, "skipped_candidates": 0}
    for obs in observations:
        if obs.get("disposition") != "DETECTED":
            if obs.get("disposition") == "CANDIDATE":
                created["skipped_candidates"] += 1
            continue
        prov = [{"source": "tool:" + str(obs.get("tool_id")), "observation_id": obs.get("observation_id")}]
        otype = obs.get("observation_type")
        if otype == "subdomain" and obs.get("target_reference"):
            graph.upsert_node("host", obs["target_reference"], trust="observed", provenance=prov, confidence=0.5)
            created["hosts"] += 1
        elif otype == "historical_url" and obs.get("endpoint_reference"):
            graph.upsert_node("route", obs["endpoint_reference"], label=obs["endpoint_reference"],
                              attributes={"surface_state": "historical_only"}, trust="inferred",
                              provenance=prov, confidence=0.35)
            created["routes"] += 1
        elif otype in ("http_service", "route") and obs.get("endpoint_reference"):
            graph.upsert_node("route", obs["endpoint_reference"], label=obs["endpoint_reference"],
                              trust="observed", provenance=prov, confidence=0.5)
            created["routes"] += 1
    return created
