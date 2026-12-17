"""Parsers for real security-tool output.

Each parser turns a tool's actual output format into normalized observations. Tool output is
**untrusted data**: parsers extract structured fields only, never execute or trust embedded
content, tolerate malformed lines, and label vulnerability signals as `CANDIDATE` — a scanner
alert is never a confirmed finding (confirmation is the validation engine's job).
"""
from __future__ import annotations

import json
from urllib.parse import urlsplit, urlunsplit


def _jsonl(raw: str):
    for line in str(raw or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            yield value


def _lines(raw: str):
    for line in str(raw or "").splitlines():
        line = line.strip()
        if line:
            yield line


def parse_subfinder(raw: str) -> list[dict]:
    seen, out = set(), []
    for host in _lines(raw):
        if host not in seen and "." in host:
            seen.add(host)
            out.append({"type": "subdomain", "host": host})
    return out


def _parse_host_lines(raw: str, *, source: str) -> list[dict]:
    seen, out = set(), []
    for host in _lines(raw):
        host = host.strip().lower().rstrip(".")
        if host and host not in seen and "." in host:
            seen.add(host)
            out.append({"type": "subdomain", "host": host, "source": source})
    return out


def parse_assetfinder(raw: str) -> list[dict]:
    return _parse_host_lines(raw, source="assetfinder")


def parse_amass(raw: str) -> list[dict]:
    rows = list(_jsonl(raw))
    if rows:
        out = []
        for row in rows:
            host = row.get("name") or row.get("domain") or row.get("host")
            if isinstance(host, str) and host.strip():
                out.append({"type": "subdomain", "host": host.lower().rstrip("."),
                            "source": "amass", "collection_mode": "passive"})
        return out
    return _parse_host_lines(raw, source="amass")


def _parse_url_lines(raw: str, *, source: str, observation_type: str = "historical_url") -> list[dict]:
    seen, out = set(), []
    for line in _lines(raw):
        value = line.split()[0].strip()
        if value.startswith(("http://", "https://")) and value not in seen:
            seen.add(value)
            out.append({"type": observation_type, "url": value, "source": source})
    return out


def parse_waymore(raw: str) -> list[dict]:
    return _parse_url_lines(raw, source="waymore", observation_type="historical_url")


def parse_gau(raw: str) -> list[dict]:
    return _parse_url_lines(raw, source="gau", observation_type="historical_url")


def parse_waybackurls(raw: str) -> list[dict]:
    return _parse_url_lines(raw, source="waybackurls", observation_type="historical_url")


def parse_hakrawler(raw: str) -> list[dict]:
    rows = list(_jsonl(raw))
    if rows:
        out = []
        for row in rows:
            url = row.get("url") or row.get("URL") or row.get("link")
            if isinstance(url, str) and url.startswith(("http://", "https://")):
                out.append({"type": "route", "url": url, "source": "hakrawler",
                            "method": row.get("method") if isinstance(row.get("method"), str) else None})
        return out
    return _parse_url_lines(raw, source="hakrawler", observation_type="route")


def parse_uro(raw: str) -> list[dict]:
    return _parse_url_lines(raw, source="uro", observation_type="route")


def parse_dnsx(raw: str) -> list[dict]:
    out = []
    for row in _jsonl(raw):
        host = row.get("host")
        if host:
            out.append({"type": "dns_record", "host": host,
                        "a_records": row.get("a", []), "status": row.get("status_code")})
    return out


_SAFE_RESPONSE_HEADERS = frozenset({
    "server", "content-type", "cache-control", "strict-transport-security",
    "x-content-type-options", "x-frame-options", "content-security-policy",
    "access-control-allow-origin", "access-control-allow-methods",
    "access-control-allow-headers", "referrer-policy", "permissions-policy",
    "location",
})


def _safe_response_headers(value) -> dict:
    if isinstance(value, str):
        parsed_headers = {}
        for line in value.splitlines():
            if ":" in line:
                key, item = line.split(":", 1)
                parsed_headers[key.strip()] = item.strip()
        value = parsed_headers
    if not isinstance(value, dict):
        return {}
    safe = {}
    for key, item in value.items():
        name = str(key).lower()
        if name not in _SAFE_RESPONSE_HEADERS or not isinstance(item, (str, int, float)):
            continue
        rendered = str(item)[:500]
        if name == "location" and "://" in rendered:
            try:
                parsed = urlsplit(rendered)
                host = parsed.hostname or ""
                if not host:
                    continue
                if ":" in host and not host.startswith("["):
                    host = "[" + host + "]"
                port = parsed.port
                netloc = host + ((":" + str(port)) if port else "")
                rendered = urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
            except ValueError:
                continue
        safe[name] = rendered
    return safe


def parse_httpx(raw: str) -> list[dict]:
    out = []
    for row in _jsonl(raw):
        url = row.get("url") or row.get("input")
        if url:
            out.append({"type": "http_service", "url": url, "status": row.get("status_code"),
                        "title": row.get("title"), "ip": row.get("host_ip") or row.get("a"),
                        "content_length": row.get("content_length"),
                        "content_type": row.get("content_type"),
                        "response_headers": _safe_response_headers(row.get("header") or row.get("response_header") or row.get("response_headers")),
                        "server": row.get("webserver") or row.get("server"),
                        "technologies": row.get("tech") or row.get("technologies") or [],
                        "redirect": row.get("location"), "tls": row.get("tls"),
                        "response_time": row.get("time") or row.get("response_time")})
    return out


def parse_katana(raw: str) -> list[dict]:
    seen, out = set(), []
    for line in _lines(raw):
        url = line.split()[0]
        if url.startswith(("http://", "https://")) and url not in seen:
            seen.add(url)
            out.append({"type": "route", "url": url})
    return out


def parse_nuclei(raw: str) -> list[dict]:
    out = []
    for row in _jsonl(raw):
        template = row.get("template-id") or row.get("templateID")
        info = row.get("info") or {}
        if template:
            out.append({"type": "vulnerability_candidate", "template": template,
                        "severity": info.get("severity"), "name": info.get("name"),
                        "matched_at": row.get("matched-at") or row.get("host"),
                        "disposition": "CANDIDATE",
                        "note": "Scanner candidate; not a confirmed finding — requires independent validation."})
    return out


def parse_dalfox(raw: str) -> list[dict]:
    out = []
    try:
        data = json.loads(raw) if str(raw).strip().startswith("[") else list(_jsonl(raw))
    except json.JSONDecodeError:
        data = list(_jsonl(raw))
    for row in data if isinstance(data, list) else []:
        if not isinstance(row, dict):
            continue
        out.append({"type": "xss_candidate", "inject_type": row.get("inject_type") or row.get("type"),
                    "poc": row.get("poc") or row.get("data"), "severity": row.get("severity"),
                    "cwe": row.get("cwe"), "disposition": "CANDIDATE",
                    "note": "XSS candidate; not a confirmed finding — requires independent validation."})
    return out


def parse_ffuf(raw: str) -> list[dict]:
    try:
        document = json.loads(raw)
    except json.JSONDecodeError:
        return []
    out = []
    for result in (document.get("results", []) if isinstance(document, dict) else []):
        if isinstance(result, dict) and result.get("url"):
            out.append({"type": "content", "url": result["url"], "status": result.get("status"),
                        "length": result.get("length")})
    return out


def passthrough(raw: str) -> list[dict]:
    text = str(raw or "")
    return [{"type": "raw_output", "text": text[:2000], "truncated": len(text) > 2000}]


PARSERS = {
    "subfinder": parse_subfinder, "assetfinder": parse_assetfinder, "amass": parse_amass,
    "waymore": parse_waymore, "gau": parse_gau, "waybackurls": parse_waybackurls,
    "hakrawler": parse_hakrawler, "uro": parse_uro,
    "dnsx": parse_dnsx, "httpx": parse_httpx, "katana": parse_katana,
    "nuclei": parse_nuclei, "dalfox": parse_dalfox, "ffuf": parse_ffuf,
    "passthrough": passthrough,
}


def get_parser(parser_id: str):
    return PARSERS.get(parser_id, passthrough)
