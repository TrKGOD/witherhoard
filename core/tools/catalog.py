"""Initial tool catalog (Component E).

A small, prioritized set of real tool adapters across recon, enumeration, web and content
discovery. Each entry is a **real** adapter: a real command template with injection-safe
parameters, the correct execution profile, and a real, tested output parser. None is
fabricated — the binaries are not bundled, so each is registered with status
`adapter_implemented` and reports `requires_operator_configuration` until the operator
installs it. The end-to-end path is proven with a synthetic stand-in in the tests.
"""
from __future__ import annotations

from core.tools.adapter import BrokeredCommandAdapter
from core.tools.parsers import get_parser
from core.tools.profiles import ACTIVE_CONTROLLED, PASSIVE, SAFE
from core.tools.registry import ToolDefinition, ToolRegistry
from core.workers.tools import ToolParam, ToolSpec

_DOMAIN = ToolParam("domain", pattern=r"[A-Za-z0-9._-]{1,253}")
_URL = ToolParam("url", pattern=r"https?://[A-Za-z0-9._~:/?#%@!$&'()*+,;=\-]{1,2000}")
_WORDLIST = ToolParam("wordlist", pattern=r"[A-Za-z0-9._/\\-]{1,1000}")
_DEPTH = ToolParam("depth", type="int", min_value=1, max_value=4)
_CONCURRENCY = ToolParam("concurrency", type="int", min_value=1, max_value=4)
_RATE_LIMIT = ToolParam("rate_limit", type="int", min_value=1, max_value=5)
_TIMEOUT = ToolParam("timeout", type="int", min_value=1, max_value=60)
_THREADS = ToolParam("threads", type="int", min_value=1, max_value=4)
_SCOPE = ToolParam("scope", pattern=r"[\\^A-Za-z0-9.?:/()\\-]{1,300}")


def _spec(tool_id, command, params=(), *, risk="medium", timeout=120,
          network="egress_allowlist", accepts_stdin=False):
    return ToolSpec(tool_id, tool_id, "operator-provided", "authorized security tool",
                    command=tuple(command), params=tuple(params), network=network,
                    risk=risk, timeout_seconds=timeout, max_output_bytes=2_000_000,
                    accepts_stdin=accepts_stdin)


def _tool(tool_id, *, name, category, profile, capabilities, parser, command, params=(),
          vulnerability_classes=(), state_changing=False, risk="medium", description="",
          network="egress_allowlist", accepts_stdin=False, timeout=120, version_args=()):
    return ToolDefinition(
        tool_id=tool_id, name=name, category=category, version="operator-provided",
        spec=_spec(tool_id, command, params, risk=risk, timeout=timeout,
                   network=network, accepts_stdin=accepts_stdin),
        capabilities=tuple(capabilities), vulnerability_classes=tuple(vulnerability_classes),
        execution_profile=profile, state_changing=state_changing, risk=risk,
        network=network, binary=tool_id, adapter="brokered-command", parser=parser,
        status="adapter_implemented", description=description, version_args=tuple(version_args))


CATALOG = [
    _tool("subfinder", name="Subfinder", category="recon", profile=PASSIVE,
          capabilities=("subdomain_discovery", "asset_discovery"), parser="subfinder",
          command=("subfinder", "-silent", "-d", "{domain}", "-timeout", "{timeout}",
                   "-max-time", "5", "-rl", "{rate_limit}", "-t", "{concurrency}"),
          params=(_DOMAIN, _TIMEOUT, _RATE_LIMIT, _CONCURRENCY), risk="low",
          description="Passive subdomain discovery from public sources.", version_args=("-version",)),
    _tool("assetfinder", name="Assetfinder", category="recon", profile=PASSIVE,
          capabilities=("subdomain_discovery", "asset_discovery"), parser="assetfinder",
          command=("assetfinder", "--subs-only", "{domain}"), params=(_DOMAIN,), risk="low",
          description="Passive subdomain discovery; results are scope-filtered before any active use."),
    _tool("amass", name="OWASP Amass (passive)", category="recon", profile=PASSIVE,
          capabilities=("subdomain_discovery", "asset_discovery"), parser="amass",
          command=("amass", "enum", "-passive", "-d", "{domain}", "-timeout", "{timeout}"),
          params=(_DOMAIN, _TIMEOUT), risk="low", timeout=360,
          description="Passive-only Amass enumeration; active and brute-force modes are never enabled.", version_args=("-version",)),
    _tool("dnsx", name="dnsx", category="recon", profile=SAFE,
          capabilities=("dns_resolution",), parser="dnsx",
          command=("dnsx", "-json", "-silent", "-d", "{domain}", "-t", "{concurrency}"),
          params=(_DOMAIN, _CONCURRENCY), risk="low",
          description="DNS resolution and record enumeration.", version_args=("-version",)),
    _tool("httpx", name="httpx", category="recon", profile=SAFE,
          capabilities=("http_probing", "technology_fingerprinting"), parser="httpx",
          command=("httpx", "-json", "-silent", "-u", "{url}", "-sc", "-cl", "-title",
                   "-server", "-td", "-location", "-ip", "-rt", "-ct", "-irh", "-tls-grab",
                   "-threads", "{concurrency}",
                   "-timeout", "{timeout}", "-retries", "1", "-rl", "{rate_limit}"),
          params=(_URL, _TIMEOUT, _RATE_LIMIT, _CONCURRENCY), risk="low", timeout=30,
          description="Bounded HTTP probing and fingerprinting; scope and egress policy are checked before execution.", version_args=("-version",)),
    _tool("katana", name="Katana", category="enumeration", profile=SAFE,
          capabilities=("crawling", "route_discovery", "url_discovery"), parser="katana",
          command=("katana", "-silent", "-u", "{url}", "-d", "{depth}", "-c", "{concurrency}",
                   "-rl", "{rate_limit}", "-cs", "{scope}", "-dr", "{javascript_flag}"),
          params=(_URL, _DEPTH, _CONCURRENCY, _RATE_LIMIT, _SCOPE,
                  ToolParam("javascript_flag", type="enum", required=False, choices=("-jc",))),
          risk="low", timeout=90,
          description="Bounded route discovery; only explicitly scoped target URLs are supplied.", version_args=("-version",)),
    _tool("waymore", name="Waymore", category="enumeration", profile=PASSIVE,
          capabilities=("historical_url_discovery", "url_discovery"), parser="waymore",
          command=("waymore", "-i", "{domain}", "-mode", "U", "--stream"),
          params=(_DOMAIN,), risk="low", timeout=180,
          description="Historical URL collection only; never downloads archived response bodies.", version_args=("--version",)),
    _tool("gau", name="GetAllURLs", category="enumeration", profile=PASSIVE,
          capabilities=("historical_url_discovery", "url_discovery"), parser="gau",
          command=("gau", "--threads", "{threads}", "--timeout", "{timeout}", "--subs", "{domain}"),
          params=(_DOMAIN, _THREADS, _TIMEOUT), risk="low", timeout=180,
          description="Historical URL collection from public URL datasets.", version_args=("-version",)),
    _tool("waybackurls", name="Waybackurls", category="enumeration", profile=PASSIVE,
          capabilities=("historical_url_discovery", "url_discovery"), parser="waybackurls",
          command=("waybackurls",), risk="low", timeout=180, accepts_stdin=True,
          description="Historical URL collection from the Wayback Machine; domain is supplied on stdin."),
    _tool("hakrawler", name="Hakrawler", category="enumeration", profile=SAFE,
          capabilities=("crawling", "route_discovery", "url_discovery"), parser="hakrawler",
          command=("hakrawler", "-d", "{depth}", "-json", "-t", "{threads}", "-timeout", "{timeout}", "-dr"),
          params=(_DEPTH, _THREADS, _TIMEOUT), risk="low", timeout=90, accepts_stdin=True,
          description="Bounded same-host crawling; input URL is supplied on stdin and subdomain expansion is disabled."),
    _tool("uro", name="URO", category="enumeration", profile=SAFE,
          capabilities=("url_normalization",), parser="uro", command=("uro",),
          network="none", risk="low", timeout=30, accepts_stdin=True,
          description="Local URL-list normalization and deduplication; makes no network requests."),
    _tool("ffuf", name="ffuf", category="enumeration", profile=ACTIVE_CONTROLLED,
          capabilities=("content_discovery", "parameter_discovery"), parser="ffuf",
          command=("ffuf", "-of", "json", "-o", "-", "-u", "{url}", "-w", "{wordlist}"),
          params=(_URL, _WORDLIST), risk="medium",
          description="Content and parameter discovery (bounded, authorized).", version_args=("-V",)),
    _tool("nuclei", name="Nuclei", category="web", profile=ACTIVE_CONTROLLED,
          capabilities=("vulnerability_scanning",),
          vulnerability_classes=("misconfiguration", "cve", "exposure"), parser="nuclei",
          command=("nuclei", "-jsonl", "-silent", "-u", "{url}"), params=(_URL,), risk="medium",
          description="Template-based vulnerability detection; produces candidates, not confirmations.", version_args=("-version",)),
    _tool("dalfox", name="Dalfox", category="web", profile=ACTIVE_CONTROLLED,
          capabilities=("xss_testing",), vulnerability_classes=("xss",), parser="dalfox",
          command=("dalfox", "url", "{url}", "--format", "json"), params=(_URL,), risk="medium",
          description="XSS investigation; produces candidates, not confirmations.", version_args=("version",)),
]


def build_default_catalog() -> ToolRegistry:
    registry = ToolRegistry()
    for definition in CATALOG:
        registry.register(definition)
    return registry


def adapter_for(definition: ToolDefinition) -> BrokeredCommandAdapter:
    """Return a brokered adapter wired with the tool's real output parser."""
    return BrokeredCommandAdapter(parser=get_parser(definition.parser))
