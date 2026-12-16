# Integrated reconnaissance pipeline

## Status

The orchestration and adapters are implemented in code and covered by unit-level regression tests. They are **not yet lab-verified** against a provisioned tool image or a controlled HTTP application. Tool binaries are not bundled. A tool is never considered available just because its adapter is registered; missing or indeterminate binaries return `requires_operator_configuration`.

No external target was contacted while implementing this feature.

## Architecture

`ReconnaissancePipeline` composes existing Witherhoard components:

- `ToolRegistry` and `CapabilityRunner` select, validate and execute tools.
- `WorkerManager` runs fixed argv contracts in isolated workers, with bounded stdin, wall-clock/output limits and execution-ledger provenance.
- The engagement scope and `EgressPolicy` are checked before a discovered host or URL is used actively.
- `ObservationStore` normalizes results and preserves tool/source/timestamp provenance.
- The existing `AttackGraph` receives host, DNS, service, endpoint, parameter, technology and tool nodes.
- `DiscoveryBus` publishes assets, endpoints, parameters, technologies and scope-exclusion notes.
- `AssessmentPipeline.observe` projects currently observed endpoints into the normal endpoint/parameter graph. The existing adaptive planner consumes that graph on the subsequent `AssessmentPipeline.run()`.

No second assessment planner or graph store was introduced.

## Integrated tools

| Tool | Role | Execution profile | Notes |
|---|---|---|---|
| Subfinder | Passive subdomains | passive | bounded timeout, rate and threads |
| Assetfinder | Passive subdomains | passive | domain-boundary validation |
| Amass | Passive subdomains | passive | always uses `enum -passive`; no brute force |
| Waymore | Historical URLs | passive | `-mode U --stream`; no archived body downloads |
| gau | Historical URLs | passive | bounded threads and timeout |
| Waybackurls | Historical URLs | passive | domain supplied through bounded stdin |
| httpx | HTTP probing | safe + active engagement gate | one host at a time, bounded threads/rate/timeout; no redirect-follow flag |
| Hakrawler | Route crawling | safe + active engagement gate | bounded depth/threads/timeout, stdin input, redirects disabled |
| Katana | Route and JS-link discovery | safe + active engagement gate | bounded depth/concurrency/rate, exact-host crawl-scope regex |
| URO | URL normalization | safe/local | stdin-only; no network access |
| dnsx | DNS resolution | safe + active engagement gate | bounded concurrency |

The original ffuf, Nuclei and Dalfox adapters remain unchanged.

### Version and availability detection

Each catalog entry declares a fixed version-probe argv where a CLI flag is available. `CapabilityRunner.detect_version()` executes that probe inside the same worker image, with network disabled. The result is one of `detected`, `version_unreported`, `version_probe_unsupported`, or `requires_operator_configuration`. A help flag is not treated as proof of a version: some Go tools do not expose a reliable version command.

## Execution and safety requirements

Network-capable tools require all of the following:

1. An active engagement with `execution_enabled=true` and `authorization_verified=true`.
2. `tool-assisted-discovery` in `allowed_test_classes`.
3. An operator-provisioned, digest-pinned worker image containing the requested binaries.
4. A dedicated egress allowlist network for the engagement.
5. `tool_egress_controls_attested=true` and `tool_request_budget_attested=true` in engagement rules. These are operator attestations, not values the program may set on the operator's behalf.
6. A declared engagement asset and a successful scope/EgressPolicy check for each active target.

The worker is not allowed to fall back to an unrestricted host subprocess when an isolated worker is required. Tool input is passed as argv or bounded stdin; no shell command is assembled from discovered data.

**Network accounting limitation:** browser discovery continues to use the HTTP broker and its request budget. Third-party CLI tools such as httpx, Katana and Hakrawler issue requests from the isolated worker through the dedicated egress network; those individual requests are not currently debited one-by-one from the broker's `BudgetLedger`. Therefore `tool_request_budget_attested=true` must only be set when the operator's egress control actually enforces a per-engagement request quota. Without that attestation, network-tool execution fails closed. This is a known limitation, not a claim that the broker accounts for external CLI traffic.

## Data handling and state distinctions

- Hostnames are lowercased, IDNA-normalized and checked against DNS label and parent-domain boundaries.
- Historical archive URLs remain `historical_only`; they are never marked reachable or fed to the live endpoint planner unless independently observed by a current crawler/browser run.
- A current HTTP service is marked `http_reachable` only when httpx returns a status.
- Scope-excluded hosts and URLs are persisted with an explicit reason and are never passed to an active tool.
- URL query values and fragments are removed before reconnaissance metadata is persisted. Non-sensitive parameter names are retained; sensitive parameter names are omitted.
- Raw tool evidence is sanitized before vault capture: query values, sensitive query names and sensitive headers are removed. Safe response headers are allowlisted.
- Endpoint hypotheses (login, admin, object identifiers, file, URL and search parameters, API routes, JavaScript bundles) are investigation leads, never findings.
- HTTP methods are retained only when the crawler/browser output actually provides them. Historical archive URLs have no invented method.
- Graph nodes retain `first_seen` and `last_seen`, source provenance and collection task identifiers.

## Configuration

An example is in `config/recon.example.json`. Safe defaults cap:

- per-tool concurrency at 2;
- request timeout at 5 seconds;
- rate limit at 2 requests/second;
- assets at 100;
- URL records at 5,000;
- crawl depth at 2;
- brokered browser discovery at 30 pages and 150 requests.

Tool execution remains sequential at the orchestrator level. Individual tools receive their own bounded concurrency. Results are persisted incrementally to observations, graph and intelligence bus. Tool timeouts and worker cancellation are enforced by the existing worker layer; an orchestration-wide cancellation handle is not yet exposed.

## Running

The CLI accepts an in-scope root domain in addition to (or instead of) individual seed URLs:

```bash
python scripts/run_assessment.py \
  --db state.sqlite3 \
  --engagement-id ENGAGEMENT_ID \
  --recon-domain app.example.com \
  --recon-worker-image registry.example/witherhoard-recon@sha256:IMAGE_DIGEST \
  --recon-egress-network engagement-egress
```

For passive-only collection:

```bash
python scripts/run_assessment.py --db state.sqlite3 --engagement-id ENGAGEMENT_ID \
  --recon-domain example.com --recon-passive-only \
  --recon-worker-image registry.example/witherhoard-recon@sha256:IMAGE_DIGEST \
  --recon-egress-network engagement-egress
```

The image must already contain the required binaries and their dependencies. Pin the image by digest; do not use a floating tag. The egress network must be preconfigured to enforce the engagement allowlist and request budget. The CLI does not create or attest to those controls.

Useful flags include `--recon-tools`, `--recon-max-hosts`, `--recon-max-urls`, `--recon-depth`, `--recon-rate-limit`, `--recon-timeout`, `--recon-no-history` and `--recon-no-js`.

## Validation state

Automated tests were added for parsers, catalog contracts, stdin transport, artifact redaction, scope/normalization helpers and graph edge types. CI and a controlled local HTTP lab must still pass before this feature is considered lab-verified or merge-ready. No real engagement scan is implied by these tests.

## Worker image contents and versions

The worker image must contain the selected binaries and their runtime dependencies:

- [Subfinder](https://github.com/projectdiscovery/subfinder)
- [Assetfinder](https://github.com/tomnomnom/assetfinder)
- [OWASP Amass](https://github.com/owasp-amass/amass)
- [Waymore](https://github.com/xnl-h4ck3r/waymore)
- [gau](https://github.com/lc/gau)
- [Waybackurls](https://github.com/tomnomnom/waybackurls)
- [httpx](https://github.com/projectdiscovery/httpx)
- [Hakrawler](https://github.com/hakluke/hakrawler)
- [Katana](https://github.com/projectdiscovery/katana)
- [URO](https://github.com/s0md3v/uro)
- [dnsx](https://github.com/projectdiscovery/dnsx)

Install from each upstream project's release/install instructions, pin the tool versions in the image build, and publish the resulting image by digest. A minimum-version compatibility matrix has not yet been validated; the runtime version probes are diagnostic, not a substitute for pinning and lab validation.

A typical report contains fields similar to:

```json
{
  "status": "completed",
  "root_domain": "app.example.com",
  "assets": [{"host": "api.app.example.com", "state": "dns_resolved", "ip_addresses": ["203.0.113.10"]}],
  "historical_urls": [{"url": "https://api.app.example.com/legacy", "state": "historical_only"}],
  "live_urls": [{"url": "https://api.app.example.com/v1/users", "state": "currently_observed"}],
  "excluded_urls": [],
  "security_invariants": {
    "out_of_scope_assets_contacted": false,
    "historical_urls_marked_live": false,
    "query_values_persisted": false
  }
}
```

The example is illustrative, not a recorded scan result. Real reports include per-tool availability/version status, evidence references, source provenance, planner leads and limitations.

### Browser form intelligence

Brokered Playwright discovery also projects observed forms into the graph and planner. Form action endpoints use the `form_observed` surface state unless independently observed over the network; methods come from the form markup, and field names are retained with `location=form`, input type and required metadata. Sensitive field names are omitted. State-changing/destructive flags and `auto_submit_allowed` are retained, but the reconnaissance pipeline never submits forms. Form evidence references are attached to endpoint/parameter nodes and the workflow handoff.

### Planner handoff and authorization gates

Endpoint classifications are stored on canonical graph endpoint nodes as investigation leads, not findings. The adaptive planner can derive an authentication/session hypothesis from login, logout, SSO and session routes. That hypothesis uses the `web-authentication-session` test class and is blocked unless an authorized test identity is present; state-changing methods remain subject to the engagement's operator-approval policy. Administrative-route classifications remain authorization investigation leads; BOLA/BFLA execution still depends on the existing identity/object graph and policy gates. Query parameters and HTML form fields use distinct graph parameter locations. JSON-body parameter extraction is not currently inferred from browser traffic because the brokered browser transport does not capture request bodies.

### HTTP probing scope limit

HTTP probing defaults to the explicitly supplied root domain only. Discovered subdomains are DNS-resolved after scope validation, but are not sent to httpx or crawlers unless the operator explicitly opts in with `--recon-probe-subdomains` (or `probe_discovered_subdomains: true` in the recon config). `max_probe_hosts`/`--recon-max-probe-hosts` independently caps the number of hosts sent to HTTP probing. Assets skipped by this policy appear in `unprobed_assets` with a reason. Out-of-scope assets remain excluded before any network request.
