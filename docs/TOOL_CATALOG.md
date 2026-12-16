# Tool Catalog

**Component E.** Status: `adapter_implemented`; tool binaries are **not bundled** and the new recon pipeline is not yet lab-verified. This catalog lists real tool adapters and their honest integration status. A registry entry is never proof a tool is installed.

## Honesty policy

Each tool below has a real command template (injection-safe parameters), the correct
execution profile, and a **real, tested output parser**. Because the binaries are not shipped,
each is registered with status `adapter_implemented` and reports `requires_operator_configuration`
from `check_availability` until the operator installs it and it is proven in a lab. A mock
adapter is not an integration, and a scanner result is a **CANDIDATE**, never a confirmed
finding.

## Invocation path (`core/tools/runner.py`)

For most of this catalog's life it had **no caller**. The adapters, the parsers, the profile
policy, the deterministic selector and the worker broker were all real and all tested, and
nothing in the product invoked any of them -- so the catalog's breadth bought no capability,
which is the exact failure mode `CAPABILITY_AUDIT.md` exists to name. `CapabilityRunner` is that caller. `scripts/run_tool_capability.py` remains the single-capability entrypoint; `scripts/run_assessment.py --recon-domain` invokes the integrated multi-stage reconnaissance orchestrator.

```bash
python scripts/run_tool_capability.py --db .local/state.sqlite3 \
    --engagement-id eng_x --task-id task_y \
    --capability http_probing --target https://app.example.com
```

A catalogued tool is a **subprocess**, and a subprocess does its own networking: it never
passes through `core/active_executor.py`, so none of the scope resolution, DNS pinning or
`EgressPolicy` checking that makes the HTTP broker safe applies to it. The runner is therefore
a gate stack, and each gate is a refusal with a named reason rather than a warning:

| Gate | Refusal | Why it exists |
|---|---|---|
| Engagement approved | `engagement_execution_not_enabled`, `engagement_authorization_not_verified` | the same precondition every active path has |
| Its own test class | `tool_execution_not_an_allowed_test_class` | approving brokered read-only HTTP is **not** approving third-party binaries that make their own connections, so `tool-assisted-discovery` is a separate decision |
| Target in scope | `target_outside_engagement_assets` | the same `_scope_assets` / `_application_match` / `_host_matches` rules the broker applies |
| Destination legal | `destination_denied:<category>` | the same `EgressPolicy`, over **every** resolved address, so a public-looking name cannot point a tool at a metadata service or a private range |
| Egress contained | `egress_controls_not_attested` | checking an argument cannot bound where the process goes *next* -- a crawler follows links, a scanner loads templates |
| Isolation present | `execution_refused` | `WorkerManager(require_isolation=True)` refuses to construct over the subprocess backend |
| Binary present **in the image** | `requires_operator_configuration`, with `presence` = `absent` or `indeterminate` | a containerized tool runs out of the operator-built image, so that is where its binary has to be; asking the orchestrator's PATH was gap #15 |

The last gates are worth reading together. `ISOLATED_EXECUTION.md` names the default-deny
nftables ruleset a deployment prerequisite whenever a tool is allowed network access. The
operator attests to it with `tool_egress_controls_attested`, and separately attests that the
dedicated egress network enforces a per-engagement request quota with
`tool_request_budget_attested`. Both are **necessary and never sufficient**: with attestations
present and no isolated worker runtime, a network tool is still refused. Thirteen catalog
entries use `egress_allowlist`; URO is the sole local-only stdin filter and declares
`network=none`.

Output is still never a finding: `normalize_tool_result` records DETECTED structure or a
CANDIDATE lead, and confirmation remains the validation engine's job on its own evidence.

### Where a tool's binary has to be

`core/tools/environments.py` answers that, because the registry used to answer it wrongly:
`availability_report` called `shutil.which` on the **orchestrator host** for every tool,
while a tool declaring `egress_allowlist` executes inside the worker image, whose only
path onto the host is a read-only `/evidence` mount. `ContainerImageEnvironment` asks the
image instead -- `which <binary>` in a container on it, `network="none"`, cached per binary
and not persisted -- and `HostEnvironment` still answers for a `network="none"` tool, which
really does run in the orchestrator's own process tree. Three answers, not two: `present`,
`absent`, and `indeterminate` for when the probe could not run at all, reported as such
rather than folded into an absence.

### What happens to the output

A worker is torn down after every run -- it must be, or the engagement runs out of worker
slots -- and teardown deletes its directory. So the tool's output is captured into the
`EvidenceVault` first, and the run reports an `evidence_id` and a SHA-256 rather than a
filename inside a directory that is about to disappear. A capture that fails is reported
in the run, not swallowed.

### Where each layer is proven

| Layer | Proven by | Runs |
|---|---|---|
| The gates, each refusal | `tests/test_tool_runner.py` | everywhere |
| The container argv, the parse, the stored observation | `ContainerizedRunTests` (real backend, fake `docker`) | everywhere |
| A tool really running in a container and reaching an in-scope target | `tests/test_tool_runner_container.py` | the `container-isolation` CI job (`WITHERHOARD_CONTAINER_TESTS=1`) |

The last row is a second pass. The first one shipped the gate stack with its *refusals*
tested and its success path untested anywhere: the CI job that owns a real runtime ran only
the backend's own tests. The gated module provisions a `docker network create --internal`
network -- no route off the host -- and a target container serving one known body on it, so
the tool fetches a real address by IP, the engagement scope is the one thing admitting it,
and no packet can leave. The same job verifies the image probe against the real busybox
image: one tool's binary is in it and another's is not, and each answer is attributed to
the image it came from.

Note what is still *not* covered: **no real third-party scanner has been run** in a
container anywhere. The tools exercised are busybox applets, because the image a catalogued
tool needs is the operator's to build and this repository ships none. What is proven is the
framework's path -- gates, container, argv, parser, observation, evidence -- not httpx's or
nuclei's behaviour.

## Initial catalog (`core/tools/catalog.py`)

| Tool | Category | Profile | Capabilities | Parser | Status |
|---|---|---|---|---|---|
| subfinder | recon | PASSIVE | subdomain_discovery, asset_discovery | real | adapter_implemented |
| assetfinder | recon | PASSIVE | subdomain_discovery, asset_discovery | real | adapter_implemented |
| amass | recon | PASSIVE | subdomain_discovery, asset_discovery | real | adapter_implemented |
| dnsx | recon | SAFE | dns_resolution | real | adapter_implemented |
| httpx | recon | SAFE | http_probing, technology_fingerprinting | real | adapter_implemented |
| waymore | enumeration | PASSIVE | historical_url_discovery, url_discovery | real | adapter_implemented |
| gau | enumeration | PASSIVE | historical_url_discovery, url_discovery | real | adapter_implemented |
| waybackurls | enumeration | PASSIVE | historical_url_discovery, url_discovery | real | adapter_implemented |
| hakrawler | enumeration | SAFE | crawling, route_discovery, url_discovery | real | adapter_implemented |
| katana | enumeration | SAFE | crawling, route_discovery, url_discovery | real | adapter_implemented |
| uro | enumeration | SAFE | url_normalization (local-only) | real | adapter_implemented |
| ffuf | enumeration | ACTIVE_CONTROLLED | content_discovery, parameter_discovery | real | adapter_implemented |
| nuclei | web | ACTIVE_CONTROLLED | vulnerability_scanning (→ candidates) | real | adapter_implemented |
| dalfox | web | ACTIVE_CONTROLLED | xss_testing | real | adapter_implemented |

## Status vocabulary

`planned` → `registered` → `adapter_implemented` → `lab_tested` → `integrated` → `available`;
plus `disabled` and `requires_operator_configuration`. The catalog above is
`adapter_implemented`: adapter and parser contracts exist and unit tests cover them, but the external binaries are not bundled and the full toolchain has not been lab-verified. Availability is `requires_operator_configuration` until a worker image contains the binary and the worker-side probe succeeds.

## Execution

Every tool runs through the Phase 5 worker broker via `adapter_for(definition)` (a
`BrokeredCommandAdapter` wired with the tool's real parser). Profiles are enforced by
`ProfilePolicy`; nuclei/dalfox/ffuf are ACTIVE_CONTROLLED and require an approved engagement,
and no catalog tool is RESTRICTED (so none is auto-selected into destructive territory).

## Tests

`tests/test_tool_adapters.py`, `tests/test_tool_runner.py`, `tests/test_worker_hardening.py` and `tests/test_recon_pipeline.py` cover parser contracts, catalog honesty, bounded stdin, version-probe metadata, scope/normalization helpers, artifact redaction and graph relationships. These tests do not prove the external binaries work in a real worker image. No external target scan is claimed.

## Adding a tool

See TOOL_ADAPTER_DEVELOPMENT.md. In short: add a `ToolSpec` (real command + injection-safe
params), a parser (`core/tools/parsers.py`), and a `ToolDefinition` with the right profile,
capabilities and `binary`; register it; keep its status honest until it is lab-tested.


## Integrated reconnaissance pipeline

See [RECONNAISSANCE_PIPELINE.md](RECONNAISSANCE_PIPELINE.md) for the end-to-end orchestration, graph and Shared Intelligence Bus projection, historical/live state distinction, CLI, worker image requirements and validation limitations.

Network tools now also require `tool_request_budget_attested=true`. This attestation must only be set when the operator's per-engagement egress control enforces a request quota. Third-party tool requests are not yet debited individually from the HTTP broker's BudgetLedger; the limitation is documented explicitly.
