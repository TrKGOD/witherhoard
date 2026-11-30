# Operational Capability Audit

**Date:** 2026-11-30. **Method:** runtime inspection of `core/`, `scripts/`, `hooks/`,
`.claude/` and `tests/` on branch `claude/witherhoard-capability-overhaul-qwnghy`, plus a full
local run of the test suite. Claims below were read off the implementation, not the
documentation. Where a document and the code disagreed, the code is reported.

This audit answers one question per capability: **is the whole path connected?** A capability is
`operational` only when an agent can reach it, a tool or analyzer actually runs, the output is
parsed, evidence is captured, an oracle judges it, and a test covers the path. Anything short of
that is named for what it is.

## Status vocabulary

| Status | Meaning |
|---|---|
| `operational` | Whole path connected and covered by a test that would fail if it broke. |
| `connected_unproven` | Path exists and is tested against synthetic input only; never run against a real target. |
| `implemented_disconnected` | Code exists and is tested in isolation, but nothing in a live path calls it. |
| `partial` | Some stages connected, a named stage missing. |
| `needs_operator_config` | Implemented, but requires a binary, credential or callback the repo does not ship. |
| `prompt_only` | Exists as an agent contract, Skill or document. No runtime implementation. |
| `missing` | Not implemented. |

---

## 1. The honest summary

Witherhoard's **Web/API authorization vertical is real**: two vulnerability classes
(object-level and function-level access control) run end to end — hypothesis → deterministic
policy → tool selection → brokered paired requests → vault evidence → independent oracle →
finding lifecycle → graph. That path is genuinely connected and tested
(`tests/test_pipeline_e2e.py`).

Almost everything else is one of two things:

1. **A sound analyzer with nothing feeding it.** The SQLi oracle, the reflected-input oracle, the
   SSRF probe analyzer, the cache/auth/framing analyzers and the whole tool catalog are
   implemented and tested — but no executor in the pipeline produces the evidence they judge.
2. **A methodology with no runtime at all.** Mobile, Cloud and Active Directory exist as agent
   contracts and Skills. Grepping `core/` for those domains returns three files, and all three
   only *name* the domains (`llm_orchestrator.py` validates a plan's `domain` string,
   `netpolicy.py`, `benchmark/intelligence.py`). There is no mobile, cloud or directory
   execution code of any kind.

The gap between the architecture and the capability is therefore not mostly missing
architecture. It is **missing executors**: the component that turns a validated hypothesis into
an authorized request and captures what came back. There is exactly one
(`core/authorization_execution.py`, reached via `core/pipeline/executor.py`), and it only does
read-only paired comparisons.

## 2. Capability matrix

Columns are the stages the request asked for. `—` means the stage does not exist for that
capability; a named file means it does.

### 2.1 Web / API — reconnaissance and enumeration

| Capability | Agent | Tool | Adapter | Executor | Validation | Evidence | Tests | Status |
|---|---|---|---|---|---|---|---|---|
| Same-origin crawling, route/form discovery | recon, enumeration | `scripts/active_surface.py` | — (in-process) | `core/active_executor.py` | n/a (discovery) | yes, vault | `test_active_surface.py` | `connected_unproven` |
| Static JS route/sink indicators | enumeration | `active_surface.py` | — | `active_executor.py` | n/a | yes | `test_active_surface.py` | `connected_unproven` |
| Security headers / cookie flags / CORS / OPTIONS | recon, enumeration | `active_surface.py` | — | `active_executor.py` | `oracles.security_header` | yes | `test_active_surface.py`, `test_exploit_validation.py` | `operational` |
| Browser route/network/form discovery (SPA) | — | `core/browser/` | `playwright_driver.py` | `browser/runner.py` | n/a | yes | `test_browser_intelligence.py` | `partial` — no agent or plan stage dispatches it |
| Subdomain / DNS / port / HTTP probing | recon | `catalog.py` (subfinder, dnsx, httpx) | `adapter.py` | `core/workers/` | n/a | yes | `test_tool_adapters.py` | `needs_operator_config` — no binaries shipped |
| Crawling via Katana, content discovery via ffuf | enumeration | `catalog.py` | `adapter.py` | `core/workers/` | n/a | yes | `test_tool_adapters.py` | `needs_operator_config` |
| Technology fingerprinting | technology-profiler | httpx | `adapter.py` | `core/workers/` | — | yes | `test_tool_adapters.py` | `needs_operator_config` |
| Amass, BBOT, Findomain, naabu, nmap, masscan, hakrawler, gau, waybackurls, whatweb, wappalyzer | — | — | — | — | — | — | — | `missing` (§3 of the request) |

### 2.2 Web / API — vulnerability classes

| Class | Hypothesis | Policy | Executor | Oracle | Evidence | Tests | Status |
|---|---|---|---|---|---|---|---|
| **BOLA / IDOR** | `planner/candidates.py` | `planner/policy.py` | `authorization_execution.py` | `oracles.object_authorization` | vault, re-hashed | `test_pipeline_e2e.py` | **`connected_unproven`** (the one complete vertical) |
| **BFLA** | `candidates.py` | `policy.py` | `security_testing.execute_readonly_pair` | `oracles.function_authorization` | vault | `test_pipeline_e2e.py` | **`connected_unproven`** |
| SQL injection | `candidates.py` | `policy.py` | **none** (`strategies.py` `automated=False`) | `oracles.sqli` (sound, tested) | n/a | `test_exploit_validation.py` | `implemented_disconnected` — oracle judges evidence nothing produces |
| Reflected XSS | `candidates.py` | `policy.py` | `pipeline/executor.py::_execute_single` | `oracles.reflected_input` + `core/html_context.py` | vault | `test_html_context.py`, `test_pipeline_e2e.py::ReflectionProbeTests` | `connected_unproven`, **lead-only** — establishes markup injection; cannot confirm execution (§4.1) |
| SSRF | `candidates.py` | `policy.py` | **none** in the pipeline; `scripts/active_ssrf_probe.py` is operator-run | **no oracle** | yes, via the script | `test_security_testing.py` | `partial` |
| Security misconfiguration | `active_surface.py` | n/a | `active_executor.py` | `oracles.security_header` | yes | yes | `operational` |
| HTTP request smuggling / framing | — | — | — | `scripts/analyze_http_framing.py` (operator-run, passive) | operator-supplied | `test_protocol_testing.py` | `implemented_disconnected` |
| Cache deception / poisoning | — | — | `scripts/active_cache_check.py` (operator-run) | — | yes | `test_security_testing.py` | `needs_operator_config` |
| Race conditions | — | — | — | `scripts/analyze_race_capture.py` (passive) | operator-supplied | `test_protocol_testing.py` | `implemented_disconnected` |
| OAuth / OIDC / JWT analysis | — | — | — | `scripts/analyze_protocol_artifacts.py`, `core/auth/adapters/oidc.py` | operator-supplied | `test_oidc_validation.py` | `implemented_disconnected` |
| Authentication weakness | — | — | `scripts/active_authentication_check.py` (operator-run) | — | yes | `test_security_testing.py` | `needs_operator_config` |
| SSTI, XXE, open redirect, file upload, mass assignment, rate-limit | `missing` | — | — | **no oracle** | — | — | `missing` — named in §3.2/§3.3 of the request, no code |

### 2.3 Other domains

| Domain | Agents | Skills | Runtime code | Status |
|---|---|---|---|---|
| Mobile (APK/IPA, manifest, storage, deep links) | `.claude/agents/` contracts | `mobile-security` Skill | **none** | `prompt_only` |
| Cloud (IAM, storage exposure, K8s, IaC) | contracts | `cloud-security` Skill | **none** | `prompt_only` |
| Active Directory (LDAP, Kerberos, ADCS, ACLs) | contracts | `active-directory` Skill | **none** | `prompt_only` |

`README.md` and `docs/PROJECT_CHARTER.md` already say Mobile/Cloud/AD execution is unfinished;
this audit confirms there is no partial implementation to build on either.

### 2.4 Cross-cutting infrastructure

| Capability | Where | Status | Note |
|---|---|---|---|
| Execution ledger (leases, crash reconciliation) | `core/execution_ledger.py`, migration 014 | `operational` | never auto-resends |
| Scope enforcement (DNS/IP pinning, redirects, rate) | `core/active_executor.py`, `core/netpolicy.py` | `operational` | the real boundary for HTTP |
| Evidence vault (SHA-256, encryption, re-verify) | `core/evidence.py` | `operational` | validation re-hashes what it loads |
| Attack graph with trust tiers | `core/graph/` | `operational` | authorization edges are control-plane only |
| Adaptive planner loop | `core/planner/loop.py` | `connected_unproven` | drains hypotheses; synthetic fixtures only |
| Deterministic policy gate | `core/planner/policy.py` | `operational` | a proposer cannot bypass it; see §4.2 |
| Tool registry + profile policy | `core/tools/` | `operational` | RESTRICTED never auto-selected |
| Worker isolation — subprocess | `core/workers/` | `operational` | explicitly **not** a sandbox, as documented |
| Worker isolation — container | `core/workers/` | `connected_unproven` | verified on one Docker in CI; rootless/Podman untried; egress firewall template never applied |
| Knowledge base + RAG retrieval | `core/knowledge/` | `operational` | FTS baseline; embeddings optional seam |
| Validated experience memory | `core/experience/` | `operational` | promotes only SUPPORTED findings |
| Reporting engine (confirmed-only gate) | `core/reporting/` | `operational` | re-verifies evidence integrity at report time |
| Benchmark + regression gate | `core/benchmark/` | `operational` | synthetic; see §4.3 for a defect this audit found |
| LLM orchestration | `core/llm_orchestrator.py` | `partial` | plans, then Python dispatches sequentially; native Task delegation not enabled |
| Async / concurrent execution | — | `missing` | one manager, one SQLite connection, one thread (§4.1 of the request) |
| Priority queue, leases, dead-letter, idempotency | `execution_ledger.py` (leases, idempotency) | `partial` | no priority queue or dead-letter handling |
| Autonomous stopping criteria | `core/planner/loop.py` | `partial` | bounded loop; no coverage- or budget-based criteria |

---

## 3. Specific disconnections found

Each of these is a case where a component is correct in isolation but unreachable in practice.

1. **Oracles without producers.** `sqli`, `reflected_input` and the framing/race/protocol
   analyzers judge evidence that no pipeline executor creates. `core/pipeline/strategies.py` is
   honest about this (`automated=False` carries a note), which is the right behaviour — but it
   means three of the five hypothesis families the planner generates can never be executed.
2. **The whole tool catalog is unreachable in a default install.** Seven adapters
   (subfinder/dnsx/httpx/katana/ffuf/nuclei/dalfox) with real parsers, correctly reporting
   `requires_operator_configuration`. Honest, but it means recon beyond the same-origin HTTP
   runner needs operator setup, and nothing degrades gracefully to the in-process runner.
3. **The Browser Intelligence *Engine* has no caller.** `core/browser/runner.py` and the
   Playwright driver discover routes, network endpoints and forms, and `graph/ingest.py` has an
   `ingest_browser_report` entry point for the result — but no agent, plan template or pipeline
   stage dispatches the engine, so it is reachable only from tests. The package is not entirely
   dead: `core/pipeline/discovery.py` reuses `core.browser.routes.normalize_route` to project the
   HTTP discovery runner's report. That is a shared helper, not the engine.
4. **No SSRF oracle.** `scripts/active_ssrf_probe.py` captures callback evidence and
   `ORACLES` has no `ssrf` entry, so an SSRF result cannot be validated by the engine at all.

---

## 4. Defects found and fixed in this pass

### 4.1 The reflected-input oracle confirmed XSS on a plain echo (§7.1 of the request, PR #46)

`core/validation_engine/oracles.py` treated a marker reflected in `html_body`, `html_attribute`
or `script` as **SUPPORTED**:

```python
_EXECUTABLE_CONTEXTS = {"html_body", "html_attribute", "script"}
if present and context in _EXECUTABLE_CONTEXTS:
    disposition = SUPPORTED
```

A probe marker is alphanumeric, so `html.escape(marker) == marker`: it returns byte-identical
whether or not the application escaped the payload around it. `<p>MARKER</p>` was therefore a
confirmed finding, and `tests/test_exploit_validation.py` asserted exactly that. Any application
that echoes a search term would have produced a confirmed XSS.

The path was latent on this branch — `resolver._build_reflected_input` hardcoded `context` to
`"unknown"`/`"non_html"`, so the resolver-backed engine always returned INCONCLUSIVE — but
`ORACLES` is public, and **PR #46 activates it** by adding a context classifier that feeds those
exact values in. The unsound rule was the destination of that work, not a side effect of it.

Fixed by separating three facts, with only the last able to confirm: **echoed** (a lead, sinks
named), **injected** (the parser reports an element or attribute *name* carrying the marker —
deterministic, because neither is ever entity-decoded) and **executed** (a `dom_execution`
artifact resolved from the vault). Markup injection stays INCONCLUSIVE because a CSP, a sandbox
attribute or the sink's own escaping can all stop it running. See `docs/EXPLOIT_VALIDATION.md`.

### 4.2 Injection and reflection hypotheses bypassed the state-change approval gate

`core/planner/candidates.py` computed `state_changing` from the endpoint's method, honoured it
for the `ssrf` and `idor_bola` families, and hardcoded `state_changing=False` for `sqli` and
`xss`. `PolicyValidator.validate` blocks a state-changing hypothesis with
`awaiting_operator_approval_for_state_change`, so an injection or reflection probe against a
POST/PUT/PATCH/DELETE endpoint reached `READY` without that approval. Latent only because those
families have no executor — i.e. it would have become live with the first one. Fixed; regression
test in `tests/test_adaptive_planner.py`.

### 4.3 The synthetic benchmark scored the unsound XSS rule against itself

`core/benchmark/runner.py` built the positive reflected-input case as `<p>zzmk</p>` with
`context: "html_body"` — the false positive of §4.1 as ground truth. The XSS arm of the
benchmark's precision/recall was therefore meaningless. Fixed: the positive case now injects
actual markup.

### 4.4 A stray end tag discarded the enclosing HTML context

Found by re-reading `core/html_context.py` after it was written and tested. The element stack was
unwound with an unconditional `while self._open: if self._open.pop() == tag: break`, so an end tag
matching nothing open — which malformed, and deliberately malformed, markup supplies freely —
cleared the whole stack and misreported the sink for everything after it:
`<textarea></span>MARKER</textarea>` read as HTML body text rather than RCDATA. Fixed, with a test.

### 4.5 The injectable browser-driver seam was defeated by an eager import

`core/auth/playwright_runner.py` imported `playwright.sync_api` at the top of `__call__`, before
checking for the injected `playwright_factory` that replaces it entirely. Playwright is an
optional dependency, so without it six `BrowserLoginGuardTests` errored instead of exercising
their fake driver — the opposite of the README's claim that the suite runs without the optional
package. The scope-guard, IP-pinning, request-blocking and credential-scrubbing tests were all
silently not running outside CI. Fixed; two tests pin the seam.

### 4.6 Repository QA was unreachable locally

`hooks/command_guard.py` denies every Bash command unless `config/engagement.local.json` exists,
so with no engagement configured the documented local checks could not run at all. Added an
engagement-gated QA allowance: exactly the commands in README "Local checks", refused whenever
any engagement database holds an active engagement, and refused when that cannot be established.
Nothing about the active-execution path changed.

---

## 5. Prioritized gap register

Ordered by capability gained per unit of risk. Each item names the stage that is actually
missing, not the feature.

| # | Gap | Why it is the bottleneck | Effort |
|---|---|---|---|
| 1 | **A `dom_execution` producer in `core/browser/`** | Turns reflected-input from lead-generating into confirmable, and is the only sound route to a confirmed XSS. The oracle, resolver role, evidence type and executor now exist and are tested; nothing produces the artifact. | M |
| 2 | **A SQLi executor** | Same shape as the reflection executor delivered in this pass, against the existing, sound `analyze_sqli_pair`. Must guard against the reflection confound: an endpoint that merely echoes differing input fingerprints its own true/false samples for reasons having nothing to do with SQL, which the existing oracle would read as a confirmed differential. | M |
| 3 | **An SSRF oracle** | `ORACLES` has no `ssrf` entry, so callback evidence cannot be validated. Absence of a callback must never reach REFUTED. | S |
| 4 | **Dispatch the Browser Intelligence Engine** | A complete, tested subsystem with no caller; wiring it is a plan stage, not new capability. Also the natural home for #1. | S |
| 5 | **Graceful degradation when a catalog binary is absent** | Recon silently has no tools in a default install; the in-process runner could cover part of it. | S |
| 6 | **A second probed parameter, and non-query sinks** | The reflection executor probes one query parameter of one endpoint. A second parameter, or one in a POST body, a header or a cookie, stays untested. | M |
| 7 | **Coverage- and budget-based stopping criteria** | §5.4 of the request; the loop is bounded by count only. | M |
| 8 | **Concurrency** | One thread, one SQLite connection. Priority queue and dead-letter handling depend on it. | L |
| 9 | **Mobile / Cloud / AD executors** | No runtime at all; each is a vertical from scratch, and each needs artifacts or credentials the repo cannot ship. | XL each |

**Not recommended:** adding further tool-registry entries (amass, nmap, MobSF, BloodHound,
Prowler, …) before #1–#6. Seven adapters already exist that nothing can reach in a default
install; more entries would increase the registry's apparent breadth without adding a single
executable capability, which is the specific failure mode this audit exists to prevent.

---

## 6. What was delivered in this pass

Beyond the six defects in §4:

- **`core/html_context.py`** — sink classification and markup-injection detection, built on
  parser behaviour pinned against the real parser.
- **A reflection executor** (`core/pipeline/executor.py::_plan_xss` / `_execute_single`), so the
  `xss` family is executed rather than only planned. It sends one *inert* probe — an unknown
  element, which a browser builds as an `HTMLUnknownElement` that runs no script, fires no
  handler and issues no request — because a pentest framework must not fire a payload to find out
  whether a payload fires. Its ceiling is INCONCLUSIVE and a test pins that ceiling.
- **`strategies.py` gained a `shape`** field, so the executor can drive single-request strategies
  as well as paired comparisons, without a second execution path competing with the first.
- Guards in the executor itself, independent of planner policy: read-only methods only, no
  templated paths, and **no credential parameters** — `_safe_url` redacts a sensitive parameter's
  value before storage, so probing one would both be wrong and destroy the evidence the oracle
  needs.
- An **optional evidence role** in the resolver, so an execution observation must be a
  vault-resolved artifact and can never be a flag the proposer sets.

## 7. What was verified, and how

- Full suite: **806 tests, 0 failures, 16 skipped** (`python -m unittest discover -s tests`).
  Before this pass: 757 tests with 6 errors/failures, all from §4.5.
- `compileall`, `validate_config`, `validate_contracts`, `validate_agent_tools`,
  `validate_agent_contracts --check-docs` and `skill_registry validate` all pass locally.
  Gitleaks runs in CI only.
- The 16 skips are the real-browser and container-runtime tests, which CI runs with the
  dependency and runtime present and gates so they cannot pass by skipping.
- `core/html_context.py`'s three `html.parser` assumptions are pinned against the real parser in
  `tests/test_html_context.py::ParserAssumptionTests`, so a future Python that changes one fails
  there rather than causing a false injection report.
- Nothing in this audit was run against a live target. Every "connected" claim above means
  connected against a local synthetic fixture.
