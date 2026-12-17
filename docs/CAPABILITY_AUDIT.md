# Operational Capability Audit

**First written:** 2026-11-30. **Last revised:** 2026-12-02. **Method:** runtime inspection of
`core/`, `scripts/`, `hooks/`, `.claude/` and `tests/`, plus a full local run of the test suite.
Claims below were read off the implementation, not the documentation. Where a document and the
code disagreed, the code is reported.

This document is **both** a point-in-time audit and a live record. §1, §2 and §5 are kept current;
§3 and §5 mark closed items rather than deleting them; §4, §6, §7 and §10 are the history of
individual passes and are not rewritten. `tests/test_capability_audit_doc.py` fails the build if
§2.2 contradicts the registries in `core/`.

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

**Current as of 2026-12-02.** The original 2026-11-30 finding is kept verbatim at the end of this
section, because the gap it named is what the work since then set out to close, and a reader
comparing the two can see exactly how much of it was closed.

**Eight web/API vulnerability classes now run end to end** — hypothesis → deterministic policy →
tool selection → brokered request(s) → vault evidence → independent oracle → finding lifecycle →
graph: `idor_bola`, `bfla`, `sqli`, `xss`, `ssrf`, `open_redirect`, `ssti` and `path_traversal`
(`core/pipeline/strategies.py`; every one is `automated=True`, and
`tests/test_capability_audit_doc.py` fails if this document says otherwise). Six of them are
measured against a target whose answers are written down: precision 1.000, recall 1.000, zero
false positives over the declared ground-truth cells of `core/benchmark/vulnerable_lab.py` and the
four scenarios of `tests/test_pipeline_metrics.py`. `sqli` is `connected_unproven` (no lab route
has SQL) and `ssrf` is `needs_operator_config` (it needs an operator-run listener this framework
never hosts). §2.2 is the per-class detail and `docs/DISCOVERY_BENCHMARK.md` states the limits of
those numbers, which are evidence about the oracles and **not** a claim about production
effectiveness.

What has **not** changed:

1. **Analyzers with nothing feeding them, still.** The `security_header` oracle, the HTTP-framing
   and race-capture analyzers and the OAuth/OIDC artifact analyzer are implemented and tested, and
   no executor in the pipeline produces the evidence they judge. §2.2 records each as
   `implemented_disconnected` or `needs_operator_config`.
2. **A methodology with no runtime at all.** Mobile, Cloud and Active Directory still exist only as
   agent contracts and Skills. There is no mobile, cloud or directory execution code of any kind.
3. **Classes with no code.** XXE, NoSQL injection, file upload, mass assignment, rate limiting and
   the authentication/session and JWT classes have no hypothesis family, no executor and no oracle.
   They are named in the request and are `missing`.

So the gap is no longer *mostly* missing executors for the injection and redirection classes — it
is now the classes and input locations those executors do not reach. Every probe in the pipeline
travels in a **query parameter of a GET request**: a POST body, a JSON document, a header and a
cookie are all untested surfaces, and that is the largest remaining coverage gap in the
Web/API vertical.

<details><summary>The original 2026-11-30 summary, kept for comparison</summary>

> Witherhoard's **Web/API authorization vertical is real**: two vulnerability classes
> (object-level and function-level access control) run end to end — hypothesis → deterministic
> policy → tool selection → brokered paired requests → vault evidence → independent oracle →
> finding lifecycle → graph. That path is genuinely connected and tested
> (`tests/test_pipeline_e2e.py`).
>
> Almost everything else is one of two things:
>
> 1. **A sound analyzer with nothing feeding it.** The SQLi oracle, the reflected-input oracle, the
>    SSRF probe analyzer, the cache/auth/framing analyzers and the whole tool catalog are
>    implemented and tested — but no executor in the pipeline produces the evidence they judge.
> 2. **A methodology with no runtime at all.** Mobile, Cloud and Active Directory exist as agent
>    contracts and Skills. [...] There is no mobile, cloud or directory execution code of any kind.
>
> The gap between the architecture and the capability is therefore not mostly missing
> architecture. It is **missing executors**: the component that turns a validated hypothesis into
> an authorized request and captures what came back. There is exactly one
> (`core/authorization_execution.py`, reached via `core/pipeline/executor.py`), and it only does
> read-only paired comparisons.

</details>

## 2. Capability matrix

Columns are the stages the request asked for. `—` means the stage does not exist for that
capability; a named file means it does.

### 2.1 Web / API — reconnaissance and enumeration

| Capability | Agent | Tool | Adapter | Executor | Validation | Evidence | Tests | Status |
|---|---|---|---|---|---|---|---|---|
| Same-origin crawling, route/form discovery | recon, enumeration | `scripts/active_surface.py` | — (in-process) | `core/active_executor.py` | n/a (discovery) | yes, vault | `test_active_surface.py` | `connected_unproven` |
| Static JS route/sink indicators | enumeration | `active_surface.py` | — | `active_executor.py` | n/a | yes | `test_active_surface.py` | `connected_unproven` |
| Security headers / cookie flags / CORS / OPTIONS | recon, enumeration | `active_surface.py` | — | `active_executor.py` | `oracles.security_header` | yes | `test_active_surface.py`, `test_exploit_validation.py` | `operational` |
| Browser route/network/form discovery (SPA) | recon | `core/browser/` + `AssessmentPipeline.discover_browser` | `playwright_driver.py` | `ActiveHTTPExecutor` via broker request handler | n/a (discovery) | yes, broker vault refs | `test_browser_intelligence.py` | `connected_unproven` — optional `--browser` dispatch; synthetic browser tests, no production target run |
| Subdomain / DNS / port / HTTP probing | recon | `catalog.py` (subfinder, dnsx, httpx) | `adapter.py` | `core/workers/` | n/a | yes | `test_tool_adapters.py` | `needs_operator_config` — no binaries shipped |
| Crawling via Katana, content discovery via ffuf | enumeration | `catalog.py` | `adapter.py` | `core/workers/` | n/a | yes | `test_tool_adapters.py` | `needs_operator_config` |
| Technology fingerprinting | technology-profiler | httpx | `adapter.py` | `core/workers/` | — | yes | `test_tool_adapters.py` | `needs_operator_config` |
| Amass, BBOT, Findomain, naabu, nmap, masscan, hakrawler, gau, waybackurls, whatweb, wappalyzer | — | — | — | — | — | — | — | `missing` (§3 of the request) |

### 2.2 Web / API — vulnerability classes

| Class | Hypothesis | Policy | Executor | Oracle | Evidence | Tests | Status |
|---|---|---|---|---|---|---|---|
| **BOLA / IDOR** | `planner/candidates.py` | `planner/policy.py` | `executor.py::_plan_idor_bola` + `_execute_pair` → `security_testing.execute_readonly_pair` | `oracles.object_authorization` → `authorization_testing.compare_object_access` | vault, re-hashed: **four** artifacts, a request and a response per side. Each side's pair must come from one brokered execution, the two sides from different executions, each side's recorded identity must equal the one the caller names, and the two credential fingerprints must differ — so a response cannot be attributed to an identity that did not fetch it. Ownership itself is a control-plane fact | `test_pipeline_e2e.py`, `test_pipeline_metrics.py` | **`lab_verified`** — precision 1.000, recall 1.000 over the four ground-truth scenarios of `test_pipeline_metrics.py`, whose fixture switches *are* the truth |
| **BFLA** | `candidates.py` | `policy.py` | `executor.py::_plan_bfla` + `_execute_pair` → `security_testing.execute_readonly_pair` | `oracles.function_authorization` → `authorization_testing.compare_function_access` | vault: **four** artifacts, same execution and credential binding as BOLA, plus a control-plane check that the identity recorded on the privileged side holds the restricted role (`facts.identity_roles`) and the other side's does not | `test_pipeline_e2e.py`, `test_pipeline_metrics.py` | **`lab_verified`** — same four scenarios; the function-level switch is the second half of that ground truth |
| **Open redirect** | `candidates.py` — one hypothesis per redirect-named parameter, capped at `MAX_PROBED_PARAMETERS` | `policy.py` | `executor.py::_plan_parameter_probe` | `oracles.open_redirect` | vault: request + response. The probe host the `Location` is compared against is **derived** from the stored marker (`probes.open_redirect_probe_host`); the resolver refuses a caller-supplied `probe_host` | `test_probe_oracles.py`, `test_validation_evidence_chain.py`, `test_discovery_benchmark.py` | **`lab_verified`** — precision 1.000, recall 1.000 |
| **Server-side template injection** | `candidates.py` — one hypothesis per non-structural parameter (`SSTI_EXCLUDED`), capped at `MAX_PROBED_PARAMETERS` | `policy.py` | `executor.py::_plan_parameter_probe` | `oracles.ssti` | vault: request + response. The expected product, the factors and the literal expressions are **derived** from the stored marker (`probes.ssti_expectations`) and each literal is proved present in the executed request; the resolver refuses a caller-supplied `expected`, `literals`, `product` or `factors` | `test_probe_oracles.py`, `test_validation_evidence_chain.py`, `test_discovery_benchmark.py` | **`lab_verified`** — precision 1.000, recall 1.000; reflected sinks only |
| **Path traversal** | `candidates.py` — one hypothesis per path-named parameter, capped at `MAX_PROBED_PARAMETERS` | `policy.py` | `executor.py::_plan_parameter_probe` | `oracles.path_traversal` | vault: request + response. The file signature the body is judged against is **derived** from the executed payload (`probes.traversal_target_for_payload`); the resolver refuses a caller-supplied `target`, so a Windows body cannot answer a `/etc/passwd` probe | `test_probe_oracles.py`, `test_validation_evidence_chain.py`, `test_discovery_benchmark.py` | **`lab_verified`** — precision 1.000, recall 1.000; one canonical `../` form only |
| SQL injection | `candidates.py` — one hypothesis per non-sensitive parameter, capped at `MAX_PROBED_PARAMETERS` | `policy.py` | `executor.py::_plan_sqli` + `_execute_sqli` (`shape="triple"`) | `oracles.sqli` → `protocol_testing.analyze_sqli_pair`, plus a reflection-confound check in the executor | vault | `test_exploit_validation.py`, `test_pipeline_e2e.py::SqliProbeTests` | **`connected_unproven`** — one quote-delimited boolean pair, GET-only, query parameters only (up to four per endpoint). **Precision** is now measured on one declared negative: the lab engagement probed `/archive`, which contains no SQL at all, and correctly refuted it (`docs/LAB_ENGAGEMENT.md`). **Recall is still unmeasured** — no lab route is actually injectable, so no true positive exists to find |
| Reflected XSS | `candidates.py` — one hypothesis per non-sensitive parameter, capped at `MAX_PROBED_PARAMETERS` | `policy.py` | `executor.py::_plan_parameter_probe` + `_execute_single` + `_observe_execution` | `oracles.reflected_input` + `core/html_context.py` + `core/browser/execution.py` | vault (3 artifacts, association-checked) | `test_html_context.py`, `test_dom_execution.py`, `test_pipeline_e2e.py::ReflectionProbeTests`, `test_discovery_benchmark.py::BrowserDiscoveryBenchmarkTests` | **`lab_verified`** — precision 1.000, recall 1.000 over 13 declared lab cells **with a real Chromium** (`--browser`). Without an execution driver it cannot exceed INCONCLUSIVE, and its recall is then 0.000 by construction, not by measurement |
| SSRF | `candidates.py` (url-fetch-named parameter) | `policy.py` | `executor.py::_plan_ssrf` + `_execute_ssrf` (`shape="single_response"`) | `oracles.ssrf` — no REFUTED outcome at all | vault: request + response, plus an optional marker-matched `callback_log` role. The marker a callback is matched against is checked against the executed request, so one probe's callback cannot be presented as another's | `test_exploit_validation.py`, `test_pipeline_e2e.py::SsrfProbeTests`, `SsrfWithoutConfiguredCallbackTests` | **`needs_operator_config`** — requires an operator-run listener at `rules_of_engagement.ssrf_callback_url`; this framework never hosts one. Without it the class reaches INCONCLUSIVE, never REFUTED |
| Security misconfiguration | **none** — no `FAMILIES` entry and no `Strategy`, so no hypothesis is ever generated | — | **none** | `oracles.security_header` + a resolver spec, both unit-tested | — | `test_exploit_validation.py`, `test_validation_evidence_chain.py` | **`implemented_disconnected`** — `scripts/active_surface.py` records a missing header as `status="configuration_observation"`, explicitly *not* a finding, and nothing converts it into a validation request. The oracle judges evidence nothing produces |
| Session management (cookie attributes) | **none** — no `FAMILIES` entry and no `Strategy`, so no hypothesis is ever generated | — | **none** | `oracles.session_management` → `core/auth/analysis.analyze_session_cookies` + a resolver spec | vault: one response artifact. Judged from the `cookie_security_flags` the broker recorded — attribute flags only, because `set-cookie` is redacted before capture, so a cookie's name and value are never in the evidence and the oracle says nothing about which cookie carries the session | `test_auth_authz_expansion.py` | **`implemented_disconnected`** — reached only by an operator- or agent-supplied validation request. Discovery records the flags; nothing converts a missing attribute into a validation request |
| JWT structure | **none** — no `FAMILIES` entry and no `Strategy` | — | **none** | `oracles.jwt` → `core/auth/analysis.analyze_jwt` + a resolver spec | vault: one response artifact; the token is located in the recorded body. The record carries the algorithm, which claim *names* exist and the lifetime — never the token, a signature or a claim value (`comparison.token_recorded` is always false) | `test_auth_authz_expansion.py` | **`implemented_disconnected`** — structure as issued only. No signature is verified or forged, no algorithm-confusion token is re-signed and no HMAC secret is attacked, so this is never evidence that a tampered token would be accepted |
| OAuth 2.0 authorization request | **none** — no `FAMILIES` entry and no `Strategy` | — | **none** | `oracles.oauth2` → `core/auth/analysis.analyze_oauth_authorization_request` + a resolver spec | vault: one request artifact, judged from the URL the broker recorded (parameter presence only) | `test_auth_authz_expansion.py` | **`implemented_disconnected`** — a missing `state` or PKCE challenge is a CSRF surface, not a demonstrated account takeover. Driving a live authorization flow is operator-led work this framework does not do |
| OpenID Connect / authorization server metadata | **none** — no `FAMILIES` entry and no `Strategy` | — | **none** | `oracles.oidc` → `core/auth/analysis.analyze_authorization_server_metadata` + a resolver spec | vault: one response artifact holding the public discovery document. `issuer_mismatch` fires only against an expectation the caller declared, which the record states | `test_auth_authz_expansion.py` | **`implemented_disconnected`** — advertised capability only. What a server advertises and what it enforces can differ, and confirming the difference needs a live flow |
| MFA workflow weaknesses | **none** | — | **none** | **none** | — | — | **`missing`** — multi-step, credential-bearing and state-changing by nature; named as a coverage gap in `core/coverage/model.py` (`MANUAL_CLASSES`) rather than implemented partially |
| Horizontal / vertical privilege escalation, multi-tenant isolation | the existing BOLA and BFLA hypotheses, **characterised** by `core/graph/authz.py` — no separate hypothesis, because a second one would propose the same pair of requests twice | `policy.py` | the BOLA / BFLA executors | `oracles.object_authorization` / `oracles.function_authorization` | as BOLA / BFLA, plus control-plane-declared `privilege_level` and `tenant` attributes | `test_auth_authz_expansion.py`, `test_pipeline_e2e.py` | **`connected_unproven`** — the escalation direction and tenant crossing shown on a path, and the risk it carries, come from operator declarations; with none declared the path is reported as uncharacterised rather than as an escalation. No lab route measures the characterisation itself |
| DOM XSS (client-side source → sink, no server reflection) | **none** — no `FAMILIES` entry; `core/browser/` observes routes and sinks but no hypothesis is generated from them | — | **none** as a class of its own | the browser *execution* observation in `core/browser/execution.py` is what confirms **reflected** XSS; it is not a DOM-XSS oracle | vault | `test_dom_execution.py` (execution observation), `test_browser_intelligence.py` (sink indicators) | **`partial`** — the browser can observe execution and static JS sink indicators are recorded, but nothing proposes or judges a DOM-only sink |
| HTTP request smuggling / framing | — | — | — | `scripts/analyze_http_framing.py` (operator-run, passive) | operator-supplied | `test_protocol_testing.py` | `implemented_disconnected` |
| Cache deception / poisoning | — | — | `scripts/active_cache_check.py` (operator-run) | — | yes | `test_security_testing.py` | `needs_operator_config` |
| Race conditions | — | — | — | `scripts/analyze_race_capture.py` (passive) | operator-supplied | `test_protocol_testing.py` | `implemented_disconnected` |
| OAuth / OIDC / JWT analysis | — | — | — | `scripts/analyze_protocol_artifacts.py`, `core/auth/adapters/oidc.py` | operator-supplied | `test_oidc_validation.py` | `implemented_disconnected` |
| Authentication weakness | — | — | `scripts/active_authentication_check.py` (operator-run) | — | yes | `test_security_testing.py` | `needs_operator_config` |
| XXE, file upload, mass assignment, rate-limit | `missing` | — | — | **no oracle** | — | — | `missing` — named in §3.2/§3.3 of the request, no code. (SSTI and open redirect were in this row and are now implemented: see the rows above.) |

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
| Granular coverage ledger | `core/coverage/`, migration 020, `core/pipeline/runner.py` | `operational` | wired into the ordinary entrypoint and measured: 63 of 63 conclusions traced to a broker request and a verified record (`docs/LAB_ENGAGEMENT.md`). Two of four dimensions have never held a cell: the lab declares no identities and no business-logic nodes |
| Coverage gap proposals through the planner | `core/coverage/intelligence.py`, `core/planner/loop.py` | `operational` | 7 emitted, 7 selected on score through the same policy gate, 7 executed, 1 confirming a defect the hypothesis generator cannot reach |
| Artifact catalogue and integrity reporting | `core/artifacts/`, migration 018 | `operational` | 272 artifacts re-verified mid-run with zero integrity failures and none unverifiable, 284 in the report's final inventory with zero failures; `verify_manifest` and the logical-tree export have no caller in a live path |
| Reproduction packages | `core/reproduction/`, migration 019 | `partial` | `generated` → `executed` measured through the broker; `independently_validated` has never been reached |
| Regression retests and history | `core/regression/`, migration 021 | `operational` | `FIX_VERIFIED`, `REGRESSION_DETECTED` and `STILL_PRESENT` all produced by real retests against a patched and an unpatched lab; `RETEST_BLOCKED` and `RETEST_INCONCLUSIVE` only by unit tests. **No caller initiates a retest**: `RegressionTester.retest` is reached from the lab harness and from nothing in the planner, the orchestrator or any agent path, so the engine is operator-driven — it judges a retest correctly, it does not notice a fix |
| Four authentication oracles | `core/auth/analysis.py` | `implemented_disconnected` | unchanged by the lab engagement: nothing in the planner reaches them, so it could not exercise them even in principle (§2.2) |

---

## 3. Specific disconnections found

Each of these is a case where a component is correct in isolation but unreachable in practice.
Items marked **RESOLVED** were closed after this audit was written and are kept so the register
can be read against the work; the rest are open.

1. ~~**Oracles without producers.**~~ **RESOLVED for `sqli` and `reflected_input`, open for the
   rest.** `sqli` is produced by `executor.py::_plan_sqli` + `_execute_sqli` and `reflected_input`
   by `_plan_parameter_probe` + `_execute_single` + `_observe_execution`; every entry in
   `core/pipeline/strategies.py` is now `automated=True`, and
   `tests/test_capability_audit_doc.py::test_every_strategy_is_reachable_from_discovery` fails if a
   family ever becomes unreachable again. The framing, race and protocol analyzers **still** judge
   evidence no executor creates, and `security_header` is the one oracle with no strategy at all
   (asserted as the sole orphan by that same test file).
2. **The whole tool catalog is unreachable in a default install.** Seven adapters
   (subfinder/dnsx/httpx/katana/ffuf/nuclei/dalfox) with real parsers, correctly reporting
   `requires_operator_configuration`. Honest, but it means recon beyond the same-origin HTTP
   runner needs operator setup, and nothing degrades gracefully to the in-process runner.
3. ~~**The Browser Intelligence *Engine* has no caller.**~~ **RESOLVED for bounded SPA discovery.** `AssessmentPipeline.discover_browser` and `scripts/run_assessment.py --browser` dispatch the engine as a scoped recon task. The integrated Playwright driver routes each GET/OPTIONS through the existing `ActiveHTTPExecutor` broker, ignores page-controlled request headers/bodies, blocks mutating methods and WebSockets, enforces an exact-origin and request budget, and carries vault evidence references into the handoff. Normalized routes, network endpoints, query parameter names and observed form fields are projected into the attack graph. Header-based identities can be selected only when listed in the engagement's operator-approved identity allowlist; comparisons remain reachability leads, not findings. Cookie/session-backed browser auth and active workflow clicks remain open.
4. ~~**No SSRF oracle.**~~ **RESOLVED.** `ORACLES["ssrf"]` exists, `_plan_ssrf` + `_execute_ssrf`
   produce its evidence, and the marker a callback event is matched against is proved present in
   the executed request, so one probe's callback cannot be presented as another's
   (`tests/test_validation_evidence_chain.py`). The class still has **no REFUTED outcome at all**:
   a missing listener reaches INCONCLUSIVE, which is deliberate and recorded in §2.2.
5. ~~**Nothing initiates a retest.**~~ **RESOLVED.** Found by the lab engagement
   (`docs/LAB_ENGAGEMENT.md`), which had to drive the retests itself: `RegressionTester.retest`
   was correct and measured against a real patched and unpatched target, but no planner stage,
   orchestrator stage or agent path called it, and `PipelineExecutor.retest_probe` had only the
   harness and its tests for callers. So the engine judged a retest correctly and did not notice
   a fix. `core/regression/stage.py` is the missing caller and nothing more -- it selects
   findings, the ordinary brokered probe path collects the evidence, `RegressionTester`'s
   preconditions decide whether the retest may run, and the independent validator judges it.
   `AssessmentPipeline.run` calls it after the planning loop (`retest=True` by default), so a
   `resolved` finding whose fix was never checked is retested without an operator asking;
   `retest_findings(finding_ids=...)` covers the rest. Three properties are pinned by test:
   it **terminates** (a `FIX_VERIFIED` retest leaves a finding `resolved`, so "retest everything
   retestable" would re-probe forever -- the due rule reads the append-only history instead), it
   **never invents an outcome** (a probe that cannot be planned is a recorded skip, never a
   silent `FIX_VERIFIED`), and the retest's validator is **not** the finding's proposer. The lab
   measurement now drives this stage rather than its own loop, so what claim 4 measures is the
   caller. Fixed while wiring it: the stage builds a `ReproductionGenerator`, because
   `RegressionTester` accepts `generator=None` and then reports every package as `absent`, which
   would leave `reproduction_package_no_longer_verifies` unable to fire -- a precondition present
   in the history and absent in fact (`tests/test_retest_stage.py::PreconditionReachabilityTests`).
   Still open underneath it: only the `single`-request shapes can be retested automatically, so a
   BOLA, BFLA, SQLi or SSRF finding is selected, reaches the executor and is skipped with its
   reason -- visible as a gap, not retested.
6. **The coverage ledger had no caller** — **RESOLVED** by the same engagement.
   `AdaptivePlanner` had accepted a `coverage_ledger` since the subsystem landed and
   `AssessmentPipeline` never passed one, so the entire ledger, its invariants and its gap
   proposer were reachable from unit tests alone and **no engagement had ever written a cell**.
   `core/pipeline/runner.py` now builds one by default.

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
missing, not the feature. **Rows marked DONE were closed after this register was written**; they
are kept with their original wording so the register can be audited rather than trusted.

| # | Gap | Why it is the bottleneck | Effort | State |
|---|---|---|---|---|
| 1 | **A SQLi executor** | Same shape as the reflection executor, against the existing, sound `analyze_sqli_pair`. Must guard against the reflection confound: an endpoint that merely echoes differing input fingerprints its own true/false samples for reasons having nothing to do with SQL, which the existing oracle would read as a confirmed differential. | M | **DONE** — `_plan_sqli` + `_execute_sqli`, `shape="triple"`, with the reflection-confound check in the executor |
| 2 | **An SSRF oracle** | `ORACLES` has no `ssrf` entry, so callback evidence cannot be validated. Absence of a callback must never reach REFUTED. | S | **DONE** — `oracles.ssrf`, no REFUTED outcome, callback marker bound to the executed request |
| 3 | ~~**Dispatch the Browser Intelligence *discovery* engine**~~ | `core/browser/runner.py` needed a scoped pipeline caller and broker transport. | S | **DONE** — `AssessmentPipeline.discover_browser`, `--browser`, broker-only HTTP transport, exact-origin and read-only guards; synthetic E2E coverage added |
| 4 | **Graceful degradation when a catalog binary is absent** | Recon silently has no tools in a default install; the in-process runner could cover part of it. | S | open |
| 5 | **A second probed parameter, and non-query sinks** | The reflection executor probes one non-sensitive query parameter of one read-only endpoint. A second parameter, or one in a POST body, a header or a cookie, stays untested; so does stored XSS. | M | **PARTLY DONE** — the planner now proposes one hypothesis per parameter, capped at `MAX_PROBED_PARAMETERS` (4), and `/report` in the lab measures a true positive in a second-ranked parameter that was previously unreachable. POST bodies, JSON documents, headers, cookies and stored XSS are still untested: see #9. **The cap's cost is now measured, not argued:** the lab engagement added `/archive`, whose six parameters put the one that actually reaches the sink at rank 12 of the hint list, so the generator produced no candidate for it and only a *coverage gap proposal* reached the defect — which it did, as a validated finding (`docs/LAB_ENGAGEMENT.md`). Raising the cap is not the fix; the proposal path is, and it works |
| 6 | **Coverage- and budget-based stopping criteria** | §5.4 of the original request; the loop is bounded by cycle/task count only. | M | open |
| 7 | **Concurrency** | One thread, one SQLite connection. Priority queue and dead-letter handling depend on it. | L | open |
| 8 | **Mobile / Cloud / AD executors** | No runtime at all; each is a vertical from scratch, and each needs artifacts or credentials the repo cannot ship. | XL each | open |

Added after the classes above were connected, and now the top of the list:

| # | Gap | Why it is the bottleneck | Effort | State |
|---|---|---|---|---|
| 9 | **Non-query input locations** | Every active vulnerability probe still travels in a query parameter of a GET request. A POST body, a JSON document, a header and a cookie are distinct transports that the broker, probe builders and `_sent` evidence check must support before those classes can be tested. | M | **PARTLY DONE** — OpenAPI JSON/form request-body field names are now discovered from bounded local schemas (external `$ref`s ignored, sensitive names omitted, values never retained) and projected into location-aware graph parameters (`query`, `body`, `header`, `cookie`, `form`, `path`). No body/header/cookie probe is executed yet. |
| 10 | **Technique breadth inside the connected classes** | One quote-delimited boolean pair for SQLi (no error-based, time-based, UNION or numeric-context variant); one canonical `../` form for traversal (no encoding or filter-bypass variant); three template syntaxes and no blind oracle for SSTI. A target that needs a variant is REFUTED, and that is a recall limit the lab cannot show because its routes accept the canonical form. | M each | open |
| 11 | **XXE, NoSQL injection, file upload, mass assignment, authentication/session, OAuth/OIDC and JWT** | Named in the request; no hypothesis family, no executor, no oracle. Each needs the full path — probe, broker transport, evidence spec, deterministic oracle, lab route and ground truth — and adding any of them as a prompt or a placeholder would be exactly the failure mode this audit exists to prevent. | M–L each | open |
| 12 | **A container-based benchmark against a real application** | Juice Shop, DVWA, crAPI and WebGoat all need a container runtime, which the environment this work was done in does not have. (Partly unblocked in CI: `tests/test_tool_runner_container.py` shows the pattern — an `--internal` network and a target container the test provisions — so the remaining work is a real application image and its ground truth, not the harness.) The purpose-built lab measures the oracles; it cannot estimate behaviour against framework routing, WAFs, authentication flows or multi-step state. This is the single largest gap in the benchmark. | M | open — blocked on a container runtime |
| 13 | ~~**The two authorization oracles' identity labels are not bound to the evidence**~~ | **DONE.** Found by the resolver sweep and closed straight after it. The broker now records, in the vaulted request artifact, which identity the SHA-256-pinned manifest declared (`identity_label`) and a fingerprint of the credential *references* it used — names only, no secret value is read. Both authorization specs require the **request** artifact beside each response, and the resolver refuses a comparison unless each side's request and response come from one brokered execution, the two sides are different executions, the recorded identity equals the one the caller names, and the two sides' credential fingerprints differ. For function level it additionally asks the control plane which roles each recorded identity holds: the privileged side must hold the restricted role and the other side must not. Ten adversarial tests drive the manipulations that used to work, and removing any one check makes exactly one of them fail. | M | **closed** |

| # | Gap | Why it was the bottleneck | Effort | State |
|---|---|---|---|---|
| 16 | ~~**`CapabilityRunner` leaked a worker per run**~~ | **DONE.** Found by the test written for #15's probe cache, which ran the same capability three times and watched the third fail. `run` provisioned a worker per tool and never tore it down, so after `max_active_workers_per_engagement` (2) every further run was refused for good with "Per-engagement active worker limit reached": the tool path worked twice per engagement and then stopped, which no test noticed because none ran a third time. Tearing the worker down deletes its workdir, and the tool's output lived there -- so the two halves are one fix. The output is captured into the `EvidenceVault` (hashed, owned by the engagement, outliving the worker) and the run reports an evidence id and digest instead of a path inside a directory about to be removed; teardown then happens in a `finally`, including on the refusal paths. A failed capture is reported rather than swallowed, because evidence that quietly did not persist is worse than evidence that says it did not. | S | **closed** |
| 15 | ~~**A tool's availability is measured on the host and its execution happens in the image**~~ | **DONE.** Found while closing #14's coverage gap, and latent before it: nothing ran in a container, so nothing depended on the answer. `ToolRegistry.availability_report` asks `shutil.which(definition.binary)` on the orchestrator host, and `select_tools` rejects anything it cannot find — but a tool declaring `egress_allowlist` runs inside the operator-provisioned worker image, whose only host path is a read-only `/evidence` bind mount. So an operator who builds the image correctly and does not install the scanners on the orchestrator gets `requires_operator_configuration` for tools that would have worked (a false negative about the framework's own capability), and one who does the reverse gets a selected tool that fails at exec with a docker error. Neither is a safety hole — a tool that cannot start cannot leave scope — and both misinform. **Fixed as described:** presence is now a property of the *execution environment*. `core/tools/environments.py` holds `HostEnvironment` and `ContainerImageEnvironment`; the second answers by running `which <binary>` in a container on the image with `network="none"`, cached per binary for the runner's lifetime and deliberately not persisted, so an operator who rebuilds the image is not told yesterday's answer. `availability_report` and `select_tools` take an environment (defaulting to the host alone, which leaves every existing caller unchanged) and `CapabilityRunner` supplies one per tool by the same stricter-of-two network rule the isolation gate uses. A presence answer now has **three** values: `indeterminate` -- no container backend, no image under `--pull never`, no `which` inside it -- is reported as such in both the report and the rejection, because "your image lacks httpx" and "I could not look" ask different things of an operator. A subprocess backend is refused the role of answering for an image, since that would be the host's answer wearing an image label. Verified against a real busybox image in the `container-isolation` job, not only through a fake docker. | S | **closed** |
| 14 | ~~**The tool catalog had no caller**~~ | **DONE.** Raised by an external review of the project, which found the rich catalog "majoritariamente declarativo" and was right: `CATALOG`, `BrokeredCommandAdapter`, the seven parsers, `ProfilePolicy`, `ToolSelector` and `WorkerManager` were all real and all tested, and **nothing invoked them**. The registry was honest and inert. `core/tools/runner.py::CapabilityRunner` is the caller and `scripts/run_tool_capability.py` the guarded entrypoint (argv pinned by `hooks/command_guard.py`, like its two siblings). Because a catalogued tool is a subprocess that never passes through the HTTP broker, the runner enforces scope and `EgressPolicy` on the target itself and requires container isolation for anything touching the network — an operator attestation (`tool_egress_controls_attested`) that is necessary and never sufficient. Tool output stays DETECTED/CANDIDATE, never a finding. See `TOOL_CATALOG.md` §Invocation path. **Second pass:** the first pass asserted the gate stack only in its *refusing* direction — the `container-isolation` job ran `test_container_integration` and `test_worker_hardening`, neither of which knows the runner exists, so "a tool ran inside a container" was asserted on no machine. `tests/test_tool_runner_container.py` now runs one against a real runtime on a `docker network create --internal` network with a contained HTTP target it provisions itself, and `ContainerizedRunTests` proves the same path through a fake docker everywhere else. That pass also found a fail-open: `_isolation_gate` read `ToolDefinition.network` while `WorkerManager` hands the backend `ToolSpec.network`, so a definition saying `none` over a spec saying `egress_allowlist` skipped the attestation *and* the container requirement and ran on `SubprocessWorkerBackend`, which ignores the network argument — unbounded host network access from a mismatched registration. The gate now takes the stricter of the two. | M | **closed** |

| # | Gap | Why it is the bottleneck | Effort | State |
|---|---|---|---|---|
| 17 | **The gap-reporting paths no engagement has taken** | The coverage ledger's value is its gap reports, and one real engagement exercised only the INCONCLUSIVE one. `untested_attack_surface` was empty (the whole registered surface was probed), `blocked` was empty (no test was refused by policy) and `needs_operator` was 0 — so the three reports an operator would most want to trust rendered nothing. The `identity` and `business_logic` dimensions have never held a cell at all, because the lab declares neither identities nor business-logic nodes. Closing this is a lab with declared identities, a tenant boundary and a state-changing route that policy refuses, not new code: `core.benchmark.lab_engagement.not_exercised` already names each one with every run. | S–M | open |
| 18 | **`independently_validated` reproduction packages, and two retest outcomes** | A package has reached `executed` and no further, so the third reproduction state is code with no measurement behind it; `RETEST_BLOCKED` and `RETEST_INCONCLUSIVE` are likewise unit-tested only. Each needs a scenario the current lab cannot produce: an independent corroborator for the package, and a target that goes out of scope or answers ambiguously mid-retest. | S | open |

**Not recommended:** adding further tool-registry entries (amass, nmap, MobSF, BloodHound,
Prowler, …) before #3–#4 and #9–#11. Seven adapters exist and, as of #14, can now be reached
— but only on a host with a container runtime and an attested egress ruleset, so in a default
install they still run nothing; more entries would increase the registry's apparent breadth
without adding a single executable capability, which is the specific failure mode this audit
exists to prevent.
The same objection applies to adding a ninth vulnerability class before #9: a new class reaches
one more kind of bug in the one input location already covered, while #9 reaches every bug the
eight existing classes already detect in four input locations they cannot currently see.

---

## 6. What was delivered in this pass

Beyond the six defects in §4:

- **`core/html_context.py`** — sink classification and markup-injection detection, built on
  parser behaviour pinned against the real parser.
- **A reflection executor** (`core/pipeline/executor.py::_plan_xss`, since generalised and
  renamed `_plan_parameter_probe`, / `_execute_single`), so the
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

## 7. Second pass: the DOM execution producer, and a review of the git guard

### 7.1 `core/browser/execution.py` — reflected XSS can now be confirmed

Gap #1 of the register above is closed. The producer, the pipeline escalation, the association
rules and their limits are documented in `docs/EXPLOIT_VALIDATION.md`. The properties that matter
for this audit:

| Property | How it is enforced | Test |
|---|---|---|
| Execution, not reflection | a host-bound beacon installed before navigation; only running script can call it | `test_dom_execution.py::LabExecutionTests` (real Chromium) |
| One probe cannot confirm another | the marker the *page* passed is recorded, then compared | `test_a_beacon_call_carrying_another_probes_marker_does_not_confirm` |
| Evidence belongs to its own test | request/response/execution describe one navigation; the resolver refuses a mismatched set | `EvidenceAssociationTests` |
| Not fired speculatively | escalation requires established markup injection | `test_execution_is_only_attempted_once_markup_injection_is_established` |
| Scope held | checked before the browser starts and again after navigation | `test_an_out_of_scope_target_is_refused_before_any_browser_starts`, `test_navigation_that_leaves_scope_cannot_contribute_evidence` |
| Timeouts/crashes stay inconclusive | `ExecutionObservation.conclusive` gates evidence capture | `test_a_browser_that_cannot_settle_the_question_leaves_the_lead_intact` |
| No parallel evidence system | reuses the vault, the `dom_execution` type and the oracle's existing optional role | — |

**One bug this surfaced in the code written in the first pass.** `_execute_single` passed stage
one's *inert-probe* validation request to `_confirm`, so the independent validator re-judged the
wrong evidence and a confirmed execution produced a `hypothesis` that never became a validated
finding. Caught by `test_an_observed_execution_confirms_and_creates_a_validated_finding`; the
escalation now replaces the request along with the record.

### 7.2 Independent review of the git allowance in `1c0a9aa`

Re-read adversarially rather than re-stated. Three weaknesses found in my own guard change, all
fixed in this pass:

1. **`git checkout <name>` could discard uncommitted work.** When no branch of that name exists,
   git falls back to restoring a *path*, so `git checkout core/store.py` would silently revert it.
   The hook cannot tell a branch from a path without resolving refs. Plain `checkout` is now
   removed; only `checkout -b` remains.
2. **A symlinked commit-message file was not checked.** `safe_local_text` confined the path to
   `.local/` but, unlike every other `.local` consumer in the hook, did not check for a link — and
   that file's *contents* become a commit message that is then pushed. It now makes the same
   `_is_link_like` check.
3. **`--exec-path` and `-n` were not in the forbidden-flag list.** `--exec-path` relocates where
   git finds its subcommands; `-n` is the short form of `--no-verify`. The exact command shapes
   were already the real control and blocked both structurally, but the defence-in-depth list now
   names them.

Verified properties: the allowance is gated on no active engagement across every known engagement
database; it fails closed when that cannot be established (an unreadable or schemaless database
denies); shell metacharacters are still rejected before recognition; and nothing in the active
execution path changed. Negative tests enumerate 35 prohibited operations.

**A limitation to state plainly:** the guard refuses `--no-verify`, but this container has no
installed git hook (`.git/hooks/` holds only `*.sample`), so there is no local gitleaks gate for
that ban to protect. Secret scanning is CI's `gitleaks` job only. The ban is correct for
environments where `pre-commit install` has been run; it is not a local control here.

## 8. Agents, execution engine and autonomy — verified against the code

### 8.1 Agents: specialised, not redundant

All 12 contracts in `config/agent-contracts.json` are reachable from a plan template under
`templates/examples/`, so there is no scaffolding agent. Each contract carries an explicit
`distinct_from` map, and `scripts/validate_agent_contracts.py --check-docs` checks the contracts
against the implementation and the generated documentation (it passes).

| Agent | Role | Reachable from | Note |
|---|---|---|---|
| `pentest-orchestrator` | coordinator | `core/llm_orchestrator.py` | plans; Python dispatches |
| `scope-analyst` | analysis | every non-Model-1 template | fail-closed scope review |
| `recon-agent` | executor | web/api/hybrid templates | `active_surface.py` only |
| `technology-profiler` | analysis | hybrid/mobile/cloud/AD | overlaps recon on fingerprinting |
| `enumeration-agent` | executor | every template | `active_surface.py` only |
| `vulnerability-agent` | analysis | every template | proposes; never validates |
| `active-testing-agent` | executor | enumeration-first (active) | the pipeline's own agent id |
| `exploitation-agent` | executor | **Model-1 baseline only** | see below |
| `validation-agent` | validator | every template | proposer ≠ validator enforced in `core/store.py` |
| `impact-analyst` | analysis | api/hybrid/enumeration-first | validated findings only |
| `duplicate-checker` | analysis | api/hybrid/enumeration-first | no mutation |
| `reporting-agent` | analysis | every template | confirmed-only gate |

**The one genuine near-redundancy:** `exploitation-agent` and `active-testing-agent` are both
broker executors, and the contracts distinguish them by whether they reason about *which*
candidate to reproduce. In the current Enumeration-First architecture only `active-testing-agent`
is used; `exploitation-agent` appears solely in `plan.model1.passive.example.json`, the baseline
kept for architecture comparison. That is defensible — the baseline must not change — but it means
one of the two executor contracts is exercised only by a benchmark. Consolidating them would
alter the Model-1 baseline, so this audit **recommends leaving it** and recording the overlap
rather than refactoring it.

### 8.2 Execution engine

| Requirement (§4 of the request) | Status | Evidence |
|---|---|---|
| Process-tree termination | `operational` | `core/workers/backends.py`: POSIX session + `killpg` on the group leader; Windows Job Object |
| Resource limits | `operational` | `RLIMIT_CPU`/`AS`/`NPROC`/`FSIZE`; cgroup limits in the container backend |
| Output limits, timeouts | `operational` | `core/workers/resources.py`, `max_output_bytes` |
| Cancellation | `operational` | `WorkerManager.cancel`, `ResourceBudget.cancel` |
| Execution provenance | `operational` | `core/execution_ledger.py`; evidence rows carry `execution_id` |
| Recovery after interruption | `operational` | `reconcile_stale`, `reconcile_interrupted` |
| Idempotency / duplicate prevention | `partial` | leases and a compare-and-swap state machine prevent concurrent re-entry; there is no content-hash dedup of *equivalent* executions |
| Artifact management | `operational` | per-engagement, per-task worker directories |
| **Asynchronous execution** | `missing` | one manager, one SQLite connection, one thread |
| **Retry policies** | **deliberately absent** | see below |

**Retries are a requirement this audit declines to implement.** §4 asks for retry policies, but
`CLAUDE.md` says: *"Never retry an active task automatically after an error or interruption:
inspect persisted broker logs and evidence first because a request may already have consumed
budget."* The ledger implements exactly that — it reconciles and reports, and never re-sends. An
automatic retry policy for active requests would contradict the project's own safety contract, so
the gap is reported rather than closed. Retries for *read-only, idempotent* tool runs would be a
separate, narrower feature.

### 8.3 Autonomous exploration loop

The loop in §5.1 of the request is connected end to end and a discovery really does generate new
executable work. Traced in `tests/test_pipeline_e2e.py::TenStepAcceptanceTests`:

discovery (`active_surface.py` through the broker) → graph projection at `observed` trust →
hypotheses from graph facts → transparent scoring → deterministic policy gate → capability-based
tool selection → brokered execution → vault evidence → independent oracle → finding lifecycle →
graph/coverage update → next cycle.

Concretely, in `ReflectionProbeTests` a crawled form parameter becomes an `xss` hypothesis,
becomes a brokered probe, and — when markup injection is established — becomes a browser execution
probe and then a validated finding. Nothing in that chain is invented by a model: the planner
reads graph facts, and `core/planner/policy.py` can only refuse.

**Stopping criteria are `partial`.** The loop terminates deterministically on
`no_ready_candidates` and on cycle/task budgets (`PlannerBudget`), and an INCONCLUSIVE result is
not retried without new facts (verified). Coverage-based and wall-clock/cost-based criteria from
§5.4 are not implemented. There is no priority queue or dead-letter handling; selection is by
score each cycle.

### 8.4 A process finding about verification itself

The report for `1c0a9aa` called the suite verified on the strength of a local run. CI was red at
the time, for a test of mine that asserted platform-dependent parser behaviour — and the local
environment could not have caught it. The second pass then found that the eight tests which are
the entire point of the DOM execution producer had never run against a browser at all, because
the fixture's scope omitted `allowed_http_ports`.

Both were only visible by reading the CI logs. The operational lesson, recorded here because it
generalises: **in this container a green local suite is not evidence about Windows, about other
Python versions, or about anything needing a browser or a container runtime.** For those, CI is
the authority, and a claim of verification has to name which environment produced it.

## 9. What was verified, and how

**2026-12-03, the remediation pass (`integration/discovery-classes-benchmark`).** Newest first;
the entries below it are the record of earlier passes and are not rewritten.

- Full suite: **1020 tests, 0 failures, 16 skipped** (`python -m unittest discover -s tests`) with
  `WITHERHOARD_REQUIRE_BROWSER=1`, so the real-Chromium tests **raised rather than skipped** if a
  browser were missing. The 16 skips are the container-runtime tests (14) and two
  browser-authentication tests.
- `compileall`, `validate_config`, `validate_contracts`, `validate_agent_tools`,
  `validate_agent_contracts --check-docs` and `skill_registry validate` all pass locally.
  Gitleaks runs in CI only.
- Synthetic regression benchmark (`scripts/run_regression_benchmark.py`): macro precision 1.000,
  macro recall 1.000, all five scenarios reproducible — the authorization vertical still scores
  the same after its evidence contract was tightened.
- Discovery benchmark, real headless Chromium, `--fail-on-false-positive` exit 0: precision 1.000,
  recall 1.000, F1 1.000, **6 TP / 0 FP / 0 FN / 25 TN / 2 INCONCLUSIVE** over 52 declared cells,
  route coverage 13/13, 77 requests, ~18 s. Without a browser: 4 TP / 0 FP / 2 FN, `xss` recall
  0.000 *by construction* — the report says so in its own output.
- **Container tests could not be executed locally.** Neither `docker` nor `podman` is installed on
  this machine, so the 14 gated tests in `tests/test_container_integration.py` did not run here.
  CI's `container-isolation` job sets `WITHERHOARD_CONTAINER_TESTS=1` and is the only environment
  that has verified them.
- **No container-based application benchmark was run.** Juice Shop, DVWA, crAPI and WebGoat all
  need a container runtime; none was available, and nothing is claimed about them.
- Nothing in this pass was run against a live target.

---

- Full suite: **839 tests, 0 failures, 24 skipped** (`python -m unittest discover -s tests`).
  Before any of this work: 757 tests with 6 errors/failures, all from §4.5.
- `compileall`, `validate_config`, `validate_contracts`, `validate_agent_tools`,
  `validate_agent_contracts --check-docs` and `skill_registry validate` all pass locally.
  Gitleaks runs in CI only.
- **Local, at `30bd670`: 835 tests, 0 failures, 17 skipped.** 16 skips are the pre-existing
  container-runtime and browser-authentication tests; the 17th is the class-level skip of
  `test_dom_execution.py::LabExecutionTests`, which suppresses its 8 real-Chromium tests. Python
  Playwright is not installed in this container and `pip` is not in the command guard's allowlist,
  so **no local run is evidence about the browser path**.
- **CI, at `30bd670` (run 1097): the `test` job is green.** It installs Chromium and sets
  `WITHERHOARD_REQUIRE_BROWSER=1`, and `require_browser_or_skip` *raises* rather than skips under
  that gate — so the step's `success` conclusion means the eight lab tests ran against a real
  browser and passed. Gitleaks also reports no leaks. This is the only environment that has
  verified the DOM execution producer; the two preceding runs are in §8.4.
- **Both earlier runs were red, and the audit says so.** Run 1095 (`1c0a9aa`) failed on
  windows-2022/3.11; run 1096 (`9da5fb3`) failed the `test` job and two ubuntu compatibility jobs.
  The causes and fixes are §8.4 and the `30bd670` commit message.
- Nothing in this audit was run against a live target. Every "connected" claim above means
  connected against a local synthetic fixture or the local lab in `test_dom_execution.py`.
- The 16 skips are the real-browser and container-runtime tests, which CI runs with the
  dependency and runtime present and gates so they cannot pass by skipping.
- `core/html_context.py`'s three `html.parser` assumptions are pinned against the real parser in
  `tests/test_html_context.py::ParserAssumptionTests`, so a future Python that changes one fails
  there rather than causing a false injection report.
- Nothing in this audit was run against a live target. Every "connected" claim above means
  connected against a local synthetic fixture.

## 10. Independent review before merge

Performed from a separate checkout, reading the diff against `main` and every file named in §4–§7
rather than this document's own claims. Where this audit's reported numbers could be checked
independently, they checked out: CI run for `30bd670`/`4b6fa1a` (`test` job) genuinely ran and
passed all 8 `LabExecutionTests` against a real browser, confirmed by reading that job's own log
rather than trusting the conclusion; the same 8 tests were then run again, successfully, against a
real local Chromium in a second, independent environment. The three-fact echo/injection/execution
model, the resolver's association checks, and the state-changing-gate fix in `candidates.py` were
each re-derived from the code and agreed with what this document claims.

**One gap this audit's own adversarial re-read of the git guard (§7.2) did not catch:** `git_args`
recognised `push -u origin <branch>` and `checkout -b <branch>` for *any* name matching the branch
pattern, including `main`. Nothing here checks which branch is currently out, and `add`/`commit`
stay local until pushed, so an agent starting from the ambient `main` checkout could `add -A`,
`commit -F`, then `push -u origin main` as a clean fast-forward — landing a change directly on
`main` without a human ever reviewing it as a PR, which is the entire point of gating publishing
in the first place. No test exercised this exact shape (the closest, `push --force -u origin
main`, is caught only by the unrelated `--force` check). Fixed by refusing `main`/`master` by name,
case-insensitively, for both `push` and `checkout -b`, regardless of engagement state; a feature
branch is unaffected. Regression test:
`test_push_or_branch_creation_cannot_target_main_or_master`.

Full suite after the fix: 846 tests, 0 failures, 0 errors, 16 skipped (unchanged), 0 warnings
(`ResourceWarning` as error). All five validators and `compileall` pass. A secret-pattern scan and
a 3.12+-syntax scan found nothing new.

## Integrated reconnaissance pipeline (2026-12-16)

| Capability | State | Evidence / limitation |
|---|---|---|
| Passive subdomain discovery | adapter_implemented | Subfinder, Assetfinder and passive-only Amass registered with parsers and worker contracts; binaries not bundled. |
| Historical URL intelligence | adapter_implemented | Waymore, gau and Waybackurls preserve historical-only state; no historical URL is treated as live. |
| HTTP probing and route crawling | adapter_implemented | httpx, Hakrawler and Katana have bounded args and scope checks; external traffic requires isolated worker, egress and request-budget attestations. |
| URL normalization | adapter_implemented | URO is local-only and consumes bounded stdin; explicit in-process fallback is reported if unavailable. |
| Graph and Shared Intelligence Bus | implemented, not lab_verified | Host/service/endpoint/parameter/tool relationships and provenance are projected; historical and scope-excluded states remain distinct. |
| Adaptive planner handoff | implemented, not lab_verified | Only currently observed endpoints are projected as planner-ready endpoints; hypotheses remain leads, not findings. |
| Version detection | implemented, not lab_verified | Fixed no-network version probes execute inside the worker image; tools without a reliable version flag report unreported/unsupported. |
| End-to-end lab validation | not_run | No provisioned third-party tool image or controlled HTTP lab was executed in this implementation session. |
| Per-request budget for external CLI tools | operator-attested | Third-party requests are not individually charged to the HTTP broker BudgetLedger; the dedicated egress network must enforce the per-engagement quota. Execution fails closed without the attestation. |

Implementation entrypoint: `scripts/run_assessment.py --recon-domain`. Detailed design and known limitations: [RECONNAISSANCE_PIPELINE.md](RECONNAISSANCE_PIPELINE.md). Do not promote these capabilities to `lab_verified` or `production_ready` until CI and a controlled local target run pass.
