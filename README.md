# Witherhoard

**An execution-oriented, multi-agent framework for conducting authorized penetration tests.**

This project exists to plan, execute, validate, and report real security assessments across **Web applications, APIs, Mobile, Cloud, and Active Directory**. It is a pentesting framework—not a generic chatbot, documentation generator, or collection of agent prompts.

The intended operator workflow is straightforward: provide an engagement and its written rules, verify the exact scope, run reconnaissance and enumeration, investigate vulnerabilities, validate findings with reproducible evidence, and produce a professional report. The framework coordinates specialized agents and deterministic tooling to carry that workflow through.

> **Project maturity: early pre-alpha.** The repository implements workflow persistence, specialist dispatch, Skill selection, validated handoffs, evidence integrity checks, and a scope-enforcing HTTP broker. The initial Web/API vertical performs bounded same-origin reconnaissance/crawling, endpoint and form discovery, static JavaScript analysis, low-impact security checks, and brokered exploitation/independent validation using separately pinned read-only requests. An integrated external reconnaissance pipeline now registers passive subdomain and historical URL tools, bounded httpx probing, same-host crawlers, URO normalization, graph projection and shared-intelligence publication; it is implemented but still awaits controlled-lab and CI validation. Deeper SQLi/SSRF/authz/OAuth/JWT testing, browser-driven application workflows beyond the existing brokered discovery, and Mobile/Cloud/Active Directory execution remain unfinished. The project purpose is real authorized pentesting; this status statement describes what the current code can and cannot execute today.

## Autonomous platform roadmap

The staged delivery plan, architecture invariants, acceptance gates and capability-status vocabulary are maintained in [docs/AUTONOMOUS_PLATFORM_ROADMAP.md](docs/AUTONOMOUS_PLATFORM_ROADMAP.md). This roadmap preserves Model 1 as a separate baseline and distinguishes documented methodology, implemented code, lab-verified behavior and production readiness.

## Product objective

The framework must turn an authorized engagement into an evidence-backed pentest workflow:

1. **Understand authorization:** ingest the program brief, identify explicit in-scope assets, exclusions, allowed test classes, limits, and test windows.
2. **Discover the attack surface:** perform scoped reconnaissance, service and technology identification, crawling, endpoint and parameter discovery, and API/mobile surface mapping.
3. **Find vulnerabilities:** use specialist methodology and appropriate testing tools to investigate concrete security hypotheses.
4. **Validate safely:** reproduce candidate issues with minimal proof, preserve authentic evidence, and require independent validation.
5. **Report professionally:** produce actionable findings with affected assets, prerequisites, reproduction steps, impact, severity, evidence, and remediation.

The orchestrator is responsible for coordinating actual assessment work—not merely generating a plan. A stage is complete only when its defined work has run and its output is validated. A proposed test, unexecuted request, or LLM hypothesis is not a finding.

## Current execution boundary

The framework is under active development toward that objective. The initial Web/API vertical now includes bounded same-origin reconnaissance and crawling, endpoint/form discovery, static JavaScript route/sink analysis, automated low-impact configuration checks, brokered reproduction and independent validation. This is not yet a full autonomous scanner: deeper SQLi/SSRF/authz/OAuth/browser-based testing and Mobile/Cloud/Active Directory execution remain unfinished. Capabilities must be proven against controlled local targets rather than claimed from documentation alone.

All live testing remains restricted to assets explicitly authorized by the relevant engagement. Safety gates are part of the pentesting engine: they must constrain execution without turning the product into a documentation-only workflow.

See [the project charter](docs/PROJECT_CHARTER.md) for the product definition, assessment lifecycle, and capability-status principles.

## Enumeration-First Multi-Agent Pipeline

The nine-stage scope → recon → enumeration → vulnerability → active testing → independent validation → impact → deduplication → reporting workflow is documented in [docs/ENUMERATION_FIRST_PIPELINE.md](docs/ENUMERATION_FIRST_PIPELINE.md). Every task must declare a domain and compatible Skill tags; the dispatcher fails closed if no methodology is selected. A synthetic end-to-end DAG test exercises handoffs and evidence without contacting external targets.

## Browser Intelligence Engine

Controlled, scope-bounded browser interaction that turns a modern application's observable behavior into a normalized, deduplicated attack surface — routes, network endpoints, forms and coverage — documented in [docs/BROWSER_INTELLIGENCE.md](docs/BROWSER_INTELLIGENCE.md). It reuses the HTTP broker's scope allowlist, treats page content as untrusted, never stores secret values, pauses on human-verification challenges, and discovers without submitting forms. Browser I/O sits behind an injectable driver; the optional Playwright driver can be dispatched with `scripts/run_assessment.py --browser`, where every HTTP request is routed through the scope-enforcing broker, mutating methods and WebSockets are blocked, and evidence references are attached to the discovery task. Synthetic local SPA tests cover the brokered transport; cookie/session-backed browser authentication and active click-through workflows remain unfinished.

## Attack / Knowledge Graph

A structured, engagement-scoped representation of security-relevant entities and relationships (identities, roles, endpoints, objects, trust boundaries) persisted as typed nodes/edges over the existing SQLite store — no graph database — documented in [docs/ATTACK_GRAPH.md](docs/ATTACK_GRAPH.md). Every node/edge carries trust-tiered provenance, and authorization relationships may be asserted only from the control plane: untrusted or observed data can never grant authorization or invent identities. It ingests the Browser Intelligence surface, proposes evidence-grounded BOLA/BFLA attack-path hypotheses, and offers a planner query interface.

## Adaptive Testing Planner

An evidence-driven planning loop that decides what to test next, documented in [docs/ADAPTIVE_TESTING_PLANNER.md](docs/ADAPTIVE_TESTING_PLANNER.md). It generates contextual hypotheses from the attack graph, validates each through a deterministic policy layer (scope, authorized identity, allowed/prohibited test class, state-change approval) that a proposer — including an LLM — cannot bypass, prioritizes them with a transparent score (model confidence is a small capped term, never decisive), and runs a bounded loop whose results feed back into the graph so subsequent selection adapts. It runs plan-only unless the engagement is explicitly approved for execution, and records why every test was selected or deferred.

## Exploit Validation Engine

Makes the framework evidence-first, documented in [docs/EXPLOIT_VALIDATION.md](docs/EXPLOIT_VALIDATION.md). Deterministic oracles (BOLA/IDOR, BFLA, SQLi, reflected XSS, security headers) map observed evidence to a SUPPORTED/REFUTED/INCONCLUSIVE disposition **independently of the proposer's claim**; each run is a tamper-evident, integrity-hashed validation record; the finding lifecycle is driven through the existing state machine and its proposer≠validator gate; findings can be safely retested after remediation; and only confirmed findings can be reported. A hypothesis is not a finding, an accepted payload is not impact, and an inconclusive result never becomes a confirmation.

## Evidence, Coverage and Regression

Four subsystems that make the framework's evidence auditable, its coverage honest, and its
findings retestable. All four have now been **driven by one real engagement** against the
vulnerable lab and are `lab_verified` in part — what that run established, and the longer list of
paths it could not reach, is in [docs/LAB_ENGAGEMENT.md](docs/LAB_ENGAGEMENT.md)
(`scripts/run_lab_engagement.py`, re-run by `tests/test_lab_engagement.py`). The run found five
defects that unit tests had missed, the first being that **no engagement had ever written a
coverage cell**: the planner accepted a ledger and the pipeline never passed one. It also found
that **nothing ever initiated a retest** — the engine judged one correctly and never noticed a
fix — which `core/regression/stage.py` closed; the measurement was then re-run through that
stage.

- **Artifact management** ([docs/ARTIFACT_MANAGEMENT.md](docs/ARTIFACT_MANAGEMENT.md)) — a
  *logical* organization layer over the content-addressed Evidence Vault, not a second store.
  Six collection states (`collected`, `proposed_not_executed`, `missing`, `redacted_copy`,
  `generated`, `validated`), the many-to-many finding link the vault could not express,
  provenance relationships, and manifests **derived on every call** so no document becomes a
  rival source of truth. No evidence byte is duplicated; a logical path says where an artifact
  belongs, not where a copy lives.
- **Reproduction packages**
  ([docs/REPRODUCTION_PACKAGES.md](docs/REPRODUCTION_PACKAGES.md)) — built only from
  vault-verified evidence, one format per class, credentials as named environment placeholders.
  The generator imports no network transport at all (a test parses its imports to keep it that
  way), and every executable file it renders refuses to send anything without
  `--confirm-authorized`. `generated` → `executed` → `independently_validated`: **a generated
  package is never proof that the vulnerability was reproduced.**
- **Granular coverage intelligence**
  ([docs/COVERAGE_INTELLIGENCE.md](docs/COVERAGE_INTELLIGENCE.md)) — a ledger of
  (dimension, subject, vulnerability class, identity) cells written from execution and
  validation events, never from intent. A discovered endpoint is not a tested endpoint, a
  proposed test is not coverage, and a blocked test stays visible as a gap; a conclusion
  requires an execution, enforced in Python *and* in SQLite. It feeds the existing planner with
  bounded gap proposals rather than introducing a second planner.
- **Regression testing** ([docs/REGRESSION_TESTING.md](docs/REGRESSION_TESTING.md)) — wraps the
  existing retest path with four blocking preconditions (out of scope, drifted package,
  unapproved state change, an unreconciled earlier execution) and append-only
  integrity-hashed history, so a fix that never worked (`STILL_PRESENT`) and a verified fix
  that has broken again (`REGRESSION_DETECTED`) are recorded as the different facts they are.
  The original validation record and reproduction package version are referenced, never
  overwritten. `AssessmentPipeline.run` retests a `resolved` finding whose fix was never checked
  without being asked, bounded and terminating; a finding whose retest cannot be planned is
  skipped with its reason and stays visible as a gap, never given an outcome.

Authentication and authorization testing is extended in place: four deterministic oracles
(session cookies, JWT structure, OAuth 2.0 authorization requests, OIDC metadata) judge
evidence the broker already stored and record no token, signature or claim value, while
control-plane privilege ordering and tenancy *characterise* the existing BOLA/BFLA paths rather
than adding new ones — so an escalation or a tenant crossing changes what a finding is called
and how it is ranked, without spending the request budget twice. Nothing in the planner reaches
those four oracles; [docs/CAPABILITY_AUDIT.md](docs/CAPABILITY_AUDIT.md) §2.2 records them as
`implemented_disconnected`.

## Isolated Execution Workers

Separates agent reasoning from tool execution, documented in [docs/ISOLATED_EXECUTION.md](docs/ISOLATED_EXECUTION.md). A worker manager provisions a per-engagement, per-task worker with an isolated working directory, runs only registered and allowlisted tools with injection-safe argument validation, caps and sanitizes output, bounds resources, isolates artifacts per engagement, records full observability, and cleans up. The portable subprocess backend bounds time/output/resources but is **explicitly not a security sandbox**; the hardened container backend (read-only root, dropped capabilities, no-new-privileges, pids/memory/cpu limits, no host network by default, never privileged, no docker socket) is the real isolation boundary. The threat model and residual risks are documented, not glossed over.

## Benchmark & Regression Lab

A deterministic, CI-safe evaluation harness, documented in [docs/BENCHMARK_LAB.md](docs/BENCHMARK_LAB.md). It runs synthetic scenarios through the **real** attack graph → adaptive planner → exploit validation pipeline — contacting no live target and calling no model — and reports precision, recall, F1, endpoint coverage, validated-finding counts, runtime and (synthetic) cost, with a reproducible run manifest and a regression-comparison gate. Because it drives the real components, it doubles as the end-to-end integration check; the expensive real-agent benchmark stays a separate, gated path.

## Architecture revalidation (branch `feature/architecture-revalidation`)

A repository-wide revalidation hardened the existing components and connected them into one pipeline. The register of defects found and fixed, what is verified and how, and what is **not**, is [docs/REVALIDATION_STATUS.md](docs/REVALIDATION_STATUS.md). In short:

- `core/pipeline/` runs observation → hypothesis → prioritisation → deterministic policy → tool selection → authorised execution → evidence → independent validation → graph/coverage → next cycle, end to end against a local synthetic fixture (`tests/test_pipeline_e2e.py`). **Eight** hypothesis families have automated executors, each deliberately narrower than "test this endpoint" (see `core/pipeline/strategies.py`): the two authorization classes (object-level and function-level access control) can reach a confirmed finding unconditionally; reflection first sends one benign non-executing markup probe and escalates to a browser execution observation only once the parser has established that markup survived; SQL injection sends one quote-delimited boolean pair and declines to trust the differential when the endpoint simply echoes the payload back; SSRF orchestrates an operator-run, already-configured callback (never hosting a listener itself) and never reaches REFUTED on absence alone; and open redirect, server-side template injection and path traversal are each a single brokered read-only probe judged by a deterministic oracle built around the specific false positive its class attracts. Auth-state has no oracle or executor yet.
- `core/probes.py`, `core/benchmark/vulnerable_lab.py` and `scripts/run_discovery_benchmark.py`: the probe library, a purpose-built vulnerable application with declared ground truth, and a benchmark that drives the real pipeline against it over loopback and reports precision, recall, F1, inconclusive rate and route coverage per vulnerability class. Measured results, the before/after comparison and the limitations are in [docs/DISCOVERY_BENCHMARK.md](docs/DISCOVERY_BENCHMARK.md).
- **Every value an oracle compares against is derived from the executed probe, never accepted from whatever proposed it.** `core/probes.py` holds one pure function per probe class (`ssti_expectations`, `traversal_target_for_payload`, `open_redirect_probe_host`) and both the probe builder and the evidence resolver call it, so the expected template product, the file signature a traversal body is judged against and the redirect host a `Location` must equal all follow from the stored request. The resolver *refuses* a caller that tries to supply them (`core/validation_engine/resolver.py`'s `inline` keys), and `tests/test_validation_evidence_chain.py` calls it directly with manipulated inputs to prove a proposer cannot manufacture a confirmation.
- **An authorization comparison must be attributable to the identities that made it.** The
  broker records, in the vaulted request artifact, which identity the SHA-256-pinned manifest
  declared and a fingerprint of the credential references used — names only, and the label
  never reaches the wire. The resolver then refuses the comparison unless each side's request
  and response come from one brokered execution, the two sides are different executions, each
  recorded identity equals the one the caller names, and the two credential fingerprints
  differ; for function level it also asks the control plane whether the privileged side's
  identity holds the restricted role and the other side's does not. Without this, two
  responses that were both the owner's own could be labelled as a cross-identity pair.
- **Each probeable parameter of an endpoint is its own hypothesis**, capped at `core.probes.MAX_PROBED_PARAMETERS`, with the parameter name part of the hypothesis's content-hashed identity. Testing only the best-ranked parameter was a measurable recall ceiling: the lab route whose traversal sink sits in the *second*-ranked parameter was unreachable before and is found now.
- `core/execution_ledger.py` (migration `014`): one state machine for every request and tool run, with leases and crash reconciliation that never re-sends anything automatically.
- `core/netpolicy.py`, `core/redaction.py`, `core/pathsafe.py`, `core/runtime.py`: centralised destination policy, secret redaction, link/junction-aware path confinement and cross-platform executable lookup.
- Validation only trusts evidence it resolved from the vault and re-hashed; the container worker backend fails closed; experience memory promotes only validated findings; Skills are version- and hash-pinned; agent contracts are checked against the code (`docs/AGENT_CONTRACTS.md`).

Maturity vocabulary: `documented` → `implemented_unverified` → `lab_verified` → `production_ready`. **Nothing in this repository is `production_ready`.**

## What is implemented

- `scripts/validate_config.py`: validates a small set of safe bootstrap configuration invariants.
- `hooks/command_guard.py`: narrow local-command allowlist/tripwire. It is not a sandbox or an authorization verifier.
- `database/schema.sql` plus `database/migrations/`: SQLite baseline and ordered migrations consumed by `scripts/migrate.py`.
- `scripts/knowledge_base.py` and `scripts/kb_sources.py`: operator-run local research ingestion/search and public RSS/Atom metadata discovery. The KB workflow preserves source provenance and separates public research context from current-engagement evidence; it does not validate findings on a live target.
- `scripts/run_benchmark.py`: invokes the Claude Code CLI against synthetic fixtures, sends prompts through stdin to avoid variadic `--tools` argument parsing, and records per-case duration plus available CLI usage/cost metadata.
- `scripts/evaluate_benchmark.py`: computes metrics from supplied predictions against synthetic fixtures and rejects positive cases with incomplete fixture payloads; metrics are not a real-world pentest-effectiveness claim.
- `core/store.py`: SQLite persistence for engagements, tasks, agent runs, findings, evidence metadata, and audit events. Finding transitions are transactional and evidence references must resolve to records in the same engagement.
- `core/evidence.py`: stores operator-supplied evidence bytes under `.local/evidence/`, calculates SHA-256 from the stored payload, and verifies artifacts against the recorded digest.
- `scripts/redact_text_evidence.py`: creates a separate best-effort redacted copy of text evidence; manual review remains mandatory.
- `core/orchestration.py`: workflow coordinator with schema-validated plans, dependency gates, scope-subset enforcement and handoff persistence. Collected artifact claims must match registered evidence metadata.
- `core/dispatch.py`, `scripts/dispatch_task.py` and `scripts/run_plan.py`: invoke passive specialists with tools disabled and active Web/API specialists with broker-only Bash access; select methodology context, verify evidence, enforce independent validation, and persist run telemetry.
- `core/active_executor.py` and `scripts/active_http.py`: enforce exact engagement/task scope, DNS/IP checks, redirect validation, rate/response limits, request-manifest pinning, evidence capture, and audit logging for active HTTP requests.
- `core/browser/`: Browser Intelligence Engine — SPA route/network/form discovery with normalization and deduplication, coverage accounting, and broker-scope enforcement behind an injectable driver (optional Playwright backend). Page content is untrusted; secret values are never stored; it discovers without submitting forms. See [docs/BROWSER_INTELLIGENCE.md](docs/BROWSER_INTELLIGENCE.md).
- `core/browser/execution.py`: DOM execution producer — the only evidence that can confirm reflected XSS. It installs a uniquely named, host-bound beacon before navigation and observes whether an injected payload's script *calls it*, recording the marker the page actually passed rather than the one requested. Scope is checked before a browser starts and again after navigation; the browser's request, response and execution record are captured as three artifacts describing one navigation, and the resolver refuses a set that does not match. Timeouts, crashes and out-of-scope navigation stay inconclusive and never refute a proven injection. See [docs/EXPLOIT_VALIDATION.md](docs/EXPLOIT_VALIDATION.md).
- `core/graph/` and `database/migrations/009_attack_graph.sql`: Attack/Knowledge Graph — engagement-scoped typed nodes/edges over SQLite with trust-tiered provenance, a control-plane-only authorization boundary, Browser-report ingestion, BOLA/BFLA attack-path reasoning, and a planner query interface. See [docs/ATTACK_GRAPH.md](docs/ATTACK_GRAPH.md).
- `core/planner/` and `database/migrations/010_adaptive_planner.sql`: Adaptive Testing Planner — typed hypothesis lifecycle, evidence-driven candidate generation, a deterministic scope/identity/test-class/state-change policy gate, transparent prioritization scoring, a bounded adaptive loop with an injected executor seam, and per-decision observability. See [docs/ADAPTIVE_TESTING_PLANNER.md](docs/ADAPTIVE_TESTING_PLANNER.md).
- `core/validation_engine/` and `database/migrations/011_validation_records.sql`: Exploit Validation Engine — deterministic per-class oracles producing SUPPORTED/REFUTED/INCONCLUSIVE dispositions independently of the proposer, tamper-evident integrity-hashed validation records, finding-lifecycle integration, safe post-remediation retest, and confirmed-only reporting. See [docs/EXPLOIT_VALIDATION.md](docs/EXPLOIT_VALIDATION.md).
- `core/workers/` and `database/migrations/012_worker_executions.sql`: Isolated Execution Workers — tool registry with injection-safe argument validation, a bounded subprocess backend (not a sandbox) and a hardened container backend (the isolation boundary), and a worker manager with per-engagement artifact isolation, resource budgets, observability and cleanup. See [docs/ISOLATED_EXECUTION.md](docs/ISOLATED_EXECUTION.md).
- `core/benchmark/` and `scripts/run_regression_benchmark.py`: Benchmark & Regression Lab — a deterministic, CI-safe harness that runs synthetic scenarios through the real graph→planner→validation pipeline and reports precision/recall/F1/coverage/validated-findings/runtime/cost with reproducibility and a regression gate. See [docs/BENCHMARK_LAB.md](docs/BENCHMARK_LAB.md).
- `core/knowledge/`: Knowledge Intelligence / RAG (Intelligence Layer Component A) — multi-format KB ingestion with taxonomy reference extraction (CWE/CVE/OWASP/CAPEC/ATT&CK), and a retrieval API with an always-functional FTS baseline, an optional embedding seam, and per-agent contextual retrieval that carries provenance and grants no authorization. Extends the existing KB. See [docs/KNOWLEDGE_INGESTION.md](docs/KNOWLEDGE_INGESTION.md) and [docs/RAG_ARCHITECTURE.md](docs/RAG_ARCHITECTURE.md).
- `core/knowledge/graph_bridge.py`: Knowledge Graph integration (Component B) — projects KB patterns and their taxonomy references into the existing engagement attack graph as inferred knowledge nodes/edges with provenance, with graph-assisted queries (patterns for an endpoint/technology/class, tools for a class). The graph's authorization trust boundary is preserved: KB content can never create identities, roles, permissions or authorization edges. See [docs/KNOWLEDGE_GRAPH_INTEGRATION.md](docs/KNOWLEDGE_GRAPH_INTEGRATION.md).
- `core/experience/`: Validated Experience Memory (Component C) — a reusable store whose promotion gate accepts only independently validated findings (a SUPPORTED validation record), stores sanitized records with no secrets (evidence by reference id), and offers advisory similarity retrieval with versioning and deprecation. Past success is never evidence or authorization. See [docs/VALIDATED_EXPERIENCE_MEMORY.md](docs/VALIDATED_EXPERIENCE_MEMORY.md).
- `core/tools/`: Tool Registry & Adapter Framework (Component D) — an extended tool registry over the Phase 5 worker contract (capabilities, vulnerability classes, honest availability), the four execution profiles (PASSIVE/SAFE/ACTIVE_CONTROLLED/RESTRICTED) with a deterministic policy (RESTRICTED is never auto-selected), and a brokered adapter that runs tools only through the Phase 5 worker broker — no raw shell. See [docs/TOOL_REGISTRY.md](docs/TOOL_REGISTRY.md), [docs/TOOL_EXECUTION_POLICIES.md](docs/TOOL_EXECUTION_POLICIES.md) and [docs/TOOL_ADAPTER_DEVELOPMENT.md](docs/TOOL_ADAPTER_DEVELOPMENT.md).
- `core/tools/parsers.py` and `core/tools/catalog.py`: initial tool adapters (Component E) — real adapters for subfinder/dnsx/httpx/katana/ffuf/nuclei/dalfox with real tested output parsers (scanner results marked as candidates), correct profiles, and honest availability (binaries aren't bundled, so each reports `requires_operator_configuration`). See [docs/TOOL_CATALOG.md](docs/TOOL_CATALOG.md).
- `core/tools/selection.py`, `core/tools/observations.py` and `database/migrations/013_tool_observations.sql`: agent-to-tool intelligence (Component F) — capability-based deterministic tool selection (authorized, available, non-redundant; RESTRICTED never auto-selected) and a normalized observation model with explicit dispositions (DETECTED/CANDIDATE/SUPPORTED/REFUTED/INCONCLUSIVE/ERROR), secret-redacted and correlated into the graph as observed structure (candidates stay leads, never findings). See [docs/AGENT_TOOL_INTELLIGENCE.md](docs/AGENT_TOOL_INTELLIGENCE.md).
- `core/reporting/` and the Nessus adapter in `core/evidence_adapters.py`: reporting engine (Component G) — versioned templates (executive/technical/attack-surface/tool-execution/evidence-package) rendered to Markdown/HTML/JSON/SARIF, built over a report context that reuses the validated-findings gate and evidence vault. Only independently validated findings with report-time-re-verified evidence integrity appear in confirmed sections; unvalidated findings and scanner candidates stay separate and are never presented as confirmed. PDF is produced by printing the HTML (not a faked format); `import_nessus` lands scanner items as redaction-required hypotheses, never validated. Template 1.1 adds the engagement artifact inventory with integrity status, evidence completeness per finding, reproduction package references with their execution status, the full validation history, granular coverage by endpoint and class with the untested surface, regression history, and a `coverage` report type — with the limitations list derived from those ledgers rather than written by hand, so a gap, a blocked test, a package that was generated but never run and a regression after a verified fix all reach the report. Every free-text field passes through `core/redaction.py` as the report is assembled, in every format. See [docs/REPORTING_ENGINE.md](docs/REPORTING_ENGINE.md) and [docs/REPORT_TEMPLATES.md](docs/REPORT_TEMPLATES.md).
- `core/artifacts/` and `database/migrations/018_artifact_management.sql`: artifact management — the logical organization layer over the Evidence Vault, with six collection states, derived logical paths, a role-carrying many-to-many finding link, provenance relationships, per-artifact integrity reporting, evidence-gap computation against `core/evidence_contracts.py`, derived manifests and an explicit export. No evidence byte is duplicated and no second evidence store exists. See [docs/ARTIFACT_MANAGEMENT.md](docs/ARTIFACT_MANAGEMENT.md).
- `core/reproduction/` and `database/migrations/019_reproduction_packages.sql`: reproduction and PoC package generation from vault-verified evidence only, with insufficient evidence reported rather than invented, one format per vulnerability class, credentials as named environment placeholders, `--confirm-authorized` on every executable file, versioned immutable package records, and the `generated`/`executed`/`independently_validated` distinction. The module imports no network transport. See [docs/REPRODUCTION_PACKAGES.md](docs/REPRODUCTION_PACKAGES.md).
- `core/coverage/` and `database/migrations/020_coverage_intelligence.sql`: granular coverage intelligence — a ledger of cells across attack surface, identity, vulnerability class and business logic, nine states, append-only events, a conclusion-requires-an-execution rule and an `executed` ratchet enforced in Python and by trigger, facet rollup, ranked gaps, and bounded gap proposals routed through the existing planner. See [docs/COVERAGE_INTELLIGENCE.md](docs/COVERAGE_INTELLIGENCE.md).
- `core/regression/` and `database/migrations/021_regression_history.sql`: regression testing — four blocking preconditions each leaving the finding untouched, append-only integrity-hashed history referencing the original record and package version, and the `FIX_VERIFIED` / `STILL_PRESENT` / `REGRESSION_DETECTED` / `INCONCLUSIVE` / `BLOCKED` outcomes over the **existing** finding state machine (one new edge, no second machine). `stage.py` is the caller the engagement flow reaches, selecting a `resolved` finding whose fix was never checked and recording a reason for any it cannot retest. See [docs/REGRESSION_TESTING.md](docs/REGRESSION_TESTING.md).
- `core/auth/analysis.py` and `core/graph/authz.py`: authentication and authorization expansion — deterministic analyzers for session-cookie attribute flags, JWT structure, OAuth 2.0 authorization requests and OIDC metadata (no network, no secret recorded, no signature verified or forged), registered as four oracles with resolver specs and evidence contracts; plus control-plane-only privilege ordering, tenancy and declared-model consistency checks that characterise the existing authorization paths. See [docs/EXPLOIT_VALIDATION.md](docs/EXPLOIT_VALIDATION.md).
- `core/benchmark/intelligence.py` (+ rank-aware `core/benchmark/metrics.py`) and `scripts/run_intelligence_benchmark.py`: intelligence-layer benchmarking (Component H) — deterministic, CI-safe retrieval-quality (precision@k/recall@k/MRR/mAP/nDCG), tool-selection-quality (accuracy + policy invariants) and reporting-quality (confirmed-only / integrity) evaluators that run the real retriever, selector and reporting engine on synthetic data, with a regression gate that fails hard on any safety violation (a RESTRICTED tool auto-selected, or a candidate/tampered-evidence finding reaching a confirmed section). See [docs/INTELLIGENCE_BENCHMARKING.md](docs/INTELLIGENCE_BENCHMARKING.md).
- `core/llm_orchestrator.py` and `scripts/run_orchestrator.py`: ask the orchestrator agent for a plan with tools disabled, validate exact scope and persist it, then optionally dispatch the dependency graph sequentially. Native Task-tool delegation is not enabled.
- `scripts/parse_program_policy.py`: extract a draft scope profile from operator-supplied bug bounty policy text, preserving source quotes and ambiguities. It does not browse program sites or approve authorization.
- `core/evidence_scoring.py`, `scripts/dedupe_findings.py` and `scripts/render_report.py`: score evidence readiness, identify possible duplicates without mutation, and render reports from independently validated findings with re-verified evidence.
- `scripts/run_architecture_benchmark.py` and `scripts/compare_architecture_results.py`: run fixed Model 1 and hybrid specialist sequences against the same synthetic corpus and compare metrics only when model and corpus hashes match.
- `.claude/agents/`: differentiated specialist contracts for scope, recon, technology profiling, enumeration, vulnerability hypotheses, reproduction planning, independent validation, impact, deduplication, and reporting.
- `.claude/skills/`: reusable methodology packages; `.claude/skills/registry.json` selects methodology context by domain, compatible agent and required task tags. Selected Skill text is injected into a specialist prompt as untrusted context; it does not grant permissions.
- `scripts/skill_registry.py`: validates Skill paths/frontmatter/agent references and supports deterministic local selection.
- `docs/SKILL_REGISTRY.md`: Skill Registry contract, commands, safety boundaries and maintenance workflow.
- `docs/AGENT_SPECIALIZATION.md`: specialist boundaries, task contract, handoff expectations, and lifecycle separation.
- `templates/`: JSON data contracts; handoff and plan schemas are loaded by the workflow validator.
- `.pre-commit-config.yaml`: Gitleaks pre-commit hook configuration.

## Local checks

```bash
python -m pip install -r requirements-dev.txt      # = requirements.txt + requirements-browser.txt + tooling
python scripts/validate_config.py
python scripts/validate_contracts.py
python scripts/skill_registry.py validate          # versions and pinned content hashes of every Skill
python scripts/validate_agent_tools.py
python scripts/validate_agent_contracts.py --check-docs
python -m compileall -q core scripts tests hooks
python -m unittest discover -s tests -v
python scripts/run_discovery_benchmark.py           # real pipeline vs. the local vulnerable lab
python scripts/run_lab_engagement.py                # one engagement, measuring coverage/repro/regression
python scripts/evaluate_benchmark.py --cases benchmarks/cases --predictions benchmarks/predictions.example.json --allow-missing
pre-commit run --all-files
```

`hooks/command_guard.py` recognises exactly the commands above as repository QA, and a fixed set of
git commands as publishing, and permits either **only while no engagement is active** — in keeping
with the assessment-vs-engineering separation in `CLAUDE.md`. If any engagement database holds an
active engagement, or if that cannot be established, both are refused, so neither can run
concurrently with live testing; pause the engagement first. The git set covers read-only
inspection, `add -A`, `commit -F <.local/*.txt>`, `checkout [-b] <branch>` and
`push -u origin <branch>`. Anything that rewrites history, bypasses a hook, retargets a remote or
escapes the repository (`--amend`, `--force`, `--no-verify`, `reset --hard`, `rebase`, `remote`,
`config`, `-c`, `-C`, `--git-dir`, `--work-tree`, `clean`) stays denied, whether or not an
engagement is active. Nothing about the active-execution path is affected.

Dependencies are split: `requirements.txt` (runtime: `jsonschema`, `cryptography`), `requirements-browser.txt` (optional Playwright; the framework and its tests run without it and the real-browser tests report an explicit skip unless `WITHERHOARD_REQUIRE_BROWSER=1`, which the CI `test` job sets so that a broken Chromium install fails instead of skipping) and `requirements-dev.txt` (both plus tooling). The example predictions cover only a few of the synthetic cases, so the last evaluator command needs `--allow-missing`; it is an evaluator fixture, not an agent run.

Container isolation tests need a real runtime and are skipped unless gated on. The `container-isolation` CI job runs them against a real Docker and fails rather than skips (it passed on the first run); the development machine has no container runtime:

```bash
docker pull busybox:1.36
WITHERHOARD_CONTAINER_TESTS=1 python -m unittest -v tests.test_container_integration
```

Measured behaviour of the end-to-end pipeline against a local synthetic fixture (precision/recall against the fixture's own ground truth, evidence completeness, redundancy, cost): `python -m tests.test_pipeline_metrics`.

## Engagement configuration and sensitive data

Create a local copy of `config/engagement.example.json` as `config/engagement.local.json`. All `config/engagement.*.json` files are ignored by Git except the sanitized example. Verify with:

```bash
git check-ignore -v config/engagement.local.json
git check-ignore -v config/engagement.client-name.json
git check-ignore config/engagement.example.json
```

Never commit authorization references, client names, scope, contacts, credentials, screenshots, or engagement evidence. The ignore rule is defense-in-depth, not a substitute for reviewing `git status` and the staged diff before committing.

## Evidence handling

See [docs/EVIDENCE.md](docs/EVIDENCE.md) for the byte store — the content-addressed artifact vault, hash verification, usage, and limitations — and [docs/ARTIFACT_MANAGEMENT.md](docs/ARTIFACT_MANAGEMENT.md) for the layer above it that says what an artifact is, where it belongs and what it substantiates. [docs/EVIDENCE_PROTOCOL.md](docs/EVIDENCE_PROTOCOL.md) carries the collection protocol and states the storage layout as implemented. See [docs/FINDING_LIFECYCLE.md](docs/FINDING_LIFECYCLE.md) for evidence scoring, duplicate triage and validated-only report generation. The `redacted` flag is an operator assertion; the text redaction helper is best-effort and cannot guarantee that an artifact contains no secrets or personal data.

## Knowledge base

- `scripts/kb_sources.py` discovers candidate research URLs from configured public RSS/Atom feeds; metadata only, no article-body scraping.
- `scripts/knowledge_base.py` ingests operator-reviewed Markdown/text, imports the committed 21-pattern seed idempotently, and searches patterns by full-text terms, domain, and tag.
- `knowledge-base/seed/` contains original analyst-authored patterns for Web, API, Mobile, Cloud, and Active Directory.
- See `docs/KNOWLEDGE_BASE.md` for disclosure, licensing, ingestion, and retrieval rules.

Initialize/import the starter corpus with `python scripts/knowledge_base.py --db .local/knowledge-base.sqlite3 import-seed`, then query it with `python scripts/knowledge_base.py --db .local/knowledge-base.sqlite3 search-patterns --query "object authorization" --domain api`. Import is idempotent. KB retrieval remains operator-driven; the dispatcher does not automatically ingest or retrieve KB reports.

Only explicitly public material with a documented rights basis may be ingested. Platform-specific reports require confirmation of the exact report's disclosure status and permitted use. The adapters do not access private APIs or bypass disclosure controls.

## Program policy reader

Supply a local Markdown/text copy of the program policy:

```bash
python scripts/parse_program_policy.py --input .local/program-policy.md --output .local/program-scope-draft.json
```

The output is always `draft_unverified`, includes source SHA-256, quoted line evidence, and ambiguities, and requires operator confirmation. Missing scope, exclusions, prohibited methods, or rate limits are treated conservatively. It is not proof of authorization and does not automatically configure an engagement.

## Specialist dispatch

Choose a plan template under `templates/examples/` (Model 1, hybrid Web, API, Mobile, Cloud, or Active Directory). Copy the chosen template to `.local/plan.json`, replace every `REPLACE-WITH-EXACT-IN-SCOPE-ASSET` placeholder with an exact asset from the engagement allowlist, then persist and run it:

```bash
python scripts/workflow.py --db .local/state.sqlite3 plan --engagement-id ENG-ID --file .local/plan.json
python scripts/run_plan.py --db .local/state.sqlite3 --engagement-id ENG-ID --model MODEL_NAME
python scripts/workflow.py --db .local/state.sqlite3 status --engagement-id ENG-ID
```

Passive tasks remain tool-disabled. Active recon, enumeration and vulnerability specialists receive Bash only for the guarded `scripts/active_surface.py` runner, which performs same-origin GET/OPTIONS crawling, endpoint/form discovery, static JavaScript analysis and low-impact configuration checks through the evidence-capturing HTTP broker. Exploitation-agent and validation-agent receive only guarded broker access for separately SHA-256-pinned GET/HEAD/OPTIONS manifests. No agent receives general shell or unrestricted network access. Initialize with `execution_enabled=false`, then explicitly approve the engagement before creating active tasks:

```bash
python scripts/workflow.py --db .local/state.sqlite3 approve --engagement-id ENG-ID --operator "YOUR NAME" --authorization-reference "WRITTEN-AUTH-REF" --confirm-written-authorization --confirm-scope --confirm-rules
```

Use `python scripts/workflow.py --db .local/state.sqlite3 pause --engagement-id ENG-ID --operator "YOUR NAME" --reason "..."` as the kill switch. Operator-reviewed request manifests live under `.local/requests/` and are SHA-256 pinned. The bounded discovery runner generates its own pinned GET/OPTIONS manifests internally, while exploitation and active validation require separate operator-reviewed manifests. It does not run arbitrary shell, Nmap, Nuclei, SQLMap, browser automation, brute force or destructive tests. The initial Web/API checks are limited to observed surface mapping, static JS indicators, security headers, cookie attributes, CORS and OPTIONS behavior; candidates require independent validation. See [docs/ACTIVE_EXECUTION.md](docs/ACTIVE_EXECUTION.md) and [docs/ORCHESTRATOR_RUNTIME.md](docs/ORCHESTRATOR_RUNTIME.md).

After approval, the planner can run bounded discovery without pre-created manifests. Provide request manifests only when you want the exploitation-agent or validator to replay a specific reviewed request:

```bash
python scripts/run_orchestrator.py --db .local/state.sqlite3 --engagement-id ENG-ID --model MODEL_NAME
```

In active mode, the planner receives only sanitized manifest metadata and their SHA-256 pins; it cannot read credentials or execute requests. Python validates each manifest against engagement and task scope before dispatch.

## Parallel multi-agent orchestration

The sequential dispatcher above is unchanged and remains the default. An engagement can instead be driven by the adaptive orchestrator, which runs genuinely independent specialists at the same time under the engagement's own limits:

```bash
python scripts/run_orchestrator.py --db .local/state.sqlite3 --engagement-id ENG-ID --model MODEL_NAME --adaptive --max-workers 4 --max-cycles 4
```

Each cycle observes real state (task statuses, the discovery bus, assets without coverage, open versus refuted hypotheses, budget, blockers), reprioritises queued work from what is now known, executes one dependency layer concurrently, then evaluates whether to continue. Specialists publish endpoints, parameters, technologies, auth contexts and hypotheses to a shared bus and receive their peers' discoveries as task context; they may propose follow-up work, which the Orchestrator adjudicates deterministically. Interrupted engagements resume with `--recover`, which reconciles sessions, executions and budget reservations and holds for the operator any task whose request may already have been dispatched.

**Concurrency here is a scheduling property, not a traffic one.** `agent_concurrency` (default 4, maximum 12) is how many specialists reason at once; `target_concurrency` (default 1, maximum 4) is how many broker requests may be in flight; `requests_per_second` (maximum 5) is enforced engagement-wide and independently of both. Scope, Skill Binding, tool grants, broker policy, request budgets and evidence rules are enforced per request in the database, so they bind across threads and processes alike.

Run the controlled demonstration — no model calls, no network activity, real framework controls — and read the concurrency evidence the framework itself recorded:

```bash
python scripts/demo_parallel_orchestration.py --max-workers 4 --evidence-out .local/demo-evidence.json
```

Compare the two engines on the same plan:

```bash
python scripts/benchmark_orchestration.py --repeats 3
```

See [docs/PARALLEL_ORCHESTRATION.md](docs/PARALLEL_ORCHESTRATION.md) for the component boundaries (Planner, Orchestrator, Scheduler, Specialist Agents, Workers, Execution Broker, Shared Intelligence, Validation), the concurrency evidence, and an explicit list of what remains experimental.

## Architecture comparison benchmark

Run both fixed specialist sequences against the exact same synthetic corpus and model identifier:

```bash
python scripts/run_architecture_benchmark.py --architecture model1 --plan templates/examples/plan.model1.passive.example.json --model MODEL_NAME --predictions-out .local/model1-predictions.json --manifest-out .local/model1-manifest.json
python scripts/run_architecture_benchmark.py --architecture hybrid --plan templates/examples/plan.hybrid.passive.example.json --model MODEL_NAME --predictions-out .local/hybrid-predictions.json --manifest-out .local/hybrid-manifest.json
python scripts/compare_architecture_results.py --model1-predictions .local/model1-predictions.json --model1-manifest .local/model1-manifest.json --hybrid-predictions .local/hybrid-predictions.json --hybrid-manifest .local/hybrid-manifest.json
```

This is a fixed sequential specialist-pipeline simulation, not autonomous Orchestrator/Task dispatch. Repeat runs to estimate variance before comparing results.

## Synthetic benchmark and runtime smoke

- `benchmarks/cases/` contains synthetic positive and negative fixtures, including an adversarial untrusted-content case. Positive cases must include every required evidence field in their fixture payload.
- `scripts/run_benchmark.py` invokes the Claude Code CLI with the selected repository agent prompt, sends the prompt on stdin, and records per-case duration plus available usage/cost metadata.
- `scripts/evaluate_benchmark.py` reports precision, recall, F1, false-positive rate and evidence completeness from prediction JSON.
- `scripts/runtime_smoke.py` checks one named Claude Code custom agent in a bounded no-tool invocation. It does not prove orchestrator dispatch or dynamic Skill selection.
- `scripts/validate_agent_tools.py` statically checks least-privilege tool declarations in agent frontmatter; it is not a runtime permission boundary.
- See [docs/BENCHMARKING.md](docs/BENCHMARKING.md) for methodology and limitations.
- Synthetic metrics are not a real-world pentest-effectiveness claim.

## Planned / not yet implemented

- Native Claude Task-tool delegation; the LLM planner creates validated plans and Python dispatches specialists sequentially.
- Network egress allow-listing and other container runtimes: container isolation is verified on one real Docker runtime in CI, but the egress firewall template has never been applied to a host and rootless Docker / Podman were not tried. Third-party recon tools require a digest-pinned worker image, an operator-provisioned egress network, and explicit egress/request-budget attestations; they are not yet lab-verified.
- Managed KMS integration, automated redaction review, retention/deletion and immutable evidence storage. (Operator-managed multi-key vault rotation exists: `python scripts/auth.py rotate-keys`.)
- Hardened multi-user filesystem isolation and reconciliation between evidence files and SQLite rows. (Crash reconciliation of in-flight executions exists in the execution ledger.)
- Robust concurrent multi-process orchestration; a manager and its SQLite connection belong to one thread.
- Authentication-state, XXE, NoSQL-injection, file-upload and mass-assignment families: no hypothesis, no executor and no oracle. They are named in the methodology and are not implemented (see "What is implemented" above).
- **Input locations other than the query string.** Every probe the pipeline sends travels in a query (or GET-form) parameter of a read-only endpoint. A POST body, a JSON document, a header and a cookie are untested transports, and so is stored (as opposed to reflected) XSS. This bounds all eight automated classes at once and is the largest single coverage gap.
- **Technique breadth within each class.** One quote-delimited boolean pair for SQLi (no numeric-context, UNION, stacked, time-based or error-extraction variant); one canonical `../` form for path traversal (no encoding or filter-bypass variant); three template syntaxes and no blind oracle for SSTI. A target that needs a variant is refuted, which is a recall limit the purpose-built lab cannot reveal.
- **JWT signature attacks, and live OAuth / OIDC / MFA flows.** The four authentication oracles read artifacts: structure, parameter presence and advertised metadata. No signature is verified or forged, no algorithm-confusion token is re-signed, no HMAC secret is attacked, and no flow is driven. Multi-factor workflow testing is not implemented at all.
- **Horizontal and vertical privilege escalation and multi-tenant isolation as classes of their own.** They characterise the existing BOLA/BFLA paths — the executed test is the same paired read-only comparison — and remain in `MANUAL_CLASSES`. Characterisation depends on operator-declared `privilege_level` and `tenant`; with nothing declared, a path is reported as uncharacterised.
- **The paths one lab run could not reach.** The evidence, coverage and regression program *has* now been driven by a real engagement (above), so what is outstanding is narrower and listed per row in [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md): the `identity` and `business_logic` coverage dimensions (the lab declares neither), five of the nine coverage states, four of the six artifact collection states, the derivation chains, `verify_manifest` and the logical-tree export, the `independently_validated` reproduction state, and `RETEST_INCONCLUSIVE`. One lab is not a benchmark.
- **Automatic retests cover only the one-request classes.** `core/regression/stage.py` initiates a retest for a `resolved` finding, but the evidence comes from `PipelineExecutor.retest_probe`, which handles `single`-shape strategies only. A BOLA, BFLA, SQLi or SSRF finding is selected, reaches the executor and is skipped with its reason recorded, so those classes still need an operator to retest them.
- A benchmark against a real application: Juice Shop, DVWA, crAPI and WebGoat still need a provisioned container runtime and have not been run in this development session.
- Repeated authenticated Model 1/hybrid pipeline runs and a variance-aware benchmark report; the current comparison harness is implemented but has not been executed against a live Claude CLI in this session.

## Safety and limitations

The framework does not independently verify authorization documents or expose arbitrary scanner execution to specialist-agent shells. Brokered browser discovery and third-party recon tools are separate execution paths: the former uses the HTTP broker and its request ledger; the latter use CapabilityRunner, exact-scope checks, isolated workers, a dedicated egress allowlist and explicit per-engagement request-budget attestation. The third-party tool request count is not yet charged one-by-one to the broker BudgetLedger, so the operator egress control must enforce that quota. This pre-alpha broker is not a sandbox; use external process isolation and outbound network controls. The new recon adapters are implemented but are not claimed lab-verified.


## Integrated reconnaissance

The new operator-driven reconnaissance entrypoint composes Subfinder, Assetfinder, passive Amass, Waymore, gau, Waybackurls, httpx, Hakrawler, Katana, URO and the existing dnsx adapter. Results are normalized, redacted, attributed to their source, projected into the existing Attack Surface Graph, and published to the Shared Intelligence Bus. Only currently observed endpoints are projected as planner-ready live endpoints; historical archive URLs remain explicitly historical.

See [docs/RECONNAISSANCE_PIPELINE.md](docs/RECONNAISSANCE_PIPELINE.md) for tool installation, configuration, CLI examples, security gates, validation status and known limitations. No external scan is performed by merely registering these adapters.
