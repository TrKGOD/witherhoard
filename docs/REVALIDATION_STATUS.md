# Architectural Revalidation — Status & Defect Register

Developed on `feature/architecture-revalidation` (from `main` @ `292f287`) and merged to `main` in PR #42; follow-ups are PR #43 (`cryptography` 50.x), PR #44 (CI pins) and the pin of the CI-installed tools.
An item is marked fixed only when a test that fails without the fix exists and passes.

Maturity vocabulary (`AUTONOMOUS_PLATFORM_ROADMAP.md`): `documented` → `implemented_unverified` → `lab_verified` → `production_ready`.
**Nothing in this repository is `production_ready`.**

## 1. What was verified, and what was not

Environment: Windows 11, Python 3.13 only. No container runtime, no WSL, no gitleaks, no network access to models.

| Check | Result |
|---|---|
| `python -m unittest discover -s tests` | **750 tests, 0 failures, 0 errors, 16 skipped, 0 warnings** (also with `ResourceWarning` raised as an error; baseline was 398 tests with 17 failing) |
| Skips | 14 = the gated container-isolation class (`WITHERHOARD_CONTAINER_TESTS`), 2 = POSIX-only tests (an execute-permission-bit check, the reported process-limit detail). No other skip. |
| Validators | `validate_config`, `validate_contracts`, `skill_registry validate` (24 skills, pinned), `validate_agent_tools` (13), `validate_agent_contracts --check-docs` (12), `compileall core scripts tests hooks`: all pass |
| Secret scan | gitleaks is not installed locally; a regex pass found only synthetic test fixtures, and the secret-shaped literals that gitleaks' default rules would likely flag were rebuilt at runtime. The CI `test` job runs gitleaks and **passed** on the first run. |
| **Verified by CI** (first run on PR #42, GitHub-hosted runners) | `test` (Ubuntu 24.04, Python 3.11, Chromium installed, gitleaks): **green**. `container-isolation` (real **Docker 28.0.4**, cgroup v2, AppArmor + builtin seccomp): the 14 isolation tests and the 49 worker tests **passed — 65 tests, none skipped** (non-root, no capabilities, read-only root, read-only evidence mount, loopback-only network, cgroup memory/pids limits, kill-and-remove on timeout and cancel, no implicit pull, digest pinning, orphan sweep). `compatibility` on Ubuntu 24.04 with Python 3.12 and 3.13: **730 tests ran, including every POSIX branch** (`killpg`, `setrlimit`, relative process limit, permission test); the one error was a real-browser test run without a Chromium binary, fixed by the browser gate (`WITHERHOARD_REQUIRE_BROWSER`). |
| Not verified | rootless or non-Docker container runtimes, the egress firewall template on a host, the real-agent and architecture benchmarks (need the Claude CLI and an API key) |
| `dependency-audit` (advisory) | The first run **found 4 advisories in `cryptography 46.0.7`** (PYSEC-2026-3552, -3553, -3554 and GHSA-537c-gmf6-5ccf), fixed only in 48.0.1 – 50.0.0 while `requirements.txt` capped `cryptography<47`. **Resolved in PR #43**: the range is now `>=50.0.0,<51.0.0`; CI resolves 50.0.2, the whole suite is green on Linux and Windows with it, and the audit reports "No known vulnerabilities found". The job stays advisory: new findings appear in its job summary. |
| Python versions | Ubuntu 24.04 with 3.11 (`test`), 3.12 and 3.13, and Windows Server 2022 with 3.11 and 3.13 all ran the full suite in CI (the Windows `compatibility` jobs run their steps under `bash`, so PowerShell cannot mask a failing validator). The earlier local scan for 3.12+-only syntax and post-3.11 APIs found nothing, which CI confirmed. |

### Measured results (synthetic only — not an estimate of real-world detection quality)

* `run_regression_benchmark.py --repetitions 3`: 5 scenarios, macro precision 1.0, macro recall 1.0, all reproducible, endpoint coverage 1.0.
* `run_intelligence_benchmark.py`: retrieval mAP 0.944, MRR 1.0, tool-selection accuracy 1.0, reporting 1.0, **0 safety violations**.
* `python -m tests.test_pipeline_metrics` (the real pipeline against a local access-control fixture with four policies as ground truth):

| Fixture policy | TP | FP | FN | TN | Verified evidence per finding | Duplicate requests | Requests in a repeat cycle | Hypotheses executed |
|---|---|---|---|---|---|---|---|---|
| both defects present | 2 | 0 | 0 | 0 | 2 / 2 | 0 | 0 | 2 of 4 |
| only function-level defect | 1 | 0 | 0 | 1 | 1 / 1 | 0 | 0 | 2 of 4 |
| only object-level defect | 1 | 0 | 0 | 1 | 1 / 1 | 0 | 0 | 2 of 4 |
| no defect | 0 | 0 | 0 | 2 | — | 0 | 0 | 2 of 4 |

Four target requests and ≈0.8 s per run. The two hypotheses never executed in every run were `sqli` and `xss` (no automated executor at the time of this PR #42 baseline): they were reported as not executed, not as clean. Perfect scores on a self-made fixture show the pipeline agrees with its ground truth there; nothing more. **This table predates reflection, sqli and ssrf automation** (see §7 item 1 and `CHANGELOG.md`); re-running it today executes all four hypotheses, not two.
* `evaluate_benchmark.py` on `predictions.example.json` needs `--allow-missing`: the example covers 4 of 32 cases. It is an evaluator fixture, not an agent run.

## 2. Maturity assessment

| Area | Maturity | Basis |
|---|---|---|
| Unified pipeline (two authorization classes, plus reflection as lead-only) | `lab_verified` | `test_pipeline_e2e`, `test_pipeline_metrics` |
| Execution ledger, crash reconciliation, migrations | `lab_verified` | `test_execution_ledger` (28), `test_migrations` (10) |
| Network policy, broker hardening, redaction, path safety | `lab_verified` | `test_netpolicy`, `test_broker_hardening`, `test_redaction`, `test_pathsafe`, `test_manifests` |
| Authentication, vault rotation | `lab_verified` | `test_auth_hardening` (28). Browser login only where Chromium is installed |
| Validation chain, planner, graph trust, experience, reports, KB ingestion, agent contracts, skill pinning | `lab_verified` | the suites named in §3 |
| Subprocess worker backend | `lab_verified` on Windows (local) and Linux (CI, Python 3.12/3.13) | `test_worker_hardening` — and it is **not a sandbox** |
| Container backend lifecycle | `lab_verified` against a *fake* `docker` | proves our logic, not Docker's isolation |
| Container backend **isolation** | `lab_verified` on one real runtime (Docker 28.0.4, cgroup v2, GitHub-hosted Ubuntu 24.04) | `test_container_integration` (14 tests, CI); rootless and other runtimes untested |
| Egress allow-list firewall | `documented` | rendered ruleset, never applied |
| CI changes | `lab_verified` for `test`, `container-isolation`, the Linux `compatibility` jobs and the advisory audit; Windows matrix pending | first run on PR #42 |
| SQLi / XSS / SSRF testing in the pipeline | `lab_verified`, each deliberately narrow (see §5): object/function authorization and reflection reach a confirmed finding; sqli and ssrf execute but are bounded to REFUTED/SUPPORTED or an honest INCONCLUSIVE | `test_pipeline_e2e`, `test_exploit_validation`, `test_validation_evidence_chain` |

## 3. Baseline failures (17) — classified, none skipped

| # | Failures | Root cause | Classification |
|---|---|---|---|
| 15 | `test_dispatch`, `test_llm_orchestrator`, `test_enumeration_first_pipeline`, `test_benchmark_runner` — "Claude Code CLI not found" | (a) `shutil.which(x) if "/" not in x else x` mis-detected Windows paths and returned unverified paths, copy-pasted in 5 places; (b) fake CLIs were shebang scripts, not executable on Windows | **Actual defect** + platform-specific fixture → `core/runtime.resolve_executable`, `tests/support.finalize_fake_cli` |
| 1 | `test_command_guard::…active_database_state…` | `with sqlite3.connect()` does not close (test and `hooks/command_guard.py`) | Incorrect test assumption + latent leak → `contextlib.closing` |
| 1 | `test_evidence::test_rejects_symlinked_vault_root` | unprivileged Windows cannot create symlinks; `Path.is_symlink()` is false for NTFS junctions, so production guards missed them | Platform incompatibility + **actual defect** → `core/pathsafe.is_link_like`, junction fallback in tests |

## 4. Defect register (all fixed with a regression test unless marked)

**Environment** — D-ENV-1 executable lookup (`test_runtime`) · D-ENV-2 locale-dependent child encoding (`test_runtime`) · D-ENV-3 junction/symlink confinement (`test_pathsafe`, `test_evidence`, `test_worker_hardening`) · D-ENV-4 leaked sqlite handles (`test_command_guard`) · D-ENV-5 `os.fchmod` missing on Windows < 3.13 (`core/evidence.py`; exercised by `test_evidence`, no dedicated test) · D-ENV-6 `hooks/command_guard.py` still used `is_symlink()`, so a Windows junction at `.local` or `config` passed every guard of the command allow-list — reproduced on this machine (`is_symlink()` is `False` for a junction), fixed with a self-contained helper (the hook must not import project code: a crashed hook does not block the call) pinned to `core.pathsafe` by `test_command_guard` (3 new tests) · D-ENV-7 `shutil.rmtree(onerror=…)` is deprecated since 3.12 (`onexc`), now version-adaptive · D-ENV-8 19 leaked in-memory sqlite connections in the experience-store tests (located with `tracemalloc`, closed with `addCleanup`).

**Network and broker** — D-NET-1 redirects re-sent PUT/PATCH/DELETE · D-NET-2 non-canonical IP notation reached allow-list logic · D-NET-3 classification depended on `ipaddress.is_global`, metadata addresses in public space unrecognised · D-NET-4 multipart used a literal backslash-r/n instead of CRLF · D-NET-5 DNS rebinding / split answers (`test_broker_hardening`, `test_netpolicy`). 🟡 D-NET-6 worker egress: default `--network none`, allow-list mode needs an operator network, ruleset renderer exists — **not verified on a host**.

**Secrets** — D-RED-1 two divergent redaction implementations; structured values and audit events leaked (`test_redaction`, 15).

**Authentication** — D-AUTH-1 CR/LF guards compared against the wrong characters · D-AUTH-2 adapter headers not vetted · D-AUTH-3 `expires_in` ignored · D-AUTH-4 parked sessions kept serving credentials · D-AUTH-5 no key rotation, ciphertext not bound to engagement/identity (now `rotate-keys`) · D-AUTH-6 browser login had no scope check, DNS pinning, WebSocket guard, and errors could echo the password (`test_auth_hardening`).

**Persistence** — D-DB-1 no execution ledger / crash reconciliation · D-DB-2 evidence not linked to its execution · D-DB-3 migrations had no checksum, gap detection or staged upgrade (`test_execution_ledger`, `test_migrations`, `test_broker_hardening`) · D-EVI-1 vault hashed one read and used another (check/use race; `test_evidence`).

**Workers** — D-WRK-1 killing the `docker run` client left the container running · D-WRK-2 no preflight / fail-closed, no digest pin, `--mount` option injection · D-WRK-3 backend failure leaked the engagement slot · D-WRK-4 `ToolSpec.network` never reached the backend · D-WRK-5 non-atomic provisioning · D-WRK-6 child processes survived a timeout, no cancel, flood only bounded by the clock · D-WRK-7 unvalidated engagement id as a path component · D-WRK-8 option injection through parameters starting with `-` (`test_worker_hardening`, 49). **Found during this final pass:** D-WRK-9 the tool's `RLIMIT_AS` / `RLIMIT_NPROC` / job-memory limit was also applied to the local `docker` client, which crashes a Go binary (reproduced with a failing test, then fixed) · D-WRK-10 on POSIX `RLIMIT_NPROC` was an absolute number (64) although the kernel compares it with *every task the user owns*: on a busy host or CI runner any tool that forks or starts threads (a Go tool; the descendant tests) fails with `EAGAIN`. It is now `current task count + max_processes` (from `/proc`), not applied where `/proc` is missing, and reported honestly; the arithmetic and the `/proc` scan are unit-tested with a fake `resource` module and a fake `/proc` (`ProcessLimitTests`); the real `setrlimit`/`fork` path then ran on Linux CI (Python 3.12 and 3.13), where the descendant-process tests passed.

**Validation, planner, graph, tools** — D-VAL-1 oracles ran on caller-supplied bodies · D-VAL-2 INCONCLUSIVE carried no evidence request · D-VAL-3 unknown XSS context treated as executable (`test_validation_evidence_chain`, 27) · D-PLAN-1 executor failure stranded a hypothesis `RUNNING` · D-PLAN-2 executor disposition trusted without a record · D-PLAN-3 retries ignored new facts (`test_planner_robustness`, 14) · D-GRAPH-1 weaker-trust upsert overwrote stronger facts (`test_graph_trust_merge`) · D-TOOL-1 availability = binary on PATH only (`availability_report`) · D-TOOL-2 request-manifest loader duplicated in three modules (`core/manifests.py`, `test_manifests`).

**Knowledge and memory (this pass)** — D-KB-1 no size cap on multi-format ingestion · D-KB-2 deep JSON escaped as `RecursionError` · D-KB-3 markup parse failure stored raw markup · D-KB-4 hidden `template`/`noscript` text delivered as content · D-KB-5 semantic retrieval returned titles/URLs unwrapped while full-text wrapped them · D-KB-6 non-finite embeddings and one corrupt vector row · D-KB-7 a failed ingest left a half-written document in the open transaction · D-KB-8 `kb_sources.py` error path raised `TypeError` (`json.dumps(file=…)`) and parsed feeds with DTDs (`test_kb_ingestion_safety` 26, `test_kb_sources` 10). Experience promotion without a verified record, report markup injection and dishonest coverage were also fixed (`test_experience_proposals`, `test_report_depth`, `test_planner_robustness`).

**Found by the pre-merge review of this branch** — D-REV-1 the new `identity_label` was constrained more narrowly than an identity directory key, so an engagement whose identity is named `alice+test@example.com`, `svc account` or `_internal` could not run a single authorization comparison (refused manifest → `plan_refused` on every BOLA/BFLA hypothesis); the label is now bounded rather than shaped and recorded verbatim, because the resolver compares it for equality (`test_active_executor`, 3) · D-REV-2 `sqli` and `xss` capped an *unordered* parameter list, so which parameters were probed — and, since migration 015, the hypothesis ids — depended on crawl order; both now sort before the cap and share one list (`test_adaptive_planner`) · D-REV-3 the `open_redirect` oracle stored the raw `Location` header in `validation_records.comparison_json`, which is persisted unredacted, so an OAuth code or reset token on the common refuted path would have been kept permanently; it now stores the redirect hostname and a presence flag (`test_probe_oracles`, 2). D-REV-4 the planner and the executor applied different rules for which parameter names a probe can be carried in, so the planner could propose a hypothesis the executor then refused with an evidence request blaming a surface change that had not happened; one rule (`core.probes.probeable_parameter`) is now applied by both and by the ranking itself (`test_adaptive_planner`, `test_discovery_benchmark`, `test_probe_execution_invariants`) · D-REV-5 `_plan_bfla` checked the trust of the `HAS_ROLE` *edge* while the validator also requires the identity *node* at control-plane trust — a legal graph state the schema permits, in which two live requests were sent before validation refused the comparison; the planner now calls `GraphFacts.identity_roles`, so the stricter rule applies before anything is sent (`test_pipeline_e2e`, 2) · D-REV-6 `--categories` was unvalidated, so a mistyped category scored nothing and still exited 0 under `--fail-on-false-positive`; the flag is now closed to the scored set and the gate also fails on an unscored confirmation or a REFUTED real vulnerability (`test_discovery_benchmark`, 6). Each fix was mutation-checked: undoing it makes exactly the matching test fail.

**Docs/CI** — README roadmap heading with literal `\n`; README evaluator command failed without `--allow-missing`; stale register · D-CI-1 (found by the first Linux compatibility run) the real-browser auth test *errored* instead of skipping when the Playwright package was installed without a Chromium binary; a shared probe now launches a browser and skips, or fails when `WITHERHOARD_REQUIRE_BROWSER=1` (set by the CI `test` job so a broken Chromium install cannot pass by skipping) — `test_support` · D-CI-2 the advisory `pip-audit` job showed a red check on findings; it now publishes them to the job summary and annotates a warning · D-CI-3 third-party actions, the container test image and the tools CI installs by name (`pip-audit`, the benchmark job's `@anthropic-ai/claude-code`) were floating references; they are now pinned to commit SHAs, a digest and exact versions, and `tests/test_ci_pins.py` (14 tests) fails on any floating one — its install check was run against the workflow as it stood before the pins and flagged exactly the two floating installs.

## 5. Deliberately not implemented

After a safety stop during this work I did **not** build exploit-oriented probe or payload machinery: no SSRF callback/canary listener, no XSS breakout probe or context classifier, no intentionally vulnerable multi-class lab. At the time, SQLi/XSS/SSRF hypotheses were generated and recorded `INCONCLUSIVE` with a structured request for specialist testing, and counted as *not executed*.

**Since then** (explicit, scoped authorization; see `CHANGELOG.md`), the pipeline executors were built with the same restraint: reflection sends one benign, non-executing markup probe and escalates to a real browser execution observation only once injection is already established; sqli sends one well-known, non-destructive boolean pair and declines to trust the oracle when the endpoint simply echoes the payload back; ssrf orchestrates an operator-run, already-configured callback (`core/security_testing.load_marker_matched_callback_events`) and never stands up or hosts a listener itself. None of them invent a payload class, a listener, or a vulnerable lab that did not already exist. See `core/pipeline/strategies.py` for the exact bounds of each and item 1 in §7.

## 6. Remaining limitations and risks

* Container isolation is verified on one runtime only (Docker 28.0.4, cgroup v2, GitHub-hosted Ubuntu 24.04); rootless Docker, Podman and cgroup v1 hosts are untested, and a host that ignores cgroup limits would be caught by the same tests. The egress firewall template has never been applied to a host.
* The subprocess backend is not a sandbox. `RLIMIT_AS` can stop Go tools from starting; the process limit is relative to the user's current task count and approximate.
* `cryptography` is held to the 50.x line (`>=50.0.0,<51.0.0`): the floor clears four advisories reported by the audit (see §1), and the cap keeps the next major version out until CI has tested it. The audit is advisory and does not block merges.
* Only the two authorization classes have automated executors that can reach a *confirmed* finding unconditionally. Reflection has an automated executor whose ceiling is `INCONCLUSIVE` on its own: it establishes whether injected markup survived, which is not proof that it executes, and only a resolved browser execution observation can carry it further (see `docs/EXPLOIT_VALIDATION.md`). SQL injection (one boolean pair, declined when the endpoint echoes the payload) and SSRF (an operator-run callback, never REFUTED on absence) also have automated executors now, each deliberately narrower than "test this endpoint" -- see `core/pipeline/strategies.py`. Legacy validation records written before the evidence chain are never reported as vault-verified.
* Tool binaries are not version-probed. GitHub Actions are pinned to commit SHAs, the CI container test image to a digest, and the tools CI installs by name to exact versions (`pip-audit==2.10.1`; `@anthropic-ai/claude-code@2.1.326`, the release the registry tagged `stable` when it was pinned); `tests/test_ci_pins.py` fails on any floating reference. **Nothing is hash-locked:** an exact version fixes the tool, not the packages it pulls in, and the Python dependencies are pinned by version or range, not by hash. The checker recognises `pip install` and `npm install` only — not `npx`, `pipx`, `apt-get` (the OS packages added by `playwright install --with-deps` come from the runner's mirror) or `curl | sh`. Pins do not update themselves — refresh them deliberately; Dependabot is not enabled, and its `github-actions` ecosystem would not see an inline `run:` pin anyway.
* The `agent-benchmark` job is gated (repository variable plus API-key secret) and has not been run in CI. The recent `@anthropic-ai/claude-code` releases (2.1.199 – 2.1.332) all declare `engines.node >= 22.0.0`, while the job sets up Node 20, whose scheduled end of life was April 2026. npm warns about an engines mismatch by default rather than failing, but this is **unverified**: the Node version was left unchanged because the job cannot be exercised without the secret.
* The control plane (scope, authorization, window, object ownership) is the operator's attestation. A manager and its SQLite connection belong to one thread.
* Two classes are named `ToolRegistry` (`core/workers/tools.py` worker allow-list, `core/tools/registry.py` layered over it) and `core/validation.py` (finding schema) sits beside `core/validation_engine/` (exploit validation): layered, not duplicated, but a naming hazard left unchanged.
* README/docs line endings are mixed (`core.autocrlf=true`); git normalises on commit.

## 7. To resume

1. ~~Decide separately whether, and how, to automate SQLi/XSS/SSRF checks (needs an explicit design and authorization review).~~ Done: reflection shipped first (browser-execution confirmation, see above); sqli (boolean-pair, reflection-confound check) and ssrf (operator-callback orchestration) followed, each scoped through an explicit operator authorization decision before any code was written. See `CHANGELOG.md` and `core/pipeline/strategies.py`.
2. Try the container isolation tests on rootless Docker or Podman, and apply the egress ruleset on a host.
3. Decide whether to enable Dependabot for the pinned actions and whether hash-locking the CI tools is worth the upkeep; run the gated agent-benchmark job once and reconcile its Node version with the package's `engines`.
4. Commit and open PRs only when asked (no AI attribution lines, per the project's convention).
5. The capability gaps that are now the top of the list are registered in
   [`CAPABILITY_AUDIT.md`](CAPABILITY_AUDIT.md) §5, items 9–12, rather than duplicated here:
   input locations other than the query string (#9 — **partly closed**: query, form and JSON
   bodies are now placed by `core/request_shape.py` and sent through the broker under an operator
   approval; headers, cookies, path, nested JSON and multipart remain), technique breadth inside
   the connected classes (#10), the classes with no code at all — XXE, NoSQL, file upload, mass
   assignment, authentication/session, OAuth/OIDC, JWT (#11), and a container-based benchmark
   against a real application, which is blocked on a container runtime (#12).
6. The evidence & artifact program is now measured by one real engagement against the local
   vulnerable lab — see [`LAB_ENGAGEMENT.md`](LAB_ENGAGEMENT.md) for what it established and,
   more usefully, the list of paths it did not reach. The two new entries in
   [`CAPABILITY_AUDIT.md`](CAPABILITY_AUDIT.md) §5 (#17 the gap-reporting paths no engagement has
   taken, #18 `independently_validated` packages and the two unproduced retest outcomes) are what
   is left before those subsystems are `lab_verified` without qualification.
