# Lab engagement: measuring the evidence & artifact program

Status: **measured** — the run below is what moved parts of Roadmap 3 from
`implemented_unverified` to `lab_verified` in `docs/IMPLEMENTATION_STATUS.md`. Everything the run
did not reach is named in [What this run did not establish](#what-this-run-did-not-establish) and
stayed at its previous maturity.

The Roadmap 3 subsystems — artifact management, reproduction packages, granular coverage
intelligence, regression testing, the four authentication oracles and the reporting integration —
were unit-tested and never *measured*. Nothing drove them through the scope-enforcing broker and
the ordinary planner entrypoint at once, and the coverage ledger in particular was reachable from
its own tests alone: `AdaptivePlanner` had accepted a ledger since the subsystem landed and
`AssessmentPipeline` never passed one, so **no real engagement had ever written a coverage cell**.

```bash
python scripts/run_lab_engagement.py
python scripts/run_lab_engagement.py --browser                 # measures the reflection classes
python scripts/run_lab_engagement.py --json-out .local/lab-engagement/record.json
python scripts/run_lab_engagement.py --require-all-claims      # non-zero unless all four hold
```

Nothing below the lab's own request handler is mocked. The harness is
`core/benchmark/lab_engagement.py`; `tests/test_lab_engagement.py` drives one engagement and
asserts the claims, so a regression in any of the four subsystems fails the suite rather than
waiting for someone to re-read this file.

## The four claims

Each is measured against the loopback lab only, and each is a chain the harness walks row by row
in the engagement's own database rather than a count it trusts.

1. **The coverage ledger is written from genuine broker executions and validation records.**
   Every cell that reached a conclusion is traced: cell → `coverage_items.last_execution_id` →
   `executions.external_ref` → a row in `active_request_log` with its response status → a
   validation record that verifies. A cell reaches `executed` and then a conclusion because work
   ran, not because a test called `record_outcome`.
2. **A coverage gap is proposed, selected by the live planner, and executed.** The proposal comes
   from `core/coverage/intelligence.py`, competes on score with ordinary generated candidates
   through the same deterministic policy gate, and is executed by the real executor.
3. **A reproduction package is generated from vault evidence and then executed through the
   broker**, so it moves `generated` → `executed`, and the `executed` state reaches the report.
4. **One finding retests `FIX_VERIFIED` against a patched lab and one `STILL_PRESENT` against the
   unpatched lab**, with the original evidence and package version intact afterwards.

## What had to change before the run could happen

The run found five defects. Each is a case of a subsystem that passed its unit tests and did not
survive a real engagement, which is the result the measurement existed to produce.

| What broke | Why the unit tests missed it | Fix |
|---|---|---|
| No engagement wrote a coverage cell at all | `AdaptivePlanner` takes a `coverage_ledger`; every test passed one and `AssessmentPipeline` never did | `core/pipeline/runner.py` builds one by default (`coverage=False` opts out) |
| Every SQL-injection cell on a reflecting endpoint named `task:<task_id>`, which resolves in no table | the planner's pseudo-reference only appears when one hypothesis spans several executions | `CoverageLedger._execution` resolves a task reference to that task's most recent execution, and drops anything the engagement does not own |
| 28 surface facets were marked `TESTED` naming no execution | `rollup_facets` was always called with an explicit `execution_id` in tests | it falls back to the cell's own `last_execution_id` |
| The `reflection_confound` branch reported no execution id | the branch is reached only by a target that echoes its input | `_execute_sqli` reports `execution_id` and `execution_ids`; `record_hypothesis_outcome` reads either |
| 89 conclusive coverage events re-recorded a state the cell already had, each without a validation record | one sync per test; the planner re-folds every hypothesis every cycle | `sync_from_hypotheses` skips an unchanged hypothesis and counts it |
| `regression_tests.retest_evidence_refs_json` was empty for every real retest | every test built a request with a flat `evidence_refs` key; no real caller does | `core/regression/engine._evidence_refs` reads the `evidence` role → reference mapping too |

Two additions to the lab itself were needed, both deliberate and both kept out of the scored
tables so the discovery benchmark's numbers are untouched:

* **`/archive`** (`WIDE_ROUTE`) — six parameters, one sink. The gap proposer exists for the inputs
  a probe budget leaves untested, and on the lab's original thirteen routes **there were none**: no
  endpoint had more parameters than `MAX_PROBED_PARAMETERS`, so `CoverageIntelligence` had nothing
  to propose and claim 2 could not be measured at all. The route makes the gap honestly — the one
  parameter that reaches the sink (`page`) is rank 12 of the `path_traversal` hint list and the cap
  is four, so the generator cannot reach it and only a coverage proposal can.
* **`PatchableVulnerableLabHandler`** — a retest has to meet a *remediated* target, not a different
  one, or the regression engine refuses it as out of scope and proves nothing. The handler serves
  the already-correct twin behind the same origin, port and URL.

## The run

`--browser` (a real headless Chromium), 2026-12-08. The deterministic parts of the run are
identical without a browser; the difference is the two reflection findings, which cannot be
confirmed without an observed execution.

```
  [PASS] 1_coverage_ledger_from_real_executions
  [PASS] 2_gap_proposal_selected_and_executed
  [PASS] 3_reproduction_package_generated_then_executed
  [PASS] 4_retest_fix_verified_and_still_present

requests through the broker : 137
validated findings          : 7 of 7
coverage cells              : 137 total, 134 executed, 63 concluded, 74 gaps
concluded cells traced to a broker request and a verified record: 63 of 63
facet cells traced to a broker request: 62
coverage-gap proposals      : 7 emitted, 7 selected, 7 executed, 1 confirmed
reproduction package        : generated -> executed (curl)
--confirm-authorized gate   : refused as designed
retests                     : patched /go=FIX_VERIFIED, reverted /go=REGRESSION_DETECTED,
                              unchanged /download=STILL_PRESENT
runtime                     : 36.674s
```

### Claim 1 — coverage from real work

| Measurement | Result |
|---|---|
| Coverage cells | 137 (134 executed, 63 concluded, 74 gaps) |
| Concluded cells traced to a logged broker request **and** a verified validation record | 63 of 63 |
| Facet cells marked `TESTED` with no execution behind them | 0 (62 traced) |
| Ledger executions tied to a logged broker request | 133 of 133 |
| Conclusive events carrying a validation record | 63 of 63 |
| Conclusive events re-recording a state the cell already had | 0 |
| Invariant violations (a conclusion without an execution; a broken `executed` ratchet) | 0 |
| Coverage bookkeeping failures during the engagement | 0 |

### Claim 2 — a gap proposed, selected and executed

Seven proposals over two planner cycles, all seven selected and executed:

| Cycle | Proposed |
|---|---|
| 0 | `sqli@page`, `sqli@template`, `path_traversal@document`, `path_traversal@page`, `ssti@template` |
| 1 | `xss@page`, `xss@template` |

`path_traversal@page` is the one that mattered: **SUPPORTED**, with a validated finding behind it,
on a parameter the hypothesis generator produced no candidate for
(`generator_classes_on_the_sink_parameter: []` against 16 generated hypotheses on that route). The
other six were refuted or inconclusive and produced no false positive — a proposal is a test to
run, not a finding.

### Claim 3 — a package generated, then executed

`generated` → `executed`, format `curl`, version 1, 2 source artifacts, 6 generated artifacts,
`evidence_sufficient: true`, `missing_evidence: []`. The execution was one brokered `GET` returning
302, recorded with its own execution id and two evidence references. Afterwards: record intact,
generated artifacts valid, source artifacts unchanged, still usable for retest. The `coverage`
report renders `{"executed": 1}` and not "GENERATED ONLY".

The rendered `curl.sh` was run **without** `--confirm-authorized`: exit code 2, "Refusing to send",
and it printed the request it would have sent. The `generated` → `executed` transition itself was
performed by re-sending the package's recorded requests through the broker, which is what the
subsystem documents `executed` to mean; the script's own sending path was deliberately not used.

### Claim 4 — a fix verified, a defect still present

| Retest | Outcome | Finding status after |
|---|---|---|
| `/go` patched | `FIX_VERIFIED` | `resolved` |
| `/go` reverted | `REGRESSION_DETECTED` | `validated` |
| `/download` untouched | `STILL_PRESENT` | `validated` |

The second and third are the distinction a report cannot make without persisted history, and they
are different facts here rather than two readings of one. Every history row: `history_integrity:
true`, `scope_status: verified`, a validation record, named evidence references that verify, and
(where the finding had a package) `package_integrity: verified` at version 1. The original proof
survived all three: original record unchanged and still present, original package still verifying,
sources unchanged, still version 1.

### Scoring against the answer sheet

37 cells scored of 57 declared, **0 false positives** and **0 disagreements** with the answer
sheet. `xss` reached 2 true positives and 2 inconclusive with a browser; without one it scores 2
false negatives and 4 inconclusive, by construction rather than by measurement. 272 artifacts were
re-verified at the package checkpoint with 0 failures and 0 unverifiable, and the report's final
inventory holds 284 with 0 integrity failures. No fixture content appeared in any rendered report.

## What this run did not establish

A passing claim says what ran. It says nothing about the code around it that the run never
reached, and `core.benchmark.lab_engagement.not_exercised` prints these with every report so a
green run is never mistaken for a blanket endorsement:

* **The NEVER-TESTED surface report.** The whole registered surface was probed, so
  `untested_attack_surface` was empty and that reporting path rendered nothing.
* **The blocked-gap path.** No test was refused by policy in this engagement.
* **The needs-operator gap path.** Nothing here required operator approval.
* **The `executed` ratchet refusing a backwards transition.** No attempt was made to un-execute a
  cell, so the guard was never invoked in anger — only its unit tests cover it.
* **The downgrade of an executor conclusion that never ran.** Every conclusion this run recorded
  already had an execution behind it.
* **Two of the four coverage dimensions.** `identity` and `business_logic` have never held a
  cell: the lab declares no identities, roles, tenants or business-logic nodes, so those cells
  were never created and nothing about them was measured.
* **Five of the nine coverage states.** `NOT_TESTED`, `PLANNED`, `RUNNING`, `BLOCKED` and
  `NEEDS_OPERATOR` were never held by a cell at rest, which is the same fact as the three gap
  reports above rendering nothing.
* **The `independently_validated` reproduction state.** A package reached `executed` and no
  further, so the third state remains `implemented_unverified`.
* **Four of the six artifact collection states**, the `parent_artifact_id` /
  `derived_from_artifact_id` chains, `verify_manifest`, and the logical-tree export in
  `core/artifacts/export.py` — the run produced only `collected` and `generated` artifacts, used
  no derivation chain, and called neither of those two functions.
* **`RETEST_BLOCKED` and `RETEST_INCONCLUSIVE`** were not produced by a real retest.
* **Only the `single`-request shapes retest automatically.** This was a larger gap when the
  measurement was first run: nothing in the engagement flow initiated a retest at all, the
  retests here were driven by the harness, and `PipelineExecutor.retest_probe` had only the
  harness and its tests for callers, so the engine judged a retest correctly and never noticed a
  fix. `core/regression/stage.py` closed that (`docs/CAPABILITY_AUDIT.md` §3 #5) and this
  measurement was re-run through it, so every retest recorded here was initiated by the
  production stage, which recovered each finding's hypothesis on its own. What remains is the
  shape limit: a BOLA, BFLA, SQLi or SSRF finding is selected, reaches the executor and is
  skipped with its reason recorded. Those classes still need an operator to retest them.
* **The four authentication oracles.** Nothing in the planner reaches them, so the engagement
  could not exercise them even in principle. They stay `implemented_disconnected`
  (`docs/CAPABILITY_AUDIT.md` §2.2); wiring a path is separate work.
* **14 vulnerability classes have no executor or oracle** and were not tested at all:
  authentication, file upload, horizontal privilege escalation, JWT, mass assignment, MFA
  workflow, multi-tenant isolation, NoSQL injection, OAuth 2.0, OIDC, security headers, session
  management, and two more. They are reported as gaps, which is the honest answer.
* **The real crawler projects no parameter nodes.** Only OpenAPI operations and HTML forms become
  parameter nodes, so the engagement supplies the lab's parameters the way the discovery benchmark
  already does. Nothing in this run measures parameter discovery.
* **Loopback only, synthetic data only.** Nothing here says anything about a real target, a real
  scope, or a target that rate-limits, authenticates or fails.

## Where the evidence lives

The engagement's database, reports, rendered package and `record.json` are written under
`.local/lab-engagement/` (and `.local/lab-engagement-browser/` for the browser run), which is
ignored by Git. They are engagement evidence: the measurements above and the harness are committed,
the evidence is not.
