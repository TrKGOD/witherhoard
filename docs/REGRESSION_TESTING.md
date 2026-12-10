# Regression Testing Engine

Status: **`lab_verified`** in part — covered by `tests/test_regression_testing.py` (39 tests),
exercised end to end by `tests/test_engagement_end_to_end.py`, and **measured** by three real
retests through the broker (`docs/LAB_ENGAGEMENT.md`): `FIX_VERIFIED` against a patched lab,
`REGRESSION_DETECTED` once the same route was reverted, and `STILL_PRESENT` against a defect
nobody touched. Every history row came out integrity-verified with its scope re-verified, its
package integrity verified, a validation record and named evidence that verifies; the original
record, evidence and package version were intact afterwards.

All three were **initiated by `core/regression/stage.py`**, which is the part that makes this a
measurement of the framework rather than of the harness. The first run of this measurement had to
drive `retest_probe` and `RegressionTester` itself, and that is how it found that nothing in the
engagement flow ever initiated a retest: the engine judged a retest correctly and never noticed a
fix (`docs/CAPABILITY_AUDIT.md` §3 #5, now resolved). The stage closed it, the measurement was
re-run through it, and `tests/test_lab_engagement.py` asserts that every retest in the run came
from it.

Not verified, and so still `implemented_unverified`: **`RETEST_BLOCKED`** and
**`RETEST_INCONCLUSIVE`**, which no real retest has produced — each needs a target that goes out
of scope or answers ambiguously mid-retest. The lab is patched by
`PatchableVulnerableLabHandler`, which serves an already-correct twin behind the same origin,
port and URL; a real remediation is not that tidy.

## What it adds, and what it reuses

Retesting already existed: `core/validation_engine/lifecycle.py::retest_finding` re-validates a
finding from fresh evidence through the same independent validation path as the original claim.
`core/regression/` does **not** replace it and does **not** introduce a second finding state
machine. It wraps that call with the three things a retest needs to be meaningful:

1. **Preconditions.** Four conditions each leave the finding exactly as it was.
2. **History.** An append-only, integrity-hashed record of every retest.
3. **The distinction only history can make.** A fix that never worked and a verified fix that
   has broken again are different facts.
4. **A caller** (`core/regression/stage.py`). Without it the other three were unreachable in an
   engagement. See [Who asks for a retest](#who-asks-for-a-retest).

```text
STILL_PRESENT        the finding was validated, the retest still supports it. It was never fixed.
REGRESSION_DETECTED  the fix was verified once (status `resolved`) and the retest supports the
                     finding again. This is a new fact, and it reaches the executive summary.
FIX_VERIFIED         the retest refutes the finding. The fix holds, as of this evidence.
INCONCLUSIVE         a retest ran and answered nothing.
BLOCKED              no retest ran. The finding is unchanged and the fix is unverified.
```

Telling `STILL_PRESENT` from `REGRESSION_DETECTED` requires the *earlier* outcome to still be on
record, which is what `regression_tests` is for.

## Who asks for a retest

`core/regression/stage.py::RetestStage` owns one decision -- *which findings are worth retesting
now* -- and delegates everything else. `AssessmentPipeline.run` calls it after the planning loop
(`retest=True` by default); `AssessmentPipeline.retest_findings(finding_ids=[...])` asks for
specific ones. A bookkeeping failure in the stage is recorded and returned, never raised: the
planner's result is not forfeit because a retest could not be selected.

```text
pipeline.run()
  -> planning loop (unchanged)
  -> RetestStage.run()
       due(): findings in state `resolved` with no retest from `resolved` in the history
       hypothesis_for(finding): the earliest validation record naming a hypothesis
       PipelineExecutor.retest_probe(hypothesis)      fresh evidence, through the broker
       RegressionTester.retest(finding, request, ...) preconditions, then the validator
```

**Automatically, only a claimed fix.** A `resolved` finding that has never been retested is the
one case where retesting unasked is clearly right: somebody has said this is fixed, and checking
that against the target is what this subsystem is for. Retesting every `validated` finding on
every cycle was rejected -- it re-attacks findings that were just proved, spends the engagement's
request budget on work nobody asked for, and **never terminates**, because a `FIX_VERIFIED`
retest leaves a `resolved` finding `resolved`. The due rule reads the append-only history
(`regression_tests.original_finding_status`) rather than a new flag, so it cannot drift from what
actually happened.

**A gap is recorded, never guessed.** A finding whose retest cannot be planned is skipped with
its reason, and the finding is left exactly as it was: no history row, no status change, no
record. The reasons an operator will actually see:

```text
no_hypothesis_recorded_for_this_finding   nothing links the finding to a hypothesis to re-plan
no_single_request_retest_for:<class>      the class needs more than one request (BOLA, BFLA,
                                          SQLi, SSRF); only `single` shapes retest automatically
proposer_is_this_stages_validator         the retest validator proposed the finding
not_a_retestable_finding                  an id that is not a validated, reported or resolved
                                          finding of this engagement
<any reason `retest_probe` gives>         no probeable parameter, a templated path, an endpoint
                                          that is not read-only, and so on
```

A skip writes no history, so a blocked finding stays due and visible as a gap. That costs nothing
-- no request is sent -- and an unretestable claimed fix is exactly what an operator needs to see.

**The retest's validator is not the finding's proposer.** The stage judges under
`regression-retest-validator`, distinct from the pipeline's `adaptive-planner`;
`retest_finding` refuses a retest by the proposing agent, and that rule is not weakened here.

**One precondition depends on the caller.** `RegressionTester` accepts `generator=None`, and with
none every package reads as `absent` -- so `reproduction_package_no_longer_verifies` can never
fire. The stage therefore builds a `ReproductionGenerator` itself. A caller that forgot would
leave that control present in the history and absent in fact, which is why
`tests/test_retest_stage.py::PreconditionReachabilityTests` tampers with a package's source
evidence and requires the retest to come back `BLOCKED`.

### The one lifecycle change

`core/validation.py::FINDING_TRANSITIONS` gained exactly one edge:

```python
"resolved": {"retest_pending"}
```

`resolved` was previously terminal, so a regression could not be recorded at all. Nothing else
in the state machine changed, and `retest_finding` now accepts a `resolved` finding and returns
`REGRESSION_DETECTED` when its disposition comes back SUPPORTED.

## The four blocking preconditions

`_blocking_reason`, in order:

| Reason | Why |
|---|---|
| `asset_no_longer_in_scope` | The finding's asset is no longer inside the engagement's scope. Scope is re-checked at retest time, not inherited from the original test |
| `reproduction_package_no_longer_verifies` | The package's record or its source evidence drifted. Retesting from a package that is not what it was proves nothing |
| `state_changing_retest_requires_operator_approval` | A state-changing request needs explicit, per-request operator approval. The engine never auto-replays one |
| `previous_retest_execution_awaiting_reconciliation` | An earlier retest's execution is `INTERRUPTED` or `RECONCILIATION_REQUIRED`. A request may already have reached the target, so nothing is silently retried |

A blocked retest **persists a history row** (outcome `BLOCKED`, with the reason) and returns
without touching the finding's status. If the execution ledger cannot be read, that counts as a
block: an unreadable ledger is not a green light.

## History (migration 021)

`regression_tests` is append-only — update and delete are refused by trigger — and each row
records:

| Column | Holds |
|---|---|
| `sequence` | 1, 2, 3 … per finding, unique with the engagement |
| `original_finding_status` / `finding_status_after` | The lifecycle transition this retest caused |
| `original_validation_record_id` / `new_validation_record_id` | The record that confirmed it then, and the one that judged it now |
| `original_package_id` / `original_package_version` / `package_integrity` | Which reproduction package was used, at which version, and whether it still verified (`verified` / `failed` / `absent`) |
| `scope_status` | `verified` / `refused` / `not_checkable` |
| `state_changing` / `approved_state_change` | What was asked for, and what was approved |
| `retest_execution_ids_json` / `retest_evidence_refs_json` | The ledger executions and the evidence they produced |
| `outcome` / `outcome_reason` | One of the five outcomes, and why |
| `requested_by` / `validator_provenance_json` | Who asked, and who judged |
| `integrity_hash` | SHA-256 over the row, so a rewrite is detectable |

Two more triggers enforce what the outcomes mean: a conclusive outcome requires a validation
record, and `REGRESSION_DETECTED` requires a previously verified fix.

> **The original proof is never overwritten.** A history row *references* the original
> validation record and the original package version; it does not copy or replace them.
> Reproduction packages are versioned and the old version is kept, so the evidence that
> supported the finding in March is still there in September.

## Coverage

A retest's conclusion updates the coverage ledger, and only ever with a validation record behind
it (`record_outcome(..., supersede=True)`). That is how a cell concluded `REFUTED` in one
engagement can become `SUPPORTED` again when a regression is found, without weakening the rule
that a conclusion requires an execution.

## Reporting

`RegressionTester.report()` is the block the Reporting Engine embeds: a summary by outcome, the
findings with regressions, the blocked retests with their reasons, and per finding an ordered
history naming the record, the package, the scope status and whether the history row's own
integrity still verifies. A regression after a verified fix also reaches the **executive**
summary, because it changes what somebody has to decide; a blocked retest reaches the
limitations, because an unverified fix must not read as a verified one.

## What it does not do

* It does not validate anything itself. `FindingValidator` / `ExploitValidationEngine` judges the
  evidence, as for any other claim, and the proposer-is-not-the-validator rule still applies.
* It does not auto-replay state-changing requests, ever.
* It does not retry an interrupted execution.
* It does not schedule retests. There is no continuous monitoring here, by design: Witherhoard
  is an execution-oriented penetration-testing framework, and a retest is something an operator
  asks for.
