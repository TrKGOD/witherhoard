# Granular Testing Coverage Intelligence

Status: **`lab_verified`** in part — covered by `tests/test_coverage_intelligence.py` (58 tests),
exercised end to end by `tests/test_engagement_end_to_end.py`, and **measured** by one real
engagement against the vulnerable lab (`docs/LAB_ENGAGEMENT.md`, re-run by
`tests/test_lab_engagement.py`): 137 cells written by the ordinary entrypoint, all 63 conclusions
traced to a logged broker request *and* a verified validation record, 62 facets each naming its
execution, 0 invariant violations, and 7 gap proposals all selected by the live planner and
executed — one of them confirming a defect the hypothesis generator cannot reach.

Not verified, and so still `implemented_unverified`: the **`identity` and `business_logic`
dimensions**, which have never held a cell because the lab declares neither identities nor
business-logic nodes; and the `NOT_TESTED`, `PLANNED`, `RUNNING`, `BLOCKED` and `NEEDS_OPERATOR`
states at rest — so the never-tested-surface, blocked and needs-operator gap reports have rendered
nothing in a real engagement. Until that run, **no engagement had ever written a coverage cell
at all**: `AdaptivePlanner` accepted a ledger and `AssessmentPipeline` never passed one.

## The question it answers

Before this layer, "coverage" meant *hypothesis* counts: how many the planner generated and how
many ran. That cannot answer the question a pentest report has to answer — **which parts of the
attack surface were actually tested, for what, as whom, and what was never touched**.

`core/coverage/` is a **ledger of cells**. One cell is:

```text
(dimension, subject_type, subject_key, vulnerability_class, identity)
```

which is the grain the planner already works at, so no new vocabulary was invented. It is a
**projection**, written from events the rest of the framework already produces:

| Source | What it writes |
|---|---|
| The Attack Graph (`declare_surface`) | Every discovered element becomes a cell at `NOT_TESTED` |
| `generate_candidates` / the planner loop (`sync_from_hypotheses`) | Class cells at `PLANNED` / `RUNNING` |
| Executions and validation (`record_hypothesis_outcome`, `record_outcome`) | The outcome, with the execution and validation record behind it |
| The regression engine | A retest's outcome, superseding an earlier conclusion only with a record behind it |

There is **no second planner**. `CoverageIntelligence.proposals()` produces *gap proposals* that
the existing `AdaptivePlanner` turns into ordinary hypotheses through
`candidate_from_proposal`, subject to the same policy, budget and scope checks as any other.

## The four dimensions

| Dimension | Subject types (`core/coverage/model.py` `DIMENSIONS`) |
|---|---|
| `attack_surface` | host, service, origin, route, endpoint, method, parameter, input_location, technology, form, api_operation |
| `identity` | identity, role, privilege_level, auth_state, tenant, object_ownership, function_access |
| `vulnerability_class` | endpoint, parameter, api_operation, function_access, object_ownership, workflow |
| `business_logic` | business_function, workflow, trust_boundary, high_value_operation, state_transition |

A `vulnerability_class` cell is one of those subjects crossed with a class and, where the test
needs one, an identity.

## The nine states

```text
NOT_TESTED  PLANNED  RUNNING  TESTED  SUPPORTED  REFUTED  INCONCLUSIVE  BLOCKED  NEEDS_OPERATOR
```

Two invariants hold, enforced **both** in Python (`CoverageLedger._apply`, the single chokepoint
for every state change) and in SQLite (migration 020 triggers, as a last line against an
out-of-band writer):

1. **A conclusion requires an execution.** `TESTED`, `SUPPORTED` and `REFUTED` are refused
   unless the cell's `executed` flag is set. `record_outcome` raises on API misuse; the
   hypothesis-sync path downgrades an executor's unexecuted "conclusion" to `INCONCLUSIVE` with
   reason `conclusion_without_execution`.
2. **`executed` is a ratchet.** Once something ran against a cell, no later write can claim
   nothing did.

`coverage_events` is append-only (update and delete are refused) and records every transition
with its actor, reason, execution and validation record.

### What is a gap

Everything that is not a cell with an executed, conclusive outcome:

* `NOT_TESTED` — discovered and never tried. **Discovery is not testing.**
* `PLANNED` — proposed and not executed. **A proposed test is not coverage.**
* `BLOCKED` / `NEEDS_OPERATOR` — refused by policy or waiting on a human. It stays *visible*.
* `INCONCLUSIVE` — a test ran and answered nothing. It consumed effort, so it is still a gap.

`counts()["total"]` reports `items`, `executed`, `concluded` and `gaps`, and the reporting
engine's executive headline carries `conclusive` and `gaps` side by side. The framework will not
say "we tested everything" on the strength of a plan.

## Facet rollup

When a class cell concludes with an execution, `rollup_facets` marks the endpoint, method,
parameter, input-location and identity cells it touched as `TESTED`. That gives
`untested_attack_surface()` **one** honest answer to "did anything run here?", derived from the
`executed` flag alone, instead of two derivations that can disagree. The rollup lives inside
`_apply`, guarded by `dimension == vulnerability_class`, which also makes recursion impossible,
and it skips a target already executed or conclusive so repeat syncs add no event noise.

## Gap ranking and proposals

`gaps()` ranks by a transparent score: the subject's importance, the class weight, whether the
endpoint is state-changing, how many attempts it has already had, and whether a parameter looks
probeable.

`proposals()` is deliberately **narrow**:

* only cells with no hypothesis attached — it never re-proposes work the planner has in hand;
* only the five classes a parameter name can decide
  (`sqli`, `xss`, `path_traversal`, `open_redirect`, `ssti`), using
  `core.probes.parameter_hint`, so it exploits the `MAX_PROBED_PARAMETERS` cap instead of
  brute-forcing every class against every endpoint;
* `ssrf` is **never** auto-proposed: it needs an operator-run out-of-band listener, so the gap
  is reported and left to the operator;
* capped per planner cycle by `PlannerBudget.coverage_proposals_per_cycle` (default 5).

CLAUDE.md's rule against brute-force expansion is why this is a ranked, evidence-led proposer
rather than a matrix filler.

## Classes with no automation

`MANUAL_CLASSES` in `core/coverage/model.py` is the list of vulnerability classes this framework
has **no executor or oracle** for, derived from `core/pipeline/strategies.py` rather than
written by hand. They are reported under `classes_without_automation` and named in the report's
limitations, so an untested class appears as a named gap instead of as silence. Today they
include `authentication`, `session_management`, `oauth2`, `oidc`, `jwt`,
`multi_tenant_isolation`, `horizontal_privilege_escalation`, `vertical_privilege_escalation`,
`mfa_workflow`, `xxe`, `nosql_injection`, `file_upload`, `mass_assignment` and
`security_header`. The eight classes with automation are `object_authorization`,
`function_authorization`, `sqli`, `reflected_input`, `open_redirect`, `path_traversal`, `ssti`
and `ssrf`.

(`session_management`, `jwt`, `oauth2` and `oidc` have deterministic *oracles* — see
`docs/EXPLOIT_VALIDATION.md` — but nothing in the planner reaches them, so they remain gaps for
coverage purposes. `docs/CAPABILITY_AUDIT.md` §2.2 records them as `implemented_disconnected`.)

## Reading the ledger

| Query | Answers |
|---|---|
| `endpoints_discovered_but_untested()` | Surface with nothing executed against it |
| `endpoints_tested_for(class)` | Which endpoints were tested for one class |
| `classes_for_endpoint(key)` | Which classes were considered, and which never were |
| `parameters_untested()` | Inputs nothing exercised |
| `identity_coverage()` / `authorization_coverage()` | Which identities and authorization grains were tested |
| `business_logic_coverage()` | Workflows and trust boundaries |
| `untested_attack_surface()` | Everything discovered with nothing executed, by subject type |
| `inconclusive()` / `blocked()` / `needs_operator()` | The gaps that cost something |
| `by_endpoint()` / `by_vulnerability_class()` | The two report tables |
| `report()` | The block the Reporting Engine embeds |

## Schema (migration 020)

* `coverage_items` — one row per cell, unique on
  `(engagement_id, dimension, subject_type, subject_key, vulnerability_class, identity)` with
  `''` sentinels for the two optional columns (SQLite treats NULLs as distinct, so a sentinel is
  what makes the uniqueness real), plus five indexes.
* `coverage_events` — append-only transition log.
* Triggers: finding and validation-record engagement consistency; a conclusion requires an
  execution (insert and update); `executed` is a ratchet; events cannot be updated or deleted.

## What it does not do

* It does not decide what to test. The planner does, and the ledger records what happened.
* It does not write from a report. Building a report is read-only
  (`tests/test_engagement_end_to_end.py::SourceOfTruthTests`).
* It does not infer a conclusion from a task's completion. A completed task whose test never
  executed leaves the cell a gap.
