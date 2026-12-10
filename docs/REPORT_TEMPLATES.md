# Report Templates

**Component G, template reference.** The templates (`core/reporting/templates.py`) turn a
`ReportContext` into a structured dict that renderers consume. They carry a `template_version`
(`TEMPLATE_VERSION`, currently `1.1`), so a stored report stays interpretable as the schema
evolves. 1.1 added the evidence-driven sections below; every 1.0 key is still in place, so a
consumer keyed to 1.0 still works. Every template shares a base of `report_type`, `template_version` and `engagement`
(with the authorization reference redacted), and every confirmed section is built **only** from
validated, integrity-verified findings.

## Shared limitations block

Every human-facing template carries a `limitations` list stating, in the report itself, that
hypotheses/observations/rejected/pending findings are not confirmed, that scanner candidates are
leads, that evidence integrity is re-verified at report time (failures excluded), and that
authorization/scope/policy must be confirmed separately by the operator.

To that, `_coverage_limitations` adds what the engagement's own ledgers establish — coverage
gaps, blocked tests, vulnerability classes with no automation, findings whose evidence package is
incomplete, reproduction packages generated but never executed, regressions after a verified fix,
and blocked retests. These are **derived**, not written by hand, so a gap cannot be omitted by
forgetting to mention it.

## Templates

### `technical`
The full engineering report.

| Key | Meaning |
|---|---|
| `confirmed_findings` | validated, integrity-verified findings (title, severity, vulnerability class, asset/method/parameter, description, impact, preconditions, `validated_by`, validation record ids, per-evidence hashes) |
| `excluded_findings` | findings dropped at report time, each with a reason (e.g. failed evidence integrity) |
| `unvalidated` | `unvalidated_findings` + `candidate_observations` + a NOT-confirmed note |
| `confirmed_count` | `len(confirmed_findings)` |
| `coverage` | the planner view: hypotheses per test class, endpoints never targeted |
| `granular_coverage` | the ledger view: by endpoint, by vulnerability class, untested attack surface, inconclusive/blocked/needs-operator cells, top gaps, classes without automation |
| `artifact_inventory` | artifact counts by category and collection state, integrity status, logical root |
| `evidence_completeness` | per finding: recorded gaps, unmet evidence-contract requirements, `evidence_complete` |
| `reproduction_packages` | per finding: package id, version, `reproduction_state` **as recorded**, execution ids, validation record, `record_intact`, `usable_for_retest`, drifted sources |
| `validation_history` | every validation record of every finding, in order, with validator provenance and record integrity |
| `regression_history` | retests per finding with outcome, transition, record, package and history integrity |
| `execution_summary` | the ledger view of what ran and what awaits operator reconciliation |

The planner view and the ledger view are kept side by side on purpose: hypothesis counts say
what the planner *did*, and the ledger says what the engagement *covered*.

### `executive`
The leadership summary — counts and headline risks, no raw evidence.

| Key | Meaning |
|---|---|
| `executive_summary` | one line: N independently validated findings in scope |
| `overall_posture` | `needs_attention` or `no_confirmed_findings` |
| `confirmed_by_severity` | severity → count, confirmed findings only |
| `key_risks` | top 5 confirmed findings (title, severity, asset) |
| `remediation_priorities` | finding ids of confirmed critical/high findings |
| `coverage_headline` | `coverage_cells`, `tests_executed`, `conclusive`, `gaps` — a gap is never rounded away |
| `regressions_detected` | finding ids whose verified fix has broken again |
| `fixes_verified` | how many retests confirmed a fix |

### `attack_surface`
What discovery mapped — `surface` holds `hosts` / `services` / `endpoints` / `routes` /
`parameters` / `technologies` (each item carries its graph **trust** tier), a `detected_observations`
count, and a `coverage_note` that discovery is not asserted complete.

### `tool_execution`
Tool activity and its honest yield.

| Key | Meaning |
|---|---|
| `tool_execution.workers` | `worker_executions` broker records (backend, status, cleanup, per-tool executions) |
| `tool_execution.by_tool` | per tool: `detected` / `candidates` / `errors` observation counts |
| `candidates_generated` | number of scanner candidates (leads, **not** findings) |
| `findings_confirmed` | number of independently validated findings |

The `candidates_generated` vs `findings_confirmed` split is deliberate: it shows how many leads a
tool produced against how many survived independent validation, without ever presenting the former
as the latter.

### `evidence_package`
A per-finding bundle for review/hand-off: for each confirmed finding, its `evidence` (ids, types,
SHA-256 hashes, redaction flag — references only, no bytes) and its `validation_records`. Integrity
is re-verified when the package is built.

1.1 adds `artifact_inventory`, `finding_manifests` (one derived manifest per confirmed finding,
carrying the logical path, collection state and integrity of every artifact),
`evidence_completeness`, `reproduction_packages`, `validation_history` and `regression_history`.
A manifest is regenerated here, never read from a stored copy — see
[ARTIFACT_MANAGEMENT.md](ARTIFACT_MANAGEMENT.md).

### `coverage`
Coverage and regression without the findings: the question an operator asks between engagements.
`granular_coverage` and `regression_history` as above, plus `hypothesis_coverage` (the planner
view) and `evidence_completeness`.

## Formats per template

All templates render through every format in `FORMATS` (`json`, `markdown`, `html`, `sarif`).
`json` serializes the whole structured dict; `markdown`/`html` are human-readable; `sarif` emits
SARIF 2.1.0 `results` for confirmed findings only (so `attack_surface`/`tool_execution`, which have
no confirmed findings of their own, render an empty SARIF run rather than fabricating results —
and so does `coverage`, whose whole subject is what was *not* established). PDF
is produced by printing the HTML — it is not a bundled format (see
[REPORTING_ENGINE.md](REPORTING_ENGINE.md)).

## Adding a template

1. Add a `build_<name>(ctx) -> dict` that starts from `_base(ctx, "<name>")` and draws confirmed
   data **only** from `ctx.confirmed_findings()[0]`.
2. Register it in `BUILDERS`.
3. Extend each renderer's per-type branch in `core/reporting/render.py` if it needs bespoke
   human-readable output (JSON/SARIF need no change).
4. Add a case to `tests/test_reporting_engine.py`, and to
   `tests/test_engagement_end_to_end.py` if the template reads a ledger (the end-to-end suite
   renders every type in every format, including against an engagement where nothing happened).
5. If the template reads free text from the database, take it from `ReportContext`, which
   redacts; do not query the tables directly from a template or a renderer.

Bump `TEMPLATE_VERSION` on any change to an existing template's shape.
