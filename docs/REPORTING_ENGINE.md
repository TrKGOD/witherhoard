# Reporting Engine

**Component G.** Status: `lab_verified` for the finding and rendering paths; the artifact,
coverage and regression sections added in template 1.1 are `implemented_unverified`. Turns
persisted engagement state into technical, executive, attack-surface, tool-execution,
evidence-package and coverage reports in Markdown, HTML, JSON and SARIF. It reuses the existing validated-findings gate and the evidence vault: **only
independently validated, integrity-verified findings appear in confirmed sections**; unvalidated
findings and scanner candidates are kept separate and never presented as confirmed.

## Pipeline

```
ReportContext (normalize state) -> template builder (structured dict) -> renderer (MD/HTML/JSON/SARIF)
```

`ReportingEngine(store, project_root)` is the entry point:

- `report_types()` → the six supported types.
- `build(report_type, engagement_id)` → the structured report dict (template applied).
- `render(structured, fmt)` → a string in the chosen format.
- `generate(report_type, engagement_id, fmt)` → build + render in one call.

Unknown report types and unknown formats raise `ReportingError`. `FORMATS` is
`("json", "markdown", "html", "sarif")`.

## Normalized inputs (`core/reporting/context.py`)

`ReportContext` gathers exactly what a report needs from SQLite — nothing is recomputed in a
template or a renderer:

- `engagement()` — id, status and scope. The **authorization reference is always `[REDACTED]`**;
  it is never emitted in any report or format.
- `confirmed_findings()` → `(included, excluded)`. Only findings in status
  `validated` / `reported` / `resolved` are considered, and each one's evidence integrity is
  **re-verified at report time** via `EvidenceVault.verify(...)["valid"]`. A finding with no
  evidence, or any evidence that fails the hash check, is moved to `excluded` (with a reason) and
  never appears in a confirmed section. The included shape carries the finding's
  independently-SUPPORTED vulnerability class, `validated_by`, validation record ids, and
  per-evidence `{evidence_id, type, sha256, redacted, integrity_verified}` — references and
  hashes only, never evidence bytes.
- `unvalidated()` — findings still in `observation` / `hypothesis` / `validation_pending` /
  `needs_more_evidence`, plus `CANDIDATE` scanner observations, under an explicit
  "NOT confirmed vulnerabilities" note.
- `attack_surface()` — `host` / `service` / `endpoint` / `route` / `parameter` / `technology`
  graph nodes (with their trust tier) and a count of `DETECTED` observations, under a
  coverage-is-not-complete note.
- `tool_execution()` — `worker_executions` broker records plus observation counts grouped by tool
  (`detected` / `candidates` / `errors`).

Every free-text field passes through `core.redaction` here, at the one place the report
assembles them: a finding's title, description, impact, preconditions and validation notes, an
unvalidated finding's fields, a hypothesis's target and reason, and graph node labels and
attributes. A report is the document that leaves the engagement, and nothing stops an agent from
pasting a request that carries a token into a precondition. (The filter catches a secret written
beside the name of what it is; an unlabelled string in free text is not detectable.)

### Template 1.1: the evidence-driven sections

Each reads the owning subsystem's own query API, so there is nothing for the report and the
ledger to disagree about, and each degrades to a **stated reason** rather than to silence — an
empty section meaning "the table does not exist yet" must not look like one meaning "nothing was
found".

- `artifact_inventory()` — `core.artifacts.manifest.engagement_manifest` verbatim: counts by
  category and collection state, integrity status per artifact, and the logical root. References
  and hashes only.
- `evidence_completeness()` — per finding, the artifact layer's own answer: recorded gaps plus
  unmet `CLASS_REQUIREMENTS`. A package holding only a generated script is reported as
  incomplete.
- `finding_manifests()` — one derived manifest per confirmed finding (evidence-package report).
- `reproduction_packages()` — package references with `reproduction_state` **as recorded**,
  never upgraded: `generated` renders as "GENERATED ONLY — not run, not proof of reproduction".
  Also `record_intact`, `usable_for_retest` and any `drifted_source_artifacts`.
- `validation_history()` — every validation record of every finding, in order, with validator
  provenance and record integrity re-verified at report time. Refuted and inconclusive records
  are **kept**: a finding refuted once and supported later is a different claim from one
  supported first time.
- `coverage_intelligence()` — `CoverageIntelligence.report()`: coverage by endpoint and
  vulnerability class, the untested attack surface, inconclusive / blocked / needs-operator
  cells, the top gaps, and the classes with no automation.
- `regression_history()` — `RegressionTester.report()`: retest outcomes per finding with the
  record and package behind each, and the blocked retests with their reasons.

Building a report **writes nothing**; `tests/test_engagement_end_to_end.py::SourceOfTruthTests`
pins that, and that the report's numbers equal the ledgers' own.

## Confirmed-only guarantee

The confirmed sections of every template are built **solely** from `confirmed_findings()[0]`.
Candidates and unvalidated findings are carried only in the separate `unvalidated` block or as
counts. Concretely, this preserves non-negotiable rules 7–9 and the Component C/Phase 4 chain:

- A scanner alert (nuclei/dalfox → `CANDIDATE`) can never reach a confirmed section — it is a
  lead, counted under `candidates_generated`, nothing more.
- A finding the proposer validated but whose evidence no longer verifies is **excluded**, not
  downgraded silently — report-time integrity is independent of the stored status.
- SARIF `results` are emitted only for confirmed findings, so machine consumers inherit the same
  gate as the human-readable report.
- A **generated** reproduction package is never rendered as proof. Only
  `independently_validated` means a validator other than the proposer judged the evidence of an
  execution of that package.
- Gaps are not a footnote. Blocked tests, inconclusive cells, classes with no automation,
  incomplete evidence packages, packages generated but never executed, regressions after a
  verified fix and blocked retests each reach the report's `limitations`, derived from the
  ledgers rather than written by hand (`templates._coverage_limitations`).
- The executive summary carries `conclusive` and `gaps` side by side and names any regression
  after a verified fix, because a report that hides either misleads the person deciding what to
  do.

## Formats (`core/reporting/render.py`)

Rendering is pure (no I/O) and escapes untrusted text.

| Format | Purpose | Notes |
|---|---|---|
| `json` | full structured report | deterministic (`sort_keys`), machine-readable |
| `markdown` | human-readable report | confirmed findings, evidence hashes, limitations |
| `html` | printable report | escaped Markdown in `<pre>`; **PDF is produced by printing this** |
| `sarif` | CI / code-scanning ingest | SARIF 2.1.0, confirmed findings only |

**PDF is intentionally not a bundled format.** No headless renderer is vendored, so the engine
does not pretend to emit PDF; operators print the HTML to PDF. `render(..., "pdf")` raises
`ReportingError` and says so, rather than returning a broken or empty document.

## Vulnerability-scanner import (`core/evidence_adapters.py`)

`import_nessus(vault, engagement_id, xml_bytes, captured_by, redacted=True)` adds Nessus
(`.nessus`) to the existing SARIF / ZAP / Burp import adapters. Like the others it:

- **requires `redacted=True`** (raises `EvidenceAdapterError` otherwise) — scanner output is
  redacted before ingestion;
- captures each `ReportItem` as a `scanner_output` evidence artifact (raw output stays an
  artifact reference, never inlined into a finding);
- normalizes each item to `status="hypothesis"`, `proposed_by="vuln-scan-import-adapter"`, with
  the Nessus numeric severity mapped to `info/low/medium/high/critical`.

Imported scanner items are **hypotheses, never validated** — they still have to pass independent
validation before any reporting path will treat them as confirmed.

## Tests

`tests/test_reporting_engine.py` (9): technical report separates confirmed findings from scanner
candidates; executive summary and severity roll-up; attack-surface and tool-execution reports;
evidence package; all four renderers (Markdown contains the finding, HTML wraps it, JSON is valid
and keeps the confirmed count, SARIF is 2.1.0 with the confirmed finding's rule); **tampered
evidence is excluded from confirmed at report time**; unknown type/format raise; Nessus imports as
a hypothesis and requires redaction.

`tests/test_engagement_end_to_end.py` (30) drives one synthetic engagement through graph
declaration, coverage, execution, independent validation, the artifact catalogue, a reproduction
package and two retests, then asserts the reports: every section present; every format renders
for every type, including on an engagement where nothing happened; a generated package is never
presented as proof; a discovered-but-untested endpoint, a blocked test and a class with no
automation stay visible; a regression reaches the executive summary; tampered evidence drops the
finding from confirmed **and** shows as an integrity failure in the inventory; **no secret
reaches any report type in any format**; and building a report changes nothing.

## Report types

| Type | Carries |
|---|---|
| `executive` | Confirmed findings by severity, key risks, the coverage headline, regressions after a verified fix, fixes verified |
| `technical` | Everything: findings with evidence hashes, unvalidated material, planner and granular coverage, artifact inventory, evidence completeness, reproduction packages, validation history, regression history, execution summary, limitations |
| `attack_surface` | The discovered surface by node type and trust tier |
| `tool_execution` | Worker and tool telemetry |
| `evidence_package` | Per-finding derived manifests with logical paths, integrity, completeness, packages and history — the handover document |
| `coverage` | Coverage and regression without the findings: the between-engagements question of where the gaps are |

## Follow-ups

Wire `tool_execution` to richer broker telemetry once more real adapters run end-to-end. The
coverage and regression sections are driven by synthetic fixtures only; running them from a lab
engagement is what would move them from `implemented_unverified` to `lab_verified`.
