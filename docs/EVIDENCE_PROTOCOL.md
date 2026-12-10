# Evidence Collection Protocol

## Purpose
Every candidate finding should have an evidence package that lets another tester understand the claim, reproduce it safely where authorized, and distinguish observed behavior from a proposed test. Evidence quality is part of the finding's acceptance criteria, not a report-writing afterthought.

## Storage layout

Engagement artifacts stay local, never in Git. **The layout below is what the implementation
actually does**, and it is not the per-finding directory tree earlier versions of this document
described.

Bytes live once, content-addressed, in the Evidence Vault:

```text
.local/evidence/<engagement_id>/<sha256-of-stored-bytes><suffix>
```

Where an artifact *belongs* is a **logical** path, derived in the database by
`core.artifacts.model.logical_path` and rooted at `engagements/<engagement_id>/`
(executions, findings, reproduction packages, imports, reports). One artifact can appear in
several findings' manifests; it is still one row and one file. The full tree, the path
precedence rules and the schema are in [ARTIFACT_MANAGEMENT.md](ARTIFACT_MANAGEMENT.md).

A **manifest is derived on every call** from `artifacts`, `artifact_findings`, `evidence` and
`validation_records` (`core.artifacts.manifest`). There is no `manifest.json` that the framework
maintains as a second source of truth; one is written only by an explicit export
(`core.artifacts.export`), for handing a package to someone else, and
`verify_manifest()` can later check an exported copy against current state.

Preserve originals. A sanitized copy is a **new** `redacted_copy` artifact carrying a
`redacted_from` relationship to the retained original; nothing is overwritten and nothing is
silently relabelled.

## Required evidence categories
- **Screenshots:** capture the relevant application state and result, with enough surrounding context to identify the behavior. Use numbered names such as `01-request-context.png` and `02-observed-impact.png`. Do not crop away context needed to interpret the result.
- **HTTP request:** save a minimal sanitized raw request suitable for Burp Repeater when applicable.
- **curl command:** save a minimal command-line reproduction when applicable. Quote shell values safely and use placeholders for secrets; do not include live credentials.
- **HTTP response:** preserve status, relevant headers, and the smallest body excerpt that substantiates the claim. Retain raw originals in approved local storage and redact report copies.
- **Reproduction notes:** list prerequisites, exact steps, expected behavior, observed behavior, cleanup (if applicable), and environment details.

## Evidence state vocabulary

Six states, as implemented in `core.artifacts.model`:

- `collected`: authentic artifact exists and was supplied/collected.
- `proposed_not_executed`: a request or procedure was drafted but not run.
- `missing`: evidence is required but has not been collected.
- `redacted_copy`: sanitized derivative of a retained original.
- `generated`: produced by this framework — a reproduction script, a PoC document. **Generation
  is not execution**, and a generated file is never evidence that the vulnerability was
  reproduced.
- `validated`: a validation record that itself verified these bytes against the vault judged
  this artifact. Reached only through `mark_validated`, never inferred.

Never label a proposed request as collected. Never invent screenshots, responses, timestamps, or successful reproduction outcomes. If collection status cannot be established, use `missing` and explain the limitation.

An evidence gap is reported as a gap. `missing_for_finding()` reports both what was explicitly
booked as `missing` and what `core.evidence_contracts.CLASS_REQUIREMENTS` requires but no
substantiating artifact provides, and the reporting engine carries both per finding.

## Reproduction package

Generated packages are produced by `core.reproduction` — see
[REPRODUCTION_PACKAGES.md](REPRODUCTION_PACKAGES.md) for the `generated` →
`executed` → `independently_validated` states, the one-format-per-class rule, and the
environment placeholders that keep credentials out of generated files. The generator has no
network transport at all, and every executable file it renders refuses to send anything until
invoked with `--confirm-authorized`.

The exploitation-agent should provide:
1. Sanitized curl command, if applicable.
2. Raw HTTP request suitable for Burp Repeater, if applicable.
3. Prerequisites and numbered reproduction steps.
4. Expected versus observed behavior, with observed behavior grounded only in authentic artifacts.
5. Screenshot capture plan: filename, capture point, and what must be visible.
6. Evidence manifest entries and outstanding gaps.

Use synthetic test data and the least intrusive proof that demonstrates the issue. Do not include destructive, persistent, stealthy, denial-of-service, bulk-extraction, or real-user-data actions.

## Independent validation
The validation-agent checks the evidence independently:
- Confirm the target/asset and request context are within the exact assigned scope.
- Compare request, response, and screenshots for consistency.
- Check that the evidence demonstrates the claimed condition and impact, not merely that a request was sent.
- Flag missing context, altered/cropped images, unsupported claims, unredacted secrets, and contradictory artifacts.
- A request template without authentic execution evidence cannot validate a finding.

## Active HTTP capture
The active-testing-agent can execute only operator-reviewed JSON request manifests pinned by SHA-256 in an active task. The HTTP broker validates engagement and task scope, resolves and pins destination IPs, rejects out-of-scope/private destinations unless explicitly listed, revalidates redirects, enforces one concurrent request and at most one request per second, caps timeouts and response size, and stores best-effort redacted request/response evidence in the local vault. It supports GET, HEAD, OPTIONS, and POST only when the request manifest carries timestamped operator approval and the engagement explicitly permits `state-changing-http`. Other write methods, uploads, scanners, and browser automation are not implemented.

The broker is not a sandbox and does not verify the legal authorization document itself. The operator must attest to written authorization, exact scope, and rules using the approval command. Run the framework in an isolated environment with outbound network policy. Screenshots remain a manual capture step.

## Retesting

A retest goes through `core.regression` — see [REGRESSION_TESTING.md](REGRESSION_TESTING.md).
The original validation record and the original reproduction package version are *referenced*
by the retest history, never overwritten, so the evidence that supported a finding months ago is
still there when the fix is checked.

## Report requirements
The reporting-agent includes only approved evidence references, labels unexecuted request templates, adds screenshot captions, and discloses evidence gaps. Keep evidence and manifests in `.local/`, which is ignored by Git.

Every free-text field a report carries — a finding's title, description, impact, preconditions
and validation notes, and an artifact's display name and description — passes through
`core.redaction` as the report is assembled, in every format. That filter catches a secret
written beside the name of what it is; an unlabelled credential in free text is not detectable,
so do not park one in a note.
