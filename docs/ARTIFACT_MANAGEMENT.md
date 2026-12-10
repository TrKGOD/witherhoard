# Artifact Management Architecture

Status: **`lab_verified`** in part — the layer, its invariants and its manifests are covered by
`tests/test_artifact_management.py`, exercised end to end by
`tests/test_engagement_end_to_end.py`, and **measured** by one real engagement
(`docs/LAB_ENGAGEMENT.md`): 272 artifacts across five categories re-verified mid-run with
**zero** integrity failures and none unverifiable, 284 in the report's final inventory with zero
failures, 26 artifact↔finding links over seven findings, 12
`generated_from` provenance rows, and an inventory derived from `engagement_manifest` rendered in
all six report types.

Not verified, and so still `implemented_unverified`: four of the six **collection states** (only
`collected` and `generated` occurred), the `parent_artifact_id` / `derived_from_artifact_id`
chains, which no row in the run used, and **`verify_manifest`** and the logical-tree export in
`core/artifacts/export.py`, which the engagement never called.

## What this layer is, and what it is not

`core/evidence.py` (the Evidence Vault) keeps **bytes**. It is content-addressed: a captured
artifact is stored once, at
`.local/evidence/<engagement_id>/<sha256-of-stored-bytes><suffix>`, with its SHA-256, capture
time, capturing agent and redaction flag in the `evidence` table. Capturing the same bytes twice
writes one file. Optional AES-256-GCM encryption binds the ciphertext to the engagement id as
additional authenticated data. The vault deliberately knows nothing about what an artifact *is*,
and `evidence.finding_id` can name only one finding.

`core/artifacts/` adds the layer the vault leaves out: **what an artifact is, where it belongs,
and what it substantiates**. It is a catalogue, not a second store.

> **Nothing in this layer copies evidence bytes.** A logical path says where an artifact
> *belongs*; the bytes stay at their single content-addressed location. The only place bytes are
> written a second time is an explicit export (`core.artifacts.export`), which materializes a
> tree into a directory the operator names, for handing to someone else.

### The modules

| Module | Responsibility |
|---|---|
| `core/artifacts/model.py` | The category vocabulary, the six collection states, and `logical_path()` — a pure function from (category, origin) to a path |
| `core/artifacts/store.py` | `ArtifactStore`: the catalogue, its relationships and its queries. Transactional and engagement-scoped |
| `core/artifacts/manifest.py` | Manifests, derived from persisted records on **every** call |
| `core/artifacts/export.py` | Materialize a logical tree once, into a named directory |

## Schema (migration 018)

| Table | Holds |
|---|---|
| `artifacts` | One row per catalogued artifact: category, type, display name, collection state, `evidence_id` (null for a gap), execution/task origin, derivation and parent links, source agent, provenance |
| `artifact_findings` | The many-to-many link an artifact needs, with a **role** (`required`, `supporting`, `context`, `refuting`) and who linked it. This is what `evidence.finding_id` could not express. A `refuting` artifact is material that argues *against* the finding, and it is kept |
| `artifact_relationships` | `redacted_from`, `derived_from`, `supersedes`, `reproduces`, `same_execution` — the provenance edges |
| `artifact_validation_records` | Which validation record judged which artifact |

Four kinds of trigger back the Python invariants, as a last line against an out-of-band writer:

* every cross-table reference must stay inside one engagement (`artifacts` ↔ `evidence`,
  `artifact_findings` ↔ `findings`, `artifact_relationships`, `artifact_validation_records`);
* a substantiating collection state (`collected`, `redacted_copy`, `generated`, `validated`)
  requires an `evidence_id`, and `missing` / `proposed_not_executed` must not have one;
* a parent, a derivation source and an execution must belong to the same engagement.

## The logical layout

The tree below is **derived**. It exists in the catalogue as paths computed by `logical_path()`;
it is written to disk only by an explicit export.

```text
engagements/<engagement_id>/
├── reconnaissance/
├── enumeration/
├── attack-surface/
├── executions/<execution_id>/
│   ├── requests/
│   ├── responses/
│   ├── browser/
│   └── tool-output/
├── findings/<finding_id>/
│   ├── evidence/
│   │   ├── requests/ responses/ screenshots/ authorization/ authentication/ validation/
│   │   └── evidence/            # supporting material
│   └── reproduction/<package_id>/
│       ├── scripts/
│       └── <poc package files>
├── imports/
├── reports/
└── validation/
```

Path precedence, highest first:

1. a reproduction artifact belongs to its package, under the finding it reproduces;
2. an artifact explicitly placed in a finding's evidence subtree, if its category belongs there;
3. an artifact produced by an execution belongs under that execution;
4. otherwise, the category's own engagement-level subtree.

Rule 3 before rule 2 is deliberate: **evidence keeps the path of the execution that produced
it**, and each finding's manifest *references* it. Nothing is copied, so nothing can diverge. One
artifact can appear in several findings' manifests; it is one row and one file.

## Collection states

Six, each meaning something a report must be able to say:

| State | Meaning | Substantiates a finding? |
|---|---|---|
| `collected` | Authentic bytes exist in the vault | yes |
| `proposed_not_executed` | A request or procedure was drafted and never run | **no** |
| `missing` | Required and not collected. An honest gap, with a description | **no** |
| `redacted_copy` | A sanitized derivative, linked to its retained original | yes |
| `generated` | Produced by this framework (a reproduction script, a PoC document) | **no** |
| `validated` | A validation record verified *these* bytes | yes |

`generated` is the state this layer exists to keep separate. **A generated reproduction script is
never evidence that the vulnerability was reproduced**, and every manifest says so in the
document itself (`GENERATED_NOTE`).

`validated` is reached only through `mark_validated(artifact_id, record_id)`, which requires a
validation record of the same engagement whose own `evidence_verified` flag is set. A collection
state is never inferred.

## Manifests

`engagement_manifest(store)` and `finding_manifest(store, finding_id)` rebuild from
`artifacts`, `artifact_findings`, `evidence`, `findings` and `validation_records` on every call.

* **They are not a source of truth.** Regenerating one after the database changes produces the
  new truth rather than reconciling two copies of the old one. Nothing in `manifest.py` writes.
* **Integrity is reported, not asserted.** With a vault, each stored artifact's SHA-256 is
  re-verified at manifest time and recorded per artifact. Without one, the manifest records that
  verification *did not run* (`null`) instead of implying it passed.
* **Collection state is never flattened.** Each of the six appears as itself, and the summary
  counts them separately.
* **No bytes, no secrets.** An entry carries references, hashes, categories and states. Every
  free-text field (`display_name`, `description`, a finding's `preconditions`) passes through
  `core.redaction` on the way out, and the engagement's `authorization_reference` is never
  included.

`verify_manifest(store, manifest)` checks a previously exported manifest against current state,
so a package handed over last month can be compared with the engagement now.

## Evidence gaps

`missing_for_finding(finding_id)` answers "what is this finding's evidence missing?" from two
sources, deliberately kept apart:

* `recorded_missing` — what somebody explicitly booked as `missing`;
* `unmet_requirements` — computed from `core.evidence_contracts.CLASS_REQUIREMENTS` against the
  artifact types actually present **in a substantiating state**.

So a finding whose package holds only a generated script and a drafted request is reported as
lacking the artifact types the class requires, not as covered. `evidence_complete` is false
whenever either source is non-empty, and the reporting engine surfaces it per finding.

## Security properties

| Property | Where it is enforced |
|---|---|
| SHA-256 verification preserved | `EvidenceVault.verify`, re-run by `ArtifactStore.verify` / `verify_all` and at manifest time |
| Optional encryption preserved | The vault's AES-256-GCM path is untouched; the catalogue records the algorithm per artifact |
| Path traversal and symlinks | `logical_path` validates every display name; the vault refuses unsafe components, a `.local` symlink, and any path escaping the project root. Export refuses a destination outside the directory the operator named |
| No credential in a manifest | Every free-text field goes through `core.redaction`; `set-cookie` is redacted before capture, so cookie values are not in the evidence to begin with |
| Never silently redacted | A `redacted_copy` is a **new** artifact with a `redacted_from` relationship to the retained original. The original is never overwritten or re-labelled |
| Imported artifacts are untrusted | An import is a `scanner_import` / `operator_file` artifact with its source agent recorded; size limits, extension allow-list and byte limits are the vault's, and nothing in the catalogue parses an import as instructions |
| Metadata decides nothing | No scope, authorization or policy check reads this layer. Scope lives in the engagement record and the broker; identities and roles live in the control plane |

### Known limitation: redaction detects labelled secrets

`core.redaction` finds a secret that is written beside the name of what it is
(`Authorization: …`, `token=…`, `password=…`, `sessionid=…`, a cookie header, a recognised key
shape). An unlabelled string in operator free text — a bare password in a gap description — is
**not** detectable by any filter, and this framework does not claim to catch it. The mitigation
is procedural: descriptions and reproduction notes are written for a reader, not as a place to
park credentials.

## Backfill and cataloguing

* `backfill_from_evidence()` catalogues vault evidence that predates this layer, as `collected`,
  attributing it to `artifact-backfill`. It infers category from `evidence_type` only, and never
  invents a finding link.
* `catalogue_execution(execution_id)`, `catalogue_task(task_id)` and
  `catalogue_evidence(evidence_ids)` are the pipeline's entry points.
* `register_capture(vault, …)` captures and catalogues in one transaction, which is how new
  artifacts should arrive.

## Export

`export_finding_package(store, finding_id, destination)` and
`export_engagement_inventory(store, destination)` write the logical tree once, into a directory
the caller names, together with the derived manifest. This is the **only** place bytes are
duplicated, and it is an explicit operator action. The export refuses to leave its destination
root, caps the file count and total bytes it will write, and records an artifact with no stored
bytes (`missing`, `proposed_not_executed`) in the manifest's `not_written` list rather than
writing an empty file for it.

`export_engagement_inventory` writes the manifest and a flat index of stable references, not
every artifact's bytes: an engagement holds more evidence than belongs in one handover folder.
