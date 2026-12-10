-- Artifact management: a logical organization layer over the existing Evidence Vault.
--
-- The vault (core/evidence.py) stays the only place bytes live and the only integrity
-- authority: content-addressed storage under .local/evidence/<engagement_id>/<sha256><ext>,
-- SHA-256 in `evidence.sha256`, optional AES-256-GCM. Nothing here copies a byte or
-- recomputes a digest. `artifacts` adds the *catalogue*: category, display name, provenance,
-- collection state and relationships, with `evidence_id` pointing at the stored bytes when
-- there are any.
--
-- Why a separate table rather than more columns on `evidence`:
--   1. An artifact can exist *without* bytes. `proposed_not_executed` and `missing` are the
--      two states the evidence protocol needs most (a drafted request that was never sent;
--      evidence a finding requires and nobody collected), and `evidence` cannot represent
--      either -- every row there has a local_path and a digest.
--   2. `evidence.finding_id` is single-valued, and one artifact may legitimately support
--      several findings (the same authorization response pair supports the BOLA finding and
--      the tenant-isolation finding). `artifact_findings` is the many-to-many that
--      `evidence.finding_id` cannot be without rewriting it -- and rewriting it would break
--      the ownership checks in `store._validate_evidence_refs`.
--
-- Strictly additive: no existing table is rebuilt, no existing row is rewritten, no existing
-- column changes meaning. An engagement created before this migration simply has no
-- artifacts until one is registered; `evidence` keeps working exactly as before, and
-- `backfill_from_evidence` (core/artifacts/store.py) can catalogue historical rows on demand
-- without touching them.
--
-- Logical paths are NOT stored. They are derived from (category, finding, execution, package)
-- by core/artifacts/model.logical_path, so they cannot go stale and cannot become a second
-- source of truth for where an artifact belongs. See docs/ARTIFACT_MANAGEMENT.md.

-- 1. The artifact catalogue.
CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    -- The stored bytes, when they exist. NULL for proposed_not_executed and missing.
    evidence_id TEXT REFERENCES evidence(evidence_id),
    category TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    display_name TEXT NOT NULL,
    original_filename TEXT,
    media_type TEXT,
    description TEXT,
    -- collected: authentic bytes exist in the vault.
    -- proposed_not_executed: drafted (a request template, a plan); never run. NOT proof.
    -- missing: required but not collected; the honest state for a gap.
    -- redacted_copy: sanitized derivative; `derived_from_artifact_id` names the original,
    --   which is never overwritten.
    -- generated: produced by this framework (a reproduction script, a manifest). Being
    --   generated is never evidence that anything was reproduced.
    -- validated: bytes a validation record was computed on, with evidence_verified.
    collection_status TEXT NOT NULL CHECK(collection_status IN (
        'collected','proposed_not_executed','missing','redacted_copy','generated','validated')),
    execution_id TEXT,
    task_id TEXT,
    -- A supporting artifact of another (a response beside its request, a screenshot of a step).
    parent_artifact_id TEXT REFERENCES artifacts(artifact_id),
    -- The original a redacted_copy was derived from. Provenance for sanitized derivatives.
    derived_from_artifact_id TEXT REFERENCES artifacts(artifact_id),
    source_agent TEXT,
    source_tool TEXT,
    provenance_json TEXT NOT NULL DEFAULT '{}',
    captured_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_artifacts_engagement_category
    ON artifacts(engagement_id, category);
CREATE INDEX IF NOT EXISTS idx_artifacts_evidence ON artifacts(evidence_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_execution ON artifacts(engagement_id, execution_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_task ON artifacts(engagement_id, task_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_status
    ON artifacts(engagement_id, collection_status);
-- One catalogue entry per stored artifact: registering the same evidence twice is a bug,
-- not two artifacts.
CREATE UNIQUE INDEX IF NOT EXISTS idx_artifacts_one_per_evidence
    ON artifacts(evidence_id) WHERE evidence_id IS NOT NULL;

-- An artifact must not point at evidence from another engagement, and must not claim to hold
-- bytes it has no evidence row for (nor claim to hold none while naming one).
CREATE TRIGGER IF NOT EXISTS artifacts_evidence_engagement_insert
BEFORE INSERT ON artifacts
WHEN NEW.evidence_id IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM evidence
                 WHERE evidence_id=NEW.evidence_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'artifact evidence must belong to the same engagement');
END;

CREATE TRIGGER IF NOT EXISTS artifacts_evidence_engagement_update
BEFORE UPDATE OF evidence_id, engagement_id ON artifacts
WHEN NEW.evidence_id IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM evidence
                 WHERE evidence_id=NEW.evidence_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'artifact evidence must belong to the same engagement');
END;

-- A state that asserts stored bytes needs an evidence row; a state that asserts none must not
-- have one. This is what stops a drafted request being catalogued as collected proof.
CREATE TRIGGER IF NOT EXISTS artifacts_status_requires_evidence_insert
BEFORE INSERT ON artifacts
WHEN (NEW.collection_status IN ('collected','redacted_copy','generated','validated')
      AND NEW.evidence_id IS NULL)
  OR (NEW.collection_status IN ('proposed_not_executed','missing')
      AND NEW.evidence_id IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'artifact collection_status contradicts the presence of stored evidence');
END;

CREATE TRIGGER IF NOT EXISTS artifacts_status_requires_evidence_update
BEFORE UPDATE OF collection_status, evidence_id ON artifacts
WHEN (NEW.collection_status IN ('collected','redacted_copy','generated','validated')
      AND NEW.evidence_id IS NULL)
  OR (NEW.collection_status IN ('proposed_not_executed','missing')
      AND NEW.evidence_id IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'artifact collection_status contradicts the presence of stored evidence');
END;

-- Parent and derivation links stay inside one engagement.
CREATE TRIGGER IF NOT EXISTS artifacts_parent_engagement_insert
BEFORE INSERT ON artifacts
WHEN NEW.parent_artifact_id IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM artifacts
                 WHERE artifact_id=NEW.parent_artifact_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'parent artifact must belong to the same engagement');
END;

CREATE TRIGGER IF NOT EXISTS artifacts_derived_engagement_insert
BEFORE INSERT ON artifacts
WHEN NEW.derived_from_artifact_id IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM artifacts
                 WHERE artifact_id=NEW.derived_from_artifact_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'derived artifact must belong to the same engagement');
END;

-- An execution named by an artifact must be this engagement's execution.
CREATE TRIGGER IF NOT EXISTS artifacts_execution_engagement_insert
BEFORE INSERT ON artifacts
WHEN NEW.execution_id IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM executions
                 WHERE execution_id=NEW.execution_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'artifact execution must belong to the same engagement');
END;

-- 2. Artifact to finding: many-to-many, because one artifact may support several findings.
CREATE TABLE IF NOT EXISTS artifact_findings (
    artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    -- supporting: contributes to the claim. required: the finding's evidence contract needs
    -- this artifact type. context: background that does not substantiate the claim.
    role TEXT NOT NULL DEFAULT 'supporting'
        CHECK(role IN ('supporting','required','context','refuting')),
    justification TEXT,
    linked_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(artifact_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_artifact_findings_finding
    ON artifact_findings(finding_id, role);
CREATE INDEX IF NOT EXISTS idx_artifact_findings_engagement
    ON artifact_findings(engagement_id);

-- Both sides, and the row itself, must name the same engagement. An artifact from engagement
-- A can never be linked to a finding in engagement B.
CREATE TRIGGER IF NOT EXISTS artifact_findings_engagement_insert
BEFORE INSERT ON artifact_findings
WHEN NOT EXISTS (SELECT 1 FROM artifacts
                 WHERE artifact_id=NEW.artifact_id AND engagement_id=NEW.engagement_id)
  OR NOT EXISTS (SELECT 1 FROM findings
                 WHERE finding_id=NEW.finding_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'artifact and finding must belong to the same engagement');
END;

-- 3. Artifact to artifact, for relationships that are not parentage or derivation.
CREATE TABLE IF NOT EXISTS artifact_relationships (
    artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
    related_artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    relationship TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(artifact_id, relationship, related_artifact_id)
);
CREATE INDEX IF NOT EXISTS idx_artifact_relationships_related
    ON artifact_relationships(related_artifact_id, relationship);

CREATE TRIGGER IF NOT EXISTS artifact_relationships_engagement_insert
BEFORE INSERT ON artifact_relationships
WHEN NOT EXISTS (SELECT 1 FROM artifacts
                 WHERE artifact_id=NEW.artifact_id AND engagement_id=NEW.engagement_id)
  OR NOT EXISTS (SELECT 1 FROM artifacts
                 WHERE artifact_id=NEW.related_artifact_id AND engagement_id=NEW.engagement_id)
  OR NEW.artifact_id = NEW.related_artifact_id
BEGIN
    SELECT RAISE(ABORT, 'artifact relationship must join two distinct artifacts in one engagement');
END;

-- 4. Artifact to validation record: which artifacts a validation was computed on. The record
--    itself already stores its own evidence hashes (migration 014); this is the catalogue's
--    view of the same link, so a finding manifest can show which artifacts are validated.
CREATE TABLE IF NOT EXISTS artifact_validation_records (
    artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
    record_id TEXT NOT NULL REFERENCES validation_records(record_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    role TEXT NOT NULL DEFAULT 'evidence',
    created_at TEXT NOT NULL,
    PRIMARY KEY(artifact_id, record_id)
);
CREATE INDEX IF NOT EXISTS idx_artifact_validation_record
    ON artifact_validation_records(record_id);

CREATE TRIGGER IF NOT EXISTS artifact_validation_records_engagement_insert
BEFORE INSERT ON artifact_validation_records
WHEN NOT EXISTS (SELECT 1 FROM artifacts
                 WHERE artifact_id=NEW.artifact_id AND engagement_id=NEW.engagement_id)
  OR NOT EXISTS (SELECT 1 FROM validation_records
                 WHERE record_id=NEW.record_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'artifact and validation record must belong to the same engagement');
END;
