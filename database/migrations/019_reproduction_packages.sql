-- Reproduction packages: one record per generated reproduction, versioned and never rewritten.
--
-- A package is a *derived* object: its files are vaulted artifacts (migration 018, category
-- reproduction_script / poc_package, collection_status `generated`) and its inputs are the
-- artifacts it was built from, named by id and by the SHA-256 the vault holds for each. This
-- table is the record of that derivation -- what was generated, from which evidence, in which
-- state, and whether the evidence was sufficient.
--
-- `reproduction_state` is the distinction the evidence protocol needs and that nothing in the
-- repository could previously express:
--
--   generated                 -- the files exist. Nothing was run. This is NOT proof.
--   executed                  -- the package's requests were executed through the broker, and
--                                `execution_ids_json` names those executions.
--   independently_validated   -- a validation record whose own evidence_verified flag is set,
--                                produced by a validator other than the finding's proposer,
--                                judged the evidence of such an execution.
--
-- The state only ever moves forward, and only the reproduction engine moves it, from persisted
-- execution and validation records -- never from a caller's assertion. A generated package that
-- is described as a successful reproduction is the specific failure this column exists to
-- prevent.
--
-- Versioning rather than mutation: regenerating a reproduction inserts version N+1 and marks
-- version N superseded. The original package, its generated artifacts and their digests stay
-- exactly as they were, so a regression test run months later can still verify what the
-- original proof actually said.
--
-- Strictly additive: no existing table or column is touched.

CREATE TABLE IF NOT EXISTS reproduction_packages (
    package_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    version INTEGER NOT NULL CHECK(version > 0),
    vulnerability_class TEXT NOT NULL,
    -- The single format chosen for this class and reproduction shape, not every format.
    output_format TEXT NOT NULL CHECK(output_format IN (
        'python','bash','javascript','powershell','curl','http_raw','none')),
    reproduction_state TEXT NOT NULL CHECK(reproduction_state IN (
        'generated','executed','independently_validated')),
    -- 0 when the finding's evidence could not support a reproduction. The package is still
    -- recorded, with what is missing, instead of inventing the steps.
    evidence_sufficient INTEGER NOT NULL DEFAULT 0,
    missing_evidence_json TEXT NOT NULL DEFAULT '[]',
    plan_json TEXT NOT NULL DEFAULT '{}',
    -- The artifacts this package was derived from, and the digests they had at generation.
    source_artifact_ids_json TEXT NOT NULL DEFAULT '[]',
    source_evidence_hashes_json TEXT NOT NULL DEFAULT '[]',
    -- The artifacts this package produced (README, plan, script, request templates, manifest).
    generated_artifact_ids_json TEXT NOT NULL DEFAULT '[]',
    execution_ids_json TEXT NOT NULL DEFAULT '[]',
    validation_record_id TEXT REFERENCES validation_records(record_id),
    integrity_hash TEXT NOT NULL,
    generated_by TEXT NOT NULL,
    superseded_by TEXT REFERENCES reproduction_packages(package_id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(engagement_id, finding_id, version)
);

CREATE INDEX IF NOT EXISTS idx_reproduction_packages_finding
    ON reproduction_packages(engagement_id, finding_id, version);
CREATE INDEX IF NOT EXISTS idx_reproduction_packages_state
    ON reproduction_packages(engagement_id, reproduction_state);

-- The finding a package reproduces must be this engagement's finding.
CREATE TRIGGER IF NOT EXISTS reproduction_packages_engagement_insert
BEFORE INSERT ON reproduction_packages
WHEN NOT EXISTS (SELECT 1 FROM findings
                 WHERE finding_id=NEW.finding_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'reproduction package and finding must belong to the same engagement');
END;

-- A validation record attached to a package must likewise be this engagement's record.
CREATE TRIGGER IF NOT EXISTS reproduction_packages_record_engagement_update
BEFORE UPDATE OF validation_record_id ON reproduction_packages
WHEN NEW.validation_record_id IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM validation_records
                 WHERE record_id=NEW.validation_record_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'validation record must belong to the same engagement');
END;

-- `independently_validated` is meaningless without the record that justifies it. The engine
-- enforces the stronger rule (the record verified vault evidence and its validator is not the
-- finding's proposer); this is the backstop against an out-of-band writer.
CREATE TRIGGER IF NOT EXISTS reproduction_packages_validated_needs_record
BEFORE UPDATE OF reproduction_state ON reproduction_packages
WHEN NEW.reproduction_state='independently_validated' AND NEW.validation_record_id IS NULL
BEGIN
    SELECT RAISE(ABORT, 'an independently validated reproduction requires its validation record');
END;

-- A package is append-only in everything that describes what was generated. Only the state,
-- its justification and the supersession pointer may change.
CREATE TRIGGER IF NOT EXISTS reproduction_packages_immutable_derivation
BEFORE UPDATE ON reproduction_packages
WHEN NEW.version <> OLD.version
  OR NEW.finding_id <> OLD.finding_id
  OR NEW.engagement_id <> OLD.engagement_id
  OR NEW.vulnerability_class <> OLD.vulnerability_class
  OR NEW.output_format <> OLD.output_format
  OR NEW.plan_json <> OLD.plan_json
  OR NEW.source_artifact_ids_json <> OLD.source_artifact_ids_json
  OR NEW.source_evidence_hashes_json <> OLD.source_evidence_hashes_json
  OR NEW.generated_artifact_ids_json <> OLD.generated_artifact_ids_json
  OR NEW.integrity_hash <> OLD.integrity_hash
  OR NEW.created_at <> OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'a generated reproduction package is immutable; generate a new version');
END;
