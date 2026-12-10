-- Regression history: every retest of a finding, and what it was compared against.
--
-- `FindingValidator.retest_finding` already drove the existing finding state machine from a fresh
-- validation record and refused an unapproved state-changing retest. What it could not do was
-- answer the questions a reader of a report actually has months later:
--
--   * was this fix ever verified, and has it broken again since? (FIX_VERIFIED followed by a
--     later SUPPORTED is a REGRESSION, not the same thing as a fix that never worked);
--   * which reproduction package was the retest carried out from, and did that package still
--     verify at the time;
--   * which execution produced the retest evidence, and which validation record judged it;
--   * who ran it, and what the finding's state was before and after.
--
-- None of that was persisted anywhere: the finding's status was overwritten in place and the
-- previous validation record was simply no longer the latest one. This table is the missing
-- history, and it is append-only for the same reason the evidence vault is content-addressed --
-- a retest that erases the original proof is worthless as proof.
--
-- The original evidence and the original reproduction package are NOT copied here, and nothing
-- in this migration overwrites either: a regression row references the package version and the
-- validation record that were current when the retest ran, and both remain readable afterwards.
-- Package versioning (migration 019) is what makes that reference stable.
--
-- Strictly additive. Nothing here is required for an engagement that never retests a finding.

CREATE TABLE IF NOT EXISTS regression_tests (
    regression_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    -- 1-based, per finding: the retest's place in that finding's history.
    sequence INTEGER NOT NULL,
    -- What the finding was before this retest, and what it became. Both recorded because the
    -- difference between them is the regression story.
    original_finding_status TEXT NOT NULL,
    finding_status_after TEXT,
    -- The record that established the finding originally, and the one this retest produced.
    original_validation_record_id TEXT,
    new_validation_record_id TEXT,
    -- The reproduction package the retest was carried out from, at the version it then had.
    original_package_id TEXT,
    original_package_version INTEGER,
    -- verified: the package's own record and every artifact it derives from still verify.
    -- failed: it no longer verifies, so it cannot establish what the original conditions were.
    -- absent: the finding has no package (it predates the generator, or none was generated).
    package_integrity TEXT NOT NULL DEFAULT 'absent'
        CHECK(package_integrity IN ('verified','failed','absent')),
    -- refused: the asset is no longer in the engagement's scope, so nothing may be retested.
    -- not_checkable: the finding's asset is not a host or URL this check can parse; the broker
    -- still enforces scope on every request that produced the retest evidence.
    scope_status TEXT NOT NULL DEFAULT 'not_checkable'
        CHECK(scope_status IN ('verified','refused','not_checkable')),
    state_changing INTEGER NOT NULL DEFAULT 0,
    approved_state_change INTEGER NOT NULL DEFAULT 0,
    retest_execution_ids_json TEXT NOT NULL DEFAULT '[]',
    retest_evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    outcome TEXT NOT NULL CHECK(outcome IN (
        'FIX_VERIFIED','STILL_PRESENT','REGRESSION_DETECTED','INCONCLUSIVE','BLOCKED')),
    outcome_reason TEXT,
    requested_by TEXT NOT NULL,
    validator_provenance_json TEXT NOT NULL DEFAULT '{}',
    integrity_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, finding_id, sequence)
);

CREATE INDEX IF NOT EXISTS idx_regression_finding
    ON regression_tests(engagement_id, finding_id, sequence);
CREATE INDEX IF NOT EXISTS idx_regression_outcome
    ON regression_tests(engagement_id, outcome, created_at);

-- A retest belongs to the same engagement as the finding it retests, and as the record that
-- judged it. Without these a cross-engagement id could be written straight into the history.
CREATE TRIGGER IF NOT EXISTS regression_finding_engagement
BEFORE INSERT ON regression_tests
WHEN NOT EXISTS (SELECT 1 FROM findings
                 WHERE finding_id=NEW.finding_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'a regression test must belong to its finding''s engagement');
END;

CREATE TRIGGER IF NOT EXISTS regression_record_engagement
BEFORE INSERT ON regression_tests
WHEN NEW.new_validation_record_id IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM validation_records
                 WHERE record_id=NEW.new_validation_record_id
                   AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'a regression test''s validation record must belong to the same engagement');
END;

CREATE TRIGGER IF NOT EXISTS regression_package_engagement
BEFORE INSERT ON regression_tests
WHEN NEW.original_package_id IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM reproduction_packages
                 WHERE package_id=NEW.original_package_id
                   AND engagement_id=NEW.engagement_id
                   AND finding_id=NEW.finding_id)
BEGIN
    SELECT RAISE(ABORT, 'a regression package must belong to the same engagement and finding');
END;

-- A conclusion about a fix requires a validation record. BLOCKED and INCONCLUSIVE are the two
-- outcomes that may stand without one, because neither claims anything about the vulnerability.
CREATE TRIGGER IF NOT EXISTS regression_conclusion_requires_record
BEFORE INSERT ON regression_tests
WHEN NEW.outcome IN ('FIX_VERIFIED','STILL_PRESENT','REGRESSION_DETECTED')
 AND NEW.new_validation_record_id IS NULL
BEGIN
    SELECT RAISE(ABORT, 'a regression conclusion requires a validation record');
END;

-- A regression that was detected means this finding was verified fixed at some earlier point.
-- Claiming one without that history in the table would make the distinction meaningless.
CREATE TRIGGER IF NOT EXISTS regression_detected_requires_a_verified_fix
BEFORE INSERT ON regression_tests
WHEN NEW.outcome = 'REGRESSION_DETECTED'
 AND NOT EXISTS (SELECT 1 FROM regression_tests
                 WHERE finding_id=NEW.finding_id AND engagement_id=NEW.engagement_id
                   AND outcome='FIX_VERIFIED')
 AND NEW.original_finding_status <> 'resolved'
BEGIN
    SELECT RAISE(ABORT, 'REGRESSION_DETECTED requires an earlier verified fix for this finding');
END;

-- History is history: a retest never rewrites or removes an earlier one.
CREATE TRIGGER IF NOT EXISTS regression_tests_no_update
BEFORE UPDATE ON regression_tests
BEGIN SELECT RAISE(ABORT, 'regression history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS regression_tests_no_delete
BEFORE DELETE ON regression_tests
BEGIN SELECT RAISE(ABORT, 'regression history is append-only'); END;
