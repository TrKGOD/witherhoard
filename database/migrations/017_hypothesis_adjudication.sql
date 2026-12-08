-- Phase 10: independent adjudication of shared hypotheses.
--
-- The validation engine already maps evidence to SUPPORTED / REFUTED / INCONCLUSIVE for a
-- *finding* and refuses to let a proposer validate its own. This table records the equivalent
-- judgement for a hypothesis published on the discovery bus by one specialist and corroborated
-- (or refuted) by another, together with the execution provenance of both sides: the agent, the
-- provider and model that produced the reasoning, the originating task, and the evidence hashes.
-- Without that provenance a "confirmed" verdict cannot be attributed, and a fabricated or
-- misattributed corroboration would be indistinguishable from a real one.
--
-- Strictly additive: no existing table or column is altered.

CREATE TABLE IF NOT EXISTS hypothesis_adjudications (
    adjudication_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    hypothesis_key TEXT NOT NULL,
    asset TEXT,
    -- Confirmed: independently corroborated with verified evidence.
    -- Likely: corroborated, but not independently or not with verified evidence.
    -- Inconclusive: nothing corroborates it yet.
    -- Rejected: independently refuted with verified evidence.
    verdict TEXT NOT NULL CHECK(verdict IN ('confirmed','likely','inconclusive','rejected')),
    reason TEXT NOT NULL,
    proposed_by TEXT NOT NULL,
    proposer_session_id TEXT,
    proposer_task_id TEXT,
    proposer_provider TEXT,
    proposer_model TEXT,
    corroborated_by TEXT,
    corroborator_session_id TEXT,
    corroborator_task_id TEXT,
    corroborator_provider TEXT,
    corroborator_model TEXT,
    independent INTEGER NOT NULL DEFAULT 0,
    evidence_verified INTEGER NOT NULL DEFAULT 0,
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    provenance_json TEXT NOT NULL DEFAULT '{}',
    integrity_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hypothesis_adjudications_key
    ON hypothesis_adjudications(engagement_id, hypothesis_key);
CREATE INDEX IF NOT EXISTS idx_hypothesis_adjudications_verdict
    ON hypothesis_adjudications(engagement_id, verdict);
