-- Granular testing coverage: what has actually been tested, at the grain tests are chosen.
--
-- Coverage was previously spread over four places that could not answer the same question:
-- core/subsystem_coverage.py folds operator-supplied inventory status over audit events;
-- AdaptivePlanner.coverage() counts hypotheses per test class; GraphQuery.low_coverage_endpoints()
-- reads TARGETS edges; ReportContext.investigation() re-derives a third view. None of them can say
-- "which parameters of this endpoint were examined for SQL injection, as which identity, and which
-- of those attempts actually reached the target".
--
-- A coverage item is one testable cell: (dimension, subject, vulnerability class, identity). The
-- grain matters because it is the grain at which the planner already works -- one hypothesis per
-- parameter per class (migration 015) -- so a gap here maps onto a hypothesis without inventing
-- anything.
--
-- The two distinctions this table exists to keep, and that the existing views collapse:
--
--   * `executed` is 1 only when a test really reached the target. A PLANNED item, a BLOCKED item
--     and an item whose hypothesis had no automated executor are all *gaps*, and stay visible as
--     gaps. Discovering an endpoint is not testing it, and completing a task is not covering a
--     vulnerability class.
--   * `state` is the outcome of testing, not of intent. SUPPORTED / REFUTED are conclusions;
--     INCONCLUSIVE, BLOCKED and NEEDS_OPERATOR are honest non-conclusions that remain on the gap
--     register rather than being counted as coverage.
--
-- NULL and the unique key: SQLite treats NULLs as distinct in a UNIQUE index, so a nullable
-- `vulnerability_class` would let the same cell be inserted twice. The two optional dimensions are
-- therefore stored as '' when they do not apply, and core/coverage/store.py converts between ''
-- and None at the boundary. That is the whole reason for the empty strings.
--
-- Strictly additive: no existing table or column is touched, and nothing here is required for an
-- engagement that never runs coverage accounting.

CREATE TABLE IF NOT EXISTS coverage_items (
    item_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    -- attack_surface | identity | vulnerability_class | business_logic
    dimension TEXT NOT NULL,
    -- host, service, origin, route, endpoint, method, parameter, input_location, technology,
    -- form, api_operation, identity, role, privilege_level, auth_state, tenant,
    -- object_ownership, function_access, workflow, business_function, trust_boundary,
    -- high_value_operation, state_transition. Validated in core/coverage/model.py.
    subject_type TEXT NOT NULL,
    subject_key TEXT NOT NULL,
    subject_label TEXT,
    -- The Attack Graph node this cell is about, when one exists. Not a foreign key: a coverage
    -- cell may concern a surface element the graph has not projected yet, and losing the cell
    -- because the projection is behind would hide a real gap.
    node_id TEXT,
    parent_subject_key TEXT,
    -- '' when the cell is not about a vulnerability class (a bare surface element).
    vulnerability_class TEXT NOT NULL DEFAULT '',
    -- '' when the cell is not identity-scoped.
    identity TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL CHECK(state IN (
        'NOT_TESTED','PLANNED','RUNNING','TESTED','SUPPORTED','REFUTED','INCONCLUSIVE',
        'BLOCKED','NEEDS_OPERATOR')),
    state_reason TEXT,
    -- 1 only after a request really reached the target. Never set from a proposal.
    executed INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    hypothesis_id TEXT,
    last_execution_id TEXT,
    validation_record_id TEXT,
    finding_id TEXT,
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    -- Why this cell is worth testing: asset importance, authorization sensitivity, evidence.
    -- Used to rank gaps so the planner is given the meaningful ones, not every empty cell.
    importance REAL NOT NULL DEFAULT 0.0,
    attributes_json TEXT NOT NULL DEFAULT '{}',
    first_seen_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(engagement_id, dimension, subject_type, subject_key, vulnerability_class, identity)
);

CREATE INDEX IF NOT EXISTS idx_coverage_items_state
    ON coverage_items(engagement_id, state);
CREATE INDEX IF NOT EXISTS idx_coverage_items_dimension
    ON coverage_items(engagement_id, dimension, subject_type);
CREATE INDEX IF NOT EXISTS idx_coverage_items_class
    ON coverage_items(engagement_id, vulnerability_class, state);
CREATE INDEX IF NOT EXISTS idx_coverage_items_subject
    ON coverage_items(engagement_id, subject_type, subject_key);
CREATE INDEX IF NOT EXISTS idx_coverage_items_executed
    ON coverage_items(engagement_id, executed, state);

-- Append-only history of every state change, so a coverage figure can be explained after the
-- fact: who moved this cell, from what, to what, and on the strength of which execution or
-- validation record.
CREATE TABLE IF NOT EXISTS coverage_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id TEXT NOT NULL REFERENCES coverage_items(item_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    from_state TEXT,
    to_state TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT,
    execution_id TEXT,
    validation_record_id TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_coverage_events_item
    ON coverage_events(item_id, event_id);

CREATE TRIGGER IF NOT EXISTS coverage_events_no_update
BEFORE UPDATE ON coverage_events
BEGIN SELECT RAISE(ABORT, 'coverage_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS coverage_events_no_delete
BEFORE DELETE ON coverage_events
BEGIN SELECT RAISE(ABORT, 'coverage_events is append-only'); END;

-- A coverage item belongs to one engagement, and so does anything it points at.
CREATE TRIGGER IF NOT EXISTS coverage_items_finding_engagement_insert
BEFORE INSERT ON coverage_items
WHEN NEW.finding_id IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM findings
                 WHERE finding_id=NEW.finding_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'coverage item finding must belong to the same engagement');
END;

CREATE TRIGGER IF NOT EXISTS coverage_items_finding_engagement_update
BEFORE UPDATE OF finding_id ON coverage_items
WHEN NEW.finding_id IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM findings
                 WHERE finding_id=NEW.finding_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'coverage item finding must belong to the same engagement');
END;

CREATE TRIGGER IF NOT EXISTS coverage_items_record_engagement_update
BEFORE UPDATE OF validation_record_id ON coverage_items
WHEN NEW.validation_record_id IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM validation_records
                 WHERE record_id=NEW.validation_record_id AND engagement_id=NEW.engagement_id)
BEGIN
    SELECT RAISE(ABORT, 'coverage item validation record must belong to the same engagement');
END;

-- A conclusion requires that a test actually ran. Without this, a planner bug or an
-- out-of-band writer could mark a cell SUPPORTED or REFUTED while `executed` stayed 0, which is
-- precisely "a proposed test counted as coverage".
CREATE TRIGGER IF NOT EXISTS coverage_items_conclusion_requires_execution_insert
BEFORE INSERT ON coverage_items
WHEN NEW.state IN ('SUPPORTED','REFUTED','TESTED') AND NEW.executed <> 1
BEGIN
    SELECT RAISE(ABORT, 'a coverage conclusion requires an executed test');
END;

CREATE TRIGGER IF NOT EXISTS coverage_items_conclusion_requires_execution_update
BEFORE UPDATE OF state, executed ON coverage_items
WHEN NEW.state IN ('SUPPORTED','REFUTED','TESTED') AND NEW.executed <> 1
BEGIN
    SELECT RAISE(ABORT, 'a coverage conclusion requires an executed test');
END;

-- `executed` is a ratchet: a cell that really was tested can never be un-tested, so a later
-- bookkeeping write cannot erase the record that a request reached the target.
CREATE TRIGGER IF NOT EXISTS coverage_items_executed_is_a_ratchet
BEFORE UPDATE OF executed ON coverage_items
WHEN OLD.executed = 1 AND NEW.executed <> 1
BEGIN
    SELECT RAISE(ABORT, 'executed coverage cannot be revoked');
END;
