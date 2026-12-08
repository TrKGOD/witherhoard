-- Parallel multi-agent orchestration: atomic budgets, agent sessions, the shared discovery
-- bus and orchestrator task proposals.
--
-- Strictly additive. No existing table is rebuilt and no existing row is rewritten, so an
-- engagement created before this migration keeps working: it simply has no budget ledger row
-- (treated as "nothing spent"), no agent sessions and no discoveries until it runs again.

-- 1. Atomic per-engagement request budget.
--    Previously the only record of spend was `SELECT COUNT(*) FROM active_request_log`, which
--    cannot be compared-and-swapped: two workers could both read "19 of 20 used" and both
--    send. A reservation row makes the spend itself the serialisation point. `reserved` counts
--    requests that are in flight, `spent` those that actually left the process; a reservation
--    released before dispatch returns to the pool, one released after dispatch does not.
CREATE TABLE IF NOT EXISTS engagement_budget (
    engagement_id TEXT PRIMARY KEY REFERENCES engagements(engagement_id),
    reserved INTEGER NOT NULL DEFAULT 0 CHECK(reserved >= 0),
    spent INTEGER NOT NULL DEFAULT 0 CHECK(spent >= 0),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS budget_reservations (
    reservation_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    task_id TEXT,
    units INTEGER NOT NULL CHECK(units > 0),
    status TEXT NOT NULL CHECK(status IN ('held','spent','released')),
    dispatched INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    settled_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_budget_reservations_engagement
    ON budget_reservations(engagement_id, status);

-- 2. Broker concurrency slots.
--    `active_execution_state` held exactly one lock token, which hard-coded single
--    concurrency into the schema. A slot table lets an operator raise target concurrency
--    (bounded by core/execution_policy.MAX_TARGET_CONCURRENCY) while the lease mechanism keeps
--    enforcing the limit across threads and processes, including after a crash.
CREATE TABLE IF NOT EXISTS execution_slots (
    slot_token TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    owner TEXT NOT NULL,
    acquired_epoch REAL NOT NULL,
    expires_epoch REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_execution_slots_engagement
    ON execution_slots(engagement_id, expires_epoch);

-- 3. Agent sessions: one row per instantiated specialist.
--    This is what makes an agent an *instance* rather than a prompt: identity, contract,
--    assigned task, isolated state, lifecycle status, a lease for crash recovery, and the
--    provider/model that actually did the reasoning (Phase 9 provenance).
CREATE TABLE IF NOT EXISTS agent_sessions (
    session_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    task_id TEXT REFERENCES tasks(task_id),
    agent TEXT NOT NULL,
    worker_id TEXT,
    status TEXT NOT NULL CHECK(status IN (
        'created','running','completed','failed','cancelled','timed_out','interrupted')),
    provider TEXT,
    model TEXT,
    contract_json TEXT NOT NULL DEFAULT '{}',
    state_json TEXT NOT NULL DEFAULT '{}',
    skill_ids_json TEXT NOT NULL DEFAULT '[]',
    completion_criteria_json TEXT NOT NULL DEFAULT '[]',
    lease_expires_epoch REAL,
    started_at TEXT,
    finished_at TEXT,
    -- Millisecond-resolution windows. The ISO timestamps above are second-resolution, which
    -- is too coarse to show that two specialists overlapped; these are the evidence that
    -- they did, and they are what the concurrency report reads.
    started_epoch REAL,
    finished_epoch REAL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_engagement
    ON agent_sessions(engagement_id, status);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_task ON agent_sessions(task_id);

-- Append-only activity history per session: what the specialist did, in order.
CREATE TABLE IF NOT EXISTS agent_session_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES agent_sessions(session_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    event_type TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_session_events_session
    ON agent_session_events(session_id, event_id);

-- 4. Shared intelligence: the discovery bus.
--    Specialists publish typed discoveries; other specialists consume them by cursor. The
--    content digest is unique per engagement, so two agents that find the same endpoint
--    publish one row, not two — this is what prevents duplicated investigation.
CREATE TABLE IF NOT EXISTS discoveries (
    discovery_id TEXT PRIMARY KEY,
    sequence INTEGER NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    kind TEXT NOT NULL,
    asset TEXT,
    key TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    confidence REAL NOT NULL DEFAULT 0.5 CHECK(confidence >= 0 AND confidence <= 1),
    trust TEXT NOT NULL DEFAULT 'observed' CHECK(trust IN ('observed','inferred','reported')),
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    published_by TEXT NOT NULL,
    session_id TEXT,
    task_id TEXT,
    content_digest TEXT NOT NULL,
    superseded_by TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, content_digest)
);
CREATE INDEX IF NOT EXISTS idx_discoveries_cursor ON discoveries(engagement_id, sequence);
CREATE INDEX IF NOT EXISTS idx_discoveries_kind ON discoveries(engagement_id, kind, asset);

-- Per-engagement monotonic cursor for the bus. A separate row keeps sequence allocation
-- inside the same BEGIN IMMEDIATE as the insert, so two publishers never share a sequence.
CREATE TABLE IF NOT EXISTS discovery_cursor (
    engagement_id TEXT PRIMARY KEY REFERENCES engagements(engagement_id),
    next_sequence INTEGER NOT NULL DEFAULT 1
);

-- Which session has consumed up to which sequence: an agent reads only what is new to it.
CREATE TABLE IF NOT EXISTS discovery_subscriptions (
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    subscriber TEXT NOT NULL,
    last_sequence INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(engagement_id, subscriber)
);

-- 5. Task proposals: an agent asks, the orchestrator decides, and the decision is recorded
--    with its reason. An accepted proposal names the task it created; a rejected one names
--    why. This is the audit trail for autonomous task generation.
CREATE TABLE IF NOT EXISTS task_proposals (
    proposal_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    proposed_by TEXT NOT NULL,
    origin_task_id TEXT,
    origin_session_id TEXT,
    task_key TEXT NOT NULL,
    agent TEXT NOT NULL,
    justification TEXT NOT NULL,
    proposal_json TEXT NOT NULL,
    depth INTEGER NOT NULL DEFAULT 0,
    decision TEXT NOT NULL CHECK(decision IN ('pending','accepted','rejected')),
    decision_reason TEXT,
    created_task_id TEXT REFERENCES tasks(task_id),
    decided_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_task_proposals_engagement
    ON task_proposals(engagement_id, decision);

-- 6. Orchestrator control-loop cycles: what the adaptive orchestrator observed, decided and
--    did on each pass, so a replan can be explained after the fact.
CREATE TABLE IF NOT EXISTS orchestrator_cycles (
    cycle_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    cycle_index INTEGER NOT NULL,
    phase TEXT NOT NULL,
    observation_json TEXT NOT NULL DEFAULT '{}',
    decision_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_orchestrator_cycles_engagement
    ON orchestrator_cycles(engagement_id, cycle_index);
