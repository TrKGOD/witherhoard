-- Which request parameter a hypothesis is about.
--
-- Strictly additive: one nullable column. Legacy rows read back as NULL, which the planner and
-- executor treat exactly as before -- pick the best-ranked parameter at execution time -- so
-- historical engagements keep working and keep their hypothesis ids.
--
-- The column exists because a hypothesis's identity is a hash of what it is about, and until now
-- that was (engagement, category, target, identity). Two parameters of the same endpoint
-- therefore collapsed into one hypothesis, and whichever parameter lost the ranking was never
-- tested. `core/planner/hypothesis.py` appends this value to that hash when it is set, so one
-- hypothesis per parameter now survives deduplication while every existing id stays unchanged.
ALTER TABLE planner_hypotheses ADD COLUMN parameter TEXT;

CREATE INDEX IF NOT EXISTS idx_planner_hypotheses_target_parameter
ON planner_hypotheses(engagement_id, category, target_node_id, parameter);
