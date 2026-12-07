-- Where in the request a hypothesis's probe travels: 'query', 'header' or 'path'.
--
-- Strictly additive, and additive in the same way `015_hypothesis_parameter.sql` was: one
-- nullable column. A legacy row reads back as NULL, which every caller treats as 'query' --
-- the only location that existed before this column -- so historical engagements keep working
-- and keep their hypothesis ids.
--
-- The column exists because a hypothesis's identity is a hash of what it is about, and a
-- parameter name alone no longer says that: the same name can be a query parameter and a header
-- of one endpoint, and those are two different tests with two different answers.
-- `core/planner/hypothesis.py` appends this value to the identity hash only when it is set to
-- something other than 'query', so every id minted before this column existed is unchanged.
ALTER TABLE planner_hypotheses ADD COLUMN location TEXT;

CREATE INDEX IF NOT EXISTS idx_planner_hypotheses_target_location
ON planner_hypotheses(engagement_id, category, target_node_id, parameter, location);
