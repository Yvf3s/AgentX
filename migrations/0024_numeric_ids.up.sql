-- 0024_numeric_ids.up.sql — human-facing numeric ids (T9 workflow v2).
--
-- WHY
-- ---
-- The target workflow addresses entities by SMALL NUMBERS: "goal added: 223",
-- "intent created: 224", node_detail(226). The current model uses long text ids
-- (goal-374561f09cf2f32c), which are correct as keys but unusable as handles: a model
-- has to copy a 24-char string exactly, and a typo looks identical to a missing row.
--
-- WHY A COLUMN, NOT A NEW PRIMARY KEY
-- -----------------------------------
-- The text ids are referenced by foreign keys across exploration_edges, anchors, tasks
-- and finding_evidence. Replacing the primary key would mean rebuilding five FK chains
-- and migrating every existing row. A bigserial `seq` column gives the workflow its
-- handle while every existing relation keeps working unchanged.
--
-- seq is per-table, NOT globally unique. That is deliberate: the workflow prints
-- "goal 223" and "node 226" — the KIND is part of the reference, so a shared namespace
-- would be a false promise of global uniqueness that no query relies on.
--
-- Every table that a workflow tool RETURNS an id for gets one.

BEGIN;

ALTER TABLE goals             ADD COLUMN seq bigserial;
ALTER TABLE intents           ADD COLUMN seq bigserial;
ALTER TABLE exploration_nodes ADD COLUMN seq bigserial;
ALTER TABLE evidence          ADD COLUMN seq bigserial;
ALTER TABLE findings          ADD COLUMN seq bigserial;
ALTER TABLE asset_nodes       ADD COLUMN seq bigserial;

CREATE UNIQUE INDEX goals_seq_key             ON goals (seq);
CREATE UNIQUE INDEX intents_seq_key           ON intents (seq);
CREATE UNIQUE INDEX exploration_nodes_seq_key ON exploration_nodes (seq);
CREATE UNIQUE INDEX evidence_seq_key          ON evidence (seq);
CREATE UNIQUE INDEX findings_seq_key          ON findings (seq);
CREATE UNIQUE INDEX asset_nodes_seq_key       ON asset_nodes (seq);

-- Backfill is unnecessary: bigserial assigns values to existing rows on ALTER in
-- PostgreSQL 11+, and the sequence is set past them automatically.

COMMIT;
