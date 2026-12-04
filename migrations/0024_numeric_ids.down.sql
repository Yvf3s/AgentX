-- 0024_numeric_ids.down.sql
BEGIN;
DROP INDEX IF EXISTS asset_nodes_seq_key;
DROP INDEX IF EXISTS findings_seq_key;
DROP INDEX IF EXISTS evidence_seq_key;
DROP INDEX IF EXISTS exploration_nodes_seq_key;
DROP INDEX IF EXISTS intents_seq_key;
DROP INDEX IF EXISTS goals_seq_key;

ALTER TABLE asset_nodes       DROP COLUMN IF EXISTS seq;
ALTER TABLE findings          DROP COLUMN IF EXISTS seq;
ALTER TABLE evidence          DROP COLUMN IF EXISTS seq;
ALTER TABLE exploration_nodes DROP COLUMN IF EXISTS seq;
ALTER TABLE intents           DROP COLUMN IF EXISTS seq;
ALTER TABLE goals             DROP COLUMN IF EXISTS seq;
COMMIT;
