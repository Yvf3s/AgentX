-- 0014_run_group_budget.down.sql — reverse 0014.
--
-- Dropping these tables discards the recorded group spend. That is why this down
-- migration exists only for development rollback: in a real deployment the spend record
-- IS the authorization evidence, and it must be exported before rolling back.

BEGIN;

DROP INDEX IF EXISTS run_group_reservations_open_idx;
DROP TABLE IF EXISTS run_group_reservations;
DROP TABLE IF EXISTS run_group_budgets;

COMMIT;