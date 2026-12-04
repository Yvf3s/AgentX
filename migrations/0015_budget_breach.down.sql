-- 0015_budget_breach.down.sql
BEGIN;
ALTER TABLE run_group_reservations DROP COLUMN IF EXISTS overdraft_usd;
ALTER TABLE run_group_budgets DROP COLUMN IF EXISTS breached_usd;
ALTER TABLE run_group_budgets DROP COLUMN IF EXISTS breached_at;
COMMIT;
