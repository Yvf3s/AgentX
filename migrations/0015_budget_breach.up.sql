-- 0015_budget_breach.up.sql — record a real cost that exceeded its reservation (T6-04 P0-1).
--
-- Rationale: the previous settlement CLAMPED an over-cost call to the remaining ceiling, so
-- the database total silently agreed with the ceiling while the provider had actually charged
-- more. A budget report built on that number is wrong in the one direction that matters: it
-- understates real spend.
--
-- The correct behaviour is to book the REAL amount, mark the group as breached, and stop
-- further requests. The ceiling is still a ceiling for FUTURE reservations (a breached group
-- refuses everything), but the recorded spend is the truth.
--
-- Two columns on run_group_budgets:
--   breached_at    when a settlement first exceeded the ceiling (NULL = never)
--   breached_usd   how far over the ceiling the recorded spend went (>= 0)
--
-- And one on run_group_reservations, so a single call's overdraft is auditable:
--   overdraft_usd  actual - estimate when actual > estimate (0 otherwise)

BEGIN;

ALTER TABLE run_group_budgets
    ADD COLUMN IF NOT EXISTS breached_at  timestamptz,
    ADD COLUMN IF NOT EXISTS breached_usd numeric(12,6) NOT NULL DEFAULT 0 CHECK (breached_usd >= 0);

ALTER TABLE run_group_reservations
    ADD COLUMN IF NOT EXISTS overdraft_usd numeric(12,6) NOT NULL DEFAULT 0 CHECK (overdraft_usd >= 0);

COMMENT ON COLUMN run_group_budgets.breached_at IS
  'first settlement whose real cost pushed recorded spend past the ceiling; NULL = never breached';
COMMENT ON COLUMN run_group_budgets.breached_usd IS
  'how far recorded spend exceeded the ceiling; the spend itself is recorded truthfully, not clamped';
COMMENT ON COLUMN run_group_reservations.overdraft_usd IS
  'actual - estimate for this call when the real cost exceeded its reservation';

COMMIT;
