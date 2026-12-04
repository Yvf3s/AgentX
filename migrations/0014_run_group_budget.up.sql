-- 0014_run_group_budget.up.sql — durable, cross-process Run Group budget (T6-03 P0-4).
--
-- Rationale (required for a schema change): the Run Group budget ($1.00 for a whole
-- benchmark campaign) was held ONLY in process memory. `runbudget.Group` documented that
-- "a fresh process starts from the persisted spent total", but no persistence existed:
-- restarting the server reset the spent total to zero and the same ceiling could be spent
-- again. That made the operator's authorization unenforceable and the benchmark's
-- "never exceeded $1.00" claim unverifiable.
--
-- Why a dedicated table instead of replaying run_events:
--   * an atomic RESERVE needs a single lockable row. run_events has no group dimension,
--     so a conditional UPDATE keyed by group would be a full-table aggregate each time.
--   * recovery must be O(1) at startup, not O(history).
--
-- The invariant enforced by the reserve statement is exactly:
--     spent_usd + reserved_usd + estimate <= ceiling_usd
-- and it is enforced by the UPDATE's WHERE clause, in one transaction, so two processes
-- racing on the same group cannot both take the last dollar.
--
-- Numeric(12,6) is chosen over float: money must not accumulate binary rounding error
-- across thousands of settlements.

BEGIN;

CREATE TABLE run_group_budgets (
    group_id       text PRIMARY KEY CHECK (length(group_id) > 0),
    -- ceiling_usd is the operator's authorized total for this group.
    ceiling_usd    numeric(12,6) NOT NULL CHECK (ceiling_usd > 0),
    -- spent_usd is settled, known cost.
    spent_usd      numeric(12,6) NOT NULL DEFAULT 0 CHECK (spent_usd >= 0),
    -- reserved_usd is the worst-case estimate of calls that are in flight or whose
    -- outcome is UNKNOWN. It is deliberately never released on a timeout: the money may
    -- have been spent, so keeping the reservation is the safe direction.
    reserved_usd   numeric(12,6) NOT NULL DEFAULT 0 CHECK (reserved_usd >= 0),
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE run_group_budgets IS
  'durable per-group budget ceiling and balances; the reserve UPDATE is the enforcement point';

-- One row per (group, call). The primary key makes settlement IDEMPOTENT: settling the
-- same call_id twice updates zero rows the second time instead of double-counting.
CREATE TABLE run_group_reservations (
    group_id     text NOT NULL REFERENCES run_group_budgets (group_id) ON DELETE CASCADE,
    call_id      text NOT NULL CHECK (length(call_id) > 0),
    -- estimate_usd is what was reserved before the request was sent.
    estimate_usd numeric(12,6) NOT NULL CHECK (estimate_usd >= 0),
    -- actual_usd is set exactly once, on settlement.
    actual_usd   numeric(12,6),
    settled_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, call_id),
    -- A row is either open (actual NULL, settled_at NULL) or settled (both set).
    CONSTRAINT run_group_reservations_settled_pair
        CHECK ((actual_usd IS NULL) = (settled_at IS NULL))
);

CREATE INDEX run_group_reservations_open_idx
    ON run_group_reservations (group_id)
    WHERE settled_at IS NULL;

COMMENT ON TABLE run_group_reservations IS
  'per-call budget reservations; reserved_usd on the parent is the sum of unsettled rows';

COMMIT;