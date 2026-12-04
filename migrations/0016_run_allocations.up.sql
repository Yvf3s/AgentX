-- 0016_run_allocations.up.sql — dynamic per-run budget allocation (T6-04 P0-2).
--
-- Rationale: a run's $0.15 was a hard ceiling, so a run that could have finished with a small
-- top-up instead FAILED when it hit $0.15 — budget was controlling task completion, which is
-- backwards. The run allocation is now an INITIAL grant that can be topped up from the group's
-- unallocated balance, while the group ceiling ($0.30) stays a hard financial bound.
--
-- One row per (group, run):
--   allocated_usd  the total ever granted to this run (initial + all top-ups)
--   spent_usd      this run's settled spend (mirrored here so allocation math is in one place)
--   released_usd   allocation this run returned when it finished (re-allocatable)
--
-- Invariant enforced by the allocation UPDATE (not by this schema):
--   SUM(allocated_usd - released_usd) over all runs  <=  group ceiling
-- and a top-up additionally leaves every OTHER unfinished run its minimum completion reserve.

BEGIN;

CREATE TABLE run_allocations (
    group_id      text NOT NULL REFERENCES run_group_budgets (group_id) ON DELETE CASCADE,
    run_id        text NOT NULL CHECK (length(run_id) > 0),
    allocated_usd numeric(12,6) NOT NULL DEFAULT 0 CHECK (allocated_usd >= 0),
    spent_usd     numeric(12,6) NOT NULL DEFAULT 0 CHECK (spent_usd >= 0),
    released_usd  numeric(12,6) NOT NULL DEFAULT 0 CHECK (released_usd >= 0),
    finished_at   timestamptz,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, run_id),
    -- A run cannot release more than it was allocated.
    CONSTRAINT run_allocations_release_within_allocation CHECK (released_usd <= allocated_usd)
);

CREATE INDEX run_allocations_group_open_idx
    ON run_allocations (group_id) WHERE finished_at IS NULL;

COMMENT ON TABLE run_allocations IS
  'per-run dynamic budget: initial grant + top-ups; released on finish for re-allocation';

COMMIT;
