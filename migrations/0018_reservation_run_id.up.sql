-- 0018_reservation_run_id.up.sql — a reservation knows which run it belongs to.
--
-- Rationale: settlement must mirror real spend into that run's allocation row (run_allocations),
-- so allocation math (top-up headroom, released headroom) reflects what the run actually spent.
-- Without the run id the mirror had nothing to key on, and a run's spent stayed 0 — which let a
-- top-up over-grant.
--
-- This is a separate migration because 0017 was already applied; an applied migration is
-- immutable.

BEGIN;

ALTER TABLE run_group_reservations
    ADD COLUMN IF NOT EXISTS run_id text NOT NULL DEFAULT '';

COMMENT ON COLUMN run_group_reservations.run_id IS
  'the run this reservation belongs to; settlement mirrors spend into run_allocations';

COMMIT;
