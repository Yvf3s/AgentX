-- 0018_reservation_run_id.down.sql
BEGIN;
ALTER TABLE run_group_reservations DROP COLUMN IF EXISTS run_id;
COMMIT;
