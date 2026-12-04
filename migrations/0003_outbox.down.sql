-- 0003_outbox.down.sql — reverse of 0003_outbox.up.sql.

BEGIN;

DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS consumed_events;
DROP TABLE IF EXISTS outbox_consumers;
DROP TABLE IF EXISTS outbox;

COMMIT;