-- 0011_approvals.down.sql — reverse of 0011_approvals.up.sql.

BEGIN;

DROP FUNCTION IF EXISTS consume_approval(text);
DROP TABLE IF EXISTS approvals;

COMMIT;
