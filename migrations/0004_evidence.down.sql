-- 0004_evidence.down.sql — reverse of 0004_evidence.up.sql.

BEGIN;

DROP TRIGGER IF EXISTS findings_require_evidence_trg ON findings;
DROP FUNCTION IF EXISTS findings_require_evidence();

DROP TABLE IF EXISTS finding_evidence;

ALTER TABLE evidence DROP CONSTRAINT IF EXISTS evidence_run_id_unique;
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_run_id_unique;

DROP TABLE IF EXISTS findings;
DROP TABLE IF EXISTS evidence;

COMMIT;