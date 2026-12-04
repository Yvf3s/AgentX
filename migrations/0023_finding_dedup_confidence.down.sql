-- 0023_finding_dedup_confidence.down.sql
BEGIN;
DROP INDEX IF EXISTS findings_dedup_key;
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_confidence_check;
ALTER TABLE findings ADD CONSTRAINT findings_confidence_check
    CHECK (confidence IN ('hypothesis','supported','confirmed'));
ALTER TABLE findings DROP COLUMN IF EXISTS root_cause;
ALTER TABLE findings DROP COLUMN IF EXISTS vuln_type;
ALTER TABLE findings DROP COLUMN IF EXISTS endpoint;
COMMIT;
