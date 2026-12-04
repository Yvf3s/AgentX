-- 0023_finding_dedup_confidence.up.sql — T7-05 finding dedup + confidence grades.
--
-- 1. Finding dedup: add endpoint / vuln_type / root_cause so the same vulnerability
--    (same target, endpoint, type and root cause) is one finding, not many. A partial
--    unique index on (run_id, endpoint, vuln_type, root_cause) enforces it for rows
--    that declare all three (a legacy/unspecified finding with empty key columns is
--    not deduped, so historical rows are untouched).
--
-- 2. Confidence grades: extend the closed vocabulary with 'discovered' and 'suspected'
--    so a finding's confidence tracks the verification ladder
--    discovered < suspected < hypothesis < supported < confirmed. The server decides
--    the grade from evidence; a model cannot self-promote to 'confirmed'.

BEGIN;

ALTER TABLE findings ADD COLUMN IF NOT EXISTS endpoint   text NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS vuln_type  text NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS root_cause text NOT NULL DEFAULT '';

-- Extend the confidence vocabulary (drop + re-add the CHECK).
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_confidence_check;
ALTER TABLE findings ADD CONSTRAINT findings_confidence_check
    CHECK (confidence IN ('discovered','suspected','hypothesis','supported','confirmed'));

-- Dedup: one finding per (run, endpoint, vuln_type, root_cause) when all three are set.
CREATE UNIQUE INDEX IF NOT EXISTS findings_dedup_key
    ON findings (run_id, endpoint, vuln_type, root_cause)
    WHERE endpoint <> '' AND vuln_type <> '' AND root_cause <> '';

COMMENT ON COLUMN findings.endpoint   IS 'the endpoint the finding is about (dedup key part)';
COMMENT ON COLUMN findings.vuln_type  IS 'vulnerability class, e.g. lfi/sqli/idor (dedup key part)';
COMMENT ON COLUMN findings.root_cause IS 'root cause / parameter, e.g. name-traversal (dedup key part)';

COMMIT;
