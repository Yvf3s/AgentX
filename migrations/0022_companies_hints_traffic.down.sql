-- 0022_companies_hints_traffic.down.sql
BEGIN;
DROP TABLE IF EXISTS finding_traffic_links;
DROP TABLE IF EXISTS task_hints;
DROP TABLE IF EXISTS task_scopes;
DROP TABLE IF EXISTS company_scopes;
DROP TABLE IF EXISTS companies;
COMMIT;
