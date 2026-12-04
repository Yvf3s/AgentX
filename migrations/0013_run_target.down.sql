BEGIN;

alter table runs drop column if exists scope;
alter table runs drop column if exists target;

COMMIT;
