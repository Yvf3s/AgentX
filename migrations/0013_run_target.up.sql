-- 0013_run_target.up.sql — the operator's Target and the derived Run Scope (V1.0).
--
-- Rationale (required for a schema change): the V1.0 product decision is that the
-- operator names ONE target when creating a run, and the server derives that run's
-- authorization from it. The scope must be durable: it is what the Guard enforces for
-- every tool call in the run, and it must survive a restart and be auditable. Storing
-- it on the run row (not only in memory) is what makes "the scope cannot be widened by
-- the model, a later plan, or a restart" true.
--
-- Two columns:
--   target    the operator's exact input (e.g. http://host:18542/). NULL for legacy
--             runs created before this migration, which keep their old behaviour.
--   scope     the derived, immutable origin snapshot as JSON:
--             {"scheme":"http","host":"host","port":18542}
--             NULL when target is NULL.
--
-- Both are set once at creation and never updated; there is no UPDATE path in the API.

BEGIN;

alter table runs add column if not exists target text;
alter table runs add column if not exists scope jsonb;

comment on column runs.target is
  'operator-supplied target URL; the sole authorization input for this run (V1.0)';
comment on column runs.scope is
  'derived immutable origin snapshot {scheme,host,port}; enforced by the Guard';

COMMIT;
