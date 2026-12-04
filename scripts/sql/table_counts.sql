-- Per-table exact row counts as "table=count" lines.
--
-- Generates a UNION ALL of COUNT(*) queries over every base table in the public
-- schema and runs it, so the output is real counts rather than pg_stat estimates.
-- Used by scripts/restore.sh to confirm recovery.
select string_agg(
         format('select %L as t, count(*) as n from %I', table_name, table_name),
         ' union all '
         order by table_name
       )
  from information_schema.tables
 where table_schema = 'public'
   and table_type = 'BASE TABLE'
\gexec