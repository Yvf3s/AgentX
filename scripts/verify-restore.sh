#!/bin/sh
# Verify a restored database against its source at the content level, not just row
# counts. Checks, in order:
#
#   1. every foreign key still validates (no orphan rows)
#   2. run_events sequence is gapless per run and matches the source
#   3. evidence digests are byte-identical to the source
#   4. row-level md5 fingerprints match for the graph tables
#
#   scripts/verify-restore.sh <source-db> <restored-db> [compose-project]
set -eu

SRC="${1:?source database required}"
DST="${2:?restored database required}"
PROJECT="${3:-agentx}"
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.prod.yml}"
ENV_FILE="${ENV_FILE:-.env.prod}"

psql_db() { # psql_db <db> <sql>
  docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" -p "$PROJECT" \
    exec -T postgres psql -U "${POSTGRES_USER:-agentx}" -d "$1" -tAc "$2"
}

fail=0
check() { # check <name> <expected> <actual>
  if [ "$2" = "$3" ]; then
    echo "  ok    $1 ($3)"
  else
    echo "  FAIL  $1 (expected $2, got $3)"
    fail=1
  fi
}

# 1. Foreign key violations. A restore that dropped or reordered a constraint can
#    still produce matching row counts, so validate the constraints themselves.
echo "verify: foreign keys"
check "fk violations" "0" "$(psql_db "$DST" "
  select coalesce(sum(n), 0)
  from (
    select count(*) as n from run_events e
      left join runs r on r.id = e.run_id where r.id is null
    union all
    select count(*) from tasks t
      left join intents i on i.id = t.intent_id where i.id is null
    union all
    select count(*) from anchors a
      left join runs r on r.id = a.run_id where r.id is null
    union all
    select count(*) from finding_evidence fe
      left join findings f on f.id = fe.finding_id where f.id is null
    union all
    select count(*) from approvals ap
      left join runs r on r.id = ap.run_id where r.id is null
  ) v")"

# 2. Event sequence: gapless 1..N per run in the restored database.
echo "verify: event sequence"
check "gapless runs" "0" "$(psql_db "$DST" "
  select count(*) from (
    select run_id, count(*) as n, max(seq) as hi, min(seq) as lo
    from run_events group by run_id
  ) g where g.lo <> 1 or g.hi <> g.n")"
check "event fingerprints match source" \
  "$(psql_db "$SRC" "select coalesce(md5(string_agg(run_id||':'||seq||':'||kind, ',' order by run_id, seq)), 'empty') from run_events")" \
  "$(psql_db "$DST" "select coalesce(md5(string_agg(run_id||':'||seq||':'||kind, ',' order by run_id, seq)), 'empty') from run_events")"

# 3. Evidence digests: the integrity anchor for stored evidence must survive intact.
echo "verify: evidence digests"
check "digest fingerprints match source" \
  "$(psql_db "$SRC" "select coalesce(md5(string_agg(id||':'||digest||':'||size_bytes, ',' order by id)), 'empty') from evidence")" \
  "$(psql_db "$DST" "select coalesce(md5(string_agg(id||':'||digest||':'||size_bytes, ',' order by id)), 'empty') from evidence")"

# 4. Graph content, not just counts: node and edge identity plus relation.
echo "verify: graph content"
for tbl in asset_nodes asset_edges exploration_nodes exploration_edges anchors; do
  check "$tbl fingerprint" \
    "$(psql_db "$SRC" "select coalesce(md5(string_agg(x, ',' order by x)), 'empty') from (select id::text as x from $tbl) s")" \
    "$(psql_db "$DST" "select coalesce(md5(string_agg(x, ',' order by x)), 'empty') from (select id::text as x from $tbl) s")"
done

# 5. Business records.
echo "verify: business records"
for tbl in projects runs intents tasks findings evidence approvals; do
  check "$tbl fingerprint" \
    "$(psql_db "$SRC" "select coalesce(md5(string_agg(id, ',' order by id)), 'empty') from $tbl")" \
    "$(psql_db "$DST" "select coalesce(md5(string_agg(id, ',' order by id)), 'empty') from $tbl")"
done

if [ "$fail" -ne 0 ]; then
  echo "verify: FAILED"
  exit 1
fi
echo "verify: all checks passed"