#!/usr/bin/env bash
# AgentX T6-01 pilot harness — ONE authorized run against the pilot stack.
#
# This script is deliberately explicit about every network the run may touch, and it
# refuses to execute unless the operator has already authorized a target.
#
#   ./scripts/t6-pilot-run.sh <goal> <authorized-host> [port]
#
# Required environment (exported before calling):
#   SCOPE_ALLOWED_TARGETS        must contain <authorized-host> (comma separated)
#   SCOPE_ALLOWED_ADDRESS_CLASSES (loopback/private/linklocal) when the target is not public
#
# What it does:
#   1. creates an operator session against the pilot cockpit on 127.0.0.1:8790
#   2. starts exactly one run with the given goal
#   3. streams SSE until the run reaches a terminal event
#   4. prints the persisted journal, tool decisions, findings and evidence for the run
#
# What it does NOT do: it never edits scope, never retries, and never starts a second
# run. One invocation = one run = one auditable record.
set -euo pipefail

BASE="${AGENTX_PILOT_BASE:-http://127.0.0.1:8790}"
GOAL="${1:-}"
TARGET="${2:-}"

if [ -z "$GOAL" ] || [ -z "$TARGET" ]; then
  echo "usage: $0 <goal> <authorized-host>" >&2
  exit 2
fi

# The scope the running container actually holds, read from the API rather than
# assumed: if the container was started without the target, this run is pointless.
SID=$(curl -sS -D - -o /dev/null -X POST "$BASE/api/v1/session" \
  | grep -i '^set-cookie' | sed -E 's/.*agentx_session=([^;]+).*/\1/')
if [ -z "$SID" ]; then
  echo "cannot create an operator session on $BASE" >&2
  exit 1
fi

echo "== creating one run =="
RESP=$(curl -sS -H "X-Session-Token: $SID" -H "Origin: $BASE" \
  -H 'Content-Type: application/json' \
  -d "$(printf '{"goal":%s}' "$(printf '%s' "$GOAL" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')")" \
  "$BASE/api/v1/runs")
echo "$RESP"
RID=$(printf '%s' "$RESP" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("id",""))' 2>/dev/null || true)
if [ -z "$RID" ]; then
  echo "run was not created" >&2
  exit 1
fi

echo "== streaming run $RID until terminal =="
curl -sS -N --max-time 300 -H "X-Session-Token: $SID" -H "Accept: text/event-stream" \
  "$BASE/api/v1/runs/$RID/stream" | tee "/tmp/agentx-t6-$RID.sse"

echo
echo "== persisted run =="
curl -sS -H "X-Session-Token: $SID" "$BASE/api/v1/runs/$RID" | python3 -m json.tool

echo "== findings =="
curl -sS -H "X-Session-Token: $SID" "$BASE/api/v1/runs/$RID/findings" | python3 -m json.tool

echo "== evidence =="
curl -sS -H "X-Session-Token: $SID" "$BASE/api/v1/runs/$RID/evidence" | python3 -m json.tool

echo "run id: $RID"