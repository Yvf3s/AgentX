#!/bin/sh
# AgentX container entrypoint: migrate, then serve.
#
# Idempotent: `migrate up` on an already-current database is a no-op. A migration
# failure aborts before the server starts, so the container never serves against
# a half-migrated schema.
set -eu

DB_URL="${DATABASE_URL:?DATABASE_URL is required}"

echo "entrypoint: applying migrations"
if ! /usr/local/bin/agentx migrate up; then
  echo "entrypoint: migration failed; refusing to start" >&2
  exit 1
fi

echo "entrypoint: migration status $(/usr/local/bin/agentx migrate status 2>&1 | tail -1)"

# Route B: when the unrestricted shell is on, the container's egress is the boundary.
# Apply the allow-list BEFORE the server starts so no tool call can race the rules.
#
# iptables needs root; the agent must NOT run as root. So: apply rules as root here, then
# drop privileges with setpriv and exec the agent as uid 10001. The image therefore does
# NOT set USER — this script is the single place that decides the final uid.
if [ "${AGENT_SHELL_UNRESTRICTED:-false}" = "true" ]; then
  echo "entrypoint: applying egress allow-list (unrestricted shell)"
  if ! /usr/local/bin/egress-guard.sh; then
    # A failed guard is fatal in this mode: the whole point of route B is that the
    # network is the boundary. Starting anyway would be an UNRESTRICTED shell with no
    # boundary, which is exactly the failure this mode must not have.
    echo "entrypoint: egress-guard failed; refusing to start an unrestricted shell without a boundary" >&2
    exit 1
  fi
fi

echo "entrypoint: starting cockpit on ${AGENTX_ADDR:-0.0.0.0:8787}"
# Drop to the unprivileged agent user and exec so the agent is PID 1 (SIGTERM reaches it).
if [ "$(id -u)" = "0" ]; then
  exec setpriv --reuid 10001 --regid 10001 --clear-groups \
    /usr/local/bin/agentx serve --addr "${AGENTX_ADDR:-0.0.0.0:8787}"
fi
exec /usr/local/bin/agentx serve --addr "${AGENTX_ADDR:-0.0.0.0:8787}"
