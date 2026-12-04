#!/bin/sh
# AgentX PostgreSQL backup: custom-format dump (pg_dump -Fc) plus a SHA-256.
# Usage: scripts/backup.sh <output-dir> [compose-project]
set -eu

OUT_DIR="${1:-./backups}"
PROJECT="${2:-agentx}"
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.prod.yml}"
ENV_FILE="${ENV_FILE:-.env.prod}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${OUT_DIR}/agentx-${STAMP}.dump"

mkdir -p "$OUT_DIR"

echo "backup: dumping database to $OUT"
docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" -p "$PROJECT" \
  exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > "$OUT"

echo "backup: verifying dump is readable"
docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" -p "$PROJECT" \
  exec -T postgres pg_restore -l < "$OUT" > /dev/null

# Portable checksum: macOS ships shasum, most Linux hosts only have sha256sum.
# If neither exists we fail loudly rather than leave an unverifiable backup.
if command -v shasum >/dev/null 2>&1; then
  (cd "$OUT_DIR" && shasum -a 256 "$(basename "$OUT")" > "$(basename "$OUT").sha256")
elif command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT_DIR" && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256")
else
  echo "backup: FAILED - no shasum/sha256sum available; cannot produce a verifiable backup" >&2
  exit 3
fi

echo "backup: ok $(wc -c < "$OUT") bytes"
echo "backup: sha256 $(cut -d' ' -f1 "$OUT.sha256")"
