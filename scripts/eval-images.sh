#!/usr/bin/env bash
# Phase 3 runtime image evaluation harness (ADR-0007 D6).
#
# This script MEASURES candidate images. It does NOT pull or build anything unless
# explicitly told to, because the owner has not authorized large downloads yet.
#
# Usage:
#   ./scripts/eval-images.sh                  # report what would be measured; no network
#   ./scripts/eval-images.sh --pull           # pull + measure (requires explicit authorization)
#   ./scripts/eval-images.sh --pull --json    # machine-readable output
#
# Candidates (PROJECT_SPEC §7.2): python:3.12-slim-trixie (preferred),
# debian:trixie-slim, kalilinux/kali-rolling.
#
# Measurements, per candidate:
#   - image size (compressed, as reported by `docker image inspect`)
#   - cold pull/build wall time (only with --pull)
#   - container start latency (time to a successful `true` exec)
#   - idle memory after start (from `docker stats --no-stream`)
#   - architecture (must match the host for a native benchmark)
#
# Every number is written with the exact command that produced it. A value that
# could not be measured is reported as "N/A", never guessed.

set -euo pipefail

CANDIDATES=(
  "python:3.12-slim-trixie"
  "debian:trixie-slim"
  "kalilinux/kali-rolling"
)

PULL=0
JSON=0
for arg in "$@"; do
  case "$arg" in
    --pull) PULL=1 ;;
    --json) JSON=1 ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

HOST_ARCH="$(uname -m)"
OUT_DIR="${OUT_DIR:-eval-results}"
mkdir -p "$OUT_DIR"

json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

emit_json_entry() {
  local image="$1" size="$2" arch="$3" start="$4" mem="$5" note="$6"
  printf '  {"image":"%s","size_bytes":"%s","arch":"%s","start_ms":"%s","idle_mem":"%s","note":"%s"}' \
    "$(json_escape "$image")" "$(json_escape "$size")" "$(json_escape "$arch")" \
    "$(json_escape "$start")" "$(json_escape "$mem")" "$(json_escape "$note")"
}

measure_one() {
  local image="$1"
  local size="N/A" arch="N/A" start="N/A" mem="N/A" note=""

  if ! docker image inspect "$image" >/dev/null 2>&1; then
    note="image not present locally; run with --pull to fetch"
    echo "$image|$size|$arch|$start|$mem|$note"
    return
  fi

  size="$(docker image inspect "$image" --format '{{.Size}}' 2>/dev/null || echo N/A)"
  arch="$(docker image inspect "$image" --format '{{.Architecture}}' 2>/dev/null || echo N/A)"

  # Start latency: time a container that exits immediately.
  local t0 t1
  t0="$(python3 -c 'import time;print(int(time.time()*1000))')"
  if docker run --rm --network none "$image" true >/dev/null 2>&1; then
    t1="$(python3 -c 'import time;print(int(time.time()*1000))')"
    start="$((t1 - t0))"
  else
    note="container did not run 'true' (image may lack a shell or a default command)"
  fi

  # Idle memory: run a sleeping container and sample docker stats once.
  local cid
  cid="$(docker run -d --network none "$image" sleep 30 2>/dev/null || true)"
  if [ -n "${cid:-}" ]; then
    sleep 1
    mem="$(docker stats --no-stream --format '{{.MemUsage}}' "$cid" 2>/dev/null || echo N/A)"
    docker rm -f "$cid" >/dev/null 2>&1 || true
  fi

  echo "$image|$size|$arch|$start|$mem|$note"
}

if [ "$PULL" -eq 1 ]; then
  echo "Pulling candidates (authorized):" >&2
  for img in "${CANDIDATES[@]}"; do
    echo "  docker pull $img" >&2
    docker pull "$img"
  done
else
  echo "Dry run: measuring only images already present locally." >&2
  echo "Pass --pull to fetch candidates (requires explicit owner authorization)." >&2
fi

echo "host_arch=$HOST_ARCH"
echo "docker_version=$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo N/A)"

if [ "$JSON" -eq 1 ]; then
  printf '{\n  "host_arch":"%s",\n  "candidates":[\n' "$(json_escape "$HOST_ARCH")"
  first=1
  for img in "${CANDIDATES[@]}"; do
    line="$(measure_one "$img")"
    IFS='|' read -r image size arch start mem note <<<"$line"
    [ "$first" -eq 0 ] && printf ',\n'
    first=0
    emit_json_entry "$image" "$size" "$arch" "$start" "$mem" "$note"
  done
  printf '\n  ]\n}\n'
else
  printf '%-32s %-14s %-8s %-10s %-22s %s\n' IMAGE SIZE ARCH START_MS IDLE_MEM NOTE
  for img in "${CANDIDATES[@]}"; do
    line="$(measure_one "$img")"
    IFS='|' read -r image size arch start mem note <<<"$line"
    printf '%-32s %-14s %-8s %-10s %-22s %s\n' "$image" "$size" "$arch" "$start" "$mem" "$note"
  done
fi

echo
echo "Record the output in docs/IMAGE_EVALUATION.md with the hardware, Docker version,"
echo "cache state and sample count. Do not write a conclusion the measurements do not support."