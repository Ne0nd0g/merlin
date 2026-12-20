#!/usr/bin/env bash
# Exercise the operator-issued JA3 transport change through the real server and Agent.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AGENT="${AGENT:-$ROOT/../merlin-agent}"
mkdir -p "$ROOT/data/temp"
WORK="$(mktemp -d "$ROOT/data/temp/ja3-rollback.XXXXXX")"
SERVER_PID=""
ADDR="${ADDR:-127.0.0.1:50061}"
cleanup() {
  if [[ -n "$SERVER_PID" ]]; then kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
export GOCACHE="$ROOT/data/temp/go-build-cache"
(cd "$ROOT" && timeout -k 10 240 go build -o "$WORK/server" .)
(cd "$AGENT" && timeout -k 10 240 go build -o "$WORK/agent" .)
(cd "$ROOT" && exec "$WORK/server" -addr "$ADDR" -password ja3-smoke >"$WORK/server.log" 2>&1) &
SERVER_PID=$!
for _ in $(seq 1 100); do
  if (exec 3<>"/dev/tcp/${ADDR%%:*}/${ADDR##*:}") 2>/dev/null; then exec 3>&- 3<&-; break; fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then cat "$WORK/server.log" >&2; exit 1; fi
  sleep .1
done
for scenario in ${SCENARIOS:-default below below-default-fails zero disabled nonja3}; do
  echo "--- JA3 scenario: $scenario ---"
  (cd "$ROOT" && timeout -k 10 150 go run ./test/smoke/ja3-rollback -addr "$ADDR" -password ja3-smoke -agent "$WORK/agent" -workdir "$WORK" -scenario "$scenario")
done
