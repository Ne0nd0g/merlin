#!/usr/bin/env bash
# Check that a listener survives a full Merlin process restart.
set -euo pipefail

MERLIN="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ADDR="${ADDR:-127.0.0.1:50651}"
PORT="${PORT:-18181}"
MODE="${MODE:-config}"
mkdir -p "$MERLIN/data/temp"
WORK="$(mktemp -d "$MERLIN/data/temp/merlin-config-smoke.XXXXXX")"
SERVER_PID=""

cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

export GOCACHE="${GOCACHE:-$MERLIN/data/temp/go-build-cache}"
( cd "$MERLIN" && go build -o "$WORK/merlinServer" . && go build -o "$WORK/driver" ./test/smoke/config/driver )
if [ "$MODE" = config ]; then
  AGENT="${AGENT:-$(cd "$MERLIN/.." && pwd)/merlin-agent}"
  ( cd "$AGENT" && go build -o "$WORK/merlin-agent-config" . )
fi
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$WORK/key.pem" -out "$WORK/cert.pem" -subj /CN=localhost -days 1 >/dev/null 2>&1

start_server() {
  local phase="$1"
  local args=(-addr "$ADDR" -password smoketest)
  if [ "$MODE" = config ]; then
    args+=(-config "$WORK/server.json")
  fi
  ( cd "$MERLIN" && exec "$WORK/merlinServer" "${args[@]}" >"$WORK/$phase.log" 2>&1 ) &
  SERVER_PID=$!
  for _ in $(seq 1 50); do
    if (exec 3<>"/dev/tcp/${ADDR%%:*}/${ADDR##*:}") 2>/dev/null; then
      exec 3>&- 3<&-
      return
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      cat "$WORK/$phase.log"
      return 1
    fi
    sleep 0.1
  done
  cat "$WORK/$phase.log"
  return 1
}

stop_server() {
  kill "$SERVER_PID"
  wait "$SERVER_PID" 2>/dev/null || true
  SERVER_PID=""
}

start_server first
driver_args=(-addr "$ADDR" -port "$PORT" -state "$WORK/state" -cert "$WORK/cert.pem" -key "$WORK/key.pem")
if [ "$MODE" = config ]; then driver_args+=(-config "$WORK/server.json"); fi
"$WORK/driver" -mode create "${driver_args[@]}"
stop_server
if [ "$MODE" = config ]; then
  SAVED_STAT="$(stat -c '%i:%y' "$WORK/server.json")"
  OLD_ADDR="$ADDR"
  ADDR="${ADDR%:*}:$(( ${ADDR##*:} + 1 ))"
  driver_args[1]="$ADDR"
  driver_args+=(-old-addr "$OLD_ADDR" -new-addr "$ADDR")
fi
start_server second
if [ "$MODE" = config ]; then
  [ "$(stat -c '%i:%y' "$WORK/server.json")" = "$SAVED_STAT" ] || {
    echo "unchanged restart rewrote the configuration file" >&2
    exit 1
  }
fi
if [ "$MODE" = config ]; then driver_args+=(-agent "$WORK/merlin-agent-config" -workdir "$WORK"); fi
"$WORK/driver" -mode check "${driver_args[@]}"
