#!/usr/bin/env bash
# Build and run owned standalone smoke processes. Never stop unrelated services.
set -euo pipefail
SMOKE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MERLIN="${MERLIN:-$(cd "$SMOKE_DIR/../.." && pwd)}"
AGENT="${AGENT:-$(cd "$MERLIN/.." && pwd)/merlin-agent}"
ADDR="${ADDR:-127.0.0.1:50661}"
FILE_TRANSFERS=0
OPERATOR_ACCESS=0
PREPARE_ONLY=0
BASELINE=0
MEMORY_MATRIX=0
BEHAVIOR=0
CANCELLATION=0
FILESYSTEM=0
FIFO=0
SATURATION=0
RESTART=0
SERVER_RESTART=0
LEGACY_CLI=0
COMPAT_AGENT_MODE=0
PEER=0
PEER_CASE=""
GENERATED=0
MEMORY_DIRECTION=""
MEMORY_SIZE=0
CLI=""
EVIDENCE=""
PREPARED=""
SERVER_BINARY=""
AGENT_BINARY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --file-transfers) FILE_TRANSFERS=1; shift ;;
    --operator-access) OPERATOR_ACCESS=1; shift ;;
    --file-transfer-memory) FILE_TRANSFERS=1; MEMORY_MATRIX=1; shift ;;
    --file-transfer-behavior) FILE_TRANSFERS=1; BEHAVIOR=1; shift ;;
    --file-transfer-cancel) FILE_TRANSFERS=1; BEHAVIOR=1; CANCELLATION=1; shift ;;
    --file-transfer-filesystem) FILE_TRANSFERS=1; BEHAVIOR=1; FILESYSTEM=1; shift ;;
    --file-transfer-fifo) FILE_TRANSFERS=1; BEHAVIOR=1; FIFO=1; shift ;;
    --file-transfer-saturation) FILE_TRANSFERS=1; BEHAVIOR=1; SATURATION=1; shift ;;
    --file-transfer-restart) FILE_TRANSFERS=1; BEHAVIOR=1; RESTART=1; shift ;;
    --file-transfer-server-restart) FILE_TRANSFERS=1; BEHAVIOR=1; SERVER_RESTART=1; shift ;;
    --file-transfer-compat-old-cli) FILE_TRANSFERS=1; BEHAVIOR=1; LEGACY_CLI=1; shift ;;
    --file-transfer-compat-old-agent) FILE_TRANSFERS=1; COMPAT_AGENT_MODE=1; shift ;;
    --file-transfer-compat-old-server-agent) FILE_TRANSFERS=1; COMPAT_AGENT_MODE=2; shift ;;
    --file-transfer-generated) FILE_TRANSFERS=1; GENERATED=1; shift ;;
    --file-transfer-peer) FILE_TRANSFERS=1; PEER=1; PEER_CASE=all; shift ;;
    --file-transfer-peer-reverse) FILE_TRANSFERS=1; PEER=1; PEER_CASE=reverse; shift ;;
    --file-transfer-peer-udp-pair) FILE_TRANSFERS=1; PEER=1; PEER_CASE=udp-pair; shift ;;
    --file-transfer-peer-udp-download) FILE_TRANSFERS=1; PEER=1; PEER_CASE=udp-download; shift ;;
    --prepare-only) PREPARE_ONLY=1; shift ;;
    --baseline) BASELINE=1; shift ;;
    --cli|--evidence-dir|--run-prepared|--server-binary|--agent-binary)
      [ $# -ge 2 ] || { echo "missing value for $1" >&2; exit 2; }
      case "$1" in
        --cli) CLI="$2" ;; --evidence-dir) EVIDENCE="$2" ;; --run-prepared) PREPARED="$2" ;;
        --server-binary) SERVER_BINARY="$2" ;; --agent-binary) AGENT_BINARY="$2" ;;
      esac
      shift 2 ;;
    --help)
      echo 'Usage: run.sh [--file-transfers --cli BUILT_CLI] [--evidence-dir NEW_DISK_DIRECTORY] [--prepare-only]'
      echo '       run.sh --operator-access --cli BUILT_CLI [--evidence-dir NEW_DISK_DIRECTORY]'
      echo '       run.sh --run-prepared PREPARED_DIRECTORY'
      echo '       run.sh --file-transfers --baseline --cli NEW_CLI --server-binary OLD_SERVER --agent-binary OLD_AGENT [--prepare-only]'
      echo '       run.sh --file-transfer-memory --cli BUILT_CLI --evidence-dir NEW_DISK_DIRECTORY --prepare-only'
      echo '       run.sh --file-transfer-behavior|--file-transfer-cancel|--file-transfer-filesystem|--file-transfer-fifo|--file-transfer-saturation|--file-transfer-restart|--file-transfer-server-restart|--file-transfer-compat-old-cli --cli BUILT_CLI --evidence-dir NEW_DISK_DIRECTORY --prepare-only'
      echo '       run.sh --file-transfer-compat-old-agent|--file-transfer-compat-old-server-agent --cli BUILT_CLI --agent-binary OLD_AGENT|--server-binary OLD_SERVER --evidence-dir NEW_DISK_DIRECTORY --prepare-only'
      echo '       run.sh --file-transfer-peer|--file-transfer-peer-reverse|--file-transfer-generated --cli BUILT_CLI --evidence-dir NEW_DISK_DIRECTORY --prepare-only'
      echo 'Preparation builds or copies binaries and records hashes; it starts no server, Agent or CLI.'
      exit 0 ;;
    *) echo "unsupported option: $1" >&2; exit 2 ;;
  esac
done
if [ -n "$PREPARED" ]; then
  [ "$PREPARE_ONLY$FILE_TRANSFERS$BASELINE$MEMORY_MATRIX$BEHAVIOR$CANCELLATION$FILESYSTEM$FIFO$SATURATION$RESTART$SERVER_RESTART$LEGACY_CLI$COMPAT_AGENT_MODE$PEER$PEER_CASE$GENERATED$CLI$EVIDENCE$SERVER_BINARY$AGENT_BINARY" = 000000000000000 ] || { echo '--run-prepared cannot be combined with preparation options' >&2; exit 2; }
  WORK="$(cd "$PREPARED" && pwd)"
  python3 "$WORK/artifacts.py" "$WORK" --verify
  mapfile -t prepared_settings < <(python3 - "$WORK/build-manifest.json" <<'PY'
import json,sys
m=json.load(open(sys.argv[1]))
print(m['rpc']); print(int(m['file_transfers'])); print(int(m['baseline'])); print(m['timeout'])
print(int(m.get('memory_matrix',False))); print(m.get('memory_case',{}).get('direction','')); print(m.get('memory_case',{}).get('fixture_bytes',0)); print(int(m.get('behavior',False))); print(int(m.get('cancellation',False))); print(int(m.get('filesystem',False))); print(int(m.get('fifo',False))); print(int(m.get('saturation',False))); print(int(m.get('restart',False))); print(int(m.get('server_restart',False))); print(int(m.get('legacy_cli',False))); print(int(m.get('compat_agent_mode',0))); print(int(m.get('peer',False))); print(m.get('peer_case','')); print(int(m.get('generated',False)))
PY
)
  ADDR="${prepared_settings[0]}"
  FILE_TRANSFERS="${prepared_settings[1]}"
  BASELINE="${prepared_settings[2]}"
  TIMEOUT="${prepared_settings[3]}"
  MEMORY_MATRIX="${prepared_settings[4]}"
  MEMORY_DIRECTION="${prepared_settings[5]}"
  MEMORY_SIZE="${prepared_settings[6]}"
  BEHAVIOR="${prepared_settings[7]}"
  CANCELLATION="${prepared_settings[8]}"
  FILESYSTEM="${prepared_settings[9]}"
  FIFO="${prepared_settings[10]}"
  SATURATION="${prepared_settings[11]}"
  RESTART="${prepared_settings[12]}"
  SERVER_RESTART="${prepared_settings[13]}"
  LEGACY_CLI="${prepared_settings[14]}"
  COMPAT_AGENT_MODE="${prepared_settings[15]}"
  PEER="${prepared_settings[16]}"
  PEER_CASE="${prepared_settings[17]}"
  GENERATED="${prepared_settings[18]}"
  SMOKE_DIR="$WORK"
  # A prepared directory is one attempt. Never overwrite prior evidence.
  mkdir "$WORK/attempt"
else
  if [ "$FILE_TRANSFERS" -eq 1 ] && [ ! -x "$CLI" ]; then
    echo '--file-transfers requires an executable --cli path' >&2; exit 2
  fi
  if [ "$OPERATOR_ACCESS" -eq 1 ] && [ ! -x "$CLI" ]; then
    echo '--operator-access requires an executable --cli path' >&2; exit 2
  fi
  if [ "$OPERATOR_ACCESS" -eq 1 ] && { [ "$PREPARE_ONLY" -eq 1 ] || [ "$FILE_TRANSFERS" -eq 1 ]; }; then
    echo '--operator-access runs immediately and cannot combine with file-transfer modes' >&2; exit 2
  fi
  if [ "$BASELINE" -eq 1 ] && { [ "$FILE_TRANSFERS" -ne 1 ] || [ ! -x "$SERVER_BINARY" ] || [ ! -x "$AGENT_BINARY" ]; }; then
    echo '--baseline requires file-transfer mode and pinned old server/Agent binaries' >&2; exit 2
  fi
  if [ "$COMPAT_AGENT_MODE" -eq 1 ] && { [ -z "$AGENT_BINARY" ] || [ -n "$SERVER_BINARY" ]; }; then echo 'old Agent mode requires only --agent-binary' >&2; exit 2; fi
  if [ "$COMPAT_AGENT_MODE" -eq 2 ] && { [ -z "$SERVER_BINARY" ] || [ -n "$AGENT_BINARY" ]; }; then echo 'old server/new Agent mode requires only --server-binary' >&2; exit 2; fi
  build_args=()
  if [ "$MEMORY_MATRIX" -eq 1 ] || [ "$BEHAVIOR" -eq 1 ] || [ "$PEER" -eq 1 ] || [ "$GENERATED" -eq 1 ]; then
    [ "$BASELINE$SERVER_BINARY$AGENT_BINARY" = 0 ] || { echo 'memory mode requires newly built matching server and Agent'; exit 2; }
    build_args=(-tags merlin_transfer_acceptance)
    if [ "$BEHAVIOR" -eq 1 ]; then TIMEOUT="${TIMEOUT:-1200s}"; else TIMEOUT="${TIMEOUT:-360s}"; fi
  fi
  export GOCACHE="${GOCACHE:-$MERLIN/data/temp/go-build-cache}"
  mkdir -p "$MERLIN/data/temp"
  if [ -n "$EVIDENCE" ]; then
    [ ! -e "$EVIDENCE" ] || { echo 'evidence directory must not already exist' >&2; exit 2; }
    mkdir -m 700 -p "$EVIDENCE"
    WORK="$(cd "$EVIDENCE" && pwd)"
  else
    WORK="$(mktemp -d "$MERLIN/data/temp/merlin-smoke.XXXXXX")"
  fi
  case "$WORK/" in /tmp/*|/dev/shm/*) echo 'evidence must be on disk, not RAM-backed storage' >&2; exit 2 ;; esac
  if [ -n "$SERVER_BINARY" ]; then cp -- "$SERVER_BINARY" "$WORK/merlinServer"; else
    (cd "$MERLIN" && timeout -k 10 300 go build "${build_args[@]}" -o "$WORK/merlinServer" .)
  fi
  (cd "$MERLIN" && timeout -k 10 300 go build -o "$WORK/driver" ./test/smoke/driver)
  if [ -n "$AGENT_BINARY" ]; then cp -- "$AGENT_BINARY" "$WORK/merlinAgent"; else
    (cd "$AGENT" && timeout -k 10 300 go build "${build_args[@]}" -o "$WORK/merlinAgent" .)
  fi
  if [ "$FILE_TRANSFERS" -eq 1 ] || [ "$OPERATOR_ACCESS" -eq 1 ]; then cp -- "$CLI" "$WORK/merlin-cli"; fi
  if [ "$BASELINE" -eq 1 ]; then cp -- "$(dirname "$SERVER_BINARY")/baseline-build.json" "$WORK/"; fi
  if [ "$COMPAT_AGENT_MODE" -eq 1 ]; then cp -- "$(dirname "$AGENT_BINARY")/baseline-build.json" "$WORK/"; fi
  if [ "$COMPAT_AGENT_MODE" -eq 2 ]; then cp -- "$(dirname "$SERVER_BINARY")/baseline-build.json" "$WORK/"; fi
  cp -- "$SMOKE_DIR/run.sh" "$SMOKE_DIR/cli_pty.py" "$SMOKE_DIR/artifacts.py" "$SMOKE_DIR/memory.py" "$WORK/"
  manifest_args=("$WORK" --rpc "$ADDR" --timeout "${TIMEOUT:-180s}" --source "$MERLIN")
  if [ -d "$AGENT/.git" ] || [ -f "$AGENT/.git" ]; then manifest_args+=(--source "$AGENT"); fi
  if [ "$FILE_TRANSFERS" -eq 1 ]; then manifest_args+=(--file-transfers); fi
  if [ "$BASELINE" -eq 1 ]; then manifest_args+=(--baseline); fi
  if [ "$MEMORY_MATRIX" -eq 1 ]; then manifest_args+=(--memory-matrix); fi
  if [ "$BEHAVIOR" -eq 1 ]; then manifest_args+=(--behavior); fi
  if [ "$CANCELLATION" -eq 1 ]; then manifest_args+=(--cancellation); fi
  if [ "$FILESYSTEM" -eq 1 ]; then manifest_args+=(--filesystem); fi
  if [ "$FIFO" -eq 1 ]; then manifest_args+=(--fifo); fi
  if [ "$SATURATION" -eq 1 ]; then manifest_args+=(--saturation); fi
  if [ "$RESTART" -eq 1 ]; then manifest_args+=(--restart); fi
  if [ "$SERVER_RESTART" -eq 1 ]; then manifest_args+=(--server-restart); fi
  if [ "$LEGACY_CLI" -eq 1 ]; then manifest_args+=(--legacy-cli); fi
  if [ "$COMPAT_AGENT_MODE" -ne 0 ]; then manifest_args+=(--compat-agent-mode "$COMPAT_AGENT_MODE"); fi
  if [ "$PEER" -eq 1 ]; then manifest_args+=(--peer --peer-case "$PEER_CASE"); fi
  if [ "$GENERATED" -eq 1 ]; then manifest_args+=(--generated); fi
  python3 "$WORK/artifacts.py" "${manifest_args[@]}"
  echo "Prepared artifacts: $WORK"
  if [ "$PREPARE_ONLY" -eq 1 ]; then exit 0; fi
  SMOKE_DIR="$WORK"
  mkdir "$WORK/attempt"
fi
case "$WORK/" in /tmp/*|/dev/shm/*) echo 'evidence must be on disk, not RAM-backed storage' >&2; exit 2 ;; esac
if [ "$MEMORY_MATRIX" -eq 1 ]; then
  python3 "$WORK/memory.py" "$WORK" --run
  exit $?
fi
if [ "$BEHAVIOR" -eq 1 ]; then
  mkdir -m 700 "$WORK/events" "$WORK/control"
  export MERLIN_TRANSFER_EVENTS_DIR="$WORK/events" MERLIN_TRANSFER_CONTROL_DIR="$WORK/control"
fi
if [ "$PEER" -eq 1 ]; then
  mkdir -m 700 "$WORK/events"
  export MERLIN_TRANSFER_EVENTS_DIR="$WORK/events"
fi
if [ -n "$MEMORY_DIRECTION" ] || [ "$BEHAVIOR" -eq 1 ] || [ "$PEER" -eq 1 ]; then
  mkdir -m 700 "$WORK/metrics"
  export MERLIN_TRANSFER_METRICS_DIR="$WORK/metrics"
fi
mkdir -m 700 "$WORK/temp" "$WORK/cache"
export TMPDIR="$WORK/temp"
if [ "$GENERATED" -eq 1 ]; then export MERLIN_TRANSFER_FIXTURE_DIR="$WORK"; fi
export XDG_CACHE_HOME="$WORK/cache"
SERVER_PID=""
cleanup() {
  rc=$?
  trap - EXIT
  if ! python3 "$SMOKE_DIR/cli_pty.py" --workdir "$WORK" --cleanup; then rc=1; fi
  if [ -n "$SERVER_PID" ] && ! kill -0 "$SERVER_PID" 2>/dev/null; then wait "$SERVER_PID" 2>/dev/null || true; fi
  if ! python3 "$SMOKE_DIR/artifacts.py" "$WORK" --report; then rc=1; fi
  echo "Evidence retained: $WORK"
  exit "$rc"
}
trap cleanup EXIT
# Refuse occupied loopback ports and insufficient disk. Process names confer no ownership.
python3 - "$ADDR" "$WORK" "$MEMORY_DIRECTION" "$BEHAVIOR" "$PEER" "$OPERATOR_ACCESS" <<'PY'
import ipaddress, shutil, socket, sys
host,port=sys.argv[1].rsplit(':',1)
if not ipaddress.ip_address(host).is_loopback: raise SystemExit('smoke RPC must use loopback')
if shutil.disk_usage(sys.argv[2]).free < 2<<30: raise SystemExit('smoke requires at least 2 GiB free disk')
ports=[(host,socket.SOCK_STREAM,int(port)),('127.0.0.1',socket.SOCK_STREAM,18080)]
if sys.argv[4] == "1": ports.append(("127.0.0.1",socket.SOCK_STREAM,18081))
if not sys.argv[3] and sys.argv[4] == "0": ports.extend([('127.0.0.1',socket.SOCK_STREAM,18082),('127.0.0.1',socket.SOCK_STREAM,18443),('127.0.0.1',socket.SOCK_STREAM,18444),('127.0.0.1',socket.SOCK_DGRAM,18445)])
if len(sys.argv) > 5 and sys.argv[5] == '1': ports.extend([('127.0.0.1',socket.SOCK_STREAM,19001),('127.0.0.1',socket.SOCK_DGRAM,19002),('127.0.0.1',socket.SOCK_STREAM,19003)])
if sys.argv[6] == '1': ports.append(('127.0.0.1',socket.SOCK_STREAM,50662))
for bind_host,kind,number in ports:
    with socket.socket(socket.AF_INET,kind) as sock: sock.bind((bind_host,number))
PY
# Built-in test defaults stay inside these local binaries; no credential is
# placed in a command line, manifest, or log by this coordinator.
server_args=(-addr "$ADDR")
if [ "$OPERATOR_ACCESS" -eq 1 ]; then server_args+=(-mcp-addr 127.0.0.1:50662); fi
(cd "$WORK" && exec "$WORK/merlinServer" "${server_args[@]}" >server.log 2>&1) &
SERVER_PID=$!
python3 "$SMOKE_DIR/cli_pty.py" --workdir "$WORK" --record "$SERVER_PID"
for _ in $(seq 1 40); do
  if (exec 3<>"/dev/tcp/${ADDR%%:*}/${ADDR##*:}") 2>/dev/null; then break; fi
  kill -0 "$SERVER_PID" 2>/dev/null || { echo 'owned server exited before readiness' >&2; exit 1; }
  sleep 0.25
done
args=(-addr "$ADDR" -agent "$WORK/merlinAgent" -workdir "$WORK" -timeout "${TIMEOUT:-180s}")
if [ "$FILE_TRANSFERS" -eq 1 ]; then args+=(-file-transfers -cli "$WORK/merlin-cli" -pty-helper "$SMOKE_DIR/cli_pty.py"); fi
if [ "$OPERATOR_ACCESS" -eq 1 ]; then args+=(-operator-access -cli "$WORK/merlin-cli" -pty-helper "$SMOKE_DIR/cli_pty.py"); fi
if [ "$BASELINE" -eq 1 ]; then args+=(-baseline); fi
if [ "$BEHAVIOR" -eq 1 ]; then args+=(-behavior); fi
if [ "$CANCELLATION" -eq 1 ]; then args+=(-cancellation); fi
if [ "$FILESYSTEM" -eq 1 ]; then args+=(-filesystem); fi
if [ "$FIFO" -eq 1 ]; then args+=(-fifo); fi
if [ "$SATURATION" -eq 1 ]; then args+=(-saturation); fi
if [ "$RESTART" -eq 1 ]; then args+=(-restart); fi
if [ "$SERVER_RESTART" -eq 1 ]; then args+=(-server-restart); fi
if [ "$LEGACY_CLI" -eq 1 ]; then args+=(-legacy-cli); fi
if [ "$COMPAT_AGENT_MODE" -ne 0 ]; then args+=(-compat-agent-mode "$COMPAT_AGENT_MODE"); fi
if [ "$PEER" -eq 1 ]; then args+=(-peer -peer-case "$PEER_CASE"); fi
if [ "$GENERATED" -eq 1 ]; then args+=(-generated); fi
if [ -n "$MEMORY_DIRECTION" ]; then args+=(-memory-direction "$MEMORY_DIRECTION" -memory-size "$MEMORY_SIZE"); fi
(cd "$WORK" && exec "$WORK/driver" "${args[@]}") >"$WORK/driver.log" 2>&1 &
DRIVER_PID=$!
python3 "$SMOKE_DIR/cli_pty.py" --workdir "$WORK" --record "$DRIVER_PID"
wait "$DRIVER_PID"
