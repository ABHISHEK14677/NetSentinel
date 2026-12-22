#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

if [[ -f ".venv/bin/activate" ]]; then
  # shellcheck disable=SC1091
  source .venv/bin/activate
fi

LOG_DIR="${NETSENTINEL_LOGS_DIR:-$HOME/Library/Logs/NetSentinel}"
PID_FILE="${LOG_DIR}/netsentinel.pid"
mkdir -p "$LOG_DIR"

if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "NetSentinel is already running (PID $(cat "$PID_FILE"))."
  exit 0
fi

HOST="${NETSENTINEL_HOST:-127.0.0.1}"
PORT="${NETSENTINEL_PORT:-8000}"

nohup netsentinel serve --host "$HOST" --port "$PORT" >"${LOG_DIR}/server.log" 2>&1 &
echo $! >"$PID_FILE"
echo "NetSentinel started on http://${HOST}:${PORT} (PID $(cat "$PID_FILE"))."
