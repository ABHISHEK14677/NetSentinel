#!/usr/bin/env bash
set -euo pipefail

LOG_DIR="${NETSENTINEL_LOGS_DIR:-$HOME/Library/Logs/NetSentinel}"
PID_FILE="${LOG_DIR}/netsentinel.pid"

if [[ ! -f "$PID_FILE" ]]; then
  echo "NetSentinel PID file not found (${PID_FILE})."
  exit 0
fi

PID="$(cat "$PID_FILE")"
if kill -0 "$PID" 2>/dev/null; then
  kill "$PID"
  echo "Stopped NetSentinel (PID ${PID})."
else
  echo "NetSentinel process ${PID} is not running."
fi
rm -f "$PID_FILE"
