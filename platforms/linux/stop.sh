#!/usr/bin/env bash
set -euo pipefail

PIDS="$(pgrep -f "netsentinel.*serve|uvicorn.*netsentinel\.main:app" || true)"
if [[ -z "$PIDS" ]]; then
    echo "[*] No running NetSentinel server process found."
    exit 0
fi

echo "[*] Stopping NetSentinel PID(s): $PIDS"
kill $PIDS 2>/dev/null || true
echo "[+] NetSentinel stopped."
