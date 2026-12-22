#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

HOST="${NETSENTINEL_HOST:-0.0.0.0}"
PORT="${NETSENTINEL_PORT:-8000}"

if [[ -x ".venv/bin/netsentinel" ]]; then
    exec .venv/bin/netsentinel serve --host "$HOST" --port "$PORT"
elif command -v netsentinel >/dev/null 2>&1; then
    exec netsentinel serve --host "$HOST" --port "$PORT"
else
    exec python3 -m cli.main serve --host "$HOST" --port "$PORT"
fi
