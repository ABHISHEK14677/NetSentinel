#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: platforms/macos/install.sh must be run on macOS (Darwin)." >&2
  exit 1
fi

ARCH="$(uname -m)"
MACOS_VER="$(sw_vers -productVersion 2>/dev/null || echo 'unknown')"
echo "Installing NetSentinel on macOS ${MACOS_VER} (${ARCH})..."

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "ERROR: python3 not found. Install Python 3.10+ (e.g., brew install python@3.12)." >&2
  exit 1
fi

"$PYTHON_BIN" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" || {
  echo "ERROR: Python 3.10+ is required." >&2
  exit 1
}

if [[ ! -d ".venv" ]]; then
  "$PYTHON_BIN" -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"

mkdir -p "$HOME/Library/Application Support/NetSentinel/config" \
         "$HOME/Library/Application Support/NetSentinel/data" \
         "$HOME/Library/Logs/NetSentinel"

if [[ ! -f ".env" && -f ".env.example" ]]; then
  cp .env.example .env
fi

echo "Running diagnostics..."
netsentinel doctor || true
echo "Installation complete. Start with: ./.venv/bin/netsentinel ui  (or ./platforms/macos/start.sh)"
