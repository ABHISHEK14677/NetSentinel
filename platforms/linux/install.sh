#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

echo "=== NetSentinel Linux Installer ==="

if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] python3 is required (3.10+)." >&2
    exit 1
fi

PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
echo "[*] Python version: ${PY_VER}"

if command -v nft >/dev/null 2>&1; then
    echo "[+] nftables detected: $(nft --version)"
else
    echo "[!] nftables (nft) not found in PATH. Install with: sudo apt install nftables"
fi

if [[ ! -d ".venv" ]]; then
    echo "[*] Creating .venv..."
    python3 -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"

if [[ ! -f ".env" && -f ".env.example" ]]; then
    cp .env.example .env
    echo "[*] Created .env from .env.example (update secrets before production use)."
fi

echo "[+] Installation complete. Run './platforms/linux/start.sh' or 'source .venv/bin/activate && netsentinel serve'."
