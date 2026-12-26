#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: scripts/build_linux_cli.sh must be run on Linux." >&2
  exit 1
fi

ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m)"
if [[ "$ARCH" == "x86_64" ]]; then
  ARCH="amd64"
fi

python3 -m pip install --upgrade pip
python3 -m pip install -e ".[linux]" pyinstaller

python3 -m PyInstaller --clean --noconfirm packaging/linux/netsentinel-cli.spec

CLI_BIN="dist/netsentinel-linux-amd64"
if [[ ! -x "$CLI_BIN" ]]; then
  echo "ERROR: $CLI_BIN was not produced." >&2
  exit 1
fi

# Smoke test outside development context using temporary data directories
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export NETSENTINEL_DATA_DIR="${TMP_DIR}/data"
export NETSENTINEL_CONFIG_DIR="${TMP_DIR}/config"
export NETSENTINEL_LOGS_DIR="${TMP_DIR}/logs"
export NETSENTINEL_EVIDENCE_DIR="${TMP_DIR}/evidence"
export NETSENTINEL_UPDATES_DIR="${TMP_DIR}/updates"
export NETSENTINEL_DB_PATH="${TMP_DIR}/data/netsentinel.db"
export NETSENTINEL_FIREWALL_BACKEND="simulator"

"$CLI_BIN" version --json
"$CLI_BIN" status --json
"$CLI_BIN" health --json
"$CLI_BIN" doctor --json
"$CLI_BIN" audit verify --json

CLI_ARCHIVE="dist/netsentinel-cli-linux-x64.tar.gz"
CLI_STAGE="${TMP_DIR}/netsentinel-cli-linux-x64"
mkdir -p "$CLI_STAGE"
cp -f "$CLI_BIN" "${CLI_STAGE}/netsentinel"
chmod 0755 "${CLI_STAGE}/netsentinel"
cp -f README.md LICENSE "${CLI_STAGE}/"
tar -C "$TMP_DIR" -czf "$CLI_ARCHIVE" "netsentinel-cli-linux-x64"

(cd dist && sha256sum "netsentinel-linux-amd64" > "netsentinel-linux-amd64.sha256")
(cd dist && sha256sum "netsentinel-cli-linux-x64.tar.gz" > "netsentinel-cli-linux-x64.tar.gz.sha256")
echo "Built and smoke-tested Linux CLI archive: ${CLI_ARCHIVE}"
