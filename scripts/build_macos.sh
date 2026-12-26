#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: scripts/build_macos.sh must be run on macOS (Darwin)." >&2
  exit 1
fi

ARCH="$(uname -m)"
BUILD_GUI="${BUILD_MACOS_GUI:-1}"

python3 -m pip install --upgrade pip
python3 -m pip install -e . pillow pyinstaller

# 1. Build standalone macOS CLI binary
python3 -m PyInstaller --clean --noconfirm packaging/macos/netsentinel.spec

if [[ ! -x "dist/netsentinel" ]]; then
  echo "ERROR: dist/netsentinel was not produced." >&2
  exit 1
fi

CLI_OUT="dist/netsentinel-macos-${ARCH}"
cp -f "dist/netsentinel" "$CLI_OUT"
chmod 0755 "$CLI_OUT"

# Smoke test CLI binary with isolated temp directories
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export NETSENTINEL_DATA_DIR="${TMP_DIR}/data"
export NETSENTINEL_CONFIG_DIR="${TMP_DIR}/config"
export NETSENTINEL_LOGS_DIR="${TMP_DIR}/logs"
export NETSENTINEL_EVIDENCE_DIR="${TMP_DIR}/evidence"
export NETSENTINEL_UPDATES_DIR="${TMP_DIR}/updates"
export NETSENTINEL_DB_PATH="${TMP_DIR}/data/netsentinel.db"
export NETSENTINEL_FIREWALL_BACKEND="simulator"

"$CLI_OUT" version --json
"$CLI_OUT" status --json
"$CLI_OUT" health --json
"$CLI_OUT" doctor --json
"$CLI_OUT" audit verify --json

if [[ "$ARCH" == "x86_64" ]]; then
  CLI_ARCHIVE_NAME="netsentinel-cli-macos-x64"
else
  CLI_ARCHIVE_NAME="netsentinel-cli-macos-arm64"
fi
CLI_STAGE="${TMP_DIR}/${CLI_ARCHIVE_NAME}"
mkdir -p "$CLI_STAGE"
cp -f "$CLI_OUT" "${CLI_STAGE}/netsentinel"
chmod 0755 "${CLI_STAGE}/netsentinel"
cp -f README.md LICENSE "${CLI_STAGE}/"
tar -C "$TMP_DIR" -czf "dist/${CLI_ARCHIVE_NAME}.tar.gz" "$CLI_ARCHIVE_NAME"

(cd dist && shasum -a 256 "netsentinel-macos-${ARCH}" > "netsentinel-macos-${ARCH}.sha256")
(cd dist && shasum -a 256 "${CLI_ARCHIVE_NAME}.tar.gz" > "${CLI_ARCHIVE_NAME}.tar.gz.sha256")
echo "Built and smoke-tested macOS CLI archive: dist/${CLI_ARCHIVE_NAME}.tar.gz"

# 2. Build macOS GUI (.app packaged into .dmg, falling back to .zip)
if [[ "$BUILD_GUI" == "1" ]]; then
  python3 -m PyInstaller --clean --noconfirm packaging/macos/netsentinel-gui.spec

  if [[ ! -d "dist/NetSentinel.app" ]]; then
    echo "ERROR: dist/NetSentinel.app was not produced." >&2
    exit 1
  fi

  DMG_OUT="dist/NetSentinel-macOS.dmg"
  ZIP_OUT="dist/NetSentinel-macOS.zip"
  rm -f "$DMG_OUT" "$ZIP_OUT"

  if hdiutil create -volname "NetSentinel" -srcfolder "dist/NetSentinel.app" -ov -format UDZO "$DMG_OUT"; then
    (cd dist && shasum -a 256 "NetSentinel-macOS.dmg" > "NetSentinel-macOS.dmg.sha256")
    echo "Built macOS GUI DMG: ${DMG_OUT} (unsigned, unnotarized)"
  else
    echo "WARNING: hdiutil DMG creation failed; falling back to ZIP archive." >&2
    ditto -c -k --sequesterRsrc --keepParent "dist/NetSentinel.app" "$ZIP_OUT"
    (cd dist && shasum -a 256 "NetSentinel-macOS.zip" > "NetSentinel-macOS.zip.sha256")
    echo "Built macOS GUI ZIP: ${ZIP_OUT} (unsigned, unnotarized)"
  fi
fi
