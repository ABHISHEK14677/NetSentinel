#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: scripts/build_macos.sh must be run on macOS (Darwin)." >&2
  exit 1
fi

ARCH="$(uname -m)"
VERSION="$(python3 -c 'import tomllib; print(tomllib.load(open("pyproject.toml","rb"))["project"]["version"])')"

python3 -m pip install --upgrade pip
python3 -m pip install -e . pyinstaller

pyinstaller --clean --noconfirm packaging/macos/netsentinel.spec

if [[ ! -x "dist/netsentinel" ]]; then
  echo "ERROR: dist/netsentinel was not produced." >&2
  exit 1
fi

./dist/netsentinel version --json

ARCHIVE="dist/netsentinel-${VERSION}-macos-${ARCH}.tar.gz"
tar -C dist -czf "$ARCHIVE" netsentinel
shasum -a 256 "$ARCHIVE" > "${ARCHIVE}.sha256"
echo "Built macOS CLI bundle: ${ARCHIVE}"
