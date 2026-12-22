#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: scripts/build_linux.sh must be run on Linux." >&2
  exit 1
fi

bash scripts/build_deb.sh
