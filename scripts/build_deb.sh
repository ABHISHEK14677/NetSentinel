#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(python3 -c 'import tomllib; print(tomllib.load(open("pyproject.toml","rb"))["project"]["version"])')"
ARCH="${DEB_ARCH:-amd64}"
PKG_NAME="netsentinel_${VERSION}_${ARCH}"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

PKG_ROOT="${STAGE_DIR}/${PKG_NAME}"

mkdir -p \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/opt/netsentinel" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/etc/netsentinel" \
  "${PKG_ROOT}/lib/systemd/system" \
  "${PKG_ROOT}/usr/share/applications" \
  "${PKG_ROOT}/usr/share/icons/hicolor/256x256/apps" \
  "${PKG_ROOT}/usr/share/doc/netsentinel"

# Copy application source, web assets, and core test suite for Dashboard Lab
cp -a netsentinel "${PKG_ROOT}/opt/netsentinel/"
cp -a cli "${PKG_ROOT}/opt/netsentinel/"
cp -a web "${PKG_ROOT}/opt/netsentinel/"
cp -a tests "${PKG_ROOT}/opt/netsentinel/"
cp -a pyproject.toml requirements.txt README.md LICENSE .env.example "${PKG_ROOT}/opt/netsentinel/"
find "${PKG_ROOT}/opt/netsentinel" -type d -name "__pycache__" -exec rm -rf {} +

# CLI entry point wrapper
cat > "${PKG_ROOT}/usr/bin/netsentinel" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
export NETSENTINEL_SYSTEM_INSTALL="${NETSENTINEL_SYSTEM_INSTALL:-1}"
export NETSENTINEL_BUNDLE_DIR="${NETSENTINEL_BUNDLE_DIR:-/opt/netsentinel}"
if [[ -x /opt/netsentinel/.venv/bin/netsentinel ]]; then
  exec /opt/netsentinel/.venv/bin/netsentinel "$@"
fi
export PYTHONPATH="/opt/netsentinel:${PYTHONPATH:-}"
exec python3 -m netsentinel.cli.main "$@"
EOF
chmod 0755 "${PKG_ROOT}/usr/bin/netsentinel"

# System configuration, systemd unit, desktop launcher, and documentation
install -m 0640 packaging/linux/debian/netsentinel.env "${PKG_ROOT}/etc/netsentinel/netsentinel.env"
install -m 0644 packaging/linux/debian/netsentinel.service "${PKG_ROOT}/lib/systemd/system/netsentinel.service"
install -m 0644 packaging/linux/debian/netsentinel.desktop "${PKG_ROOT}/usr/share/applications/netsentinel.desktop"
if [[ -f platforms/linux/packaging/assets/netsentinel.png ]]; then
  install -m 0644 platforms/linux/packaging/assets/netsentinel.png "${PKG_ROOT}/usr/share/icons/hicolor/256x256/apps/netsentinel.png"
fi
install -m 0644 README.md "${PKG_ROOT}/usr/share/doc/netsentinel/README.md"
install -m 0644 docs/LINUX.md "${PKG_ROOT}/usr/share/doc/netsentinel/LINUX.md"
install -m 0644 LICENSE "${PKG_ROOT}/usr/share/doc/netsentinel/copyright"

# Debian control metadata & maintainer scripts
sed "s/^Architecture: .*/Architecture: ${ARCH}/" packaging/linux/debian/control > "${PKG_ROOT}/DEBIAN/control"
sed -i "s/^Version: .*/Version: ${VERSION}/" "${PKG_ROOT}/DEBIAN/control"
install -m 0644 packaging/linux/debian/conffiles "${PKG_ROOT}/DEBIAN/conffiles"
install -m 0755 packaging/linux/debian/postinst "${PKG_ROOT}/DEBIAN/postinst"
install -m 0755 packaging/linux/debian/prerm "${PKG_ROOT}/DEBIAN/prerm"
install -m 0755 packaging/linux/debian/postrm "${PKG_ROOT}/DEBIAN/postrm"

mkdir -p dist
DEB_OUT="dist/NetSentinel-Linux-${ARCH}.deb"
dpkg-deb --build --root-owner-group "${PKG_ROOT}" "${DEB_OUT}"
(cd dist && sha256sum "$(basename "${DEB_OUT}")" > "$(basename "${DEB_OUT}").sha256")

echo "Built Debian package: ${DEB_OUT}"
dpkg-deb --info "${DEB_OUT}"
