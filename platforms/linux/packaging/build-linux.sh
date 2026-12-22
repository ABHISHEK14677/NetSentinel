#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
VERSION="14.0.0"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"

cd "$ROOT_DIR"

echo "[1/5] Generating Linux PNG & hicolor icons..."
python3 linux/generate_icon.py

echo "[2/5] Building PyInstaller onedir bundle (dist/NetSentinel)..."
pyinstaller --noconfirm --clean linux/netsentinel.spec

echo "[3/5] Building standalone single-file Linux ELF binary (dist/netsentinel-standalone)..."
pyinstaller --noconfirm --clean linux/netsentinel-onefile.spec
chmod +x dist/netsentinel-standalone

echo "[4/5] Packaging Debian/Ubuntu/Kali .deb installer..."
DEB_STAGE="build/deb_stage"
rm -rf "$DEB_STAGE"
mkdir -p "$DEB_STAGE/DEBIAN"
mkdir -p "$DEB_STAGE/opt/netsentinel"
mkdir -p "$DEB_STAGE/usr/bin"
mkdir -p "$DEB_STAGE/usr/share/applications"
mkdir -p "$DEB_STAGE/lib/systemd/system"
mkdir -p "$DEB_STAGE/var/lib/netsentinel"

cp -a dist/NetSentinel/. "$DEB_STAGE/opt/netsentinel/"
chmod 755 "$DEB_STAGE/opt/netsentinel/netsentinel"

cat > "$DEB_STAGE/usr/bin/netsentinel" <<'EOF'
#!/usr/bin/env bash
exec /opt/netsentinel/netsentinel "$@"
EOF
chmod 755 "$DEB_STAGE/usr/bin/netsentinel"

cp linux/netsentinel.desktop "$DEB_STAGE/usr/share/applications/netsentinel.desktop"
chmod 644 "$DEB_STAGE/usr/share/applications/netsentinel.desktop"

cp linux/netsentinel.service "$DEB_STAGE/lib/systemd/system/netsentinel.service"
chmod 644 "$DEB_STAGE/lib/systemd/system/netsentinel.service"

for px in 16 24 32 48 64 128 256 512; do
    ICON_DIR="$DEB_STAGE/usr/share/icons/hicolor/${px}x${px}/apps"
    mkdir -p "$ICON_DIR"
    cp "linux/assets/icons/${px}x${px}/apps/netsentinel.png" "$ICON_DIR/netsentinel.png"
    chmod 644 "$ICON_DIR/netsentinel.png"
done

INSTALLED_SIZE="$(du -sk "$DEB_STAGE" | awk '{print $1}')"

cat > "$DEB_STAGE/DEBIAN/control" <<EOF
Package: netsentinel
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: NetSentinel Team <security@netsentinel.local>
Depends: libc6
Recommends: nftables, iproute2
Description: NetSentinel Active Threat Protection & Automated Response Engine
 Unified host & network intrusion detection, ML anomaly scoring,
 automated nftables response engine, and web/desktop Security Console.
EOF

cat > "$DEB_STAGE/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
mkdir -p /var/lib/netsentinel
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q /usr/share/icons/hicolor || true
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
EOF
chmod 755 "$DEB_STAGE/DEBIAN/postinst"

cat > "$DEB_STAGE/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -e
if command -v systemctl >/dev/null 2>&1; then
    systemctl stop netsentinel.service >/dev/null 2>&1 || true
    systemctl disable netsentinel.service >/dev/null 2>&1 || true
fi
EOF
chmod 755 "$DEB_STAGE/DEBIAN/prerm"

DEB_OUT="dist/netsentinel_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$DEB_STAGE" "$DEB_OUT"

echo "[5/5] Creating portable .tar.gz archive..."
PORTABLE_DIR="build/netsentinel-portable-${VERSION}"
rm -rf "$PORTABLE_DIR"
mkdir -p "$PORTABLE_DIR"
cp dist/netsentinel-standalone "$PORTABLE_DIR/netsentinel"
touch "$PORTABLE_DIR/portable.flag"
cat > "$PORTABLE_DIR/run-portable.sh" <<'EOF'
#!/usr/bin/env bash
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$DIR/netsentinel" --portable "$@"
EOF
chmod +x "$PORTABLE_DIR/netsentinel" "$PORTABLE_DIR/run-portable.sh"

TAR_OUT="dist/netsentinel-${VERSION}-linux-${ARCH}-portable.tar.gz"
tar -C build -czf "$TAR_OUT" "netsentinel-portable-${VERSION}"

echo ""
echo "Build complete! Generated Linux software artifacts:"
echo "  - Standalone ELF binary : dist/netsentinel-standalone"
echo "  - Onedir app bundle     : dist/NetSentinel/netsentinel"
echo "  - Debian/Ubuntu/Kali DEB: ${DEB_OUT}"
echo "  - Portable tarball      : ${TAR_OUT}"
