# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller specification for macOS NetSentinel.app desktop GUI bundle.
Must be built on a macOS runner (Apple Silicon arm64 or Intel x86_64):
    python3 -m PyInstaller --clean --noconfirm packaging/macos/netsentinel-gui.spec

Note: Produces an unsigned, unnotarized .app bundle unless Apple Developer
signing and notarization credentials are supplied separately.
"""

import os
import tomllib
from PyInstaller.utils.hooks import collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))
with open(os.path.join(ROOT, "pyproject.toml"), "rb") as _fh:
    VERSION = tomllib.load(_fh)["project"]["version"]

datas = [
    (os.path.join(ROOT, "web", "templates"), os.path.join("web", "templates")),
    (os.path.join(ROOT, "web", "static"), os.path.join("web", "static")),
    (os.path.join(ROOT, ".env.example"), "."),
]

png_icon = os.path.join(ROOT, "platforms", "linux", "packaging", "assets", "netsentinel.png")
if os.path.exists(png_icon):
    datas.append((png_icon, os.path.join("platforms", "linux", "packaging", "assets")))

hiddenimports = (
    collect_submodules("netsentinel")
    + [
        "uvicorn.logging",
        "uvicorn.loops",
        "uvicorn.loops.auto",
        "uvicorn.protocols",
        "uvicorn.protocols.http",
        "uvicorn.protocols.http.auto",
        "uvicorn.protocols.websockets",
        "uvicorn.protocols.websockets.auto",
        "uvicorn.lifespan",
        "uvicorn.lifespan.on",
        "uvicorn.lifespan.off",
        "sqlalchemy.sql.default_comparator",
        "sklearn.ensemble._iforest",
        "sklearn.utils._typedefs",
        "sklearn.neighbors._partition_nodes",
        "psutil",
        "qrcode",
        "qrcode.image.pil",
        "qrcode.image.svg",
        "PIL",
        "PIL.Image",
        "python_multipart",
    ]
)

a = Analysis(
    [os.path.join(ROOT, "netsentinel", "desktop", "app.py")],
    pathex=[ROOT],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "_pytest", "tkinter"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="NetSentinel",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="NetSentinel",
)

app = BUNDLE(
    coll,
    name="NetSentinel.app",
    bundle_identifier="io.github.abhishek14677.netsentinel",
    info_plist={
        "CFBundleName": "NetSentinel",
        "CFBundleDisplayName": "NetSentinel",
        "CFBundleShortVersionString": VERSION,
        "CFBundleVersion": VERSION,
        "NSHighResolutionCapable": True,
        "LSUIElement": False,
    },
)
