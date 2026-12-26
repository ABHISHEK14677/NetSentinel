# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller specification for standalone Linux NetSentinel CLI binary.
Must be built on a Linux runner (x86_64/amd64):
    pyinstaller --clean --noconfirm packaging/linux/netsentinel-cli.spec
"""

import os
from PyInstaller.utils.hooks import collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))

datas = [
    (os.path.join(ROOT, "web", "templates"), os.path.join("web", "templates")),
    (os.path.join(ROOT, "web", "static"), os.path.join("web", "static")),
    (os.path.join(ROOT, ".env.example"), "."),
]

icon_path = os.path.join(ROOT, "platforms", "linux", "packaging", "assets", "netsentinel.png")
if os.path.exists(icon_path):
    datas.append((icon_path, os.path.join("platforms", "linux", "packaging", "assets")))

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
    [os.path.join(ROOT, "netsentinel", "cli", "main.py")],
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
    a.binaries,
    a.datas,
    [],
    name="netsentinel-linux-amd64",
    debug=False,
    bootloader_ignore_signals=False,
    strip=True,
    upx=False,
    console=True,
)
