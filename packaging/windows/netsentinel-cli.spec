# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller specification for standalone portable NetSentinel.exe (CLI + Server).
Must be built on a Windows runner:
    pyinstaller --clean --noconfirm packaging/windows/netsentinel-cli.spec
"""

import os
from PyInstaller.utils.hooks import collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))

datas = [
    (os.path.join(ROOT, "web", "templates"), os.path.join("web", "templates")),
    (os.path.join(ROOT, "web", "static"), os.path.join("web", "static")),
    (os.path.join(ROOT, ".env.example"), "."),
]

ico_path = os.path.join(ROOT, "platforms", "windows", "packaging", "assets", "netsentinel.ico")
if os.path.exists(ico_path):
    datas.append((ico_path, os.path.join("platforms", "windows", "packaging", "assets")))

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
        "webview",
        "webview.platforms.edgechromium",
        "webview.platforms.winforms",
        "clr_loader",
        "pythonnet",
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
    name="netsentinel-windows-amd64",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    icon=ico_path if os.path.exists(ico_path) else None,
    version=os.path.join(SPECPATH, "version_info.txt"),
)
