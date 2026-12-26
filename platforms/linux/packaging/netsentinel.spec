# -*- mode: python ; coding: utf-8 -*-
import os
from PyInstaller.utils.hooks import collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, "..", "..", ".."))
ICON_PATH = os.path.join(SPECPATH, "assets", "netsentinel.png")

datas = [
    (os.path.join(ROOT, "web", "templates"), os.path.join("web", "templates")),
    (os.path.join(ROOT, "web", "static"), os.path.join("web", "static")),
]
if os.path.exists(ICON_PATH):
    datas.append((ICON_PATH, os.path.join("platforms", "linux", "packaging", "assets")))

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
    excludes=["pytest", "_pytest"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="netsentinel",
    debug=False,
    bootloader_ignore_signals=False,
    strip=True,
    upx=False,
    console=True,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=True,
    upx=False,
    upx_exclude=[],
    name="NetSentinel",
)
