# -*- mode: python ; coding: utf-8 -*-
import os

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))

datas = [
    (os.path.join(ROOT, "dashboard", "templates"), os.path.join("dashboard", "templates")),
    (os.path.join(ROOT, "dashboard", "static"), os.path.join("dashboard", "static")),
    (os.path.join(ROOT, "windows", "assets", "netsentinel.ico"), os.path.join("windows", "assets")),
]

hiddenimports = [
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
    "sqlalchemy.sql.default_comparator",
    "webview",
    "api.routes",
    "api.auth",
    "api.health",
    "config.config",
    "config.app_paths",
    "config.user_config",
    "database.db_service",
    "database.models",
    "response.firewall_manager",
    "response.windows_firewall",
    "response.linux_firewall",
    "response.response_engine",
    "response.response_verifier",
    "response.rollback_manager",
    "response.reconciliation",
    "response.evidence_collector",
    "threat_engine.ml_engine",
    "threat_engine.packet_capture",
    "threat_engine.feature_extractor",
    "desktop.app",
    "desktop.updater",
]

a = Analysis(
    [os.path.join(ROOT, "desktop", "app.py")],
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
    name="NetSentinel",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    icon=os.path.join(ROOT, "windows", "assets", "netsentinel.ico"),
    version=os.path.join(ROOT, "windows", "version_info.txt"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="NetSentinel",
)
