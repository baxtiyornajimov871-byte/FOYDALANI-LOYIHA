# -*- mode: python ; coding: utf-8 -*-
"""Reproducible Windows one-file build for INTEGRIX."""
from PyInstaller.utils.hooks import collect_all, collect_submodules

watchdog_datas, watchdog_binaries, watchdog_hidden = collect_all("watchdog")
crypto_datas, crypto_binaries, crypto_hidden = collect_all("cryptography")

a = Analysis(
    ["run.py"],
    pathex=["src"],
    binaries=watchdog_binaries + crypto_binaries,
    datas=watchdog_datas + crypto_datas + [("build/INTEGRIX.ico", "assets"), ("static/ui_contract.json", "static")],
    hiddenimports=watchdog_hidden + crypto_hidden + collect_submodules("watchdog"),
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "tests"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="INTEGRIX",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="build/INTEGRIX.ico",
    uac_admin=False,
)
