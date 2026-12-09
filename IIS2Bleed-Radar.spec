# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files


a = Analysis(
    ["run_radar.py"],
    pathex=[str(Path.cwd())],
    binaries=[],
    datas=collect_data_files("iis2bleed_radar"),
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)

# Qt on Windows uses the system ICU; an unrelated ICU DLL can break startup.
a.binaries = [entry for entry in a.binaries if Path(entry[0]).name.lower() != "icuuc.dll"]

pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="IIS2Bleed Radar",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    icon="iis2bleed_radar/app-icon.ico",
    console=False,
)
