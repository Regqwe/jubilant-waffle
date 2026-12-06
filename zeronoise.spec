# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller --onefile spec building lightweight standalone dist/ZeroNoise.exe (core + Windows UIA/DWM shell)."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).resolve()
ICON_PATH = str(ROOT / "assets" / "zeronoise.ico")

datas = [
    (str(ROOT / "config" / "defaults.json"), "config"),
    (str(ROOT / "config" / "prompts.yaml"), "config"),
    (str(ROOT / "zeronoise" / "adapters" / "http" / "shell"), "zeronoise/adapters/http/shell"),
    (str(ROOT / "zeronoise" / "adapters" / "network" / "assets"), "zeronoise/adapters/network/assets"),
    (str(ROOT / "assets" / "zeronoise.ico"), "assets"),
]

binaries = []

hiddenimports = [
    *collect_submodules("zeronoise"),
    *collect_submodules("uvicorn"),
    *collect_submodules("websockets"),
    "pydantic_settings",
    "httpx",
]

excludes = [
    "tkinter",
    "mitmproxy",
    "mitmproxy_rs",
    "mitmproxy_windows",
    "aioquic",
    "cryptography",
    "tornado",
    "urwid",
    "ldap3",
    "pygments",
    "publicsuffix2",
    "kaitaistruct",
]

a = Analysis(
    [str(ROOT / "zeronoise" / "app_entry.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe_onefile = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="ZeroNoise",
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
    icon=ICON_PATH,
)
