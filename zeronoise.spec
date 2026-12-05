# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller --onefile spec building single standalone dist/ZeroNoise.exe (single-process + VPN-parallel)."""

from pathlib import Path
from PyInstaller.utils.hooks import (
    collect_data_files,
    collect_dynamic_libs,
    collect_submodules,
)
import mitmproxy_rs

ROOT = Path(SPECPATH).resolve()
MITM_RS_HOOKS = str(Path(mitmproxy_rs.__file__).resolve().parent / "_pyinstaller")
ICON_PATH = str(ROOT / "assets" / "zeronoise.ico")

datas = [
    (str(ROOT / "config" / "defaults.json"), "config"),
    (str(ROOT / "zeronoise" / "adapters" / "http" / "shell"), "zeronoise/adapters/http/shell"),
    (str(ROOT / "zeronoise" / "adapters" / "network" / "assets"), "zeronoise/adapters/network/assets"),
    (str(ROOT / "assets" / "zeronoise.ico"), "assets"),
]

binaries = []

for pkg in ("mitmproxy", "mitmproxy_rs", "mitmproxy_windows", "publicsuffix2", "certifi", "cryptography", "aioquic"):
    datas += collect_data_files(pkg, include_py_files=False)

# Ensure mitmproxy_windows driver & redirector binaries are explicitly collected
datas += collect_data_files("mitmproxy_windows", include_py_files=True)
for pkg in ("mitmproxy_rs", "mitmproxy_windows", "cryptography", "zstandard", "brotli", "aioquic"):
    binaries += collect_dynamic_libs(pkg)

hiddenimports = [
    *collect_submodules("zeronoise"),
    *collect_submodules("uvicorn"),
    *collect_submodules("websockets"),
    *collect_submodules("mitmproxy.addons"),
    *collect_submodules("mitmproxy.proxy"),
    *collect_submodules("mitmproxy.tools"),
    "mitmproxy_rs",
    "mitmproxy_windows",
    "pydantic_settings",
    "httpx",
    "brotli",
    "zstandard",
    "aioquic",
    "kaitaistruct",
]

a = Analysis(
    [str(ROOT / "zeronoise" / "app_entry.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[MITM_RS_HOOKS],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter"],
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
