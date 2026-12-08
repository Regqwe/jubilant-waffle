# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller --onefile spec building complete standalone dist/ZeroNoise.exe (core + Windows UIA/DWM + mitmproxy + local ONNX)."""

from pathlib import Path
from PyInstaller.utils.hooks import (
    collect_data_files,
    collect_dynamic_libs,
    collect_submodules,
)

ROOT = Path(SPECPATH).resolve()
ICON_PATH = str(ROOT / "assets" / "zeronoise.ico")

datas = [
    (str(ROOT / "config" / "defaults.json"), "config"),
    (str(ROOT / "config" / "prompts.yaml"), "config"),
    (str(ROOT / "zeronoise" / "adapters" / "http" / "shell"), "zeronoise/adapters/http/shell"),
    (str(ROOT / "zeronoise" / "adapters" / "network" / "assets"), "zeronoise/adapters/network/assets"),
    (str(ROOT / "assets" / "zeronoise.ico"), "assets"),
    (str(ROOT / "assets" / "zeronoise.png"), "assets"),
    *collect_data_files("mitmproxy"),
    *collect_data_files("mitmproxy_windows"),
    *collect_data_files("publicsuffix2"),
    *collect_data_files("certifi"),
]

binaries = [
    *collect_dynamic_libs("mitmproxy_rs"),
    *collect_dynamic_libs("mitmproxy_windows"),
    *collect_dynamic_libs("onnxruntime"),
    *collect_dynamic_libs("tokenizers"),
    *collect_dynamic_libs("cryptography"),
]

hiddenimports = [
    *collect_submodules("zeronoise"),
    *collect_submodules("uvicorn"),
    *collect_submodules("websockets"),
    *collect_submodules("mitmproxy"),
    *collect_submodules("mitmproxy_rs"),
    *collect_submodules("mitmproxy_windows"),
    *collect_submodules("onnxruntime"),
    *collect_submodules("tokenizers"),
    "pydantic_settings",
    "httpx",
    "numpy",
]

excludes = [
    "tkinter",
    "huggingface_hub",
    "pytest",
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
