"""Frozen-safe resource, executable, and log path resolvers (source + PyInstaller _MEIPASS)."""

from __future__ import annotations

from pathlib import Path
import sys


CREATE_NO_WINDOW = 0x08000000


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def bundle_root() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if is_frozen() and meipass:
        return Path(str(meipass)).resolve()
    return Path(__file__).resolve().parent.parent


def resource_path(*parts: str) -> Path:
    return bundle_root().joinpath(*parts)


def app_executable_dir() -> Path:
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return bundle_root()


def worker_command(*args: str, prefer_console: bool = False) -> list[str]:
    if is_frozen():
        exe = Path(sys.executable).resolve()
        if prefer_console:
            cli_cand = exe.parent / "ZeroNoiseCLI.exe"
            if cli_cand.exists():
                exe = cli_cand
        return [str(exe), *args]
    return [sys.executable, "-m", "zeronoise.app_entry", *args]


def subprocess_creation_flags(*, hidden: bool = True) -> int:
    if sys.platform == "win32" and hidden:
        return CREATE_NO_WINDOW
    return 0


def log_file_path(role: str, data_dir: Path) -> Path:
    logs_dir = Path(data_dir) / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    safe_role = "".join(ch for ch in (role or "app") if ch.isalnum() or ch in "-_") or "app"
    return logs_dir / f"{safe_role}.log"
