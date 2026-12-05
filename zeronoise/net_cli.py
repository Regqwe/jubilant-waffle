"""CLI for ZeroNoise Stage 2 (Level 3 transparent browser interceptor and CA status/management)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

import httpx

from zeronoise.adapters.network.proxy import run_inprocess_mitm
from zeronoise.adapters.network.windows_env import (
    WindowsCaManager,
    build_mitmdump_command,
    find_mitmdump_executable,
    is_mitmproxy_inprocess_available,
    is_windows_admin,
)
from zeronoise.config import ConfigManager
from zeronoise.runtime_paths import is_frozen


ENTRY_SCRIPT = Path(__file__).resolve().parent / "adapters" / "network" / "proxy.py"


def _check_core_health(core_url: str) -> bool:
    try:
        resp = httpx.get(f"{core_url.rstrip('/')}/api/health", timeout=2.0, trust_env=False)
        return resp.status_code == 200
    except Exception:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m zeronoise.net_cli",
        description="ZeroNoise Level 3 Universal Browser Network Interceptor CLI",
    )
    parser.add_argument(
        "command",
        choices=["status", "plan", "run", "ca-status", "ca-install", "ca-remove"],
    )
    parser.add_argument("--inprocess", action="store_true", help="Запустить DumpMaster внутри текущего процесса")
    args = parser.parse_args(argv)

    cfg_mgr = ConfigManager()
    net_cfg = cfg_mgr.get_network()
    ca_mgr = WindowsCaManager()
    mitmdump_exe = find_mitmdump_executable()

    if args.command == "ca-status":
        print(json.dumps(ca_mgr.status(), ensure_ascii=False, indent=2))
        return 0

    if args.command == "ca-install":
        res = ca_mgr.install()
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("installed") else 1

    if args.command == "ca-remove":
        res = ca_mgr.remove()
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("removed") else 1

    if args.command == "status":
        payload = {
            "mode": net_cfg.mode,
            "is_admin": is_windows_admin(),
            "inprocess_mitm_available": is_mitmproxy_inprocess_available(),
            "mitmdump_found": mitmdump_exe is not None,
            "mitmdump_path": mitmdump_exe,
            "core_url": net_cfg.core_url,
            "core_healthy": _check_core_health(net_cfg.core_url),
            "target_browsers": net_cfg.target_browser_processes,
            "ca": ca_mgr.status(),
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    cmd = build_mitmdump_command(
        net_cfg,
        mitmdump_exe=mitmdump_exe or "mitmdump",
        entry_script=ENTRY_SCRIPT,
    )

    if args.command == "plan":
        print(
            json.dumps(
                {
                    "mitmdump_found": mitmdump_exe is not None,
                    "is_admin": is_windows_admin(),
                    "mode_spec": net_cfg.build_local_mode_spec(),
                    "ignore_hosts_regex": net_cfg.build_mitmproxy_ignore_hosts_regex(),
                    "command": cmd,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    # command == "run"
    if args.inprocess or is_frozen() or not mitmdump_exe:
        if is_mitmproxy_inprocess_available():
            return run_inprocess_mitm()
        print(
            "Ошибка: mitmdump и встроенный mitmproxy не найдены. Установите зависимость network: "
            "uv sync --extra network",
            file=sys.stderr,
        )
        return 2

    if net_cfg.mode == "local" and not is_windows_admin():
        print(
            "Ошибка: режим '--mode local' (WinDivert) требует запуска PowerShell от имени Администратора.",
            file=sys.stderr,
        )
        return 3

    if not _check_core_health(net_cfg.core_url):
        print(
            f"Ошибка: ZeroNoise Core не отвечает по адресу {net_cfg.core_url}. "
            "Сначала запустите .\\start.ps1.",
            file=sys.stderr,
        )
        return 4

    print("Запуск ZeroNoise Network Interceptor:", " ".join(cmd))
    proc = subprocess.Popen(cmd)
    try:
        return proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        try:
            return proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            return 130


if __name__ == "__main__":
    raise SystemExit(main())
