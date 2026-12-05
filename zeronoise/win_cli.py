"""CLI for ZeroNoise Stage 3 (Desktop Shell, Light Censor, Sensors, HKCU Hygiene, Notifications, MCP)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from zeronoise.adapters.sqlite_store import SqliteDatabase, SqliteHygieneBackupRepo
from zeronoise.adapters.windows.censor_overlay import LightCensorOverlayRenderer
from zeronoise.adapters.windows.desktop_shell import DesktopShellRunner
from zeronoise.adapters.windows.region_inspector import NativeRegionInspectorOverlay
from zeronoise.adapters.windows.system_workers import (
    HkcuRegistryAdapter,
    UiaComReader,
    WinRtNotificationAdapter,
    WinRtOcrAdapter,
    WindowsSensorWorker,
    write_sparse_package_manifest,
)
from zeronoise.config import ConfigManager
from zeronoise.core.application.windows_services import HygieneService
from zeronoise.runtime_paths import worker_command


def _build_hygiene(cfg_mgr: ConfigManager) -> tuple[SqliteDatabase, HygieneService]:
    db = SqliteDatabase(cfg_mgr.db_path)
    backup = SqliteHygieneBackupRepo(db)
    svc = HygieneService(
        config_control=cfg_mgr,
        registry=HkcuRegistryAdapter(),
        backup_store=backup,
    )
    return db, svc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m zeronoise.win_cli",
        description="ZeroNoise Stage 3 Windows 11 CLI",
    )
    parser.add_argument(
        "command",
        choices=[
            "shell",
            "censor",
            "censor-demo",
            "inspect",
            "sensors",
            "hygiene-audit",
            "hygiene-apply",
            "hygiene-rollback",
            "notif-status",
            "notif-manifest",
            "mcp-config",
        ],
    )
    parser.add_argument("--risk", choices=["safe", "moderate"], default="safe")
    parser.add_argument("--duration", type=float, default=5.0)
    args = parser.parse_args(argv)

    cfg_mgr = ConfigManager()

    if args.command == "shell":
        DesktopShellRunner().run()
        return 0

    if args.command == "censor":
        LightCensorOverlayRenderer().run()
        return 0

    if args.command == "censor-demo":
        LightCensorOverlayRenderer().run(demo_duration_sec=args.duration)
        return 0

    if args.command == "inspect":
        NativeRegionInspectorOverlay().run()
        return 0

    if args.command == "sensors":
        WindowsSensorWorker().run()
        return 0

    if args.command == "hygiene-audit":
        db, svc = _build_hygiene(cfg_mgr)
        try:
            print(json.dumps({"items": svc.audit()}, ensure_ascii=False, indent=2))
        finally:
            db.close()
        return 0

    if args.command == "hygiene-apply":
        db, svc = _build_hygiene(cfg_mgr)
        try:
            print(json.dumps(svc.apply(risk_level=args.risk), ensure_ascii=False, indent=2))
        finally:
            db.close()
        return 0

    if args.command == "hygiene-rollback":
        db, svc = _build_hygiene(cfg_mgr)
        try:
            print(json.dumps(svc.rollback(), ensure_ascii=False, indent=2))
        finally:
            db.close()
        return 0

    if args.command == "notif-status":
        print(
            json.dumps(
                {
                    "notifications": WinRtNotificationAdapter().status(),
                    "uia_com_available": UiaComReader.check_available(),
                    "winrt_ocr_available": WinRtOcrAdapter.check_available(),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if args.command == "notif-manifest":
        out_dir = cfg_mgr.data_dir / "sparse_package"
        print(json.dumps(write_sparse_package_manifest(out_dir, sys.executable), ensure_ascii=False, indent=2))
        return 0

    # mcp-config
    rt = cfg_mgr.get_runtime()
    mcp_cmd = worker_command("--role", "mcp-stdio", prefer_console=True)
    print(
        json.dumps(
            {
                "mcpServers": {
                    "zeronoise": {
                        "command": mcp_cmd[0],
                        "args": mcp_cmd[1:],
                        "cwd": str(Path(__file__).resolve().parents[1]),
                    }
                },
                "httpEndpoint": f"http://{rt.host}:{rt.port}/mcp",
                "authHeader": "X-ZeroNoise-Token",
                "dataDir": str(cfg_mgr.data_dir),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
