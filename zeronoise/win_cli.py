"""CLI for ZeroNoise Windows 11 workers (Desktop Shell, Light Censor, Sensors, Inspector, HKCU Hygiene)."""

from __future__ import annotations

import argparse
import json

from zeronoise.adapters.sqlite_store import SqliteDatabase, SqliteHygieneBackupRepo
from zeronoise.adapters.windows.censor_overlay import LightCensorOverlayRenderer
from zeronoise.adapters.windows.desktop_shell import DesktopShellRunner
from zeronoise.adapters.windows.region_inspector import NativeRegionInspectorOverlay
from zeronoise.adapters.windows.system_workers import (
    HkcuRegistryAdapter,
    UiaComReader,
    WindowsSensorWorker,
)
from zeronoise.config import ConfigManager
from zeronoise.core.application.windows_services import HygieneService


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
        description="ZeroNoise Windows 11 CLI",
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

    # notif-status
    print(
        json.dumps(
            {
                "notifications": {"available": False, "ingest_endpoint": "/api/notifications/ingest"},
                "uia_com_available": UiaComReader.check_available(),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
