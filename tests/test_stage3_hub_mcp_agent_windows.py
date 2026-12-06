"""End-to-end tests for Stage 3: CoreDataHub, direct DB rules CRUD, HKCU hygiene, notifications, and Win32 UIA primitives."""

from __future__ import annotations

import sys

from fastapi.testclient import TestClient
import pytest

from tests.conftest import InMemorySecretBackend
from zeronoise.adapters.windows import censor_overlay
from zeronoise.adapters.windows.censor_overlay import LightCensorOverlayRenderer
from zeronoise.adapters.windows.system_workers import UiaComReader
from zeronoise.adapters.windows.win32_common import (
    USER32,
    WS_EX_LAYERED,
    WS_EX_NOACTIVATE,
    WS_EX_TOOLWINDOW,
    WS_POPUP,
    set_exclude_from_capture,
)
from zeronoise.bootstrap import create_app
from zeronoise.core.domain.models import RegistrySnapshot, ToastNotification
from zeronoise.core.domain.windows import FORBIDDEN_UIA_PROCESSES, is_uia_process_allowed, validate_hkcu_subkey


class InMemoryHkcuRegistry:
    """Test double for HkcuRegistryPort (never touches the real Windows registry)."""

    def __init__(self, initial: dict[tuple[str, str], RegistrySnapshot] | None = None) -> None:
        self.store: dict[tuple[str, str], RegistrySnapshot] = dict(initial or {})

    def read_value(self, subkey: str, value_name: str) -> RegistrySnapshot:
        clean = validate_hkcu_subkey(subkey)
        return self.store.get((clean, value_name), RegistrySnapshot(existed=False))

    def write_value(self, subkey: str, value_name: str, value_type: str, value: int | str) -> None:
        clean = validate_hkcu_subkey(subkey)
        self.store[(clean, value_name)] = RegistrySnapshot(
            existed=True,
            value_type=value_type,
            value=value,
        )

    def delete_value(self, subkey: str, value_name: str) -> bool:
        clean = validate_hkcu_subkey(subkey)
        return self.store.pop((clean, value_name), None) is not None


class FakeNotificationListener:
    def __init__(self) -> None:
        self.removed_ids: list[int] = []

    def status(self) -> dict:
        return {"available": True, "mode": "test_double"}

    def fetch_recent(self, limit: int = 20) -> list[ToastNotification]:
        return []

    def remove_notification(self, native_id: int) -> bool:
        self.removed_ids.append(native_id)
        return True


def test_core_data_hub_ws_workers_and_active_window(tmp_env) -> None:
    app = create_app(
        env=tmp_env,
        secret_backend=InMemorySecretBackend(),
        registry_adapter=InMemoryHkcuRegistry(),
    )
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        with client.websocket_connect(
            f"/ws/hub?worker=test_censor&role=overlay&topics=window,policy&token={tmp_env.api_token}"
        ) as ws:
            snap = ws.receive_json()
            assert snap["type"] == "hub.snapshot"
            assert any(w["worker_id"] == "test_censor" for w in snap["payload"]["workers"])

            ws.send_json({"type": "heartbeat", "payload": {"pid": 4242, "metrics": {"fps": 60}}})

            r_win = client.post(
                "/api/window/active",
                headers=headers,
                json={
                    "hwnd": 99001,
                    "pid": 1234,
                    "process_name": "Telegram.exe",
                    "title": "Engineering Chat",
                    "bbox": {"x": 10, "y": 20, "w": 900, "h": 700},
                },
            )
            assert r_win.status_code == 200

            seen_types: set[str] = set()
            for _ in range(5):
                ev = ws.receive_json()
                seen_types.add(ev["type"])
                if "window.changed" in seen_types:
                    break
            assert "window.changed" in seen_types

            client.put("/api/policy", headers=headers, json={"censorship_mode": "soft_blur"})
            ev_pol = ws.receive_json()
            assert ev_pol["type"] == "policy.updated"
            assert ev_pol["payload"]["censorship_mode"] == "soft_blur"

        # Disconnecting ws unregisters the worker
        workers = client.get("/api/workers", headers=headers).json()["workers"]
        assert all(w["worker_id"] != "test_censor" for w in workers)


def test_dynamic_rules_crud_and_sni_bypass_protection(tmp_env) -> None:
    app = create_app(
        env=tmp_env,
        secret_backend=InMemorySecretBackend(),
        registry_adapter=InMemoryHkcuRegistry(),
    )
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        # Protected SNI host cannot be blocked
        r_prot = client.post(
            "/api/rules",
            headers=headers,
            json={"kind": "blocked_domain", "value": "online.sberbank.ru"},
        )
        assert r_prot.status_code == 400

        # Add allowed_domain & blocked_domain directly and verify immediate propagation to /api/check-domain
        r_allow = client.post(
            "/api/rules",
            headers=headers,
            json={"kind": "allowed_domain", "value": "rust-lang.org", "origin": "user", "reason": "Docs"},
        )
        assert r_allow.status_code == 200
        assert client.get("/api/check-domain?domain=rust-lang.org", headers=headers).json()["verdict"] == "ALLOW"

        r_blk = client.post(
            "/api/rules",
            headers=headers,
            json={"kind": "blocked_domain", "value": "clickbait.example", "origin": "user", "reason": "Noise"},
        )
        assert r_blk.status_code == 200
        blk_id = r_blk.json()["rule"]["id"]
        assert client.get("/api/check-domain?domain=clickbait.example", headers=headers).json()["verdict"] == "BLOCK"

        # Pause rule via PATCH -> immediately unblocked
        r_pause = client.patch(f"/api/rules/{blk_id}", headers=headers, json={"enabled": False})
        assert r_pause.status_code == 200
        assert client.get("/api/check-domain?domain=clickbait.example", headers=headers).json()["verdict"] != "BLOCK"

        # Re-enable and delete
        assert client.patch(f"/api/rules/{blk_id}", headers=headers, json={"enabled": True}).status_code == 200
        assert client.delete(f"/api/rules/{blk_id}", headers=headers).status_code == 200
        assert client.get("/api/check-domain?domain=clickbait.example", headers=headers).json()["verdict"] != "BLOCK"

        # Update windows config via HTTP
        r_win = client.put("/api/windows/config", headers=headers, json={"uia_scan_interval_ms": 2000})
        assert r_win.status_code == 200
        assert client.get("/api/windows/config", headers=headers).json()["uia_scan_interval_ms"] == 2000


def test_reversible_hkcu_hygiene_and_notifications(tmp_env) -> None:
    subkey_cdm = r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
    subkey_exp = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
    fake_reg = InMemoryHkcuRegistry(
        initial={
            (subkey_cdm, "SubscribedContent-338388Enabled"): RegistrySnapshot(
                existed=True, value_type="REG_DWORD", value=1
            )
        }
    )
    fake_notif = FakeNotificationListener()

    app = create_app(
        env=tmp_env,
        secret_backend=InMemorySecretBackend(),
        registry_adapter=fake_reg,
        notification_listener=fake_notif,
    )
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        # 1. HKCU Hygiene: apply safe tweaks -> backups preserve BOTH existed=True(1) and existed=False
        r_apply = client.post("/api/hygiene/apply", headers=headers, json={"risk_level": "safe"})
        assert r_apply.status_code == 200
        assert "cdm_start_suggestions" in r_apply.json()["applied"]
        assert "explorer_sync_ads" in r_apply.json()["applied"]
        assert fake_reg.read_value(subkey_cdm, "SubscribedContent-338388Enabled").value == 0
        assert fake_reg.read_value(subkey_exp, "ShowSyncProviderNotifications").existed is True

        # Re-applying must NOT overwrite original backup
        r_reapply = client.post("/api/hygiene/apply", headers=headers, json={"risk_level": "safe"})
        assert r_reapply.status_code == 200

        # Rollback restores cdm_start_suggestions to 1 and DELETES explorer_sync_ads
        r_rb = client.post("/api/hygiene/rollback", headers=headers, json={})
        assert r_rb.status_code == 200
        assert fake_reg.read_value(subkey_cdm, "SubscribedContent-338388Enabled").value == 1
        assert fake_reg.read_value(subkey_exp, "ShowSyncProviderNotifications").existed is False

        # Validate HKLM/traversal rejection
        with pytest.raises(ValueError):
            validate_hkcu_subkey(r"HKLM\SOFTWARE\Microsoft\Windows")
        with pytest.raises(ValueError):
            validate_hkcu_subkey(r"Software\..\System")

        # 2. Notifications: critical 2FA/call always ALLOW; noise dismissed and logged in digest
        r_kw = client.post(
            "/api/rules",
            headers=headers,
            json={"kind": "blocked_keyword", "value": "промокод", "origin": "user", "reason": "test spam"},
        )
        assert r_kw.status_code == 200
        r_crit = client.post(
            "/api/notifications/ingest",
            headers=headers,
            json={
                "native_id": 101,
                "app_id": "Telegram.Desktop",
                "app_name": "Telegram",
                "title": "Код подтверждения 2FA: 482910",
                "body": "Не сообщайте код никому",
            },
        )
        assert r_crit.status_code == 200
        assert r_crit.json()["verdict"] == "ALLOW"
        assert r_crit.json()["dismissed"] is False

        r_spam = client.post(
            "/api/notifications/ingest",
            headers=headers,
            json={
                "native_id": 102,
                "app_id": "Promo.App",
                "app_name": "PromoApp",
                "title": "Срочно! ШОК скидки до 90% казино!",
                "body": "промокод INSIDE",
            },
        )
        assert r_spam.status_code == 200
        assert r_spam.json()["verdict"] == "BLOCK"
        assert r_spam.json()["dismissed"] is True
        assert fake_notif.removed_ids == [102]

        digest = client.get("/api/notifications", headers=headers).json()["items"]
        assert len(digest) == 2


def test_windows_uia_whitelist_forbidden_guard_and_native_primitives(monkeypatch) -> None:
    from zeronoise.core.domain.models import ActiveWindowContext, BBox

    allowed = ["Telegram.exe", "Discord.exe"]
    assert is_uia_process_allowed("C:\\Users\\demo\\Telegram.exe", allowed) is True
    assert is_uia_process_allowed("chrome.exe", allowed) is False
    assert is_uia_process_allowed("code.exe", allowed) is False
    # Even if user accidentally lists chrome.exe, hard safety guard rejects browsers/IDEs
    assert is_uia_process_allowed("chrome.exe", ["chrome.exe", "Telegram.exe"]) is False
    assert "chrome.exe" in FORBIDDEN_UIA_PROCESSES
    assert "code.exe" in FORBIDDEN_UIA_PROCESSES

    # Verify LightCensorOverlayRenderer._scan_messages_once skips FORBIDDEN_UIA_PROCESSES without touching COM UIA
    uia_called = {"count": 0}

    def _forbid_uia(*args, **kwargs):
        uia_called["count"] += 1
        raise AssertionError("UIA must never run on FORBIDDEN_UIA_PROCESSES")

    monkeypatch.setattr(UiaComReader, "read_visible_messages_in_rect", staticmethod(_forbid_uia))
    monkeypatch.setattr(
        censor_overlay,
        "get_foreground_window_info",
        lambda: ActiveWindowContext(
            hwnd=111,
            pid=222,
            process_name="chrome.exe",
            title="Chrome",
            bbox=BBox(x=0, y=0, w=1200, h=800),
        ),
    )
    renderer = LightCensorOverlayRenderer()
    renderer._region_rules = [
        {"id": 1, "process": "chrome.exe", "scope": "messages", "rx": 0.1, "ry": 0.1, "rw": 0.5, "rh": 0.5, "keywords": ["spam"]}
    ]
    assert renderer._scan_messages_once() is False
    assert uia_called["count"] == 0

    if sys.platform == "win32" and USER32 is not None:
        hwnd = int(
            USER32.CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                "Static",
                "zn_test_hwnd",
                WS_POPUP,
                0,
                0,
                16,
                16,
                None,
                None,
                None,
                None,
            )
            or 0
        )
        assert hwnd > 0
        try:
            assert set_exclude_from_capture(hwnd) is True
        finally:
            USER32.DestroyWindow(hwnd)

        assert UiaComReader.check_available() is True
