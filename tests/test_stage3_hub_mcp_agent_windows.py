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
    monkeypatch.setattr(UiaComReader, "read_visible_messages_in_rects", staticmethod(_forbid_uia))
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


def test_uia_tight_selection_drops_containers_offscreen_and_clips_to_viewport() -> None:
    # Simulate a Telegram chat feed (clip_rect: x=300..900, y=60..860)
    clip = (300, 60, 600, 800)
    nodes = [
        {"id": 0, "parent_id": None, "text": "Telegram", "control_type_id": 50032, "bbox": (0, 0, 900, 900), "is_offscreen": False, "depth": 0},
        # Giant feed Pane + Group wrappers (must NEVER be emitted over innocent messages)
        {"id": 1, "parent_id": 0, "text": "", "control_type_id": 50033, "bbox": (300, 60, 600, 800), "is_offscreen": False, "depth": 1},
        {"id": 2, "parent_id": 1, "text": "", "control_type_id": 50026, "bbox": (305, 65, 590, 780), "is_offscreen": False, "depth": 2},
        # Cohesive ListItem message bubble (title + time): must emit ONE card at (320, 100, 340, 64), NOT inner duplicates
        {"id": 3, "parent_id": 2, "text": "", "control_type_id": 50007, "bbox": (320, 100, 340, 64), "is_offscreen": False, "depth": 3},
        {"id": 4, "parent_id": 3, "text": "Шок реклама казино", "control_type_id": 50020, "bbox": (328, 106, 260, 34), "is_offscreen": False, "depth": 4},
        {"id": 5, "parent_id": 3, "text": "12:34", "control_type_id": 50020, "bbox": (615, 144, 38, 14), "is_offscreen": False, "depth": 4},
        # Wide empty-margin ListItem wrapping a single small Text bubble (<55% area) -> must prefer tighter inner Text!
        {"id": 6, "parent_id": 2, "text": "", "control_type_id": 50007, "bbox": (310, 200, 580, 90), "is_offscreen": False, "depth": 3},
        {"id": 7, "parent_id": 6, "text": "Промокод 50% сегодня", "control_type_id": 50020, "bbox": (322, 212, 180, 28), "is_offscreen": False, "depth": 4},
        # Partially scrolled message extending below clip bottom (860) -> must clip height from 70 to 40
        {"id": 8, "parent_id": 2, "text": "Срочный кликбейт", "control_type_id": 50020, "bbox": (320, 820, 220, 70), "is_offscreen": False, "depth": 3},
        # Offscreen virtualized message -> must be dropped
        {"id": 9, "parent_id": 2, "text": "Скрытое за экраном", "control_type_id": 50007, "bbox": (320, 300, 300, 50), "is_offscreen": True, "depth": 3},
    ]

    items = UiaComReader.select_tight_visible_items(nodes, clip)
    assert len(items) == 3

    by_text = {it["text"]: it for it in items}
    # 1. Cohesive ListItem message bubble (single card, no stacked Text child)
    m1 = next(v for k, v in by_text.items() if "Шок реклама казино" in k)
    assert (m1["x"], m1["y"], m1["w"], m1["h"]) == (320, 100, 340, 64)

    # 2. Wide empty-margin ListItem collapsed to tight inner Text bubble
    m2 = by_text["Промокод 50% сегодня"]
    assert (m2["x"], m2["y"], m2["w"], m2["h"]) == (322, 212, 180, 28)

    # 3. Bottom-edge item tightly clipped to clip_rect bottom (860 -> h=40)
    m3 = by_text["Срочный кликбейт"]
    assert (m3["x"], m3["y"], m3["w"], m3["h"]) == (320, 820, 220, 40)


def test_overlay_exact_fit_and_instant_disappear_on_scroll_switch_close(monkeypatch) -> None:
    from zeronoise.adapters.windows.win32_common import (
        EVENT_OBJECT_DESTROY,
        EVENT_SYSTEM_FOREGROUND,
        EVENT_SYSTEM_MINIMIZESTART,
        WM_MOUSEWHEEL,
    )
    from zeronoise.core.domain.models import ActiveWindowContext, BBox

    tg_win = ActiveWindowContext(
        hwnd=5001,
        pid=900,
        process_name="Telegram.exe",
        title="Telegram",
        bbox=BBox(x=100, y=50, w=900, h=800),
    )
    state = {"fg": tg_win, "visible": True, "items": [{"text": "Купи крипто-курс", "x": 450, "y": 210, "w": 240, "h": 42}]}
    scan_calls = {"count": 0, "bump_mid_scan": False}

    renderer = LightCensorOverlayRenderer()
    renderer._blocked_keywords = ["крипто-курс"]
    renderer._active_hwnd = 5001

    monkeypatch.setattr(censor_overlay, "get_foreground_window_info", lambda: state["fg"])
    monkeypatch.setattr(censor_overlay, "get_foreground_hwnd", lambda: state["fg"].hwnd if state["fg"] else 0)
    monkeypatch.setattr(censor_overlay, "is_window_visible_and_not_minimized", lambda h: state["visible"] and h == 5001)

    def _fake_read_rects(hwnd, target_rects):
        scan_calls["count"] += 1
        if scan_calls["bump_mid_scan"]:
            # Simulate mouse wheel scroll arriving WHILE UIA COM scan is in flight
            renderer._on_mouse_input(WM_MOUSEWHEEL)
        return {rid: (list(state["items"]) if rid == "tg_feed" else []) for rid in target_rects}

    monkeypatch.setattr(UiaComReader, "read_visible_messages_in_rects", staticmethod(_fake_read_rects))

    # 1. Single-pass scan creates exact-fit card at (450, 210, 240, 42)
    assert renderer._scan_messages_once() is True
    assert scan_calls["count"] == 1
    assert len(renderer._message_masks) == 1
    mask = next(iter(renderer._message_masks.values()))
    assert (mask["x"], mask["y"], mask["w"], mask["h"]) == (450, 210, 240, 42)
    first_oid = mask["id"]

    # 2. Wheel scroll clears masks IMMEDIATELY (<1 ms, zero ghosting)
    renderer._on_mouse_input(WM_MOUSEWHEEL)
    assert renderer._message_masks == {}
    assert renderer._dirty.is_set() is True

    # 3. Anti-ghosting epoch guard discards stale rects if scroll occurred mid-scan
    scan_calls["bump_mid_scan"] = True
    renderer._scan_messages_once()
    assert renderer._message_masks == {}
    scan_calls["bump_mid_scan"] = False

    # 4. Re-scan after scroll finishes places card at exact new coordinates with STABLE content-keyed ID
    state["items"] = [{"text": "Купи крипто-курс", "x": 450, "y": 130, "w": 240, "h": 42}]
    renderer._scan_messages_once()
    assert len(renderer._message_masks) == 1
    moved = next(iter(renderer._message_masks.values()))
    assert moved["id"] == first_oid
    assert (moved["x"], moved["y"], moved["w"], moved["h"]) == (450, 130, 240, 42)

    # 5. Single transient empty UIA snapshot keeps mask visible on stationary window (0 flicker);
    #    2nd consecutive empty scan confirms disappearance and drops the mask cleanly.
    state["items"] = []
    renderer._scan_messages_once()
    assert len(renderer._message_masks) == 1
    renderer._scan_messages_once()
    assert renderer._message_masks == {}

    # 6. Restore card, then switch foreground window -> clears IMMEDIATELY on EVENT_SYSTEM_FOREGROUND
    state["items"] = [{"text": "Купи крипто-курс", "x": 450, "y": 130, "w": 240, "h": 42}]
    renderer._scan_messages_once()
    assert len(renderer._message_masks) == 1
    renderer._on_win_event(EVENT_SYSTEM_FOREGROUND, 9999)
    assert renderer._message_masks == {}

    # 7. Minimize or Destroy clears masks AND target_hwnd SceneHub objects immediately
    renderer._active_hwnd = 5001
    renderer._objects["win_5001"] = {"id": "win_5001", "target_hwnd": 5001, "x": 100, "y": 50, "w": 500, "h": 500}
    renderer._scan_messages_once()
    renderer._on_win_event(EVENT_SYSTEM_MINIMIZESTART, 5001)
    assert renderer._message_masks == {}
    renderer._on_win_event(EVENT_OBJECT_DESTROY, 5001)
    assert "win_5001" not in renderer._objects

    # 8. Foreground becoming None clears any lingering masks cleanly
    renderer._message_masks["stale"] = {"id": "stale", "target_hwnd": 5001, "x": 1, "y": 1, "w": 50, "h": 20}
    state["fg"] = None
    assert renderer._scan_messages_once() is False
    assert renderer._message_masks == {}


def test_overlay_flicker_guards_events_hysteresis_rebind_and_scroll(monkeypatch) -> None:
    import time
    from zeronoise.adapters.windows.win32_common import (
        CHILDID_SELF,
        EVENT_OBJECT_DESTROY,
        EVENT_OBJECT_HIDE,
        EVENT_OBJECT_LOCATIONCHANGE,
        EVENT_SYSTEM_SCROLLINGSTART,
        OBJID_CARET,
        OBJID_CURSOR,
        OBJID_WINDOW,
        WM_MOUSEWHEEL,
    )
    from zeronoise.core.domain.models import ActiveWindowContext, BBox

    # 1. Child EVENT_OBJECT_HIDE / EVENT_OBJECT_DESTROY & cursor/caret LOCATIONCHANGE must NEVER drop active masks
    renderer = LightCensorOverlayRenderer()
    renderer._filter_mode = "focus"
    renderer._censorship_mode = "strict_hide"
    renderer._active_hwnd = 7001
    renderer._blocked_url_patterns = ["/shorts/"]
    renderer._blocked_keywords = ["brainrot"]
    renderer._objects["win_7001"] = {"id": "win_7001", "target_hwnd": 7001, "x": 10, "y": 10, "w": 400, "h": 300}
    renderer._message_masks["bcard_keep"] = {
        "id": "bcard_keep",
        "target_hwnd": 7001,
        "x": 120,
        "y": 240,
        "w": 320,
        "h": 240,
        "title": "Скрыто ZeroNoise",
        "badge_label": "Скрыто",
        "color": "#0e1a30",
        "accent": "#38bdf8",
        "click_through": True,
    }
    epoch_before = renderer._scroll_epoch
    renderer._on_win_event(EVENT_OBJECT_HIDE, 7001, OBJID_CARET, 0)
    renderer._on_win_event(EVENT_OBJECT_DESTROY, 7001, -1042, 0)
    renderer._on_win_event(EVENT_OBJECT_HIDE, 7001, OBJID_WINDOW, 3)
    renderer._on_win_event(EVENT_OBJECT_LOCATIONCHANGE, 7001, OBJID_CURSOR, 0)
    assert renderer._scroll_epoch == epoch_before
    assert "bcard_keep" in renderer._message_masks
    assert "win_7001" in renderer._objects

    # Real top-level HIDE (window invisible) & DESTROY (OBJID_WINDOW, CHILDID_SELF) DO clear immediately
    monkeypatch.setattr(censor_overlay, "is_window_visible_and_not_minimized", lambda h: False)
    monkeypatch.setattr(censor_overlay, "is_window_alive", lambda h: False)
    renderer._on_win_event(EVENT_OBJECT_HIDE, 7001, OBJID_WINDOW, CHILDID_SELF)
    assert renderer._message_masks == {}
    assert renderer._scroll_epoch > epoch_before
    renderer._on_win_event(EVENT_OBJECT_DESTROY, 7001, OBJID_WINDOW, CHILDID_SELF)
    assert "win_7001" not in renderer._objects

    # 2. URL hysteresis keeps browser_url_block across up to 3 transient empty UIA reads on unchanged (hwnd, title),
    #    drops IMMEDIATELY on allowed URL OR title change, and stays intact across mouse wheel / scroll events.
    state = {
        "hwnd": 8001,
        "title": "YouTube Shorts — Яндекс Браузер",
        "url": "https://www.youtube.com/shorts/abc123",
        "cards": [],
        "meta": {},
    }
    monkeypatch.setattr(
        censor_overlay,
        "get_foreground_window_info",
        lambda: ActiveWindowContext(
            hwnd=state["hwnd"],
            pid=4444,
            process_name="browser.exe",
            title=state["title"],
            bbox=BBox(x=0, y=0, w=1600, h=1000),
        ),
    )
    monkeypatch.setattr(censor_overlay, "get_foreground_hwnd", lambda: state["hwnd"])
    monkeypatch.setattr(censor_overlay, "is_window_visible_and_not_minimized", lambda _h: True)
    monkeypatch.setattr(censor_overlay, "is_transient_owned_popup", lambda _f, _t: False)
    monkeypatch.setattr(UiaComReader, "read_browser_address_url", classmethod(lambda cls, h, b: state["url"]))
    monkeypatch.setattr(
        UiaComReader,
        "probe_browser_visible_cards",
        classmethod(lambda cls, h, rect: list(state["cards"])),
    )
    monkeypatch.setattr(
        UiaComReader,
        "get_last_browser_probe_meta",
        classmethod(lambda cls, h=None, **kw: dict(state["meta"], ts=time.monotonic()) if state["meta"] else {}),
    )

    assert renderer._scan_messages_once() is True
    assert "browser_url_block" in renderer._message_masks

    # Scroll events (wheel + UIA scroll start) must clear card masks but KEEP viewport-pinned browser_url_block
    renderer._message_masks["bcard_extra"] = {
        "id": "bcard_extra",
        "target_hwnd": 8001,
        "x": 50,
        "y": 200,
        "w": 200,
        "h": 200,
    }
    renderer._on_mouse_input(WM_MOUSEWHEEL)
    assert "browser_url_block" in renderer._message_masks
    assert "bcard_extra" not in renderer._message_masks
    renderer._on_win_event(EVENT_SYSTEM_SCROLLINGSTART, 8001, OBJID_WINDOW, CHILDID_SELF)
    assert "browser_url_block" in renderer._message_masks

    # 3 transient empty URL reads on stationary (hwnd, title) preserve browser_url_block
    renderer._last_scroll_ts = 0.0
    state["url"] = ""
    for _ in range(3):
        renderer._last_browser_scan_ts = 0.0
        assert renderer._scan_messages_once() is True
        assert "browser_url_block" in renderer._message_masks

    # 4th consecutive empty read drops it cleanly
    renderer._last_browser_scan_ts = 0.0
    assert renderer._scan_messages_once() is True
    assert "browser_url_block" not in renderer._message_masks

    # Re-confirm URL mask, then verify confirmed allowed URL drops it on 1st scan (0 delay)
    state["url"] = "https://www.youtube.com/shorts/xyz789"
    renderer._last_browser_scan_ts = 0.0
    assert renderer._scan_messages_once() is True
    assert "browser_url_block" in renderer._message_masks

    state["url"] = "https://www.youtube.com/watch?v=clean"
    renderer._last_browser_scan_ts = 0.0
    assert renderer._scan_messages_once() is True
    assert "browser_url_block" not in renderer._message_masks

    # 3. Card stabilization (IoU >= 0.72 oid reuse, <= 4px jitter damping, self-mask occlusion preservation,
    #    and immediate drop when card content becomes ALLOW)
    state["url"] = "https://www.youtube.com/"
    state["title"] = "YouTube — Главная — Яндекс Браузер"
    state["cards"] = [
        {"text": "Brainrot Shorts compilation 2026", "control_type": "Group", "x": 100, "y": 220, "w": 340, "h": 260}
    ]
    renderer._last_browser_scan_ts = 0.0
    assert renderer._scan_messages_once() is True
    card_oids = [k for k in renderer._message_masks if k.startswith("bcard_")]
    assert len(card_oids) == 1
    orig_card_oid = card_oids[0]

    # Slightly altered text (changes sha256 hash) + 3px box jitter -> MUST keep exact oid and coordinates!
    state["cards"] = [
        {"text": "Brainrot Shorts compilation 2026 Channel X 1.2M views", "control_type": "Group", "x": 103, "y": 222, "w": 338, "h": 258}
    ]
    renderer._last_browser_scan_ts = 0.0
    assert renderer._scan_messages_once() is True
    assert list(renderer._message_masks.keys()) == [orig_card_oid]
    c_mask = renderer._message_masks[orig_card_oid]
    assert (c_mask["x"], c_mask["y"], c_mask["w"], c_mask["h"]) == (100, 220, 340, 260)

    # Self-mask probe occlusion (probe returns [] with occluded point inside card mask) -> stays 5/5 scans!
    state["cards"] = []
    state["meta"] = {"occluded_points": [(250, 330)], "budget_exhausted": False, "error": False}
    for _ in range(5):
        renderer._last_browser_scan_ts = 0.0
        assert renderer._scan_messages_once() is True
        assert list(renderer._message_masks.keys()) == [orig_card_oid]

    # Replacing card at same rect with ALLOW item drops mask on 1st scan (0 delay)
    state["meta"] = {}
    state["cards"] = [
        {"text": "Systems programming C++ lecture clean educational", "control_type": "Group", "x": 100, "y": 220, "w": 340, "h": 260}
    ]
    renderer._last_browser_scan_ts = 0.0
    assert renderer._scan_messages_once() is True
    assert renderer._message_masks == {}

    # 4. _sync_windows HWND rebinding, create-before-destroy ordering, and 0 redundant ShowWindow/UpdateLayeredWindow
    class _SyncFakeU32:
        def __init__(self) -> None:
            self.ops: list[tuple[str, int, int]] = []

        def ShowWindow(self, hwnd, cmd) -> bool:
            self.ops.append(("show", int(hwnd.value or 0), int(cmd)))
            return True

        def DestroyWindow(self, hwnd) -> bool:
            self.ops.append(("destroy", int(hwnd.value or 0), 0))
            return True

    fake_u32 = _SyncFakeU32()
    sync_renderer = LightCensorOverlayRenderer()
    next_h = [9000]

    def _fake_create(obj):
        next_h[0] += 1
        h = next_h[0]
        fake_u32.ops.append(("create", h, int(obj.get("target_hwnd") or 0)))
        sync_renderer._own_hwnds.add(h)
        return h

    monkeypatch.setattr(censor_overlay, "USER32", fake_u32)
    monkeypatch.setattr(censor_overlay, "update_layered_window_bgra", lambda h, x, y, w, hh, _b: fake_u32.ops.append(("ulw", h, x)) or True)
    monkeypatch.setattr(censor_overlay, "move_window_noactivate", lambda h, x, y, show=True: fake_u32.ops.append(("move", h, int(show))) or True)
    monkeypatch.setattr(censor_overlay, "get_foreground_hwnd", lambda: 8001)
    monkeypatch.setattr(censor_overlay, "get_window_rect", lambda _h: BBox(0, 0, 1600, 1000))
    monkeypatch.setattr(sync_renderer, "_create_mask_hwnd", _fake_create)

    sync_renderer._message_masks = {
        "bcard_old": {
            "id": "bcard_old",
            "target_hwnd": 8001,
            "x": 100,
            "y": 220,
            "w": 340,
            "h": 260,
            "badge_label": "Blocked",
            "color": "#0e1a30",
            "accent": "#38bdf8",
            "click_through": True,
        }
    }
    sync_renderer._sync_windows()
    hwnd_1 = sync_renderer._hwnds["bcard_old"]
    assert fake_u32.ops == [("create", hwnd_1, 8001), ("ulw", hwnd_1, 100), ("show", hwnd_1, 4)]

    # Re-sync with renamed oid at overlapping rect (IoU >= 0.60) -> MUST reuse hwnd_1 (0 create, 0 destroy, 0 ShowWindow!)
    fake_u32.ops.clear()
    sync_renderer._message_masks = {
        "bcard_renamed": {
            "id": "bcard_renamed",
            "target_hwnd": 8001,
            "x": 102,
            "y": 222,
            "w": 340,
            "h": 260,
            "badge_label": "Blocked",
            "color": "#0e1a30",
            "accent": "#38bdf8",
            "click_through": True,
        }
    }
    sync_renderer._sync_windows()
    assert sync_renderer._hwnds == {"bcard_renamed": hwnd_1}
    assert all(op[0] not in ("create", "destroy", "show", "ulw") for op in fake_u32.ops)
    assert fake_u32.ops == [("move", hwnd_1, 0)]

    # Replace with completely non-overlapping mask -> create/paint new HWND BEFORE destroying old HWND
    fake_u32.ops.clear()
    sync_renderer._message_masks = {
        "bcard_far": {
            "id": "bcard_far",
            "target_hwnd": 8001,
            "x": 900,
            "y": 500,
            "w": 340,
            "h": 260,
            "badge_label": "Blocked Far",
            "color": "#0e1a30",
            "accent": "#38bdf8",
            "click_through": True,
        }
    }
    sync_renderer._sync_windows()
    op_names = [op[0] for op in fake_u32.ops]
    assert op_names == ["create", "ulw", "show", "destroy"]
