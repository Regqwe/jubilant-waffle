"""Tests for Shell UI CSP/settings, native region inspector, EffectivePolicyStore revision cache, mask renderers, and URL pattern blocking."""

from __future__ import annotations

import asyncio
import base64
import json

from fastapi.testclient import TestClient

from tests.conftest import InMemorySecretBackend
from zeronoise.adapters.windows.glass_renderer import render_glass_border_strip_bgra
from zeronoise.adapters.windows.region_inspector import (
    NativeRegionInspectorOverlay,
    render_selection_box_bgra,
)
from zeronoise.adapters.windows.win32_common import (
    crop_and_downscale_bgra,
    decode_png_to_bgra,
    encode_bgra_to_png,
    make_frosted_glass_mask_bgra,
    render_photo_mask_bgra,
    render_text_badge_bgra,
)
from zeronoise.bootstrap import build_container, create_app
from zeronoise.config import ConfigManager
from zeronoise.core.application.network_filter import NetworkFilterService
from zeronoise.core.domain.models import (
    BBox,
    Observation,
    describe_rule_human,
    format_window_region_rule,
    parse_window_region_rule,
)
from zeronoise.core.domain.network import PageBridgeTokenSigner


class _FakeFlow:
    def __init__(self, *, url: str, host: str, path: str, headers: dict[str, str] | None = None) -> None:
        self.method = "GET"
        self.scheme = "https"
        self.host = host
        self.port = 443
        self.path = path
        self.url = url
        self.request_headers = dict(headers or {})
        self.request_body = b""
        self.response_status: int | None = None
        self.response_headers: dict[str, str] = {}
        self.response_body: bytes | None = None

    def has_response(self) -> bool:
        return self.response_body is not None

    def set_response(self, status: int, body: bytes, headers: dict[str, str]) -> None:
        self.response_status = status
        self.response_body = body
        self.response_headers = dict(headers)

    def set_response_header(self, name: str, value: str) -> None:
        self.response_headers[name] = value

    def delete_response_header(self, name: str) -> None:
        self.response_headers.pop(name, None)

    def update_response_body(self, body: bytes) -> None:
        self.response_body = body


class _StubBridge:
    async def get_policy_summary(self) -> dict:
        return {
            "mode": "focus",
            "blocked_domains": [],
            "blocked_url_patterns": ["/shorts/", "/reels/"],
        }

    async def check_domain(self, domain: str, *, source: str = "mitm") -> dict:
        return {"domain": domain, "verdict": "ALLOW", "category": "неизвестно", "reason": ""}

    async def classify(self, items, *, fast_only: bool = False, timeout_sec=None):
        return {"results": []}

    async def send_feedback(self, *, text: str, domain: str, desired_action: str, app: str = ""):
        return {"ok": True}

    async def undo_feedback(self, vector_id: int):
        return None


def test_shell_filters_noisy_ws_events_and_removed_routes_return_404(tmp_env) -> None:
    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        for method, path in (
            ("GET", "/api/audit/false-positives"),
            ("POST", "/api/audit/false-positives/run"),
            ("POST", "/api/blocking/generate"),
            ("POST", "/api/blocking/preview"),
            ("POST", "/api/blocking/apply-plan"),
            ("GET", "/api/proposals"),
            ("GET", "/api/pending"),
            ("POST", "/api/agent/chat"),
            ("POST", "/api/agent/heartbeat"),
            ("POST", "/mcp"),
        ):
            assert client.request(method, path, headers=headers).status_code == 404

        js = client.get("/shell/static/shell.js").text
        assert "refreshInFlight" in js
        assert 'etype === "hub.snapshot" || etype === "worker.heartbeat" || etype === "window.changed"' in js
        for removed_call in (
            "/api/proposals",
            "/api/audit/false-positives",
            "/api/blocking/generate",
            "/api/blocking/preview",
            "/api/blocking/apply-plan",
        ):
            assert removed_call not in js


def test_unified_shell_settings_keys_runtime_and_csp(tmp_env) -> None:
    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        html_text = client.get("/shell").text
        js_text = client.get("/shell/static/shell.js").text
        assert "btnToggleExplore" in html_text
        assert "btnSaveAbstractPrompt" in html_text
        assert "btnAddRule" in html_text
        assert "modelsRouterList" in html_text
        assert "maskOpacitySlider" in html_text
        assert "maskDarknessSlider" in html_text
        assert "btnPickMaskPhoto" in html_text
        assert "maskPhotoInput" in html_text
        assert "chkMaskPhotoEnabled" in html_text
        assert "btnTestAbstract" in html_text
        assert "abstractTestInput" in html_text
        assert "blockDescriptionInput" in html_text
        assert "liveLogsList" in html_text
        assert "engineKeyInput" in html_text
        assert "onclick=" not in html_text.lower()
        assert "innerHTML" not in js_text and "eval(" not in js_text

        # Configure Google + OpenAI-compatible keys & runtime URL & policy models from unified shell API
        r_g = client.put(
            "/api/secrets/engine-key",
            headers=headers,
            json={"provider": "google", "api_key": "AIza-shell-unified-123"},
        )
        assert r_g.status_code == 200 and r_g.json()["configured"] is True

        r_o = client.put(
            "/api/secrets/engine-key",
            headers=headers,
            json={"provider": "openai_compat", "api_key": "sk-test-oai-999"},
        )
        assert r_o.status_code == 200 and r_o.json()["configured"] is True

        r_rt = client.put(
            "/api/runtime",
            headers=headers,
            json={"openai_base_url": "http://127.0.0.1:11434/v1"},
        )
        assert r_rt.status_code == 200
        assert r_rt.json()["runtime"]["openai_base_url"] == "http://127.0.0.1:11434/v1"

        r_pol = client.put(
            "/api/policy",
            headers=headers,
            json={
                "blocked_categories": ["shorts", "реклама"],
                "allowed_topics": ["программирование", "документация"],
                "custom_prompt": "Скрывай всё кроме учёбы",
            },
        )
        assert r_pol.status_code == 200
        assert "shorts" in r_pol.json()["blocked_categories"]

        r_wcfg = client.put(
            "/api/windows/config",
            headers=headers,
            json={"mask_opacity": 0.35},
        )
        assert r_wcfg.status_code == 200
        assert abs(float(r_wcfg.json()["mask_opacity"]) - 0.35) < 1e-6


def test_region_helpers_and_crop_bgra() -> None:
    raw = format_window_region_rule(
        process="Telegram.exe",
        title_contains="Telegram",
        rx=0.65,
        ry=0.1,
        rw=0.5,  # gets clamped to 1.0 - 0.65 = 0.35
        rh=0.4,
        label="Сторис",
    )
    parsed = parse_window_region_rule(raw)
    assert parsed is not None
    assert parsed["process"] == "telegram.exe"
    assert abs(parsed["rw"] - 0.35) < 1e-4

    src = bytes([10, 20, 30, 255] * (100 * 80))
    cw, ch, cropped = crop_and_downscale_bgra(100, 80, src, 10, 10, 80, 60, max_edge=40)
    assert cw == 40 and ch == 30 and len(cropped) == 40 * 30 * 4

    overlay_bgra = render_selection_box_bgra(120, 80, label="test")
    assert len(overlay_bgra) == 120 * 80 * 4

    raw_msg = format_window_region_rule(
        process="Telegram.exe",
        title_contains="Чат",
        rx=0.3,
        ry=0.1,
        rw=0.65,
        rh=0.8,
        label="Лента сообщений",
        scope="messages",
        keywords=["реклама", "промокод"],
        abstract_prompt="убери прогревы",
        opacity=0.45,
    )
    parsed_msg = parse_window_region_rule(raw_msg)
    assert parsed_msg is not None
    assert parsed_msg["scope"] == "messages"
    assert "реклама" in parsed_msg["keywords"]
    assert parsed_msg["abstract_prompt"] == "убери прогревы"
    assert abs(float(parsed_msg["opacity"]) - 0.45) < 1e-4

    human_msg = describe_rule_human("blocked_window_region", raw_msg, "Реклама в чате")
    assert human_msg["scope"] == "messages"
    assert "гаджет остаётся доступен" in human_msg["detail"].lower()
    assert "сообщени" in human_msg["title"].lower()

    glass = make_frosted_glass_mask_bgra(64, 48, alpha=107, label="Скрыто")
    assert len(glass) == 64 * 48 * 4
    sel_box = render_selection_box_bgra(120, 80)
    assert len(sel_box) == 120 * 80 * 4
    badge = render_text_badge_bgra(160, 32, "Тест HUD")
    assert len(badge) == 160 * 32 * 4


def test_inspector_samples_and_direct_region_rule_crud(tmp_env) -> None:
    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        tiny_png = encode_bgra_to_png(8, 8, bytes([20, 40, 80, 255] * 64))
        crop_b64 = base64.b64encode(tiny_png).decode("ascii")
        r_add = client.post(
            "/api/inspector/samples",
            headers=headers,
            json={
                "process_name": "chrome.exe",
                "window_title": "YouTube - Google Chrome",
                "hwnd": 12345,
                "rx": 0.68,
                "ry": 0.14,
                "rw": 0.28,
                "rh": 0.65,
                "pixel_x": 800,
                "pixel_y": 140,
                "pixel_w": 320,
                "pixel_h": 500,
                "uia_name": "Shorts",
                "uia_control_type": "Pane",
                "crop_b64": crop_b64,
            },
        )
        assert r_add.status_code == 200
        sample_id = r_add.json()["sample"]["id"]

        r_note = client.patch(
            f"/api/inspector/samples/{sample_id}",
            headers=headers,
            json={"note": "Боковая панель"},
        )
        assert r_note.status_code == 200

        # Add blocked_window_region rule directly via /api/rules
        region_val = json.dumps(
            {
                "process": "chrome.exe",
                "title_contains": "youtube",
                "rx": 0.68,
                "ry": 0.14,
                "rw": 0.28,
                "rh": 0.65,
                "scope": "region",
                "label": "Боковая колонка",
            },
            ensure_ascii=False,
        )
        r_rule = client.post(
            "/api/rules",
            headers=headers,
            json={"kind": "blocked_window_region", "value": region_val, "origin": "user", "reason": "Убрать панель"},
        )
        assert r_rule.status_code == 200

        hub_state = client.get("/api/hub/state", headers=headers).json()
        assert len(hub_state["window_region_rules"]) == 1

        rules = client.get("/api/rules", headers=headers).json()["rules"]
        assert len(rules) == 1
        assert rules[0]["human"]["title"]
        assert rules[0]["human"]["detail"]

        r_del = client.delete(f"/api/inspector/samples/{sample_id}", headers=headers)
        assert r_del.status_code == 200


def test_effective_policy_store_revision_cache(tmp_env) -> None:
    container = build_container(env=tmp_env, secret_backend=InMemorySecretBackend())
    try:
        call_count = {"list_rules": 0}
        orig_list = container.rule_store.list_rules

        def _spy_list(*args, **kwargs):
            call_count["list_rules"] += 1
            return orig_list(*args, **kwargs)

        container.rule_store.list_rules = _spy_list  # type: ignore[method-assign]

        p1 = container.policy_store.get_policy()
        p2 = container.policy_store.get_policy()
        assert p1 is p2
        assert call_count["list_rules"] == 0  # Already warm-cached from bootstrap; zero SQLite hits

        # Adding a rule bumps rule_store.revision -> cache invalidates automatically
        entry = container.rule_store.add_rule(
            kind="blocked_domain",
            value="noisy-news.example",
            origin="user",
            confidence=1.0,
            reason="test",
        )
        p3 = container.policy_store.get_policy()
        assert p3 is not p2
        assert call_count["list_rules"] == 1
        assert "noisy-news.example" in p3.domains.blocked_domains

        # Updating base policy bumps config_manager.policy_revision -> cache invalidates automatically
        container.policy_store.update_policy({"mode": "balanced"})
        p4 = container.policy_store.get_policy()
        assert p4.mode == "balanced"
        assert call_count["list_rules"] == 2

        # Disabling the rule bumps rule_store.revision -> removed from effective policy
        container.rule_store.set_rule_enabled(entry.id, False)
        p5 = container.policy_store.get_policy()
        assert "noisy-news.example" not in p5.domains.blocked_domains
        assert call_count["list_rules"] == 3
    finally:
        container.db.close()


def test_network_filter_blocks_direct_url_patterns(tmp_env) -> None:
    cfg = ConfigManager(tmp_env).get_network()
    svc = NetworkFilterService(
        config=cfg,
        core_client=_StubBridge(),
        signer=PageBridgeTokenSigner(secret="test-secret"),
        agent_js=b"console.log('ok');",
        agent_css=b"body{}",
    )

    flow_doc = _FakeFlow(
        url="https://video.example/shorts/abc123",
        host="video.example",
        path="/shorts/abc123",
        headers={"Accept": "text/html", "Sec-Fetch-Dest": "document"},
    )
    asyncio.run(svc.handle_request(flow_doc))
    assert flow_doc.response_status == 451

    flow_sub = _FakeFlow(
        url="https://video.example/reels/xyz",
        host="video.example",
        path="/reels/xyz",
        headers={"Accept": "application/json", "Sec-Fetch-Dest": "empty"},
    )
    asyncio.run(svc.handle_request(flow_sub))
    assert flow_sub.response_status == 204

    flow_ok = _FakeFlow(
        url="https://video.example/watch?v=123",
        host="video.example",
        path="/watch?v=123",
        headers={"Accept": "text/html", "Sec-Fetch-Dest": "document"},
    )
    asyncio.run(svc.handle_request(flow_ok))
    assert flow_ok.response_status is None
    assert svc.stats()["url_patterns_blocked"] == 2


def test_v031_resilient_region_parsing() -> None:
    nested = json.dumps(
        {
            "process_name": "Telegram.exe",
            "normalized_bbox": {"rx": 0.1, "ry": 0.1, "rw": 0.6, "rh": 0.8},
            "scope": "messages",
            "keywords": "кликбейт, мемчики; реклама",
            "abstract_prompt": "скрывать мусор",
        },
        ensure_ascii=False,
    )
    parsed = parse_window_region_rule(nested)
    assert parsed is not None
    assert parsed["process"] == "telegram.exe"
    assert abs(parsed["rw"] - 0.6) < 1e-4
    assert parsed["scope"] == "messages"
    assert parsed["keywords"] == ["кликбейт", "мемчики", "реклама"]


def test_v031_orchestrator_compact_gadget_mask_opacity_and_clear_on_allow(tmp_env) -> None:
    container = build_container(env=tmp_env, secret_backend=InMemorySecretBackend())
    try:
        container.config_manager.update_windows({"mask_opacity": 0.37})
        container.rule_store.add_rule(
            kind="blocked_keyword",
            value="Инфоцыганство",
            origin="test",
            confidence=1.0,
            reason="Тест",
        )

        obs_block = Observation(
            id="win_9991",
            source="uia",
            app_or_domain="Telegram.exe",
            title="Инфоцыганство: купи курс",
            hwnd=9991,
            bbox=BBox(x=100, y=50, w=800, h=900),
        )
        dec1 = asyncio.run(container.orchestrator.classify_batch([obs_block]))
        assert dec1[0].verdict == "BLOCK"
        objs = container.scene_hub.snapshot().objects
        assert len(objs) == 1
        assert objs[0].h >= 800 and objs[0].x > 100  # Full right-hand pane, left sidebar stays clickable
        assert abs(objs[0].opacity - 0.37) < 1e-4

        obs_allow = Observation(
            id="win_9991",
            source="uia",
            app_or_domain="Telegram.exe",
            title="Рабочий чат Python",
            hwnd=9991,
            bbox=BBox(x=100, y=50, w=800, h=900),
        )
        dec2 = asyncio.run(container.orchestrator.classify_batch([obs_allow]))
        assert dec2[0].verdict == "ALLOW"
        assert len(container.scene_hub.snapshot().objects) == 0

        # Browser / other interactive apps still use compact top warning strip instead of covering whole screen
        obs_browser = Observation(
            id="win_9992",
            source="uia",
            app_or_domain="browser.exe",
            title="Инфоцыганство: обзор",
            hwnd=9992,
            bbox=BBox(x=100, y=50, w=800, h=900),
        )
        dec_br = asyncio.run(container.orchestrator.classify_batch([obs_browser]))
        assert dec_br[0].verdict == "BLOCK"
        objs_br = container.scene_hub.snapshot().objects
        assert len(objs_br) == 1 and objs_br[0].h <= 56
    finally:
        container.db.close()


def test_v031_inspector_chain_synthesizes_resizable_levels_from_giant_pane() -> None:
    wb = BBox(x=50, y=40, w=700, h=1080)
    raw = [
        {"name": "", "control_type": "Pane", "bbox": {"x": 58, "y": 44, "w": 684, "h": 1072}},
    ]
    chain = NativeRegionInspectorOverlay._build_selectable_chain(wb, raw, 320, 400)
    assert len(chain) >= 3
    assert chain[0]["bbox"]["h"] < 150
    areas = [c["bbox"]["w"] * c["bbox"]["h"] for c in chain]
    assert areas == sorted(areas)
    assert all((c["bbox"]["w"] * c["bbox"]["h"]) <= int(wb.w * wb.h * 0.78) for c in chain)


def _mean_rgb_luminance(bgra: bytes) -> float:
    total = 0
    pixels = len(bgra) // 4
    for i in range(0, len(bgra), 4):
        total += bgra[i] + bgra[i + 1] + bgra[i + 2]
    return total / float(max(1, pixels * 3))


def test_v032_ten_x_darkening_and_photo_mask_renderer() -> None:
    bright_glass = make_frosted_glass_mask_bgra(
        64, 48, fill_rgb=(140, 180, 220), alpha=200, border_rgb=(200, 220, 250), darkness=0.0
    )
    dark_glass = make_frosted_glass_mask_bgra(
        64, 48, fill_rgb=(140, 180, 220), alpha=200, border_rgb=(200, 220, 250), darkness=1.0
    )
    lum_b = _mean_rgb_luminance(bright_glass)
    lum_d = _mean_rgb_luminance(dark_glass)
    assert lum_b > 0 and (lum_b / max(0.01, lum_d)) >= 8.5

    strip_bright = render_glass_border_strip_bgra(
        120, 5, edge="top", theme="newyear_glass", filter_mode="focus", agent_mode="sleep", darkness=0.0
    )
    strip_dark = render_glass_border_strip_bgra(
        120, 5, edge="top", theme="newyear_glass", filter_mode="focus", agent_mode="sleep", darkness=1.0
    )
    assert _mean_rgb_luminance(strip_bright) / max(0.01, _mean_rgb_luminance(strip_dark)) >= 8.5

    src_px = bytes([80, 160, 240, 255] * (40 * 30))
    png = encode_bgra_to_png(40, 30, src_px)
    decoded = decode_png_to_bgra(png)
    assert decoded is not None
    dw, dh, d_bgra = decoded
    assert dw == 40 and dh == 30 and len(d_bgra) == 40 * 30 * 4

    photo_bright = render_photo_mask_bgra(80, 50, dw, dh, d_bgra, alpha=200, darkness=0.0)
    photo_dark = render_photo_mask_bgra(80, 50, dw, dh, d_bgra, alpha=200, darkness=1.0)
    assert len(photo_bright) == 80 * 50 * 4
    assert len(photo_dark) == 80 * 50 * 4
    assert _mean_rgb_luminance(photo_dark) / max(0.01, _mean_rgb_luminance(photo_bright)) >= 0.85

    assert render_photo_mask_bgra(80, 50, dw, dh, d_bgra, alpha=0, darkness=0.5) == b"\x00" * (80 * 50 * 4)
    assert make_frosted_glass_mask_bgra(80, 50, alpha=0, darkness=0.5) == b"\x00" * (80 * 50 * 4)


def test_v032_mask_darkness_config_and_mask_image_api(tmp_env) -> None:
    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        r_cfg = client.put(
            "/api/windows/config",
            headers=headers,
            json={"mask_darkness": 1.0, "mask_opacity": 1.0},
        )
        assert r_cfg.status_code == 200
        d_cfg = r_cfg.json()
        assert abs(float(d_cfg["mask_darkness"]) - 1.0) < 1e-6
        assert abs(float(d_cfg["mask_opacity"]) - 1.0) < 1e-6

        r_bad = client.post(
            "/api/windows/mask-image",
            headers=headers,
            json={"image_b64": base64.b64encode(b"not-a-png").decode("ascii"), "filename": "bad.jpg"},
        )
        assert r_bad.status_code == 400

        png = encode_bgra_to_png(24, 24, bytes([40, 120, 220, 255] * (24 * 24)))
        r_up = client.post(
            "/api/windows/mask-image",
            headers=headers,
            json={
                "image_b64": "data:image/png;base64," + base64.b64encode(png).decode("ascii"),
                "filename": "custom_cover.png",
            },
        )
        assert r_up.status_code == 200
        assert r_up.json()["saved"] is True
        assert r_up.json()["filename"] == "custom_cover.png"

        r_get = client.get("/api/windows/mask-image", headers=headers)
        assert r_get.status_code == 200
        g_data = r_get.json()
        assert g_data["exists"] is True
        assert g_data["enabled"] is True
        assert g_data["filename"] == "custom_cover.png"
        assert g_data["preview_b64"]

        r_del = client.delete("/api/windows/mask-image", headers=headers)
        assert r_del.status_code == 200 and r_del.json()["removed"] is True
        r_get2 = client.get("/api/windows/mask-image", headers=headers)
        assert r_get2.status_code == 200 and r_get2.json()["exists"] is False


def test_v033_zero_opacity_and_fast_agent_tabs(tmp_env) -> None:
    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}
    with TestClient(app) as client:
        r0 = client.put("/api/windows/config", headers=headers, json={"mask_opacity": 0.0})
        assert r0.status_code == 200
        assert abs(float(r0.json()["mask_opacity"])) < 1e-6

    from pathlib import Path

    agent_js = (Path(__file__).resolve().parents[1] / "zeronoise" / "adapters" / "network" / "assets" / "agent.js").read_text(
        encoding="utf-8"
    )
    assert "DEBOUNCE_MS = 75" in agent_js
    assert "pushState" in agent_js
    assert "collectTabChips" in agent_js
