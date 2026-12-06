"""v4 Tests: DOM Batch Deferral, BudgetGuard UTC rollover, dHash64, Similarity Deduplication, Liquid Glass UI, and agent.js."""

from __future__ import annotations

from datetime import datetime, timezone
import json

from fastapi.testclient import TestClient
import httpx

from tests.conftest import InMemorySecretBackend
from zeronoise.adapters.dpapi_secrets import SecretManager
from zeronoise.adapters.models.google import GeminiLLMModel
from zeronoise.adapters.sqlite_store import SqliteBudgetLedgerRepo, SqliteDatabase
from zeronoise.adapters.windows.glass_renderer import (
    render_glass_border_strip_bgra,
    render_mascot_bgra,
)
from zeronoise.bootstrap import create_app
from zeronoise.config import ConfigManager
from zeronoise.core.application.budget import BudgetGuardService
from zeronoise.core.domain.windows import compute_bgra_dhash64, hamming_distance64


def test_dom_batch_deferral_and_live_batch_classification(tmp_env) -> None:
    calls = {"generate": 0}

    def mock_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        body = json.loads(request.content.decode("utf-8"))
        if ":generateContent" in url:
            calls["generate"] += 1
            user_text = body["contents"][0]["parts"][0]["text"]
            items = json.loads(user_text.split("Элементы для классификации:\n", 1)[1])
            rows = [
                {
                    "id": it["id"],
                    "verdict": "BLOCK" if idx % 2 == 0 else "ALLOW",
                    "noise_score": 0.90 if idx % 2 == 0 else 0.12,
                    "confidence": 0.91,
                    "category": "реклама" if idx % 2 == 0 else "полезное",
                    "reason": "Классифицировано батчем",
                }
                for idx, it in enumerate(items)
            ]
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": json.dumps({"results": rows}, ensure_ascii=False)}]}}],
                    "usageMetadata": {"promptTokenCount": 320, "candidatesTokenCount": 80},
                },
            )
        return httpx.Response(404)

    backend = InMemorySecretBackend()
    sec_mgr = SecretManager(backend, env_engine_keys={"google": "AIza-trap-test"})
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
    g_llm = GeminiLLMModel(secret_manager=sec_mgr, client=mock_http)

    tmp_env.google_api_key = "AIza-trap-test"
    app = create_app(env=tmp_env, llm_overrides={"google": g_llm}, secret_backend=backend)
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        # 1. Single DOM card below min_live_dom_batch_size (15) must NOT invoke cloud LLM
        r_single = client.post(
            "/api/classify",
            headers=headers,
            json={
                "items": [
                    {
                        "id": "dom_1",
                        "source": "dom",
                        "app_or_domain": "rust-lang.org",
                        "url": "https://rust-lang.org/book",
                        "title": "The Rust Programming Language",
                    }
                ]
            },
        )
        assert r_single.status_code == 200
        assert r_single.json()["results"][0]["layer"] == "deferred_batch"
        assert calls["generate"] == 0

        # 2. DOM batch >= 15 triggers live LLMClassifierStage in a single API call and batch-persists cache/events
        batch15 = [
            {
                "id": f"b_{i}",
                "source": "dom",
                "app_or_domain": f"feed{i}.example",
                "url": f"https://feed{i}.example/p/{i}",
                "title": f"Неизвестная карточка #{i}",
            }
            for i in range(15)
        ]
        r_batch = client.post("/api/classify", headers=headers, json={"items": batch15})
        assert r_batch.status_code == 200
        assert calls["generate"] == 1
        assert all(x["layer"] == "google:llm" for x in r_batch.json()["results"])

        # 3. Re-submitting same 15 items hits batch SQLite cache (0 extra LLM calls)
        r_batch2 = client.post("/api/classify", headers=headers, json={"items": batch15})
        assert r_batch2.status_code == 200
        assert calls["generate"] == 1
        assert all(x["cache_hit"] is True and x["layer"] == "cache:google:llm" for x in r_batch2.json()["results"])


def test_trap2_dhash_and_trap4_budget_guard_rollover(tmp_env, tmp_path) -> None:
    # Perceptual dHash deduplication
    w, h = 36, 32
    frame_a = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            v = int((x / w) * 220)
            idx = (y * w + x) * 4
            frame_a[idx] = v
            frame_a[idx + 1] = v
            frame_a[idx + 2] = v
            frame_a[idx + 3] = 255
    frame_b = bytearray(frame_a)
    frame_b[0] = 20
    frame_b[4] = 20
    frame_c = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            v = int(((w - 1 - x) / w) * 220)
            idx = (y * w + x) * 4
            frame_c[idx : idx + 4] = bytes((v, v, v, 255))

    ha = compute_bgra_dhash64(w, h, bytes(frame_a))
    hb = compute_bgra_dhash64(w, h, bytes(frame_b))
    hc = compute_bgra_dhash64(w, h, bytes(frame_c))
    assert hamming_distance64(ha, hb) <= 6
    assert hamming_distance64(ha, hc) > 20

    # BudgetGuard daily cap + vision cap + UTC rollover
    clock = {"now": datetime(2026, 12, 5, 23, 50, tzinfo=timezone.utc)}
    cfg_mgr = ConfigManager(tmp_env)
    cfg_mgr.update_budget({"daily_budget_usd": 0.01, "max_vision_crops_per_day": 2})
    db = SqliteDatabase(tmp_path / "budget_test.db")
    try:
        ledger = SqliteBudgetLedgerRepo(db)
        guard = BudgetGuardService(config_control=cfg_mgr, ledger=ledger, now_fn=lambda: clock["now"])

        assert guard.can_spend("google", "gemini-2.5-flash-lite", vision_crops=1) == (True, "ok")
        guard.record_usage(provider="google", model="gemini-2.5-flash-lite", input_tokens=5000, vision_crops=2)
        ok_vis, reason_vis = guard.can_spend("google", "gemini-2.5-flash-lite", vision_crops=1)
        assert ok_vis is False and reason_vis == "daily_vision_cap_reached"

        # Exhaust USD cap via output tokens on gemini-2.5-flash-lite ($0.40/1M -> 30000 out = $0.012)
        snap = guard.record_usage(provider="google", model="gemini-2.5-flash-lite", input_tokens=1000, output_tokens=30000)
        assert snap.local_only_active is True
        ok_usd, reason_usd = guard.can_spend("google", "gemini-2.5-flash-lite")
        assert ok_usd is False and reason_usd == "daily_usd_limit_reached"

        # Rollover to next UTC day resets BudgetGuard cleanly
        clock["now"] = datetime(2026, 12, 6, 0, 1, tzinfo=timezone.utc)
        assert guard.is_local_only() is False
        assert guard.can_spend("google", "gemini-2.5-flash-lite", vision_crops=1) == (True, "ok")
    finally:
        db.close()


def test_liquid_glass_renderer_and_csp_shell(tmp_env) -> None:
    top_strip = render_glass_border_strip_bgra(
        1920, 5, edge="top", theme="newyear_glass", filter_mode="focus", agent_mode="sleep"
    )
    assert len(top_strip) == 1920 * 5 * 4
    right_strip = render_glass_border_strip_bgra(
        5, 1040, edge="right", theme="minimal_glass", filter_mode="balanced", agent_mode="active"
    )
    assert len(right_strip) == 5 * 1040 * 4
    off_strip = render_glass_border_strip_bgra(
        100, 5, edge="top", theme="off", filter_mode="focus", agent_mode="sleep"
    )
    assert off_strip == b"\x00" * (100 * 5 * 4)

    for state in ("sleep", "focus", "blocked_burst", "fp_alert", "local_only"):
        pet = render_mascot_bgra(84, state=state, theme="newyear_glass", phase=3, hovered=True, alert_count=2)
        assert len(pet) == 84 * 84 * 4
    dot = render_mascot_bgra(28, state="sleep", theme="newyear_glass", collapsed=True, alert_count=1)
    assert len(dot) == 28 * 28 * 4

    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    with TestClient(app) as client:
        html_resp = client.get("/shell")
        js_resp = client.get("/shell/static/shell.js")
        css_resp = client.get("/shell/static/shell.css")
        assert html_resp.status_code == 200 and js_resp.status_code == 200 and css_resp.status_code == 200
        assert "Content-Security-Policy" in html_resp.headers
        assert "onclick=" not in html_resp.text.lower()
        assert "innerHTML" not in js_resp.text and "eval(" not in js_resp.text


def test_similarity_deduplication_and_blocked_recent_api(tmp_env) -> None:
    from zeronoise.core.domain.audit import deduplicate_similar_items

    sample_rows = [
        {"id": 1, "app": "Telegram.exe", "title": "От репетитора к онлайн-школе | Илья Методайзер @ Артемий Петрович (6116)"},
        {"id": 2, "app": "Telegram.exe", "title": "От репетитора к онлайн-школе | Илья Методайзер @ Артемий Петрович (6116)"},
        {"id": 3, "app": "Telegram.exe", "title": "От репетитора к онлайн-школе | Илья Методайзер @ Артемий Петрович (6122)"},
        {
            "id": 4,
            "app": "Telegram.exe",
            "title": "Топор Live In reply to Топор Live: Вступило в силу прекращение огня в районе ЗАЭС, сообщил глава МАГАТЭ Гросси",
        },
        {
            "id": 5,
            "app": "Telegram.exe",
            "title": "Топор Live: Вступило в силу прекращение огня в районе ЗАЭС, сообщил глава МАГАТЭ Гросси.",
        },
        {"id": 6, "app": "ozon.ru", "title": "0% до 140 дней Распродажа"},
    ]
    clusters = deduplicate_similar_items(
        sample_rows,
        key_fn=lambda r: r["app"],
        text_fn=lambda r: r["title"],
        id_fn=lambda r: r["id"],
        threshold=0.78,
    )
    assert len(clusters) == 3
    assert clusters[0]["occurrences"] == 3
    assert clusters[0]["similar_ids"] == [1, 2, 3]
    assert clusters[1]["occurrences"] == 2
    assert clusters[1]["similar_ids"] == [4, 5]
    assert clusters[2]["occurrences"] == 1

    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}
    with TestClient(app) as client:
        repo = app.state.container.event_repo
        for cnt in ("6116", "6116", "6118", "6122"):
            repo.log(
                source="uia",
                app_or_domain="Telegram.exe",
                url="",
                title=f"От репетитора к онлайн-школе | Илья Методайзер @ Артемий Петрович ({cnt})",
                verdict="BLOCK",
                action="SOFT_BLUR",
                noise_score=0.60,
                confidence=0.65,
                category="реклама",
                reason="триггер: школа",
                engine_layer="fast_rules",
                cache_hit=False,
            )
        repo.log(
            source="dom",
            app_or_domain="ozon.ru",
            url="https://ozon.ru",
            title="0% до 140 дней Распродажа",
            verdict="BLOCK",
            action="HIDE_CARD",
            noise_score=0.62,
            confidence=0.72,
            category="реклама",
            reason="баннер",
            engine_layer="fast_rules",
            cache_hit=False,
        )

        # Recent blocked endpoint deduplicates the 4 Telegram events into 1 cluster
        recent_res = client.get("/api/blocked/recent?limit=20&dedup=true", headers=headers)
        assert recent_res.status_code == 200
        recent_data = recent_res.json()
        assert recent_data["total_raw"] == 5
        assert recent_data["unique_count"] == 2
        tg_item = next(x for x in recent_data["items"] if x["app_or_domain"] == "Telegram.exe")
        assert tg_item["occurrences"] == 4
        assert len(tg_item["similar_event_ids"]) == 4


def test_centered_deck_rect_and_blocked_list_shell_ui(tmp_env) -> None:
    from zeronoise.adapters.windows.desktop_shell import compute_centered_deck_rect

    wx, wy, dw, dh = compute_centered_deck_rect((0, 0, 1920, 1040))
    assert wx == (1920 - dw) // 2
    assert wy == (1040 - dh) // 2

    wx2, wy2, dw2, dh2 = compute_centered_deck_rect((1920, 0, 3840, 1080))
    assert wx2 == 1920 + (1920 - dw2) // 2
    assert wy2 == (1080 - dh2) // 2

    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    with TestClient(app) as client:
        html_resp = client.get("/shell")
        js_resp = client.get("/shell/static/shell.js")
        assert html_resp.status_code == 200 and js_resp.status_code == 200
        assert "btnRefreshBlocked" in html_resp.text
        assert "fpAuditList" in html_resp.text
        assert 'id="rulesList" class="full-list"' in html_resp.text
        assert "btnToggleBlockedList" not in html_resp.text
        assert "onclick=" not in html_resp.text.lower()
        assert "innerHTML" not in js_resp.text and "eval(" not in js_resp.text


def test_agent_js_youtube_tabs_only_and_twitter_text_and_csp() -> None:
    from pathlib import Path
    from zeronoise.core.domain.network import CspRewriter, HtmlInjector

    agent_path = Path(__file__).resolve().parents[1] / "zeronoise" / "adapters" / "network" / "assets" / "agent.js"
    js = agent_path.read_text(encoding="utf-8")
    assert "IS_YOUTUBE" in js
    assert "IS_SOCIAL_FEED" in js
    assert '[data-testid="tweetText"]' in js
    assert "DEBOUNCE_MS = 75" in js
    low = js.lower()
    assert "youtubei" not in low and "ytinitialdata" not in low and "ytd-" not in low

    strict_style = "default-src 'none'; script-src 'nonce-orig1'; style-src 'nonce-st1'; connect-src 'self'"
    rew, used_nonce = CspRewriter.rewrite(strict_style, nonce="ZN_N1")
    assert used_nonce is True
    assert rew is not None and "'nonce-ZN_N1'" in rew and "style-src 'nonce-st1' 'nonce-ZN_N1' 'self'" in rew

    inj, ok = HtmlInjector.inject(
        "<!doctype html><html><head></head><body><div>hi</div></body></html>",
        bridge_prefix="/.__zeronoise__",
        bridge_token="tok1",
        nonce="ZN_N1",
    )
    assert ok and inj.count('nonce="ZN_N1"') == 2
