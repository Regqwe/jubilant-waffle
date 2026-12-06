"""v4 Tests: 4 Economic Traps, BudgetGuard, Decisions API L1->L2 Heartbeat, False-Positive Audit, dHash, and Liquid Glass UI."""

from __future__ import annotations

from datetime import datetime, timezone
import json

from fastapi.testclient import TestClient
import httpx

from tests.conftest import InMemorySecretBackend
from zeronoise.adapters.agent_memory import MarkdownAgentMemory
from zeronoise.adapters.dpapi_secrets import SecretManager
from zeronoise.adapters.engines.google import GoogleGeminiEngine
from zeronoise.adapters.sqlite_store import SqliteBudgetLedgerRepo, SqliteDatabase
from zeronoise.adapters.windows.glass_renderer import (
    render_glass_border_strip_bgra,
    render_mascot_bgra,
)
from zeronoise.bootstrap import create_app
from zeronoise.config import ConfigManager
from zeronoise.core.application.budget import BudgetGuardService
from zeronoise.core.domain.audit import estimate_tokens_conservative
from zeronoise.core.domain.windows import compute_bgra_dhash64, hamming_distance64


def test_trap1_hybrid_batching_and_l1_l2_heartbeat(tmp_env) -> None:
    calls = {"decisions": 0, "generate": 0}
    seen_thinking_levels: list[str] = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        body = json.loads(request.content.decode("utf-8"))
        if url.endswith("/v1beta/decisions"):
            calls["decisions"] += 1
            txt = body["input"][0]["text"]
            items = json.loads(txt.split("Элементы:\n", 1)[1])
            answers = {}
            for idx, it in enumerate(items):
                # Item "escalate" routes to L2 Flash-Lite; others settle at L1 cache_only
                is_esc = "rust-lang.org" in str(it.get("app_or_domain", ""))
                answers[f"i{idx}_noise"] = {"type": "noul", "noul": 0.12 if is_esc else 0.89, "confidence": 0.91}
                answers[f"i{idx}_cat"] = {"type": "choice", "choice": "полезное" if is_esc else "реклама", "confidence": 0.9}
                answers[f"i{idx}_route"] = {
                    "type": "choice",
                    "choice": "propose_rule" if is_esc else "cache_only",
                    "confidence": 0.9,
                }
            return httpx.Response(
                200,
                json={"answers": answers, "usageMetadata": {"promptTokenCount": 420, "candidatesTokenCount": 0}},
            )
        if ":generateContent" in url:
            calls["generate"] += 1
            gen_cfg = body["generationConfig"]
            assert "temperature" not in gen_cfg
            seen_thinking_levels.append(gen_cfg["thinkingConfig"]["thinkingLevel"])
            # Ensure OpenClaw Heartbeat prompt stays <= 2000 tokens and has NO user chat history
            sys_text = ((body.get("systemInstruction") or {}).get("parts") or [{}])[0].get("text", "")
            assert estimate_tokens_conservative(sys_text) <= 2000
            assert "SECRET_CHAT_TOKEN_999" not in sys_text
            user_text = body["contents"][0]["parts"][0]["text"]
            assert "SECRET_CHAT_TOKEN_999" not in user_text
            items = json.loads(user_text.split("Элементы:\n", 1)[1])
            recs = [
                {
                    "pending_id": int(it["id"]),
                    "decision": "allow_exception",
                    "rule_kind": "allowed_domain",
                    "rule_value": "rust-lang.org",
                    "confidence": 0.95,
                    "reason": "Документация Rust",
                }
                for it in items
            ]
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": json.dumps(recs, ensure_ascii=False)}]}}],
                    "usageMetadata": {"promptTokenCount": 310, "candidatesTokenCount": 45, "thoughtsTokenCount": 8},
                },
            )
        return httpx.Response(404)

    backend = InMemorySecretBackend()
    sec_mgr = SecretManager(backend, env_engine_keys={"google": "AIza-trap-test"})
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
    eng = GoogleGeminiEngine(secret_manager=sec_mgr, client=mock_http)

    tmp_env.google_api_key = "AIza-trap-test"
    app = create_app(env=tmp_env, engines_override={"google": eng}, secret_backend=backend)
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        # 1. Trap 1: single DOM card must NOT call cloud! Defers to pending_review and deduplicates hit_count
        for _ in range(2):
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
        assert calls["decisions"] == 0
        pend = client.get("/api/pending", headers=headers).json()["items"]
        assert len(pend) == 1
        assert pend[0]["hit_count"] == 2

        # 2. Scheduled heartbeat (force=false) skips below min_heartbeat_batch_size (20)
        hb_skip = client.post("/api/agent/heartbeat?force=false", headers=headers).json()
        assert hb_skip["processed"] == 0
        assert "below_min_batch" in hb_skip["skipped_reason"]
        assert calls["decisions"] == 0

        # 3. Trap 3: Inject huge memory files & private chat messages; verify Heartbeat remains stateless & <= 2K tok
        huge_mem = ("Многословная инженерная заметка о Windows 11 и фильтрации шума. " * 250).strip()
        client.put("/api/agent/memory/MEMORY.md", headers=headers, json={"content": huge_mem})
        client.post("/api/agent/chat", headers=headers, json={"message": "/status SECRET_CHAT_TOKEN_999"})

        # Add a second pending item (non-escalating -> cache_only at L1)
        client.post(
            "/api/classify",
            headers=headers,
            json={
                "items": [
                    {
                        "id": "dom_2",
                        "source": "dom",
                        "app_or_domain": "promo.example",
                        "url": "https://promo.example/deal",
                        "title": "Special limited offer today",
                    }
                ]
            },
        )
        # Forced heartbeat runs L1 Decision 1 (resolves promo.example via cache_only) -> L2 Flash-Lite MINIMAL (for rust-lang.org)
        hb_forced = client.post("/api/agent/heartbeat?force=true", headers=headers).json()
        assert hb_forced["processed"] == 2
        assert hb_forced["cache_only_resolved"] == 1
        assert hb_forced["auto_applied"] == 1
        assert calls["decisions"] == 1
        assert calls["generate"] == 1
        assert seen_thinking_levels == ["MINIMAL"]

        # 4. DOM batch >= 15 (min_live_dom_batch_size) triggers live Decisions API in a single call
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
        assert calls["decisions"] == 2
        assert all(x["layer"] == "google:decision" for x in r_batch.json()["results"])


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
    # Tiny localized 2px noise change -> tiny Hamming distance
    frame_b[0] = 20
    frame_b[4] = 20
    # Inverted gradient -> large Hamming distance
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

        assert guard.can_spend("google", "gemini-decision-1", vision_crops=1) == (True, "ok")
        guard.record_usage(provider="google", model="gemini-decision-1", input_tokens=5000, vision_crops=2)
        # Vision cap reached
        ok_vis, reason_vis = guard.can_spend("google", "gemini-decision-1", vision_crops=1)
        assert ok_vis is False and reason_vis == "daily_vision_cap_reached"

        # Exhaust USD cap via output+thinking tokens on gemini-3.5-flash-lite ($2.50/1M -> 4000 out = $0.01)
        snap = guard.record_usage(provider="google", model="gemini-3.5-flash-lite", input_tokens=1000, output_tokens=4000)
        assert snap.local_only_active is True
        ok_usd, reason_usd = guard.can_spend("google", "gemini-decision-1")
        assert ok_usd is False and reason_usd == "daily_usd_limit_reached"

        # Rollover to next UTC day resets BudgetGuard cleanly
        clock["now"] = datetime(2026, 12, 6, 0, 1, tzinfo=timezone.utc)
        assert guard.is_local_only() is False
        assert guard.can_spend("google", "gemini-decision-1", vision_crops=1) == (True, "ok")
    finally:
        db.close()


def test_false_positive_audit_resolve_and_protected_hosts(tmp_env) -> None:
    def mock_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/v1beta/decisions"):
            return httpx.Response(
                200,
                json={
                    "answers": {
                        "fp0_is_fp": {"type": "noul", "noul": 0.91, "confidence": 0.93},
                        "fp0_fix": {"type": "choice", "choice": "whitelist_domain", "confidence": 0.89},
                    },
                    "usageMetadata": {"promptTokenCount": 140, "candidatesTokenCount": 0},
                },
            )
        return httpx.Response(404)

    backend = InMemorySecretBackend()
    sec_mgr = SecretManager(backend, env_engine_keys={"google": "AIza-audit-key"})
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
    eng = GoogleGeminiEngine(secret_manager=sec_mgr, client=mock_http)
    tmp_env.google_api_key = "AIza-audit-key"

    app = create_app(env=tmp_env, engines_override={"google": eng}, secret_backend=backend)
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        # 1. Protected SNI host cannot be added as a blocked_domain via MCP
        r_prot = client.post(
            "/api/rules",
            headers=headers,
            json={"kind": "blocked_domain", "value": "online.sberbank.ru"},
        )
        assert r_prot.status_code == 400

        # 2. Add over-broad auto rule that blocks a mixed/tech site with an allowed topic keyword ("программирование")
        r_bad_rule = client.post(
            "/api/rules",
            headers=headers,
            json={
                "kind": "blocked_domain",
                "value": "pythoninsider.example",
                "origin": "agent_auto",
                "confidence": 0.72,
            },
        )
        assert r_bad_rule.status_code == 200
        bad_rule_id = r_bad_rule.json()["rule"]["id"]

        client.post(
            "/api/classify",
            headers=headers,
            json={
                "items": [
                    {
                        "id": "ev_fp_1",
                        "source": "dom",
                        "app_or_domain": "pythoninsider.example",
                        "url": "https://pythoninsider.example/release",
                        "title": "Программирование на Python 3.14 — обзор",
                    }
                ]
            },
        )

        # 3. Local audit detects high false-positive risk without LLM tokens
        audit_local = client.get("/api/audit/false-positives", headers=headers).json()
        assert audit_local["suspicious_count"] == 1
        cand = audit_local["candidates"][0]
        assert cand["app_or_domain"] == "pythoninsider.example"
        assert cand["matched_rule_id"] == bad_rule_id
        assert cand["suggested_action"] == "disable_rule"

        # 4. AI audit via gemini-decision-1 enriches candidate
        audit_ai = client.post(
            "/api/audit/false-positives/run",
            headers=headers,
            json={"use_ai": True},
        ).json()
        assert audit_ai["ai_used"] is True
        assert audit_ai["candidates"][0]["ai_fp_probability"] == 0.91

        # 5. Resolve in 1 click (disable_rule): clears cache, unblocks domain, removes from unresolved audit queue
        res_fix = client.post(
            "/api/audit/false-positives/resolve",
            headers=headers,
            json={"event_id": cand["event_id"], "resolution": "disable_rule"},
        )
        assert res_fix.status_code == 200
        assert res_fix.json()["disabled_rule_id"] == bad_rule_id
        chk = client.get("/api/check-domain?domain=pythoninsider.example", headers=headers).json()
        assert chk["verdict"] != "BLOCK"
        assert client.get("/api/audit/false-positives", headers=headers).json()["suspicious_count"] == 0

        # 6. Verify MCP exposes 25 tools + budget & discovery tools
        tools = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).json()[
            "result"
        ]["tools"]
        tool_names = {t["name"] for t in tools}
        assert {
            "audit_false_positives",
            "resolve_false_positive",
            "get_budget_status",
            "analyze_inspected_samples",
            "synthesize_rules_from_goal",
        }.issubset(tool_names)
        assert len(tools) == 25


def test_liquid_glass_renderer_and_csp_shell(tmp_env) -> None:
    # Procedural premultiplied BGRA outputs exact sizes for border strips and mascot states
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

    # /shell Command Deck HTML/CSS/JS maintains strict CSP
    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    with TestClient(app) as client:
        html_resp = client.get("/shell")
        js_resp = client.get("/shell/static/shell.js")
        css_resp = client.get("/shell/static/shell.css")
        assert html_resp.status_code == 200 and js_resp.status_code == 200 and css_resp.status_code == 200
        assert "Content-Security-Policy" in html_resp.headers
        assert "onclick=" not in html_resp.text.lower()
        assert "innerHTML" not in js_resp.text and "eval(" not in js_resp.text

        # Token budget check on oversized Markdown files
        mem = MarkdownAgentMemory(tmp_env.data_dir / "mem_cap")
        mem.ensure_initialized()
        mem.write_file("MEMORY.md", "Длинная строка памяти. " * 600)
        ctx = mem.build_system_context(max_tokens=2000)
        assert estimate_tokens_conservative(ctx) <= 2000


def test_similarity_deduplication_and_fp_cluster_resolve(tmp_env) -> None:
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

        # FP audit deduplicates and cluster-resolve clears all 4 events in 1 click
        fp_data = client.get("/api/audit/false-positives", headers=headers).json()
        tg_cands = [c for c in fp_data["candidates"] if c["app_or_domain"] == "Telegram.exe"]
        assert len(tg_cands) == 1
        assert tg_cands[0]["occurrences"] == 4
        assert len(tg_cands[0]["similar_event_ids"]) == 4

        res_resolve = client.post(
            "/api/audit/false-positives/resolve",
            headers=headers,
            json={
                "event_id": tg_cands[0]["event_id"],
                "extra_event_ids": tg_cands[0]["similar_event_ids"],
                "resolution": "confirm_block",
            },
        )
        assert res_resolve.status_code == 200
        assert len(res_resolve.json()["resolved_event_ids"]) == 4

        fp_after = client.get("/api/audit/false-positives", headers=headers).json()
        assert [c for c in fp_after["candidates"] if c["app_or_domain"] == "Telegram.exe"] == []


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
        assert "btnAuditModeAll" in html_resp.text
        assert "btnAuditModeFp" in html_resp.text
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
