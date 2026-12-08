"""Tests for smart L0 triggers, local ONNX embedder routing, proxy local domain checks, and ExploreSessionGraph."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path

from fastapi.testclient import TestClient
import httpx
import pytest

from tests.conftest import InMemorySecretBackend
from zeronoise.adapters.dpapi_secrets import SecretManager
from zeronoise.adapters.models.base import BaseEmbeddingModel
from zeronoise.adapters.models.google import GeminiLLMModel
from zeronoise.adapters.models.local_embed import LocalOnnxEmbeddingModel, is_local_onnx_runtime_available
from zeronoise.adapters.windows.win32_common import encode_bgra_to_png
from zeronoise.bootstrap import create_app
from zeronoise.config import ConfigManager, load_defaults
from zeronoise.core.application.network_filter import NetworkFilterService
from zeronoise.core.domain.network import PageBridgeTokenSigner
from zeronoise.core.domain.scoring import check_item, keyword_matches, normalize_trigger_text
from zeronoise.core.ports import EmbeddingResponse, LLMMessage, LLMRequest


CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"


def test_smart_l0_homoglyphs_wildcards_compound_and_exclusions() -> None:
    # 1. Homoglyph & zero-width normalization inside Cyrillic words (pure English preserved)
    assert normalize_trigger_text("кpиптa") == "крипта"
    assert normalize_trigger_text("р\u200bеклaмa") == "реклама"
    assert normalize_trigger_text("всё хорошо") == "все хорошо"
    assert normalize_trigger_text("python crypto") == "python crypto"

    # 2. Exact words still obey word boundaries
    assert keyword_matches("шок", "ШОК! Новость")
    assert not keyword_matches("шок", "горячий шоколад")
    assert keyword_matches("реклама", "Скрытая р\u200bеклaмa в чате")

    # 3. Prefix/stem wildcard (*)
    assert keyword_matches("крипт*", "Сигналы по криптовалюте и крипте")
    assert keyword_matches("крипт*", "Купить кpиптy сегодня")
    assert not keyword_matches("крипт*", "Инженерная статья про Python")

    # 4. Compound AND (+)
    assert keyword_matches("бесплатн* + вебинар*", "Приглашаем на бесплатный вебинар по заработку")
    assert not keyword_matches("бесплатн* + вебинар*", "Бесплатная документация по Rust")

    # 5. Context exclusions ( -term ) without breaking hyphenated words
    assert keyword_matches("ставк* -цб -ипотек*", "Лучшие ставки на спорт с бонусом")
    assert not keyword_matches("ставк* -цб -ипотек*", "Ключевая ставка ЦБ осталась без изменений")
    assert not keyword_matches("ставк* -цб -ипотек*", "Ставка по ипотеке снижена")
    assert keyword_matches("онлайн-казино", "Новое онлайн-казино 777")

    # 6. Full check_item integration
    pol = load_defaults(CONFIG_DIR).policy.model_copy(deep=True)
    pol.domains.blocked_keywords = ["ставк* -цб -ипотек*", "бесплатн* + вебинар*"]
    res_block = check_item(
        app_or_domain="t.me",
        url="",
        title="Бесплатный вебинар про лёгкие деньги",
        snippet="",
        policy=pol,
    )
    assert res_block is not None and res_block.verdict == "BLOCK"
    res_allow = check_item(
        app_or_domain="t.me",
        url="",
        title="Заседание ЦБ по ключевой ставке",
        snippet="",
        policy=pol,
    )
    assert res_allow is None


class _FakeLocalEmbedder(BaseEmbeddingModel):
    provider_id = "local_onnx"
    requires_api_key = False
    is_local = True
    default_dim = 16

    def __init__(self, secret_manager: SecretManager) -> None:
        super().__init__(secret_manager=secret_manager)
        self.calls = 0

    def is_configured(self) -> bool:
        return True

    async def embed_batch(
        self,
        texts: list[str],
        *,
        model: str = "",
        dim: int = 0,
        task_type: str = "CLASSIFICATION",
    ) -> EmbeddingResponse | None:
        _ = model, dim, task_type
        self.calls += 1
        vecs: list[list[float]] = []
        for t in texts:
            low = t.lower()
            v = [0.0] * 16
            if any(w in low for w in ("прогрев", "марафон", "купи курс", "сигнал")):
                v[0] = 1.0
            elif any(w in low for w in ("python", "asyncio", "архитектур")):
                v[1] = 1.0
            else:
                v[2] = 1.0
            vecs.append(v)
        return EmbeddingResponse(vectors=vecs, dim=16, model="fake-rubert-tiny2", provider=self.provider_id, latency_ms=1.2)


def test_local_onnx_embedder_routing_and_zero_cloud_calls(tmp_env) -> None:
    assert is_local_onnx_runtime_available() is True

    # Real LocalOnnxEmbeddingModel starts unconfigured when weights aren't downloaded yet
    backend = InMemorySecretBackend()
    sec_mgr = SecretManager(backend, env_engine_keys={})
    real_local = LocalOnnxEmbeddingModel(models_root=tmp_env.data_dir / "models", secret_manager=sec_mgr)
    assert real_local.is_configured() is False
    st = real_local.status()
    assert st["runtime_available"] is True and st["downloaded"] is False and st["ready"] is False

    # With a configured local embedder, SemanticMemoryStage + Feedback work with 0 API keys & even in local_only!
    fake_local = _FakeLocalEmbedder(sec_mgr)
    cfg_mgr = ConfigManager(tmp_env)
    cfg_mgr.update_budget({"cloud_embeddings_on_live_path": False, "daily_budget_usd": 0.0})
    app = create_app(
        env=tmp_env,
        config_manager=cfg_mgr,
        embedding_overrides={"local_onnx": fake_local},
        secret_backend=backend,
    )
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        m = client.get("/api/models", headers=headers).json()
        assert m["embedding_is_local"] is True

        # Train user feedback locally with 0 cloud API keys!
        fb = client.post(
            "/api/feedback",
            headers=headers,
            json={"text": "Авторский прогрев и марафон успешного успеха", "domain": "t.me", "desired_action": "BLOCK"},
        )
        assert fb.status_code == 200
        fb_data = fb.json()
        assert fb_data["embedded"] is True and fb_data["provider"] == "local_onnx"
        assert fb_data["semantic_memory"]["dim"] == 16

        # Classify similar text offline/local_only -> blocked by SemanticMemoryStage via local embedder!
        res = client.post(
            "/api/classify",
            headers=headers,
            json={
                "items": [
                    {
                        "id": "loc_1",
                        "source": "dom",
                        "app_or_domain": "t.me",
                        "title": "Закрытый марафон: прогрев на миллион",
                    }
                ]
            },
        )
        assert res.status_code == 200
        dec = res.json()["results"][0]
        assert dec["verdict"] == "BLOCK"
        assert dec["layer"] == "semantic_cache"
        assert fake_local.calls >= 2

        # Migration + pruning: seed stale 256-dim user & distill rows, then migrate to dim=16
        cont = app.state.container
        stale_vec = [0.0] * 256
        stale_vec[0] = 1.0
        cont.vector_repo.add(
            text="Старый пользовательский прогрев 256",
            domain_or_app="t.me",
            label="BLOCK",
            weight=2.0,
            origin="user",
            dim=256,
            vector_blob=b"\x00" * (256 * 4),
        )
        cont.vector_repo.add(
            text="Старый мусорный distill 256",
            domain_or_app="t.me",
            label="BLOCK",
            weight=0.8,
            origin="ai_distill",
            dim=256,
            vector_blob=b"\x00" * (256 * 4),
        )
        assert len(cont.vector_repo.list_by_dim(256)) == 2
        mig = asyncio.run(
            cont.semantic_service.migrate_and_prune_dim(
                target_dim=16,
                model_router=cont.model_router,
                model_name="fake-rubert-tiny2",
                reembed_user=True,
            )
        )
        assert mig["reembedded_user"] == 1
        assert mig["pruned_stale"] == 2
        assert cont.vector_repo.list_by_dim(256) == []
        assert any("Старый пользовательский прогрев 256" in r["text"] for r in cont.vector_repo.list_by_dim(16))


def test_network_local_domain_cache_eliminates_loopback_and_thundering_herd() -> None:
    class CountingCore:
        def __init__(self) -> None:
            self.policy_calls = 0
            self.check_domain_calls = 0

        async def get_policy_summary(self):
            self.policy_calls += 1
            return {
                "mode": "focus",
                "hard_block_domains": ["doubleclick.net"],
                "allowed_domains": ["docs.python.org"],
                "blocked_domains": ["ads.example"],
                "blocked_url_patterns": ["/shorts/"],
            }

        async def check_domain(self, domain: str, *, source: str = "mitm"):
            self.check_domain_calls += 1
            return {"domain": domain, "verdict": "BLOCK", "category": "реклама", "reason": "test"}

        async def classify(self, items, *, fast_only: bool = False, timeout_sec=None):
            return {"results": []}

        async def send_feedback(self, *, text: str, domain: str, desired_action: str, app: str = ""):
            return {}

        async def undo_feedback(self, vector_id: int):
            return None

        async def aclose(self):
            return None

    class SimpleFlow:
        def __init__(self, host: str, path: str = "/", content_type: str = "image/png") -> None:
            self.method = "GET"
            self.scheme = "https"
            self.host = host
            self.port = 443
            self.path = path
            self.url = f"https://{host}{path}"
            self.request_headers: dict[str, str] = {}
            self.request_body = b""
            self.response_status: int | None = 200
            self.response_headers: dict[str, str] = {"Content-Type": content_type}
            self.response_body: bytes | None = b"PNGDATA"

        def has_response(self) -> bool:
            return self.response_status is not None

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

    async def scenario() -> None:
        core = CountingCore()
        net_cfg = load_defaults(CONFIG_DIR).network
        svc = NetworkFilterService(
            config=net_cfg,
            core_client=core,
            signer=PageBridgeTokenSigner(secret=b"perf-audit-secret-32-bytes-ok!!!"),
            agent_js=b"console.log(1);",
            agent_css=b".zn-hidden{}",
        )

        # 10 clean/allowed requests -> 0 loopback check_domain calls!
        for i in range(10):
            f = SimpleFlow("cdn.example", f"/img_{i}.png")
            await svc.handle_request(f)
            assert f.response_status == 200
        assert core.check_domain_calls == 0
        assert svc.stats()["local_domain_checks"] == 10

        # Non-HTML response exits BEFORE touching get_policy_summary!
        policy_before = core.policy_calls
        await svc.handle_response(SimpleFlow("cdn.example", "/img.png", content_type="image/png"))
        assert core.policy_calls == policy_before

        # 5 rapid requests to same blocked domain -> all blocked, audit check_domain throttled to 1!
        for _ in range(5):
            bf = SimpleFlow("sub.doubleclick.net", "/pixel.gif")
            await svc.handle_request(bf)
            assert bf.response_status == 204
        assert core.check_domain_calls == 1

    asyncio.run(scenario())


def test_explore_session_graph_alt_samples_chat_apply_and_rollback(tmp_env) -> None:
    captured_requests: list[dict] = []

    def mock_gemini(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_requests.append(body)
        reply_payload = {
            "reply": "Вижу выделенный рекламный блок в Telegram. Предлагаю добавить умный триггер, область и обновить инструкцию.",
            "proposed_actions": [
                {
                    "action": "add_rule",
                    "label": "Умный триггер на прогревы",
                    "params": {"kind": "blocked_keyword", "value": "прогрев* + курс*", "reason": "Реклама курсов"},
                },
                {
                    "action": "add_rule",
                    "label": "Попытка заблокировать защищённый домен (должна быть отфильтрована)",
                    "params": {"kind": "blocked_domain", "value": "accounts.google.com", "reason": "unsafe"},
                },
                {
                    "action": "block_region",
                    "label": "Скрывать рекламные сообщения в выделенной ленте Telegram",
                    "params": {"sample_id": 1, "scope": "messages", "label": "Лента чата"},
                },
                {
                    "action": "update_prompt",
                    "label": "Добавить запрет инфоцыганства в инструкцию",
                    "params": {"custom_prompt": "Скрывай прогревы и рекламу курсов, оставляй Python."},
                },
            ],
        }
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {"content": {"parts": [{"text": json.dumps(reply_payload, ensure_ascii=False)}]}}
                ],
                "usageMetadata": {"promptTokenCount": 140, "candidatesTokenCount": 60},
            },
        )

    backend = InMemorySecretBackend()
    sec_mgr = SecretManager(backend, env_engine_keys={"google": "AIza-explore-test"})
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(mock_gemini))
    g_llm = GeminiLLMModel(secret_manager=sec_mgr, client=mock_http)
    tmp_env.google_api_key = "AIza-explore-test"
    app = create_app(env=tmp_env, llm_overrides={"google": g_llm}, secret_backend=backend)
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        # Verify Shell UI exposes Exploration tab, chat, and local embedder safely
        shell_html = client.get("/shell").text
        shell_js = client.get("/shell/static/shell.js").text
        assert "btnQuickExplore" in shell_html and "tabBtnExplore" in shell_html and "exploreChatLog" in shell_html
        assert "btnDownloadLocalEmbed" in shell_html
        assert "onclick=" not in shell_html.lower()
        assert "innerHTML" not in shell_js and "eval(" not in shell_js

        # 1. User Alt-picks a block in Telegram (with PNG screenshot crop)
        png = encode_bgra_to_png(20, 20, bytes([30, 80, 200, 255] * 400))
        s_resp = client.post(
            "/api/inspector/samples",
            headers=headers,
            json={
                "process_name": "Telegram.exe",
                "window_title": "Telegram — Каналы",
                "rx": 0.35,
                "ry": 0.10,
                "rw": 0.60,
                "rh": 0.80,
                "pixel_x": 420,
                "pixel_y": 100,
                "pixel_w": 680,
                "pixel_h": 720,
                "uia_name": "Супер прогрев: купи курс со скидкой 90%",
                "uia_control_type": "ListItem",
                "crop_b64": base64.b64encode(png).decode("ascii"),
            },
        )
        assert s_resp.status_code == 200

        # 2. User chats with ExploreSessionGraph AI
        chat_resp = client.post(
            "/api/explore/chat",
            headers=headers,
            json={"message": "Убери прогревы и рекламу курсов как в этом выделенном блоке", "include_images": True},
        )
        assert chat_resp.status_code == 200
        cdata = chat_resp.json()
        assert cdata["samples_count"] == 1
        # Protected sni_bypass_hosts action (accounts.google.com) was stripped by validator -> 3 safe actions remain
        actions = cdata["proposed_actions"]
        assert len(actions) == 3
        assert [a["action"] for a in actions] == ["add_rule", "block_region", "update_prompt"]

        # Verify multimodal PNG crop & sample text reached the LLM
        assert len(captured_requests) == 1
        parts = captured_requests[0]["contents"][-1]["parts"]
        assert any("inlineData" in p and p["inlineData"]["mimeType"] == "image/png" for p in parts)
        assert any("Telegram.exe" in str(p.get("text", "")) for p in parts)

        # 3. Apply all staged actions
        apply_resp = client.post(
            "/api/explore/apply",
            headers=headers,
            json={"action_ids": [a["action_id"] for a in actions]},
        )
        assert apply_resp.status_code == 200
        adata = apply_resp.json()
        assert len(adata["applied"]) == 3 and adata["errors"] == []

        rules_now = client.get("/api/rules", headers=headers).json()["rules"]
        assert len(rules_now) == 2
        pol_now = client.get("/api/policy", headers=headers).json()
        assert "прогревы" in pol_now["custom_prompt"]

        # 4. Rollback session cleanly restores rules & custom_prompt
        rb = client.post("/api/explore/rollback", headers=headers)
        assert rb.status_code == 200
        assert rb.json()["rolled_back"] == 3
        assert client.get("/api/rules", headers=headers).json()["rules"] == []
        assert client.get("/api/policy", headers=headers).json()["custom_prompt"] == ""

        # 5. Session reset clears session memory
        old_sid = cdata["session_id"]
        rst = client.post("/api/explore/session/reset", headers=headers, json={"clear_samples": True})
        assert rst.status_code == 200
        assert rst.json()["session_id"] != old_sid
        assert rst.json()["messages"] == []


@pytest.mark.anyio
async def test_gemini_404_deprecated_model_auto_recovers_via_live_model_list() -> None:
    mgr = SecretManager(InMemorySecretBackend(), env_engine_keys={"google": "AIza-recover-404"})
    called_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        called_urls.append(url)
        if "/models/gemini-2.5-flash:generateContent" in url:
            return httpx.Response(
                404,
                json={
                    "error": {
                        "code": 404,
                        "message": (
                            "This model models/gemini-2.5-flash is no longer available to new users. "
                            "Please update your code to use models/gemini-3.5-flash-lite for the latest features."
                        ),
                    }
                },
            )
        if "/models/gemini-2.5-flash-lite:generateContent" in url:
            return httpx.Response(
                404,
                json={"error": {"code": 404, "message": "Deprecated without suggestion"}},
            )
        if "/v1beta/models?pageSize=100" in url:
            return httpx.Response(
                200,
                json={
                    "models": [
                        {"name": "models/gemini-embedding-001", "supportedGenerationMethods": ["embedContent"]},
                        {"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]},
                        {"name": "models/gemini-3.1-flash-lite", "supportedGenerationMethods": ["generateContent"]},
                        {"name": "models/gemini-3.5-flash-lite", "supportedGenerationMethods": ["generateContent"]},
                    ]
                },
            )
        if "/models/gemini-3.5-flash-lite:generateContent" in url:
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": '{"reply":"ok","proposed_actions":[]}'}]}}],
                    "usageMetadata": {"promptTokenCount": 20, "candidatesTokenCount": 8},
                },
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        llm = GeminiLLMModel(secret_manager=mgr, client=http_client)
        # Case 1: 404 body explicitly suggests models/gemini-3.5-flash-lite -> recovers directly without /models call
        r1 = await llm.generate(
            LLMRequest(
                messages=[LLMMessage(role="user", text="ping")],
                model="gemini-2.5-flash",
            )
        )
        assert r1.model == "gemini-3.5-flash-lite"
        assert llm.telemetry.errors == 0
        assert llm.telemetry.calls == 1
        assert not any("/v1beta/models?pageSize=100" in u for u in called_urls)

        # Case 2: Second call reuses cached alias directly without hitting deprecated 404 again
        r2 = await llm.generate(
            LLMRequest(
                messages=[LLMMessage(role="user", text="ping2")],
                model="gemini-2.5-flash",
            )
        )
        assert r2.model == "gemini-3.5-flash-lite"
        assert sum("gemini-2.5-flash:generateContent" in u for u in called_urls) == 1
        assert sum("gemini-3.5-flash-lite:generateContent" in u for u in called_urls) == 2

        # Case 3: 404 without suggestion -> falls back via /v1beta/models ranking newest 3.5-flash-lite first
        r3 = await llm.generate(
            LLMRequest(
                messages=[LLMMessage(role="user", text="ping3")],
                model="gemini-2.5-flash-lite",
            )
        )
        assert r3.model == "gemini-3.5-flash-lite"
        assert any("/v1beta/models?pageSize=100" in u for u in called_urls)


def test_desktop_app_title_regex_channel_blocking_and_full_reset_and_ai_pack(tmp_env, monkeypatch) -> None:
    from zeronoise.adapters.windows.censor_overlay import LightCensorOverlayRenderer
    from zeronoise.core.domain.models import ActiveWindowContext, BBox
    from zeronoise.core.domain.scoring import check_item, match_window_policy

    # Deterministic window policy matching across non-Telegram apps + self-protection for ZeroNoise Deck
    assert match_window_policy(
        process_name="Discord.exe",
        title="Discord - #memes",
        blocked_apps=["discord"],
    ) == ("blocked_app", "discord")
    assert match_window_policy(
        process_name="chrome.exe",
        title="YouTube Shorts - Funny Cats - Google Chrome",
        blocked_title_regexes=[r"YouTube\s+Shorts|TikTok"],
    ) == ("blocked_title_regex", r"YouTube\s+Shorts|TikTok")
    assert match_window_policy(
        process_name="msedge.exe",
        title="ZeroNoise Deck",
        blocked_apps=["msedge.exe"],
        blocked_title_regexes=[".*"],
    ) is None

    # LightCensorOverlayRenderer renders exact-fit mask for blocked non-Telegram foreground window
    renderer = LightCensorOverlayRenderer(env=tmp_env)
    fake_fg = ActiveWindowContext(
        hwnd=77712,
        pid=9001,
        process_name="Discord.exe",
        title="Discord - Lounge",
        bbox=BBox(x=100, y=50, w=1200, h=800),
    )
    monkeypatch.setattr("zeronoise.adapters.windows.censor_overlay.get_foreground_window_info", lambda: fake_fg)
    monkeypatch.setattr("zeronoise.adapters.windows.censor_overlay.is_window_visible_and_not_minimized", lambda h: True)
    masks = renderer._resolve_window_policy_masks(
        blocked_apps=["discord.exe"],
        blocked_title_regexes=[],
        blocked_channels=[],
        filter_mode="focus",
        censorship_mode="strict_hide",
    )
    assert "winpol_77712" in masks
    assert masks["winpol_77712"]["w"] == 1196 and masks["winpol_77712"]["h"] == 764

    # Full multi-layer AI Explore pack (L0 smart keyword + semantic embeddings + blocked_app + title_regex + update_policy_profile)
    # plus POST /api/system/full-reset preserving DPAPI API keys
    def mock_gemini(request: httpx.Request) -> httpx.Response:
        reply_payload = {
            "reply": "Подготовил полный многослойный пакет: L0-триггеры, эмбеддинги, блокировку Discord и YouTube Shorts.",
            "proposed_actions": [
                {
                    "action": "add_rule",
                    "label": "Умный триггер на мем-спам",
                    "params": {"kind": "blocked_keyword", "value": "мем* + прикол*", "reason": "Шум"},
                },
                {
                    "action": "add_rule",
                    "label": "Блокировка Discord",
                    "params": {"kind": "blocked_app", "value": "Discord.exe", "reason": "Отвлекает"},
                },
                {
                    "action": "add_rule",
                    "label": "Блокировка вкладок YouTube Shorts",
                    "params": {"kind": "blocked_title_regex", "value": "YouTube Shorts|TikTok", "reason": "Короткие ролики"},
                },
                {
                    "action": "add_rule",
                    "label": "Блокировка канала Топор",
                    "params": {"kind": "blocked_channel", "value": "топор*", "reason": "Кликбейт"},
                },
                {
                    "action": "add_semantic_example",
                    "label": "Эмбеддинг: кликбейтный ролик",
                    "params": {"text": "Шокирующая подборка смешных видео за минуту", "desired_action": "BLOCK"},
                },
                {
                    "action": "update_policy_profile",
                    "label": "Обновить профиль ИИ",
                    "params": {
                        "custom_prompt": "Скрывай мемы, шортсы и Discord, оставляй программирование.",
                        "blocked_categories": ["memes", "shorts"],
                        "allowed_topics": ["programming"],
                    },
                },
            ],
        }
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": json.dumps(reply_payload, ensure_ascii=False)}]}}],
                "usageMetadata": {"promptTokenCount": 90, "candidatesTokenCount": 80},
            },
        )

    backend = InMemorySecretBackend()
    sec_mgr = SecretManager(backend, env_engine_keys={"google": "AIza-full-reset-keep"})
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(mock_gemini))
    g_llm = GeminiLLMModel(secret_manager=sec_mgr, client=mock_http)
    fake_emb = _FakeLocalEmbedder(sec_mgr)
    tmp_env.google_api_key = "AIza-full-reset-keep"
    app = create_app(
        env=tmp_env,
        llm_overrides={"google": g_llm},
        embedding_overrides={"local_onnx": fake_emb, "google": fake_emb},
        secret_backend=backend,
    )
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        # Verify 4-column tabs CSS and AI-only blocking UI
        css = client.get("/shell/static/shell.css").text
        assert "repeat(4, 1fr)" in css

        chat_res = client.post(
            "/api/explore/chat",
            headers=headers,
            json={"message": "Убери Discord, мемы, YouTube Shorts и канал Топор", "include_images": False},
        )
        assert chat_res.status_code == 200
        actions = chat_res.json()["proposed_actions"]
        assert len(actions) == 6

        apply_res = client.post(
            "/api/explore/apply",
            headers=headers,
            json={"action_ids": [a["action_id"] for a in actions]},
        )
        assert apply_res.status_code == 200
        assert len(apply_res.json()["applied"]) == 6
        assert apply_res.json()["errors"] == []

        # Verify EffectivePolicyStore merged ALL new rule kinds and check_item blocks them at L0
        pol_json = client.get("/api/policy", headers=headers).json()
        assert "Discord.exe" in pol_json["domains"]["blocked_apps"]
        assert "YouTube Shorts|TikTok" in pol_json["domains"]["blocked_title_regexes"]
        assert "топор*" in pol_json["domains"]["blocked_channels"]
        assert pol_json["blocked_categories"] == ["memes", "shorts"]
        assert pol_json["allowed_topics"] == ["programming"]

        c_app = client.post(
            "/api/classify",
            headers=headers,
            json={"items": [{"id": "d1", "source": "uia", "app_or_domain": "Discord.exe", "title": "General"}], "fast_only": True},
        )
        assert c_app.json()["results"][0]["verdict"] == "BLOCK"

        c_title = client.post(
            "/api/classify",
            headers=headers,
            json={"items": [{"id": "t1", "source": "dom", "app_or_domain": "youtube.com", "title": "YouTube Shorts #1"}], "fast_only": True},
        )
        assert c_title.json()["results"][0]["verdict"] == "BLOCK"

        c_ch = client.post(
            "/api/classify",
            headers=headers,
            json={"items": [{"id": "c1", "source": "uia", "app_or_domain": "Telegram.exe", "title": "Топор Live: срочно"}], "fast_only": True},
        )
        assert c_ch.json()["results"][0]["verdict"] == "BLOCK"

        # Save explicit DPAPI key and run FULL RESET
        client.put(
            "/api/secrets/engine-key",
            headers=headers,
            json={"provider": "google", "api_key": "AIza-persisted-after-reset"},
        )
        rst = client.post("/api/system/full-reset", headers=headers)
        assert rst.status_code == 200
        rdata = rst.json()
        assert rdata["reset"] is True
        assert rdata["rules_cleared"] == 4
        assert rdata["vectors_cleared"] >= 1
        assert rdata["events_cleared"] >= 3

        assert client.get("/api/rules", headers=headers).json()["rules"] == []
        pol_after = client.get("/api/policy", headers=headers).json()
        assert pol_after["custom_prompt"] == ""
        assert pol_after["blocked_categories"] == []
        assert pol_after["allowed_topics"] == []
        assert pol_after["domains"]["blocked_apps"] == []
        assert pol_after["domains"]["blocked_keywords"] == []
        # API key MUST survive full reset
        st_after = client.get("/api/status", headers=headers).json()
        assert st_after["engine_configured"] is True
        assert st_after["semantic_memory"]["total_vectors"] == 0


def test_local_onnx_validate_rejects_classifier_logits_and_accepts_312_encoder() -> None:
    from types import SimpleNamespace
    import pytest
    from zeronoise.adapters.models.local_embed import (
        DEFAULT_LOCAL_EMBED_PRESETS,
        validate_embedding_outputs,
    )

    cands = DEFAULT_LOCAL_EMBED_PRESETS["rubert-tiny2"]["onnx_candidates"]
    assert all("almas017" not in u for u in cands)
    assert "TrendHD/rubert-tiny2-int8" in cands[0]

    # Exact shape of the broken almas017 classifier repo -> MUST reject
    with pytest.raises(ValueError):
        validate_embedding_outputs([SimpleNamespace(name="logits", shape=["batch_size", 2])])

    # Too-small hidden dim -> MUST reject
    with pytest.raises(ValueError):
        validate_embedding_outputs([SimpleNamespace(name="embedding", shape=["batch", 8])])

    # Valid 312-dim rubert-tiny2 encoder -> MUST accept and pick last_hidden_state
    idx, name, dim = validate_embedding_outputs(
        [
            SimpleNamespace(name="logits", shape=["batch", 2]),
            SimpleNamespace(name="last_hidden_state", shape=["batch_size", "sequence_length", 312]),
        ]
    )
    assert idx == 1 and name == "last_hidden_state" and dim == 312


def test_register_window_class_permanent_trampoline_survives_gc_restart() -> None:
    import ctypes
    from ctypes import wintypes
    import gc
    import sys

    if sys.platform != "win32":
        return

    from zeronoise.adapters.windows.win32_common import (
        USER32,
        WM_NCHITTEST,
        WS_POPUP,
        WNDPROC,
        _CLASS_TRAMPOLINES,
        register_window_class,
    )

    assert USER32 is not None
    class_name = "ZeroNoiseTestTrampolineGC_v1"
    hits: list[int] = []

    def _register_ephemeral(tag: int) -> None:
        def _proc(hwnd, msg, wp, lp):
            if msg == WM_NCHITTEST:
                hits.append(tag)
                return tag
            return USER32.DefWindowProcW(hwnd, msg, wp, lp)

        local_ref = WNDPROC(_proc)
        register_window_class(class_name, local_ref)

    # First registration's closure & WNDPROC go out of scope and are GC'd
    _register_ephemeral(101)
    gc.collect()
    # Second registration hot-swaps handler onto the same pinned Win32 trampoline
    _register_ephemeral(202)
    gc.collect()
    gc.collect()

    assert class_name in _CLASS_TRAMPOLINES

    hwnd = int(
        USER32.CreateWindowExW(0, class_name, "TrampolineCheck", WS_POPUP, 0, 0, 16, 16, None, None, None, None) or 0
    )
    assert hwnd != 0
    try:
        send_msg = ctypes.windll.user32.SendMessageW
        send_msg.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        send_msg.restype = ctypes.c_ssize_t
        res = int(send_msg(wintypes.HWND(hwnd), WM_NCHITTEST, 0, 0))
        assert res == 202
        assert hits == [202]
    finally:
        USER32.DestroyWindow(wintypes.HWND(hwnd))


def test_region_inspector_paint_cache_avoids_rerendering_unchanged_picks(monkeypatch) -> None:
    import zeronoise.adapters.windows.region_inspector as ri

    class _DummyClient:
        def post(self, *_a, **_kw):
            return {}

        def close(self) -> None:
            pass

    class _FakeUser32:
        def __init__(self) -> None:
            self.shows: list[tuple[int, int]] = []

        def ShowWindow(self, hwnd, cmd) -> bool:
            self.shows.append((int(hwnd.value or 0), int(cmd)))
            return True

    fake_u32 = _FakeUser32()
    render_calls: list[tuple[int, int, str]] = []
    ulw_calls: list[tuple[int, int, int, int, int]] = []
    move_calls: list[tuple[int, int, int]] = []

    orig_render = ri.render_selection_box_bgra

    def _spy_render(w: int, h: int, **kwargs):
        render_calls.append((w, h, str(kwargs.get("label", ""))))
        return orig_render(w, h, **kwargs)

    monkeypatch.setattr(ri, "USER32", fake_u32)
    monkeypatch.setattr(ri, "render_selection_box_bgra", _spy_render)
    monkeypatch.setattr(ri, "render_text_badge_bgra", lambda w, h, *_a, **_kw: b"\x00" * (w * h * 4))
    monkeypatch.setattr(ri, "update_layered_window_bgra", lambda h, x, y, w, hh, _b: ulw_calls.append((h, x, y, w, hh)) or True)
    monkeypatch.setattr(ri, "move_window_noactivate", lambda h, x, y: move_calls.append((h, x, y)) or True)
    monkeypatch.setattr(ri, "get_foreground_hwnd", lambda: 777)

    ov = ri.NativeRegionInspectorOverlay(core_client=_DummyClient())
    ov._hud_hwnd = 100
    ov._hover_hwnd = 101
    next_hwnd = [200]
    monkeypatch.setattr(ov, "_create_tool_hwnd", lambda _t: (next_hwnd.__setitem__(0, next_hwnd[0] + 1) or next_hwnd[0]))
    ov._picked_blocks = [
        {"hwnd": 777, "rect": (100 + i * 20, 120, 557, 460), "label": f"YouTube #{i}"}
        for i in range(5)
    ]

    # Paint 5 consecutive frames with unchanged picks -> picks must be rasterized ONLY ONCE (5 total, not 25!)
    for _ in range(5):
        ov._paint()
    assert len(render_calls) == 5
    # HUD (1) + 5 picks (5) = 6 UpdateLayeredWindow calls across all 5 frames
    assert len(ulw_calls) == 6
    assert len(move_calls) == 0

    # Moving a pick's position without changing size/label uses fast 0-alloc move_window_noactivate (0 new renders!)
    ov._picked_blocks[0]["rect"] = (140, 150, 557, 460)
    ov._paint()
    assert len(render_calls) == 5
    assert len(move_calls) == 1
    assert move_calls[0][1:] == (140, 150)


def test_telegram_no_prompt_poisoning_and_browser_static_region_blocked(tmp_env, monkeypatch) -> None:
    from zeronoise.adapters.windows.censor_overlay import (
        LightCensorOverlayRenderer,
        _is_ui_chrome_noise,
    )
    from zeronoise.core.domain.models import ActiveWindowContext, BBox, InspectionSample
    from zeronoise.core.application.explore_agent import ExploreSessionGraph

    # 1. Generic Telegram/desktop UI chrome must be ignored
    for chrome in ("Seen", "Type", "Edit", "Search", "Name", "Sender", "Unread (8 unread chats)", "All chats (7 unread chats)", "ok"):
        assert _is_ui_chrome_noise(chrome) is True
    for real_msg in ("Python🤪", "C++👨‍💻", "Горячие новости и скандал", "Красивая девушка танцует"):
        assert _is_ui_chrome_noise(real_msg) is False

    # 2. _scan_messages_once MUST NOT put custom_prompt into obs.snippet (which previously poisoned L0 keywords!)
    posted_batches: list[dict] = []

    class _CaptureClient:
        def post(self, path: str, payload: dict):
            if path == "/api/classify":
                posted_batches.append(payload)
                return {
                    "results": [
                        {"id": item["id"], "verdict": "ALLOW", "category": "полезно"}
                        for item in payload.get("items", [])
                    ]
                }
            return {}

        def get(self, _path: str):
            return {}

    import zeronoise.adapters.windows.censor_overlay as co

    tg_ctx = ActiveWindowContext(hwnd=555, pid=99, process_name="Telegram.exe", title="Telegram", bbox=BBox(0, 0, 1200, 800))
    monkeypatch.setattr(co, "get_foreground_window_info", lambda: tg_ctx)
    monkeypatch.setattr(co, "get_foreground_hwnd", lambda: 555)
    monkeypatch.setattr(co, "is_window_visible_and_not_minimized", lambda _h: True)
    monkeypatch.setattr(
        co.UiaComReader,
        "read_visible_messages_in_rects",
        staticmethod(
            lambda _hwnd, rects: {
                next(iter(rects)): [
                    {"text": "Edit", "x": 10, "y": 10, "w": 60, "h": 24},
                    {"text": "Seen", "x": 10, "y": 40, "w": 60, "h": 24},
                    {"text": "Python🤪", "x": 10, "y": 80, "w": 220, "h": 42},
                    {"text": "C++👨‍💻", "x": 10, "y": 130, "w": 220, "h": 42},
                ]
            }
        ),
    )

    cap_client = _CaptureClient()
    renderer = LightCensorOverlayRenderer(core_client=cap_client)
    renderer._client = cap_client
    renderer._filter_mode = "focus"
    renderer._censorship_mode = "strict_hide"
    renderer._blocked_keywords = ["девушк* -работа -учеба"]
    renderer._custom_prompt = "Скрывай отвлекающий контент с девушками и залипательные ленты"
    renderer._scan_messages_once()
    # Wait briefly for async _classify_async thread
    import time

    for _ in range(30):
        if posted_batches:
            break
        time.sleep(0.02)

    assert len(posted_batches) == 1
    sent_items = posted_batches[0]["items"]
    sent_titles = [it["title"] for it in sent_items]
    assert "Edit" not in sent_titles and "Seen" not in sent_titles
    assert "Python🤪" in sent_titles and "C++👨‍💻" in sent_titles
    # CRITICAL: snippet must NEVER contain custom_prompt ("девушками")!
    for it in sent_items:
        assert "девушк" not in (it.get("snippet") or "").lower()
        assert it.get("snippet") == ""

    # 3. Giant title-less static region on browser.exe MUST be rejected both at staging and rendering!
    br_ctx = ActiveWindowContext(hwnd=777, pid=88, process_name="browser.exe", title="Docs - Yandex Browser", bbox=BBox(0, 0, 1920, 1080))
    monkeypatch.setattr(co, "get_foreground_window_info", lambda: br_ctx)
    static_masks = renderer._resolve_static_region_masks(
        [
            {
                "id": 155,
                "rule": {
                    "process": "browser.exe",
                    "title_contains": "",
                    "rx": 0.07,
                    "ry": 0.34,
                    "rw": 0.92,
                    "rh": 0.66,
                    "scope": "region",
                    "label": "YouTube Shorts Grid",
                },
                "reason": "test",
            }
        ],
        "focus",
        1.0,
    )
    assert static_masks == {}

    # ExploreSessionGraph staging rejects block_region on browsers, allows messages on Telegram
    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    graph: ExploreSessionGraph = app.state.container.explore_agent
    s_browser = InspectionSample(
        id=1,
        process_name="browser.exe",
        window_title="YouTube",
        hwnd=777,
        rx=0.07,
        ry=0.34,
        rw=0.92,
        rh=0.66,
        pixel_x=100,
        pixel_y=300,
        pixel_w=1700,
        pixel_h=700,
        uia_name="Shorts",
        uia_control_type="Group",
    )
    s_tg = InspectionSample(
        id=2,
        process_name="Telegram.exe",
        window_title="Telegram",
        hwnd=555,
        rx=0.35,
        ry=0.1,
        rw=0.6,
        rh=0.8,
        pixel_x=400,
        pixel_y=100,
        pixel_w=700,
        pixel_h=600,
        uia_name="Messages",
        uia_control_type="List",
    )
    staged = graph._validate_and_stage_actions(
        [
            {"action": "block_region", "params": {"sample_id": 1, "scope": "region", "label": "YouTube Shorts Grid"}},
            {"action": "block_region", "params": {"sample_id": 2, "scope": "messages", "label": "Telegram Feed"}},
        ],
        sample_by_id={1: s_browser, 2: s_tg},
    )
    assert len(staged) == 1
    assert staged[0]["params"]["process"] == "Telegram.exe"


def test_agent_js_scans_youtube_cards_and_hides_nested_media() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "zeronoise" / "adapters" / "network" / "assets"
    js = (root / "agent.js").read_text(encoding="utf-8")
    css = (root / "agent.css").read_text(encoding="utf-8")
    # Site-agnostic boundary preserved
    low = js.lower()
    assert "youtubei" not in low and "ytinitialdata" not in low and "ytd-" not in low
    # No longer skips video/Shorts cards on YouTube
    assert "if (IS_YOUTUBE && !isTab)" not in js
    assert 'a[href*="/shorts/"]' in js
    assert "zn-block-host" in js and ".zn-block-host" in css
    # Nested thumbnails/images/videos explicitly hidden inside solid black square
    assert ".zn-hidden:not(.zn-peek) img" in css
    assert ".zn-hidden:not(.zn-peek) video" in css


def test_semantic_memory_no_prefix_collapse_and_uia_boilerplate_cleanup() -> None:
    import time
    from zeronoise.adapters.windows.censor_overlay import (
        _clean_uia_message_text,
        _is_ui_chrome_noise,
    )
    from zeronoise.config import DEFAULT_CONFIG_DIR, load_defaults
    from zeronoise.core.domain.scoring import (
        VectorRecord,
        l2_normalize,
        score_vector_against_records,
    )

    # 1. Telegram Qt UIA boilerplate must be stripped to clean message text
    dirty = "Messages Топор Live\nPhoto, 1280×720\n⚡️В Литве собрали €400 тыс.\nSent at 10:01 PM Seen Sender Media type D"
    cleaned = _clean_uia_message_text(dirty)
    assert "Топор Live" in cleaned and "Литве собрали" in cleaned
    assert "Sent at" not in cleaned and "Seen Sender" not in cleaned and "Photo, 1280" not in cleaned

    for btn in ("Chat menu", "Info", "Search messages", "Cancel search", "Scroll to top", "Jump to bottom", "👍 42"):
        assert _is_ui_chrome_noise(btn) is True

    # 2. ai_distill ALLOW vector at sim ~0.72 MUST NOT blind SemanticMemory to unrelated messages (returns UNCERTAIN for LLM)
    policy = load_defaults(DEFAULT_CONFIG_DIR).policy
    # Build two vectors with cosine similarity ~0.72 (above 0.55 neighborhood, below 0.92 semantic_cache)
    v_allow = l2_normalize([1.0, 0.0] + [0.0] * 14)
    v_query = l2_normalize([0.72, 0.69397] + [0.0] * 14)
    recs = [
        VectorRecord(
            id=1,
            ts=time.time(),
            text="Cancel search",
            domain_or_app="Telegram.exe",
            label="ALLOW",
            weight=0.8,
            origin="ai_distill",
            vec=tuple(v_allow),
        )
    ]
    verdict = score_vector_against_records(v_query, recs, policy=policy, now=time.time())
    assert verdict.verdict == "UNCERTAIN"

    # Near-exact cache hit (>= 0.92) on ai_distill ALLOW still hits semantic_cache cleanly
    exact = score_vector_against_records(v_allow, recs, policy=policy, now=time.time())
    assert exact.verdict == "ALLOW" and exact.layer == "semantic_cache"


def test_csp_rewriter_handles_youtube_three_header_strict_dynamic_csp() -> None:
    from zeronoise.core.domain.network import CspRewriter, HtmlInjector

    # Exact multi-policy CSP returned by YouTube to Chrome / Yandex Browser (3 comma-joined headers)
    yt_csp = (
        "script-src 'unsafe-eval' 'self' 'unsafe-inline' https://www.youtube.com; "
        "report-uri https://csp.withgoogle.com/csp/youtube_main/allowlist, "
        "require-trusted-types-for 'script', "
        "base-uri 'self'; object-src 'none'; "
        "script-src 'report-sample' 'nonce-ORIGYT' 'unsafe-inline' 'strict-dynamic' https: http: 'unsafe-eval'"
    )
    rewritten, use_nonce = CspRewriter.rewrite(yt_csp, nonce="ZN_TEST_NONCE")
    assert use_nonce is True
    assert rewritten is not None
    parts = [p.strip() for p in rewritten.split(",")]
    assert len(parts) == 3
    assert "script-src" in parts[0] and "'self'" in parts[0]
    assert parts[1] == "require-trusted-types-for 'script'"
    assert "'nonce-ZN_TEST_NONCE'" in parts[2] and "'nonce-ORIGYT'" in parts[2]

    injected, ok = HtmlInjector.inject(
        "<!doctype html><html><head><title>YT</title></head><body></body></html>",
        bridge_prefix="/.__zeronoise__",
        bridge_token="tok",
        nonce="ZN_TEST_NONCE" if use_nonce else None,
    )
    assert ok is True
    assert 'nonce="ZN_TEST_NONCE"' in injected


def test_agent_js_spa_page_url_guard_and_fast_only_bridge() -> None:
    from pathlib import Path
    from zeronoise.config import DEFAULT_CONFIG_DIR, load_defaults
    from zeronoise.core.application.network_filter import NetworkFilterService
    from zeronoise.core.domain.network import PageBridgeTokenSigner

    agent_js = (
        Path(__file__).resolve().parents[1]
        / "zeronoise"
        / "adapters"
        / "network"
        / "assets"
        / "agent.js"
    ).read_text(encoding="utf-8")
    assert "checkCurrentPageUrl" in agent_js
    assert "zn-page-block-cover" in agent_js
    assert "fast_only: true" in agent_js

    seen_fast_only: list[bool] = []

    class _CoreSpy:
        async def get_policy_summary(self):
            return {"mode": "focus", "hard_block_domains": [], "allowed_domains": [], "blocked_domains": [], "blocked_url_patterns": ["/shorts/"]}

        async def check_domain(self, domain: str, *, source: str = "mitm"):
            return {"domain": domain, "verdict": "ALLOW", "category": "", "reason": ""}

        async def classify(self, items, *, fast_only: bool = False, timeout_sec=None):
            seen_fast_only.append(bool(fast_only))
            return {"results": [{"id": items[0]["id"], "verdict": "BLOCK", "reason": "URL-паттерн: /shorts/"}]}

        async def send_feedback(self, **_kw):
            return {}

        async def undo_feedback(self, _vid: int):
            return None

        async def aclose(self):
            return None

    signer = PageBridgeTokenSigner(secret=b"spa-guard-secret-32-bytes-ok!!!!")
    tok, _ = signer.issue("youtube.com")
    svc = NetworkFilterService(
        config=load_defaults(DEFAULT_CONFIG_DIR).network,
        core_client=_CoreSpy(),
        signer=signer,
        agent_js=b"",
        agent_css=b"",
    )

    class _BridgeFlow:
        method = "POST"
        scheme = "https"
        host = "youtube.com"
        port = 443
        path = "/.__zeronoise__/classify"
        url = "https://youtube.com/.__zeronoise__/classify"
        request_headers = {"x-zn-bridge-token": tok, "sec-fetch-site": "same-origin"}
        request_body = json.dumps(
            {"fast_only": True, "items": [{"id": "page_url_guard", "url": "https://www.youtube.com/shorts/abc", "title": "Shorts"}]}
        ).encode("utf-8")
        response_status = None
        response_headers: dict[str, str] = {}
        response_body: bytes | None = None

        def has_response(self):
            return self.response_status is not None

        def set_response(self, status, body, headers):
            self.response_status = status
            self.response_body = body
            self.response_headers = dict(headers)

        def set_response_header(self, k, v):
            self.response_headers[k] = v

        def delete_response_header(self, k):
            self.response_headers.pop(k, None)

        def update_response_body(self, body):
            self.response_body = body

    fl = _BridgeFlow()
    asyncio.run(svc.handle_request(fl))
    assert fl.response_status == 200
    assert seen_fast_only == [True]
    assert json.loads(fl.response_body.decode("utf-8"))["results"][0]["verdict"] == "BLOCK"
