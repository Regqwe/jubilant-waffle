"""End-to-end tests for PipelineOrchestrator stages (Cache, FastRules, OCR, SemanticMemory, LLM), /api/models, test-abstract isolation, Undo, and WebSocket."""

from __future__ import annotations

import base64
import json

from fastapi.testclient import TestClient
import httpx
import pytest
from starlette.websockets import WebSocketDisconnect

from tests.conftest import InMemorySecretBackend, extract_texts_from_google_embed, text_to_cluster_vector
from zeronoise.adapters.dpapi_secrets import SecretManager
from zeronoise.adapters.models.base import BaseOCRModel
from zeronoise.adapters.models.google import GeminiEmbeddingModel, GeminiLLMModel
from zeronoise.adapters.windows.win32_common import encode_bgra_to_png
from zeronoise.bootstrap import create_app
from zeronoise.config import ConfigManager
from zeronoise.core.ports import OCRBlock, OCRResponse


class _FakeLocalOCR(BaseOCRModel):
    provider_id = "local_ocr"
    requires_api_key = False
    is_local = True

    def __init__(self, secret_manager: SecretManager, text_to_return: str) -> None:
        super().__init__(secret_manager=secret_manager)
        self._text = text_to_return
        self.invocations = 0

    async def extract_text(self, image_b64: str, *, mime_type: str = "", model: str = "", prompt_hint: str = "") -> OCRResponse:
        self.invocations += 1
        return OCRResponse(
            text=self._text,
            blocks=[OCRBlock(text=self._text)],
            model="fake-local-ocr",
            provider=self.provider_id,
            latency_ms=1.0,
        )


def test_full_pipeline_ocr_semantic_reuse_distillation_and_ws_scene(tmp_env) -> None:
    calls = {"embed": 0, "llm_text": 0, "llm_vision": 0, "ocr": 0}

    def mock_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        body = json.loads(request.content.decode("utf-8"))

        if ":batchEmbedContents" in url:
            calls["embed"] += 1
            texts = extract_texts_from_google_embed(body)
            return httpx.Response(
                200,
                json={"embeddings": [{"values": text_to_cluster_vector(t, dim=256)} for t in texts]},
            )

        if ":generateContent" in url:
            parts = body["contents"][0]["parts"]
            user_txt = "\n".join(str(p.get("text", "")) for p in parts if "text" in p)
            has_img = any("inlineData" in p for p in parts)

            # OCR stage call (from VisionOCRModel)
            if "OCR" in user_txt or "Извлеки весь видимый текст" in user_txt:
                calls["ocr"] += 1
                assert any(p.get("inlineData", {}).get("mimeType") == "image/png" for p in parts)
                return httpx.Response(
                    200,
                    json={
                        "candidates": [{"content": {"parts": [{"text": "Супер мегаказино бонус 100%"}]}}],
                        "usageMetadata": {"promptTokenCount": 90, "candidatesTokenCount": 15},
                    },
                )

            if has_img:
                calls["llm_vision"] += 1
                payload = {
                    "results": [
                        {
                            "id": "vis_1",
                            "verdict": "BLOCK",
                            "noise_score": 0.94,
                            "confidence": 0.92,
                            "category": "баннер",
                            "reason": "Визуальная реклама",
                        }
                    ]
                }
            else:
                calls["llm_text"] += 1
                items = json.loads(user_txt.split("Элементы для классификации:\n", 1)[1])
                rows = []
                for it in items:
                    is_block = it["id"] == "neutral_1"
                    rows.append(
                        {
                            "id": it["id"],
                            "verdict": "BLOCK" if is_block else "ALLOW",
                            "noise_score": 0.90 if is_block else 0.15,
                            "confidence": 0.90,
                            "category": "кликбейт" if is_block else "нейтральное",
                            "reason": "Классифицировано LLM",
                        }
                    )
                payload = {"results": rows}

            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": json.dumps(payload, ensure_ascii=False)}]}}],
                    "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 25},
                },
            )

        return httpx.Response(404)

    backend = InMemorySecretBackend()
    secret_mgr = SecretManager(backend, env_engine_keys={"google": "AIza-cascade-key"})
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
    g_llm = GeminiLLMModel(secret_manager=secret_mgr, client=mock_http)
    g_emb = GeminiEmbeddingModel(secret_manager=secret_mgr, client=mock_http)
    local_ocr = _FakeLocalOCR(secret_mgr, "Супер мегаказино бонус 100%")

    tmp_env.google_api_key = "AIza-cascade-key"
    cfg_mgr = ConfigManager(tmp_env)
    cfg_mgr.update_budget({"cloud_embeddings_on_live_path": True})
    app = create_app(
        env=tmp_env,
        config_manager=cfg_mgr,
        llm_overrides={"google": g_llm},
        embedding_overrides={"google": g_emb},
        ocr_overrides={"local_ocr": local_ocr},
        secret_backend=backend,
    )
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        # 0. /api/models reports all 4 registered capabilities & orchestrator stages
        m_resp = client.get("/api/models", headers=headers)
        assert m_resp.status_code == 200
        m_data = m_resp.json()
        assert m_data["active_provider"] == "google"
        assert m_data["stages"] == ["cache", "fast_rules", "ocr", "semantic_memory", "llm_classifier"]
        assert {m["kind"] for m in m_data["models"]} == {"llm", "embedding", "ocr", "decision"}

        # 1. Neutral ambiguous item (force_cloud=True) goes to LLMClassifierStage (google:llm) + distilled
        r1 = client.post(
            "/api/classify",
            headers=headers,
            json={
                "force_cloud": True,
                "items": [
                    {
                        "id": "neutral_1",
                        "source": "dom",
                        "app_or_domain": "video.example",
                        "url": "https://video.example/watch?v=1",
                        "title": "Обсуждение квартального отчёта альфа",
                    }
                ],
            },
        )
        assert r1.status_code == 200
        d1 = r1.json()["results"][0]
        assert d1["verdict"] == "BLOCK"
        assert d1["layer"] == "google:llm"
        assert calls["llm_text"] == 1

        # 2. Different URL + slightly altered title hits semantic_cache WITHOUT calling LLM again!
        r2 = client.post(
            "/api/classify",
            headers=headers,
            json={
                "force_cloud": True,
                "items": [
                    {
                        "id": "neutral_2",
                        "source": "dom",
                        "app_or_domain": "video.example",
                        "url": "https://video.example/watch?v=2",
                        "title": "Обсуждение квартального отчёта альфа!",
                    }
                ],
            },
        )
        assert r2.status_code == 200
        d2 = r2.json()["results"][0]
        assert d2["verdict"] == "BLOCK"
        assert d2["layer"] == "semantic_cache"
        assert calls["llm_text"] == 1

        # 3. Local OCRStage extracts text from image-only crop and resolves via L0 rule with 0 cloud Vision calls
        client.post(
            "/api/rules",
            headers=headers,
            json={"kind": "blocked_keyword", "value": "мегаказино", "origin": "user", "reason": "тест OCR"},
        )
        png_b64 = base64.b64encode(encode_bgra_to_png(8, 8, bytes([30, 40, 50, 255] * 64))).decode("ascii")
        r_ocr = client.post(
            "/api/classify",
            headers=headers,
            json={
                "items": [
                    {
                        "id": "ocr_only_1",
                        "source": "vision",
                        "app_or_domain": "Telegram.exe",
                        "title": "",
                        "snippet": "",
                        "image_b64": png_b64,
                    }
                ]
            },
        )
        assert r_ocr.status_code == 200
        d_ocr = r_ocr.json()["results"][0]
        assert d_ocr["verdict"] == "BLOCK"
        assert d_ocr["layer"] == "ocr:fast_rules"
        assert local_ocr.invocations == 1
        assert calls["ocr"] == 0
        assert calls["llm_vision"] == 0

        # 4. Vision crop with title bypasses OCR, runs LLM vision, spawns HWND overlay mask, and caches by image hash
        rv1 = client.post(
            "/api/classify",
            headers=headers,
            json={
                "items": [
                    {
                        "id": "vis_1",
                        "source": "vision",
                        "app_or_domain": "Telegram.exe",
                        "hwnd": 778899,
                        "title": "Баннер",
                        "bbox": {"x": 100, "y": 200, "w": 320, "h": 90},
                        "image_b64": png_b64,
                    }
                ]
            },
        )
        dv1 = rv1.json()["results"][0]
        assert dv1["action"] == "OVERLAY_MASK"
        assert dv1["layer"] == "google:vision"
        assert dv1["overlay_id"] is not None
        assert calls["llm_vision"] == 1

        rv2 = client.post(
            "/api/classify",
            headers=headers,
            json={
                "items": [
                    {
                        "id": "vis_1",
                        "source": "vision",
                        "app_or_domain": "Telegram.exe",
                        "hwnd": 778899,
                        "title": "Баннер",
                        "bbox": {"x": 100, "y": 200, "w": 320, "h": 90},
                        "image_b64": png_b64,
                    }
                ]
            },
        )
        assert rv2.json()["results"][0]["layer"] == "cache:google:vision"
        assert rv2.json()["results"][0]["cache_hit"] is True
        assert calls["llm_vision"] == 1

        # 5. Feedback + Undo
        fb = client.post(
            "/api/feedback",
            headers=headers,
            json={"text": "Лекция по компиляторам Python", "domain": "youtube.com", "desired_action": "ALLOW"},
        )
        assert fb.status_code == 200
        vid = fb.json()["vector_id"]
        assert isinstance(vid, int)
        undo = client.delete(f"/api/feedback/{vid}", headers=headers)
        assert undo.status_code == 200
        assert undo.json()["deleted_vector_id"] == vid

        # 6. WebSocket Hub scene stream live snapshot + HWND cleanup + invalid token rejection
        with client.websocket_connect(f"/ws/hub?topics=scene&token={tmp_env.api_token}") as ws:
            initial = ws.receive_json()
            assert initial["type"] == "hub.snapshot"
            scene_init = initial["payload"]["scene"]
            assert scene_init["count"] == 1
            assert scene_init["objects"][0]["target_hwnd"] == 778899

            removed = app.state.container.scene_hub.remove_by_hwnd(778899)
            assert removed == 1

            pushed = ws.receive_json()
            assert pushed["type"] == "scene.updated"
            assert pushed["payload"]["count"] == 0

        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect("/ws/hub?token=wrong") as ws_bad:
                ws_bad.receive_json()
        assert exc_info.value.code == 1008

        # 7. Mixed batch (text + empty title/snippet) completes cleanly without KeyError
        r_mix = client.post(
            "/api/classify",
            headers=headers,
            json={
                "force_cloud": True,
                "items": [
                    {
                        "id": "mix_text",
                        "source": "dom",
                        "app_or_domain": "video.example",
                        "url": "https://video.example/watch?v=99",
                        "title": "Лекция по программированию Python",
                    },
                    {
                        "id": "mix_empty",
                        "source": "dom",
                        "app_or_domain": "empty.example",
                        "url": "https://empty.example/item",
                        "title": "",
                        "snippet": "",
                    },
                ],
            },
        )
        assert r_mix.status_code == 200
        mix_res = {item["id"]: item for item in r_mix.json()["results"]}
        assert set(mix_res.keys()) == {"mix_text", "mix_empty"}
        assert mix_res["mix_text"]["verdict"] == "ALLOW"

        # 8. /api/blocking/test-abstract MUST NOT mutate global policy, config.json, cache, or event log
        client.put("/api/policy", headers=headers, json={"mode": "paused", "custom_prompt": "ORIGINAL_PROMPT"})
        stats_before = client.get("/api/stats", headers=headers).json()
        r_sim = client.post(
            "/api/blocking/test-abstract",
            headers=headers,
            json={
                "text": "Тестовый текст для симуляции",
                "app_or_domain": "Telegram.exe",
                "description": "TEMPORARY_OVERRIDE_PROMPT",
            },
        )
        assert r_sim.status_code == 200
        pol_after = client.get("/api/policy", headers=headers).json()
        assert pol_after["mode"] == "paused"
        assert pol_after["custom_prompt"] == "ORIGINAL_PROMPT"
        stats_after = client.get("/api/stats", headers=headers).json()
        assert stats_after["cache_size"] == stats_before["cache_size"]
        assert stats_after["total_events"] == stats_before["total_events"]


def test_offline_fallback_does_not_pollute_cache(tmp_env) -> None:
    tmp_env.google_api_key = ""
    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        r = client.post(
            "/api/classify",
            headers=headers,
            json={
                "items": [
                    {
                        "id": "off_1",
                        "source": "dom",
                        "app_or_domain": "unknown.example",
                        "url": "https://unknown.example/post/1",
                        "title": "Обычная статья без ключевых слов",
                    }
                ]
            },
        )
        assert r.status_code == 200
        d = r.json()["results"][0]
        assert d["verdict"] == "ALLOW"
        assert d["layer"] == "fallback_offline"
        assert client.get("/api/stats", headers=headers).json()["cache_size"] == 0


def test_cloud_ocr_skipped_on_live_path_to_prevent_double_vision_call(tmp_env) -> None:
    http_calls = {"total": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        http_calls["total"] += 1
        payload = {
            "results": [
                {
                    "id": "img_only",
                    "verdict": "BLOCK",
                    "noise_score": 0.92,
                    "confidence": 0.91,
                    "category": "реклама",
                    "reason": "Баннер на скриншоте",
                }
            ]
        }
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": json.dumps(payload, ensure_ascii=False)}]}}],
                "usageMetadata": {"promptTokenCount": 80, "candidatesTokenCount": 20},
            },
        )

    backend = InMemorySecretBackend()
    secret_mgr = SecretManager(backend, env_engine_keys={"google": "AIza-single-vision"})
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    g_llm = GeminiLLMModel(secret_manager=secret_mgr, client=mock_http)
    tmp_env.google_api_key = "AIza-single-vision"

    # Default VisionOCRModel (is_local=False) -> OCRStage must skip it so only 1 Vision call is billed
    app = create_app(env=tmp_env, llm_overrides={"google": g_llm}, secret_backend=backend)
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}
    png_b64 = base64.b64encode(encode_bgra_to_png(8, 8, bytes([10, 20, 30, 255] * 64))).decode("ascii")

    with TestClient(app) as client:
        r = client.post(
            "/api/classify",
            headers=headers,
            json={
                "items": [
                    {
                        "id": "img_only",
                        "source": "vision",
                        "app_or_domain": "Telegram.exe",
                        "title": "",
                        "snippet": "",
                        "image_b64": png_b64,
                    }
                ]
            },
        )
        assert r.status_code == 200
        d = r.json()["results"][0]
        assert d["verdict"] == "BLOCK"
        assert d["layer"] == "google:vision"
        assert http_calls["total"] == 1
