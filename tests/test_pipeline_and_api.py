"""End-to-end tests for DecisionPipeline stages, Decisions API, semantic reuse, offline fallback, Undo, and WebSocket."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient
import httpx
import pytest
from starlette.websockets import WebSocketDisconnect

from tests.conftest import InMemorySecretBackend, extract_texts_from_google_embed, text_to_cluster_vector
from zeronoise.adapters.dpapi_secrets import SecretManager
from zeronoise.adapters.engines.google import GoogleGeminiEngine
from zeronoise.bootstrap import create_app
from zeronoise.config import ConfigManager


def test_full_pipeline_semantic_reuse_distillation_and_ws_scene(tmp_env) -> None:
    calls = {"embed": 0, "decision": 0, "vision": 0}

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

        if url.endswith("/v1beta/decisions"):
            has_img = any(isinstance(b, dict) and b.get("type") == "image" for b in body["input"])
            if has_img:
                calls["vision"] += 1
                answers = {
                    "i0_noise": {"type": "noul", "noul": 0.94, "confidence": 0.92},
                    "i0_cat": {"type": "choice", "choice": "баннер", "confidence": 0.92},
                    "i0_route": {"type": "choice", "choice": "cache_only", "confidence": 0.90},
                }
            else:
                calls["decision"] += 1
                txt = body["input"][0]["text"]
                items = json.loads(txt.split("Элементы:\n", 1)[1])
                answers = {}
                for idx, it in enumerate(items):
                    is_block = it["id"] == "neutral_1"
                    answers[f"i{idx}_noise"] = {
                        "type": "noul",
                        "noul": 0.90 if is_block else 0.15,
                        "confidence": 0.90,
                    }
                    answers[f"i{idx}_cat"] = {
                        "type": "choice",
                        "choice": "кликбейт" if is_block else "нейтральное",
                        "confidence": 0.90,
                    }
                    answers[f"i{idx}_route"] = {
                        "type": "choice",
                        "choice": "cache_only",
                        "confidence": 0.90,
                    }
            return httpx.Response(
                200,
                json={
                    "answers": answers,
                    "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 0},
                },
            )

        return httpx.Response(404)

    backend = InMemorySecretBackend()
    secret_mgr = SecretManager(backend, env_engine_keys={"google": "AIza-cascade-key"})
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
    google_engine = GoogleGeminiEngine(secret_manager=secret_mgr, client=mock_http)

    tmp_env.google_api_key = "AIza-cascade-key"
    cfg_mgr = ConfigManager(tmp_env)
    cfg_mgr.update_budget({"cloud_embeddings_on_live_path": True})
    app = create_app(
        env=tmp_env,
        config_manager=cfg_mgr,
        engines_override={"google": google_engine},
        secret_backend=backend,
    )
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        # 1. Neutral ambiguous item (with force_cloud=True) goes L1 (google:decision) + distilled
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
        assert d1["layer"] == "google:decision"
        assert calls["decision"] == 1

        # 2. Different URL + slightly altered title hits semantic_cache WITHOUT calling Decision model again!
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
        assert calls["decision"] == 1

        # 3. Vision crop spawns HWND-bound overlay mask and caches by image hash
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
                        "image_b64": "AQIDBA==",
                    }
                ]
            },
        )
        dv1 = rv1.json()["results"][0]
        assert dv1["action"] == "OVERLAY_MASK"
        assert dv1["layer"] == "google:vision"
        assert dv1["overlay_id"] is not None
        assert calls["vision"] == 1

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
                        "image_b64": "AQIDBA==",
                    }
                ]
            },
        )
        assert rv2.json()["results"][0]["layer"] == "cache:google:vision"
        assert rv2.json()["results"][0]["cache_hit"] is True
        assert calls["vision"] == 1

        # 4. Feedback + Undo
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

        # 5. WebSocket Scene Hub live snapshot + HWND cleanup + invalid token rejection
        with client.websocket_connect(f"/ws/scene?token={tmp_env.api_token}") as ws:
            initial = ws.receive_json()
            assert initial["count"] == 1
            assert initial["objects"][0]["target_hwnd"] == 778899

            del_hwnd = client.delete("/api/overlay/hwnd/778899", headers=headers)
            assert del_hwnd.status_code == 200
            assert del_hwnd.json()["removed"] == 1

            pushed = ws.receive_json()
            assert pushed["count"] == 0

        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect("/ws/scene?token=wrong") as ws_bad:
                ws_bad.receive_json()
        assert exc_info.value.code == 1008

        # 6. Mixed batch (text + empty title/snippet) completes cleanly without KeyError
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
