"""Tests for GoogleGeminiEngine (Decisions API gemini-decision-1 & Gemini 3.5 Flash-Lite), OpenAICompatEngine, and transient retries."""

from __future__ import annotations

import json
import math
from pathlib import Path

import httpx
import pytest

from tests.conftest import InMemorySecretBackend
from zeronoise.adapters.dpapi_secrets import SecretManager
from zeronoise.adapters.engines.base import EngineRegistry
from zeronoise.adapters.engines.google import GoogleGeminiEngine
from zeronoise.adapters.engines.openai_compat import OpenAICompatEngine
from zeronoise.config import EngineProfile, load_defaults
from zeronoise.core.domain.models import Observation


CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"


@pytest.mark.anyio
async def test_google_decisions_api_gemini_35_and_embeddings() -> None:
    mgr = SecretManager(InMemorySecretBackend(), env_engine_keys={"google": "AIza-google-key"})
    policy = load_defaults(CONFIG_DIR).policy
    profile = policy.engines["google"]
    attempts = {"decisions": 0, "generate": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        assert "key=" not in str(request.url)
        assert request.headers.get("x-goog-api-key") == "AIza-google-key"
        body = json.loads(request.content.decode("utf-8"))

        if ":batchEmbedContents" in str(request.url):
            reqs = body["requests"]
            assert all(r["outputDimensionality"] == 256 for r in reqs)
            return httpx.Response(200, json={"embeddings": [{"values": [3.0] + [0.0] * 255} for _ in reqs]})

        if str(request.url).endswith("/v1beta/decisions"):
            attempts["decisions"] += 1
            if attempts["decisions"] == 1:
                return httpx.Response(429, text="transient rate limit")
            assert body["model"] == "gemini-decision-1"
            assert any(isinstance(b, dict) and b.get("type") == "image" and b.get("resolution") == "low" for b in body["input"])
            return httpx.Response(
                200,
                json={
                    "answers": {
                        "i0_noise": {"type": "noul", "noul": 0.94, "confidence": 0.92},
                        "i0_cat": {"type": "choice", "choice": "реклама", "confidence": 0.91},
                        "i0_route": {"type": "choice", "choice": "cache_only", "confidence": 0.90},
                    },
                    "usageMetadata": {"promptTokenCount": 320, "candidatesTokenCount": 0},
                },
            )

        if ":generateContent" in str(request.url):
            attempts["generate"] += 1
            gen_cfg = body["generationConfig"]
            # Gemini 3.5 Flash-Lite must pass thinkingLevel and MUST NOT pass temperature
            assert "temperature" not in gen_cfg
            assert gen_cfg["thinkingConfig"]["thinkingLevel"] == "MINIMAL"
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": "OK"}]}}],
                    "usageMetadata": {"promptTokenCount": 50, "candidatesTokenCount": 5, "thoughtsTokenCount": 2},
                },
            )

        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        engine = GoogleGeminiEngine(secret_manager=mgr, client=http_client)
        vecs = await engine.embed_batch(["тест"], model=profile.embed_model, dim=256)
        assert vecs is not None and len(vecs) == 1 and len(vecs[0]) == 256
        assert abs(math.sqrt(sum(x * x for x in vecs[0])) - 1.0) < 1e-6

        res = await engine.classify_batch(
            [Observation(id="v1", source="vision", app_or_domain="App", title="Баннер", image_b64="AQID")],
            policy=policy,
            profile=profile,
            recent_examples=[],
        )
        assert attempts["decisions"] == 2  # Retried once on transient 429
        assert res["v1"].verdict == "BLOCK"
        assert res["v1"].category == "реклама"
        assert res["v1"].route == "cache_only"

        chat = await engine.chat_with_tools(
            [{"role": "user", "parts": [{"text": "привет"}]}],
            system_instruction="test",
            tools=[],
            profile=profile,
        )
        assert chat["text"] == "OK"
        assert attempts["generate"] == 1
        assert engine.telemetry.errors_total == 0


@pytest.mark.anyio
async def test_openai_compat_engine_isolation_and_registry() -> None:
    mgr = SecretManager(
        InMemorySecretBackend(),
        env_engine_keys={"google": "AIza-only-google", "openai_compat": "sk-openai-only"},
    )
    policy = load_defaults(CONFIG_DIR).policy
    profile = policy.engines.get("openai_compat") or EngineProfile(
        provider="openai_compat",
        decision_model="",
        text_model="gpt-4o-mini",
        vision_model="gpt-4o-mini",
        embed_model="text-embedding-3-small",
        embed_dim=256,
        thinking_level="MINIMAL",
        thinking_budget=0,
        max_concurrency=4,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        # Must use its own Bearer key, never Google's key
        assert request.headers.get("authorization") == "Bearer sk-openai-only"
        assert "x-goog-api-key" not in request.headers
        if str(request.url).endswith("/embeddings"):
            return httpx.Response(200, json={"data": [{"index": 0, "embedding": [1.0] + [0.0] * 255}]})
        if str(request.url).endswith("/chat/completions"):
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "results": [
                                            {
                                                "id": "o1",
                                                "verdict": "ALLOW",
                                                "noise_score": 0.1,
                                                "confidence": 0.9,
                                                "category": "обучение",
                                                "reason": "OK",
                                            }
                                        ]
                                    }
                                )
                            }
                        }
                    ]
                },
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        google_eng = GoogleGeminiEngine(secret_manager=mgr, client=http_client)
        openai_eng = OpenAICompatEngine(base_url="https://api.openai.com/v1", secret_manager=mgr, client=http_client)
        reg = EngineRegistry({"google": google_eng, "openai_compat": openai_eng}, mgr)

        assert reg.get("openai_compat") is openai_eng
        vecs = await openai_eng.embed_batch(["python docs"], model=profile.embed_model, dim=256)
        assert vecs is not None and len(vecs[0]) == 256
        out = await openai_eng.classify_batch(
            [Observation(id="o1", source="dom", app_or_domain="docs.example", title="Python")],
            policy=policy,
            profile=profile,
            recent_examples=[],
        )
        assert out["o1"].verdict == "ALLOW"


@pytest.mark.anyio
async def test_google_gemini_decisions_404_falls_back_to_text_model() -> None:
    mgr = SecretManager(InMemorySecretBackend(), env_engine_keys={"google": "AIza-fallback-123"})
    policy = load_defaults(CONFIG_DIR).policy
    profile = policy.engines["google"]
    calls = {"decisions": 0, "generate": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/v1beta/decisions"):
            calls["decisions"] += 1
            return httpx.Response(404, json={"error": {"message": "Model not found"}})
        if ":generateContent" in url:
            calls["generate"] += 1
            payload = {
                "results": [
                    {
                        "id": "m1",
                        "verdict": "BLOCK",
                        "noise_score": 0.91,
                        "confidence": 0.89,
                        "category": "кликбейт",
                        "reason": "Обещание лёгкого заработка",
                    }
                ]
            }
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": json.dumps(payload, ensure_ascii=False)}]}}],
                    "usageMetadata": {"promptTokenCount": 80, "candidatesTokenCount": 25},
                },
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        eng = GoogleGeminiEngine(secret_manager=mgr, client=http_client)
        res = await eng.classify_batch(
            [Observation(id="m1", source="uia", app_or_domain="Telegram.exe", title="550 000 Р без границ")],
            policy=policy,
            profile=profile,
            recent_examples=[],
        )
        assert calls["decisions"] == 1
        assert calls["generate"] == 1
        assert "m1" in res
        assert res["m1"].verdict == "BLOCK"
        assert res["m1"].category == "кликбейт"
