"""Tests for unified BaseModel hierarchy (LLM, Embedding, OCR), ModelRouter fallback, PNG MIME detection, and BudgetGuard."""

from __future__ import annotations

import base64
import json
import math
from pathlib import Path

import httpx
import pytest

from tests.conftest import InMemorySecretBackend
from zeronoise.adapters.dpapi_secrets import SecretManager
from zeronoise.adapters.models.base import (
    BaseDecisionModel,
    BaseEmbeddingModel,
    BaseLLMModel,
    BaseModel,
    BaseOCRModel,
    ProviderError,
    detect_image_mime,
)
from zeronoise.adapters.models.decision import LLMDecisionModel
from zeronoise.adapters.models.google import GeminiEmbeddingModel, GeminiLLMModel
from zeronoise.adapters.models.ocr import VisionOCRModel
from zeronoise.adapters.models.openai_compat import OpenAICompatEmbeddingModel, OpenAICompatLLMModel
from zeronoise.adapters.models.router import ModelRouter
from zeronoise.adapters.prompts import YamlPromptStore
from zeronoise.adapters.sqlite_store import SqliteBudgetLedgerRepo, SqliteDatabase
from zeronoise.adapters.windows.win32_common import encode_bgra_to_png
from zeronoise.config import ConfigManager, load_defaults
from zeronoise.core.application.budget import BudgetGuardService
from zeronoise.core.domain.models import Observation
from zeronoise.core.ports import DecisionRequest, LLMMessage, LLMRequest


CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"


def test_yaml_prompt_store_loads_renders_and_preserves_json_braces(tmp_path: Path) -> None:
    store = YamlPromptStore(CONFIG_DIR / "prompts.yaml")
    assert set(store.sections()) >= {"classifier", "ocr"}
    sys_prompt = store.render(
        "classifier",
        "system",
        mode="focus",
        blocked="реклама",
        allowed="код",
        extra_rule="",
    )
    assert "Текущий режим: focus." in sys_prompt
    assert '{"results":[{"id":"<id>"' in sys_prompt
    assert "OCR" in store.get("ocr", "system")

    # Custom YAML file hot-reloads when modified on disk
    custom_yaml = tmp_path / "prompts.yaml"
    custom_yaml.write_text('ocr:\n  system: "v1 {tag}"\n', encoding="utf-8")
    hot_store = YamlPromptStore(custom_yaml)
    assert hot_store.render("ocr", "system", tag="alpha") == "v1 alpha"
    custom_yaml.write_text('ocr:\n  system: "v2 {tag}"\n', encoding="utf-8")
    hot_store.reload()
    assert hot_store.render("ocr", "system", tag="beta") == "v2 beta"


def test_detect_image_mime_handles_png_jpeg_webp_and_data_uri() -> None:
    real_png = encode_bgra_to_png(4, 4, bytes([10, 20, 30, 255] * 16))
    png_b64 = base64.b64encode(real_png).decode("ascii")
    assert detect_image_mime(png_b64) == "image/png"
    assert detect_image_mime(f"data:image/png;base64,{png_b64}") == "image/png"

    fake_jpeg_b64 = base64.b64encode(b"\xff\xd8\xff\xe0\x00\x10JFIF").decode("ascii")
    assert detect_image_mime(fake_jpeg_b64) == "image/jpeg"

    fake_webp_b64 = base64.b64encode(b"RIFF\x10\x00\x00\x00WEBPVP8 ").decode("ascii")
    assert detect_image_mime(fake_webp_b64) == "image/webp"


@pytest.mark.anyio
async def test_google_models_retry_png_mime_and_gemini3_vs_25_config() -> None:
    mgr = SecretManager(InMemorySecretBackend(), env_engine_keys={"google": "AIza-google-key"})
    policy = load_defaults(CONFIG_DIR).policy
    profile = policy.engines["google"]
    attempts = {"generate": 0, "embed": 0}
    seen_mimes: list[str] = []
    seen_gen_cfgs: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert "key=" not in str(request.url)
        assert request.headers.get("x-goog-api-key") == "AIza-google-key"
        body = json.loads(request.content.decode("utf-8"))

        if ":batchEmbedContents" in str(request.url):
            attempts["embed"] += 1
            reqs = body["requests"]
            assert all(r["outputDimensionality"] == 256 for r in reqs)
            return httpx.Response(200, json={"embeddings": [{"values": [3.0] + [0.0] * 255} for _ in reqs]})

        if ":generateContent" in str(request.url):
            attempts["generate"] += 1
            if attempts["generate"] == 1:
                return httpx.Response(429, text="transient rate limit")
            seen_gen_cfgs.append(body["generationConfig"])
            for part in body["contents"][0]["parts"]:
                if "inlineData" in part:
                    seen_mimes.append(part["inlineData"]["mimeType"])
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": '{"ok": true}'}]}}],
                    "usageMetadata": {"promptTokenCount": 50, "candidatesTokenCount": 12, "thoughtsTokenCount": 0},
                },
            )

        return httpx.Response(404)

    png_b64 = base64.b64encode(encode_bgra_to_png(4, 4, bytes([1, 2, 3, 255] * 16))).decode("ascii")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        llm = GeminiLLMModel(secret_manager=mgr, client=http_client)
        emb = GeminiEmbeddingModel(secret_manager=mgr, client=http_client)
        assert isinstance(llm, BaseLLMModel) and isinstance(llm, BaseModel)
        assert isinstance(emb, BaseEmbeddingModel) and isinstance(emb, BaseModel)

        # 1. Embeddings L2-normalized
        emb_resp = await emb.embed_batch(["тест"], model=profile.embed_model, dim=256)
        assert len(emb_resp.vectors) == 1 and len(emb_resp.vectors[0]) == 256
        assert abs(math.sqrt(sum(x * x for x in emb_resp.vectors[0])) - 1.0) < 1e-6

        # 2. Gemini 2.5 sends temperature + retries once on 429 + auto-detects image/png MIME
        r25 = await llm.generate(
            LLMRequest(
                messages=[LLMMessage(role="user", text="check", images=(("", png_b64),))],
                model="gemini-2.5-flash-lite",
                temperature=0.1,
                json_mode=True,
                thinking_budget=0,
            )
        )
        assert attempts["generate"] == 2
        assert r25.text == '{"ok": true}'
        assert seen_mimes == ["image/png"]
        assert seen_gen_cfgs[0]["temperature"] == 0.1
        assert seen_gen_cfgs[0]["thinkingConfig"]["thinkingBudget"] == 0

        # 3. Gemini 3 omits temperature and passes thinkingLevel
        await llm.generate(
            LLMRequest(
                messages=[LLMMessage(role="user", text="check3")],
                model="gemini-3-flash-preview",
                thinking_level="MINIMAL",
            )
        )
        assert "temperature" not in seen_gen_cfgs[1]
        assert seen_gen_cfgs[1]["thinkingConfig"]["thinkingLevel"] == "MINIMAL"
        assert llm.telemetry.errors == 0
        assert llm.telemetry.calls == 2


@pytest.mark.anyio
async def test_openai_compat_budget_guard_cloud_vs_localhost_and_model_router_fallback(tmp_env, tmp_path: Path) -> None:
    mgr = SecretManager(
        InMemorySecretBackend(),
        env_engine_keys={"google": "AIza-primary", "openai_compat": "sk-openai-fallback"},
    )
    cfg_mgr = ConfigManager(tmp_env)
    cfg_mgr.update_budget({"daily_budget_usd": 0.005, "max_vision_crops_per_day": 1})
    db = SqliteDatabase(tmp_path / "models_budget.db")
    ledger = SqliteBudgetLedgerRepo(db)
    budget_guard = BudgetGuardService(config_control=cfg_mgr, ledger=ledger)

    seen_urls: list[str] = []
    seen_image_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen_urls.append(url)
        if "generativelanguage.googleapis.com" in url:
            # Simulate primary provider outage -> ModelRouter must fall back to openai_compat
            return httpx.Response(500, text="google temporary failure")
        if url.endswith("/chat/completions"):
            assert "x-goog-api-key" not in request.headers
            body = json.loads(request.content.decode("utf-8"))
            for m in body["messages"]:
                if isinstance(m.get("content"), list):
                    for part in m["content"]:
                        if part.get("type") == "image_url":
                            seen_image_urls.append(part["image_url"]["url"])
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "OCR из картинки"}}],
                    "usage": {"prompt_tokens": 40, "completion_tokens": 10},
                },
            )
        if url.endswith("/embeddings"):
            return httpx.Response(200, json={"data": [{"index": 0, "embedding": [1.0] + [0.0] * 255}]})
        return httpx.Response(404)

    png_b64 = base64.b64encode(encode_bgra_to_png(4, 4, bytes([5, 6, 7, 255] * 16))).decode("ascii")

    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            g_llm = GeminiLLMModel(secret_manager=mgr, budget_guard=budget_guard, client=http_client)
            g_emb = GeminiEmbeddingModel(secret_manager=mgr, budget_guard=budget_guard, client=http_client)
            o_llm = OpenAICompatLLMModel(
                base_url="https://api.openai.com/v1",
                secret_manager=mgr,
                budget_guard=budget_guard,
                client=http_client,
            )
            o_emb = OpenAICompatEmbeddingModel(
                base_url="https://api.openai.com/v1",
                secret_manager=mgr,
                budget_guard=budget_guard,
                client=http_client,
            )
            prompt_store = YamlPromptStore(CONFIG_DIR / "prompts.yaml")
            ocr = VisionOCRModel(
                llm_resolver=lambda: router.get_llm(),
                default_model_resolver=lambda: "gpt-4o-mini",
                prompt_store=prompt_store,
                secret_manager=mgr,
            )
            dec_model = LLMDecisionModel(
                generate_fn=lambda req: router.generate(req),
                llm_configured_fn=lambda: router.is_configured("llm"),
                active_provider_fn=lambda: "google",
                prompt_store=prompt_store,
                secret_manager=mgr,
            )
            router = ModelRouter(
                llms={"google": g_llm, "openai_compat": o_llm},
                embeddings={"google": g_emb, "openai_compat": o_emb},
                ocrs={"vision_ocr": ocr},
                decisions={"llm_decision": dec_model},
                active_provider_fn=lambda: "google",
                secret_manager=mgr,
            )
            assert isinstance(ocr, BaseOCRModel) and isinstance(ocr, BaseModel)
            assert isinstance(dec_model, BaseDecisionModel) and isinstance(dec_model, BaseModel)
            assert ocr.is_local is False
            assert router.ocr_is_local() is False

            # 1. ModelRouter.generate falls back from failing google (500) to openai_compat and detects image/png
            gen_resp = await router.generate(
                LLMRequest(
                    messages=[LLMMessage(role="user", text="hello", images=(("", png_b64),))],
                    model="gpt-4o-mini",
                )
            )
            assert gen_resp.provider == "openai_compat"
            assert seen_image_urls and seen_image_urls[0].startswith("data:image/png;base64,")

            # 2. Cloud OpenAI model enforces BudgetGuard once USD limit is hit
            budget_guard.record_usage(provider="openai_compat", model="gpt-4o-mini", input_tokens=5000, output_tokens=20000)
            assert budget_guard.is_local_only() is True
            with pytest.raises(ProviderError, match="Budget guard active"):
                await o_llm.generate(LLMRequest(messages=[LLMMessage(role="user", text="blocked")], model="gpt-4o-mini"))

            # 3. Switching OpenAI base URL to localhost (Ollama) bypasses cloud USD cap (cost $0)
            router.set_openai_base_url("http://127.0.0.1:11434/v1")
            assert o_llm.requires_api_key is False
            local_resp = await o_llm.generate(
                LLMRequest(messages=[LLMMessage(role="user", text="local ollama")], model="qwen2.5:7b")
            )
            assert local_resp.provider == "openai_compat"

            # 4. VisionOCRModel works cleanly when active LLM is reachable
            o_ocr = VisionOCRModel(
                llm_resolver=lambda: o_router.get_llm(),
                default_model_resolver=lambda: "qwen2.5vl",
                prompt_store=prompt_store,
                secret_manager=mgr,
            )
            o_router = ModelRouter(
                llms={"openai_compat": o_llm},
                embeddings={"openai_compat": o_emb},
                ocrs={"vision_ocr": o_ocr},
                decisions={"llm_decision": dec_model},
                active_provider_fn=lambda: "openai_compat",
                secret_manager=mgr,
            )
            ocr_res = await o_router.extract_ocr(png_b64, model="qwen2.5vl")
            assert ocr_res.text == "OCR из картинки"

            # 5. list_models reports all 4 modalities (llm, embedding, ocr, decision) + telemetry
            listing = router.list_models()
            kinds = {m["kind"] for m in listing}
            assert kinds == {"llm", "embedding", "ocr", "decision"}
            await router.aclose()
    finally:
        db.close()
