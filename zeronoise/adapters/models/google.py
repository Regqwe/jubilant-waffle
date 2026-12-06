"""Google Gemini capability subclasses (GeminiLLMModel, GeminiEmbeddingModel) isolated from OpenAI adapters."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

import httpx

from zeronoise.adapters.dpapi_secrets import mask_secret, sanitize_secret
from zeronoise.adapters.models.base import (
    BaseEmbeddingModel,
    BaseLLMModel,
    ProviderError,
    detect_image_mime,
)
from zeronoise.core.domain.audit import estimate_tokens_conservative
from zeronoise.core.domain.scoring import l2_normalize
from zeronoise.core.ports import EmbeddingResponse, LLMRequest, LLMResponse

if TYPE_CHECKING:
    from zeronoise.config import EngineProfile


GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"


def _google_headers(api_key: str) -> dict[str, str]:
    return {
        "Content-Type": "application/json",
        "x-goog-api-key": api_key,
    }


def _build_google_gen_config(req: LLMRequest, model: str) -> dict[str, Any]:
    cfg: dict[str, Any] = {}
    if req.json_mode:
        cfg["responseMimeType"] = "application/json"
        if req.response_schema:
            cfg["responseSchema"] = req.response_schema

    # Gemini 3+ uses thinkingConfig.thinkingLevel and rejects temperature/topP/topK
    if model.startswith("gemini-3"):
        lvl = (req.thinking_level or "MINIMAL").strip().upper()
        cfg["thinkingConfig"] = {"thinkingLevel": lvl}
    else:
        cfg["temperature"] = float(req.temperature)
        if model.startswith("gemini-2.5") and req.thinking_budget is not None:
            cfg["thinkingConfig"] = {"thinkingBudget": int(req.thinking_budget)}
    return cfg


class GeminiLLMModel(BaseLLMModel):
    """Google Gemini REST v1beta generateContent model (text + multimodal PNG/JPEG + structured JSON)."""

    provider_id = "google"
    requires_api_key = True

    async def verify_key(self, api_key: str, *, profile: EngineProfile) -> dict[str, Any]:
        raw = (api_key or "").strip()
        cleaned = sanitize_secret(raw)
        had_extra_quotes = bool(raw and cleaned != raw)
        masked = mask_secret(cleaned)
        if not cleaned:
            return {
                "valid": False,
                "provider": self.provider_id,
                "status_code": 0,
                "latency_ms": 0.0,
                "key_masked": "",
                "had_extra_quotes": had_extra_quotes,
                "error": "API-ключ Google не задан",
            }

        url = f"{GEMINI_API_BASE}/models?pageSize=50"
        t0 = time.perf_counter()
        try:
            resp = await self._get_raw(url, {"x-goog-api-key": cleaned}, timeout=6.0)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            if resp.status_code == 200:
                payload = resp.json() if resp.content else {}
                raw_models = payload.get("models") if isinstance(payload, dict) else []
                names = [
                    str(m.get("name") or "").removeprefix("models/")
                    for m in (raw_models or [])
                    if isinstance(m, dict) and m.get("name")
                ]
                name_set = set(names)
                configured = {
                    "text_model": {"name": profile.text_model, "listed": profile.text_model in name_set},
                    "vision_model": {"name": profile.vision_model, "listed": profile.vision_model in name_set},
                    "embed_model": {"name": profile.embed_model, "listed": profile.embed_model in name_set},
                }
                return {
                    "valid": True,
                    "provider": self.provider_id,
                    "status_code": 200,
                    "latency_ms": latency_ms,
                    "key_masked": masked,
                    "had_extra_quotes": had_extra_quotes,
                    "models_count": len(names),
                    "sample_models": names[:8],
                    "configured_models": configured,
                }
            err_msg = f"HTTP {resp.status_code}"
            try:
                err_json = resp.json()
                detail = ((err_json.get("error") or {}) if isinstance(err_json, dict) else {}).get("message")
                if detail:
                    err_msg = str(detail).replace(cleaned, masked or "***")
            except Exception:
                pass
            return {
                "valid": False,
                "provider": self.provider_id,
                "status_code": int(resp.status_code),
                "latency_ms": latency_ms,
                "key_masked": masked,
                "had_extra_quotes": had_extra_quotes,
                "error": err_msg[:280],
            }
        except httpx.HTTPError as exc:
            return {
                "valid": False,
                "provider": self.provider_id,
                "status_code": 0,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "key_masked": masked,
                "had_extra_quotes": had_extra_quotes,
                "error": f"Сетевая ошибка: {type(exc).__name__}",
            }

    async def generate(self, req: LLMRequest) -> LLMResponse:
        api_key = self._api_key()
        if not api_key:
            raise ProviderError("Google API key is not configured", transient=False)

        model = (req.model or "gemini-2.5-flash-lite").strip()
        vision_crops = sum(len(m.images) for m in req.messages)
        allowed, reason = self._check_budget(model, vision_crops=vision_crops)
        if not allowed:
            self.telemetry.record_error(f"Budget guard blocked LLM ({reason})")
            raise ProviderError(f"Budget guard active ({reason})", transient=False)

        contents: list[dict[str, Any]] = []
        for msg in req.messages:
            parts: list[dict[str, Any]] = []
            if msg.text:
                parts.append({"text": msg.text})
            for mime, img_b64 in msg.images:
                clean_b64 = img_b64.split(",", 1)[1] if img_b64.lower().startswith("data:image/") and "," in img_b64 else img_b64
                actual_mime = mime or detect_image_mime(clean_b64)
                parts.append({"inlineData": {"mimeType": actual_mime, "data": clean_b64}})
            if parts:
                contents.append({"role": "model" if msg.role == "assistant" else "user", "parts": parts})

        body: dict[str, Any] = {
            "contents": contents,
            "generationConfig": _build_google_gen_config(req, model),
        }
        if req.system_instruction:
            body["systemInstruction"] = {"parts": [{"text": req.system_instruction}]}

        url = f"{GEMINI_API_BASE}/models/{model}:generateContent"
        t0 = time.perf_counter()
        try:
            data = await self._post_json(url, _google_headers(api_key), body)
        except Exception as exc:
            self.telemetry.record_error(f"Generate error: {exc}")
            raise

        latency_ms = (time.perf_counter() - t0) * 1000.0
        usage = data.get("usageMetadata") or {}
        in_tok = int(usage.get("promptTokenCount") or 0)
        out_tok = int(usage.get("candidatesTokenCount") or 0)
        think_tok = int(usage.get("thoughtsTokenCount") or 0)
        cached_tok = int(usage.get("cachedContentTokenCount") or 0)

        self.telemetry.record_call(
            latency_ms=latency_ms,
            prompt_tokens=in_tok,
            output_tokens=out_tok,
            thinking_tokens=think_tok,
            cached_tokens=cached_tok,
        )
        self._record_budget(
            model,
            input_tokens=in_tok,
            output_tokens=out_tok,
            thinking_tokens=think_tok,
            vision_crops=vision_crops,
        )

        parts = (((data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
        text_chunks = [str(p["text"]) for p in parts if isinstance(p, dict) and p.get("text")]
        return LLMResponse(
            text="\n".join(text_chunks).strip(),
            model=model,
            provider=self.provider_id,
            input_tokens=in_tok,
            output_tokens=out_tok,
            thinking_tokens=think_tok,
            cached_tokens=cached_tok,
            latency_ms=round(latency_ms, 1),
        )


class GeminiEmbeddingModel(BaseEmbeddingModel):
    """Google Gemini REST v1beta batchEmbedContents model with L2 normalization and BudgetGuard."""

    provider_id = "google"
    requires_api_key = True

    async def embed_batch(
        self,
        texts: list[str],
        *,
        model: str,
        dim: int,
        task_type: str = "CLASSIFICATION",
    ) -> EmbeddingResponse | None:
        api_key = self._api_key()
        if not api_key or not texts:
            return None

        clean_model = (model or "gemini-embedding-001").strip()
        allowed, reason = self._check_budget(clean_model)
        if not allowed:
            self.telemetry.record_error(f"Budget guard blocked embed ({reason})")
            return None

        url = f"{GEMINI_API_BASE}/models/{clean_model}:batchEmbedContents"
        all_vectors: list[list[float]] = []
        total_tokens = 0
        total_latency = 0.0

        for start in range(0, len(texts), 100):
            chunk = texts[start : start + 100]
            body = {
                "requests": [
                    {
                        "model": f"models/{clean_model}",
                        "content": {"parts": [{"text": (t or "")[:2000]}]},
                        "taskType": task_type,
                        "outputDimensionality": dim,
                    }
                    for t in chunk
                ]
            }
            t0 = time.perf_counter()
            try:
                data = await self._post_json(url, _google_headers(api_key), body)
                lat = (time.perf_counter() - t0) * 1000.0
                est_tokens = sum(estimate_tokens_conservative((t or "")[:2000]) for t in chunk)
                total_latency += lat
                total_tokens += est_tokens
                self.telemetry.record_call(latency_ms=lat, prompt_tokens=est_tokens)
                self._record_budget(clean_model, input_tokens=est_tokens)
                embeddings = data.get("embeddings")
                if not isinstance(embeddings, list) or len(embeddings) != len(chunk):
                    self.telemetry.record_error(f"Unexpected embeddings count from {clean_model}")
                    return None
                for emb in embeddings:
                    vals = emb.get("values") if isinstance(emb, dict) else None
                    if not isinstance(vals, list) or len(vals) != dim:
                        self.telemetry.record_error(f"Unexpected embedding dim (expected {dim})")
                        return None
                    all_vectors.append(l2_normalize([float(x) for x in vals]))
            except Exception as exc:
                self.telemetry.record_error(f"Embed error: {exc}")
                return None

        return EmbeddingResponse(
            vectors=all_vectors,
            dim=dim,
            model=clean_model,
            provider=self.provider_id,
            input_tokens=total_tokens,
            latency_ms=round(total_latency, 1),
        )
