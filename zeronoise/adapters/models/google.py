"""Google Gemini capability subclasses (GeminiLLMModel, GeminiEmbeddingModel) isolated from OpenAI adapters."""

from __future__ import annotations

import re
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

    # Gemini 3+ and -latest aliases use thinkingConfig.thinkingLevel and reject temperature/topP/topK
    if model.startswith("gemini-3") or model.endswith("-latest"):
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

    _DISALLOWED_FALLBACK_TOKENS = (
        "embedding",
        "embed",
        "tts",
        "audio",
        "image",
        "imagen",
        "veo",
        "live",
        "aqa",
        "robotics",
        "computer-use",
        "bisect",
        "transcribe",
        "lyria",
        "research",
    )
    _STATIC_FALLBACK_MODELS = (
        "gemini-3.5-flash-lite",
        "gemini-flash-lite-latest",
        "gemini-3.5-flash",
        "gemini-3.1-flash-lite",
        "gemini-flash-latest",
    )

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._model_alias_cache: dict[str, str] = {}
        self._listed_models_cache: tuple[float, list[str]] = (0.0, [])

    @staticmethod
    def _extract_recommended_model(error_text: str, *, failed_model: str) -> str | None:
        failed_low = (failed_model or "").strip().lower()
        for match in re.findall(r"models/([a-zA-Z0-9._-]+)", error_text or ""):
            cand = match.strip()
            if cand and cand.lower() != failed_low and cand.lower().startswith("gemini-"):
                return cand
        return None

    @classmethod
    def _rank_fallback_model(cls, name: str) -> tuple[int, float, str] | None:
        low = (name or "").strip().lower()
        if not low.startswith("gemini-"):
            return None
        if any(tok in low for tok in cls._DISALLOWED_FALLBACK_TOKENS):
            return None
        ver_match = re.match(r"gemini-(\d+(?:\.\d+)?)", low)
        ver = float(ver_match.group(1)) if ver_match else 0.0
        if low == "gemini-3.5-flash-lite":
            return (0, -ver, low)
        if low == "gemini-flash-lite-latest":
            return (1, -ver, low)
        if low.startswith("gemini-3") and "flash-lite" in low and "preview" not in low:
            return (2, -ver, low)
        if low == "gemini-3.5-flash":
            return (3, -ver, low)
        if low.startswith("gemini-3") and "flash-lite" in low:
            return (4, -ver, low)
        if low == "gemini-flash-latest":
            return (5, -ver, low)
        if low.startswith("gemini-3") and "flash" in low and "preview" not in low:
            return (6, -ver, low)
        if low.startswith("gemini-3") and "flash" in low:
            return (7, -ver, low)
        if "flash-lite" in low:
            return (8, -ver, low)
        if "flash" in low:
            return (9, -ver, low)
        return (15, -ver, low)

    async def _discover_fallback_candidates(
        self,
        api_key: str,
        *,
        failed_model: str,
        error_text: str = "",
    ) -> list[str]:
        failed_low = failed_model.strip().lower()
        ordered: list[str] = []
        seen: set[str] = {failed_low}

        def _push(cand: str | None) -> None:
            if not cand:
                return
            c = cand.strip()
            low = c.lower()
            if not c or low in seen:
                return
            seen.add(low)
            ordered.append(c)

        # 1. Server-explicit replacement right inside the 404 body (0 extra network calls!)
        rec = self._extract_recommended_model(error_text, failed_model=failed_model)
        _push(rec)

        # 2. Live /v1beta/models discovery (skipped when server already gave explicit model, used if needed)
        names: list[str] = []
        if not ordered:
            now = time.monotonic()
            cached_ts, cached_names = self._listed_models_cache
            if cached_names and (now - cached_ts) < 600.0:
                names = list(cached_names)
            else:
                url = f"{GEMINI_API_BASE}/models?pageSize=100"
                try:
                    resp = await self._get_raw(url, {"x-goog-api-key": api_key}, timeout=6.0)
                    if resp.status_code == 200 and resp.content:
                        payload = resp.json()
                        raw_models = payload.get("models") if isinstance(payload, dict) else []
                        for m in raw_models or []:
                            if not isinstance(m, dict) or not m.get("name"):
                                continue
                            methods = m.get("supportedGenerationMethods")
                            if isinstance(methods, list) and "generateContent" not in methods:
                                continue
                            nm = str(m["name"]).removeprefix("models/").strip()
                            if nm:
                                names.append(nm)
                        if names:
                            self._listed_models_cache = (now, list(names))
                except Exception:
                    names = []

            ranked: list[tuple[int, float, str, str]] = []
            for nm in names:
                if nm.lower() in seen:
                    continue
                r = self._rank_fallback_model(nm)
                if r is not None:
                    ranked.append((r[0], r[1], r[2], nm))
            ranked.sort(key=lambda item: (item[0], item[1], item[2]))
            for _, _, _, nm in ranked[:3]:
                _push(nm)

        # 3. Built-in modern static fallback chain (survives /models timeouts cleanly)
        for static_m in self._STATIC_FALLBACK_MODELS:
            _push(static_m)
        return ordered[:4]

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

        requested_model = (req.model or "gemini-3.5-flash-lite").strip()
        model = self._model_alias_cache.get(requested_model, requested_model)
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

        def _make_body(target_model: str) -> dict[str, Any]:
            b: dict[str, Any] = {
                "contents": contents,
                "generationConfig": _build_google_gen_config(req, target_model),
            }
            if req.system_instruction:
                b["systemInstruction"] = {"parts": [{"text": req.system_instruction}]}
            return b

        url = f"{GEMINI_API_BASE}/models/{model}:generateContent"
        t0 = time.perf_counter()
        try:
            data = await self._post_json(url, _google_headers(api_key), _make_body(model))
        except ProviderError as exc:
            recovered = False
            last_err: Exception = exc
            if exc.status_code == 404:
                candidates = await self._discover_fallback_candidates(
                    api_key,
                    failed_model=model,
                    error_text=str(exc),
                )
                for candidate in candidates:
                    retry_url = f"{GEMINI_API_BASE}/models/{candidate}:generateContent"
                    try:
                        data = await self._post_json(retry_url, _google_headers(api_key), _make_body(candidate))
                        self._model_alias_cache[requested_model] = candidate
                        self._model_alias_cache[model] = candidate
                        model = candidate
                        recovered = True
                        break
                    except ProviderError as retry_exc:
                        last_err = retry_exc
                        if retry_exc.status_code == 404:
                            continue
                        self.telemetry.record_error(f"Generate error: {retry_exc}")
                        raise
                    except Exception as retry_exc:
                        self.telemetry.record_error(f"Generate error: {retry_exc}")
                        raise
            if not recovered:
                self.telemetry.record_error(f"Generate error: {last_err}")
                raise last_err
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
