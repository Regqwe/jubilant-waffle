"""OpenAI-compatible capability subclasses (OpenAICompatLLMModel, OpenAICompatEmbeddingModel) isolated from Google."""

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
from zeronoise.core.ports import (
    BudgetGuardPort,
    EmbeddingResponse,
    LLMRequest,
    LLMResponse,
    SecretManagerPort,
)

if TYPE_CHECKING:
    from zeronoise.config import EngineProfile


def _is_loopback_base_url(url: str) -> bool:
    clean = (url or "").strip().lower()
    return clean.startswith("http://127.0.0.1") or clean.startswith("http://localhost")


class _OpenAICompatMixin:
    base_url: str
    requires_api_key: bool

    def _init_base_url(self, base_url: str) -> None:
        self.base_url = (base_url or "").strip().rstrip("/")
        self.requires_api_key = not _is_loopback_base_url(self.base_url)

    def set_base_url(self, base_url: str) -> None:
        self._init_base_url(base_url)

    def _oai_headers(self, api_key: str) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        return headers


class OpenAICompatLLMModel(_OpenAICompatMixin, BaseLLMModel):
    """OpenAI-compatible /chat/completions model (cloud OpenAI, OpenRouter, Ollama, Foundry Local)."""

    provider_id = "openai_compat"
    requires_api_key = True

    def __init__(
        self,
        *,
        base_url: str,
        secret_manager: SecretManagerPort,
        budget_guard: BudgetGuardPort | None = None,
        client: httpx.AsyncClient | None = None,
        timeout: httpx.Timeout | None = None,
        max_concurrency: int = 4,
    ) -> None:
        self._init_base_url(base_url)
        super().__init__(
            secret_manager=secret_manager,
            budget_guard=budget_guard,
            client=client,
            timeout=timeout,
            max_concurrency=max_concurrency,
        )

    async def verify_key(self, api_key: str, *, profile: EngineProfile) -> dict[str, Any]:
        raw = (api_key or "").strip()
        cleaned = sanitize_secret(raw)
        had_extra_quotes = bool(raw and cleaned != raw)
        masked = mask_secret(cleaned)
        if self.requires_api_key and not cleaned:
            return {
                "valid": False,
                "provider": self.provider_id,
                "status_code": 0,
                "latency_ms": 0.0,
                "key_masked": "",
                "had_extra_quotes": had_extra_quotes,
                "error": "API-ключ OpenAI-compatible не задан",
            }

        url = f"{self.base_url}/models"
        t0 = time.perf_counter()
        try:
            resp = await self._get_raw(url, self._oai_headers(cleaned), timeout=6.0)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            if resp.status_code == 200:
                payload = resp.json() if resp.content else {}
                raw_models = payload.get("data") if isinstance(payload, dict) else []
                names = [str(m.get("id") or "") for m in (raw_models or []) if isinstance(m, dict) and m.get("id")]
                return {
                    "valid": True,
                    "provider": self.provider_id,
                    "status_code": 200,
                    "latency_ms": latency_ms,
                    "key_masked": masked or ("локальный" if not self.requires_api_key else ""),
                    "had_extra_quotes": had_extra_quotes,
                    "models_count": len(names),
                    "sample_models": names[:8],
                    "configured_models": {
                        "text_model": {"name": profile.text_model, "listed": profile.text_model in set(names)},
                    },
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
        if self.requires_api_key and not api_key:
            raise ProviderError("OpenAI-compatible API key is not configured", transient=False)

        model = (req.model or "gpt-4o-mini").strip()
        vision_crops = sum(len(m.images) for m in req.messages)
        # Skip USD budget block for local loopback runtimes (Ollama/Foundry cost $0), still guard cloud OpenAI
        if self.requires_api_key:
            allowed, reason = self._check_budget(model, vision_crops=vision_crops)
            if not allowed:
                self.telemetry.record_error(f"Budget guard blocked LLM ({reason})")
                raise ProviderError(f"Budget guard active ({reason})", transient=False)

        oai_messages: list[dict[str, Any]] = []
        if req.system_instruction:
            oai_messages.append({"role": "system", "content": req.system_instruction})

        for msg in req.messages:
            if msg.images:
                content_arr: list[dict[str, Any]] = []
                if msg.text:
                    content_arr.append({"type": "text", "text": msg.text})
                for mime, img_b64 in msg.images:
                    clean_b64 = img_b64.split(",", 1)[1] if img_b64.lower().startswith("data:image/") and "," in img_b64 else img_b64
                    actual_mime = mime or detect_image_mime(clean_b64)
                    content_arr.append(
                        {"type": "image_url", "image_url": {"url": f"data:{actual_mime};base64,{clean_b64}"}}
                    )
                oai_messages.append({"role": msg.role, "content": content_arr})
            else:
                oai_messages.append({"role": msg.role, "content": msg.text})

        body: dict[str, Any] = {
            "model": model,
            "temperature": float(req.temperature),
            "messages": oai_messages,
        }
        if req.json_mode:
            body["response_format"] = {"type": "json_object"}

        url = f"{self.base_url}/chat/completions"
        t0 = time.perf_counter()
        try:
            data = await self._post_json(url, self._oai_headers(api_key), body)
        except Exception as exc:
            self.telemetry.record_error(f"Generate error: {exc}")
            raise

        latency_ms = (time.perf_counter() - t0) * 1000.0
        usage = data.get("usage") or {}
        in_tok = int(usage.get("prompt_tokens") or 0)
        out_tok = int(usage.get("completion_tokens") or 0)
        cached_tok = int((usage.get("prompt_tokens_details") or {}).get("cached_tokens") or 0)

        self.telemetry.record_call(
            latency_ms=latency_ms,
            prompt_tokens=in_tok,
            output_tokens=out_tok,
            cached_tokens=cached_tok,
        )
        if self.requires_api_key:
            self._record_budget(
                model,
                input_tokens=in_tok,
                output_tokens=out_tok,
                vision_crops=vision_crops,
            )

        msg_obj = (data.get("choices") or [{}])[0].get("message") or {}
        return LLMResponse(
            text=str(msg_obj.get("content") or "").strip(),
            model=model,
            provider=self.provider_id,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cached_tokens=cached_tok,
            latency_ms=round(latency_ms, 1),
        )


class OpenAICompatEmbeddingModel(_OpenAICompatMixin, BaseEmbeddingModel):
    """OpenAI-compatible /embeddings model with L2 normalization and BudgetGuard."""

    provider_id = "openai_compat"
    requires_api_key = True

    def __init__(
        self,
        *,
        base_url: str,
        secret_manager: SecretManagerPort,
        budget_guard: BudgetGuardPort | None = None,
        client: httpx.AsyncClient | None = None,
        timeout: httpx.Timeout | None = None,
        max_concurrency: int = 4,
    ) -> None:
        self._init_base_url(base_url)
        super().__init__(
            secret_manager=secret_manager,
            budget_guard=budget_guard,
            client=client,
            timeout=timeout,
            max_concurrency=max_concurrency,
        )

    async def embed_batch(
        self,
        texts: list[str],
        *,
        model: str,
        dim: int,
        task_type: str = "CLASSIFICATION",
    ) -> EmbeddingResponse | None:
        _ = task_type
        if not self.is_configured() or not texts:
            return None

        clean_model = (model or "text-embedding-3-small").strip()
        if self.requires_api_key:
            allowed, reason = self._check_budget(clean_model)
            if not allowed:
                self.telemetry.record_error(f"Budget guard blocked embed ({reason})")
                return None

        url = f"{self.base_url}/embeddings"
        body = {
            "model": clean_model,
            "input": [(t or "")[:2000] for t in texts],
            "dimensions": dim,
        }
        t0 = time.perf_counter()
        try:
            data = await self._post_json(url, self._oai_headers(self._api_key()), body)
            lat = (time.perf_counter() - t0) * 1000.0
            usage = data.get("usage") or {}
            in_tok = int(usage.get("prompt_tokens") or 0) or sum(
                estimate_tokens_conservative((t or "")[:2000]) for t in texts
            )
            self.telemetry.record_call(latency_ms=lat, prompt_tokens=in_tok)
            if self.requires_api_key:
                self._record_budget(clean_model, input_tokens=in_tok)

            rows = sorted(data.get("data", []), key=lambda x: int(x.get("index", 0)))
            if len(rows) != len(texts):
                self.telemetry.record_error(f"Unexpected embeddings count from {clean_model}")
                return None
            out: list[list[float]] = []
            for row in rows:
                vec = [float(x) for x in row["embedding"]]
                if len(vec) != dim:
                    self.telemetry.record_error(f"Unexpected embedding dim {len(vec)} (expected {dim})")
                    return None
                out.append(l2_normalize(vec))
            return EmbeddingResponse(
                vectors=out,
                dim=dim,
                model=clean_model,
                provider=self.provider_id,
                input_tokens=in_tok,
                latency_ms=round(lat, 1),
            )
        except Exception as exc:
            self.telemetry.record_error(f"Embed error: {exc}")
            return None
