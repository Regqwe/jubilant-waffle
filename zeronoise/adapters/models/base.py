"""Unified BaseModel hierarchy for LLM, Embedding, and OCR capabilities with keep-alive HTTP & BudgetGuard."""

from __future__ import annotations

from abc import ABC, abstractmethod
import asyncio
import base64
from dataclasses import dataclass
import random
from typing import TYPE_CHECKING, Any, Awaitable, Callable, TypeVar

import httpx

from zeronoise.core.ports import (
    BudgetGuardPort,
    DecisionRequest,
    DecisionResponse,
    EmbeddingResponse,
    LLMRequest,
    LLMResponse,
    ModelKind,
    OCRResponse,
    SecretManagerPort,
)

if TYPE_CHECKING:
    from zeronoise.config import EngineProfile

_T = TypeVar("_T")


class ProviderError(Exception):
    """Typed error raised by any model adapter."""

    def __init__(self, message: str, *, status_code: int | None = None, transient: bool | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        if transient is not None:
            self.transient = transient
        else:
            self.transient = status_code in {408, 429, 500, 502, 503, 504}


def detect_image_mime(image_b64: str, fallback: str = "image/png") -> str:
    """Detects true image MIME type from base64 payload magic bytes (fixes PNG-sent-as-JPEG)."""
    raw = (image_b64 or "").strip()
    if not raw:
        return fallback
    if raw.lower().startswith("data:image/"):
        header = raw.split(",", 1)[0]
        semi = header.split(";", 1)[0]
        mime = semi.removeprefix("data:").strip().lower()
        if mime:
            return mime
    try:
        head = base64.b64decode(raw[:32] + "===")
    except Exception:
        return fallback
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith(b"RIFF") and b"WEBP" in head[:16]:
        return "image/webp"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    return fallback


async def retrying(
    fn: Callable[[], Awaitable[_T]],
    *,
    attempts: int = 3,
    base_delay: float = 0.25,
    max_delay: float = 2.0,
) -> _T:
    last_exc: Exception | None = None
    for idx in range(attempts):
        try:
            return await fn()
        except ProviderError as exc:
            last_exc = exc
            if not exc.transient or idx == attempts - 1:
                raise
        except httpx.HTTPError as exc:
            last_exc = exc
            if idx == attempts - 1:
                raise ProviderError(f"HTTP error: {type(exc).__name__}: {exc}", transient=True) from exc
        delay = min(max_delay, base_delay * (2**idx)) + random.uniform(0.0, 0.12)
        await asyncio.sleep(delay)
    assert last_exc is not None
    raise last_exc


@dataclass
class ModelTelemetry:
    provider: str
    kind: ModelKind
    calls: int = 0
    errors: int = 0
    last_error: str = ""
    total_latency_ms: float = 0.0
    prompt_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    cached_tokens: int = 0

    def record_call(
        self,
        *,
        latency_ms: float,
        prompt_tokens: int = 0,
        output_tokens: int = 0,
        thinking_tokens: int = 0,
        cached_tokens: int = 0,
    ) -> None:
        self.calls += 1
        self.total_latency_ms += max(0.0, float(latency_ms))
        self.prompt_tokens += max(0, int(prompt_tokens))
        self.output_tokens += max(0, int(output_tokens))
        self.thinking_tokens += max(0, int(thinking_tokens))
        self.cached_tokens += max(0, int(cached_tokens))

    def record_error(self, message: str) -> None:
        self.errors += 1
        self.last_error = str(message)[:240]

    def to_dict(self) -> dict[str, Any]:
        avg = (self.total_latency_ms / self.calls) if self.calls else 0.0
        return {
            "provider": self.provider,
            "kind": self.kind,
            "calls": self.calls,
            "errors": self.errors,
            "last_error": self.last_error,
            "avg_latency_ms": round(avg, 1),
            "prompt_tokens": self.prompt_tokens,
            "output_tokens": self.output_tokens,
            "thinking_tokens": self.thinking_tokens,
            "cached_tokens": self.cached_tokens,
        }


class BaseModel(ABC):
    """Single base class for every model capability: keep-alive HTTP, retries, semaphore, BudgetGuard, telemetry."""

    provider_id: str = "base"
    model_kind: ModelKind = "llm"
    requires_api_key: bool = True

    def __init__(
        self,
        *,
        secret_manager: SecretManagerPort,
        budget_guard: BudgetGuardPort | None = None,
        client: httpx.AsyncClient | None = None,
        timeout: httpx.Timeout | None = None,
        max_concurrency: int = 4,
    ) -> None:
        self.secret_manager = secret_manager
        self.budget_guard = budget_guard
        self._external_client = client
        self._owned_client: httpx.AsyncClient | None = None
        self._client_loop: asyncio.AbstractEventLoop | None = None
        self._timeout = timeout or httpx.Timeout(18.0, connect=5.0)
        self._max_concurrency = max(1, int(max_concurrency))
        self._slots: asyncio.Semaphore | None = None
        self._slots_loop: asyncio.AbstractEventLoop | None = None
        self.telemetry = ModelTelemetry(provider=self.provider_id, kind=self.model_kind)

    def _api_key(self) -> str:
        return self.secret_manager.get_engine_key(self.provider_id)

    def is_configured(self) -> bool:
        if not self.requires_api_key:
            return True
        return bool(self._api_key())

    def telemetry_snapshot(self) -> dict[str, Any]:
        return self.telemetry.to_dict()

    def _get_semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._slots is None or self._slots_loop is not loop:
            self._slots = asyncio.Semaphore(self._max_concurrency)
            self._slots_loop = loop
        return self._slots

    def _get_http_client(self) -> httpx.AsyncClient:
        if self._external_client is not None:
            return self._external_client
        loop = asyncio.get_running_loop()
        if self._owned_client is None or self._owned_client.is_closed or self._client_loop is not loop:
            self._owned_client = httpx.AsyncClient(
                trust_env=False,
                timeout=self._timeout,
                limits=httpx.Limits(max_keepalive_connections=10, max_connections=20),
            )
            self._client_loop = loop
        return self._owned_client

    async def aclose(self) -> None:
        client = self._owned_client
        self._owned_client = None
        self._client_loop = None
        if client is not None and not client.is_closed:
            try:
                await client.aclose()
            except Exception:
                pass

    def _check_budget(self, model: str, *, vision_crops: int = 0) -> tuple[bool, str]:
        if self.budget_guard is None:
            return True, "ok"
        return self.budget_guard.can_spend(self.provider_id, model, vision_crops=vision_crops)

    def _record_budget(
        self,
        model: str,
        *,
        input_tokens: int = 0,
        output_tokens: int = 0,
        thinking_tokens: int = 0,
        vision_crops: int = 0,
    ) -> None:
        if self.budget_guard is not None:
            self.budget_guard.record_usage(
                provider=self.provider_id,
                model=model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                thinking_tokens=thinking_tokens,
                vision_crops=vision_crops,
            )

    async def _post_json(self, url: str, headers: dict[str, str], body: dict[str, Any]) -> dict[str, Any]:
        async def _once() -> dict[str, Any]:
            sem = self._get_semaphore()
            client = self._get_http_client()
            async with sem:
                try:
                    resp = await client.post(url, headers=headers, json=body, timeout=self._timeout)
                except httpx.HTTPError as exc:
                    raise ProviderError(f"{type(exc).__name__}: {exc}", transient=True) from exc

                if resp.status_code >= 400:
                    raise ProviderError(
                        f"HTTP {resp.status_code}: {resp.text[:360]}",
                        status_code=resp.status_code,
                    )
                try:
                    return resp.json()
                except ValueError as exc:
                    raise ProviderError(f"Invalid JSON response: {exc}", transient=False) from exc

        return await retrying(_once)

    async def _get_raw(self, url: str, headers: dict[str, str], *, timeout: float = 6.0) -> httpx.Response:
        client = self._get_http_client()
        return await client.get(url, headers=headers, timeout=timeout)


class BaseLLMModel(BaseModel, ABC):
    """Capability subclass for generative/multimodal LLM inference."""

    model_kind: ModelKind = "llm"

    @abstractmethod
    async def generate(self, req: LLMRequest) -> LLMResponse: ...

    async def verify_key(self, api_key: str, *, profile: EngineProfile) -> dict[str, Any]:
        _ = api_key, profile
        return {
            "valid": self.is_configured(),
            "provider": self.provider_id,
            "status_code": 200 if self.is_configured() else 0,
            "latency_ms": 0.0,
            "key_masked": self.secret_manager.masked_engine_key(self.provider_id),
            "had_extra_quotes": False,
        }


class BaseEmbeddingModel(BaseModel, ABC):
    """Capability subclass for dense vector embeddings."""

    model_kind: ModelKind = "embedding"
    is_local: bool = False
    default_dim: int = 0

    @abstractmethod
    async def embed_batch(
        self,
        texts: list[str],
        *,
        model: str,
        dim: int,
        task_type: str = "CLASSIFICATION",
    ) -> EmbeddingResponse | None: ...


class BaseOCRModel(BaseModel, ABC):
    """Capability subclass for extracting text (+ optional blocks) from images."""

    model_kind: ModelKind = "ocr"
    is_local: bool = False

    @abstractmethod
    async def extract_text(
        self,
        image_b64: str,
        *,
        mime_type: str = "",
        model: str = "",
        prompt_hint: str = "",
    ) -> OCRResponse: ...


class BaseDecisionModel(BaseModel, ABC):
    """Capability subclass for structured noise/signal classification (LLM, local classifier, or dedicated endpoint)."""

    model_kind: ModelKind = "decision"

    @abstractmethod
    async def classify(self, req: DecisionRequest) -> DecisionResponse: ...
