"""Shared HTTP AI engine base class, transient retry helper, and telemetry."""

from __future__ import annotations

from abc import ABC, abstractmethod
import asyncio
import json
import math
import random
import re
import threading
import time
from typing import TYPE_CHECKING, Any, Awaitable, Callable, TypeVar

import httpx

from zeronoise.core.domain.models import Observation
from zeronoise.core.ports import AiEngine, AiJudgment, SecretManagerPort

if TYPE_CHECKING:
    from zeronoise.config import EngineProfile, PolicyConfig


T = TypeVar("T")
RETRY_DELAYS = (0.35, 0.9)


class ProviderError(Exception):
    """Error raised when an external/local AI engine fails or rejects a request."""

    def __init__(self, message: str, *, status_code: int | None = None, transient: bool | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        if transient is not None:
            self.transient = transient
        elif status_code is None:
            self.transient = True
        else:
            self.transient = status_code == 429 or status_code >= 500


async def retrying(call: Callable[[], Awaitable[T]], *, delays: tuple[float, ...] = RETRY_DELAYS) -> T:
    """Retries transient ProviderErrors with jittered backoff."""
    for delay in (*delays, None):
        try:
            return await call()
        except ProviderError as exc:
            if delay is None or not exc.transient:
                raise
            await asyncio.sleep(delay * (0.5 + random.random()))
    raise RuntimeError("unreachable")  # pragma: no cover


class EngineTelemetry:
    """Thread-safe diagnostics and token accounting per engine."""

    def __init__(self, provider_id: str) -> None:
        self.provider_id = provider_id
        self._lock = threading.RLock()
        self.generate_calls: int = 0
        self.embed_calls: int = 0
        self.errors_total: int = 0
        self.last_error: str = ""
        self.last_error_ts: float = 0.0
        self.last_latency_ms: float = 0.0
        self.prompt_tokens_total: int = 0
        self.cached_tokens_total: int = 0

    def record_generate(self, *, latency_ms: float, prompt_tokens: int = 0, cached_tokens: int = 0) -> None:
        with self._lock:
            self.generate_calls += 1
            self.last_latency_ms = round(latency_ms, 1)
            self.prompt_tokens_total += max(0, prompt_tokens)
            self.cached_tokens_total += max(0, cached_tokens)

    def record_embed(self, *, latency_ms: float) -> None:
        with self._lock:
            self.embed_calls += 1
            self.last_latency_ms = round(latency_ms, 1)

    def record_error(self, message: str) -> None:
        with self._lock:
            self.errors_total += 1
            self.last_error = (message or "Unknown engine error")[:300]
            self.last_error_ts = time.time()

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "provider": self.provider_id,
                "generate_calls": self.generate_calls,
                "embed_calls": self.embed_calls,
                "errors_total": self.errors_total,
                "last_error": self.last_error,
                "last_error_ts": self.last_error_ts,
                "last_latency_ms": self.last_latency_ms,
                "prompt_tokens_total": self.prompt_tokens_total,
                "cached_tokens_total": self.cached_tokens_total,
            }


def strip_json_fences(raw: str) -> str:
    txt = (raw or "").strip()
    if txt.startswith("```"):
        txt = re.sub(r"^```[a-zA-Z]*\s*", "", txt)
        txt = re.sub(r"\s*```$", "", txt)
    return txt.strip()


def parse_results_payload(raw_text: str) -> list[dict[str, Any]]:
    cleaned = strip_json_fences(raw_text)
    data = json.loads(cleaned)
    if isinstance(data, dict):
        if isinstance(data.get("results"), list):
            return data["results"]
        if isinstance(data.get("items"), list):
            return data["items"]
        return [data]
    if isinstance(data, list):
        return data
    return []


def clamp01(value: Any, default: float) -> float:
    if isinstance(value, (int, float)) and not math.isnan(float(value)):
        return max(0.0, min(1.0, float(value)))
    return default


def build_system_instruction(policy: PolicyConfig) -> str:
    return (
        "Ты — движок фильтрации информационного шума ZeroNoise на компьютере пользователя.\n"
        f"Режим работы: {policy.mode}.\n"
        f"Запрещённые категории (BLOCK): {', '.join(policy.blocked_categories)}.\n"
        f"Полезные темы (ALLOW): {', '.join(policy.allowed_topics)}.\n"
        f"Инструкция пользователя: {policy.custom_prompt}\n"
        "Правила ответа:\n"
        "- Верни JSON строго с массивом results: [{id, verdict (ALLOW|BLOCK), noise_score (0..1), confidence (0..1), category, reason}].\n"
        "- Для каждого входного элемента сохрани точный id.\n"
        "- В режиме focus блокируй отвлекающий шум, кликбейт, рекламу и новости; в режиме balanced при сомнениях выбирай ALLOW."
    )


def rows_to_judgments(rows: list[dict[str, Any]], *, provider_id: str) -> dict[str, AiJudgment]:
    out: dict[str, AiJudgment] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        item_id = str(row.get("id", "")).strip()
        if not item_id:
            continue
        verdict = "BLOCK" if str(row.get("verdict", "")).upper() == "BLOCK" else "ALLOW"
        noise_score = clamp01(row.get("noise_score"), 0.88 if verdict == "BLOCK" else 0.12)
        confidence = clamp01(row.get("confidence"), 0.85)
        out[item_id] = AiJudgment(
            id=item_id,
            verdict=verdict,
            noise_score=noise_score,
            confidence=confidence,
            category=str(row.get("category") or (f"шум ({provider_id})" if verdict == "BLOCK" else f"полезное ({provider_id})")),
            reason=str(row.get("reason") or f"Классификация {provider_id}"),
        )
    return out


class BaseHttpEngine(ABC):
    """Abstract base class for HTTP AI engines with trust_env=False, semaphore, and retry."""

    provider_id: str = "base"
    requires_api_key: bool = True

    def __init__(
        self,
        *,
        secret_manager: SecretManagerPort,
        client: httpx.AsyncClient | None = None,
        timeout: httpx.Timeout | None = None,
        max_concurrency: int = 4,
    ) -> None:
        self.secret_manager = secret_manager
        self._external_client = client
        self._timeout = timeout or httpx.Timeout(12.0, connect=5.0)
        self._slots = asyncio.Semaphore(max(1, max_concurrency))
        self.telemetry = EngineTelemetry(self.provider_id)

    def _api_key(self) -> str:
        return self.secret_manager.get_engine_key(self.provider_id)

    def is_configured(self) -> bool:
        if not self.requires_api_key:
            return True
        return bool(self._api_key())

    def telemetry_snapshot(self) -> dict[str, Any]:
        return self.telemetry.to_dict()

    async def _post_json(self, url: str, headers: dict[str, str], body: dict[str, Any]) -> dict[str, Any]:
        async def _once() -> dict[str, Any]:
            async with self._slots:
                try:
                    if self._external_client is not None:
                        resp = await self._external_client.post(url, headers=headers, json=body, timeout=self._timeout)
                    else:
                        async with httpx.AsyncClient(trust_env=False, timeout=self._timeout) as client:
                            resp = await client.post(url, headers=headers, json=body)
                except httpx.HTTPError as exc:
                    raise ProviderError(f"{type(exc).__name__}: {exc}", transient=True) from exc

                if resp.status_code >= 400:
                    raise ProviderError(
                        f"HTTP {resp.status_code}: {resp.text[:160]}",
                        status_code=resp.status_code,
                    )
                try:
                    return resp.json()
                except ValueError as exc:
                    raise ProviderError(f"Invalid JSON response: {exc}", transient=False) from exc

        return await retrying(_once)

    async def _get_raw(self, url: str, headers: dict[str, str], *, timeout: float = 6.0) -> httpx.Response:
        if self._external_client is not None:
            return await self._external_client.get(url, headers=headers, timeout=timeout)
        async with httpx.AsyncClient(trust_env=False, timeout=timeout) as client:
            return await client.get(url, headers=headers)

    @abstractmethod
    async def embed_batch(
        self,
        texts: list[str],
        *,
        model: str,
        dim: int,
        task_type: str = "CLASSIFICATION",
    ) -> list[list[float]] | None: ...

    @abstractmethod
    async def classify_batch(
        self,
        items: list[Observation],
        *,
        policy: PolicyConfig,
        profile: EngineProfile,
        recent_examples: list[dict[str, Any]],
    ) -> dict[str, AiJudgment]: ...


class EngineRegistry:
    """Implements EngineRegistryPort over multiple isolated AiEngine instances."""

    def __init__(self, engines: dict[str, AiEngine], secret_manager: SecretManagerPort) -> None:
        if not engines:
            raise ValueError("EngineRegistry requires at least one registered engine")
        self._engines = dict(engines)
        self._secret_manager = secret_manager

    def get(self, provider_id: str) -> AiEngine:
        if provider_id in self._engines:
            return self._engines[provider_id]
        first_key = next(iter(self._engines))
        return self._engines[first_key]

    def list_providers(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for pid, engine in self._engines.items():
            out.append(
                {
                    "provider": pid,
                    "configured": engine.is_configured(),
                    "key_masked": self._secret_manager.masked_engine_key(pid),
                    "telemetry": engine.telemetry_snapshot(),
                }
            )
        return out
