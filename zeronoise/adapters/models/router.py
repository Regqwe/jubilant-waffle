"""Single unified ModelRouter entry point composing LLM, Embedding, OCR, and Decision capability subclasses."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Callable

from zeronoise.adapters.models.base import (
    BaseDecisionModel,
    BaseEmbeddingModel,
    BaseLLMModel,
    BaseOCRModel,
    ProviderError,
)
from zeronoise.core.ports import (
    DecisionModelPort,
    DecisionRequest,
    DecisionResponse,
    EmbeddingModelPort,
    EmbeddingResponse,
    LLMModelPort,
    LLMRequest,
    LLMResponse,
    ModelKind,
    OCRModelPort,
    OCRResponse,
    SecretManagerPort,
)

if TYPE_CHECKING:
    from zeronoise.config import EngineProfile


class ModelRouter:
    """Unified router managing all model capabilities (llm, embedding, ocr, decision) with fallback & telemetry."""

    def __init__(
        self,
        *,
        llms: dict[str, BaseLLMModel],
        embeddings: dict[str, BaseEmbeddingModel],
        ocrs: dict[str, BaseOCRModel],
        decisions: dict[str, BaseDecisionModel] | None = None,
        secret_manager: SecretManagerPort,
        active_provider_fn: Callable[[], str],
        log_fn: Callable[[str, str, str], None] | None = None,
    ) -> None:
        if not llms:
            raise ValueError("ModelRouter requires at least one registered LLM model")
        self._llms: dict[str, BaseLLMModel] = dict(llms)
        self._embeddings: dict[str, BaseEmbeddingModel] = dict(embeddings)
        self._ocrs: dict[str, BaseOCRModel] = dict(ocrs)
        self._decisions: dict[str, BaseDecisionModel] = dict(decisions or {})
        self._secret_manager = secret_manager
        self._active_provider_fn = active_provider_fn
        self._log_fn = log_fn

    def _emit_log(self, level: str, msg: str) -> None:
        if self._log_fn is not None:
            try:
                self._log_fn(level, "ai", msg)
            except Exception:
                pass

    def active_provider(self) -> str:
        name = (self._active_provider_fn() or "").strip()
        if name in self._llms:
            return name
        return next(iter(self._llms))

    def get_llm(self, provider: str | None = None) -> LLMModelPort:
        key = (provider or "").strip() or self.active_provider()
        if key in self._llms:
            return self._llms[key]
        return next(iter(self._llms.values()))

    def get_embedding(self, provider: str | None = None) -> EmbeddingModelPort:
        key = (provider or "").strip()
        if key and key in self._embeddings:
            return self._embeddings[key]
        # Prefer configured local ONNX embedder (0 cloud tokens, ~2-8ms) over cloud embeddings
        for m in self._embeddings.values():
            if getattr(m, "is_local", False) and m.is_configured():
                return m
        active = self.active_provider()
        if active in self._embeddings:
            return self._embeddings[active]
        return next(iter(self._embeddings.values()))

    def embedding_is_local(self, provider: str | None = None) -> bool:
        if not self._embeddings:
            return False
        emb = self.get_embedding(provider)
        return bool(getattr(emb, "is_local", False)) and emb.is_configured()

    def effective_embed_dim(self, fallback_dim: int, provider: str | None = None) -> int:
        if not self._embeddings:
            return int(fallback_dim)
        emb = self.get_embedding(provider)
        native = int(getattr(emb, "default_dim", 0) or 0)
        if getattr(emb, "is_local", False) and emb.is_configured() and native > 0:
            return native
        return int(fallback_dim)

    def get_ocr(self, provider: str | None = None) -> OCRModelPort:
        key = (provider or "").strip()
        if key and key in self._ocrs:
            return self._ocrs[key]
        # Prefer configured local OCR (0 cloud tokens) over cloud Vision OCR
        for m in self._ocrs.values():
            if getattr(m, "is_local", False) and m.is_configured():
                return m
        return next(iter(self._ocrs.values()))

    def ocr_is_local(self, provider: str | None = None) -> bool:
        if not self._ocrs:
            return False
        ocr = self.get_ocr(provider)
        return bool(getattr(ocr, "is_local", False)) and ocr.is_configured()

    def get_decision(self, provider: str | None = None) -> DecisionModelPort:
        key = (provider or "").strip()
        if key and key in self._decisions:
            return self._decisions[key]
        active = self.active_provider()
        if active in self._decisions and self._decisions[active].is_configured():
            return self._decisions[active]
        return next(iter(self._decisions.values()))

    def is_configured(self, kind: ModelKind = "llm", provider: str | None = None) -> bool:
        if kind == "llm":
            return self.get_llm(provider).is_configured()
        if kind == "embedding":
            return bool(self._embeddings) and self.get_embedding(provider).is_configured()
        if kind == "ocr":
            return bool(self._ocrs) and self.get_ocr(provider).is_configured()
        if kind == "decision":
            return bool(self._decisions) and self.get_decision(provider).is_configured()
        return False

    async def generate(
        self,
        req: LLMRequest,
        *,
        provider: str | None = None,
        allow_fallback: bool = True,
    ) -> LLMResponse:
        primary_key = (provider or "").strip() or self.active_provider()
        primary = self.get_llm(primary_key)
        try:
            return await primary.generate(req)
        except Exception as exc:
            self._emit_log("WARN", f"LLM [{primary.provider_id}] ошибка: {str(exc)[:140]}")
            if not allow_fallback or provider is not None:
                raise
            if isinstance(exc, ProviderError) and "budget" in str(exc).lower():
                raise
            for alt_key, alt_model in self._llms.items():
                if alt_key == primary.provider_id or not alt_model.is_configured():
                    continue
                try:
                    self._emit_log("INFO", f"LLM fallback: {primary.provider_id} -> {alt_key}")
                    return await alt_model.generate(req)
                except Exception as alt_exc:
                    self._emit_log("WARN", f"LLM fallback [{alt_key}] ошибка: {str(alt_exc)[:140]}")
            raise

    async def embed_batch(
        self,
        texts: list[str],
        *,
        model: str,
        dim: int,
        task_type: str = "CLASSIFICATION",
        provider: str | None = None,
    ) -> EmbeddingResponse | None:
        if not self._embeddings or not texts:
            return None
        emb = self.get_embedding(provider)
        if not emb.is_configured():
            return None
        return await emb.embed_batch(texts, model=model, dim=dim, task_type=task_type)

    async def extract_ocr(
        self,
        image_b64: str,
        *,
        mime_type: str = "",
        model: str = "",
        prompt_hint: str = "",
        provider: str | None = None,
    ) -> OCRResponse:
        if not self._ocrs:
            return OCRResponse(text="", blocks=[], model="", provider="none", latency_ms=0.0)
        ocr = self.get_ocr(provider)
        return await ocr.extract_text(
            image_b64,
            mime_type=mime_type,
            model=model,
            prompt_hint=prompt_hint,
        )

    async def classify(
        self,
        req: DecisionRequest,
        *,
        provider: str | None = None,
    ) -> DecisionResponse:
        if not self._decisions:
            return DecisionResponse(
                judgments={},
                provider=self.active_provider(),
                model=req.model,
                error="No decision model registered",
            )
        model = self.get_decision(provider)
        return await model.classify(req)

    async def verify_provider_key(
        self,
        provider: str,
        api_key: str,
        *,
        profile: EngineProfile,
    ) -> dict[str, Any]:
        llm = self.get_llm(provider)
        return await llm.verify_key(api_key, profile=profile)

    def set_openai_base_url(self, base_url: str) -> None:
        for collection in (self._llms, self._embeddings):
            m = collection.get("openai_compat")
            if m is not None and hasattr(m, "set_base_url"):
                m.set_base_url(base_url)  # type: ignore[attr-defined]

    def list_models(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        active = self.active_provider()
        for pid, model in self._llms.items():
            rows.append(
                {
                    "provider": pid,
                    "kind": "llm",
                    "active": pid == active,
                    "configured": model.is_configured(),
                    "requires_api_key": model.requires_api_key,
                    "key_masked": self._secret_manager.masked_engine_key(pid),
                    "telemetry": model.telemetry_snapshot(),
                }
            )
        for pid, model in self._embeddings.items():
            rows.append(
                {
                    "provider": pid,
                    "kind": "embedding",
                    "active": pid == active,
                    "configured": model.is_configured(),
                    "requires_api_key": model.requires_api_key,
                    "key_masked": self._secret_manager.masked_engine_key(pid),
                    "telemetry": model.telemetry_snapshot(),
                }
            )
        for pid, model in self._ocrs.items():
            rows.append(
                {
                    "provider": pid,
                    "kind": "ocr",
                    "active": True,
                    "is_local": bool(getattr(model, "is_local", False)),
                    "configured": model.is_configured(),
                    "requires_api_key": model.requires_api_key,
                    "key_masked": "",
                    "telemetry": model.telemetry_snapshot(),
                }
            )
        for pid, model in self._decisions.items():
            rows.append(
                {
                    "provider": pid,
                    "kind": "decision",
                    "active": True,
                    "configured": model.is_configured(),
                    "requires_api_key": model.requires_api_key,
                    "key_masked": "",
                    "telemetry": model.telemetry_snapshot(),
                }
            )
        return rows

    async def aclose(self) -> None:
        for collection in (self._llms, self._embeddings, self._ocrs, self._decisions):
            for model in collection.values():
                await model.aclose()
