"""Unified Chain-of-Responsibility stages (Cache -> FastRules -> OCR -> SemanticMemory -> LLMClassifier)."""

from __future__ import annotations

from abc import ABC, abstractmethod
import asyncio
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from zeronoise.core.application.memory import SemanticMemoryService
from zeronoise.core.domain.models import Observation
from zeronoise.core.domain.scoring import check_item
from zeronoise.core.ports import (
    AiJudgment,
    BudgetGuardPort,
    ConfigControlPort,
    DecisionCachePort,
    DecisionRequest,
    ModelRouterPort,
    VectorStorePort,
)

if TYPE_CHECKING:
    from zeronoise.config import BudgetConfig, EngineProfile, PolicyConfig


@dataclass(frozen=True)
class StageDraft:
    verdict: str  # "ALLOW" | "BLOCK"
    noise_score: float
    confidence: float
    category: str
    reason: str
    layer: str
    cache_hit: bool = False
    write_cache: bool = True
    deferred: bool = False


@dataclass
class PipelineContext:
    policy: PolicyConfig
    profile: EngineProfile
    model_router: ModelRouterPort
    fast_only: bool = False
    force_cloud: bool = False
    persist: bool = True
    budget: BudgetConfig | None = None
    budget_guard: BudgetGuardPort | None = None
    config_control: ConfigControlPort | None = None
    hashes: dict[str, str] = field(default_factory=dict)
    vectors: dict[str, list[float]] = field(default_factory=dict)
    ocr_texts: dict[str, str] = field(default_factory=dict)
    resolved: dict[str, StageDraft] = field(default_factory=dict)


class BaseDecisionStage(ABC):
    """Abstract stage in PipelineOrchestrator."""

    name: str = "base"
    is_fast: bool = False

    @abstractmethod
    async def process(self, pending: list[Observation], ctx: PipelineContext) -> list[Observation]:
        """Resolves handled observations into ctx.resolved and returns unresolved items for the next stage."""


class CacheStage(BaseDecisionStage):
    """Batch SQLite TTL cache lookup (1 query per batch instead of N+1)."""

    name = "cache"
    is_fast = True

    def __init__(self, cache: DecisionCachePort) -> None:
        self.cache = cache

    async def process(self, pending: list[Observation], ctx: PipelineContext) -> list[Observation]:
        if not pending or not ctx.persist:
            return pending
        hash_list = [ctx.hashes[obs.id] for obs in pending]
        cached_map = await asyncio.to_thread(self.cache.get_many, hash_list)
        if not cached_map:
            return pending
        remaining: list[Observation] = []
        for obs in pending:
            cached = cached_map.get(ctx.hashes[obs.id])
            if cached is not None:
                ctx.resolved[obs.id] = StageDraft(
                    verdict=str(cached["verdict"]),
                    noise_score=float(cached["noise_score"]),
                    confidence=float(cached["confidence"]),
                    category=str(cached["category"]),
                    reason=str(cached["reason"]),
                    layer=f"cache:{cached['layer']}",
                    cache_hit=True,
                    write_cache=False,
                )
            else:
                remaining.append(obs)
        return remaining


class FastRulesStage(BaseDecisionStage):
    """Deterministic L0 domain, URL pattern, and keyword rules (0 ms, 0 tokens)."""

    name = "fast_rules"
    is_fast = True

    async def process(self, pending: list[Observation], ctx: PipelineContext) -> list[Observation]:
        remaining: list[Observation] = []
        for obs in pending:
            fast = check_item(
                app_or_domain=obs.app_or_domain,
                url=obs.url,
                title=obs.title,
                snippet=obs.snippet,
                policy=ctx.policy,
            )
            if fast is not None and fast.verdict in {"BLOCK", "ALLOW"}:
                ctx.resolved[obs.id] = StageDraft(
                    verdict=fast.verdict,
                    noise_score=0.98 if fast.verdict == "BLOCK" else 0.02,
                    confidence=0.99,
                    category=fast.category,
                    reason=fast.reason,
                    layer="fast_rules",
                    cache_hit=False,
                    write_cache=True,
                )
            else:
                remaining.append(obs)
        return remaining


class OCRStage(BaseDecisionStage):
    """Extracts text from image-only observations when a local OCR model is available, then re-checks L0 fast rules.

    Skips cloud Vision OCR on the live path by default (`only_when_local=True`) to avoid paying for
    two separate cloud Vision calls on the same image (OCR + Decision).
    """

    name = "ocr"

    def __init__(self, *, only_when_local: bool = True) -> None:
        self.only_when_local = bool(only_when_local)

    async def process(self, pending: list[Observation], ctx: PipelineContext) -> list[Observation]:
        if not pending:
            return []
        if not ctx.model_router.is_configured("ocr"):
            return pending
        if self.only_when_local and not ctx.model_router.ocr_is_local():
            return pending
        if not ctx.model_router.ocr_is_local() and ctx.budget_guard is not None and ctx.budget_guard.is_local_only():
            return pending

        remaining: list[Observation] = []
        for obs in pending:
            has_text = bool((obs.title or "").strip() or (obs.snippet or "").strip())
            if not obs.image_b64 or has_text:
                remaining.append(obs)
                continue

            try:
                ocr_res = await ctx.model_router.extract_ocr(
                    obs.image_b64,
                    model=ctx.profile.vision_model or ctx.profile.text_model,
                )
            except Exception:
                remaining.append(obs)
                continue

            extracted = (ocr_res.text or "").strip()
            if extracted:
                ctx.ocr_texts[obs.id] = extracted
                fast = check_item(
                    app_or_domain=obs.app_or_domain,
                    url=obs.url,
                    title=extracted[:300],
                    snippet=extracted[300:700],
                    policy=ctx.policy,
                )
                if fast is not None and fast.verdict in {"BLOCK", "ALLOW"}:
                    ctx.resolved[obs.id] = StageDraft(
                        verdict=fast.verdict,
                        noise_score=0.95 if fast.verdict == "BLOCK" else 0.05,
                        confidence=0.95,
                        category=fast.category,
                        reason=f"OCR+L0: {fast.reason}",
                        layer="ocr:fast_rules",
                        cache_hit=False,
                        write_cache=True,
                    )
                    continue
            remaining.append(obs)
        return remaining


class SemanticMemoryStage(BaseDecisionStage):
    """Vector similarity lookup routed cleanly through ModelRouter.embed_batch."""

    name = "semantic_memory"

    def __init__(self, semantic_service: SemanticMemoryService) -> None:
        self.semantic = semantic_service

    async def process(self, pending: list[Observation], ctx: PipelineContext) -> list[Observation]:
        if not pending:
            return []
        if not ctx.model_router.is_configured("embedding"):
            return pending

        is_local_emb = ctx.model_router.embedding_is_local()
        if not is_local_emb:
            if ctx.budget_guard is not None and ctx.budget_guard.is_local_only():
                return pending
            live_embed_enabled = bool(ctx.budget.cloud_embeddings_on_live_path) if ctx.budget is not None else False
            if not live_embed_enabled:
                return pending

        eff_dim = ctx.model_router.effective_embed_dim(ctx.profile.embed_dim)
        self.semantic.ensure_dim(eff_dim)

        text_obs: list[Observation] = []
        remaining: list[Observation] = []
        for obs in pending:
            if obs.image_b64 or not (obs.title.strip() or obs.snippet.strip()):
                remaining.append(obs)
            else:
                text_obs.append(obs)

        if not text_obs:
            return remaining

        await self.semantic.ensure_topic_seeds(
            policy=ctx.policy,
            profile=ctx.profile,
            model_router=ctx.model_router,
        )

        # Embed pure content text ONLY (never prepend app_or_domain like "Telegram.exe | " —
        # repeating app prefixes dominate mean-pooled 3-layer BERT vectors and cause cross-item false similarity!).
        inputs = [
            f"{obs.title} {obs.snippet}".strip()
            for obs in text_obs
        ]
        emb_resp = await ctx.model_router.embed_batch(
            inputs,
            model=ctx.profile.embed_model,
            dim=eff_dim,
            task_type="CLASSIFICATION",
        )
        if emb_resp is None or len(emb_resp.vectors) != len(text_obs):
            return pending

        for obs, vec in zip(text_obs, emb_resp.vectors):
            ctx.vectors[obs.id] = vec
            sem = self.semantic.predict(vec, policy=ctx.policy)
            if sem.verdict in {"BLOCK", "ALLOW"}:
                ctx.resolved[obs.id] = StageDraft(
                    verdict=sem.verdict,
                    noise_score=sem.noise_score,
                    confidence=sem.confidence,
                    category=sem.category,
                    reason=sem.reason,
                    layer=sem.layer,
                    cache_hit=False,
                    write_cache=True,
                )
            else:
                remaining.append(obs)

        return remaining


class LLMClassifierStage(BaseDecisionStage):
    """Orchestration stage delegating structured classification to ModelRouter.classify (BaseDecisionModel)."""

    name = "llm_classifier"

    def __init__(self, *, semantic_service: SemanticMemoryService, vector_store: VectorStorePort) -> None:
        self.semantic = semantic_service
        self.vector_store = vector_store

    @staticmethod
    def _resolve_local_only(reason: str) -> StageDraft:
        return StageDraft(
            verdict="ALLOW",
            noise_score=0.5,
            confidence=0.25,
            category="локальный режим",
            reason=reason,
            layer="local_only_budget",
            cache_hit=False,
            write_cache=False,
            deferred=True,
        )

    @staticmethod
    def _resolve_deferred_batch(*, batch_len: int, needed: int) -> StageDraft:
        return StageDraft(
            verdict="ALLOW",
            noise_score=0.5,
            confidence=0.0,
            category="ожидает батч",
            reason=f"Отложено для батча ({batch_len}/{needed})",
            layer="deferred_batch",
            cache_hit=False,
            write_cache=False,
            deferred=True,
        )

    async def process(self, pending: list[Observation], ctx: PipelineContext) -> list[Observation]:
        if not pending:
            return []

        active_provider = ctx.model_router.active_provider()
        if not ctx.model_router.is_configured("decision"):
            for obs in pending:
                ctx.resolved[obs.id] = StageDraft(
                    verdict="ALLOW",
                    noise_score=0.5,
                    confidence=0.25,
                    category="оффлайн-фоллбэк",
                    reason=f"Движок {active_provider} не настроен (оффлайн-пропуск)",
                    layer="fallback_offline",
                    cache_hit=False,
                    write_cache=False,
                )
            return []

        if ctx.budget_guard is not None and ctx.budget_guard.is_local_only():
            for obs in pending:
                ctx.resolved[obs.id] = self._resolve_local_only("Дневной бюджет исчерпан (local_only)")
            return []

        min_dom = int(ctx.budget.min_live_dom_batch_size) if ctx.budget is not None else 4
        dom_text: list[Observation] = []
        other_text: list[Observation] = []
        vision_items: list[Observation] = []

        for obs in pending:
            if obs.image_b64:
                vision_items.append(obs)
            elif obs.source == "dom":
                dom_text.append(obs)
            else:
                other_text.append(obs)

        text_candidates: list[Observation] = []
        if dom_text:
            if ctx.force_cloud or len(dom_text) >= min_dom:
                text_candidates.extend(dom_text)
            else:
                for obs in dom_text:
                    ctx.resolved[obs.id] = self._resolve_deferred_batch(batch_len=len(dom_text), needed=min_dom)

        if other_text:
            text_candidates.extend(other_text)

        vision_candidates: list[Observation] = []
        if vision_items:
            if ctx.budget_guard is not None:
                ok_vis, vis_reason = ctx.budget_guard.can_spend(
                    active_provider,
                    ctx.profile.vision_model or ctx.profile.decision_model or ctx.profile.text_model,
                    vision_crops=len(vision_items),
                )
                if ok_vis:
                    vision_candidates.extend(vision_items)
                else:
                    for obs in vision_items:
                        ctx.resolved[obs.id] = self._resolve_local_only(f"Квота Vision исчерпана ({vis_reason})")
            else:
                vision_candidates.extend(vision_items)

        if not text_candidates and not vision_candidates:
            return []

        recent_fb = await asyncio.to_thread(self.vector_store.recent_user_feedback, 8)
        judgments: dict[str, AiJudgment] = {}
        provider_used = active_provider
        last_err = ""

        tasks: list[Any] = []
        if text_candidates:
            tasks.append(
                ctx.model_router.classify(
                    DecisionRequest(
                        items=text_candidates,
                        policy=ctx.policy,
                        profile=ctx.profile,
                        model=ctx.profile.decision_model or ctx.profile.text_model,
                        recent_feedback=recent_fb,
                        ocr_texts=ctx.ocr_texts,
                        is_vision=False,
                    )
                )
            )
        if vision_candidates:
            tasks.append(
                ctx.model_router.classify(
                    DecisionRequest(
                        items=vision_candidates,
                        policy=ctx.policy,
                        profile=ctx.profile,
                        model=ctx.profile.vision_model or ctx.profile.decision_model or ctx.profile.text_model,
                        recent_feedback=recent_fb,
                        ocr_texts=ctx.ocr_texts,
                        is_vision=True,
                    )
                )
            )

        for resp in await asyncio.gather(*tasks):
            judgments.update(resp.judgments)
            if resp.provider:
                provider_used = resp.provider
            if resp.error:
                last_err = resp.error

        distill_min_conf = ctx.policy.thresholds.distill_min_confidence
        for obs in [*text_candidates, *vision_candidates]:
            j = judgments.get(obs.id)
            if j is not None:
                layer = f"{provider_used}:vision" if obs.image_b64 else f"{provider_used}:llm"
                vec = ctx.vectors.get(obs.id)
                text_for_mem = f"{obs.title or ctx.ocr_texts.get(obs.id, '')} {obs.snippet}".strip()
                if (
                    vec is not None
                    and len(text_for_mem) >= 12
                    and j.confidence >= distill_min_conf
                    and (j.noise_score >= 0.82 or j.noise_score <= 0.18)
                ):
                    await asyncio.to_thread(
                        self.semantic.add_entry,
                        text=text_for_mem,
                        domain_or_app=obs.app_or_domain or obs.url,
                        label=j.verdict,
                        weight=0.8,
                        origin="ai_distill",
                        vec=vec,
                    )
                ctx.resolved[obs.id] = StageDraft(
                    verdict=j.verdict,
                    noise_score=j.noise_score,
                    confidence=j.confidence,
                    category=j.category,
                    reason=j.reason,
                    layer=layer,
                    cache_hit=False,
                    write_cache=True,
                )
            else:
                err_txt = last_err or ctx.model_router.get_llm().telemetry_snapshot().get("last_error") or "ошибка"
                is_budget_block = "budget" in str(err_txt).lower()
                ctx.resolved[obs.id] = StageDraft(
                    verdict="ALLOW",
                    noise_score=0.5,
                    confidence=0.25,
                    category="локальный режим" if is_budget_block else "оффлайн-фоллбэк",
                    reason=f"Budget guard ({err_txt})" if is_budget_block else f"Движок {provider_used} недоступен ({err_txt})",
                    layer="local_only_budget" if is_budget_block else "fallback_offline",
                    cache_hit=False,
                    write_cache=False,
                    deferred=is_budget_block,
                )

        return []
