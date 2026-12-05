"""Chain-of-Responsibility filtering stages (Cache -> FastRules -> SemanticMemory -> AI Decisions/Fallback)."""

from __future__ import annotations

from abc import ABC, abstractmethod
import asyncio
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from zeronoise.core.application.memory import SemanticMemoryService
from zeronoise.core.domain.models import Observation
from zeronoise.core.domain.scoring import check_item
from zeronoise.core.ports import (
    AiEngine,
    BudgetGuardPort,
    ConfigControlPort,
    DecisionCachePort,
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
    route: str = "cache_only"


@dataclass
class PipelineContext:
    policy: PolicyConfig
    profile: EngineProfile
    engine: AiEngine
    hashes: dict[str, str]
    budget: BudgetConfig | None = None
    budget_guard: BudgetGuardPort | None = None
    config_control: ConfigControlPort | None = None
    force_cloud: bool = False
    vectors: dict[str, list[float]] = field(default_factory=dict)
    resolved: dict[str, StageDraft] = field(default_factory=dict)


class BaseDecisionStage(ABC):
    """Abstract filtering stage. Resolves matching observations and forwards remaining ones."""

    name: str = "base"
    is_fast: bool = False

    @abstractmethod
    async def process(self, pending: list[Observation], ctx: PipelineContext) -> list[Observation]:
        """Processes pending observations, records hits in ctx.resolved, returns unresolved items."""


class CacheStage(BaseDecisionStage):
    name = "cache"
    is_fast = True

    def __init__(self, cache: DecisionCachePort) -> None:
        self.cache = cache

    async def process(self, pending: list[Observation], ctx: PipelineContext) -> list[Observation]:
        remaining: list[Observation] = []
        for obs in pending:
            c_hash = ctx.hashes[obs.id]
            cached = await asyncio.to_thread(self.cache.get, c_hash)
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


class SemanticMemoryStage(BaseDecisionStage):
    name = "semantic_memory"

    def __init__(self, semantic_service: SemanticMemoryService) -> None:
        self.semantic = semantic_service

    async def process(self, pending: list[Observation], ctx: PipelineContext) -> list[Observation]:
        if not ctx.engine.is_configured():
            return pending
        if ctx.budget_guard is not None and ctx.budget_guard.is_local_only():
            return pending

        # Trap 1/Cost optimization: skip per-request cloud embeddings on live path unless explicitly enabled or forced
        live_embed_enabled = bool(ctx.budget.cloud_embeddings_on_live_path) if ctx.budget is not None else False
        if not ctx.force_cloud and not live_embed_enabled:
            return pending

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
            engine=ctx.engine,
        )

        inputs = [f"{obs.app_or_domain} | {obs.title} | {obs.snippet}".strip(" |") for obs in text_obs]
        vecs = await ctx.engine.embed_batch(
            inputs,
            model=ctx.profile.embed_model,
            dim=ctx.profile.embed_dim,
            task_type="CLASSIFICATION",
        )
        if vecs is None or len(vecs) != len(text_obs):
            return pending

        for obs, vec in zip(text_obs, vecs):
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


class AiProviderStage(BaseDecisionStage):
    """L1/L2 Cloud classifier enforcing Hybrid Batching (Trap 1) and BudgetGuard (Trap 2 & Trap 4)."""

    name = "ai_provider"

    def __init__(self, *, semantic_service: SemanticMemoryService, vector_store: VectorStorePort) -> None:
        self.semantic = semantic_service
        self.vector_store = vector_store

    def _resolve_local_only(self, obs: Observation, *, reason: str) -> StageDraft:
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

    def _resolve_deferred_batch(self, obs: Observation, *, batch_len: int, needed: int) -> StageDraft:
        return StageDraft(
            verdict="ALLOW",
            noise_score=0.5,
            confidence=0.0,
            category="ожидает батч",
            reason=f"Отложено для батча ({batch_len}/{needed}) в pending_review",
            layer="deferred_batch",
            cache_hit=False,
            write_cache=False,
            deferred=True,
        )

    async def process(self, pending: list[Observation], ctx: PipelineContext) -> list[Observation]:
        if not pending:
            return []

        configured = ctx.engine.is_configured()
        if not configured:
            for obs in pending:
                ctx.resolved[obs.id] = StageDraft(
                    verdict="ALLOW",
                    noise_score=0.5,
                    confidence=0.25,
                    category="оффлайн-фоллбэк",
                    reason=f"Движок {ctx.engine.provider_id} не настроен (оффлайн-пропуск)",
                    layer="fallback_offline",
                    cache_hit=False,
                    write_cache=False,
                )
            return []

        if ctx.budget_guard is not None and ctx.budget_guard.is_local_only():
            for obs in pending:
                ctx.resolved[obs.id] = self._resolve_local_only(
                    obs,
                    reason="Дневной бюджет исчерпан (local_only)",
                )
            return []

        min_dom = int(ctx.budget.min_live_dom_batch_size) if ctx.budget is not None else 15
        min_other = int(ctx.budget.min_heartbeat_batch_size) if ctx.budget is not None else 20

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

        cloud_candidates: list[Observation] = []

        # Hybrid batching gate (A2 + Trap 1)
        if dom_text:
            if ctx.force_cloud or len(dom_text) >= min_dom:
                cloud_candidates.extend(dom_text)
            else:
                for obs in dom_text:
                    ctx.resolved[obs.id] = self._resolve_deferred_batch(
                        obs,
                        batch_len=len(dom_text),
                        needed=min_dom,
                    )

        if other_text:
            if ctx.force_cloud or len(other_text) >= min_other:
                cloud_candidates.extend(other_text)
            else:
                for obs in other_text:
                    ctx.resolved[obs.id] = self._resolve_deferred_batch(
                        obs,
                        batch_len=len(other_text),
                        needed=min_other,
                    )

        if vision_items:
            if ctx.budget_guard is not None:
                ok_vis, vis_reason = ctx.budget_guard.can_spend(
                    ctx.engine.provider_id,
                    ctx.profile.vision_model,
                    vision_crops=len(vision_items),
                )
                if ok_vis:
                    cloud_candidates.extend(vision_items)
                else:
                    for obs in vision_items:
                        ctx.resolved[obs.id] = self._resolve_local_only(
                            obs,
                            reason=f"Квота Vision исчерпана ({vis_reason})",
                        )
            else:
                cloud_candidates.extend(vision_items)

        if not cloud_candidates:
            return []

        recent_fb = await asyncio.to_thread(self.vector_store.recent_user_feedback, 8)
        judgments = await ctx.engine.classify_batch(
            cloud_candidates,
            policy=ctx.policy,
            profile=ctx.profile,
            recent_examples=recent_fb,
        )

        is_decision_model = (ctx.profile.decision_model or "").startswith("gemini-decision") and ctx.engine.provider_id == "google"
        distill_min_conf = ctx.policy.thresholds.distill_min_confidence
        for obs in cloud_candidates:
            j = judgments.get(obs.id)
            if j is not None:
                if obs.image_b64:
                    layer = f"{ctx.engine.provider_id}:vision"
                elif is_decision_model:
                    layer = f"{ctx.engine.provider_id}:decision"
                else:
                    layer = f"{ctx.engine.provider_id}:text"

                vec = ctx.vectors.get(obs.id)
                text_for_mem = f"{obs.title} {obs.snippet}".strip()
                if (
                    vec is not None
                    and text_for_mem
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
                    route=getattr(j, "route", "cache_only"),
                )
            else:
                tel = ctx.engine.telemetry_snapshot()
                err = tel.get("last_error") or "ошибка"
                is_budget_block = "budget" in str(err).lower()
                ctx.resolved[obs.id] = StageDraft(
                    verdict="ALLOW",
                    noise_score=0.5,
                    confidence=0.25,
                    category="локальный режим" if is_budget_block else "оффлайн-фоллбэк",
                    reason=f"Budget guard ({err})" if is_budget_block else f"Движок {ctx.engine.provider_id} недоступен ({err})",
                    layer="local_only_budget" if is_budget_block else "fallback_offline",
                    cache_hit=False,
                    write_cache=False,
                    deferred=is_budget_block,
                )

        return []
