"""Semantic vector memory and user feedback / undo application services backed by ModelRouter."""

from __future__ import annotations

import asyncio
import threading
import time
from typing import TYPE_CHECKING, Any, Callable, Literal

from zeronoise.core.domain.scoring import (
    SemanticVerdict,
    VectorRecord,
    l2_normalize,
    pack_vector,
    score_vector_against_records,
    unpack_vector,
)
from zeronoise.core.ports import (
    DecisionCachePort,
    ModelRouterPort,
    PolicyStorePort,
    VectorStorePort,
)

if TYPE_CHECKING:
    from zeronoise.config import EngineProfile, PolicyConfig


class SemanticMemoryService:
    """Manages topic seeds, user feedback vectors, and distilled AI examples with dynamic embed_dim sync."""

    def __init__(
        self,
        vector_store: VectorStorePort,
        *,
        dim: int = 256,
        on_change: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.store = vector_store
        self.dim = int(dim)
        self._on_change = on_change
        self._lock = threading.RLock()
        self._records: list[VectorRecord] = []
        self._topic_fingerprint: str = self.store.get_meta("topic_seed_fingerprint", "")
        self.reload()

    def _notify_change(self) -> None:
        cb = self._on_change
        if cb is None:
            return
        try:
            cb(self.metrics())
        except Exception:
            pass

    def ensure_dim(self, dim: int) -> None:
        target = max(16, int(dim))
        with self._lock:
            if target == self.dim:
                return
            self.dim = target
            self._topic_fingerprint = ""
        self.reload()
        self._notify_change()

    def reload(self) -> None:
        with self._lock:
            cur_dim = self.dim
        rows = self.store.list_by_dim(cur_dim)
        loaded: list[VectorRecord] = []
        for row in rows:
            try:
                vec = tuple(l2_normalize(unpack_vector(row["vector"], cur_dim)))
                loaded.append(
                    VectorRecord(
                        id=int(row["id"]),
                        ts=float(row["ts"]),
                        text=str(row["text"]),
                        domain_or_app=str(row["domain_or_app"]),
                        label=str(row["label"]),
                        weight=float(row["weight"]),
                        origin=str(row["origin"]),
                        vec=vec,
                    )
                )
            except Exception:
                continue
        with self._lock:
            self._records = loaded

    def add_entry(
        self,
        *,
        text: str,
        domain_or_app: str,
        label: str,
        weight: float,
        origin: str,
        vec: list[float],
    ) -> int:
        norm_label = "BLOCK" if label.upper() == "BLOCK" else "ALLOW"
        norm_vec = l2_normalize(vec)
        with self._lock:
            if len(norm_vec) != self.dim:
                self.dim = len(norm_vec)
            cur_dim = self.dim
        vid = self.store.add(
            text=text,
            domain_or_app=domain_or_app,
            label=norm_label,
            weight=weight,
            origin=origin,
            dim=cur_dim,
            vector_blob=pack_vector(norm_vec),
        )
        rec = VectorRecord(
            id=vid,
            ts=time.time(),
            text=text[:500],
            domain_or_app=domain_or_app[:160],
            label=norm_label,
            weight=float(weight),
            origin=origin,
            vec=tuple(norm_vec),
        )
        with self._lock:
            self._records.append(rec)
        self._notify_change()
        return vid

    def remove_entry(self, vector_id: int) -> bool:
        deleted = self.store.delete(vector_id)
        if deleted:
            with self._lock:
                self._records = [r for r in self._records if r.id != vector_id]
            self._notify_change()
        return deleted

    def clear_all(self) -> int:
        clear_fn = getattr(self.store, "clear_all", None)
        removed = int(clear_fn()) if callable(clear_fn) else 0
        with self._lock:
            had_records = bool(self._records)
            self._records = []
            self._topic_fingerprint = ""
        if removed > 0 or had_records:
            self._notify_change()
        return removed

    async def ensure_topic_seeds(
        self,
        *,
        policy: PolicyConfig,
        profile: EngineProfile,
        model_router: ModelRouterPort,
    ) -> bool:
        eff_dim = model_router.effective_embed_dim(profile.embed_dim)
        emb_provider = model_router.get_embedding()
        eff_model = getattr(emb_provider, "preset", "") or profile.embed_model
        self.ensure_dim(eff_dim)
        fp = policy.topic_fingerprint(eff_model, eff_dim)
        with self._lock:
            has_seeds = any(r.origin == "topic_seed" for r in self._records)
            if has_seeds and self._topic_fingerprint == fp:
                return True

        seed_specs: list[tuple[str, str]] = []
        for cat in policy.blocked_categories:
            c = cat.strip()
            if c:
                seed_specs.append(("BLOCK", f"Шум, отвлекающий контент, категория: {c}"))
        for topic in policy.allowed_topics:
            t = topic.strip()
            if t:
                seed_specs.append(("ALLOW", f"Полезный рабочий и учебный контент, тема: {t}"))

        if not seed_specs:
            return False

        emb_resp = await model_router.embed_batch(
            [txt for _, txt in seed_specs],
            model=eff_model,
            dim=eff_dim,
            task_type="CLASSIFICATION",
        )
        if emb_resp is None or len(emb_resp.vectors) != len(seed_specs):
            return False

        self.store.delete_by_origin("topic_seed")
        new_recs: list[VectorRecord] = []
        now = time.time()
        for (label, txt), vec in zip(seed_specs, emb_resp.vectors):
            norm_vec = l2_normalize(vec)
            vid = self.store.add(
                text=txt,
                domain_or_app="topic_seed",
                label=label,
                weight=1.0,
                origin="topic_seed",
                dim=self.dim,
                vector_blob=pack_vector(norm_vec),
            )
            new_recs.append(
                VectorRecord(
                    id=vid,
                    ts=now,
                    text=txt,
                    domain_or_app="topic_seed",
                    label=label,
                    weight=1.0,
                    origin="topic_seed",
                    vec=tuple(norm_vec),
                )
            )

        self.store.set_meta("topic_seed_fingerprint", fp)
        with self._lock:
            self._records = [r for r in self._records if r.origin != "topic_seed"] + new_recs
            self._topic_fingerprint = fp
        self._notify_change()
        return True

    def predict(self, vec: list[float], *, policy: PolicyConfig) -> SemanticVerdict:
        with self._lock:
            records = list(self._records)
        return score_vector_against_records(vec, records, policy=policy, now=time.time())

    def metrics(self) -> dict[str, Any]:
        with self._lock:
            by_origin: dict[str, int] = {}
            for r in self._records:
                by_origin[r.origin] = by_origin.get(r.origin, 0) + 1
            return {
                "dim": self.dim,
                "total_vectors": len(self._records),
                "user_vectors": by_origin.get("user", 0),
                "distill_vectors": by_origin.get("ai_distill", 0),
                "topic_vectors": by_origin.get("topic_seed", 0),
                "topic_fingerprint": self._topic_fingerprint[:12],
            }

    async def migrate_and_prune_dim(
        self,
        *,
        target_dim: int,
        model_router: ModelRouterPort,
        model_name: str = "",
        reembed_user: bool = True,
    ) -> dict[str, int]:
        """Re-embeds user feedback from older dimensions into target_dim (0 cloud cost when local) and prunes stale rows."""
        dim = max(16, int(target_dim))
        self.ensure_dim(dim)
        migrated = 0
        if reembed_user and model_router.is_configured("embedding"):
            old_user_rows = await asyncio.to_thread(self.store.list_user_entries_other_dim, dim)
            if old_user_rows:
                inputs = [
                    str(r.get("text") or "").strip()
                    for r in old_user_rows
                ]
                emb_resp = await model_router.embed_batch(
                    inputs,
                    model=model_name,
                    dim=dim,
                    task_type="CLASSIFICATION",
                )
                if emb_resp is not None and len(emb_resp.vectors) == len(old_user_rows):
                    for row, vec in zip(old_user_rows, emb_resp.vectors):
                        await asyncio.to_thread(
                            self.add_entry,
                            text=str(row.get("text") or ""),
                            domain_or_app=str(row.get("domain_or_app") or ""),
                            label=str(row.get("label") or "BLOCK"),
                            weight=float(row.get("weight") or 2.0),
                            origin="user",
                            vec=vec,
                        )
                        migrated += 1
        pruned = await asyncio.to_thread(self.store.delete_other_dims, dim)
        if pruned > 0 and migrated == 0:
            self._notify_change()
        return {"dim": dim, "reembedded_user": migrated, "pruned_stale": pruned}


class FeedbackService:
    """User feedback embedding and Undo use-cases routed through ModelRouter."""

    def __init__(
        self,
        *,
        policy_store: PolicyStorePort,
        cache: DecisionCachePort,
        semantic_service: SemanticMemoryService,
        model_router: ModelRouterPort,
    ) -> None:
        self.policy_store = policy_store
        self.cache = cache
        self.semantic = semantic_service
        self.model_router = model_router

    async def add_feedback(
        self,
        *,
        text: str,
        domain: str = "",
        app: str = "",
        desired_action: Literal["BLOCK", "ALLOW"],
    ) -> dict[str, Any]:
        clean_text = (text or "").strip()
        if not clean_text:
            raise ValueError("Feedback text cannot be empty")

        policy = self.policy_store.get_policy()
        profile = policy.active_profile()
        eff_dim = self.model_router.effective_embed_dim(profile.embed_dim)
        self.semantic.ensure_dim(eff_dim)

        if not self.model_router.is_configured("embedding"):
            return {
                "status": "skipped_no_key",
                "embedded": False,
                "vector_id": None,
                "provider": profile.provider,
                "reason": f"Для обучения семантической памяти нужен ключ движка {profile.provider}",
                "semantic_memory": self.semantic.metrics(),
            }

        # Embed pure content text (without domain/app prefix) so rubert-tiny2 generalizes cleanly across apps
        embed_text = clean_text
        emb_provider = self.model_router.get_embedding()
        eff_model = getattr(emb_provider, "preset", "") or profile.embed_model
        emb_resp = await self.model_router.embed_batch(
            [embed_text],
            model=eff_model,
            dim=eff_dim,
            task_type="CLASSIFICATION",
        )
        if emb_resp is None or not emb_resp.vectors:
            tel = self.model_router.get_embedding().telemetry_snapshot()
            return {
                "status": "embed_failed",
                "embedded": False,
                "vector_id": None,
                "provider": emb_provider.provider_id,
                "reason": tel.get("last_error") or "Не удалось получить эмбеддинг",
                "semantic_memory": self.semantic.metrics(),
            }

        vector_id = await asyncio.to_thread(
            self.semantic.add_entry,
            text=clean_text,
            domain_or_app=domain or app,
            label=desired_action,
            weight=2.0,
            origin="user",
            vec=emb_resp.vectors[0],
        )
        cleared = await asyncio.to_thread(self.cache.clear)
        return {
            "status": "trained",
            "embedded": True,
            "vector_id": vector_id,
            "provider": emb_resp.provider,
            "desired_action": desired_action,
            "cache_cleared": cleared,
            "semantic_memory": self.semantic.metrics(),
        }

    async def undo_feedback(self, vector_id: int) -> dict[str, Any] | None:
        removed = await asyncio.to_thread(self.semantic.remove_entry, vector_id)
        if not removed:
            return None
        cleared = await asyncio.to_thread(self.cache.clear)
        return {
            "deleted_vector_id": vector_id,
            "cache_cleared": cleared,
            "semantic_memory": self.semantic.metrics(),
        }
