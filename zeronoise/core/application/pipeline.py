"""Main classification pipeline orchestrating stages, batching, budget guard, persistence, and overlay masks."""

from __future__ import annotations

import asyncio
import hashlib

from zeronoise.core.application.stages import BaseDecisionStage, PipelineContext, StageDraft
from zeronoise.core.domain.models import (
    Decision,
    HubEvent,
    Observation,
    OverlaySpec,
    hash_observation,
    route_action,
)
from zeronoise.core.ports import (
    BudgetGuardPort,
    ConfigControlPort,
    DataHubPort,
    DecisionCachePort,
    EngineRegistryPort,
    EventLogPort,
    PolicyStorePort,
    RuleStorePort,
    SceneHubPort,
)


_TELEGRAM_PROCS: frozenset[str] = frozenset({"telegram.exe"})
_BROWSER_AND_OTHER_GADGET_PROCS: frozenset[str] = frozenset(
    {
        "discord.exe",
        "whatsapp.exe",
        "slack.exe",
        "teams.exe",
        "chrome.exe",
        "msedge.exe",
        "browser.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
    }
)


class DecisionPipeline:
    """Runs observations through ordered stages, caches results, logs events, and spawns overlay masks."""

    def __init__(
        self,
        *,
        stages: list[BaseDecisionStage],
        policy_store: PolicyStorePort,
        cache: DecisionCachePort,
        event_log: EventLogPort,
        engines: EngineRegistryPort,
        scene_hub: SceneHubPort,
        rule_store: RuleStorePort | None = None,
        data_hub: DataHubPort | None = None,
        budget_guard: BudgetGuardPort | None = None,
        config_control: ConfigControlPort | None = None,
    ) -> None:
        self.stages = list(stages)
        self.policy_store = policy_store
        self.cache = cache
        self.event_log = event_log
        self.engines = engines
        self.scene_hub = scene_hub
        self.rule_store = rule_store
        self.data_hub = data_hub
        self.budget_guard = budget_guard
        self.config_control = config_control

    def _spawn_overlay_if_needed(
        self,
        obs: Observation,
        action: str,
        category: str,
        reason: str,
        *,
        censorship_mode: str = "strict_hide",
    ) -> str | None:
        if censorship_mode == "off":
            return None
        if action != "OVERLAY_MASK" or obs.bbox is None:
            return None

        base_op = 0.42
        if self.config_control is not None:
            try:
                base_op = float(self.config_control.get_windows().mask_opacity)
            except Exception:
                base_op = 0.42
        base_op = max(0.0, min(1.0, base_op))
        if censorship_mode == "soft_blur":
            opacity = max(0.0, min(0.85, base_op * 0.65))
        elif censorship_mode == "focus_full":
            opacity = max(0.0, min(1.0, base_op * 1.20))
        else:
            opacity = base_op

        ox, oy, ow, oh = int(obs.bbox.x), int(obs.bbox.y), max(24, int(obs.bbox.w)), max(20, int(obs.bbox.h))
        proc_low = (obs.app_or_domain or "").strip().lower()
        is_whole_win_sensor = obs.id.startswith(("win_", "vis_"))
        mask_title = f"Скрыто ZeroNoise · {category}"
        if is_whole_win_sensor and proc_low in _TELEGRAM_PROCS:
            # Mask the entire right-hand Telegram channel pane while keeping the left chat list clickable
            if ow >= 680:
                left_bar = int(ow * 0.34)
                ox = ox + left_bar
                oy = oy + 32
                ow = max(180, ow - left_bar - 4)
                oh = max(120, oh - 36)
            else:
                oy = oy + 34
                oh = max(120, oh - 38)
            mask_title = f"ТГК скрыт ZeroNoise · {category}"
        elif is_whole_win_sensor and proc_low in _BROWSER_AND_OTHER_GADGET_PROCS:
            # Keep browsers/other apps usable with a compact top strip
            strip_w = min(max(220, ow - 40), 520)
            strip_h = 42
            ox = ox + max(12, (ow - strip_w) // 2)
            oy = oy + 36
            ow = strip_w
            oh = strip_h

        key = f"{obs.hwnd}:{obs.app_or_domain}:{ox}:{oy}:{ow}:{oh}"
        obj_id = f"mask_{hashlib.md5(key.encode('utf-8')).hexdigest()[:10]}"
        ttl = 5.0 if is_whole_win_sensor else (0.0 if obs.hwnd > 0 else 12.0)
        created = self.scene_hub.upsert(
            OverlaySpec(
                id=obj_id,
                kind="mask",
                target_hwnd=obs.hwnd,
                x=ox,
                y=oy,
                w=ow,
                h=oh,
                title=mask_title,
                body=reason,
                color="#0f172a",
                accent="#38bdf8",
                opacity=round(opacity, 3),
                click_through=True,
                ttl_sec=ttl,
            )
        )
        return created.id

    async def _enqueue_pending_if_useful(
        self,
        *,
        obs: Observation,
        content_hash: str,
        noise_score: float,
        confidence: float,
    ) -> None:
        if self.rule_store is None:
            return
        if not ((obs.title or "").strip() or (obs.url or "").strip() or (obs.app_or_domain or "").strip()):
            return
        item = await asyncio.to_thread(
            self.rule_store.enqueue_pending,
            content_hash=content_hash,
            source=obs.source,
            app_or_domain=obs.app_or_domain,
            url=obs.url,
            title=obs.title,
            snippet=obs.snippet[:240],
            noise_score=noise_score,
            confidence=confidence,
        )
        if self.data_hub is not None:
            self.data_hub.publish(
                HubEvent(
                    type="pending.added",
                    topic="pending",
                    source="pipeline",
                    payload=item.to_dict(),
                )
            )

    async def classify_batch(
        self,
        observations: list[Observation],
        *,
        fast_only: bool = False,
        force_cloud: bool = False,
    ) -> list[Decision]:
        if not observations:
            return []

        policy = self.policy_store.get_policy()
        if policy.mode == "paused":
            return [
                Decision(
                    id=obs.id,
                    verdict="ALLOW",
                    action="ALLOW",
                    noise_score=0.0,
                    confidence=1.0,
                    category="пауза",
                    reason="Фильтр на паузе",
                    layer="paused",
                )
                for obs in observations
            ]

        profile = policy.active_profile()
        engine = self.engines.get(profile.provider)
        hashes = {obs.id: hash_observation(policy.mode, obs) for obs in observations}
        budget_cfg = self.config_control.get_budget() if self.config_control is not None else None
        ctx = PipelineContext(
            policy=policy,
            profile=profile,
            engine=engine,
            hashes=hashes,
            budget=budget_cfg,
            budget_guard=self.budget_guard,
            config_control=self.config_control,
            force_cloud=force_cloud,
        )

        pending = list(observations)
        active_stages = [s for s in self.stages if s.is_fast] if fast_only else self.stages
        for stage in active_stages:
            if not pending:
                break
            pending = await stage.process(pending, ctx)

        results: list[Decision] = []
        ttl_sec = policy.thresholds.cache_ttl_sec
        blocked_count = 0

        for obs in observations:
            draft = ctx.resolved.get(obs.id)
            if draft is None:
                if fast_only:
                    await self._enqueue_pending_if_useful(
                        obs=obs,
                        content_hash=hashes[obs.id],
                        noise_score=0.5,
                        confidence=0.0,
                    )
                    results.append(
                        Decision(
                            id=obs.id,
                            verdict="ALLOW",
                            action="ALLOW",
                            noise_score=0.5,
                            confidence=0.0,
                            category="отложено",
                            reason="Отложено для асинхронной проверки",
                            layer="deferred",
                            cache_hit=False,
                            deferred=True,
                        )
                    )
                    continue
                draft = StageDraft(
                    verdict="ALLOW",
                    noise_score=0.5,
                    confidence=0.2,
                    category="не классифицировано",
                    reason="Наблюдение не обработано стадиями",
                    layer="fallback_offline",
                    cache_hit=False,
                    write_cache=False,
                )

            should_enqueue = (
                draft.deferred
                or draft.layer in {"fallback_offline", "deferred_batch", "local_only_budget"}
                or draft.confidence < policy.thresholds.semantic_min_confidence
                or draft.route in {"propose_rule", "escalate_gemini"}
            )
            if should_enqueue:
                await self._enqueue_pending_if_useful(
                    obs=obs,
                    content_hash=hashes[obs.id],
                    noise_score=draft.noise_score,
                    confidence=draft.confidence,
                )

            verdict_norm = "BLOCK" if draft.verdict == "BLOCK" else "ALLOW"
            if verdict_norm == "BLOCK":
                blocked_count += 1
            elif obs.hwnd > 0 and obs.id.startswith(("win_", "vis_")):
                self.scene_hub.remove_by_hwnd(obs.hwnd)
            action = route_action(verdict=verdict_norm, source=obs.source, has_bbox=obs.bbox is not None)
            overlay_id = self._spawn_overlay_if_needed(
                obs,
                action,
                draft.category,
                draft.reason,
                censorship_mode=policy.censorship_mode,
            )

            if draft.write_cache:
                await asyncio.to_thread(
                    self.cache.put,
                    content_hash=hashes[obs.id],
                    verdict=verdict_norm,
                    noise_score=draft.noise_score,
                    confidence=draft.confidence,
                    category=draft.category,
                    reason=draft.reason,
                    layer=draft.layer,
                    ttl_sec=ttl_sec,
                )

            await asyncio.to_thread(
                self.event_log.log,
                source=obs.source,
                app_or_domain=obs.app_or_domain,
                url=obs.url,
                title=obs.title,
                verdict=verdict_norm,
                action=action,
                noise_score=draft.noise_score,
                confidence=draft.confidence,
                category=draft.category,
                reason=draft.reason,
                engine_layer=draft.layer,
                cache_hit=draft.cache_hit,
            )

            results.append(
                Decision(
                    id=obs.id,
                    verdict=verdict_norm,  # type: ignore[arg-type]
                    action=action,
                    noise_score=round(float(draft.noise_score), 3),
                    confidence=round(float(draft.confidence), 3),
                    category=draft.category,
                    reason=draft.reason,
                    layer=draft.layer,
                    cache_hit=draft.cache_hit,
                    overlay_id=overlay_id,
                    deferred=bool(draft.deferred),
                )
            )

        if blocked_count > 0 and self.data_hub is not None:
            self.data_hub.publish(
                HubEvent(
                    type="decision.blocked",
                    topic="decisions",
                    source="pipeline",
                    payload={"blocked_count": blocked_count, "total": len(results)},
                )
            )

        return results
