"""False-Positive Block Audit service (0-token local heuristics + optional gemini-decision-1 batch verification)."""

from __future__ import annotations

import asyncio
from typing import Any, Literal
from urllib.parse import urlparse

from zeronoise.core.application.memory import FeedbackService
from zeronoise.core.application.windows_services import EffectivePolicyStore
from zeronoise.core.domain.audit import deduplicate_similar_items, score_false_positive_risk
from zeronoise.core.domain.models import FalsePositiveCandidate, HubEvent, normalize_domain
from zeronoise.core.ports import (
    BudgetGuardPort,
    DataHubPort,
    DecisionCachePort,
    EngineRegistryPort,
    EventLogPort,
    RuleStorePort,
)


ResolutionType = Literal["whitelist_domain", "disable_rule", "confirm_block"]


class FalsePositiveAuditService:
    """Audits recent BLOCK decisions to catch and repair over-blocking in 1 click."""

    def __init__(
        self,
        *,
        policy_store: EffectivePolicyStore,
        event_log: EventLogPort,
        rule_store: RuleStorePort,
        cache: DecisionCachePort,
        feedback_service: FeedbackService,
        engines: EngineRegistryPort,
        data_hub: DataHubPort | None = None,
        budget_guard: BudgetGuardPort | None = None,
    ) -> None:
        self.policy_store = policy_store
        self.event_log = event_log
        self.rule_store = rule_store
        self.cache = cache
        self.feedback_service = feedback_service
        self.engines = engines
        self.data_hub = data_hub
        self.budget_guard = budget_guard

    async def scan(
        self,
        *,
        limit: int = 150,
        min_risk: float = 0.25,
        include_resolved: bool = False,
        use_ai: bool = False,
        publish_event: bool = True,
    ) -> dict[str, Any]:
        policy = self.policy_store.get_policy()
        blocks, rules, allow_counts = await asyncio.gather(
            asyncio.to_thread(self.event_log.list_blocks, limit=limit, include_resolved=include_resolved),
            asyncio.to_thread(self.rule_store.list_rules, enabled_only=False),
            asyncio.to_thread(self.event_log.domain_allow_counts, 500),
        )

        # Count recent blocks matched by dynamic domain rules to catch runaway agent_auto bursts
        rule_block_counts: dict[int, int] = {}
        dom_rules = [r for r in rules if r.enabled and r.kind in {"blocked_domain", "hard_block_domain"}]
        for ev in blocks:
            dom = normalize_domain(str(ev.get("app_or_domain") or "")) or str(ev.get("app_or_domain") or "").lower()
            for r in dom_rules:
                rv = (r.value or "").strip().lower()
                if dom and rv and (dom == rv or dom.endswith(f".{rv}")):
                    rule_block_counts[r.id] = rule_block_counts.get(r.id, 0) + 1
                    break

        flagged: list[FalsePositiveCandidate] = []
        for ev in blocks:
            risk, signals, suggested, rule_id = score_false_positive_risk(
                ev,
                allowed_topics=policy.allowed_topics,
                rules=rules,
                domain_allow_counts=allow_counts,
                rule_block_counts=rule_block_counts,
            )
            if risk < float(min_risk):
                continue
            flagged.append(
                FalsePositiveCandidate(
                    event_id=int(ev["id"]),
                    ts=float(ev["ts"]),
                    source=str(ev["source"]),
                    app_or_domain=str(ev["app_or_domain"]),
                    url=str(ev["url"]),
                    title=str(ev["title"]),
                    action=str(ev["action"]),
                    category=str(ev["category"]),
                    reason=str(ev["reason"]),
                    engine_layer=str(ev["engine_layer"]),
                    noise_score=float(ev["noise_score"]),
                    confidence=float(ev["confidence"]),
                    fp_risk_score=risk,
                    signals=signals,
                    suggested_action=suggested,
                    matched_rule_id=rule_id,
                    audit_status=str(ev.get("audit_status") or ""),
                )
            )

        flagged.sort(key=lambda c: (c.fp_risk_score, -c.confidence, c.ts), reverse=True)
        raw_flagged_count = len(flagged)

        clusters = deduplicate_similar_items(
            flagged,
            key_fn=lambda c: c.app_or_domain or c.source,
            text_fn=lambda c: c.title or c.reason or c.url,
            id_fn=lambda c: c.event_id,
            threshold=0.78,
        )
        deduped: list[FalsePositiveCandidate] = []
        for cl in clusters:
            rep = cl["item"]
            deduped.append(
                FalsePositiveCandidate(
                    event_id=rep.event_id,
                    ts=rep.ts,
                    source=rep.source,
                    app_or_domain=rep.app_or_domain,
                    url=rep.url,
                    title=rep.title,
                    action=rep.action,
                    category=rep.category,
                    reason=rep.reason,
                    engine_layer=rep.engine_layer,
                    noise_score=rep.noise_score,
                    confidence=rep.confidence,
                    fp_risk_score=rep.fp_risk_score,
                    signals=rep.signals,
                    suggested_action=rep.suggested_action,
                    matched_rule_id=rep.matched_rule_id,
                    audit_status=rep.audit_status,
                    ai_fp_probability=rep.ai_fp_probability,
                    ai_confidence=rep.ai_confidence,
                    ai_fix=rep.ai_fix,
                    occurrences=int(cl["occurrences"]),
                    similar_event_ids=list(cl["similar_ids"]),
                )
            )
        flagged = deduped

        ai_used = False
        profile = policy.active_profile()
        engine = self.engines.get(profile.provider)
        if (
            use_ai
            and flagged
            and engine.is_configured()
            and hasattr(engine, "audit_false_positives_batch")
            and (self.budget_guard is None or not self.budget_guard.is_local_only())
        ):
            ai_map = await engine.audit_false_positives_batch(  # type: ignore[attr-defined]
                [c.to_dict() for c in flagged[:40]],
                policy=policy,
                profile=profile,
            )
            if ai_map:
                ai_used = True
                enriched: list[FalsePositiveCandidate] = []
                for c in flagged:
                    ai = ai_map.get(c.event_id)
                    if ai is not None:
                        ai_p = float(ai.get("ai_fp_probability", 0.5))
                        ai_c = float(ai.get("ai_confidence", 0.75))
                        ai_fix = str(ai.get("ai_fix") or "keep_block")
                        blended = max(0.0, min(1.0, 0.55 * c.fp_risk_score + 0.45 * ai_p))
                        suggested = (
                            ai_fix
                            if ai_fix in {"whitelist_domain", "disable_rule"}
                            else c.suggested_action
                        )
                        enriched.append(
                            FalsePositiveCandidate(
                                event_id=c.event_id,
                                ts=c.ts,
                                source=c.source,
                                app_or_domain=c.app_or_domain,
                                url=c.url,
                                title=c.title,
                                action=c.action,
                                category=c.category,
                                reason=c.reason,
                                engine_layer=c.engine_layer,
                                noise_score=c.noise_score,
                                confidence=c.confidence,
                                fp_risk_score=blended,
                                signals=c.signals,
                                suggested_action=suggested,
                                matched_rule_id=c.matched_rule_id,
                                audit_status=c.audit_status,
                                ai_fp_probability=ai_p,
                                ai_confidence=ai_c,
                                ai_fix=ai_fix,
                                occurrences=c.occurrences,
                                similar_event_ids=c.similar_event_ids,
                            )
                        )
                    else:
                        enriched.append(c)
                enriched.sort(key=lambda c: (c.fp_risk_score, c.ts), reverse=True)
                flagged = enriched

        result = {
            "scanned_blocks": len(blocks),
            "suspicious_count": len(flagged),
            "raw_flagged_count": raw_flagged_count,
            "ai_used": ai_used,
            "candidates": [c.to_dict() for c in flagged],
        }
        if self.data_hub is not None and publish_event:
            self.data_hub.publish(
                HubEvent(
                    type="audit.fp_updated",
                    topic="audit",
                    source="fp_audit",
                    payload={"scanned_blocks": len(blocks), "suspicious_count": len(flagged), "ai_used": ai_used},
                )
            )
        return result

    async def resolve(
        self,
        *,
        event_id: int,
        resolution: ResolutionType,
        rule_id: int | None = None,
        extra_event_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        ev = await asyncio.to_thread(self.event_log.get_event, int(event_id))
        if ev is None:
            raise KeyError(f"Event {event_id} not found")

        dom = normalize_domain(str(ev.get("app_or_domain") or ""))
        if not dom and ev.get("url"):
            dom = normalize_domain(urlparse(str(ev["url"])).hostname or "")

        target_ids: set[int] = {int(event_id)}
        for raw_eid in extra_event_ids or []:
            try:
                eid_int = int(raw_eid)
                if eid_int > 0:
                    target_ids.add(eid_int)
            except (TypeError, ValueError):
                continue

        details: dict[str, Any] = {"event_id": int(event_id), "resolution": resolution}
        cache_cleared = 0

        if resolution == "whitelist_domain":
            if not dom:
                raise ValueError("Cannot whitelist domain: event has no valid domain")
            rule = await asyncio.to_thread(
                self.rule_store.add_rule,
                kind="allowed_domain",
                value=dom,
                origin="fp_audit",
                confidence=1.0,
                reason=f"Исправление ложной блокировки #{event_id}",
            )
            cache_cleared = await asyncio.to_thread(self.cache.clear)
            fb_text = str(ev.get("title") or dom).strip()
            if fb_text:
                await self.feedback_service.add_feedback(
                    text=fb_text,
                    domain=dom,
                    desired_action="ALLOW",
                )
            for eid in sorted(target_ids):
                await asyncio.to_thread(self.event_log.set_audit_status, eid, "confirmed_fp")
            details["rule"] = rule.to_dict()
            details["audit_status"] = "confirmed_fp"

        elif resolution == "disable_rule":
            target_rule_id = rule_id
            if target_rule_id is None:
                rules = await asyncio.to_thread(self.rule_store.list_rules, enabled_only=True)
                _, _, _, matched_id = score_false_positive_risk(
                    ev,
                    allowed_topics=self.policy_store.get_policy().allowed_topics,
                    rules=rules,
                    domain_allow_counts={},
                )
                target_rule_id = matched_id
            if target_rule_id is None:
                raise ValueError("No matching DB rule found to disable; use whitelist_domain instead")
            ok = await asyncio.to_thread(self.rule_store.set_rule_enabled, int(target_rule_id), False)
            if not ok:
                raise KeyError(f"Rule {target_rule_id} not found")
            cache_cleared = await asyncio.to_thread(self.cache.clear)
            fb_text = str(ev.get("title") or dom).strip()
            if fb_text:
                await self.feedback_service.add_feedback(
                    text=fb_text,
                    domain=dom,
                    desired_action="ALLOW",
                )
            for eid in sorted(target_ids):
                await asyncio.to_thread(self.event_log.set_audit_status, eid, "confirmed_fp")
            details["disabled_rule_id"] = int(target_rule_id)
            details["audit_status"] = "confirmed_fp"

        elif resolution == "confirm_block":
            fb_text = str(ev.get("title") or dom).strip()
            if fb_text:
                await self.feedback_service.add_feedback(
                    text=fb_text,
                    domain=dom,
                    desired_action="BLOCK",
                )
            for eid in sorted(target_ids):
                await asyncio.to_thread(self.event_log.set_audit_status, eid, "confirmed_tp")
            details["audit_status"] = "confirmed_tp"
        else:
            raise ValueError(f"Unsupported resolution: {resolution!r}")

        details["resolved_event_ids"] = sorted(target_ids)
        details["cache_cleared"] = cache_cleared
        if self.data_hub is not None:
            self.data_hub.publish(
                HubEvent(type="audit.fp_resolved", topic="audit", source="fp_audit", payload=details)
            )
            if resolution in {"whitelist_domain", "disable_rule"}:
                self.data_hub.publish(
                    HubEvent(type="rules.updated", topic="rules", source="fp_audit", payload=details)
                )
                self.data_hub.publish(
                    HubEvent(
                        type="policy.updated",
                        topic="policy",
                        source="fp_audit",
                        payload=self.policy_store.get_policy().to_dict(),
                    )
                )
        return details
