"""Stateful single-session Exploration Graph (gather_context -> reason -> stage_actions -> apply/rollback).

Pure core/application module: zero framework/adapter imports; all model calls go through ModelRouterPort
and all prompts come from PromptRegistryPort (config/prompts.yaml).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import json
import secrets
import threading
import time
from typing import TYPE_CHECKING, Any

from zeronoise.core.domain.models import (
    HubEvent,
    VALID_RULE_KINDS,
    extract_enabled_window_region_rules,
    format_window_region_rule,
    normalize_domain,
)
from zeronoise.core.ports import (
    ConfigControlPort,
    DataHubPort,
    DecisionCachePort,
    EventLogPort,
    InspectionStorePort,
    LLMMessage,
    LLMRequest,
    ModelRouterPort,
    PolicyStorePort,
    PromptRegistryPort,
    RuleStorePort,
)

if TYPE_CHECKING:
    from zeronoise.core.application.memory import FeedbackService, SemanticMemoryService


_VALID_ACTION_TYPES = frozenset(
    {
        "add_rule",
        "remove_rule",
        "block_region",
        "add_semantic_example",
        "update_prompt",
        "update_policy_profile",
    }
)
_MAX_SESSION_MESSAGES = 24
_MAX_IMAGES_PER_TURN = 2
_MAX_STAGED_ACTIONS = 36
_BROWSER_REGION_FORBIDDEN = frozenset(
    {
        "browser.exe",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
        "arc.exe",
        "waterfox.exe",
        "librewolf.exe",
        "msedgewebview2.exe",
    }
)


@dataclass
class ExploreSessionState:
    """In-memory state scoped strictly to one exploration session."""

    session_id: str = field(default_factory=lambda: f"exp_{secrets.token_hex(4)}")
    created_at: float = field(default_factory=time.time)
    messages: list[dict[str, Any]] = field(default_factory=list)
    staged_actions: dict[str, dict[str, Any]] = field(default_factory=dict)
    applied_history: list[dict[str, Any]] = field(default_factory=list)


def _extract_json_object(raw_text: str) -> dict[str, Any] | None:
    txt = (raw_text or "").strip()
    if not txt:
        return None
    if txt.startswith("```"):
        lines = txt.splitlines()
        if len(lines) >= 3:
            txt = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(txt)
        if isinstance(parsed, dict):
            return parsed
    except ValueError:
        pass
    start = txt.find("{")
    end = txt.rfind("}")
    if start >= 0 and end > start:
        try:
            parsed = json.loads(txt[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
    return None


class ExploreSessionGraph:
    """Four-node state graph powering interactive Alt-select AI exploration with reversible session memory."""

    def __init__(
        self,
        *,
        model_router: ModelRouterPort,
        prompt_store: PromptRegistryPort,
        policy_store: PolicyStorePort,
        config_control: ConfigControlPort,
        rule_store: RuleStorePort,
        inspection_store: InspectionStorePort,
        event_log: EventLogPort,
        cache: DecisionCachePort,
        feedback_service: FeedbackService,
        semantic_service: SemanticMemoryService | None = None,
        data_hub: DataHubPort | None = None,
    ) -> None:
        self.model_router = model_router
        self.prompt_store = prompt_store
        self.policy_store = policy_store
        self.config_control = config_control
        self.rule_store = rule_store
        self.inspection_store = inspection_store
        self.event_log = event_log
        self.cache = cache
        self.feedback_service = feedback_service
        self.semantic_service = semantic_service
        self.data_hub = data_hub
        self._lock = threading.RLock()
        self._state = ExploreSessionState()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            st = self._state
            return {
                "session_id": st.session_id,
                "created_at": st.created_at,
                "messages": list(st.messages),
                "staged_actions": list(st.staged_actions.values()),
                "applied_count": len(st.applied_history),
                "applied_history": [
                    {
                        "action_id": a.get("action_id", ""),
                        "action": a.get("action", ""),
                        "label": a.get("label", ""),
                    }
                    for a in st.applied_history
                ],
            }

    def reset_session(self, *, clear_samples: bool = False) -> dict[str, Any]:
        if clear_samples:
            self.inspection_store.clear_samples()
        with self._lock:
            self._state = ExploreSessionState()
        return self.snapshot()

    # --- Node 1: Gather live context (Alt-picked blocks + active rules + recent blocks) ---

    async def _node_gather_context(self, *, include_images: bool = True) -> dict[str, Any]:
        policy = self.policy_store.get_policy()
        samples = await asyncio.to_thread(self.inspection_store.list_samples, limit=12)
        rules = await asyncio.to_thread(self.rule_store.list_rules, enabled_only=False)
        recent_blocks = await asyncio.to_thread(self.event_log.list_blocks, limit=12, include_resolved=True)

        samples_lines: list[str] = []
        sample_by_id: dict[int, Any] = {}
        images: list[tuple[str, str]] = []
        for s in samples:
            sample_by_id[s.id] = s
            label = (s.uia_name or s.uia_control_type or "блок")[:120]
            samples_lines.append(
                f"- sample_id={s.id} | app={s.process_name} | window={s.window_title[:60]!r} "
                f"| uia={s.uia_control_type}:{label!r} | box=({s.pixel_x},{s.pixel_y},{s.pixel_w}x{s.pixel_h}) "
                f"| rel=({s.rx:.3f},{s.ry:.3f},{s.rw:.3f},{s.rh:.3f})"
            )
            if include_images and s.crop_b64 and len(images) < _MAX_IMAGES_PER_TURN:
                images.append(("image/png", s.crop_b64))

        rules_lines: list[str] = []
        for r in rules[:40]:
            flag = "on" if r.enabled else "paused"
            rules_lines.append(f"- rule_id={r.id} [{flag}] {r.kind}: {r.value[:120]}")

        blocks_lines: list[str] = []
        for b in recent_blocks[:10]:
            blocks_lines.append(
                f"- [{b.get('category', '')}] {b.get('app_or_domain', '')}: {str(b.get('title', ''))[:90]} "
                f"({b.get('engine_layer', '')})"
            )

        return {
            "policy": policy,
            "samples": samples,
            "sample_by_id": sample_by_id,
            "rules": rules,
            "images": tuple(images),
            "samples_block": "\n".join(samples_lines) if samples_lines else "Пока не выбрано (пользователь может зажать Alt и кликнуть блок).",
            "rules_block": "\n".join(rules_lines) if rules_lines else "Нет активных правил.",
            "recent_blocks_block": "\n".join(blocks_lines) if blocks_lines else "Пока нет блокировок.",
        }

    # --- Node 2: Reason with ModelRouter using YAML prompts + session memory ---

    async def _node_reason(
        self,
        *,
        user_message: str,
        ctx: dict[str, Any],
        history: list[dict[str, Any]],
    ) -> dict[str, Any]:
        policy = ctx["policy"]
        profile = policy.active_profile()

        if not self.model_router.is_configured("llm"):
            return {
                "reply": (
                    f"LLM-провайдер ({self.model_router.active_provider()}) не настроен — укажите API-ключ "
                    "во вкладке «Настройки», чтобы общаться с ИИ в режиме исследования."
                ),
                "proposed_actions": [],
                "provider": self.model_router.active_provider(),
                "model": "",
                "latency_ms": 0.0,
                "error": "llm_not_configured",
            }

        system_prompt = self.prompt_store.render("explore", "system")
        user_prompt = self.prompt_store.render(
            "explore",
            "context_template",
            mode=policy.mode,
            custom_prompt=(policy.custom_prompt or "(пусто)")[:400],
            blocked_categories=", ".join(policy.blocked_categories[:20]) or "(пусто)",
            allowed_topics=", ".join(policy.allowed_topics[:20]) or "(пусто)",
            samples_block=ctx["samples_block"],
            rules_block=ctx["rules_block"],
            recent_blocks_block=ctx["recent_blocks_block"],
            user_message=user_message,
        )

        llm_messages: list[LLMMessage] = []
        for msg in history[-8:]:
            role = "assistant" if msg.get("role") == "assistant" else "user"
            txt = str(msg.get("text") or "").strip()
            if txt:
                llm_messages.append(LLMMessage(role=role, text=txt[:1200]))
        llm_messages.append(LLMMessage(role="user", text=user_prompt, images=ctx["images"]))

        req = LLMRequest(
            messages=llm_messages,
            system_instruction=system_prompt,
            model=profile.vision_model if ctx["images"] else (profile.text_model or profile.decision_model),
            temperature=0.2,
            json_mode=True,
            thinking_level=profile.thinking_level,
            thinking_budget=profile.thinking_budget,
        )
        t0 = time.perf_counter()
        try:
            resp = await self.model_router.generate(req)
        except Exception as exc:
            return {
                "reply": f"Ошибка обращения к ИИ: {exc}",
                "proposed_actions": [],
                "provider": self.model_router.active_provider(),
                "model": req.model,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "error": str(exc),
            }

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        parsed = _extract_json_object(resp.text)
        if parsed is None:
            return {
                "reply": (resp.text or "").strip() or "ИИ вернул пустой ответ.",
                "proposed_actions": [],
                "provider": resp.provider,
                "model": resp.model,
                "latency_ms": latency_ms,
                "error": "",
            }

        reply_txt = str(parsed.get("reply") or "").strip() or "Готово. Проверьте предложенные действия."
        raw_actions = parsed.get("proposed_actions")
        actions = raw_actions if isinstance(raw_actions, list) else []
        return {
            "reply": reply_txt,
            "proposed_actions": actions,
            "provider": resp.provider,
            "model": resp.model,
            "latency_ms": latency_ms,
            "error": "",
        }

    # --- Node 3: Validate & stage proposed actions (safe preview before mutating policy) ---

    def _validate_and_stage_actions(
        self,
        raw_actions: list[Any],
        *,
        sample_by_id: dict[int, Any],
    ) -> list[dict[str, Any]]:
        net_cfg = self.config_control.get_network()
        staged: list[dict[str, Any]] = []

        for item in raw_actions[:_MAX_STAGED_ACTIONS]:
            if not isinstance(item, dict):
                continue
            act_type = str(item.get("action") or "").strip()
            if act_type not in _VALID_ACTION_TYPES:
                continue
            params = item.get("params") if isinstance(item.get("params"), dict) else {}
            label = str(item.get("label") or "").strip()[:140]
            clean_params: dict[str, Any] = {}

            if act_type == "add_rule":
                kind = str(params.get("kind") or "").strip()
                val = str(params.get("value") or "").strip()
                if kind not in VALID_RULE_KINDS or not val:
                    continue
                if kind in {"hard_block_domain", "blocked_domain", "allowed_domain"}:
                    val = normalize_domain(val) or val.lower()
                if kind in {"hard_block_domain", "blocked_domain"} and net_cfg.is_sni_bypassed(val):
                    continue
                clean_params = {
                    "kind": kind,
                    "value": val[:240],
                    "reason": str(params.get("reason") or "Предложено в режиме исследования")[:200],
                }
                if not label:
                    label = f"Добавить правило {kind}: {val[:60]}"

            elif act_type == "remove_rule":
                try:
                    rid = int(params.get("rule_id"))
                except (TypeError, ValueError):
                    continue
                if rid <= 0:
                    continue
                clean_params = {"rule_id": rid}
                if not label:
                    label = f"Удалить правило #{rid}"

            elif act_type == "block_region":
                try:
                    sid = int(params.get("sample_id"))
                except (TypeError, ValueError):
                    continue
                sample = sample_by_id.get(sid)
                if sample is None:
                    continue
                proc_low = str(sample.process_name or "").strip().lower()
                browser_procs = _BROWSER_REGION_FORBIDDEN | {
                    str(p or "").strip().lower() for p in (getattr(net_cfg, "target_browser_processes", None) or [])
                }
                # Never create static Win32 coordinate rectangles on web browsers (scrolls & affects all tabs!)
                if proc_low in browser_procs:
                    continue
                scope = "messages" if str(params.get("scope") or "messages").strip().lower() == "messages" else "region"
                title_contains = str(params.get("title_contains") or "").strip()[:120]
                if scope == "region" and (float(sample.rw) * float(sample.rh)) >= 0.55 and not title_contains:
                    continue
                reg_label = str(params.get("label") or sample.uia_name or sample.uia_control_type or "область")[:60]
                clean_params = {
                    "sample_id": sid,
                    "process": sample.process_name,
                    "title_contains": title_contains,
                    "rx": float(sample.rx),
                    "ry": float(sample.ry),
                    "rw": float(sample.rw),
                    "rh": float(sample.rh),
                    "scope": scope,
                    "label": reg_label,
                }
                if not label:
                    scope_ru = "сообщения в области" if scope == "messages" else "вся область"
                    label = f"Скрывать {scope_ru} ({sample.process_name}: {reg_label})"

            elif act_type == "add_semantic_example":
                txt = str(params.get("text") or "").strip()
                desired = str(params.get("desired_action") or "BLOCK").strip().upper()
                if not txt or desired not in {"BLOCK", "ALLOW"}:
                    continue
                clean_params = {
                    "text": txt[:400],
                    "domain": str(params.get("domain") or "").strip()[:120],
                    "desired_action": desired,
                }
                if not label:
                    label = f"Семантика ({desired}): {txt[:60]}"

            elif act_type == "update_prompt":
                cp = str(params.get("custom_prompt") or "").strip()
                if not cp:
                    continue
                clean_params = {"custom_prompt": cp[:1200]}
                if not label:
                    label = f"Обновить инструкцию ИИ: {cp[:60]}"

            elif act_type == "update_policy_profile":
                patch_p: dict[str, Any] = {}
                if "custom_prompt" in params and params.get("custom_prompt") is not None:
                    patch_p["custom_prompt"] = str(params.get("custom_prompt") or "").strip()[:1200]
                if isinstance(params.get("blocked_categories"), list):
                    patch_p["blocked_categories"] = [
                        str(x).strip()[:80] for x in params["blocked_categories"] if str(x or "").strip()
                    ][:24]
                if isinstance(params.get("allowed_topics"), list):
                    patch_p["allowed_topics"] = [
                        str(x).strip()[:80] for x in params["allowed_topics"] if str(x or "").strip()
                    ][:24]
                if not patch_p:
                    continue
                clean_params = patch_p
                if not label:
                    cats = ", ".join(patch_p.get("blocked_categories") or [])[:50]
                    label = f"Обновить профиль ИИ ({cats or patch_p.get('custom_prompt', '')[:50]})"

            action_id = f"act_{secrets.token_hex(4)}"
            entry = {
                "action_id": action_id,
                "action": act_type,
                "label": label,
                "params": clean_params,
                "applied": False,
            }
            staged.append(entry)

        return staged

    # --- Public Graph Entry Point: Chat Turn ---

    async def chat(self, message: str, *, include_images: bool = True) -> dict[str, Any]:
        clean_msg = (message or "").strip()
        if not clean_msg:
            raise ValueError("Сообщение не может быть пустым")

        with self._lock:
            history_copy = list(self._state.messages)

        # Step 1: gather_context
        ctx = await self._node_gather_context(include_images=include_images)
        # Step 2: reason
        reasoned = await self._node_reason(user_message=clean_msg, ctx=ctx, history=history_copy)
        # Step 3: stage_actions
        staged = self._validate_and_stage_actions(
            reasoned["proposed_actions"],
            sample_by_id=ctx["sample_by_id"],
        )

        now = time.time()
        with self._lock:
            st = self._state
            st.messages.append({"role": "user", "text": clean_msg, "ts": now})
            st.messages.append(
                {
                    "role": "assistant",
                    "text": reasoned["reply"],
                    "ts": time.time(),
                    "proposed_actions": staged,
                    "provider": reasoned["provider"],
                    "model": reasoned["model"],
                    "latency_ms": reasoned["latency_ms"],
                }
            )
            if len(st.messages) > _MAX_SESSION_MESSAGES:
                st.messages = st.messages[-_MAX_SESSION_MESSAGES:]
            for act in staged:
                st.staged_actions[act["action_id"]] = act
            session_id = st.session_id
            applied_count = len(st.applied_history)

        return {
            "session_id": session_id,
            "reply": reasoned["reply"],
            "proposed_actions": staged,
            "provider": reasoned["provider"],
            "model": reasoned["model"],
            "latency_ms": reasoned["latency_ms"],
            "samples_count": len(ctx["samples"]),
            "rules_count": len(ctx["rules"]),
            "applied_count": applied_count,
        }

    # --- Node 4: Apply staged actions + full session rollback ---

    def _publish_rules_changed(self, payload: dict[str, Any]) -> None:
        if self.data_hub is None:
            return
        enriched = dict(payload)
        policy = self.policy_store.get_policy()
        sem_count = (
            int((self.semantic_service.metrics() or {}).get("total_vectors") or 0)
            if self.semantic_service is not None
            else 0
        )
        enriched["window_region_rules"] = extract_enabled_window_region_rules(
            self.rule_store.list_rules(enabled_only=True)
        )
        enriched["policy"] = {
            "mode": policy.mode,
            "censorship_mode": policy.censorship_mode,
            "blocked_keywords": list(policy.domains.blocked_keywords),
            "blocked_apps": list(policy.domains.blocked_apps),
            "blocked_title_regexes": list(policy.domains.blocked_title_regexes),
            "blocked_channels": list(policy.domains.blocked_channels),
            "blocked_domains": list(policy.domains.blocked_domains),
            "hard_block_domains": list(policy.domains.hard_block_domains),
            "blocked_categories": list(policy.blocked_categories),
            "allowed_topics": list(policy.allowed_topics),
            "custom_prompt": policy.custom_prompt,
            "semantic_vectors_count": sem_count,
        }
        self.data_hub.publish(HubEvent(type="rules.updated", topic="rules", source="explore", payload=enriched))

    async def apply_actions(self, action_ids: list[str] | None = None) -> dict[str, Any]:
        with self._lock:
            st = self._state
            if action_ids:
                targets = [st.staged_actions[aid] for aid in action_ids if aid in st.staged_actions and not st.staged_actions[aid].get("applied")]
            else:
                targets = [a for a in st.staged_actions.values() if not a.get("applied")]

        applied: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        rules_mutated = False
        topics_mutated = False

        for act in targets:
            aid = act["action_id"]
            atype = act["action"]
            params = act["params"]
            try:
                if atype == "add_rule":
                    entry = await asyncio.to_thread(
                        self.rule_store.add_rule,
                        kind=params["kind"],
                        value=params["value"],
                        origin="user",
                        confidence=1.0,
                        reason=params.get("reason") or "Режим исследования",
                    )
                    undo_rec = {
                        "action_id": aid,
                        "action": atype,
                        "label": act["label"],
                        "undo_type": "delete_rule",
                        "rule_id": entry.id,
                    }
                    rules_mutated = True

                elif atype == "remove_rule":
                    existing = [
                        r for r in await asyncio.to_thread(self.rule_store.list_rules, enabled_only=False)
                        if r.id == int(params["rule_id"])
                    ]
                    if not existing:
                        errors.append({"action_id": aid, "error": f"Правило #{params['rule_id']} не найдено"})
                        continue
                    old = existing[0]
                    await asyncio.to_thread(self.rule_store.delete_rule, old.id)
                    undo_rec = {
                        "action_id": aid,
                        "action": atype,
                        "label": act["label"],
                        "undo_type": "recreate_rule",
                        "rule_backup": {
                            "kind": old.kind,
                            "value": old.value,
                            "origin": old.origin,
                            "confidence": old.confidence,
                            "reason": old.reason,
                        },
                    }
                    rules_mutated = True

                elif atype == "block_region":
                    val_json = format_window_region_rule(
                        process=params["process"],
                        title_contains=params.get("title_contains", ""),
                        rx=params["rx"],
                        ry=params["ry"],
                        rw=params["rw"],
                        rh=params["rh"],
                        scope=params.get("scope", "messages"),
                        label=params.get("label", "область"),
                    )
                    entry = await asyncio.to_thread(
                        self.rule_store.add_rule,
                        kind="blocked_window_region",
                        value=val_json,
                        origin="user",
                        confidence=1.0,
                        reason=f"Режим исследования ({params.get('scope', 'messages')})",
                    )
                    undo_rec = {
                        "action_id": aid,
                        "action": atype,
                        "label": act["label"],
                        "undo_type": "delete_rule",
                        "rule_id": entry.id,
                    }
                    rules_mutated = True

                elif atype == "add_semantic_example":
                    fb_res = await self.feedback_service.add_feedback(
                        text=params["text"],
                        domain=params.get("domain", ""),
                        desired_action=params["desired_action"],
                    )
                    vid = fb_res.get("vector_id")
                    if vid is None:
                        errors.append({"action_id": aid, "error": str(fb_res.get("reason") or "Не удалось добавить вектор")})
                        continue
                    undo_rec = {
                        "action_id": aid,
                        "action": atype,
                        "label": act["label"],
                        "undo_type": "undo_feedback",
                        "vector_id": int(vid),
                    }
                    rules_mutated = True

                elif atype == "update_prompt":
                    prev_prompt = self.policy_store.get_policy().custom_prompt
                    self.policy_store.update_policy({"custom_prompt": params["custom_prompt"]})
                    undo_rec = {
                        "action_id": aid,
                        "action": atype,
                        "label": act["label"],
                        "undo_type": "restore_prompt",
                        "prev_prompt": prev_prompt,
                    }
                    rules_mutated = True

                elif atype == "update_policy_profile":
                    cur_pol = self.policy_store.get_policy()
                    patch_pol: dict[str, Any] = {}
                    if "custom_prompt" in params:
                        patch_pol["custom_prompt"] = str(params["custom_prompt"])
                    if "blocked_categories" in params:
                        patch_pol["blocked_categories"] = list(params["blocked_categories"])
                        topics_mutated = True
                    if "allowed_topics" in params:
                        patch_pol["allowed_topics"] = list(params["allowed_topics"])
                        topics_mutated = True
                    if not patch_pol:
                        continue
                    self.policy_store.update_policy(patch_pol)
                    undo_rec = {
                        "action_id": aid,
                        "action": atype,
                        "label": act["label"],
                        "undo_type": "restore_policy_profile",
                        "prev_profile": {
                            "custom_prompt": cur_pol.custom_prompt,
                            "blocked_categories": list(cur_pol.blocked_categories),
                            "allowed_topics": list(cur_pol.allowed_topics),
                        },
                    }
                    rules_mutated = True

                else:
                    continue

                with self._lock:
                    act["applied"] = True
                    self._state.applied_history.append(undo_rec)
                applied.append({"action_id": aid, "action": atype, "label": act["label"]})
            except Exception as exc:
                errors.append({"action_id": aid, "error": str(exc)})

        if topics_mutated and self.semantic_service is not None and self.model_router.is_configured("embedding"):
            try:
                cur_pol = self.policy_store.get_policy()
                await self.semantic_service.ensure_topic_seeds(
                    policy=cur_pol,
                    profile=cur_pol.active_profile(),
                    model_router=self.model_router,
                )
            except Exception:
                pass

        if rules_mutated:
            await asyncio.to_thread(self.cache.clear)
            self._publish_rules_changed({"explore_applied": len(applied)})

        with self._lock:
            applied_count = len(self._state.applied_history)
            session_id = self._state.session_id

        return {
            "session_id": session_id,
            "applied": applied,
            "errors": errors,
            "applied_count": applied_count,
        }

    async def rollback_session(self) -> dict[str, Any]:
        with self._lock:
            history = list(reversed(self._state.applied_history))
            self._state.applied_history.clear()
            for act in self._state.staged_actions.values():
                act["applied"] = False
            session_id = self._state.session_id

        rolled_back = 0
        rules_mutated = False
        for rec in history:
            utype = rec.get("undo_type")
            try:
                if utype == "delete_rule":
                    if await asyncio.to_thread(self.rule_store.delete_rule, int(rec["rule_id"])):
                        rolled_back += 1
                        rules_mutated = True
                elif utype == "recreate_rule":
                    bk = rec["rule_backup"]
                    await asyncio.to_thread(
                        self.rule_store.add_rule,
                        kind=bk["kind"],
                        value=bk["value"],
                        origin=bk.get("origin", "user"),
                        confidence=float(bk.get("confidence", 1.0)),
                        reason=bk.get("reason", "Откат исследования"),
                    )
                    rolled_back += 1
                    rules_mutated = True
                elif utype == "undo_feedback":
                    if await self.feedback_service.undo_feedback(int(rec["vector_id"])) is not None:
                        rolled_back += 1
                        rules_mutated = True
                elif utype == "restore_prompt":
                    self.policy_store.update_policy({"custom_prompt": str(rec.get("prev_prompt", ""))})
                    rolled_back += 1
                    rules_mutated = True
                elif utype == "restore_policy_profile":
                    prev_p = rec.get("prev_profile") if isinstance(rec.get("prev_profile"), dict) else {}
                    self.policy_store.update_policy(
                        {
                            "custom_prompt": str(prev_p.get("custom_prompt", "")),
                            "blocked_categories": list(prev_p.get("blocked_categories") or []),
                            "allowed_topics": list(prev_p.get("allowed_topics") or []),
                        }
                    )
                    rolled_back += 1
                    rules_mutated = True
            except Exception:
                pass

        if rules_mutated:
            await asyncio.to_thread(self.cache.clear)
            self._publish_rules_changed({"explore_rollback": rolled_back})

        return {
            "session_id": session_id,
            "rolled_back": rolled_back,
            "applied_count": 0,
        }
