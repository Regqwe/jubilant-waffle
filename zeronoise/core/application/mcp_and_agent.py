"""ZeroNoise MCP Server and OpenClaw-style Google Moderator Agent service."""

from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any
from urllib.parse import urlparse

from zeronoise.core.application.audit import FalsePositiveAuditService
from zeronoise.core.application.budget import BudgetGuardService
from zeronoise.core.application.discovery import RuleDiscoveryService
from zeronoise.core.application.memory import FeedbackService
from zeronoise.core.application.windows_services import (
    EffectivePolicyStore,
    HygieneService,
    NotificationService,
)
from zeronoise.core.domain.models import (
    HubEvent,
    Observation,
    format_window_region_rule,
    hash_observation,
    normalize_domain,
    parse_window_region_rule,
)
from zeronoise.core.ports import (
    AgentMemoryPort,
    ConfigControlPort,
    DataHubPort,
    DecisionCachePort,
    EngineRegistryPort,
    EventLogPort,
    NotificationDigestPort,
    RuleStorePort,
    SceneHubPort,
)


_VALID_RULE_KINDS = frozenset(
    {
        "hard_block_domain",
        "blocked_domain",
        "allowed_domain",
        "blocked_url_pattern",
        "blocked_keyword",
        "blocked_window_region",
    }
)
_VALID_FILTER_MODES = frozenset({"focus", "balanced", "paused"})
_VALID_CENSOR_MODES = frozenset({"off", "soft_blur", "strict_hide", "focus_full"})
_VALID_AGENT_MODES = frozenset({"sleep", "assist", "active"})
_VALID_SHELL_THEMES = frozenset({"newyear_glass", "minimal_glass", "off"})
_VALID_SECTIONS = frozenset({"network", "windows", "agent", "budget"})

_DEV_ALLOW_HINTS = (
    "github.com",
    "docs.python.org",
    "learn.microsoft.com",
    "developer.mozilla.org",
    "arxiv.org",
    "stackoverflow.com",
    "pypi.org",
)
_NOISE_HINT_WORDS = (
    "реклам",
    "промокод",
    "скидк",
    "казино",
    "ставк",
    "скандал",
    "шок",
    "erid:",
    "sponsored",
    "breaking news",
)


class ZeroNoiseMcpServer:
    """In-core MCP server exposing ZeroNoise data streams, rules, workers, and hygiene as MCP tools/resources."""

    PROTOCOL_VERSION = "2025-03-26"
    SERVER_INFO = {"name": "zeronoise-mcp", "version": "0.3.0"}

    def __init__(
        self,
        *,
        config_control: ConfigControlPort,
        effective_policy_store: EffectivePolicyStore,
        rule_store: RuleStorePort,
        cache: DecisionCachePort,
        event_log: EventLogPort,
        data_hub: DataHubPort,
        scene_hub: SceneHubPort,
        agent_memory: AgentMemoryPort,
        hygiene_service: HygieneService,
        notification_service: NotificationService,
        digest_store: NotificationDigestPort,
        feedback_service: FeedbackService,
        budget_guard: BudgetGuardService | None = None,
        fp_audit_service: FalsePositiveAuditService | None = None,
        discovery_service: RuleDiscoveryService | None = None,
    ) -> None:
        self.config_control = config_control
        self.policy_store = effective_policy_store
        self.rule_store = rule_store
        self.cache = cache
        self.event_log = event_log
        self.data_hub = data_hub
        self.scene_hub = scene_hub
        self.agent_memory = agent_memory
        self.hygiene_service = hygiene_service
        self.notification_service = notification_service
        self.digest_store = digest_store
        self.feedback_service = feedback_service
        self.budget_guard = budget_guard
        self.fp_audit_service = fp_audit_service
        self.discovery_service = discovery_service

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "get_system_state",
                "description": "Получить текущее состояние ZeroNoise: режим фильтра, режим цензуры, режим агента, активное окно и статистику.",
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "list_workers",
                "description": "Список подключённых воркеров (network_mitm, windows_sensors, censor_light, shell_heavy) и их статус.",
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "list_events",
                "description": "Последние события классификации из потока данных ZeroNoise.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"limit": {"type": "integer", "description": "Количество событий (1..100)"}},
                },
            },
            {
                "name": "list_pending_reviews",
                "description": "Получить элементы, которые не замодерировались автоматически и ждут разбора.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "status": {"type": "string", "description": "pending | resolved | dismissed"},
                        "limit": {"type": "integer", "description": "Лимит записей"},
                    },
                },
            },
            {
                "name": "list_rules",
                "description": "Получить динамические правила и исключения из БД.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"enabled_only": {"type": "boolean"}},
                },
            },
            {
                "name": "add_rule",
                "description": "Добавить домен, URL-паттерн, слово-триггер или исключение (allowed_domain) в БД и очистить кэш решений.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "kind": {
                            "type": "string",
                            "enum": sorted(_VALID_RULE_KINDS),
                            "description": "Тип правила: blocked_domain, allowed_domain, hard_block_domain, blocked_url_pattern, blocked_keyword, blocked_window_region",
                        },
                        "value": {"type": "string", "description": "Домен, паттерн URL или ключевое слово"},
                        "reason": {"type": "string", "description": "Пояснение причины добавления"},
                        "origin": {"type": "string", "description": "Источник: user | mcp | agent_auto | feedback"},
                        "confidence": {"type": "number", "description": "Уверенность (0.0..1.0)"},
                    },
                    "required": ["kind", "value"],
                },
            },
            {
                "name": "remove_rule",
                "description": "Удалить правило из БД по его rule_id (Undo).",
                "inputSchema": {
                    "type": "object",
                    "properties": {"rule_id": {"type": "integer"}},
                    "required": ["rule_id"],
                },
            },
            {
                "name": "list_proposals",
                "description": "Список предложений и авто-правок агента-модератора (для подтверждения или Undo).",
                "inputSchema": {
                    "type": "object",
                    "properties": {"status": {"type": "string"}},
                },
            },
            {
                "name": "apply_proposal",
                "description": "Применить предложение агента по proposal_id в активную БД правил.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"proposal_id": {"type": "integer"}},
                    "required": ["proposal_id"],
                },
            },
            {
                "name": "reject_proposal",
                "description": "Отклонить предложение агента (или откатить авто-применённое правило, если нужно).",
                "inputSchema": {
                    "type": "object",
                    "properties": {"proposal_id": {"type": "integer"}},
                    "required": ["proposal_id"],
                },
            },
            {
                "name": "set_censorship_mode",
                "description": "Установить режим цензуры оверлея/пространства: off, soft_blur, strict_hide, focus_full.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"mode": {"type": "string", "enum": sorted(_VALID_CENSOR_MODES)}},
                    "required": ["mode"],
                },
            },
            {
                "name": "set_filter_mode",
                "description": "Установить режим фильтрации ядра: focus, balanced, paused.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"mode": {"type": "string", "enum": sorted(_VALID_FILTER_MODES)}},
                    "required": ["mode"],
                },
            },
            {
                "name": "set_agent_mode",
                "description": "Установить режим агента-модератора и видимость внешней рамки.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "mode": {"type": "string", "enum": sorted(_VALID_AGENT_MODES)},
                        "frame_visible": {"type": "boolean"},
                    },
                },
            },
            {
                "name": "configure_worker",
                "description": "Настроить параметры воркеров через ConfigManager (секции network, windows, agent).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "section": {"type": "string", "enum": sorted(_VALID_SECTIONS)},
                        "patch": {"type": "object", "description": "JSON-патч настроек выбранной секции"},
                    },
                    "required": ["section", "patch"],
                },
            },
            {
                "name": "audit_hygiene",
                "description": "Провести аудит HKCU-твиков гигиены Windows 11 без изменения реестра.",
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "apply_hygiene",
                "description": "Применить обратимые HKCU-твики с сохранением оригинальных значений для отката.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tweak_ids": {"type": "array", "items": {"type": "string"}},
                        "risk_level": {"type": "string", "enum": ["safe", "moderate"]},
                    },
                },
            },
            {
                "name": "rollback_hygiene",
                "description": "Откатить HKCU-твики к исходным значениям из бэкапа.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"tweak_ids": {"type": "array", "items": {"type": "string"}}},
                },
            },
            {
                "name": "list_notifications",
                "description": "Получить дайджест перехваченных и отфильтрованных уведомлений Windows.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"limit": {"type": "integer"}},
                },
            },
            {
                "name": "read_agent_memory",
                "description": "Прочитать файл памяти OpenClaw-агента (SOUL.md, USER.md, MEMORY.md).",
                "inputSchema": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}},
                    "required": ["name"],
                },
            },
            {
                "name": "update_agent_memory",
                "description": "Обновить файл памяти агента (USER.md или MEMORY.md).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "content": {"type": "string"},
                    },
                    "required": ["name", "content"],
                },
            },
            {
                "name": "audit_false_positives",
                "description": "Аудит недавних BLOCK-событий на риск ошибочной блокировки (0 токенов локально или с gemini-decision-1).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limit": {"type": "integer"},
                        "min_risk": {"type": "number"},
                        "use_ai": {"type": "boolean"},
                    },
                },
            },
            {
                "name": "resolve_false_positive",
                "description": "Исправить ошибочную блокировку в 1 клик (whitelist_domain, disable_rule или confirm_block).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "event_id": {"type": "integer"},
                        "resolution": {
                            "type": "string",
                            "enum": ["whitelist_domain", "disable_rule", "confirm_block"],
                        },
                        "rule_id": {"type": "integer"},
                    },
                    "required": ["event_id", "resolution"],
                },
            },
            {
                "name": "get_budget_status",
                "description": "Получить суточный баланс Budget Guard: расход в USD, токены, Vision-кропы и статус local_only.",
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "analyze_inspected_samples",
                "description": "Проанализировать области экрана, выбранные нативной пипеткой, и сгенерировать предложения правил.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sample_ids": {"type": "array", "items": {"type": "integer"}},
                        "user_goal": {"type": "string"},
                        "auto_apply": {"type": "boolean"},
                    },
                },
            },
            {
                "name": "synthesize_rules_from_goal",
                "description": "Сгенерировать пакет L0-правил и категорий шума по абстрактной цели пользователя.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "goal": {"type": "string"},
                        "auto_apply": {"type": "boolean"},
                        "update_policy_topics": {"type": "boolean"},
                    },
                    "required": ["goal"],
                },
            },
        ]

    def list_resources(self) -> list[dict[str, Any]]:
        return [
            {
                "uri": "zeronoise://hub/state",
                "name": "ZeroNoise Hub State",
                "description": "Текущее состояние политики, воркеров, активного окна и счётчиков",
                "mimeType": "application/json",
            },
            {
                "uri": "zeronoise://rules/effective",
                "name": "Effective Rules & Exceptions",
                "description": "Итоговые списки доменов, URL-паттернов и ключевых слов",
                "mimeType": "application/json",
            },
            {
                "uri": "zeronoise://memory/soul",
                "name": "Agent SOUL.md",
                "description": "Правила личности и границ агента-модератора",
                "mimeType": "text/markdown",
            },
            {
                "uri": "zeronoise://memory/user",
                "name": "Agent USER.md",
                "description": "Профиль пользователя и рабочие интересы",
                "mimeType": "text/markdown",
            },
            {
                "uri": "zeronoise://memory/longterm",
                "name": "Agent MEMORY.md",
                "description": "Долговременная память и выводы модерации",
                "mimeType": "text/markdown",
            },
            {
                "uri": "zeronoise://budget/today",
                "name": "Daily Budget Guard Ledger",
                "description": "Суточные лимиты стоимости (USD), токенов и Vision-кропов",
                "mimeType": "application/json",
            },
        ]

    def read_resource(self, uri: str) -> dict[str, Any]:
        clean = (uri or "").strip()
        if clean == "zeronoise://hub/state":
            text = json.dumps(self._build_state_payload(), ensure_ascii=False, indent=2)
            return {"uri": clean, "mimeType": "application/json", "text": text}
        if clean == "zeronoise://rules/effective":
            pol = self.policy_store.get_policy()
            text = json.dumps(pol.domains.model_dump(), ensure_ascii=False, indent=2)
            return {"uri": clean, "mimeType": "application/json", "text": text}
        if clean == "zeronoise://memory/soul":
            return {"uri": clean, "mimeType": "text/markdown", "text": self.agent_memory.read_file("SOUL.md")}
        if clean == "zeronoise://memory/user":
            return {"uri": clean, "mimeType": "text/markdown", "text": self.agent_memory.read_file("USER.md")}
        if clean == "zeronoise://memory/longterm":
            return {"uri": clean, "mimeType": "text/markdown", "text": self.agent_memory.read_file("MEMORY.md")}
        if clean == "zeronoise://budget/today":
            payload = self.budget_guard.snapshot().to_dict() if self.budget_guard is not None else {}
            return {"uri": clean, "mimeType": "application/json", "text": json.dumps(payload, ensure_ascii=False, indent=2)}
        raise KeyError(f"Unknown MCP resource: {uri}")

    def _enabled_window_region_rules(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for rule in self.rule_store.list_rules(enabled_only=True):
            if rule.kind != "blocked_window_region":
                continue
            parsed = parse_window_region_rule(rule.value)
            if parsed is not None:
                out.append({"id": int(rule.id), "rule": parsed, "reason": rule.reason})
        return out

    def _build_state_payload(self) -> dict[str, Any]:
        policy = self.policy_store.get_policy()
        agent = self.config_control.get_agent()
        windows = self.config_control.get_windows()
        stats = self.event_log.stats()
        pending = self.rule_store.list_pending(status="pending", limit=200)
        funnel = self.event_log.layer_funnel_stats() if hasattr(self.event_log, "layer_funnel_stats") else {}
        budget = self.budget_guard.snapshot().to_dict() if self.budget_guard is not None else {}
        return self.data_hub.state_snapshot(
            extra={
                "policy": {
                    "mode": policy.mode,
                    "censorship_mode": policy.censorship_mode,
                    "active_engine": policy.active_engine,
                    "blocked_keywords": list(policy.domains.blocked_keywords),
                    "blocked_categories": list(policy.blocked_categories),
                    "custom_prompt": policy.custom_prompt,
                },
                "agent": agent.to_dict(),
                "windows": {
                    "notifications_mode": windows.notifications_mode,
                    "uia_allowed_processes": windows.uia_allowed_processes,
                    "ocr_enabled": windows.ocr_enabled,
                    "mask_opacity": float(windows.mask_opacity),
                    "mask_darkness": float(windows.mask_darkness),
                    "mask_image_enabled": bool(windows.mask_image_enabled),
                    "mask_image_name": windows.mask_image_name,
                },
                "stats": stats,
                "funnel": funnel,
                "budget": budget,
                "pending_count": len(pending),
                "rules_count": len(self.rule_store.list_rules(enabled_only=True)),
                "window_region_rules": self._enabled_window_region_rules(),
                "scene_count": self.scene_hub.snapshot().count,
            }
        )

    def _publish_policy_and_rules(self, *, event_type: str, topic: str, payload: dict[str, Any]) -> None:
        enriched = dict(payload)
        enriched.setdefault("window_region_rules", self._enabled_window_region_rules())
        self.data_hub.publish(HubEvent(type=event_type, topic=topic, source="mcp", payload=enriched))
        self.data_hub.publish(
            HubEvent(
                type="policy.updated",
                topic="policy",
                source="mcp",
                payload=self.policy_store.get_policy().to_dict(),
            )
        )

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        args = dict(arguments or {})
        try:
            if name == "audit_false_positives":
                if self.fp_audit_service is None:
                    raise RuntimeError("FalsePositiveAuditService is not wired")
                payload = await self.fp_audit_service.scan(
                    limit=max(1, min(300, int(args.get("limit", 150)))),
                    min_risk=float(args.get("min_risk", 0.25)),
                    use_ai=bool(args.get("use_ai", False)),
                )
                return {"isError": False, "data": payload}
            if name == "resolve_false_positive":
                if self.fp_audit_service is None:
                    raise RuntimeError("FalsePositiveAuditService is not wired")
                resolution = str(args.get("resolution", "")).strip()
                if resolution not in {"whitelist_domain", "disable_rule", "confirm_block"}:
                    raise ValueError(f"Unsupported resolution: {resolution!r}")
                payload = await self.fp_audit_service.resolve(
                    event_id=int(args["event_id"]),
                    resolution=resolution,  # type: ignore[arg-type]
                    rule_id=int(args["rule_id"]) if args.get("rule_id") is not None else None,
                )
                return {"isError": False, "data": payload}
            if name == "analyze_inspected_samples":
                if self.discovery_service is None:
                    raise RuntimeError("RuleDiscoveryService is not wired")
                raw_ids = args.get("sample_ids")
                sample_ids = [int(x) for x in raw_ids] if isinstance(raw_ids, list) else None
                payload = await self.discovery_service.analyze_samples(
                    sample_ids=sample_ids,
                    user_goal=str(args.get("user_goal") or ""),
                    auto_apply=bool(args.get("auto_apply", False)),
                )
                return {"isError": False, "data": payload}
            if name == "synthesize_rules_from_goal":
                if self.discovery_service is None:
                    raise RuntimeError("RuleDiscoveryService is not wired")
                payload = await self.discovery_service.synthesize_from_goal(
                    goal=str(args.get("goal") or ""),
                    auto_apply=bool(args.get("auto_apply", False)),
                    update_policy_topics=bool(args.get("update_policy_topics", False)),
                )
                return {"isError": False, "data": payload}
            payload = await asyncio.to_thread(self._call_tool_sync, name, args)
            return {"isError": False, "data": payload}
        except (ValueError, KeyError, FileNotFoundError) as exc:
            return {"isError": True, "error": str(exc)}
        except Exception as exc:
            return {"isError": True, "error": f"{type(exc).__name__}: {exc}"}

    def _call_tool_sync(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "get_system_state":
            return self._build_state_payload()
        if name == "list_workers":
            return {"workers": [w.to_dict() for w in self.data_hub.list_workers()]}
        if name == "list_events":
            limit = max(1, min(100, int(args.get("limit", 30))))
            return {"events": self.event_log.recent(limit)}
        if name == "list_pending_reviews":
            status = str(args.get("status", "pending"))
            limit = max(1, min(100, int(args.get("limit", 30))))
            return {"items": [x.to_dict() for x in self.rule_store.list_pending(status=status, limit=limit)]}
        if name == "list_rules":
            enabled_only = bool(args.get("enabled_only", False))
            return {"rules": [r.to_dict() for r in self.rule_store.list_rules(enabled_only=enabled_only)]}
        if name == "add_rule":
            kind = str(args.get("kind", "")).strip()
            if kind not in _VALID_RULE_KINDS:
                raise ValueError(f"Unsupported rule kind: {kind!r}")
            raw_val = str(args.get("value", "")).strip()
            if not raw_val:
                raise ValueError("Rule value cannot be empty")
            if kind in {"hard_block_domain", "blocked_domain", "allowed_domain"}:
                value = normalize_domain(raw_val) or raw_val.lower()
            elif kind == "blocked_window_region":
                parsed_reg = parse_window_region_rule(raw_val)
                if parsed_reg is None:
                    raise ValueError("Invalid blocked_window_region JSON")
                value = format_window_region_rule(**parsed_reg)
            else:
                value = raw_val
            if kind in {"hard_block_domain", "blocked_domain"} and self.config_control.get_network().is_sni_bypassed(value):
                raise ValueError(f"Protected domain cannot be blocked (sni_bypass_hosts): {value}")
            entry = self.rule_store.add_rule(
                kind=kind,  # type: ignore[arg-type]
                value=value,
                origin=str(args.get("origin", "mcp")),
                confidence=float(args.get("confidence", 1.0)),
                reason=str(args.get("reason", "Добавлено через MCP"))[:240],
            )
            cleared = self.cache.clear()
            res = {"rule": entry.to_dict(), "cache_cleared": cleared}
            self._publish_policy_and_rules(event_type="rules.updated", topic="rules", payload=res)
            return res
        if name == "remove_rule":
            rule_id = int(args["rule_id"])
            deleted = self.rule_store.delete_rule(rule_id)
            if not deleted:
                raise KeyError(f"Rule {rule_id} not found")
            cleared = self.cache.clear()
            res = {"deleted_rule_id": rule_id, "cache_cleared": cleared}
            self._publish_policy_and_rules(event_type="rules.updated", topic="rules", payload=res)
            return res
        if name == "list_proposals":
            status = args.get("status")
            clean_status = str(status) if status is not None else None
            return {"proposals": [p.to_dict() for p in self.rule_store.list_proposals(status=clean_status, limit=50)]}
        if name == "apply_proposal":
            pid = int(args["proposal_id"])
            prop = self.rule_store.get_proposal(pid)
            if prop is None:
                raise KeyError(f"Proposal {pid} not found")
            entry = self.rule_store.add_rule(
                kind=prop.rule_kind,
                value=prop.rule_value,
                origin="agent_approved",
                confidence=prop.confidence,
                reason=prop.reason,
            )
            self.rule_store.update_proposal_status(pid, "applied", applied_rule_id=entry.id)
            cleared = self.cache.clear()
            res = {"proposal_id": pid, "rule": entry.to_dict(), "cache_cleared": cleared}
            self._publish_policy_and_rules(event_type="proposals.updated", topic="proposals", payload=res)
            return res
        if name == "reject_proposal":
            pid = int(args["proposal_id"])
            prop = self.rule_store.get_proposal(pid)
            if prop is None:
                raise KeyError(f"Proposal {pid} not found")
            if prop.status == "applied" and prop.applied_rule_id is not None:
                self.rule_store.delete_rule(prop.applied_rule_id)
                self.rule_store.update_proposal_status(pid, "undone", applied_rule_id=prop.applied_rule_id)
                cleared = self.cache.clear()
                res = {"proposal_id": pid, "status": "undone", "cache_cleared": cleared}
                self._publish_policy_and_rules(event_type="proposals.updated", topic="proposals", payload=res)
                return res
            self.rule_store.update_proposal_status(pid, "rejected", applied_rule_id=prop.applied_rule_id)
            res = {"proposal_id": pid, "status": "rejected"}
            self.data_hub.publish(HubEvent(type="proposals.updated", topic="proposals", source="mcp", payload=res))
            return res
        if name == "set_censorship_mode":
            mode = str(args.get("mode", "")).strip()
            if mode not in _VALID_CENSOR_MODES:
                raise ValueError(f"Invalid censorship_mode: {mode!r}")
            updated = self.policy_store.update_policy({"censorship_mode": mode})
            self.cache.clear()
            return {"censorship_mode": updated.censorship_mode}
        if name == "set_filter_mode":
            mode = str(args.get("mode", "")).strip()
            if mode not in _VALID_FILTER_MODES:
                raise ValueError(f"Invalid filter mode: {mode!r}")
            updated = self.policy_store.update_policy({"mode": mode})
            return {"mode": updated.mode}
        if name == "set_agent_mode":
            patch: dict[str, Any] = {}
            if "mode" in args and args["mode"] is not None:
                mode = str(args["mode"]).strip()
                if mode not in _VALID_AGENT_MODES:
                    raise ValueError(f"Invalid agent mode: {mode!r}")
                patch["mode"] = mode
            if "frame_visible" in args and args["frame_visible"] is not None:
                patch["frame_visible"] = bool(args["frame_visible"])
            updated = self.config_control.update_agent(patch)
            payload = updated.to_dict()
            self.data_hub.publish(HubEvent(type="agent.config_updated", topic="agent", source="mcp", payload=payload))
            return payload
        if name == "configure_worker":
            section = str(args.get("section", "")).strip()
            patch = args.get("patch")
            if section not in _VALID_SECTIONS or not isinstance(patch, dict):
                raise ValueError("section must be network|windows|agent|budget and patch must be a dict")
            if section == "network":
                res = self.config_control.update_network(patch).to_dict()
            elif section == "windows":
                res = self.config_control.update_windows(patch).to_dict()
            elif section == "budget":
                res = self.config_control.update_budget(patch).to_dict()
            else:
                res = self.config_control.update_agent(patch).to_dict()
            self.data_hub.publish(
                HubEvent(
                    type="config.updated",
                    topic="config",
                    source="mcp",
                    payload={"section": section, "config": res},
                )
            )
            return {"section": section, "config": res}
        if name == "audit_hygiene":
            return {"items": self.hygiene_service.audit()}
        if name == "apply_hygiene":
            tweak_ids = [str(x) for x in args.get("tweak_ids", [])] if args.get("tweak_ids") else None
            risk = str(args["risk_level"]) if args.get("risk_level") else None
            return self.hygiene_service.apply(tweak_ids, risk_level=risk)
        if name == "rollback_hygiene":
            tweak_ids = [str(x) for x in args.get("tweak_ids", [])] if args.get("tweak_ids") else None
            return self.hygiene_service.rollback(tweak_ids)
        if name == "list_notifications":
            limit = max(1, min(100, int(args.get("limit", 30))))
            return {"items": [n.to_dict() for n in self.digest_store.list_entries(limit=limit)]}
        if name == "read_agent_memory":
            fname = str(args.get("name", "")).strip()
            return {"name": fname, "content": self.agent_memory.read_file(fname)}
        if name == "update_agent_memory":
            fname = str(args.get("name", "")).strip()
            content = str(args.get("content", ""))
            self.agent_memory.write_file(fname, content)
            return {"name": fname, "saved": True, "length": len(content)}
        if name == "get_budget_status":
            if self.budget_guard is None:
                return {"local_only_active": False, "spent_usd": 0.0}
            return self.budget_guard.snapshot().to_dict()
        raise KeyError(f"Unknown MCP tool: {name}")

    async def handle_jsonrpc(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
        req_id = msg.get("id")
        method = str(msg.get("method", ""))
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        # JSON-RPC notifications (e.g. notifications/initialized) do not expect a response
        if "id" not in msg:
            return None

        try:
            if method == "initialize":
                result: dict[str, Any] = {
                    "protocolVersion": self.PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": self.SERVER_INFO,
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": self.list_tools()}
            elif method == "tools/call":
                tname = str(params.get("name", ""))
                targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                call_res = await self.call_tool(tname, targs)
                if call_res["isError"]:
                    result = {
                        "isError": True,
                        "content": [{"type": "text", "text": str(call_res["error"])}],
                    }
                else:
                    result = {
                        "isError": False,
                        "content": [
                            {"type": "text", "text": json.dumps(call_res["data"], ensure_ascii=False, indent=2)}
                        ],
                    }
            elif method == "resources/list":
                result = {"resources": self.list_resources()}
            elif method == "resources/read":
                uri = str(params.get("uri", ""))
                res = self.read_resource(uri)
                result = {"contents": [res]}
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}


class ModeratorAgentService:
    """OpenClaw-style Google moderator agent with persistent memory, heartbeat curation, and MCP tool chat."""

    def __init__(
        self,
        *,
        mcp_server: ZeroNoiseMcpServer,
        config_control: ConfigControlPort,
        rule_store: RuleStorePort,
        agent_memory: AgentMemoryPort,
        engines: EngineRegistryPort,
        data_hub: DataHubPort,
        budget_guard: BudgetGuardService | None = None,
    ) -> None:
        self.mcp = mcp_server
        self.config_control = config_control
        self.rule_store = rule_store
        self.agent_memory = agent_memory
        self.engines = engines
        self.data_hub = data_hub
        self.budget_guard = budget_guard
        self.agent_memory.ensure_initialized()

    @staticmethod
    def _extract_domain_from_pending(app_or_domain: str, url: str) -> str:
        dom = normalize_domain(app_or_domain)
        if not dom and url:
            dom = normalize_domain(urlparse(url).hostname or "")
        return dom

    def _heuristic_recommendation(self, item: dict[str, Any]) -> dict[str, Any]:
        dom = self._extract_domain_from_pending(item.get("app_or_domain", ""), item.get("url", ""))
        hay = f"{item.get('title', '')} {item.get('snippet', '')}".lower()
        if any(dom == d or dom.endswith(f".{d}") for d in _DEV_ALLOW_HINTS if dom):
            return {
                "decision": "allow_exception",
                "rule_kind": "allowed_domain",
                "rule_value": dom,
                "confidence": 0.72,
                "reason": f"Похоже на технический/рабочий домен ({dom})",
            }
        if any(w in hay for w in _NOISE_HINT_WORDS):
            if dom:
                return {
                    "decision": "block_rule",
                    "rule_kind": "blocked_domain",
                    "rule_value": dom,
                    "confidence": 0.74,
                    "reason": f"Найдены маркеры шума на домене {dom}",
                }
        if dom:
            return {
                "decision": "allow_exception",
                "rule_kind": "allowed_domain",
                "rule_value": dom,
                "confidence": 0.65,
                "reason": f"Кандидат в исключения (не замодерировалось само): {dom}",
            }
        return {
            "decision": "ignore",
            "rule_kind": "allowed_domain",
            "rule_value": "",
            "confidence": 0.3,
            "reason": "Недостаточно контекста для правила",
        }

    async def _evaluate_pending_with_engine(
        self,
        pending_dicts: list[dict[str, Any]],
    ) -> dict[int, dict[str, Any]]:
        policy = self.mcp.policy_store.get_policy()
        profile = policy.active_profile()
        budget_cfg = self.config_control.get_budget()
        engine = self.engines.get(profile.provider)

        if (
            not engine.is_configured()
            or not hasattr(engine, "chat_with_tools")
            or (self.budget_guard is not None and self.budget_guard.is_local_only())
        ):
            return {int(p["id"]): self._heuristic_recommendation(p) for p in pending_dicts}

        # Trap 3 & Trap 4: Strictly stateless session (NO chat history) capped <= max_heartbeat_context_tokens & MINIMAL thinking
        sys_ctx = (
            await asyncio.to_thread(
                self.agent_memory.build_system_context,
                max_tokens=budget_cfg.max_heartbeat_context_tokens,
            )
            or "Ты локальный агент-модератор правил ZeroNoise для Windows 11. Никогда не блокируй банки, OAuth, 2FA и системные сервисы."
        )
        prompt = (
            "Ты фоновый куратор правил ZeroNoise (OpenClaw Heartbeat). "
            "Проанализируй элементы из очереди pending_review (те, что не замодерировались локально) и верни СТРОГО JSON-массив объектов вида:\n"
            '[{"pending_id": <int>, "decision": "allow_exception"|"block_rule"|"ignore", '
            '"rule_kind": "allowed_domain"|"blocked_domain"|"hard_block_domain"|"blocked_keyword"|"blocked_url_pattern", '
            '"rule_value": "<str>", "confidence": <0..1>, "reason": "<кратко на русском>"}].\n'
            f"Элементы:\n{json.dumps(pending_dicts, ensure_ascii=False)}"
        )
        try:
            resp = await engine.chat_with_tools(  # type: ignore[attr-defined]
                [{"role": "user", "parts": [{"text": prompt}]}],
                system_instruction=sys_ctx,
                tools=[],
                profile=profile,
                thinking_level_override=budget_cfg.force_heartbeat_thinking_level,
            )
            raw_text = str(resp.get("text", "")).strip()
            match = re.search(r"\[.*\]", raw_text, re.DOTALL)
            parsed = json.loads(match.group(0) if match else raw_text)
            if isinstance(parsed, list):
                out: dict[int, dict[str, Any]] = {}
                for row in parsed:
                    if isinstance(row, dict) and "pending_id" in row:
                        out[int(row["pending_id"])] = row
                return out
        except Exception:
            pass
        return {int(p["id"]): self._heuristic_recommendation(p) for p in pending_dicts}

    async def run_heartbeat(self, *, force: bool = False) -> dict[str, Any]:
        agent_cfg = self.config_control.get_agent()
        budget_cfg = self.config_control.get_budget()
        pending = await asyncio.to_thread(
            self.rule_store.list_pending,
            status="pending",
            limit=agent_cfg.max_pending_batch,
        )
        if not pending:
            summary = {
                "processed": 0,
                "auto_applied": 0,
                "proposed": 0,
                "dismissed": 0,
                "cache_only_resolved": 0,
                "mode": agent_cfg.mode,
                "local_only": self.budget_guard.is_local_only() if self.budget_guard else False,
            }
            self.data_hub.publish(HubEvent(type="agent.heartbeat", topic="agent", source="agent", payload=summary))
            return summary

        # Trap 1 guard: wait until min_heartbeat_batch_size accumulates (unless force=True or max_wait exceeded)
        oldest_ts = min(p.created_at for p in pending)
        age_sec = max(0.0, time.time() - oldest_ts)
        if not force and len(pending) < budget_cfg.min_heartbeat_batch_size and age_sec < budget_cfg.heartbeat_max_wait_sec:
            summary = {
                "processed": 0,
                "auto_applied": 0,
                "proposed": 0,
                "dismissed": 0,
                "cache_only_resolved": 0,
                "queued_pending": len(pending),
                "skipped_reason": f"below_min_batch ({len(pending)}/{budget_cfg.min_heartbeat_batch_size})",
                "mode": agent_cfg.mode,
                "local_only": self.budget_guard.is_local_only() if self.budget_guard else False,
            }
            self.data_hub.publish(HubEvent(type="agent.heartbeat", topic="agent", source="agent", payload=summary))
            return summary

        local_only = bool(self.budget_guard is not None and self.budget_guard.is_local_only())
        policy = self.mcp.policy_store.get_policy()
        profile = policy.active_profile()
        engine = self.engines.get(profile.provider)

        # Stage L1: cheap gemini-decision-1 triage over the whole batch (0 output tokens)
        cache_only_resolved = 0
        escalation_items = list(pending)
        if (
            not local_only
            and engine.is_configured()
            and hasattr(engine, "decide_batch")
            and (profile.decision_model or "").startswith("gemini-decision")
        ):
            obs_batch = [
                Observation(
                    id=f"pend_{p.id}",
                    source=p.source,  # type: ignore[arg-type]
                    app_or_domain=p.app_or_domain,
                    url=p.url,
                    title=p.title,
                    snippet=p.snippet,
                )
                for p in pending
            ]
            judgments = await engine.decide_batch(  # type: ignore[attr-defined]
                obs_batch,
                policy=policy,
                profile=profile,
                recent_examples=[],
            )
            if judgments:
                remaining_for_l2 = []
                ttl_sec = policy.thresholds.cache_ttl_sec
                for p, obs in zip(pending, obs_batch):
                    j = judgments.get(obs.id)
                    if j is not None and j.route == "cache_only":
                        c_hash = hash_observation(policy.mode, obs)
                        await asyncio.to_thread(
                            self.mcp.cache.put,
                            content_hash=c_hash,
                            verdict=j.verdict,
                            noise_score=j.noise_score,
                            confidence=j.confidence,
                            category=j.category,
                            reason=j.reason,
                            layer=f"{profile.provider}:decision",
                            ttl_sec=ttl_sec,
                        )
                        await asyncio.to_thread(self.rule_store.mark_pending, p.id, "resolved")
                        cache_only_resolved += 1
                    else:
                        remaining_for_l2.append(p)
                escalation_items = remaining_for_l2

        auto_applied = 0
        proposed = 0
        dismissed = 0

        if escalation_items:
            esc_dicts = [p.to_dict() for p in escalation_items]
            recs = await self._evaluate_pending_with_engine(esc_dicts)

            for item in escalation_items:
                rec = recs.get(item.id) or self._heuristic_recommendation(item.to_dict())
                decision = str(rec.get("decision", "ignore"))
                kind = str(rec.get("rule_kind", "allowed_domain")).strip()
                value = str(rec.get("rule_value", "")).strip()
                confidence = max(0.0, min(1.0, float(rec.get("confidence", 0.5))))
                reason = str(rec.get("reason", "Авто-разбор агента"))[:240]

                if decision == "ignore" or kind not in _VALID_RULE_KINDS or not value:
                    await asyncio.to_thread(self.rule_store.mark_pending, item.id, "dismissed")
                    dismissed += 1
                    continue

                action_name = "allow_exception" if decision == "allow_exception" else "block_rule"
                should_auto = (
                    not local_only
                    and agent_cfg.mode in {"sleep", "active"}
                    and confidence >= agent_cfg.auto_apply_min_confidence
                )
                if should_auto:
                    tool_res = await self.mcp.call_tool(
                        "add_rule",
                        {
                            "kind": kind,
                            "value": value,
                            "reason": reason,
                            "origin": "agent_auto",
                            "confidence": confidence,
                        },
                    )
                    if not tool_res["isError"]:
                        rule_id = int(tool_res["data"]["rule"]["id"])
                        await asyncio.to_thread(
                            self.rule_store.add_proposal,
                            pending_id=item.id,
                            action=action_name,
                            rule_kind=kind,  # type: ignore[arg-type]
                            rule_value=value,
                            confidence=confidence,
                            reason=reason,
                            status="applied",
                            applied_rule_id=rule_id,
                        )
                        await asyncio.to_thread(
                            self.agent_memory.append_daily_log,
                            f"[auto:{kind}] {value} (conf={confidence:.2f}) — {reason}",
                        )
                        auto_applied += 1
                    else:
                        await asyncio.to_thread(
                            self.rule_store.add_proposal,
                            pending_id=item.id,
                            action=action_name,
                            rule_kind=kind,  # type: ignore[arg-type]
                            rule_value=value,
                            confidence=confidence,
                            reason=reason,
                            status="pending",
                        )
                        proposed += 1
                else:
                    await asyncio.to_thread(
                        self.rule_store.add_proposal,
                        pending_id=item.id,
                        action=action_name,
                        rule_kind=kind,  # type: ignore[arg-type]
                        rule_value=value,
                        confidence=confidence,
                        reason=reason,
                        status="pending",
                    )
                    proposed += 1

                await asyncio.to_thread(self.rule_store.mark_pending, item.id, "resolved")

        summary = {
            "processed": len(pending),
            "cache_only_resolved": cache_only_resolved,
            "auto_applied": auto_applied,
            "proposed": proposed,
            "dismissed": dismissed,
            "mode": agent_cfg.mode,
            "local_only": local_only,
        }
        self.data_hub.publish(HubEvent(type="agent.heartbeat", topic="agent", source="agent", payload=summary))
        self.data_hub.publish(HubEvent(type="proposals.updated", topic="proposals", source="agent", payload=summary))
        return summary

    async def _offline_command_router(self, message: str) -> tuple[str, list[dict[str, Any]]]:
        raw = message.strip()
        low = raw.lower()
        executed: list[dict[str, Any]] = []

        async def _run(tool: str, args: dict[str, Any]) -> dict[str, Any]:
            res = await self.mcp.call_tool(tool, args)
            executed.append({"name": tool, "args": args, "isError": res["isError"], "result": res.get("data") or res.get("error")})
            return res

        if low in {"статус", "/status", "status"}:
            res = await _run("get_system_state", {})
            d = res["data"]
            return (
                f"Режим фильтра: {d['policy']['mode']}, цензура: {d['policy']['censorship_mode']}, "
                f"агент: {d['agent']['mode']}, воркеров: {len(d['workers'])}, в очереди: {d['pending_count']}.",
                executed,
            )
        if low in {"воркеры", "/workers", "workers"}:
            res = await _run("list_workers", {})
            workers = res["data"]["workers"]
            names = ", ".join(f"{w['worker_id']}({w['status']})" for w in workers) or "нет активных"
            return f"Подключённые воркеры: {names}.", executed
        if low in {"очередь", "/pending", "pending"}:
            res = await _run("list_pending_reviews", {"status": "pending", "limit": 20})
            items = res["data"]["items"]
            return f"Неразмеченных событий в очереди: {len(items)}.", executed
        if low in {"разбери", "/heartbeat", "heartbeat"}:
            hb = await self.run_heartbeat(force=True)
            return (
                f"Heartbeat выполнен: обработано {hb['processed']}, авто-правил {hb['auto_applied']}, предложений {hb['proposed']}.",
                executed,
            )
        if low in {"/audit", "аудит"}:
            res = await _run("audit_false_positives", {"use_ai": False})
            if res["isError"]:
                return f"Ошибка аудита: {res['error']}", executed
            d = res["data"]
            return (
                f"Локальный аудит блокировок (0 токенов): проверено {d['scanned_blocks']}, подозрительных {d['suspicious_count']}.",
                executed,
            )
        if low in {"/budget", "бюджет"}:
            res = await _run("get_budget_status", {})
            d = res["data"]
            return (
                f"Budget Guard ({d.get('day_utc', '')}): ${d.get('spent_usd', 0):.4f} / ${d.get('daily_budget_usd', 0):.2f} "
                f"(Vision {d.get('vision_crops_used', 0)}/{d.get('max_vision_crops_per_day', 0)}, local_only={d.get('local_only_active', False)}).",
                executed,
            )
        if low.startswith(("/theme ", "тема ")):
            theme = raw.split(None, 1)[1].strip().lower()
            if theme not in _VALID_SHELL_THEMES:
                return "Доступные темы: newyear_glass | minimal_glass | off", executed
            res = await _run("configure_worker", {"section": "agent", "patch": {"shell_theme": theme}})
            if res["isError"]:
                return f"Ошибка смены темы: {res['error']}", executed
            return f"Тема оболочки переключена на: {theme}.", executed
        if low.startswith(("/block ", "заблокируй ", "блок ")):
            target = raw.split(None, 1)[1].strip()
            res = await _run("add_rule", {"kind": "blocked_domain", "value": target, "origin": "user", "reason": "Команда в чате"})
            if res["isError"]:
                return f"Ошибка добавления правила: {res['error']}", executed
            return f"Сайт добавлен в блокировку: {res['data']['rule']['value']} (id={res['data']['rule']['id']}).", executed
        if low.startswith(("/allow ", "разреши ", "исключение ")):
            target = raw.split(None, 1)[1].strip()
            res = await _run("add_rule", {"kind": "allowed_domain", "value": target, "origin": "user", "reason": "Исключение из чата"})
            if res["isError"]:
                return f"Ошибка добавления исключения: {res['error']}", executed
            return f"Сайт добавлен в исключения: {res['data']['rule']['value']} (id={res['data']['rule']['id']}).", executed
        if low.startswith(("/keyword ", "триггер ")):
            target = raw.split(None, 1)[1].strip()
            res = await _run("add_rule", {"kind": "blocked_keyword", "value": target, "origin": "user", "reason": "Слово-триггер из чата"})
            if res["isError"]:
                return f"Ошибка добавления триггера: {res['error']}", executed
            return f"Слово-триггер добавлено: «{res['data']['rule']['value']}».", executed
        if low.startswith(("/censor ", "цензура ")):
            mode = raw.split(None, 1)[1].strip().lower()
            res = await _run("set_censorship_mode", {"mode": mode})
            if res["isError"]:
                return f"Ошибка: {res['error']}", executed
            return f"Режим цензуры переключён на: {res['data']['censorship_mode']}.", executed
        if low.startswith(("/agent ", "агент ")):
            mode = raw.split(None, 1)[1].strip().lower()
            res = await _run("set_agent_mode", {"mode": mode})
            if res["isError"]:
                return f"Ошибка: {res['error']}", executed
            return f"Режим агента: {res['data']['mode']}.", executed
        if low.startswith(("/goal ", "сгенерируй блокировки:", "блокируй по цели:")):
            goal_text = raw.split(":", 1)[1].strip() if ":" in raw and not low.startswith("/goal ") else raw.split(None, 1)[1].strip()
            res = await _run("synthesize_rules_from_goal", {"goal": goal_text, "auto_apply": False, "update_policy_topics": False})
            if res["isError"]:
                return f"Ошибка синтеза: {res['error']}", executed
            d = res["data"]
            return f"{d['summary']} Предложений создано: {len(d.get('proposals') or [])}.", executed

        state = await _run("get_system_state", {})
        st = state["data"]
        return (
            "Google API-ключ не задан (работает локальный роутер команд). "
            f"Сейчас: фильтр={st['policy']['mode']}, цензура={st['policy']['censorship_mode']}, агент={st['agent']['mode']}. "
            "Доступные команды: `/status`, `/workers`, `/pending`, `/heartbeat`, `/audit`, `/budget`, `/goal <цель>`, `/theme newyear_glass|minimal_glass|off`, `заблокируй <сайт>`, `разреши <сайт>`, `триггер <слово>`, `цензура off|soft_blur|strict_hide|focus_full`, `агент sleep|assist|active`.",
            executed,
        )

    async def chat(self, user_message: str) -> dict[str, Any]:
        clean_msg = (user_message or "").strip()
        if not clean_msg:
            raise ValueError("Сообщение не может быть пустым")

        user_rec = await asyncio.to_thread(self.rule_store.add_chat_message, "user", clean_msg, [])
        policy = self.mcp.policy_store.get_policy()
        profile = policy.active_profile()
        engine = self.engines.get(profile.provider)

        executed_tools: list[dict[str, Any]] = []
        reply_text = ""

        local_only = bool(self.budget_guard is not None and self.budget_guard.is_local_only())
        is_slash_cmd = clean_msg.startswith("/")
        if is_slash_cmd:
            reply_text, executed_tools = await self._offline_command_router(clean_msg)
        elif engine.is_configured() and hasattr(engine, "chat_with_tools") and not local_only:
            sys_ctx = await asyncio.to_thread(self.agent_memory.build_system_context)
            state_snap = self.mcp._build_state_payload()
            sys_prefix = f"{sys_ctx}\n\n" if sys_ctx else ""
            sys_prompt = (
                f"{sys_prefix}"
                "### Текущий снимок системы ZeroNoise:\n"
                f"{json.dumps(state_snap, ensure_ascii=False)}\n\n"
                "Используй доступные MCP-инструменты для просмотра потока данных и настройки воркеров/правил. Отвечай кратко и по делу на русском."
            )
            history = await asyncio.to_thread(self.rule_store.list_chat_messages, 10)
            convo: list[dict[str, Any]] = []
            for m in history:
                role = "model" if m.role == "assistant" else "user"
                convo.append({"role": role, "parts": [{"text": m.content}]})
            if not convo or convo[-1]["parts"][0]["text"] != clean_msg:
                convo.append({"role": "user", "parts": [{"text": clean_msg}]})

            mcp_tools = self.mcp.list_tools()
            try:
                for _round in range(5):
                    resp = await engine.chat_with_tools(  # type: ignore[attr-defined]
                        convo,
                        system_instruction=sys_prompt,
                        tools=mcp_tools,
                        profile=profile,
                    )
                    calls = resp.get("tool_calls") or []
                    if not calls:
                        reply_text = str(resp.get("text") or "").strip()
                        break

                    model_parts: list[dict[str, Any]] = []
                    if resp.get("text"):
                        model_parts.append({"text": str(resp["text"])})
                    fn_responses: list[dict[str, Any]] = []
                    for tc in calls:
                        tname = str(tc.get("name", ""))
                        targs = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                        model_parts.append({"functionCall": {"name": tname, "args": targs}})
                        tool_res = await self.mcp.call_tool(tname, targs)
                        executed_tools.append(
                            {
                                "name": tname,
                                "args": targs,
                                "isError": tool_res["isError"],
                                "result": tool_res.get("data") or tool_res.get("error"),
                            }
                        )
                        fn_responses.append(
                            {
                                "functionResponse": {
                                    "name": tname,
                                    "response": (
                                        tool_res.get("data")
                                        if not tool_res["isError"]
                                        else {"error": tool_res.get("error")}
                                    ),
                                }
                            }
                        )
                    convo.append({"role": "model", "parts": model_parts})
                    convo.append({"role": "user", "parts": fn_responses})
            except Exception as exc:
                reply_text = f"Ошибка обращения к модели {profile.provider}: {type(exc).__name__}: {exc}"

            if not reply_text:
                reply_text = "Операция выполнена через MCP-инструменты."
        else:
            reply_text, executed_tools = await self._offline_command_router(clean_msg)

        assistant_rec = await asyncio.to_thread(
            self.rule_store.add_chat_message,
            "assistant",
            reply_text,
            executed_tools,
        )
        self.data_hub.publish(
            HubEvent(
                type="agent.message",
                topic="agent",
                source="agent",
                payload={"user": user_rec.to_dict(), "assistant": assistant_rec.to_dict()},
            )
        )
        return {"user": user_rec.to_dict(), "assistant": assistant_rec.to_dict()}
