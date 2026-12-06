"""AI Rule Discovery service: generates L0 rules from picked Windows regions and abstract user goals."""

from __future__ import annotations

import asyncio
import json
import re
from typing import TYPE_CHECKING, Any

from zeronoise.core.domain.models import (
    HubEvent,
    InspectionSample,
    RuleKind,
    describe_rule_human,
    format_window_region_rule,
    normalize_domain,
    parse_window_region_rule,
)
from zeronoise.core.domain.scoring import check_item
from zeronoise.core.ports import (
    AgentMemoryPort,
    BudgetGuardPort,
    ConfigControlPort,
    DataHubPort,
    DecisionCachePort,
    EngineRegistryPort,
    EventLogPort,
    InspectionStorePort,
    PolicyStorePort,
    RuleStorePort,
)

if TYPE_CHECKING:
    from zeronoise.config import NetworkConfig, PolicyConfig


_VALID_RULE_KINDS: frozenset[str] = frozenset(
    {
        "hard_block_domain",
        "blocked_domain",
        "allowed_domain",
        "blocked_url_pattern",
        "blocked_keyword",
        "blocked_window_region",
    }
)

_BROWSER_PROCESSES: frozenset[str] = frozenset(
    {
        "chrome.exe",
        "msedge.exe",
        "brave.exe",
        "firefox.exe",
        "opera.exe",
        "vivaldi.exe",
        "browser.exe",
    }
)

_TITLE_BROWSER_SUFFIXES = (
    " - google chrome",
    " - microsoft edge",
    " — mozilla firefox",
    " - brave",
    " - opera",
    " - vivaldi",
    " - яндекс браузер",
    " — yandex browser",
)


def _extract_json_object(raw_text: str) -> dict[str, Any] | None:
    text = (raw_text or "").strip()
    if not text:
        return None
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.IGNORECASE | re.DOTALL).strip()
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        pass
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        parsed = json.loads(m.group(0))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _infer_title_scope(process_name: str, window_title: str) -> str:
    proc = (process_name or "").strip().lower()
    if proc not in _BROWSER_PROCESSES:
        return ""
    title = (window_title or "").strip().lower()
    for sfx in _TITLE_BROWSER_SUFFIXES:
        if title.endswith(sfx):
            title = title[: -len(sfx)].strip()
            break
    if not title:
        return ""
    parts = [p.strip() for p in re.split(r"\s[-—|•·]\s", title) if p.strip()]
    stem = parts[-1] if parts else title
    if len(stem) < 3 or len(stem) > 64:
        return ""
    return stem


def _merge_unique(base: list[str], extra: list[str]) -> list[str]:
    out = list(base)
    seen = {x.strip().lower() for x in base if x and x.strip()}
    for item in extra:
        clean = str(item or "").strip()
        if clean and clean.lower() not in seen:
            seen.add(clean.lower())
            out.append(clean)
    return out


class RuleDiscoveryService:
    """Synthesizes inspectable L0 rules (with dry-run preview & Undo) from visual picks or abstract goals."""

    def __init__(
        self,
        *,
        policy_store: PolicyStorePort,
        config_control: ConfigControlPort,
        rule_store: RuleStorePort,
        inspection_store: InspectionStorePort,
        event_log: EventLogPort,
        cache: DecisionCachePort,
        agent_memory: AgentMemoryPort,
        engines: EngineRegistryPort,
        data_hub: DataHubPort,
        budget_guard: BudgetGuardPort | None = None,
    ) -> None:
        self.policy_store = policy_store
        self.config_control = config_control
        self.rule_store = rule_store
        self.inspection_store = inspection_store
        self.event_log = event_log
        self.cache = cache
        self.agent_memory = agent_memory
        self.engines = engines
        self.data_hub = data_hub
        self.budget_guard = budget_guard

    @staticmethod
    def _validate_candidate(
        kind: str,
        raw_value: Any,
        network_cfg: NetworkConfig,
    ) -> tuple[RuleKind, str] | None:
        clean_kind = str(kind or "").strip()
        if clean_kind not in _VALID_RULE_KINDS:
            return None

        if clean_kind == "blocked_window_region":
            if isinstance(raw_value, dict):
                raw_str = json.dumps(raw_value, ensure_ascii=False)
            else:
                raw_str = str(raw_value or "")
            parsed = parse_window_region_rule(raw_str)
            if parsed is None:
                return None
            return "blocked_window_region", format_window_region_rule(**parsed)  # type: ignore[arg-type]

        val_str = str(raw_value or "").strip()
        if not val_str:
            return None

        if clean_kind in {"hard_block_domain", "blocked_domain", "allowed_domain"}:
            dom = normalize_domain(val_str) or val_str.lower()
            if not dom or len(dom) > 160 or "." not in dom:
                return None
            if clean_kind in {"hard_block_domain", "blocked_domain"} and network_cfg.is_sni_bypassed(dom):
                return None
            return clean_kind, dom  # type: ignore[return-value]

        return clean_kind, val_str[:180]  # type: ignore[return-value]

    @staticmethod
    def _dry_run_rule(
        kind: RuleKind,
        value: str,
        *,
        recent_events: list[dict[str, Any]],
        allowed_topics: list[str],
        policy: PolicyConfig,
    ) -> dict[str, Any]:
        if kind == "blocked_window_region":
            parsed = parse_window_region_rule(value) or {}
            proc = str(parsed.get("process") or "")
            title_sub = str(parsed.get("title_contains") or "")
            matched_titles: list[str] = []
            for ev in recent_events:
                ev_app = str(ev.get("app_or_domain") or "").lower()
                ev_title = str(ev.get("title") or "")
                if (proc == "*" or ev_app == proc) and (not title_sub or title_sub in ev_title.lower()):
                    if ev_title and ev_title not in matched_titles:
                        matched_titles.append(ev_title[:120])
            return {
                "kind": kind,
                "value": value,
                "matched_events": len(matched_titles),
                "sample_titles": matched_titles[:3],
                "fp_warning": False,
            }

        # Build isolated synthetic PolicyConfig copy containing only the candidate rule
        test_policy = policy.model_copy(deep=True)
        test_policy.domains.hard_block_domains = []
        test_policy.domains.blocked_domains = []
        test_policy.domains.allowed_domains = []
        test_policy.domains.blocked_url_patterns = []
        test_policy.domains.blocked_keywords = []

        if kind == "hard_block_domain":
            test_policy.domains.hard_block_domains = [value]
        elif kind == "blocked_domain":
            test_policy.domains.blocked_domains = [value]
        elif kind == "allowed_domain":
            test_policy.domains.allowed_domains = [value]
        elif kind == "blocked_url_pattern":
            test_policy.domains.blocked_url_patterns = [value]
        elif kind == "blocked_keyword":
            test_policy.domains.blocked_keywords = [value]

        matched_titles = []
        fp_hits: list[str] = []
        low_topics = [t.strip().lower() for t in allowed_topics if t and t.strip()]
        for ev in recent_events:
            verdict = check_item(
                app_or_domain=str(ev.get("app_or_domain") or ""),
                url=str(ev.get("url") or ""),
                title=str(ev.get("title") or ""),
                snippet="",
                policy=test_policy,
            )
            if verdict is not None and (
                (kind == "allowed_domain" and verdict.verdict == "ALLOW")
                or (kind != "allowed_domain" and verdict.verdict == "BLOCK")
            ):
                t = str(ev.get("title") or ev.get("app_or_domain") or "")[:120]
                if t and t not in matched_titles:
                    matched_titles.append(t)
                if kind != "allowed_domain":
                    low_t = t.lower()
                    for topic in low_topics:
                        if topic in low_t:
                            fp_hits.append(topic)
                            break

        return {
            "kind": kind,
            "value": value,
            "matched_events": len(matched_titles),
            "sample_titles": matched_titles[:3],
            "fp_warning": bool(fp_hits),
            "fp_topics": sorted(set(fp_hits)),
        }

    @staticmethod
    def _default_sample_scope(sample: InspectionSample, override: str | None = None) -> str:
        if override in {"messages", "region"}:
            return override
        proc = (sample.process_name or "").strip().lower()
        title_low = (sample.window_title or "").strip().lower()
        ct = (sample.uia_control_type or "").strip().lower()
        area = float(sample.rw) * float(sample.rh)
        if proc in {"telegram.exe", "discord.exe", "whatsapp.exe", "slack.exe", "teams.exe"}:
            return "messages"
        if any(
            tok in title_low
            for tok in (
                "telegram",
                "discord",
                "whatsapp",
                "slack",
                "vk",
                "вконтакте",
                "youtube",
                "reddit",
                "дзен",
                "лента",
                "чат",
                "мессенджер",
            )
        ):
            return "messages"
        if ct in {"listitem", "list", "dataitem", "document", "scrollview"} or area >= 0.22:
            return "messages"
        if ct in {"group", "pane"} and int(sample.pixel_w) >= 240 and int(sample.pixel_h) >= 160:
            return "messages"
        return "region"

    @staticmethod
    def _extract_sample_keywords(sample: InspectionSample, user_goal: str) -> list[str]:
        tokens: list[str] = []
        seen: set[str] = set()
        for src in (sample.note, sample.uia_name, user_goal):
            for raw in re.findall(r"[a-zа-яё0-9._-]{4,}", (src or "").lower()):
                if raw in {
                    "убери",
                    "блокируй",
                    "скрой",
                    "оставь",
                    "хочу",
                    "только",
                    "сообщения",
                    "внутри",
                    "этой",
                    "области",
                    "telegram",
                    "reply",
                    "pinned",
                }:
                    continue
                if raw not in seen:
                    seen.add(raw)
                    tokens.append(raw)
                    if len(tokens) >= 8:
                        return tokens
        return tokens

    def _offline_rules_from_samples(
        self,
        samples: list[InspectionSample],
        *,
        user_goal: str,
        sample_scopes: dict[int, str] | None = None,
        abstract_enabled: bool = True,
    ) -> tuple[str, list[dict[str, Any]]]:
        candidates: list[dict[str, Any]] = []
        url_pats_seen: set[str] = set()
        scopes_map = sample_scopes or {}
        for s in samples:
            scope_title = _infer_title_scope(s.process_name, s.window_title)
            block_scope = self._default_sample_scope(s, scopes_map.get(s.id))
            label = (s.note or s.uia_name or ("Лента сообщений" if block_scope == "messages" else "Область шума")).strip()[:60]
            kws = self._extract_sample_keywords(s, user_goal) if block_scope == "messages" else []
            abs_p = (user_goal or "").strip()[:280] if (block_scope == "messages" and abstract_enabled) else ""
            reg_json = format_window_region_rule(
                process=s.process_name or "*",
                rx=s.rx,
                ry=s.ry,
                rw=s.rw,
                rh=s.rh,
                title_contains=scope_title,
                label=label,
                scope=block_scope,
                keywords=kws,
                abstract_prompt=abs_p,
            )
            reason_txt = (
                f"Фильтрация сообщений внутри {s.process_name}" + (f" ({scope_title})" if scope_title else "")
                if block_scope == "messages"
                else f"Выбранная область в {s.process_name}" + (f" ({scope_title})" if scope_title else "")
            )
            candidates.append(
                {
                    "kind": "blocked_window_region",
                    "value": reg_json,
                    "confidence": 0.90,
                    "reason": reason_txt,
                }
            )
            hay = f"{s.window_title} {s.uia_name} {s.note} {user_goal}".lower()
            for token, pat in (("shorts", "/shorts/"), ("reels", "/reels/"), ("clips", "/clips/")):
                if token in hay and pat not in url_pats_seen:
                    url_pats_seen.add(pat)
                    candidates.append(
                        {
                            "kind": "blocked_url_pattern",
                            "value": pat,
                            "confidence": 0.88,
                            "reason": f"Обнаружен паттерн коротких видео ({pat}) при исследовании",
                        }
                    )
        summary = (
            f"Локальный разбор {len(samples)} выделенных блоков (без траты токенов): "
            f"подготовлено правил — {len(candidates)}."
        )
        return summary, candidates

    def _offline_rules_from_goal(self, goal: str) -> dict[str, Any]:
        low = (goal or "").lower()
        rules: list[dict[str, Any]] = []
        blocked_cats: list[str] = []
        allowed_topics: list[str] = []

        if any(k in low for k in ("short", "шортс", "коротк", "reel", "рилс", "tiktok", "тикток", "дофамин", "клип")):
            for pat in ("/shorts/", "/reels/", "/clips/"):
                rules.append({"kind": "blocked_url_pattern", "value": pat, "confidence": 0.93, "reason": f"Цель: убрать короткие видео ({pat})"})
            rules.append({"kind": "blocked_domain", "value": "tiktok.com", "confidence": 0.92, "reason": "Цель: блокировка лент коротких видео"})
            blocked_cats.append("shorts и короткие видео")

        if any(k in low for k in ("новост", "политик", "news", "скандал", "сми", "желт")):
            for dom in ("lenta.ru", "ria.ru", "rbc.ru"):
                rules.append({"kind": "blocked_domain", "value": dom, "confidence": 0.86, "reason": "Цель: ограничить новостной поток"})
            for kw in ("СРОЧНО", "ШОК"):
                rules.append({"kind": "blocked_keyword", "value": kw, "confidence": 0.85, "reason": "Цель: отсечь кликбейт-триггеры"})
            blocked_cats.extend(["новости и политика", "кликбейт и скандалы"])

        if any(k in low for k in ("соцсет", "social", "лент", "вк", "vk", "reddit", "реддит", "twitter", "инста", "мусор", "отвлек")):
            for dom in ("vk.com", "reddit.com", "pikabu.ru", "dzen.ru"):
                rules.append({"kind": "blocked_domain", "value": dom, "confidence": 0.85, "reason": "Цель: убрать развлекательные ленты и соцсети"})

        if any(k in low for k in ("игр", "game", "стрим", "twitch", "твич", "steam", "стим")):
            for dom in ("twitch.tv", "store.steampowered.com"):
                rules.append({"kind": "blocked_domain", "value": dom, "confidence": 0.88, "reason": "Цель: убрать стримы и игровые витрины"})
            blocked_cats.append("игры и стримы")

        if any(k in low for k in ("реклам", "баннер", "ad ", "ads", "маркетплейс", "wildberries", "ozon")):
            for dom in ("doubleclick.net", "googlesyndication.com", "adservice.google.com"):
                rules.append({"kind": "hard_block_domain", "value": dom, "confidence": 0.95, "reason": "Цель: блокировка рекламных сетей"})
            blocked_cats.append("реклама")

        # Extract explicit domain tokens mentioned as exceptions ("оставь/не трогай/разреши ...")
        exc_match = re.findall(r"(?:оставь|не трогай|разреши|кроме|keep|allow)\s+([a-z0-9.-]+\.[a-z]{2,})", low)
        for dom in exc_match:
            rules.append({"kind": "allowed_domain", "value": dom, "confidence": 0.95, "reason": f"Явное исключение из цели пользователя: {dom}"})

        if any(k in low for k in ("учёб", "учеб", "код", "программ", "разработ", "документац", "study", "work", "dev")):
            allowed_topics.extend(["программирование", "документация", "учёба и исследования"])
            for dom in ("github.com", "stackoverflow.com"):
                rules.append({"kind": "allowed_domain", "value": dom, "confidence": 0.90, "reason": "Цель: сохранить рабочие/учебные ресурсы"})

        if not rules:
            # Generic fallback keyword extraction
            tokens = [t for t in re.findall(r"[a-zа-яё0-9._-]{4,}", low) if t not in {"убери", "блокируй", "скрой", "оставь", "хочу", "весь", "мусор", "noise", "block"}]
            for tok in tokens[:3]:
                if "." in tok:
                    rules.append({"kind": "blocked_domain", "value": tok, "confidence": 0.72, "reason": f"Извлечено из цели: {tok}"})
                else:
                    rules.append({"kind": "blocked_keyword", "value": tok, "confidence": 0.68, "reason": f"Ключевое слово из цели: {tok}"})

        return {
            "summary": f"Локальный синтез по цели (0 токенов): сформировано кандидатов правил — {len(rules)}.",
            "rules": rules,
            "blocked_categories_add": blocked_cats,
            "allowed_topics_add": allowed_topics,
            "custom_prompt_suggestion": "",
        }

    def _enabled_window_region_rules(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for r in self.rule_store.list_rules(enabled_only=True):
            if r.kind != "blocked_window_region":
                continue
            parsed = parse_window_region_rule(r.value)
            if parsed is not None:
                out.append({"id": int(r.id), "rule": parsed, "reason": r.reason})
        return out

    def _persist_candidates(
        self,
        raw_candidates: list[dict[str, Any]],
        *,
        auto_apply: bool,
        origin_proposal: str,
        origin_apply: str,
        policy: PolicyConfig,
        network_cfg: NetworkConfig,
        recent_events: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        existing_pairs = {
            (r.kind, r.value.lower())
            for r in self.rule_store.list_rules(enabled_only=True)
        }
        seen_batch: set[tuple[str, str]] = set()
        proposals_out: list[dict[str, Any]] = []
        dry_runs: list[dict[str, Any]] = []
        applied_any = False

        for item in raw_candidates:
            if not isinstance(item, dict):
                continue
            validated = self._validate_candidate(item.get("kind", ""), item.get("value"), network_cfg)
            if validated is None:
                continue
            kind, value = validated
            pair = (kind, value.lower())
            if pair in seen_batch or pair in existing_pairs:
                continue
            seen_batch.add(pair)

            try:
                conf = max(0.0, min(1.0, float(item.get("confidence", 0.85))))
            except (TypeError, ValueError):
                conf = 0.85
            reason = str(item.get("reason") or origin_proposal).strip()[:240]
            action_name = "allow_exception" if kind == "allowed_domain" else "block_rule"

            dry = self._dry_run_rule(
                kind,
                value,
                recent_events=recent_events,
                allowed_topics=policy.allowed_topics,
                policy=policy,
            )
            dry_runs.append(dry)

            applied_rule_id: int | None = None
            status = "pending"
            if auto_apply:
                entry = self.rule_store.add_rule(
                    kind=kind,
                    value=value,
                    origin=origin_apply,
                    confidence=conf,
                    reason=reason,
                )
                applied_rule_id = entry.id
                status = "applied"
                applied_any = True

            prop = self.rule_store.add_proposal(
                pending_id=None,
                action=action_name,
                rule_kind=kind,
                rule_value=value,
                confidence=conf,
                reason=reason,
                status=status,
                applied_rule_id=applied_rule_id,
            )
            prop_dict = prop.to_dict()
            prop_dict["human"] = describe_rule_human(kind, value, reason)
            proposals_out.append(prop_dict)

        if applied_any:
            self.cache.clear()
        return proposals_out, dry_runs

    async def analyze_samples(
        self,
        *,
        sample_ids: list[int] | None = None,
        user_goal: str = "",
        auto_apply: bool = False,
    ) -> dict[str, Any]:
        if sample_ids:
            loaded = [
                await asyncio.to_thread(self.inspection_store.get_sample, int(sid))
                for sid in sample_ids
            ]
            samples = [s for s in loaded if s is not None]
        else:
            samples = await asyncio.to_thread(self.inspection_store.list_samples, status="new", limit=20)

        if not samples:
            return {
                "analyzed_samples": 0,
                "ai_used": False,
                "summary": "Нет новых выделенных областей для анализа.",
                "proposals": [],
                "dry_run": [],
            }

        policy = self.policy_store.get_policy()
        profile = policy.active_profile()
        network_cfg = self.config_control.get_network()
        budget_cfg = self.config_control.get_budget()
        engine = self.engines.get(profile.provider)
        recent_events = await asyncio.to_thread(self.event_log.recent, 100)

        ai_used = False
        summary = ""
        raw_candidates: list[dict[str, Any]] = []

        can_use_ai = (
            engine.is_configured()
            and hasattr(engine, "chat_with_tools")
            and (self.budget_guard is None or not self.budget_guard.is_local_only())
        )
        if can_use_ai:
            sys_ctx = (
                await asyncio.to_thread(
                    self.agent_memory.build_system_context,
                    max_tokens=budget_cfg.max_heartbeat_context_tokens,
                )
                or "Ты архитектор правил ZeroNoise для Windows 11. Возвращай строгий JSON."
            )
            meta_rows = [
                {
                    "sample_id": s.id,
                    "process_name": s.process_name,
                    "window_title": s.window_title,
                    "normalized_bbox": {"rx": s.rx, "ry": s.ry, "rw": s.rw, "rh": s.rh},
                    "uia": {
                        "name": s.uia_name,
                        "control_type": s.uia_control_type,
                        "automation_id": s.uia_automation_id,
                    },
                    "user_note": s.note,
                }
                for s in samples[:12]
            ]
            prompt_text = (
                "Пользователь выделил проблемные/шумовые области экрана нативными средствами Windows.\n"
                "Сгенерируй оптимальные L0-правила ZeroNoise (предпочитай общие правила: blocked_url_pattern, blocked_domain, "
                "blocked_keyword, а для панелей/полок в нативных или фиксированных окнах используй blocked_window_region с JSON "
                'в value вида \'{"process":"chrome.exe","title_contains":"youtube","rx":0.1,"ry":0.2,"rw":0.3,"rh":0.4,"label":"..."}\').\n'
                f"Запрос пользователя: {user_goal.strip() or 'Убрать отвлекающий мусор в выделенных областях'}\n"
                f"Выделенные области:\n{json.dumps(meta_rows, ensure_ascii=False)}\n\n"
                "Верни СТРОГО JSON-объект:\n"
                '{"summary":"<кратко на русском>","rules":[{"kind":"blocked_window_region|blocked_url_pattern|blocked_domain|hard_block_domain|blocked_keyword|allowed_domain","value":"<строка или JSON>","confidence":0.9,"reason":"<кратко>"}]}'
            )
            parts: list[dict[str, Any]] = [{"text": prompt_text}]
            for s in samples[:6]:
                if s.crop_b64:
                    parts.append({"text": f"Скриншот области sample_id={s.id} ({s.process_name}):"})
                    parts.append({"inlineData": {"mimeType": "image/png", "data": s.crop_b64}})

            try:
                resp = await engine.chat_with_tools(  # type: ignore[attr-defined]
                    [{"role": "user", "parts": parts}],
                    system_instruction=sys_ctx,
                    tools=[],
                    profile=profile,
                    thinking_level_override=budget_cfg.force_heartbeat_thinking_level,
                )
                parsed = _extract_json_object(str(resp.get("text") or ""))
                if parsed and isinstance(parsed.get("rules"), list):
                    ai_used = True
                    summary = str(parsed.get("summary") or "ИИ проанализировал выделенные области.")
                    raw_candidates = list(parsed["rules"])
            except Exception:
                ai_used = False

        if not raw_candidates:
            summary, raw_candidates = self._offline_rules_from_samples(samples, user_goal=user_goal)

        proposals_out, dry_runs = await asyncio.to_thread(
            self._persist_candidates,
            raw_candidates,
            auto_apply=auto_apply,
            origin_proposal="inspector_ai" if ai_used else "inspector_local",
            origin_apply="inspector_auto",
            policy=policy,
            network_cfg=network_cfg,
            recent_events=recent_events,
        )
        await asyncio.to_thread(
            self.inspection_store.mark_samples_status,
            [s.id for s in samples],
            "analyzed",
        )

        region_rules = await asyncio.to_thread(self._enabled_window_region_rules)
        payload = {
            "analyzed_samples": len(samples),
            "ai_used": ai_used,
            "summary": summary,
            "proposals": proposals_out,
            "dry_run": dry_runs,
            "window_region_rules": region_rules,
        }
        self.data_hub.publish(HubEvent(type="proposals.updated", topic="proposals", source="discovery", payload=payload))
        if auto_apply and proposals_out:
            self.data_hub.publish(HubEvent(type="rules.updated", topic="rules", source="discovery", payload=payload))
        return payload

    async def synthesize_from_goal(
        self,
        *,
        goal: str,
        auto_apply: bool = False,
        update_policy_topics: bool = False,
    ) -> dict[str, Any]:
        clean_goal = (goal or "").strip()
        if not clean_goal:
            raise ValueError("Цель фильтрации не может быть пустой")

        policy = self.policy_store.get_policy()
        profile = policy.active_profile()
        network_cfg = self.config_control.get_network()
        budget_cfg = self.config_control.get_budget()
        engine = self.engines.get(profile.provider)
        recent_events = await asyncio.to_thread(self.event_log.recent, 100)

        ai_used = False
        parsed_res: dict[str, Any] | None = None

        can_use_ai = (
            engine.is_configured()
            and hasattr(engine, "chat_with_tools")
            and (self.budget_guard is None or not self.budget_guard.is_local_only())
        )
        if can_use_ai:
            sys_ctx = (
                await asyncio.to_thread(
                    self.agent_memory.build_system_context,
                    max_tokens=budget_cfg.max_heartbeat_context_tokens,
                )
                or "Ты архитектор правил ZeroNoise для Windows 11. Возвращай строгий JSON."
            )
            prompt_text = (
                "Ты архитектор правил ZeroNoise. По абстрактной цели пользователя сгенерируй L0-правила и настройки политики.\n"
                f"Текущие разрешённые темы: {json.dumps(policy.allowed_topics, ensure_ascii=False)}\n"
                f"Текущие блокируемые категории: {json.dumps(policy.blocked_categories, ensure_ascii=False)}\n"
                f"Защищённые домены (НИКОГДА не блокируй): {json.dumps(network_cfg.sni_bypass_hosts, ensure_ascii=False)}\n"
                f"Цель пользователя: {clean_goal}\n\n"
                "Верни СТРОГО JSON-объект:\n"
                '{"summary":"<кратко на русском>","rules":[{"kind":"blocked_domain|hard_block_domain|allowed_domain|blocked_url_pattern|blocked_keyword|blocked_window_region","value":"<str>","confidence":0.9,"reason":"<кратко>"}],'
                '"blocked_categories_add":["..."],"allowed_topics_add":["..."],"custom_prompt_suggestion":"..."}'
            )
            try:
                resp = await engine.chat_with_tools(  # type: ignore[attr-defined]
                    [{"role": "user", "parts": [{"text": prompt_text}]}],
                    system_instruction=sys_ctx,
                    tools=[],
                    profile=profile,
                    thinking_level_override=budget_cfg.force_heartbeat_thinking_level,
                )
                candidate = _extract_json_object(str(resp.get("text") or ""))
                if candidate and isinstance(candidate.get("rules"), list):
                    ai_used = True
                    parsed_res = candidate
            except Exception:
                ai_used = False

        if parsed_res is None:
            parsed_res = self._offline_rules_from_goal(clean_goal)

        summary = str(parsed_res.get("summary") or "Правила сформированы по цели.")
        raw_rules = list(parsed_res.get("rules") or [])
        blocked_cats_add = [str(x).strip() for x in (parsed_res.get("blocked_categories_add") or []) if str(x).strip()]
        allowed_topics_add = [str(x).strip() for x in (parsed_res.get("allowed_topics_add") or []) if str(x).strip()]
        custom_prompt_sug = str(parsed_res.get("custom_prompt_suggestion") or "").strip()

        proposals_out, dry_runs = await asyncio.to_thread(
            self._persist_candidates,
            raw_rules,
            auto_apply=auto_apply,
            origin_proposal="goal_ai" if ai_used else "goal_local",
            origin_apply="goal_auto",
            policy=policy,
            network_cfg=network_cfg,
            recent_events=recent_events,
        )

        policy_updated = False
        if update_policy_topics and (blocked_cats_add or allowed_topics_add):
            patch: dict[str, Any] = {}
            if blocked_cats_add:
                patch["blocked_categories"] = _merge_unique(policy.blocked_categories, blocked_cats_add)
            if allowed_topics_add:
                patch["allowed_topics"] = _merge_unique(policy.allowed_topics, allowed_topics_add)
            if patch:
                self.policy_store.update_policy(patch)
                await asyncio.to_thread(self.cache.clear)
                policy_updated = True

        region_rules = await asyncio.to_thread(self._enabled_window_region_rules)
        payload = {
            "goal": clean_goal,
            "ai_used": ai_used,
            "summary": summary,
            "proposals": proposals_out,
            "dry_run": dry_runs,
            "policy_suggestions": {
                "blocked_categories_add": blocked_cats_add,
                "allowed_topics_add": allowed_topics_add,
                "custom_prompt_suggestion": custom_prompt_sug,
                "applied_to_policy": policy_updated,
            },
            "window_region_rules": region_rules,
        }
        self.data_hub.publish(HubEvent(type="proposals.updated", topic="proposals", source="discovery", payload=payload))
        if auto_apply and proposals_out:
            self.data_hub.publish(HubEvent(type="rules.updated", topic="rules", source="discovery", payload=payload))
        return payload

    def _hydrate_ai_window_region_item(
        self,
        item: dict[str, Any],
        *,
        samples: list[InspectionSample],
        scopes_map: dict[int, str],
        clean_desc: str,
        abstract_enabled: bool,
    ) -> dict[str, Any]:
        if str(item.get("kind") or "").strip() != "blocked_window_region":
            return item
        raw_val = item.get("value")
        val_dict: dict[str, Any] = {}
        if isinstance(raw_val, dict):
            val_dict = dict(raw_val)
        elif isinstance(raw_val, str) and raw_val.strip():
            try:
                loaded = json.loads(raw_val)
                if isinstance(loaded, dict):
                    val_dict = dict(loaded)
            except Exception:
                val_dict = {}

        matched: InspectionSample | None = None
        sid_raw = item.get("sample_id") if item.get("sample_id") is not None else val_dict.get("sample_id")
        if sid_raw is not None:
            try:
                sid_int = int(sid_raw)
                matched = next((s for s in samples if int(s.id) == sid_int), None)
            except (TypeError, ValueError):
                matched = None
        proc_hint = str(val_dict.get("process") or val_dict.get("process_name") or "").strip().lower()
        if matched is None and proc_hint:
            matched = next((s for s in samples if (s.process_name or "").strip().lower() == proc_hint), None)
        if matched is None and len(samples) == 1:
            matched = samples[0]

        if matched is not None:
            if not proc_hint:
                val_dict["process"] = matched.process_name or "*"
            if not all(k in val_dict for k in ("rx", "ry", "rw", "rh")):
                nb = val_dict.get("normalized_bbox")
                if isinstance(nb, dict) and all(k in nb for k in ("rx", "ry", "rw", "rh")):
                    for k in ("rx", "ry", "rw", "rh"):
                        val_dict[k] = nb[k]
                else:
                    val_dict["rx"] = matched.rx
                    val_dict["ry"] = matched.ry
                    val_dict["rw"] = matched.rw
                    val_dict["rh"] = matched.rh
            if matched.id in scopes_map:
                val_dict["scope"] = scopes_map[matched.id]
            elif not val_dict.get("scope"):
                val_dict["scope"] = self._default_sample_scope(matched)
            if not val_dict.get("label"):
                val_dict["label"] = (matched.note or matched.uia_name or matched.uia_control_type or "Область")[:60]

        if str(val_dict.get("scope") or "").strip().lower() == "messages":
            has_kws = bool(val_dict.get("keywords"))
            has_abs = bool(str(val_dict.get("abstract_prompt") or "").strip())
            if not has_abs and abstract_enabled and clean_desc:
                val_dict["abstract_prompt"] = clean_desc[:280]
            if not has_kws and matched is not None:
                kws = self._extract_sample_keywords(matched, clean_desc)
                if kws:
                    val_dict["keywords"] = kws

        out_item = dict(item)
        out_item["value"] = val_dict
        return out_item

    async def _synthesize_plan_core(
        self,
        *,
        description: str = "",
        use_picked_samples: bool = True,
        abstract_enabled: bool = True,
        sample_scopes: dict[int, str] | None = None,
    ) -> dict[str, Any]:
        clean_desc = (description or "").strip()
        samples = (
            await asyncio.to_thread(self.inspection_store.list_samples, status="new", limit=20)
            if use_picked_samples
            else []
        )
        if not clean_desc and not samples:
            raise ValueError("Опишите, что не должно появляться, или выберите блоки в режиме «Исследование».")

        policy = self.policy_store.get_policy()
        profile = policy.active_profile()
        network_cfg = self.config_control.get_network()
        budget_cfg = self.config_control.get_budget()
        engine = self.engines.get(profile.provider)
        recent_events = await asyncio.to_thread(self.event_log.recent, 100)
        scopes_map = {int(k): str(v) for k, v in (sample_scopes or {}).items()}

        ai_used = False
        parsed_res: dict[str, Any] | None = None

        can_use_ai = (
            engine.is_configured()
            and hasattr(engine, "chat_with_tools")
            and (self.budget_guard is None or not self.budget_guard.is_local_only())
        )
        if can_use_ai:
            sys_ctx = (
                await asyncio.to_thread(
                    self.agent_memory.build_system_context,
                    max_tokens=budget_cfg.max_heartbeat_context_tokens,
                )
                or "Ты архитектор правил ZeroNoise для Windows 11. Возвращай строгий JSON."
            )
            meta_rows = [
                {
                    "sample_id": s.id,
                    "process_name": s.process_name,
                    "window_title": s.window_title,
                    "preferred_scope": self._default_sample_scope(s, scopes_map.get(s.id)),
                    "normalized_bbox": {"rx": s.rx, "ry": s.ry, "rw": s.rw, "rh": s.rh},
                    "uia": {
                        "name": s.uia_name,
                        "control_type": s.uia_control_type,
                        "automation_id": s.uia_automation_id,
                    },
                }
                for s in samples[:12]
            ]
            prompt_text = (
                "Ты единый генератор правил фильтрации ZeroNoise (L0 + абстрактный ИИ-фильтр).\n"
                "ВАЖНО:\n"
                "1) Для мессенджеров/чатов/лент новостей (Telegram, Discord, списки, широкие группы) в `blocked_window_region` ставь "
                '`"scope":"messages"`, `"keywords":[...]` и `"abstract_prompt":"..."` — тогда сам гаджет остаётся прозрачным/рабочим, '
                'а скрываются ТОЛЬКО подходящие сообщения внутри него! Ставь `"scope":"region"` только для статичных баннеров.\n'
                '2) Для мессенджеров (telegram.exe, discord.exe и т.п.) оставляй `"title_contains":""`, если пользователь явно не просил ограничить одним каналом.\n'
                "3) Для YouTube и веб-лент в браузере (chrome.exe, msedge.exe, browser.exe и т.п.) предпочитай `blocked_url_pattern`, `blocked_keyword` и категории шума (чтобы фильтровались только отдельные карточки и вкладки, без грубых прямоугольников поверх браузера).\n"
                "4) В поле `value` для `blocked_window_region` ОБЯЗАТЕЛЬНО передавай плоский JSON с ключами `process`, `rx`, `ry`, `rw`, `rh` "
                "(плюс `title_contains`, `label`, `scope`, `keywords`, `abstract_prompt`, опционально `sample_id`), например:\n"
                '\'{"process":"telegram.exe","title_contains":"","rx":0.35,"ry":0.10,"rw":0.60,"rh":0.80,"label":"Лента чата","scope":"messages","keywords":["реклама","шок"],"abstract_prompt":"скрывать кликбейт, мемы и рекламу"}\'\n'
                f"Защищённые домены (НИКОГДА не блокируй): {json.dumps(network_cfg.sni_bypass_hosts, ensure_ascii=False)}\n"
                f"Абстрактный фильтр разрешён: {bool(abstract_enabled)}\n"
                f"Описание от пользователя (что не должно появляться): {clean_desc or '(не задано, суди по выбранным блокам)'}\n"
                f"Выбранные пользователем блоки экрана ({len(meta_rows)}): {json.dumps(meta_rows, ensure_ascii=False)}\n\n"
                "Верни СТРОГО JSON-объект:\n"
                '{"summary":"<кратко на русском>","rules":[{"kind":"blocked_domain|hard_block_domain|allowed_domain|blocked_url_pattern|blocked_keyword|blocked_window_region","value":"<строка или плоский JSON>","confidence":0.9,"reason":"<кратко>"}],'
                '"blocked_categories_add":["..."],"allowed_topics_add":["..."]}'
            )
            parts: list[dict[str, Any]] = [{"text": prompt_text}]
            for s in samples[:6]:
                if s.crop_b64:
                    parts.append({"text": f"Скриншот блока sample_id={s.id} ({s.process_name}):"})
                    parts.append({"inlineData": {"mimeType": "image/png", "data": s.crop_b64}})
            try:
                resp = await engine.chat_with_tools(  # type: ignore[attr-defined]
                    [{"role": "user", "parts": parts}],
                    system_instruction=sys_ctx,
                    tools=[],
                    profile=profile,
                    thinking_level_override=budget_cfg.force_heartbeat_thinking_level,
                )
                cand = _extract_json_object(str(resp.get("text") or ""))
                if cand and isinstance(cand.get("rules"), list):
                    ai_used = True
                    parsed_res = cand
            except Exception:
                ai_used = False

        if parsed_res is None:
            raw_rules: list[dict[str, Any]] = []
            blocked_cats_add: list[str] = []
            allowed_topics_add: list[str] = []
            parts_sum: list[str] = []
            if samples:
                s_sum, s_rules = self._offline_rules_from_samples(
                    samples,
                    user_goal=clean_desc,
                    sample_scopes=scopes_map,
                    abstract_enabled=abstract_enabled,
                )
                raw_rules.extend(s_rules)
                parts_sum.append(s_sum)
            if clean_desc:
                g_res = self._offline_rules_from_goal(clean_desc)
                raw_rules.extend(list(g_res.get("rules") or []))
                blocked_cats_add.extend(list(g_res.get("blocked_categories_add") or []))
                allowed_topics_add.extend(list(g_res.get("allowed_topics_add") or []))
                parts_sum.append(str(g_res.get("summary") or ""))
            parsed_res = {
                "summary": " ".join(p for p in parts_sum if p) or "Правила сформированы локально (0 токенов).",
                "rules": raw_rules,
                "blocked_categories_add": blocked_cats_add,
                "allowed_topics_add": allowed_topics_add,
            }

        summary = str(parsed_res.get("summary") or "Правила сформированы.")
        raw_rules = list(parsed_res.get("rules") or [])
        blocked_cats_add = [str(x).strip() for x in (parsed_res.get("blocked_categories_add") or []) if str(x).strip()]
        allowed_topics_add = [str(x).strip() for x in (parsed_res.get("allowed_topics_add") or []) if str(x).strip()]

        existing_pairs = {
            (r.kind, r.value.lower())
            for r in self.rule_store.list_rules(enabled_only=True)
        }
        seen_batch: set[tuple[str, str]] = set()
        planned_rules: list[dict[str, Any]] = []

        def _collect_planned(candidates_list: list[dict[str, Any]]) -> None:
            for raw_item in candidates_list:
                if not isinstance(raw_item, dict):
                    continue
                item = self._hydrate_ai_window_region_item(
                    raw_item,
                    samples=samples,
                    scopes_map=scopes_map,
                    clean_desc=clean_desc or summary,
                    abstract_enabled=abstract_enabled,
                )
                validated = self._validate_candidate(item.get("kind", ""), item.get("value"), network_cfg)
                if validated is None:
                    continue
                kind, value = validated
                pair = (kind, value.lower())
                if pair in seen_batch or pair in existing_pairs:
                    continue
                seen_batch.add(pair)
                try:
                    conf = max(0.0, min(1.0, float(item.get("confidence", 0.85))))
                except (TypeError, ValueError):
                    conf = 0.85
                reason = str(item.get("reason") or "Правило фильтрации").strip()[:240]
                dry = self._dry_run_rule(
                    kind,
                    value,
                    recent_events=recent_events,
                    allowed_topics=policy.allowed_topics,
                    policy=policy,
                )
                human = describe_rule_human(kind, value, reason)
                matched_samples: list[str] = []
                if kind == "blocked_window_region":
                    parsed_reg = parse_window_region_rule(value) or {}
                    kws = [k.lower() for k in (parsed_reg.get("keywords") or [])]
                    for s in samples:
                        if s.uia_name:
                            txt_s = s.uia_name.replace("\n", " ").strip()[:140]
                            if not kws or any(k in txt_s.lower() for k in kws) or parsed_reg.get("abstract_prompt"):
                                if txt_s and txt_s not in matched_samples:
                                    matched_samples.append(txt_s)
                elif kind == "blocked_keyword":
                    for s in samples:
                        if s.uia_name and value.lower() in s.uia_name.lower():
                            matched_samples.append(s.uia_name.replace("\n", " ").strip()[:140])

                planned_rules.append(
                    {
                        "kind": kind,
                        "value": value,
                        "confidence": conf,
                        "reason": reason,
                        "human": human,
                        "dry_run": dry,
                        "matched_sample_texts": (matched_samples or dry.get("sample_titles") or [])[:4],
                    }
                )

        _collect_planned(raw_rules)

        if not planned_rules and (samples or clean_desc):
            fb_rules: list[dict[str, Any]] = []
            if samples:
                _s_sum, s_rules = self._offline_rules_from_samples(
                    samples,
                    user_goal=clean_desc or summary,
                    sample_scopes=scopes_map,
                    abstract_enabled=abstract_enabled,
                )
                fb_rules.extend(s_rules)
            if clean_desc:
                g_res = self._offline_rules_from_goal(clean_desc)
                fb_rules.extend(list(g_res.get("rules") or []))
                if not blocked_cats_add:
                    blocked_cats_add = list(g_res.get("blocked_categories_add") or [])
                if not allowed_topics_add:
                    allowed_topics_add = list(g_res.get("allowed_topics_add") or [])
            _collect_planned(fb_rules)

        return {
            "description": clean_desc,
            "samples": samples,
            "policy": policy,
            "network_cfg": network_cfg,
            "recent_events": recent_events,
            "ai_used": ai_used,
            "summary": summary,
            "blocked_categories_add": blocked_cats_add,
            "allowed_topics_add": allowed_topics_add,
            "planned_rules": planned_rules,
            "abstract_filter": {
                "enabled": bool(abstract_enabled and bool(clean_desc or blocked_cats_add)),
                "prompt": clean_desc,
                "blocked_categories": _merge_unique(policy.blocked_categories, blocked_cats_add) if abstract_enabled else [],
                "allowed_topics": _merge_unique(policy.allowed_topics, allowed_topics_add),
            },
        }

    async def preview_blocking_plan(
        self,
        *,
        description: str = "",
        use_picked_samples: bool = True,
        abstract_enabled: bool = True,
        sample_scopes: dict[int, str] | None = None,
    ) -> dict[str, Any]:
        """Dry-run synthesis returning human-readable descriptions without mutating rules or samples."""
        ctx = await self._synthesize_plan_core(
            description=description,
            use_picked_samples=use_picked_samples,
            abstract_enabled=abstract_enabled,
            sample_scopes=sample_scopes,
        )
        return {
            "description": ctx["description"],
            "analyzed_samples": len(ctx["samples"]),
            "sample_ids": [s.id for s in ctx["samples"]],
            "ai_used": ctx["ai_used"],
            "summary": ctx["summary"],
            "abstract_filter": ctx["abstract_filter"],
            "planned_rules": ctx["planned_rules"],
            "blocked_categories_add": ctx["blocked_categories_add"],
            "allowed_topics_add": ctx["allowed_topics_add"],
        }

    async def apply_blocking_plan(
        self,
        *,
        rules: list[dict[str, Any]],
        description: str = "",
        abstract_enabled: bool = True,
        blocked_categories: list[str] | None = None,
        allowed_topics: list[str] | None = None,
        mark_sample_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        """Applies user-reviewed blocking rules and optional abstract criteria cleanly."""
        policy = self.policy_store.get_policy()
        network_cfg = self.config_control.get_network()
        recent_events = await asyncio.to_thread(self.event_log.recent, 100)

        proposals_out, dry_runs = await asyncio.to_thread(
            self._persist_candidates,
            rules,
            auto_apply=True,
            origin_proposal="plan_manual",
            origin_apply="plan_auto",
            policy=policy,
            network_cfg=network_cfg,
            recent_events=recent_events,
        )

        patch: dict[str, Any] = {}
        clean_desc = (description or "").strip()
        if abstract_enabled and clean_desc:
            patch["custom_prompt"] = clean_desc
        elif not abstract_enabled and clean_desc == "" and not rules:
            pass
        if abstract_enabled and blocked_categories:
            patch["blocked_categories"] = _merge_unique(policy.blocked_categories, list(blocked_categories))
        if allowed_topics:
            patch["allowed_topics"] = _merge_unique(policy.allowed_topics, list(allowed_topics))
        if patch:
            self.policy_store.update_policy(patch)
            await asyncio.to_thread(self.cache.clear)

        if mark_sample_ids:
            await asyncio.to_thread(
                self.inspection_store.mark_samples_status,
                [int(sid) for sid in mark_sample_ids],
                "analyzed",
            )

        region_rules = await asyncio.to_thread(self._enabled_window_region_rules)
        applied_count = sum(1 for p in proposals_out if p.get("status") == "applied")
        pending_count = sum(1 for p in proposals_out if p.get("status") == "pending")
        payload = {
            "description": clean_desc,
            "applied_count": applied_count,
            "pending_count": pending_count,
            "policy_updated": bool(patch),
            "summary": f"Применено правил: {applied_count}.",
            "proposals": proposals_out,
            "dry_run": dry_runs,
            "window_region_rules": region_rules,
        }
        self.data_hub.publish(HubEvent(type="proposals.updated", topic="proposals", source="discovery", payload=payload))
        if proposals_out or patch:
            self.data_hub.publish(HubEvent(type="rules.updated", topic="rules", source="discovery", payload=payload))
        return payload

    async def generate_blocking_rules(
        self,
        *,
        description: str = "",
        auto_apply: bool = True,
        use_picked_samples: bool = True,
        abstract_enabled: bool = True,
        sample_scopes: dict[int, str] | None = None,
    ) -> dict[str, Any]:
        """Single unified entry point combining user description + explored blocks into L0 + abstract rules."""
        ctx = await self._synthesize_plan_core(
            description=description,
            use_picked_samples=use_picked_samples,
            abstract_enabled=abstract_enabled,
            sample_scopes=sample_scopes,
        )
        ai_used = bool(ctx["ai_used"])
        proposals_out, dry_runs = await asyncio.to_thread(
            self._persist_candidates,
            ctx["planned_rules"],
            auto_apply=auto_apply,
            origin_proposal="unified_ai" if ai_used else "unified_local",
            origin_apply="unified_auto",
            policy=ctx["policy"],
            network_cfg=ctx["network_cfg"],
            recent_events=ctx["recent_events"],
        )

        patch: dict[str, Any] = {}
        clean_desc = ctx["description"]
        if abstract_enabled and clean_desc:
            patch["custom_prompt"] = clean_desc
        if abstract_enabled and ctx["blocked_categories_add"]:
            patch["blocked_categories"] = _merge_unique(
                ctx["policy"].blocked_categories,
                ctx["blocked_categories_add"],
            )
        if ctx["allowed_topics_add"]:
            patch["allowed_topics"] = _merge_unique(
                ctx["policy"].allowed_topics,
                ctx["allowed_topics_add"],
            )
        if patch:
            self.policy_store.update_policy(patch)
            await asyncio.to_thread(self.cache.clear)

        samples = ctx["samples"]
        if samples and (proposals_out or patch):
            await asyncio.to_thread(
                self.inspection_store.mark_samples_status,
                [s.id for s in samples],
                "analyzed",
            )

        region_rules = await asyncio.to_thread(self._enabled_window_region_rules)
        applied_count = sum(1 for p in proposals_out if p.get("status") == "applied")
        pending_count = sum(1 for p in proposals_out if p.get("status") == "pending")
        payload = {
            "description": clean_desc,
            "analyzed_samples": len(samples),
            "applied_count": applied_count,
            "pending_count": pending_count,
            "policy_updated": bool(patch),
            "ai_used": ai_used,
            "summary": ctx["summary"],
            "abstract_filter": ctx["abstract_filter"],
            "proposals": proposals_out,
            "dry_run": dry_runs,
            "window_region_rules": region_rules,
        }
        self.data_hub.publish(HubEvent(type="proposals.updated", topic="proposals", source="discovery", payload=payload))
        if auto_apply and (proposals_out or patch):
            self.data_hub.publish(HubEvent(type="rules.updated", topic="rules", source="discovery", payload=payload))
        return payload
