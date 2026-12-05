"""Google Gemini REST v1beta engine (Decisions API gemini-decision-1, Gemini 3.5 Flash-Lite, and MRL Embeddings)."""

from __future__ import annotations

import asyncio
import json
import time
from typing import TYPE_CHECKING, Any

import httpx

from zeronoise.adapters.dpapi_secrets import mask_secret, sanitize_secret
from zeronoise.adapters.engines.base import (
    BaseHttpEngine,
    ProviderError,
    build_system_instruction,
    clamp01,
    parse_results_payload,
    rows_to_judgments,
)
from zeronoise.core.domain.audit import estimate_tokens_conservative
from zeronoise.core.domain.models import Observation
from zeronoise.core.domain.scoring import l2_normalize
from zeronoise.core.ports import AiJudgment, BudgetGuardPort, SecretManagerPort

if TYPE_CHECKING:
    from zeronoise.config import EngineProfile, PolicyConfig


GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"
DECISIONS_URL = f"{GEMINI_API_BASE}/decisions"

RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "results": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "id": {"type": "STRING"},
                    "verdict": {"type": "STRING", "enum": ["ALLOW", "BLOCK"]},
                    "noise_score": {"type": "NUMBER"},
                    "confidence": {"type": "NUMBER"},
                    "category": {"type": "STRING"},
                    "reason": {"type": "STRING"},
                },
                "required": ["id", "verdict", "noise_score", "confidence", "category", "reason"],
            },
        }
    },
    "required": ["results"],
}


class GoogleGeminiEngine(BaseHttpEngine):
    """Google Gemini engine with Decisions API (gemini-decision-1), Gemini 3.5 Flash-Lite, and BudgetGuard."""

    provider_id = "google"
    requires_api_key = True

    def __init__(
        self,
        *,
        secret_manager: SecretManagerPort,
        budget_guard: BudgetGuardPort | None = None,
        client=None,
        timeout=None,
        max_concurrency: int = 4,
    ) -> None:
        super().__init__(
            secret_manager=secret_manager,
            client=client,
            timeout=timeout,
            max_concurrency=max_concurrency,
        )
        self.budget_guard = budget_guard

    def _headers(self, api_key: str) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        }

    async def verify_key(self, api_key: str, *, profile: EngineProfile) -> dict[str, Any]:
        raw = (api_key or "").strip()
        cleaned = sanitize_secret(raw)
        had_extra_quotes = bool(raw and cleaned != raw)
        masked = mask_secret(cleaned)
        if not cleaned:
            return {
                "valid": False,
                "provider": self.provider_id,
                "status_code": 0,
                "latency_ms": 0.0,
                "key_masked": "",
                "had_extra_quotes": had_extra_quotes,
                "error": "API-ключ Google не задан",
            }

        url = f"{GEMINI_API_BASE}/models?pageSize=50"
        t0 = time.perf_counter()
        try:
            resp = await self._get_raw(url, {"x-goog-api-key": cleaned}, timeout=6.0)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            if resp.status_code == 200:
                payload = resp.json() if resp.content else {}
                raw_models = payload.get("models") if isinstance(payload, dict) else []
                names = [
                    str(m.get("name") or "").removeprefix("models/")
                    for m in (raw_models or [])
                    if isinstance(m, dict) and m.get("name")
                ]
                name_set = set(names)
                configured = {
                    "text_model": {"name": profile.text_model, "listed": profile.text_model in name_set},
                    "embed_model": {"name": profile.embed_model, "listed": profile.embed_model in name_set},
                    "decision_model": {"name": profile.decision_model, "listed": profile.decision_model in name_set},
                }
                return {
                    "valid": True,
                    "provider": self.provider_id,
                    "status_code": 200,
                    "latency_ms": latency_ms,
                    "key_masked": masked,
                    "had_extra_quotes": had_extra_quotes,
                    "models_count": len(names),
                    "sample_models": names[:8],
                    "configured_models": configured,
                }
            err_msg = f"HTTP {resp.status_code}"
            try:
                err_json = resp.json()
                detail = ((err_json.get("error") or {}) if isinstance(err_json, dict) else {}).get("message")
                if detail:
                    err_msg = str(detail).replace(cleaned, masked or "***")
            except Exception:
                pass
            return {
                "valid": False,
                "provider": self.provider_id,
                "status_code": int(resp.status_code),
                "latency_ms": latency_ms,
                "key_masked": masked,
                "had_extra_quotes": had_extra_quotes,
                "error": err_msg[:280],
            }
        except httpx.HTTPError as exc:
            return {
                "valid": False,
                "provider": self.provider_id,
                "status_code": 0,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "key_masked": masked,
                "had_extra_quotes": had_extra_quotes,
                "error": f"Сетевая ошибка: {type(exc).__name__}",
            }

    def _check_budget(self, model: str, *, vision_crops: int = 0) -> tuple[bool, str]:
        if self.budget_guard is None:
            return True, "ok"
        return self.budget_guard.can_spend(self.provider_id, model, vision_crops=vision_crops)

    def _record_budget(
        self,
        model: str,
        *,
        input_tokens: int,
        output_tokens: int = 0,
        thinking_tokens: int = 0,
        vision_crops: int = 0,
    ) -> None:
        if self.budget_guard is not None:
            self.budget_guard.record_usage(
                provider=self.provider_id,
                model=model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                thinking_tokens=thinking_tokens,
                vision_crops=vision_crops,
            )

    @staticmethod
    def _build_gen_config(
        *,
        model: str,
        profile: EngineProfile,
        thinking_level_override: str | None = None,
        structured_json: bool = False,
        temperature: float = 0.2,
    ) -> dict[str, Any]:
        cfg: dict[str, Any] = {}
        if structured_json:
            cfg["responseMimeType"] = "application/json"
            cfg["responseSchema"] = RESPONSE_SCHEMA

        # Gemini 3.5+ uses thinkingConfig.thinkingLevel and rejects temperature/topP/topK
        if model.startswith("gemini-3"):
            lvl = (thinking_level_override or profile.thinking_level or "MINIMAL").strip().upper()
            cfg["thinkingConfig"] = {"thinkingLevel": lvl}
        else:
            cfg["temperature"] = float(temperature)
            if model.startswith("gemini-2.5"):
                cfg["thinkingConfig"] = {"thinkingBudget": int(profile.thinking_budget)}
        return cfg

    async def embed_batch(
        self,
        texts: list[str],
        *,
        model: str,
        dim: int,
        task_type: str = "CLASSIFICATION",
    ) -> list[list[float]] | None:
        api_key = self._api_key()
        if not api_key or not texts:
            return None

        allowed, reason = self._check_budget(model)
        if not allowed:
            self.telemetry.record_error(f"Budget guard blocked embed ({reason})")
            return None

        url = f"{GEMINI_API_BASE}/models/{model}:batchEmbedContents"
        all_vectors: list[list[float]] = []

        for start in range(0, len(texts), 100):
            chunk = texts[start : start + 100]
            body = {
                "requests": [
                    {
                        "model": f"models/{model}",
                        "content": {"parts": [{"text": (t or "")[:2000]}]},
                        "taskType": task_type,
                        "outputDimensionality": dim,
                    }
                    for t in chunk
                ]
            }
            t0 = time.perf_counter()
            try:
                data = await self._post_json(url, self._headers(api_key), body)
                self.telemetry.record_embed(latency_ms=(time.perf_counter() - t0) * 1000.0)
                est_tokens = sum(estimate_tokens_conservative((t or "")[:2000]) for t in chunk)
                self._record_budget(model, input_tokens=est_tokens)
                embeddings = data.get("embeddings")
                if not isinstance(embeddings, list) or len(embeddings) != len(chunk):
                    self.telemetry.record_error(f"Unexpected embeddings count from {model}")
                    return None
                for emb in embeddings:
                    vals = emb.get("values") if isinstance(emb, dict) else None
                    if not isinstance(vals, list) or len(vals) != dim:
                        self.telemetry.record_error(f"Unexpected embedding dim (expected {dim})")
                        return None
                    all_vectors.append(l2_normalize([float(x) for x in vals]))
            except ProviderError as exc:
                self.telemetry.record_error(f"Embed error: {exc}")
                return None
            except Exception as exc:
                self.telemetry.record_error(f"Embed error: {type(exc).__name__}: {exc}")
                return None

        return all_vectors

    async def decide_batch(
        self,
        items: list[Observation],
        *,
        policy: PolicyConfig,
        profile: EngineProfile,
        recent_examples: list[dict[str, Any]],
    ) -> dict[str, AiJudgment]:
        """Classifies and routes a batch of text + image observations via POST /v1beta/decisions (0 output tokens)."""
        api_key = self._api_key()
        if not api_key or not items:
            return {}

        model = profile.decision_model or "gemini-decision-1"
        fb_lines = [
            f"- [{ex.get('label')}] ({ex.get('domain_or_app', '')}): {ex.get('text', '')}"
            for ex in recent_examples[:8]
            if ex.get("text")
        ]
        fb_block = "\n".join(fb_lines) if fb_lines else "Пока нет."
        cat_criteria: dict[str, str] = {}
        for cat in policy.blocked_categories:
            clean = (cat or "").strip()
            if clean:
                cat_criteria[clean] = f"Контент относится к нежелательной категории «{clean}»."
        cat_criteria["полезное"] = f"Полезный материал по темам: {', '.join(policy.allowed_topics)}."
        cat_criteria["нейтральное"] = "Нейтральный рабочий или бытовой элемент, не являющийся явным шумом."

        route_criteria = {
            "cache_only": "Очевидный разовый вердикт, доработка правил агентом не требуется.",
            "propose_rule": "Повторяющийся домен/источник или слово-триггер — передать OpenClaw-агенту для правила.",
            "escalate_gemini": "Неоднозначный случай, нужен глубокий разбор генеративной моделью.",
        }

        merged: dict[str, AiJudgment] = {}
        for start in range(0, len(items), 50):
            chunk = items[start : start + 50]
            vision_count = sum(1 for obs in chunk if obs.image_b64)
            allowed, reason = self._check_budget(model, vision_crops=vision_count)
            if not allowed:
                self.telemetry.record_error(f"Budget guard blocked decisions ({reason})")
                break

            compact_items = [
                {
                    "idx": idx,
                    "id": obs.id,
                    "source": obs.source,
                    "app_or_domain": obs.app_or_domain,
                    "url": (obs.url or "")[:240],
                    "title": (obs.title or "")[:280],
                    "snippet": (obs.snippet or "")[:280],
                    "has_image": bool(obs.image_b64),
                }
                for idx, obs in enumerate(chunk)
            ]

            input_blocks: list[dict[str, Any]] = [
                {
                    "type": "text",
                    "text": (
                        f"Политика ZeroNoise (режим={policy.mode}).\n"
                        f"Шум (BLOCK): {', '.join(policy.blocked_categories)}.\n"
                        f"Полезно (ALLOW): {', '.join(policy.allowed_topics)}.\n"
                        f"Правило: {policy.custom_prompt}\n"
                        f"Фидбэк:\n{fb_block}\n\n"
                        f"Элементы:\n{json.dumps(compact_items, ensure_ascii=False)}"
                    ),
                }
            ]
            for idx, obs in enumerate(chunk):
                if obs.image_b64:
                    input_blocks.append({"type": "text", "text": f"Изображение для idx={idx} (id={obs.id}):"})
                    input_blocks.append(
                        {
                            "type": "image",
                            "data": obs.image_b64,
                            "mime_type": "image/jpeg",
                            "resolution": "low",
                        }
                    )

            questions: dict[str, Any] = {}
            for idx, obs in enumerate(chunk):
                label = obs.title or obs.app_or_domain or obs.url or obs.id
                questions[f"i{idx}_noise"] = {
                    "type": "noul",
                    "instructions": f"Является ли элемент idx={idx} («{label[:80]}») информационным шумом по политике?",
                    "criteria": {
                        "true_description": "Реклама, кликбейт, отвлекающие новости, казино, спам.",
                        "false_description": "Полезный технический, учебный, рабочий или нейтральный контент.",
                    },
                }
                questions[f"i{idx}_cat"] = {
                    "type": "choice",
                    "instructions": f"Выбери категорию элемента idx={idx}.",
                    "criteria": cat_criteria,
                }
                questions[f"i{idx}_route"] = {
                    "type": "choice",
                    "instructions": f"Нужно ли передавать элемент idx={idx} генеративному агенту?",
                    "criteria": route_criteria,
                }

            body = {
                "model": model,
                "input": input_blocks,
                "questions": questions,
            }

            t0 = time.perf_counter()
            try:
                data = await self._post_json(DECISIONS_URL, self._headers(api_key), body)
                usage = data.get("usageMetadata") or {}
                in_tok = int(usage.get("promptTokenCount") or 0)
                cached_tok = int(usage.get("cachedContentTokenCount") or 0)
                self.telemetry.record_generate(
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    prompt_tokens=in_tok,
                    cached_tokens=cached_tok,
                )
                self._record_budget(model, input_tokens=in_tok, output_tokens=0, thinking_tokens=0, vision_crops=vision_count)

                answers = data.get("answers") or {}
                for idx, obs in enumerate(chunk):
                    a_noise = answers.get(f"i{idx}_noise")
                    if not isinstance(a_noise, dict):
                        continue
                    noise_prob = clamp01(a_noise.get("noul"), 0.5)
                    conf = clamp01(a_noise.get("confidence"), 0.8)
                    verdict = "BLOCK" if noise_prob >= policy.thresholds.semantic_block else "ALLOW"
                    a_cat = answers.get(f"i{idx}_cat")
                    category = (
                        str(a_cat.get("choice"))
                        if isinstance(a_cat, dict) and a_cat.get("choice")
                        else ("шум (decision-1)" if verdict == "BLOCK" else "полезное (decision-1)")
                    )
                    a_route = answers.get(f"i{idx}_route")
                    route = (
                        str(a_route.get("choice"))
                        if isinstance(a_route, dict) and a_route.get("choice")
                        else "cache_only"
                    )
                    merged[obs.id] = AiJudgment(
                        id=obs.id,
                        verdict=verdict,
                        noise_score=round(noise_prob, 3),
                        confidence=round(conf, 3),
                        category=category,
                        reason=f"Decisions API ({model}): p={noise_prob:.2f}, route={route}",
                        route=route,
                    )
            except ProviderError as exc:
                self.telemetry.record_error(f"Decisions error: {exc}")
                break
            except Exception as exc:
                self.telemetry.record_error(f"Decisions error: {type(exc).__name__}: {exc}")
                break

        return merged

    async def audit_false_positives_batch(
        self,
        candidates: list[dict[str, Any]],
        *,
        policy: PolicyConfig,
        profile: EngineProfile,
    ) -> dict[int, dict[str, Any]]:
        """Audits suspicious BLOCK events via gemini-decision-1 in one batch (0 output tokens)."""
        api_key = self._api_key()
        if not api_key or not candidates:
            return {}

        model = profile.decision_model or "gemini-decision-1"
        allowed, reason = self._check_budget(model)
        if not allowed:
            self.telemetry.record_error(f"Budget guard blocked audit ({reason})")
            return {}

        batch = candidates[:40]
        compact = [
            {
                "idx": idx,
                "event_id": int(c["event_id"]),
                "app_or_domain": c.get("app_or_domain", ""),
                "url": str(c.get("url", ""))[:200],
                "title": str(c.get("title", ""))[:220],
                "reason": str(c.get("reason", ""))[:160],
                "signals": c.get("signals", []),
            }
            for idx, c in enumerate(batch)
        ]

        questions: dict[str, Any] = {}
        for idx, c in enumerate(batch):
            questions[f"fp{idx}_is_fp"] = {
                "type": "noul",
                "instructions": (
                    f"Является ли блокировка idx={idx} («{str(c.get('title') or c.get('app_or_domain'))[:80]}») "
                    "ОШИБОЧНОЙ (false positive), учитывая полезные темы пользователя?"
                ),
                "criteria": {
                    "true_description": "Это полезный рабочий, учебный или технический ресурс/статья — блокировка ошибочна.",
                    "false_description": "Это действительно информационный шум/реклама/кликбейт — блокировка верна.",
                },
            }
            questions[f"fp{idx}_fix"] = {
                "type": "choice",
                "instructions": f"Какое исправление применить для idx={idx}?",
                "criteria": {
                    "keep_block": "Блокировка верна, ничего не менять.",
                    "whitelist_domain": "Добавить домен в исключения (allowed_domain).",
                    "disable_rule": "Отключить сработавшее автоматическое правило.",
                    "narrow_keyword": "Ослабить или сузить ключевое слово-триггер.",
                },
            }

        body = {
            "model": model,
            "input": [
                {
                    "type": "text",
                    "text": (
                        f"Аудит ложных срабатываний ZeroNoise.\n"
                        f"Полезные темы (ALLOW): {', '.join(policy.allowed_topics)}.\n"
                        f"Шум (BLOCK): {', '.join(policy.blocked_categories)}.\n"
                        f"События:\n{json.dumps(compact, ensure_ascii=False)}"
                    ),
                }
            ],
            "questions": questions,
        }

        t0 = time.perf_counter()
        try:
            data = await self._post_json(DECISIONS_URL, self._headers(api_key), body)
            usage = data.get("usageMetadata") or {}
            in_tok = int(usage.get("promptTokenCount") or 0)
            self.telemetry.record_generate(
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                prompt_tokens=in_tok,
                cached_tokens=int(usage.get("cachedContentTokenCount") or 0),
            )
            self._record_budget(model, input_tokens=in_tok, output_tokens=0, thinking_tokens=0)

            answers = data.get("answers") or {}
            out: dict[int, dict[str, Any]] = {}
            for idx, c in enumerate(batch):
                a_fp = answers.get(f"fp{idx}_is_fp")
                a_fix = answers.get(f"fp{idx}_fix")
                if not isinstance(a_fp, dict):
                    continue
                out[int(c["event_id"])] = {
                    "ai_fp_probability": clamp01(a_fp.get("noul"), 0.5),
                    "ai_confidence": clamp01(a_fp.get("confidence"), 0.75),
                    "ai_fix": str(a_fix.get("choice")) if isinstance(a_fix, dict) and a_fix.get("choice") else "keep_block",
                }
            return out
        except Exception as exc:
            self.telemetry.record_error(f"Audit decisions error: {type(exc).__name__}: {exc}")
            return {}

    async def classify_batch(
        self,
        items: list[Observation],
        *,
        policy: PolicyConfig,
        profile: EngineProfile,
        recent_examples: list[dict[str, Any]],
    ) -> dict[str, AiJudgment]:
        api_key = self._api_key()
        if not api_key or not items:
            return {}

        merged: dict[str, AiJudgment] = {}
        remaining = list(items)
        if (profile.decision_model or "").startswith("gemini-decision"):
            dec_res = await self.decide_batch(
                remaining,
                policy=policy,
                profile=profile,
                recent_examples=recent_examples,
            )
            if dec_res:
                merged.update(dec_res)
                remaining = [obs for obs in remaining if obs.id not in merged]
            if not remaining:
                return merged

        text_items = [obs for obs in remaining if not obs.image_b64]
        vision_items = [obs for obs in remaining if obs.image_b64]

        tasks = []
        if text_items:
            tasks.append(
                self._classify_subset(
                    text_items,
                    api_key=api_key,
                    model=profile.text_model,
                    policy=policy,
                    profile=profile,
                    recent_examples=recent_examples,
                )
            )
        if vision_items:
            tasks.append(
                self._classify_subset(
                    vision_items,
                    api_key=api_key,
                    model=profile.vision_model,
                    policy=policy,
                    profile=profile,
                    recent_examples=recent_examples,
                )
            )

        for sub in await asyncio.gather(*tasks):
            merged.update(sub)
        return merged

    async def _classify_subset(
        self,
        items: list[Observation],
        *,
        api_key: str,
        model: str,
        policy: PolicyConfig,
        profile: EngineProfile,
        recent_examples: list[dict[str, Any]],
    ) -> dict[str, AiJudgment]:
        vision_count = sum(1 for obs in items if obs.image_b64)
        allowed, reason = self._check_budget(model, vision_crops=vision_count)
        if not allowed:
            self.telemetry.record_error(f"Budget guard blocked generate ({reason})")
            return {}

        url = f"{GEMINI_API_BASE}/models/{model}:generateContent"
        system_text = build_system_instruction(policy)

        fb_lines = [
            f"- [{ex.get('label')}] ({ex.get('domain_or_app', '')}): {ex.get('text', '')}"
            for ex in recent_examples[:8]
            if ex.get("text")
        ]
        fb_block = "\n".join(fb_lines) if fb_lines else "Пока нет."

        compact_items = [
            {
                "id": obs.id,
                "source": obs.source,
                "app_or_domain": obs.app_or_domain,
                "url": (obs.url or "")[:240],
                "title": (obs.title or "")[:280],
                "snippet": (obs.snippet or "")[:280],
                "has_image": bool(obs.image_b64),
            }
            for obs in items
        ]

        parts: list[dict[str, Any]] = [
            {
                "text": (
                    f"Недавний фидбэк пользователя:\n{fb_block}\n\n"
                    f"Элементы для классификации:\n{json.dumps(compact_items, ensure_ascii=False)}"
                )
            }
        ]
        for obs in items:
            if obs.image_b64:
                parts.append({"text": f"Изображение для id={obs.id}:"})
                parts.append({"inlineData": {"mimeType": "image/jpeg", "data": obs.image_b64}})

        gen_cfg = self._build_gen_config(
            model=model,
            profile=profile,
            structured_json=True,
            temperature=0.1,
        )

        body = {
            "systemInstruction": {"parts": [{"text": system_text}]},
            "contents": [{"role": "user", "parts": parts}],
            "generationConfig": gen_cfg,
        }

        t0 = time.perf_counter()
        try:
            data = await self._post_json(url, self._headers(api_key), body)
            usage = data.get("usageMetadata") or {}
            in_tok = int(usage.get("promptTokenCount") or 0)
            out_tok = int(usage.get("candidatesTokenCount") or 0)
            think_tok = int(usage.get("thoughtsTokenCount") or 0)
            self.telemetry.record_generate(
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                prompt_tokens=in_tok,
                cached_tokens=int(usage.get("cachedContentTokenCount") or 0),
            )
            self._record_budget(
                model,
                input_tokens=in_tok,
                output_tokens=out_tok,
                thinking_tokens=think_tok,
                vision_crops=vision_count,
            )
            raw_text = data["candidates"][0]["content"]["parts"][0]["text"]
            parsed = parse_results_payload(raw_text)
        except ProviderError as exc:
            self.telemetry.record_error(f"Generate error: {exc}")
            return {}
        except Exception as exc:
            self.telemetry.record_error(f"Generate error: {type(exc).__name__}: {exc}")
            return {}

        return rows_to_judgments(parsed, provider_id=self.provider_id)

    @staticmethod
    def _sanitize_gemini_schema(schema: Any) -> Any:
        if not isinstance(schema, dict):
            return schema
        allowed_keys = {"type", "description", "properties", "required", "enum", "items"}
        out: dict[str, Any] = {}
        for k, v in schema.items():
            if k not in allowed_keys:
                continue
            if k == "type" and isinstance(v, str):
                out[k] = v.upper()
            elif k == "properties" and isinstance(v, dict):
                out[k] = {pk: GoogleGeminiEngine._sanitize_gemini_schema(pv) for pk, pv in v.items()}
            elif k == "items":
                out[k] = GoogleGeminiEngine._sanitize_gemini_schema(v)
            else:
                out[k] = v
        return out

    async def chat_with_tools(
        self,
        messages: list[dict[str, Any]],
        *,
        system_instruction: str,
        tools: list[dict[str, Any]],
        profile: EngineProfile,
        thinking_level_override: str | None = None,
    ) -> dict[str, Any]:
        api_key = self._api_key()
        if not api_key:
            raise ProviderError("Google API key is not configured", transient=False)

        model = profile.text_model or "gemini-3.5-flash-lite"
        vision_crops = 0
        for m in messages:
            if not isinstance(m, dict):
                continue
            for part in m.get("parts") or []:
                if isinstance(part, dict) and "inlineData" in part:
                    vision_crops += 1

        allowed, reason = self._check_budget(model, vision_crops=vision_crops)
        if not allowed:
            raise ProviderError(f"Budget guard active ({reason})", transient=False)

        url = f"{GEMINI_API_BASE}/models/{model}:generateContent"
        gen_cfg = self._build_gen_config(
            model=model,
            profile=profile,
            thinking_level_override=thinking_level_override,
            structured_json=False,
            temperature=0.2,
        )
        body: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_instruction}]},
            "contents": messages,
            "generationConfig": gen_cfg,
        }

        if tools:
            declarations = [
                {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": self._sanitize_gemini_schema(t.get("inputSchema") or {"type": "object", "properties": {}}),
                }
                for t in tools
            ]
            body["tools"] = [{"functionDeclarations": declarations}]

        t0 = time.perf_counter()
        data = await self._post_json(url, self._headers(api_key), body)
        usage = data.get("usageMetadata") or {}
        in_tok = int(usage.get("promptTokenCount") or 0)
        out_tok = int(usage.get("candidatesTokenCount") or 0)
        think_tok = int(usage.get("thoughtsTokenCount") or 0)
        self.telemetry.record_generate(
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            prompt_tokens=in_tok,
            cached_tokens=int(usage.get("cachedContentTokenCount") or 0),
        )
        self._record_budget(
            model,
            input_tokens=in_tok,
            output_tokens=out_tok,
            thinking_tokens=think_tok,
            vision_crops=vision_crops,
        )
        parts = (((data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
        text_chunks: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        for p in parts:
            if not isinstance(p, dict):
                continue
            if "text" in p and p["text"]:
                text_chunks.append(str(p["text"]))
            if "functionCall" in p and isinstance(p["functionCall"], dict):
                fc = p["functionCall"]
                tool_calls.append(
                    {
                        "name": str(fc.get("name", "")),
                        "args": dict(fc.get("args") or {}),
                    }
                )
        return {"text": "\n".join(text_chunks).strip(), "tool_calls": tool_calls}
