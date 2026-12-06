"""Decision/Classification capability subclass (LLMDecisionModel) backed by YAML prompts and ModelRouter."""

from __future__ import annotations

import json
import re
import time
from typing import Any, Awaitable, Callable

from zeronoise.adapters.models.base import BaseDecisionModel
from zeronoise.core.ports import (
    AiJudgment,
    BudgetGuardPort,
    DecisionRequest,
    DecisionResponse,
    LLMMessage,
    LLMRequest,
    LLMResponse,
    PromptRegistryPort,
    SecretManagerPort,
)


CLASSIFIER_RESPONSE_SCHEMA: dict[str, Any] = {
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


def _clamp01(value: Any, default: float = 0.5) -> float:
    try:
        return max(0.0, min(1.0, float(value)))
    except (TypeError, ValueError):
        return default


def parse_classifier_results(raw_text: str) -> list[dict[str, Any]]:
    text = (raw_text or "").strip()
    if not text:
        return []
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.IGNORECASE | re.DOTALL).strip()
    try:
        parsed = json.loads(text)
    except ValueError:
        match = re.search(r"\{.*\}", text, flags=re.DOTALL)
        if not match:
            return []
        try:
            parsed = json.loads(match.group(0))
        except ValueError:
            return []
    if isinstance(parsed, dict) and isinstance(parsed.get("results"), list):
        return [r for r in parsed["results"] if isinstance(r, dict)]
    if isinstance(parsed, list):
        return [r for r in parsed if isinstance(r, dict)]
    return []


def rows_to_judgments(rows: list[dict[str, Any]], *, provider_id: str) -> dict[str, AiJudgment]:
    out: dict[str, AiJudgment] = {}
    for row in rows:
        item_id = str(row.get("id") or "").strip()
        if not item_id:
            continue
        verdict = "BLOCK" if str(row.get("verdict") or "ALLOW").strip().upper() == "BLOCK" else "ALLOW"
        out[item_id] = AiJudgment(
            id=item_id,
            verdict=verdict,
            noise_score=_clamp01(row.get("noise_score"), 0.85 if verdict == "BLOCK" else 0.15),
            confidence=_clamp01(row.get("confidence"), 0.8),
            category=str(
                row.get("category") or (f"шум ({provider_id})" if verdict == "BLOCK" else f"полезное ({provider_id})")
            )[:80],
            reason=str(row.get("reason") or f"Классификация {provider_id}")[:240],
        )
    return out


class LLMDecisionModel(BaseDecisionModel):
    """Structured noise-classification model delegating raw inference through ModelRouter.generate."""

    provider_id = "llm_decision"
    requires_api_key = False

    def __init__(
        self,
        *,
        generate_fn: Callable[[LLMRequest], Awaitable[LLMResponse]],
        llm_configured_fn: Callable[[], bool],
        active_provider_fn: Callable[[], str],
        prompt_store: PromptRegistryPort,
        secret_manager: SecretManagerPort,
        budget_guard: BudgetGuardPort | None = None,
    ) -> None:
        super().__init__(secret_manager=secret_manager, budget_guard=budget_guard)
        self._generate_fn = generate_fn
        self._llm_configured_fn = llm_configured_fn
        self._active_provider_fn = active_provider_fn
        self._prompts = prompt_store

    def is_configured(self) -> bool:
        try:
            return bool(self._llm_configured_fn())
        except Exception:
            return False

    def build_system_instruction(self, req: DecisionRequest) -> str:
        policy = req.policy
        default_blocked = self._prompts.get("classifier", "default_blocked")
        default_allowed = self._prompts.get("classifier", "default_allowed")
        blocked = ", ".join(policy.blocked_categories) or default_blocked
        allowed = ", ".join(policy.allowed_topics) or default_allowed
        custom = (policy.custom_prompt or "").strip()
        extra_rule = (
            self._prompts.render("classifier", "extra_rule_template", custom_prompt=custom)
            if custom
            else ""
        )
        return self._prompts.render(
            "classifier",
            "system",
            mode=policy.mode,
            blocked=blocked,
            allowed=allowed,
            extra_rule=extra_rule,
        )

    def build_user_prompt(self, req: DecisionRequest) -> tuple[str, tuple[tuple[str, str], ...]]:
        fb_lines = [
            f"- [{ex.get('label')}] ({ex.get('domain_or_app', '')}): {ex.get('text', '')}"
            for ex in req.recent_feedback[:8]
            if ex.get("text")
        ]
        fb_block = "\n".join(fb_lines) if fb_lines else self._prompts.get("classifier", "empty_feedback")

        compact_items = [
            {
                "id": obs.id,
                "source": obs.source,
                "app_or_domain": obs.app_or_domain,
                "url": (obs.url or "")[:240],
                "title": (obs.title or req.ocr_texts.get(obs.id, ""))[:280],
                "snippet": (obs.snippet or "")[:280],
                "has_image": bool(obs.image_b64),
            }
            for obs in req.items
        ]

        images: list[tuple[str, str]] = []
        image_notes: list[str] = []
        for obs in req.items:
            if obs.image_b64:
                images.append(("", obs.image_b64))
                image_notes.append(
                    self._prompts.render(
                        "classifier",
                        "image_note_template",
                        index=len(images),
                        item_id=obs.id,
                    )
                )

        notes_block = ("\n" + "\n".join(image_notes)) if image_notes else ""
        user_text = self._prompts.render(
            "classifier",
            "user_template",
            feedback_block=fb_block,
            items_json=json.dumps(compact_items, ensure_ascii=False),
            image_notes_block=notes_block,
        )
        return user_text, tuple(images)

    async def classify(self, req: DecisionRequest) -> DecisionResponse:
        if not req.items:
            return DecisionResponse(judgments={}, provider=self._active_provider_fn(), model="", latency_ms=0.0)

        chosen_model = (req.model or "").strip()
        if not chosen_model:
            if req.is_vision:
                chosen_model = req.profile.vision_model or req.profile.decision_model or req.profile.text_model
            else:
                chosen_model = req.profile.decision_model or req.profile.text_model

        user_text, images = self.build_user_prompt(req)
        system_instruction = self.build_system_instruction(req)
        llm_req = LLMRequest(
            messages=[LLMMessage(role="user", text=user_text, images=images)],
            system_instruction=system_instruction,
            model=chosen_model,
            temperature=0.1,
            json_mode=True,
            response_schema=CLASSIFIER_RESPONSE_SCHEMA,
            thinking_level=req.profile.thinking_level,
            thinking_budget=req.profile.thinking_budget,
        )
        t0 = time.perf_counter()
        try:
            resp = await self._generate_fn(llm_req)
            lat = (time.perf_counter() - t0) * 1000.0
            parsed = parse_classifier_results(resp.text)
            judgments = rows_to_judgments(parsed, provider_id=resp.provider)
            self.telemetry.record_call(
                latency_ms=lat,
                prompt_tokens=resp.input_tokens,
                output_tokens=resp.output_tokens,
                thinking_tokens=resp.thinking_tokens,
                cached_tokens=resp.cached_tokens,
            )
            return DecisionResponse(
                judgments=judgments,
                provider=resp.provider,
                model=resp.model,
                latency_ms=round(lat, 1),
            )
        except Exception as exc:
            lat = (time.perf_counter() - t0) * 1000.0
            self.telemetry.record_error(str(exc))
            return DecisionResponse(
                judgments={},
                provider=self._active_provider_fn(),
                model=chosen_model,
                latency_ms=round(lat, 1),
                error=str(exc),
            )
