"""OCR capability subclass (VisionOCRModel) backed by YAML prompts and BaseLLMModel."""

from __future__ import annotations

import time
from typing import Callable

from zeronoise.adapters.models.base import BaseOCRModel, ProviderError, detect_image_mime
from zeronoise.adapters.prompts import YamlPromptStore
from zeronoise.core.ports import (
    BudgetGuardPort,
    LLMMessage,
    LLMModelPort,
    LLMRequest,
    OCRBlock,
    OCRResponse,
    PromptRegistryPort,
    SecretManagerPort,
)


class VisionOCRModel(BaseOCRModel):
    """Cloud/multimodal Vision OCR implementation (is_local=False; local OCR engines set is_local=True)."""

    provider_id = "vision_ocr"
    requires_api_key = False
    is_local = False

    def __init__(
        self,
        *,
        llm_resolver: Callable[[], LLMModelPort],
        default_model_resolver: Callable[[], str],
        secret_manager: SecretManagerPort,
        prompt_store: PromptRegistryPort | None = None,
        budget_guard: BudgetGuardPort | None = None,
    ) -> None:
        super().__init__(secret_manager=secret_manager, budget_guard=budget_guard)
        self._llm_resolver = llm_resolver
        self._default_model_resolver = default_model_resolver
        self._prompts: PromptRegistryPort = prompt_store or YamlPromptStore()

    def is_configured(self) -> bool:
        try:
            return self._llm_resolver().is_configured()
        except Exception:
            return False

    async def extract_text(
        self,
        image_b64: str,
        *,
        mime_type: str = "",
        model: str = "",
        prompt_hint: str = "",
    ) -> OCRResponse:
        clean_b64 = (image_b64 or "").strip()
        if not clean_b64:
            return OCRResponse(text="", blocks=[], model="", provider=self.provider_id, latency_ms=0.0)

        llm = self._llm_resolver()
        if not llm.is_configured():
            raise ProviderError("Active LLM for VisionOCRModel is not configured", transient=False)

        actual_mime = (mime_type or "").strip() or detect_image_mime(clean_b64)
        chosen_model = (model or "").strip() or self._default_model_resolver()
        system_prompt = self._prompts.get("ocr", "system")
        user_prompt = (prompt_hint or "").strip() or self._prompts.get("ocr", "user_default")

        t0 = time.perf_counter()
        try:
            resp = await llm.generate(
                LLMRequest(
                    messages=[LLMMessage(role="user", text=user_prompt, images=((actual_mime, clean_b64),))],
                    system_instruction=system_prompt,
                    model=chosen_model,
                    temperature=0.0,
                    json_mode=False,
                )
            )
            lat = (time.perf_counter() - t0) * 1000.0
            self.telemetry.record_call(
                latency_ms=lat,
                prompt_tokens=resp.input_tokens,
                output_tokens=resp.output_tokens,
            )
            lines = [ln.strip() for ln in resp.text.splitlines() if ln.strip()]
            blocks = [OCRBlock(text=ln) for ln in lines]
            return OCRResponse(
                text="\n".join(lines),
                blocks=blocks,
                model=resp.model,
                provider=f"{self.provider_id}:{resp.provider}",
                latency_ms=round(lat, 1),
            )
        except Exception as exc:
            self.telemetry.record_error(f"OCR error: {exc}")
            raise
