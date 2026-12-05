"""OpenAI-compatible REST engine (isolated from GoogleGeminiEngine)."""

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
    parse_results_payload,
    rows_to_judgments,
)
from zeronoise.core.domain.models import Observation
from zeronoise.core.domain.scoring import l2_normalize
from zeronoise.core.ports import AiJudgment, SecretManagerPort

if TYPE_CHECKING:
    from zeronoise.config import EngineProfile, PolicyConfig


class OpenAICompatEngine(BaseHttpEngine):
    """OpenAI-compatible API adapter supporting cloud OpenAI and local runtimes (Ollama/Foundry)."""

    provider_id = "openai_compat"
    requires_api_key = True

    def __init__(
        self,
        *,
        base_url: str,
        secret_manager: SecretManagerPort,
        client=None,
        timeout=None,
        max_concurrency: int = 4,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        # Local loopback runtimes (Ollama / Foundry Local) do not require a cloud API key
        self.requires_api_key = not (
            self.base_url.startswith("http://127.0.0.1")
            or self.base_url.startswith("http://localhost")
        )
        super().__init__(
            secret_manager=secret_manager,
            client=client,
            timeout=timeout,
            max_concurrency=max_concurrency,
        )

    def set_base_url(self, base_url: str) -> None:
        self.base_url = (base_url or "").strip().rstrip("/")
        self.requires_api_key = not (
            self.base_url.startswith("http://127.0.0.1")
            or self.base_url.startswith("http://localhost")
        )

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        key = self._api_key()
        if key:
            headers["Authorization"] = f"Bearer {key}"
        return headers

    async def verify_key(self, api_key: str, *, profile: EngineProfile) -> dict[str, Any]:
        raw = (api_key or "").strip()
        cleaned = sanitize_secret(raw)
        had_extra_quotes = bool(raw and cleaned != raw)
        masked = mask_secret(cleaned)
        if self.requires_api_key and not cleaned:
            return {
                "valid": False,
                "provider": self.provider_id,
                "status_code": 0,
                "latency_ms": 0.0,
                "key_masked": "",
                "had_extra_quotes": had_extra_quotes,
                "error": "API-ключ OpenAI-compatible не задан",
            }

        url = f"{self.base_url}/models"
        headers = {"Content-Type": "application/json"}
        if cleaned:
            headers["Authorization"] = f"Bearer {cleaned}"
        t0 = time.perf_counter()
        try:
            resp = await self._get_raw(url, headers, timeout=6.0)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            if resp.status_code == 200:
                payload = resp.json() if resp.content else {}
                raw_models = payload.get("data") if isinstance(payload, dict) else []
                names = [str(m.get("id") or "") for m in (raw_models or []) if isinstance(m, dict) and m.get("id")]
                return {
                    "valid": True,
                    "provider": self.provider_id,
                    "status_code": 200,
                    "latency_ms": latency_ms,
                    "key_masked": masked or ("локальный" if not self.requires_api_key else ""),
                    "had_extra_quotes": had_extra_quotes,
                    "models_count": len(names),
                    "sample_models": names[:8],
                    "configured_models": {
                        "text_model": {"name": profile.text_model, "listed": profile.text_model in set(names)},
                    },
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

    async def embed_batch(
        self,
        texts: list[str],
        *,
        model: str,
        dim: int,
        task_type: str = "CLASSIFICATION",
    ) -> list[list[float]] | None:
        if not self.is_configured() or not texts:
            return None

        url = f"{self.base_url}/embeddings"
        body = {
            "model": model,
            "input": [(t or "")[:2000] for t in texts],
            "dimensions": dim,
        }
        t0 = time.perf_counter()
        try:
            data = await self._post_json(url, self._headers(), body)
            self.telemetry.record_embed(latency_ms=(time.perf_counter() - t0) * 1000.0)
            rows = sorted(data.get("data", []), key=lambda x: int(x.get("index", 0)))
            if len(rows) != len(texts):
                self.telemetry.record_error(f"Unexpected embeddings count from {model}")
                return None
            out: list[list[float]] = []
            for row in rows:
                vec = [float(x) for x in row["embedding"]]
                if len(vec) != dim:
                    self.telemetry.record_error(f"Unexpected embedding dim {len(vec)} (expected {dim})")
                    return None
                out.append(l2_normalize(vec))
            return out
        except ProviderError as exc:
            self.telemetry.record_error(f"Embed error: {exc}")
            return None
        except Exception as exc:
            self.telemetry.record_error(f"Embed error: {type(exc).__name__}: {exc}")
            return None

    async def classify_batch(
        self,
        items: list[Observation],
        *,
        policy: PolicyConfig,
        profile: EngineProfile,
        recent_examples: list[dict[str, Any]],
    ) -> dict[str, AiJudgment]:
        if not self.is_configured() or not items:
            return {}

        text_items = [obs for obs in items if not obs.image_b64]
        vision_items = [obs for obs in items if obs.image_b64]

        tasks = []
        if text_items:
            tasks.append(
                self._classify_subset(
                    text_items,
                    model=profile.text_model,
                    policy=policy,
                    recent_examples=recent_examples,
                )
            )
        if vision_items:
            tasks.append(
                self._classify_subset(
                    vision_items,
                    model=profile.vision_model or profile.text_model,
                    policy=policy,
                    recent_examples=recent_examples,
                )
            )

        merged: dict[str, AiJudgment] = {}
        for sub in await asyncio.gather(*tasks):
            merged.update(sub)
        return merged

    async def _classify_subset(
        self,
        items: list[Observation],
        *,
        model: str,
        policy: PolicyConfig,
        recent_examples: list[dict[str, Any]],
    ) -> dict[str, AiJudgment]:
        url = f"{self.base_url}/chat/completions"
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

        user_content: list[dict[str, Any]] = [
            {
                "type": "text",
                "text": (
                    f"Недавний фидбэк пользователя:\n{fb_block}\n\n"
                    f"Элементы:\n{json.dumps(compact_items, ensure_ascii=False)}"
                ),
            }
        ]
        for obs in items:
            if obs.image_b64:
                user_content.append({"type": "text", "text": f"Image for id={obs.id}:"})
                user_content.append(
                    {"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{obs.image_b64}"}}
                )

        body = {
            "model": model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_text},
                {"role": "user", "content": user_content},
            ],
        }

        t0 = time.perf_counter()
        try:
            data = await self._post_json(url, self._headers(), body)
            usage = data.get("usage") or {}
            self.telemetry.record_generate(
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                prompt_tokens=int(usage.get("prompt_tokens") or 0),
                cached_tokens=int((usage.get("prompt_tokens_details") or {}).get("cached_tokens") or 0),
            )
            raw_text = data["choices"][0]["message"]["content"]
            parsed = parse_results_payload(raw_text)
        except ProviderError as exc:
            self.telemetry.record_error(f"Generate error: {exc}")
            return {}
        except Exception as exc:
            self.telemetry.record_error(f"Generate error: {type(exc).__name__}: {exc}")
            return {}

        return rows_to_judgments(parsed, provider_id=self.provider_id)

    async def chat_with_tools(
        self,
        messages: list[dict[str, Any]],
        *,
        system_instruction: str,
        tools: list[dict[str, Any]],
        profile: EngineProfile,
        thinking_level_override: str | None = None,
    ) -> dict[str, Any]:
        _ = thinking_level_override
        api_key = self._api_key()
        if self.requires_api_key and not api_key:
            raise ProviderError("OpenAI-compatible API key is not configured", transient=False)

        model = profile.text_model or "gpt-4o-mini"
        url = f"{self.base_url}/chat/completions"
        oai_messages: list[dict[str, Any]] = [{"role": "system", "content": system_instruction}]
        for m in messages:
            role = "assistant" if m.get("role") == "model" else "user"
            parts = m.get("parts") or []
            has_media = any(isinstance(p, dict) and "inlineData" in p for p in parts)
            if has_media:
                content_arr: list[dict[str, Any]] = []
                for p in parts:
                    if not isinstance(p, dict):
                        continue
                    if "text" in p:
                        content_arr.append({"type": "text", "text": str(p["text"])})
                    elif "inlineData" in p and isinstance(p["inlineData"], dict):
                        mime = str(p["inlineData"].get("mimeType") or "image/png")
                        data_b64 = str(p["inlineData"].get("data") or "")
                        if data_b64:
                            content_arr.append(
                                {
                                    "type": "image_url",
                                    "image_url": {"url": f"data:{mime};base64,{data_b64}"},
                                }
                            )
                oai_messages.append({"role": role, "content": content_arr})
                continue
            text_pieces: list[str] = []
            for p in parts:
                if not isinstance(p, dict):
                    continue
                if "text" in p:
                    text_pieces.append(str(p["text"]))
                elif "functionCall" in p:
                    text_pieces.append(f"Tool call: {json.dumps(p['functionCall'], ensure_ascii=False)}")
                elif "functionResponse" in p:
                    text_pieces.append(f"Tool result: {json.dumps(p['functionResponse'], ensure_ascii=False)}")
            oai_messages.append({"role": role, "content": "\n".join(text_pieces)})

        body: dict[str, Any] = {
            "model": model,
            "temperature": 0.2,
            "messages": oai_messages,
        }
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t.get("description", ""),
                        "parameters": t.get("inputSchema") or {"type": "object", "properties": {}},
                    },
                }
                for t in tools
            ]

        t0 = time.perf_counter()
        data = await self._post_json(url, self._headers(), body)
        usage = data.get("usage") or {}
        self.telemetry.record_generate(
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            cached_tokens=int((usage.get("prompt_tokens_details") or {}).get("cached_tokens") or 0),
        )
        msg = (data.get("choices") or [{}])[0].get("message") or {}
        tool_calls: list[dict[str, Any]] = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            raw_args = fn.get("arguments") or "{}"
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except Exception:
                parsed_args = {}
            tool_calls.append({"name": str(fn.get("name", "")), "args": parsed_args})
        return {"text": str(msg.get("content") or "").strip(), "tool_calls": tool_calls}
