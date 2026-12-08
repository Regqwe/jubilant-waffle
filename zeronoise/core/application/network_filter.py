"""Site-agnostic Level 3 network filter: same-origin bridge, domain blocking, and on-the-fly HTML editing."""

from __future__ import annotations

import codecs
import json
import re
import time
from typing import TYPE_CHECKING, Any, Mapping

from zeronoise.core.domain.models import normalize_domain
from zeronoise.core.domain.network import (
    CspRewriter,
    HtmlInjector,
    PageBridgeTokenSigner,
    extract_ssr_blocks,
    is_spa_hydrated_html,
    replace_html_spans_with_blackout,
    strip_blocked_embeds,
)
from zeronoise.core.domain.scoring import domain_matches, url_pattern_matches
from zeronoise.core.ports import CoreBridgePort, NetworkFlowPort

if TYPE_CHECKING:
    from zeronoise.config import NetworkConfig


_BLOCKED_PAGE_HTML = """<!doctype html>
<html lang="ru">
<head><meta charset="utf-8"><title>Заблокировано ZeroNoise</title></head>
<body style="font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:48px;">
<div style="max-width:560px;margin:0 auto;border:1px solid #334155;border-radius:12px;padding:24px;background:#1e293b;">
<h1 style="margin:0 0 12px 0;font-size:20px;color:#38bdf8;">Ресурс заблокирован ZeroNoise</h1>
<p style="margin:0;line-height:1.5;color:#cbd5e1;">Доступ к этому домену ограничен активной политикой фильтрации.</p>
</div></body></html>
""".encode("utf-8")

_CHARSET_RE = re.compile(r"charset\s*=\s*['\"]?([a-zA-Z0-9._-]+)", re.IGNORECASE)
_MAX_BRIDGE_BODY_BYTES = 256 * 1024
_MAX_BRIDGE_ITEMS = 50
_SPA_DYNAMIC_HOSTS = frozenset({"youtube.com", "m.youtube.com", "x.com", "twitter.com", "mobile.twitter.com"})


def _lower_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def _detect_charset(content_type: str) -> str:
    m = _CHARSET_RE.search(content_type or "")
    if not m:
        return "utf-8"
    candidate = m.group(1).strip().lower()
    try:
        codecs.lookup(candidate)
        return candidate
    except LookupError:
        return "utf-8"


def _json_response(flow: NetworkFlowPort, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    flow.set_response(
        status,
        body,
        {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


class NetworkFilterService:
    """Orchestrates same-origin virtual bridge, domain blocking, universal HTML pruning, and JS injection."""

    def __init__(
        self,
        *,
        config: NetworkConfig,
        core_client: CoreBridgePort,
        signer: PageBridgeTokenSigner,
        agent_js: bytes,
        agent_css: bytes,
    ) -> None:
        self.config = config
        self.core_client = core_client
        self.signer = signer
        self.agent_js = agent_js
        self.agent_css = agent_css
        self._stats: dict[str, int] = {
            "requests_checked": 0,
            "domains_blocked": 0,
            "url_patterns_blocked": 0,
            "bridge_requests": 0,
            "embeds_stripped": 0,
            "html_blocks_removed": 0,
            "html_injected": 0,
            "local_domain_checks": 0,
        }
        self._block_log_ts: dict[str, float] = {}

    def stats(self) -> dict[str, int]:
        return dict(self._stats)

    @staticmethod
    def _check_domain_in_summary(host: str, summary: Mapping[str, Any]) -> tuple[str, str] | None:
        """Evaluates domain precedence in-memory (0 loopback HTTP calls) when summary carries domain lists."""
        if "hard_block_domains" not in summary or "allowed_domains" not in summary:
            return None
        domain = normalize_domain(host)
        if not domain:
            return ("UNKNOWN", "")
        for allowed in summary.get("allowed_domains") or ():
            if domain_matches(domain, str(allowed)):
                return ("ALLOW", "белый список")
        for hard in summary.get("hard_block_domains") or ():
            if domain_matches(domain, str(hard)):
                return ("BLOCK", "рекламная/трекерная сеть")
        for blocked in summary.get("blocked_domains") or ():
            if domain_matches(domain, str(blocked)):
                return ("BLOCK", "шумовой/новостной домен")
        return ("UNKNOWN", "")

    @staticmethod
    def _is_excluded(flow_url: str, flow_host: str, summary: Mapping[str, Any]) -> bool:
        """Returns True if host or URL matches any user exclusion (short-circuits blocking, SSR, and JS injection)."""
        domain = normalize_domain(flow_host)
        if domain:
            for allowed in summary.get("allowed_domains") or ():
                if domain_matches(domain, str(allowed)):
                    return True
        raw_url = (flow_url or "").strip()
        if raw_url:
            for pat in summary.get("allowed_url_patterns") or ():
                if url_pattern_matches(raw_url, str(pat)):
                    return True
        return False

    @staticmethod
    def _respond_blocked(flow: NetworkFlowPort) -> None:
        req_h = _lower_headers(flow.request_headers)
        accept = req_h.get("accept", "").lower()
        dest = req_h.get("sec-fetch-dest", "").lower()
        if "text/html" in accept and dest in {"", "document"}:
            flow.set_response(
                451,
                _BLOCKED_PAGE_HTML,
                {
                    "Content-Type": "text/html; charset=utf-8",
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                },
            )
        else:
            flow.set_response(204, b"", {"Cache-Control": "no-store"})

    async def handle_request(self, flow: NetworkFlowPort) -> None:
        if not self.config.enabled:
            return

        path_only = (flow.path or "/").split("?", 1)[0]
        prefix = self.config.virtual_bridge_prefix
        if path_only == prefix or path_only.startswith(f"{prefix}/"):
            await self._handle_bridge_request(flow, path_only[len(prefix) :])
            return

        if self.config.is_sni_bypassed(flow.host):
            return

        self._stats["requests_checked"] += 1
        summary = await self.core_client.get_policy_summary()
        if str(summary.get("mode", "focus")).lower() == "paused":
            return

        if self._is_excluded(flow.url or flow.path or "", flow.host, summary):
            return

        if self._is_excluded(flow.url or flow.path or "", flow.host, summary):
            return

        local_res = self._check_domain_in_summary(flow.host, summary)
        if local_res is not None:
            self._stats["local_domain_checks"] += 1
            verdict, category = local_res
            if verdict == "BLOCK":
                self._stats["domains_blocked"] += 1
                self._respond_blocked(flow)
                # Throttled audit log to core (at most once per 10s per blocked host)
                dom_key = normalize_domain(flow.host) or flow.host
                now = time.monotonic()
                if now - self._block_log_ts.get(dom_key, 0.0) >= 10.0:
                    self._block_log_ts[dom_key] = now
                    if len(self._block_log_ts) > 512:
                        self._block_log_ts.clear()
                    try:
                        await self.core_client.check_domain(flow.host, source="mitm")
                    except Exception:
                        pass
                return
        else:
            res = await self.core_client.check_domain(flow.host, source="mitm")
            verdict = str(res.get("verdict", "ALLOW")).upper()
            category = str(res.get("category", ""))
            if verdict == "BLOCK":
                self._stats["domains_blocked"] += 1
                self._respond_blocked(flow)
                return

        if category != "белый список":
            low_url = (flow.url or flow.path or "").lower()
            if low_url:
                for pat in summary.get("blocked_url_patterns") or []:
                    cleaned = str(pat or "").strip().lower()
                    if cleaned and cleaned in low_url:
                        self._stats["url_patterns_blocked"] += 1
                        self._respond_blocked(flow)
                        return

    async def _handle_bridge_request(self, flow: NetworkFlowPort, sub_path: str) -> None:
        self._stats["bridge_requests"] += 1
        method = flow.method.upper()

        if method == "GET" and sub_path == "/agent.js":
            flow.set_response(
                200,
                self.agent_js,
                {
                    "Content-Type": "application/javascript; charset=utf-8",
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                },
            )
            return

        if method == "GET" and sub_path == "/agent.css":
            flow.set_response(
                200,
                self.agent_css,
                {
                    "Content-Type": "text/css; charset=utf-8",
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                },
            )
            return

        req_h = _lower_headers(flow.request_headers)
        if req_h.get("sec-fetch-site", "").strip().lower() == "cross-site":
            _json_response(flow, 403, {"detail": "Cross-site bridge request rejected"})
            return

        bridge_token = req_h.get("x-zn-bridge-token", "")
        if not self.signer.verify(bridge_token, flow.host):
            _json_response(flow, 403, {"detail": "Invalid or expired bridge token"})
            return

        if len(flow.request_body) > _MAX_BRIDGE_BODY_BYTES:
            _json_response(flow, 400, {"detail": "Bridge payload too large"})
            return

        if method == "POST" and sub_path == "/classify":
            try:
                payload = json.loads(flow.request_body.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                _json_response(flow, 400, {"detail": "Invalid JSON body"})
                return
            items = payload.get("items") if isinstance(payload, dict) else None
            if not isinstance(items, list) or len(items) > _MAX_BRIDGE_ITEMS:
                _json_response(flow, 400, {"detail": "Expected items list with at most 50 entries"})
                return

            host_domain = normalize_domain(flow.host) or flow.host
            normalized_items: list[dict[str, Any]] = []
            for idx, item in enumerate(items):
                if not isinstance(item, dict):
                    continue
                normalized_items.append(
                    {
                        "id": str(item.get("id") or f"dom_{idx}"),
                        "source": "dom",
                        "app_or_domain": str(item.get("app_or_domain") or host_domain),
                        "url": str(item.get("url") or ""),
                        "title": str(item.get("title") or "")[:500],
                        "snippet": str(item.get("snippet") or "")[:1000],
                    }
                )

            fast_only_flag = bool(payload.get("fast_only", False))
            res = await self.core_client.classify(
                normalized_items,
                fast_only=fast_only_flag,
                timeout_sec=self.config.async_bridge_timeout_ms / 1000.0,
            )
            if res.get("error"):
                _json_response(flow, 503, {"results": [], "error": str(res["error"])})
                return
            _json_response(flow, 200, {"results": res.get("results", [])})
            return

        if method == "POST" and sub_path == "/feedback":
            try:
                payload = json.loads(flow.request_body.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                _json_response(flow, 400, {"detail": "Invalid JSON body"})
                return
            if not isinstance(payload, dict):
                _json_response(flow, 400, {"detail": "Invalid JSON payload"})
                return
            text = str(payload.get("text") or "").strip()
            desired = str(payload.get("desired_action") or "BLOCK").upper()
            if not text or desired not in {"BLOCK", "ALLOW"}:
                _json_response(flow, 400, {"detail": "Invalid feedback text or desired_action"})
                return
            domain = str(payload.get("domain") or normalize_domain(flow.host) or flow.host)
            res = await self.core_client.send_feedback(
                text=text,
                domain=domain,
                desired_action=desired,
                app=str(payload.get("app") or ""),
            )
            _json_response(flow, 200, res)
            return

        if method == "POST" and sub_path == "/undo":
            try:
                payload = json.loads(flow.request_body.decode("utf-8") or "{}")
                vector_id = int(payload["vector_id"])
            except Exception:
                _json_response(flow, 400, {"detail": "Invalid vector_id"})
                return
            res = await self.core_client.undo_feedback(vector_id)
            if res is None:
                _json_response(flow, 404, {"detail": "Vector entry not found"})
                return
            _json_response(flow, 200, res)
            return

        if method == "DELETE" and sub_path.startswith("/feedback/"):
            raw_id = sub_path.split("/feedback/", 1)[1].strip("/")
            try:
                vector_id = int(raw_id)
            except ValueError:
                _json_response(flow, 400, {"detail": "Invalid vector_id"})
                return
            res = await self.core_client.undo_feedback(vector_id)
            if res is None:
                _json_response(flow, 404, {"detail": "Vector entry not found"})
                return
            _json_response(flow, 200, res)
            return

        _json_response(flow, 404, {"detail": "Unknown ZeroNoise bridge route"})

    async def handle_response(self, flow: NetworkFlowPort) -> None:
        if not self.config.enabled or not flow.has_response():
            return

        path_only = (flow.path or "/").split("?", 1)[0]
        prefix = self.config.virtual_bridge_prefix
        if path_only == prefix or path_only.startswith(f"{prefix}/"):
            return

        if self.config.is_sni_bypassed(flow.host):
            return

        if self.config.strip_alt_svc:
            flow.delete_response_header("alt-svc")

        resp_h = _lower_headers(flow.response_headers)
        content_type = resp_h.get("content-type", "")
        if flow.response_status != 200 or not any(
            mime in content_type.lower() for mime in ("text/html", "application/xhtml+xml")
        ):
            return

        body = flow.response_body
        if body is None or len(body) > self.config.max_inspect_body_bytes:
            return

        summary = await self.core_client.get_policy_summary()
        if str(summary.get("mode", "focus")).lower() == "paused":
            return

        if self._is_excluded(flow.url or flow.path or "", flow.host, summary):
            return

        charset = _detect_charset(content_type)
        try:
            html_text = body.decode(charset)
        except UnicodeDecodeError:
            return

        changed = False
        preblocked_urls: list[str] = []

        if self.config.filter_html_on_the_fly:
            if self.config.strip_blocked_embeds:
                blocked_domains = list(summary.get("hard_block_domains") or []) + list(
                    summary.get("blocked_domains") or []
                )
                html_text, embeds_removed = strip_blocked_embeds(
                    html_text,
                    blocked_domains=blocked_domains,
                    base_url=flow.url,
                )
                if embeds_removed > 0:
                    self._stats["embeds_stripped"] += embeds_removed
                    changed = True

            blocks = extract_ssr_blocks(html_text, base_url=flow.url)[:40]
            if blocks:
                domain = normalize_domain(flow.host) or flow.host
                obs_payload = [
                    {
                        "id": b.id,
                        "source": "mitm",
                        "app_or_domain": domain,
                        "url": b.url or flow.url,
                        "title": b.title,
                        "snippet": b.snippet,
                    }
                    for b in blocks
                ]
                res = await self.core_client.classify(
                    obs_payload,
                    fast_only=True,
                    timeout_sec=self.config.sync_filter_timeout_ms / 1000.0,
                )
                by_id = {b.id: b for b in blocks}
                blocked_replacements: list[tuple[int, int, str, str]] = []
                for item in res.get("results", []):
                    if not isinstance(item, dict):
                        continue
                    if item.get("verdict") == "BLOCK" and not item.get("deferred", False):
                        block = by_id.get(str(item.get("id", "")))
                        if block is not None:
                            blocked_replacements.append(
                                (block.start, block.end, block.tag, str(item.get("category") or ""))
                            )
                            if block.url:
                                preblocked_urls.append(block.url)

                is_spa_host = (normalize_domain(flow.host) or "") in _SPA_DYNAMIC_HOSTS
                if blocked_replacements and not is_spa_host and not is_spa_hydrated_html(html_text):
                    html_text = replace_html_spans_with_blackout(html_text, blocked_replacements)
                    self._stats["html_blocks_removed"] += len(blocked_replacements)
                    changed = True

        req_h = _lower_headers(flow.request_headers)
        sec_dest = req_h.get("sec-fetch-dest", "").strip().lower()
        should_inject = (
            self.config.inject_enabled
            and not self.config.should_skip_injection(flow.host)
            and (sec_dest in {"", "document"})
            and HtmlInjector.can_inject(content_type, html_text)
        )
        if should_inject:
            bridge_token, csp_nonce = self.signer.issue(
                flow.host,
                ttl_sec=self.config.bridge_token_ttl_sec,
            )
            orig_csp = resp_h.get("content-security-policy")
            new_csp, use_nonce = CspRewriter.rewrite(orig_csp, nonce=csp_nonce)
            if new_csp is not None and new_csp != orig_csp:
                flow.set_response_header("Content-Security-Policy", new_csp)

            injected_html, did_inject = HtmlInjector.inject(
                html_text,
                bridge_prefix=prefix,
                bridge_token=bridge_token,
                nonce=csp_nonce if use_nonce else None,
                preblocked_urls=preblocked_urls or None,
            )
            if did_inject:
                html_text = injected_html
                changed = True
                self._stats["html_injected"] += 1
                flow.set_response_header("Cache-Control", "no-store, no-cache, must-revalidate")

        if changed:
            try:
                encoded = html_text.encode(charset)
            except UnicodeEncodeError:
                encoded = html_text.encode("utf-8")
                flow.set_response_header("Content-Type", "text/html; charset=utf-8")
            flow.update_response_body(encoded)
            flow.delete_response_header("content-length")
            flow.delete_response_header("etag")
