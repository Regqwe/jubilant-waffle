"""Async Core HTTP bridge client, mitmproxy HTTPFlow adapter, and standalone mitmdump entry point."""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import os
from pathlib import Path
import signal
import socket
import sys
import threading
import time
from typing import Any, Callable, Iterable, Mapping

import httpx

from zeronoise.adapters.dpapi_secrets import SecretManager, WindowsDpapiBackend
from zeronoise.adapters.network.windows_env import (
    WindowsCaManager,
    WindowsSystemProxyManager,
    detect_active_vpn_adapters,
    detect_browser_proxy_extensions,
    discover_browser_proxy_hosts,
    find_local_tcp_client_pid,
    is_local_redirector_available,
    is_windows_admin,
    parse_existing_upstream_proxy,
    process_name_for_pid,
)
from zeronoise.config import ConfigManager, EnvOverrides
from zeronoise.core.application.network_filter import NetworkFilterService
from zeronoise.core.domain.models import HubEvent
from zeronoise.core.domain.network import PageBridgeTokenSigner
from zeronoise.runtime_paths import resource_path


ASSETS_DIR = resource_path("zeronoise", "adapters", "network", "assets")


class HttpCoreBridgeClient:
    """Async adapter from the MITM addon to ZeroNoise Core REST API (trust_env=False)."""

    def __init__(
        self,
        *,
        core_url: str,
        api_token: str,
        client: httpx.AsyncClient | None = None,
        policy_cache_ttl_sec: float = 2.5,
    ) -> None:
        self.core_url = core_url.rstrip("/")
        self.api_token = api_token
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            base_url=self.core_url,
            trust_env=False,
            timeout=httpx.Timeout(10.0, connect=2.0),
        )
        self._policy_ttl = policy_cache_ttl_sec
        self._policy_lock = asyncio.Lock()
        self._policy_cache: dict[str, Any] = {
            "mode": "focus",
            "hard_block_domains": [],
            "allowed_domains": [],
            "allowed_url_patterns": [],
            "allowed_apps": [],
            "blocked_domains": [],
            "blocked_url_patterns": [],
        }
        self._policy_cache_ts: float = 0.0

    def _headers(self) -> dict[str, str]:
        return {"X-ZeroNoise-Token": self.api_token}

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def get_policy_summary(self) -> dict[str, Any]:
        now = time.monotonic()
        if self._policy_cache_ts > 0 and (now - self._policy_cache_ts) < self._policy_ttl:
            return dict(self._policy_cache)
        async with self._policy_lock:
            now = time.monotonic()
            if self._policy_cache_ts > 0 and (now - self._policy_cache_ts) < self._policy_ttl:
                return dict(self._policy_cache)
            try:
                resp = await self._client.get(
                    f"{self.core_url}/api/policy",
                    headers=self._headers(),
                    timeout=1.5,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    domains = data.get("domains") if isinstance(data.get("domains"), dict) else {}
                    hard_blocked = list(domains.get("hard_block_domains", []))
                    allowed = list(domains.get("allowed_domains", []))
                    blocked = list(domains.get("blocked_domains", []))
                    self._policy_cache = {
                        "mode": str(data.get("mode", "focus")),
                        "hard_block_domains": hard_blocked,
                        "allowed_domains": allowed,
                        "allowed_url_patterns": list(domains.get("allowed_url_patterns", [])),
                        "allowed_apps": list(domains.get("allowed_apps", [])),
                        "blocked_domains": blocked,
                        "blocked_url_patterns": list(domains.get("blocked_url_patterns", [])),
                    }
                    self._policy_cache_ts = time.monotonic()
            except (httpx.HTTPError, ValueError):
                pass
            return dict(self._policy_cache)

    async def check_domain(self, domain: str, *, source: str = "mitm") -> dict[str, Any]:
        try:
            resp = await self._client.get(
                f"{self.core_url}/api/check-domain",
                params={"domain": domain, "source": source},
                headers=self._headers(),
                timeout=0.35,
            )
            if resp.status_code == 200:
                return dict(resp.json())
        except (httpx.HTTPError, ValueError):
            pass
        return {
            "domain": domain,
            "verdict": "ALLOW",
            "category": "fail_open",
            "reason": "Ядро недоступно",
        }

    async def classify(
        self,
        items: list[dict[str, Any]],
        *,
        fast_only: bool = False,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        if not items:
            return {"results": []}
        try:
            resp = await self._client.post(
                f"{self.core_url}/api/classify",
                headers=self._headers(),
                json={
                    "items": items,
                    "fast_only": bool(fast_only),
                    "force_cloud": (not bool(fast_only)),
                },
                timeout=timeout_sec if timeout_sec is not None else 12.0,
            )
            if resp.status_code == 200:
                return dict(resp.json())
            return {"results": [], "error": f"core_http_{resp.status_code}"}
        except (httpx.HTTPError, ValueError) as exc:
            return {"results": [], "error": exc.__class__.__name__}

    async def send_feedback(
        self,
        *,
        text: str,
        domain: str,
        desired_action: str,
        app: str = "",
    ) -> dict[str, Any]:
        try:
            resp = await self._client.post(
                f"{self.core_url}/api/feedback",
                headers=self._headers(),
                json={
                    "text": text,
                    "domain": domain,
                    "app": app,
                    "desired_action": desired_action,
                },
                timeout=8.0,
            )
            if resp.status_code == 200:
                return dict(resp.json())
            return {"error": f"core_http_{resp.status_code}"}
        except (httpx.HTTPError, ValueError) as exc:
            return {"error": exc.__class__.__name__}

    async def undo_feedback(self, vector_id: int) -> dict[str, Any] | None:
        try:
            resp = await self._client.delete(
                f"{self.core_url}/api/feedback/{int(vector_id)}",
                headers=self._headers(),
                timeout=5.0,
            )
            if resp.status_code == 404:
                return None
            if resp.status_code == 200:
                return dict(resp.json())
            return {"error": f"core_http_{resp.status_code}"}
        except (httpx.HTTPError, ValueError) as exc:
            return {"error": exc.__class__.__name__}

    async def register_worker(
        self,
        *,
        worker_id: str = "network_mitm",
        role: str = "network",
        metrics: dict[str, Any] | None = None,
    ) -> None:
        try:
            await self._client.post(
                f"{self.core_url}/api/workers/register",
                headers=self._headers(),
                json={
                    "worker_id": worker_id,
                    "role": role,
                    "pid": os.getpid(),
                    "metrics": dict(metrics or {}),
                },
                timeout=1.5,
            )
        except Exception:
            pass

    async def send_heartbeat(
        self,
        *,
        worker_id: str = "network_mitm",
        role: str = "network",
        metrics: dict[str, Any] | None = None,
    ) -> None:
        try:
            await self._client.post(
                f"{self.core_url}/api/workers/heartbeat",
                headers=self._headers(),
                json={
                    "worker_id": worker_id,
                    "role": role,
                    "pid": os.getpid(),
                    "metrics": dict(metrics or {}),
                },
                timeout=1.5,
            )
        except Exception:
            pass


class MitmHttpFlowAdapter:
    """Adapts a mitmproxy.http.HTTPFlow to the framework-free NetworkFlowPort protocol."""

    def __init__(self, flow: Any) -> None:
        self._flow = flow

    @property
    def method(self) -> str:
        return str(self._flow.request.method or "GET")

    @property
    def scheme(self) -> str:
        return str(self._flow.request.scheme or "https")

    @property
    def host(self) -> str:
        return str(self._flow.request.pretty_host or self._flow.request.host or "")

    @property
    def port(self) -> int:
        return int(self._flow.request.port or (443 if self.scheme == "https" else 80))

    @property
    def path(self) -> str:
        return str(self._flow.request.path or "/")

    @property
    def url(self) -> str:
        return str(self._flow.request.pretty_url or "")

    @property
    def request_headers(self) -> Mapping[str, str]:
        return {k: v for k, v in self._flow.request.headers.items()}

    @property
    def request_body(self) -> bytes:
        return bytes(self._flow.request.get_content(strict=False) or b"")

    @property
    def response_status(self) -> int | None:
        if self._flow.response is None:
            return None
        return int(self._flow.response.status_code)

    @property
    def response_headers(self) -> Mapping[str, str]:
        if self._flow.response is None:
            return {}
        return {k: v for k, v in self._flow.response.headers.items()}

    @property
    def response_body(self) -> bytes | None:
        if self._flow.response is None:
            return None
        content = self._flow.response.get_content(strict=False)
        return bytes(content) if content is not None else b""

    def has_response(self) -> bool:
        return self._flow.response is not None

    def set_response(self, status: int, body: bytes, headers: dict[str, str]) -> None:
        from mitmproxy import http

        self._flow.response = http.Response.make(status, body, headers)

    def set_response_header(self, name: str, value: str) -> None:
        if self._flow.response is not None:
            self._flow.response.headers[name] = value

    def delete_response_header(self, name: str) -> None:
        if self._flow.response is not None:
            self._flow.response.headers.pop(name, None)

    def update_response_body(self, body: bytes) -> None:
        if self._flow.response is not None:
            self._flow.response.set_content(body)


class ZeroNoiseMitmAddon:
    """Async mitmproxy addon delegating HTTP/HTTPS inspection to NetworkFilterService."""

    def __init__(
        self,
        service: NetworkFilterService,
        core_client: HttpCoreBridgeClient,
        *,
        on_log: Callable[[str, str, str], None] | None = None,
        on_running: Callable[[], None] | None = None,
    ) -> None:
        self.service = service
        self.core_client = core_client
        self.on_log = on_log
        self.on_running = on_running
        self._last_hb_ts: float = 0.0
        self._prev_blocked_domains: int = 0
        self._prev_url_blocked: int = 0

    def running(self) -> None:
        if self.on_running is not None:
            self.on_running()

    async def _maybe_heartbeat(self) -> None:
        now = time.monotonic()
        if self._last_hb_ts == 0.0:
            self._last_hb_ts = now
            await self.core_client.register_worker(metrics=dict(self.service.stats()))
        elif (now - self._last_hb_ts) >= 15.0:
            self._last_hb_ts = now
            await self.core_client.send_heartbeat(metrics=dict(self.service.stats()))

    async def request(self, flow: Any) -> None:
        adapter = MitmHttpFlowAdapter(flow)
        await self.service.handle_request(adapter)
        if self.on_log is not None:
            st = self.service.stats()
            if st.get("domains_blocked", 0) > self._prev_blocked_domains:
                self._prev_blocked_domains = st["domains_blocked"]
                self.on_log("BLOCK", "network", f"Заблокирован домен: {adapter.host}")
            elif st.get("url_patterns_blocked", 0) > self._prev_url_blocked:
                self._prev_url_blocked = st["url_patterns_blocked"]
                self.on_log("BLOCK", "network", f"Заблокирован URL: {adapter.host}{adapter.path[:90]}")

    async def response(self, flow: Any) -> None:
        await self.service.handle_response(MitmHttpFlowAdapter(flow))
        await self._maybe_heartbeat()

    async def done(self) -> None:
        await self.core_client.aclose()


def build_mitm_addon(
    env: EnvOverrides | None = None,
    *,
    config_manager: ConfigManager | None = None,
    on_log: Callable[[str, str, str], None] | None = None,
) -> ZeroNoiseMitmAddon:
    cfg_mgr = config_manager or ConfigManager(env)
    backend = WindowsDpapiBackend(cfg_mgr.data_dir)
    secret_mgr = SecretManager(
        backend,
        env_engine_keys=cfg_mgr.env.effective_engine_keys(),
        env_api_token=cfg_mgr.env.api_token,
    )
    api_token = secret_mgr.get_or_create_api_token()
    net_cfg = cfg_mgr.get_network()

    agent_js = (ASSETS_DIR / "agent.js").read_bytes()
    agent_css = (ASSETS_DIR / "agent.css").read_bytes()
    core_client = HttpCoreBridgeClient(core_url=net_cfg.core_url, api_token=api_token)
    service = NetworkFilterService(
        config=net_cfg,
        core_client=core_client,
        signer=PageBridgeTokenSigner(),
        agent_js=agent_js,
        agent_css=agent_css,
    )
    return ZeroNoiseMitmAddon(service=service, core_client=core_client, on_log=on_log)


class _LazyMitmEntry:
    """Deferred entry point for `mitmdump -s zeronoise/adapters/network/proxy.py` without import side effects."""

    def __init__(self) -> None:
        self._inner: ZeroNoiseMitmAddon | None = None

    def _ensure(self) -> ZeroNoiseMitmAddon:
        if self._inner is None:
            self._inner = build_mitm_addon()
        return self._inner

    def load(self, _loader: Any) -> None:
        self._ensure()

    async def request(self, flow: Any) -> None:
        await self._ensure().request(flow)

    async def response(self, flow: Any) -> None:
        await self._ensure().response(flow)

    async def done(self) -> None:
        if self._inner is not None:
            await self._inner.done()


_QUIC_KNOWN_VERSIONS = frozenset(
    {
        0x00000001,  # QUIC v1 (RFC 9000)
        0x6B3343CF,  # QUIC v2 (RFC 9369)
        0xFF00001D,  # draft-29
        0xFF00001E,
        0xFF00001F,
        0xFF000020,
    }
)


def is_proxy_tunnel_prefix(data: bytes) -> bool:
    """Detects HTTP CONNECT, SOCKS4/5, or explicit HTTP proxy requests so transparent mode passes them through raw."""
    if not data:
        return False
    # SOCKS4 (0x04 0x01/0x02) or SOCKS5 greeting (0x05 <nmethods 1..16> ...)
    if len(data) >= 2:
        if data[0] == 0x04 and data[1] in (0x01, 0x02):
            return True
        if data[0] == 0x05 and 1 <= data[1] <= 16 and len(data) >= 2 + data[1]:
            return True
    head = data[:1024]
    head_up = head[:16].upper()
    if head_up.startswith(b"CONNECT "):
        return True
    # Explicit HTTP proxy request lines (e.g. GET http://example.com/... HTTP/1.1) or Proxy-* headers
    first_line_end = head.find(b"\r\n")
    first_line = head[:first_line_end] if first_line_end > 0 else head[:128]
    first_up = first_line.upper()
    if (b" HTTP://" in first_up or b" HTTPS://" in first_up) and any(
        first_up.startswith(m) for m in (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ")
    ):
        return True
    head_low = head.lower()
    if b"\r\nproxy-authorization:" in head_low or b"\r\nproxy-connection:" in head_low:
        return True
    return False


def is_real_quic_initial(data: bytes) -> bool:
    """Returns True only for actual QUIC Long-Header Initial packets, never VPN/WireGuard/OpenVPN UDP on port 443."""
    if len(data) < 18:
        return False
    if (data[0] & 0x80) == 0:
        return False
    version = int.from_bytes(data[1:5], "big")
    if version in _QUIC_KNOWN_VERSIONS:
        return True
    if (version & 0x0F0F0F0F) == 0x0A0A0A0A:
        return True
    return False


def _extract_tls_sni_safe(data: bytes) -> str:
    """Best-effort TLS ClientHello SNI extraction without raising on partial or non-TLS buffers."""
    if len(data) < 5 or data[0] != 0x16 or data[1] != 0x03:
        return ""
    try:
        from mitmproxy.proxy.layers.tls import parse_client_hello

        ch = parse_client_hello(data)
        if ch is not None and ch.sni:
            return str(ch.sni).strip().lower()
    except Exception:
        return ""
    return ""


def _extract_quic_sni_safe(data: bytes) -> str:
    """Best-effort QUIC ClientHello SNI extraction without raising on non-QUIC UDP payloads."""
    if not is_real_quic_initial(data):
        return ""
    try:
        from mitmproxy.proxy.layers.quic import parse_client_hello_from_datagrams

        ch = parse_client_hello_from_datagrams([data])
        if ch is not None and ch.sni:
            return str(ch.sni).strip().lower()
    except Exception:
        return ""
    return ""


class TransparentProxySafetyAddon:
    """Runs BEFORE mitmproxy's NextLayer in WinDivert & system_proxy modes to keep VPNs, proxies & strict-TLS apps intact.

    Passthrough guarantees:
    1. TransparentProxy (WinDivert): non-80/443 TCP, non-QUIC UDP, CONNECT/SOCKS tunnels, and bypassed proxy/VPN hosts -> raw TCP/UDP.
    2. HttpProxy / HttpUpstreamProxy (system_proxy): non-browser local clients (e.g. curl.exe, CLI tools with strict CRL/OCSP revocation or pinning) -> raw TCPLayer(ignore=True) so they see real upstream certificates with zero TLS weakening, while target browsers still receive MITM filtering.
    3. Dynamic runtime self-healing: pinned/strict TLS client failures auto-add the host to runtime bypass.
    """

    def __init__(
        self,
        *,
        initial_bypass_hosts: Iterable[str] = (),
        target_browser_processes: Iterable[str] = (),
        client_pid_resolver: Callable[[str, int, int], int] | None = None,
        process_name_resolver: Callable[[int], str] | None = None,
        on_log: Callable[[str, str, str], None] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._on_log = on_log
        self._static_bypass: set[str] = set()
        self._runtime_bypass: set[str] = set()
        self._target_browsers: frozenset[str] = frozenset(
            str(p or "").strip().lower() for p in target_browser_processes if str(p or "").strip()
        )
        self._resolve_pid = client_pid_resolver or find_local_tcp_client_pid
        self._resolve_proc = process_name_resolver or process_name_for_pid
        self._logged_passthrough_procs: set[str] = set()
        for raw in initial_bypass_hosts:
            norm = str(raw or "").strip().strip("[]").lower().lstrip(".")
            if norm:
                self._static_bypass.add(norm)

    def _resolve_client_process(self, context: Any) -> str:
        try:
            peer = getattr(getattr(context, "client", None), "peername", None)
            if not peer or len(peer) < 2:
                return ""
            sock = getattr(getattr(context, "client", None), "sockname", None)
            server_port = int(sock[1]) if sock and len(sock) >= 2 else 0
            pid = int(self._resolve_pid(str(peer[0]), int(peer[1]), server_port) or 0)
            if pid <= 0:
                return ""
            return str(self._resolve_proc(pid) or "").strip().lower()
        except Exception:
            return ""

    def matches_bypass(self, host: str) -> bool:
        norm = (host or "").strip().strip("[]").lower().rstrip(".")
        if not norm:
            return False
        if norm in {"localhost", "127.0.0.1", "::1"}:
            return True
        with self._lock:
            entries = self._static_bypass | self._runtime_bypass
        if norm in entries:
            return True
        for entry in entries:
            if "." in entry and norm.endswith("." + entry):
                return True
        return False

    def add_runtime_bypass(self, host: str, reason: str) -> bool:
        norm = (host or "").strip().strip("[]").lower().rstrip(".")
        if not norm or norm in {"localhost", "127.0.0.1", "::1"}:
            return False
        added = False
        with self._lock:
            if norm not in self._static_bypass and norm not in self._runtime_bypass:
                if len(self._runtime_bypass) >= 512:
                    self._runtime_bypass.clear()
                self._runtime_bypass.add(norm)
                added = True
        if added and self._on_log is not None:
            self._on_log("INFO", "network", f"Авто-обход прокси/VPN без MITM: {norm} ({reason})")
        return added

    def runtime_bypassed_hosts(self) -> list[str]:
        with self._lock:
            return sorted(self._runtime_bypass)

    def next_layer(self, nextlayer: Any) -> None:
        if nextlayer.layer is not None:
            return
        context = nextlayer.context
        if not context.layers:
            return
        top_layer = type(context.layers[0]).__name__

        from mitmproxy.proxy import layers

        proto = str(getattr(context.client, "transport_protocol", "tcp") or "tcp").lower()
        server_addr = getattr(context.server, "address", None)
        server_host = str(server_addr[0]).strip().strip("[]").lower() if server_addr else ""
        server_port = int(server_addr[1]) if server_addr and len(server_addr) >= 2 else 0
        data_client = bytes(nextlayer.data_client() or b"")

        # Explicit HTTP proxy mode (system_proxy): pass non-browser TLS & bypassed hosts straight through
        # Note: in mitmproxy, CONNECT inner layers are ['HttpProxy', 'HttpLayer', 'HttpStream'].
        if top_layer in {"HttpProxy", "HttpUpstreamProxy"}:
            has_http_tunnel = any(type(layer).__name__ in {"HttpLayer", "HttpStream"} for layer in context.layers[1:])
            if len(context.layers) < 2 or not has_http_tunnel or server_addr is None or proto != "tcp":
                return
            if self.matches_bypass(server_host):
                nextlayer.layer = layers.TCPLayer(context, ignore=True)
                return
            if data_client:
                sni = _extract_tls_sni_safe(data_client)
                if sni and self.matches_bypass(sni):
                    nextlayer.layer = layers.TCPLayer(context, ignore=True)
                    return
            if self._target_browsers:
                proc = self._resolve_client_process(context)
                if proc and proc not in self._target_browsers:
                    nextlayer.layer = layers.TCPLayer(context, ignore=True)
                    should_log = False
                    with self._lock:
                        if proc not in self._logged_passthrough_procs:
                            if len(self._logged_passthrough_procs) >= 256:
                                self._logged_passthrough_procs.clear()
                            self._logged_passthrough_procs.add(proc)
                            should_log = True
                    if should_log and self._on_log is not None:
                        self._on_log(
                            "INFO",
                            "network",
                            f"Сквозной TLS без MITM для не-браузера {proc} (сохранена строгая проверка отзыва/pinning)",
                        )
                    return
            return

        if top_layer != "TransparentProxy":
            return

        # Outer transport layer (before TLS / HTTP decoding)
        if len(context.layers) == 1:
            if proto == "udp":
                if server_port != 443 or self.matches_bypass(server_host):
                    nextlayer.layer = layers.UDPLayer(context, ignore=True)
                    return
                if data_client:
                    if not is_real_quic_initial(data_client):
                        nextlayer.layer = layers.UDPLayer(context, ignore=True)
                        return
                    qsni = _extract_quic_sni_safe(data_client)
                    if qsni and self.matches_bypass(qsni):
                        nextlayer.layer = layers.UDPLayer(context, ignore=True)
                        return
                return

            if proto == "tcp":
                if server_port not in (80, 443):
                    nextlayer.layer = layers.TCPLayer(context, ignore=True)
                    return
                if self.matches_bypass(server_host):
                    nextlayer.layer = layers.TCPLayer(context, ignore=True)
                    return
                if data_client:
                    if is_proxy_tunnel_prefix(data_client):
                        self.add_runtime_bypass(server_host, "HTTP/SOCKS proxy")
                        nextlayer.layer = layers.TCPLayer(context, ignore=True)
                        return
                    sni = _extract_tls_sni_safe(data_client)
                    if sni and self.matches_bypass(sni):
                        nextlayer.layer = layers.TCPLayer(context, ignore=True)
                        return
                return

        # Inner layer after outer TLS unwrap: detect HTTPS proxy tunnels (e.g. Browsec / SmartProxy HTTPS proxy)
        if proto == "tcp" and data_client and is_proxy_tunnel_prefix(data_client):
            sni = str(getattr(context.client, "sni", "") or "").strip().lower()
            target = sni or server_host
            if target:
                self.add_runtime_bypass(target, "HTTPS proxy CONNECT")
            nextlayer.layer = layers.TCPLayer(context, ignore=True)

    def error(self, flow: Any) -> None:
        err_msg = str(getattr(flow, "error", "") or "")
        req = getattr(flow, "request", None)
        method = str(getattr(req, "method", "") or "").upper()
        if method == "CONNECT" or "HTTP CONNECT" in err_msg:
            sni = str(getattr(getattr(flow, "client_conn", None), "sni", "") or "").strip().lower()
            srv = getattr(getattr(flow, "server_conn", None), "address", None)
            host = sni or (str(srv[0]).strip().strip("[]").lower() if srv else "")
            if host:
                self.add_runtime_bypass(host, "HTTPS/H2 proxy CONNECT")

    def tls_failed_client(self, data: Any) -> None:
        context = getattr(data, "context", None)
        if (
            context is None
            or not context.layers
            or type(context.layers[0]).__name__ not in {"TransparentProxy", "HttpProxy", "HttpUpstreamProxy"}
        ):
            return
        sni = str(getattr(context.client, "sni", "") or "").strip().lower()
        srv = getattr(context.server, "address", None)
        host = sni or (str(srv[0]).strip().strip("[]").lower() if srv else "")
        if host:
            self.add_runtime_bypass(host, "strict TLS / pinned cert")


def _insert_safety_guard(master: Any, guard: TransparentProxySafetyAddon) -> None:
    """Registers TransparentProxySafetyAddon directly before mitmproxy's built-in NextLayer addon."""
    reg = master.addons.register(guard)
    nl_idx = next((idx for idx, a in enumerate(master.addons.chain) if type(a).__name__ == "NextLayer"), 0)
    master.addons.chain.insert(nl_idx, reg)


def _cleanup_local_redirector() -> None:
    """Tears down mitmproxy's class-level LocalRedirector daemon cleanly across restarts."""
    try:
        from mitmproxy.proxy import mode_servers

        srv = getattr(mode_servers.LocalRedirectorInstance, "_server", None)
        if srv is not None:
            with contextlib.suppress(Exception):
                srv.set_intercept("")
            with contextlib.suppress(Exception):
                srv.close()
        mode_servers.LocalRedirectorInstance._server = None
        mode_servers.LocalRedirectorInstance._instance = None
    except Exception:
        pass


class InProcessNetworkController:
    """Thread-safe in-process mitmproxy controller supporting WinDivert local mode & VPN-parallel system_proxy."""

    def __init__(
        self,
        *,
        config_manager: ConfigManager,
        data_hub: Any,
        log_hub: Any,
        api_token: str,
        proxy_manager: WindowsSystemProxyManager | None = None,
        ca_manager: WindowsCaManager | None = None,
        confdir: Path | None = None,
    ) -> None:
        self.cfg_mgr = config_manager
        self.data_hub = data_hub
        self.log_hub = log_hub
        self.api_token = api_token
        self.proxy_manager = proxy_manager or WindowsSystemProxyManager(self.cfg_mgr.data_dir)
        self.ca_manager = ca_manager or WindowsCaManager(confdir=confdir)
        self.confdir = confdir
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._master: Any = None
        self._addon: ZeroNoiseMitmAddon | None = None
        self._guard: TransparentProxySafetyAddon | None = None
        self._discovered_proxy_hosts: list[str] = []
        self._bound_port: int = 0
        self._active_mode: str = ""
        self._upstream_proxy: str = ""
        self._last_error: str = ""
        self._running = False
        atexit.register(self.stop)

    @staticmethod
    def _pick_free_port(host: str, preferred_port: int) -> int:
        for offset in range(6):
            cand = int(preferred_port) + offset
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.25)
                if s.connect_ex((host, cand)) != 0:
                    return cand
        return int(preferred_port)

    @staticmethod
    def _wait_port_ready(host: str, port: int, timeout_sec: float = 3.5) -> bool:
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.2)
                if s.connect_ex((host, port)) == 0:
                    return True
            time.sleep(0.08)
        return False

    def invalidate_policy_cache(self) -> None:
        with self._lock:
            addon = self._addon
        if addon is not None:
            addon.core_client._policy_cache_ts = 0.0

    def _publish_network_updated(self, payload: dict[str, Any]) -> None:
        try:
            self.data_hub.publish(
                HubEvent(
                    type="network.updated",
                    topic="network",
                    source="network_mitm",
                    payload=dict(payload),
                )
            )
        except Exception:
            pass

    def status(self, *, allow_blocking: bool = False) -> dict[str, Any]:
        net_cfg = self.cfg_mgr.get_network()
        vpns = detect_active_vpn_adapters(allow_blocking=allow_blocking)
        with self._lock:
            alive = self._running and self._thread is not None and self._thread.is_alive()
            active_mode = self._active_mode if alive else ""
            stats = self._addon.service.stats() if self._addon is not None else {}
            runtime_bypass = self._guard.runtime_bypassed_hosts() if self._guard is not None else []
            discovered_proxies = list(self._discovered_proxy_hosts)
            return {
                "running": alive,
                "mode": active_mode or net_cfg.mode,
                "active_mode": active_mode,
                "windivert_available": is_local_redirector_available(),
                "listen_host": net_cfg.listen_host,
                "listen_port": 0 if active_mode == "local" else (self._bound_port or net_cfg.listen_port),
                "upstream_proxy": self._upstream_proxy,
                "vpn_adapters": vpns,
                "bypassed_proxy_hosts": sorted(set(discovered_proxies) | set(runtime_bypass)),
                "last_error": self._last_error,
                "stats": stats,
            }

    def start(
        self,
        *,
        auto_install_ca: bool = True,
        mode: str | None = None,
        allow_fallback: bool = True,
    ) -> dict[str, Any]:
        net_cfg = self.cfg_mgr.get_network()
        rt = self.cfg_mgr.get_runtime()

        effective_mode = (mode or net_cfg.mode or "system_proxy").strip()

        with self._lock:
            alive = self._running and self._thread is not None and self._thread.is_alive()
            cur_mode = self._active_mode
        if alive:
            if cur_mode == effective_mode:
                st = self.status()
                st["started"] = True
                return st
            self.stop()

        with self._lock:
            self._last_error = ""

        ca_st = self.ca_manager.status()
        if not ca_st.get("windows_current_user_root_trusted") and auto_install_ca:
            self.ca_manager.install()
            ca_st = self.ca_manager.status()
        if not ca_st.get("windows_current_user_root_trusted"):
            err = "Сначала установите доверенный HTTPS-сертификат (CA), иначе сайты не откроются."
            with self._lock:
                self._last_error = err
            self.log_hub.emit("ERROR", "network", err)
            return {"started": False, "error": err, **self.status()}

        if effective_mode == "local":
            active_vpns = detect_active_vpn_adapters(force=True)
            if active_vpns:
                vpn_names = ", ".join(f"{v['name']} ({v['description']})" for v in active_vpns[:2])
                err = (
                    f"WinDivert несовместим с активным TUN-VPN ({vpn_names}): драйвер блокирует DNS и VPN-трафик. "
                    "Для браузера поверх VPN работает встроенная экранная фильтрация ZeroNoise и «Системный прокси»."
                )
                if allow_fallback and mode is None:
                    self.log_hub.emit("WARN", "network", f"{err} Запуск системного прокси.")
                    res = self.start(auto_install_ca=False, mode="system_proxy", allow_fallback=False)
                    res["fallback_from"] = "local"
                    res["fallback_reason"] = err
                    return res
                with self._lock:
                    self._last_error = err
                self.log_hub.emit("ERROR", "network", err)
                return {"started": False, "error": err, **self.status()}
            if not is_local_redirector_available():
                err = "Драйвер WinDivert (mitmproxy_rs / windows-redirector.exe) недоступен на этой системе."
                if allow_fallback and mode is None:
                    self.log_hub.emit("WARN", "network", f"{err} Переключение на системный прокси.")
                    res = self.start(auto_install_ca=False, mode="system_proxy", allow_fallback=False)
                    res["fallback_from"] = "local"
                    res["fallback_reason"] = err
                    return res
                with self._lock:
                    self._last_error = err
                self.log_hub.emit("ERROR", "network", err)
                return {"started": False, "error": err, **self.status()}
            if self.proxy_manager.enabled:
                self.proxy_manager.restore(own_host=net_cfg.listen_host, own_port=net_cfg.listen_port)
            bound_port = 0
            upstream = ""
            mode_spec = net_cfg.build_local_mode_spec(force_local=True)
        else:
            bound_port = self._pick_free_port(net_cfg.listen_host, net_cfg.listen_port)
            prox_state = self.proxy_manager.inspect()
            upstream = parse_existing_upstream_proxy(
                int(prox_state.get("proxy_enable") or 0),
                str(prox_state.get("proxy_server") or ""),
                own_host=net_cfg.listen_host,
                own_port=bound_port,
            )
            mode_spec = net_cfg.build_proxy_mode_spec(upstream_proxy=upstream, mode_override="system_proxy")

        discovered_proxies = discover_browser_proxy_hosts(force=True)
        ignore_regex = net_cfg.build_mitmproxy_ignore_hosts_regex(extra_hosts=discovered_proxies)
        ready_ev = threading.Event()
        err_box: dict[str, str] = {}

        def _worker() -> None:
            try:
                from mitmproxy import options
                from mitmproxy.tools import dump
            except Exception as exc:
                err_box["error"] = (
                    f"Модуль mitmproxy недоступен в сборке ({type(exc).__name__}: {exc}). "
                    "Пересоберите ZeroNoise.exe с mitmproxy."
                )
                ready_ev.set()
                with self._lock:
                    self._running = False
                return

            async def _run_master() -> None:
                loop = asyncio.get_running_loop()
                opts = options.Options()
                master = dump.DumpMaster(opts, with_termlog=False, with_dumper=False)
                ec = master.addons.get("errorcheck")
                guard = TransparentProxySafetyAddon(
                    initial_bypass_hosts=[*net_cfg.sni_bypass_hosts, *discovered_proxies],
                    target_browser_processes=net_cfg.target_browser_processes,
                    on_log=lambda lvl, cat, msg: self.log_hub.emit(lvl, cat, msg),
                )
                _insert_safety_guard(master, guard)
                update_kwargs: dict[str, Any] = {
                    "mode": [mode_spec],
                    "ignore_hosts": [ignore_regex],
                    "http3": False,
                    "connection_strategy": "lazy",
                    "stream_large_bodies": "12m",
                }
                if effective_mode != "local":
                    update_kwargs["listen_host"] = net_cfg.listen_host
                    update_kwargs["listen_port"] = bound_port
                if self.confdir is not None:
                    update_kwargs["confdir"] = str(self.confdir)
                opts.update(**update_kwargs)

                # Ensure local addon talks to actual runtime Core URL
                local_net_cfg = net_cfg.model_copy(
                    update={"core_url": f"http://{rt.host}:{rt.port}", "mode": effective_mode}
                )
                core_client = HttpCoreBridgeClient(core_url=local_net_cfg.core_url, api_token=self.api_token)
                service = NetworkFilterService(
                    config=local_net_cfg,
                    core_client=core_client,
                    signer=PageBridgeTokenSigner(),
                    agent_js=(ASSETS_DIR / "agent.js").read_bytes(),
                    agent_css=(ASSETS_DIR / "agent.css").read_bytes(),
                )

                def _on_running() -> None:
                    ps = master.addons.get("proxyserver")
                    if ps is not None and not any(getattr(s, "is_running", False) for s in ps.servers):
                        err_box["error"] = "Не удалось активировать WinDivert/сервер перехвата"
                        master.shutdown()
                    ready_ev.set()

                addon = ZeroNoiseMitmAddon(
                    service=service,
                    core_client=core_client,
                    on_log=lambda lvl, cat, msg: self.log_hub.emit(lvl, cat, msg),
                    on_running=_on_running,
                )
                master.addons.add(addon)

                with self._lock:
                    self._loop = loop
                    self._master = master
                    self._addon = addon
                    self._guard = guard
                    self._discovered_proxy_hosts = list(discovered_proxies)
                try:
                    await master.run()
                except BaseException as exc:
                    ec_msgs = []
                    if ec is not None and getattr(ec, "logger", None) is not None:
                        for rec in getattr(ec.logger, "has_errored", []) or []:
                            with contextlib.suppress(Exception):
                                ec_msgs.append(ec.logger.format(rec))
                    if ec_msgs:
                        err_box["error"] = "; ".join(ec_msgs)
                    elif not isinstance(exc, SystemExit):
                        err_box["error"] = f"{type(exc).__name__}: {exc}"
                    else:
                        err_box["error"] = "Окно UAC отменено или WinDivert не смог запуститься"
                    ready_ev.set()
                finally:
                    if ec is not None:
                        with contextlib.suppress(Exception):
                            ec.finish()
                    if effective_mode == "local":
                        _cleanup_local_redirector()

            try:
                asyncio.run(_run_master())
            except BaseException as exc:
                if not err_box.get("error"):
                    err_box["error"] = f"{type(exc).__name__}: {exc}"
                ready_ev.set()
            finally:
                with self._lock:
                    was_active = self._running
                    self._running = False
                    self._active_mode = ""
                    self._master = None
                    self._loop = None
                    self._guard = None
                if was_active:
                    try:
                        self.data_hub.unregister_worker("network_mitm")
                    except Exception:
                        pass
                    self._publish_network_updated(self.status())

        thread = threading.Thread(target=_worker, name="ZeroNoiseMitmProxy", daemon=True)
        with self._lock:
            self._running = True
            self._active_mode = effective_mode
            self._thread = thread
            self._bound_port = bound_port
            self._upstream_proxy = upstream
            self._discovered_proxy_hosts = list(discovered_proxies)
        thread.start()
        ready_ev.wait(timeout=45.0 if effective_mode == "local" else 12.0)

        if effective_mode == "local":
            failed = bool(err_box.get("error")) or not ready_ev.is_set() or not thread.is_alive()
            default_err = "WinDivert не запущен (окно UAC отменено или истекло время ожидания)"
        else:
            failed = bool(err_box.get("error")) or not self._wait_port_ready(
                net_cfg.listen_host, bound_port, timeout_sec=6.0
            )
            default_err = f"Прокси не смог открыть порт {net_cfg.listen_host}:{bound_port}"

        if failed:
            err = err_box.get("error") or default_err
            self.stop()
            if effective_mode == "local" and allow_fallback and mode is None:
                self.log_hub.emit(
                    "WARN",
                    "network",
                    f"WinDivert не запущен ({err}); переключение на системный прокси {net_cfg.listen_host}:{net_cfg.listen_port}",
                )
                fallback_res = self.start(auto_install_ca=False, mode="system_proxy", allow_fallback=False)
                fallback_res["fallback_from"] = "local"
                fallback_res["fallback_reason"] = err
                return fallback_res
            with self._lock:
                self._last_error = err
            self.log_hub.emit("ERROR", "network", f"Ошибка запуска перехватчика: {err}")
            return {"started": False, "error": err, **self.status()}

        if effective_mode != "local":
            self.proxy_manager.enable(net_cfg.listen_host, bound_port)

        vpns = detect_active_vpn_adapters(force=True)
        vpn_note = ", ".join(f"{v['name']} ({v['description']})" for v in vpns) if vpns else "нет активных VPN-адаптеров"
        chain_note = f" · upstream={upstream}" if upstream else ""
        bypass_note = f" · прокси без MITM: {', '.join(discovered_proxies)}" if discovered_proxies else ""
        self.data_hub.register_worker(
            worker_id="network_mitm",
            role="network",
            pid=os.getpid(),
            metrics={
                "inprocess": True,
                "mode": effective_mode,
                "port": bound_port,
                "upstream_proxy": upstream,
            },
        )
        if effective_mode == "local":
            self.log_hub.emit(
                "INFO",
                "network",
                f"Сетевой перехватчик запущен (WinDivert / ядро Windows, в обход расширений: {mode_spec}{bypass_note}) · VPN: {vpn_note}",
            )
        else:
            self.log_hub.emit(
                "INFO",
                "network",
                f"Сетевой перехватчик запущен ({mode_spec} @ {net_cfg.listen_host}:{bound_port}{chain_note}) · VPN: {vpn_note}",
            )
        st = self.status()
        st["started"] = True
        self._publish_network_updated(st)
        return st

    def stop(self) -> dict[str, Any]:
        net_cfg = self.cfg_mgr.get_network()
        with self._lock:
            bound = self._bound_port or net_cfg.listen_port
            loop = self._loop
            master = self._master
            thread = self._thread
            was_running = self._running or thread is not None
            was_local = self._active_mode == "local"

        if self.proxy_manager.enabled:
            self.proxy_manager.restore(own_host=net_cfg.listen_host, own_port=bound)

        if loop is not None and master is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(master.shutdown)
            except Exception:
                pass
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=4.0)
        if was_local:
            _cleanup_local_redirector()

        with self._lock:
            self._running = False
            self._active_mode = ""
            self._thread = None
            self._loop = None
            self._master = None
            self._addon = None
            self._guard = None
            self._upstream_proxy = ""

        self.data_hub.unregister_worker("network_mitm")
        if was_running:
            msg = (
                "Сетевой перехватчик WinDivert остановлен"
                if was_local
                else "Сетевой перехватчик остановлен, системный прокси восстановлен"
            )
            self.log_hub.emit("INFO", "network", msg)
        st = self.status()
        st["stopped"] = True
        self._publish_network_updated(st)
        return st


async def _run_inprocess_mitm_async(
    *,
    cfg_mgr: ConfigManager,
    api_token: str,
    confdir: Path | None = None,
    mode_override: str | None = None,
) -> int:
    from mitmproxy import options
    from mitmproxy.tools import dump

    net_cfg = cfg_mgr.get_network()
    effective_mode = (mode_override or net_cfg.mode or "local").strip()
    core_url = net_cfg.core_url.rstrip("/")

    async with httpx.AsyncClient(base_url=core_url, trust_env=False, timeout=5.0) as hb_client:
        headers = {"X-ZeroNoise-Token": api_token}
        try:
            await hb_client.post(
                "/api/workers/register",
                headers=headers,
                json={
                    "worker_id": "network_mitm",
                    "role": "network",
                    "pid": os.getpid(),
                    "metrics": {"inprocess": True, "mode": effective_mode},
                },
            )
        except Exception:
            pass

        opts = options.Options()
        master = dump.DumpMaster(opts, with_termlog=True, with_dumper=False)
        discovered_proxies = discover_browser_proxy_hosts(force=True)
        guard = TransparentProxySafetyAddon(
            initial_bypass_hosts=[*net_cfg.sni_bypass_hosts, *discovered_proxies],
            target_browser_processes=net_cfg.target_browser_processes,
        )
        _insert_safety_guard(master, guard)
        mode_spec = (
            net_cfg.build_local_mode_spec(force_local=True)
            if effective_mode == "local"
            else net_cfg.build_proxy_mode_spec(mode_override=effective_mode)
        )
        update_kwargs: dict[str, Any] = {
            "mode": [mode_spec],
            "ignore_hosts": [net_cfg.build_mitmproxy_ignore_hosts_regex(extra_hosts=discovered_proxies)],
            "http3": bool(net_cfg.http3_enabled),
            "connection_strategy": "lazy",
            "stream_large_bodies": "12m",
        }
        if effective_mode != "local":
            update_kwargs["listen_host"] = net_cfg.listen_host
            update_kwargs["listen_port"] = net_cfg.listen_port
        if confdir is not None:
            update_kwargs["confdir"] = str(confdir)
        opts.update(**update_kwargs)
        master.addons.add(build_mitm_addon(env=cfg_mgr.env, config_manager=cfg_mgr))

        loop = asyncio.get_running_loop()

        def _stop_handler(*_args: Any) -> None:
            loop.call_soon_threadsafe(master.shutdown)

        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, _stop_handler)
                except Exception:
                    pass

        stop_hb = asyncio.Event()

        async def _hb_loop() -> None:
            while not stop_hb.is_set():
                try:
                    await asyncio.wait_for(stop_hb.wait(), timeout=15.0)
                    break
                except asyncio.TimeoutError:
                    pass
                try:
                    await hb_client.post(
                        "/api/workers/heartbeat",
                        headers=headers,
                        json={
                            "worker_id": "network_mitm",
                            "role": "network",
                            "pid": os.getpid(),
                            "metrics": {"inprocess": True, "mode": effective_mode},
                        },
                    )
                except Exception:
                    pass

        hb_task = asyncio.create_task(_hb_loop())
        try:
            await master.run()
        finally:
            stop_hb.set()
            hb_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await hb_task
            if effective_mode == "local":
                _cleanup_local_redirector()
    return 0


def run_inprocess_mitm(
    *,
    env: EnvOverrides | None = None,
    confdir: Path | None = None,
    mode_override: str | None = None,
) -> int:
    """Runs mitmproxy DumpMaster in-process with ZeroNoiseMitmAddon (works inside frozen .exe)."""
    cfg_mgr = ConfigManager(env)
    net_cfg = cfg_mgr.get_network()
    effective_mode = (mode_override or net_cfg.mode or "local").strip()

    if effective_mode == "local" and not is_local_redirector_available():
        print(
            "Ошибка: драйвер WinDivert (mitmproxy_rs / windows-redirector.exe) недоступен.",
            file=sys.stderr,
        )
        return 3

    try:
        resp = httpx.get(f"{net_cfg.core_url.rstrip('/')}/api/health", timeout=2.5, trust_env=False)
        if resp.status_code != 200:
            raise RuntimeError(f"HTTP {resp.status_code}")
    except Exception:
        print(
            f"Ошибка: ZeroNoise Core не отвечает по адресу {net_cfg.core_url}. "
            "Сначала запустите ZeroNoise Core.",
            file=sys.stderr,
        )
        return 4

    backend = WindowsDpapiBackend(cfg_mgr.data_dir)
    secret_mgr = SecretManager(
        backend,
        env_engine_keys=cfg_mgr.env.effective_engine_keys(),
        env_api_token=cfg_mgr.env.api_token,
    )
    api_token = secret_mgr.get_or_create_api_token()
    spec = (
        net_cfg.build_local_mode_spec(force_local=True)
        if effective_mode == "local"
        else net_cfg.build_proxy_mode_spec(mode_override=effective_mode)
    )
    print(f"Запуск ZeroNoise Level 3 (in-process): {spec}")
    return asyncio.run(
        _run_inprocess_mitm_async(
            cfg_mgr=cfg_mgr,
            api_token=api_token,
            confdir=confdir,
            mode_override=effective_mode,
        )
    )


addons = [_LazyMitmEntry()]
