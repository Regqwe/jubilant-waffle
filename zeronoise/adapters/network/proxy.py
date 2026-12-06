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
from typing import Any, Callable, Mapping

import httpx

from zeronoise.adapters.dpapi_secrets import SecretManager, WindowsDpapiBackend
from zeronoise.adapters.network.windows_env import (
    WindowsCaManager,
    WindowsSystemProxyManager,
    detect_active_vpn_adapters,
    is_windows_admin,
    parse_existing_upstream_proxy,
)
from zeronoise.config import ConfigManager, EnvOverrides
from zeronoise.core.application.network_filter import NetworkFilterService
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
        self._policy_cache: dict[str, Any] = {
            "mode": "focus",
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
        try:
            resp = await self._client.get(
                f"{self.core_url}/api/policy",
                headers=self._headers(),
                timeout=1.5,
            )
            if resp.status_code == 200:
                data = resp.json()
                domains = data.get("domains") if isinstance(data.get("domains"), dict) else {}
                blocked = list(domains.get("hard_block_domains", [])) + list(domains.get("blocked_domains", []))
                self._policy_cache = {
                    "mode": str(data.get("mode", "focus")),
                    "blocked_domains": blocked,
                    "blocked_url_patterns": list(domains.get("blocked_url_patterns", [])),
                }
                self._policy_cache_ts = now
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
    ) -> None:
        self.service = service
        self.core_client = core_client
        self.on_log = on_log
        self._last_hb_ts: float = 0.0
        self._prev_blocked_domains: int = 0
        self._prev_url_blocked: int = 0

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


class InProcessNetworkController:
    """Thread-safe in-process mitmproxy controller with VPN-parallel system_proxy & atomic cleanup."""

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
        self._bound_port: int = 0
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

    def status(self, *, allow_blocking: bool = False) -> dict[str, Any]:
        net_cfg = self.cfg_mgr.get_network()
        vpns = detect_active_vpn_adapters(allow_blocking=allow_blocking)
        with self._lock:
            alive = self._running and self._thread is not None and self._thread.is_alive()
            stats = self._addon.service.stats() if self._addon is not None else {}
            return {
                "running": alive,
                "mode": net_cfg.mode,
                "listen_host": net_cfg.listen_host,
                "listen_port": self._bound_port or net_cfg.listen_port,
                "upstream_proxy": self._upstream_proxy,
                "vpn_adapters": vpns,
                "last_error": self._last_error,
                "stats": stats,
            }

    def start(self, *, auto_install_ca: bool = True) -> dict[str, Any]:
        with self._lock:
            if self._running and self._thread is not None and self._thread.is_alive():
                st = self.status()
                st["started"] = True
                return st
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

        net_cfg = self.cfg_mgr.get_network()
        rt = self.cfg_mgr.get_runtime()
        if net_cfg.mode == "local" and not is_windows_admin():
            err = "Режим WinDivert (local) требует прав Администратора. Используйте system_proxy (совместим с VPN)."
            with self._lock:
                self._last_error = err
            self.log_hub.emit("ERROR", "network", err)
            return {"started": False, "error": err, **self.status()}

        bound_port = self._pick_free_port(net_cfg.listen_host, net_cfg.listen_port)
        prox_state = self.proxy_manager.inspect()
        upstream = parse_existing_upstream_proxy(
            int(prox_state.get("proxy_enable") or 0),
            str(prox_state.get("proxy_server") or ""),
            own_host=net_cfg.listen_host,
            own_port=bound_port,
        )
        mode_spec = net_cfg.build_proxy_mode_spec(upstream_proxy=upstream)
        ready_ev = threading.Event()
        err_box: dict[str, str] = {}

        def _worker() -> None:
            from mitmproxy import options
            from mitmproxy.tools import dump

            async def _run_master() -> None:
                loop = asyncio.get_running_loop()
                opts = options.Options()
                master = dump.DumpMaster(opts, with_termlog=False, with_dumper=False)
                update_kwargs: dict[str, Any] = {
                    "mode": [mode_spec],
                    "listen_host": net_cfg.listen_host,
                    "listen_port": bound_port,
                    "ignore_hosts": [net_cfg.build_mitmproxy_ignore_hosts_regex()],
                    "http3": False,
                    "connection_strategy": "lazy",
                    "stream_large_bodies": "12m",
                }
                if self.confdir is not None:
                    update_kwargs["confdir"] = str(self.confdir)
                opts.update(**update_kwargs)

                # Ensure local addon talks to actual runtime Core URL
                local_net_cfg = net_cfg.model_copy(update={"core_url": f"http://{rt.host}:{rt.port}"})
                core_client = HttpCoreBridgeClient(core_url=local_net_cfg.core_url, api_token=self.api_token)
                service = NetworkFilterService(
                    config=local_net_cfg,
                    core_client=core_client,
                    signer=PageBridgeTokenSigner(),
                    agent_js=(ASSETS_DIR / "agent.js").read_bytes(),
                    agent_css=(ASSETS_DIR / "agent.css").read_bytes(),
                )
                addon = ZeroNoiseMitmAddon(
                    service=service,
                    core_client=core_client,
                    on_log=lambda lvl, cat, msg: self.log_hub.emit(lvl, cat, msg),
                )
                master.addons.add(addon)

                with self._lock:
                    self._loop = loop
                    self._master = master
                    self._addon = addon
                ready_ev.set()
                await master.run()

            try:
                asyncio.run(_run_master())
            except Exception as exc:
                err_box["error"] = f"{type(exc).__name__}: {exc}"
                ready_ev.set()
            finally:
                with self._lock:
                    self._running = False
                    self._master = None
                    self._loop = None

        thread = threading.Thread(target=_worker, name="ZeroNoiseMitmProxy", daemon=True)
        with self._lock:
            self._running = True
            self._thread = thread
            self._bound_port = bound_port
            self._upstream_proxy = upstream
        thread.start()
        ready_ev.wait(timeout=3.5)

        if err_box.get("error") or not self._wait_port_ready(net_cfg.listen_host, bound_port, timeout_sec=3.5):
            err = err_box.get("error") or f"Прокси не смог открыть порт {net_cfg.listen_host}:{bound_port}"
            with self._lock:
                self._last_error = err
            self.stop()
            self.log_hub.emit("ERROR", "network", f"Ошибка запуска перехватчика: {err}")
            return {"started": False, "error": err, **self.status()}

        if net_cfg.mode != "local":
            self.proxy_manager.enable(net_cfg.listen_host, bound_port)

        vpns = detect_active_vpn_adapters(force=True)
        vpn_note = ", ".join(f"{v['name']} ({v['description']})" for v in vpns) if vpns else "нет активных VPN-адаптеров"
        chain_note = f" · upstream={upstream}" if upstream else ""
        self.data_hub.register_worker(
            worker_id="network_mitm",
            role="network",
            pid=os.getpid(),
            metrics={"inprocess": True, "mode": net_cfg.mode, "port": bound_port, "upstream_proxy": upstream},
        )
        self.log_hub.emit(
            "INFO",
            "network",
            f"Сетевой перехватчик запущен ({mode_spec} @ {net_cfg.listen_host}:{bound_port}{chain_note}) · VPN: {vpn_note}",
        )
        st = self.status()
        st["started"] = True
        return st

    def stop(self) -> dict[str, Any]:
        net_cfg = self.cfg_mgr.get_network()
        with self._lock:
            bound = self._bound_port or net_cfg.listen_port
            loop = self._loop
            master = self._master
            thread = self._thread
            was_running = self._running or thread is not None

        if self.proxy_manager.enabled:
            self.proxy_manager.restore(own_host=net_cfg.listen_host, own_port=bound)

        if loop is not None and master is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(master.shutdown)
            except Exception:
                pass
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=4.0)

        with self._lock:
            self._running = False
            self._thread = None
            self._loop = None
            self._master = None
            self._addon = None
            self._upstream_proxy = ""

        self.data_hub.unregister_worker("network_mitm")
        if was_running:
            self.log_hub.emit("INFO", "network", "Сетевой перехватчик остановлен, системный прокси восстановлен")
        st = self.status()
        st["stopped"] = True
        return st


async def _run_inprocess_mitm_async(
    *,
    cfg_mgr: ConfigManager,
    api_token: str,
    confdir: Path | None = None,
) -> int:
    from mitmproxy import options
    from mitmproxy.tools import dump

    net_cfg = cfg_mgr.get_network()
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
                    "metrics": {"inprocess": True, "mode": net_cfg.mode},
                },
            )
        except Exception:
            pass

        opts = options.Options()
        master = dump.DumpMaster(opts, with_termlog=True, with_dumper=False)
        update_kwargs: dict[str, Any] = {
            "mode": [net_cfg.build_local_mode_spec()],
            "listen_host": net_cfg.listen_host,
            "listen_port": net_cfg.listen_port,
            "ignore_hosts": [net_cfg.build_mitmproxy_ignore_hosts_regex()],
            "http3": bool(net_cfg.http3_enabled),
            "connection_strategy": "lazy",
            "stream_large_bodies": "12m",
        }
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
                            "metrics": {"inprocess": True, "mode": net_cfg.mode},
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
    return 0


def run_inprocess_mitm(*, env: EnvOverrides | None = None, confdir: Path | None = None) -> int:
    """Runs mitmproxy DumpMaster in-process with ZeroNoiseMitmAddon (works inside frozen .exe)."""
    cfg_mgr = ConfigManager(env)
    net_cfg = cfg_mgr.get_network()

    if net_cfg.mode == "local" and not is_windows_admin():
        print(
            "Ошибка: режим WinDivert ('--mode local') требует прав Администратора Windows.",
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
    print(f"Запуск ZeroNoise Level 3 WinDivert (in-process): {net_cfg.build_local_mode_spec()}")
    return asyncio.run(_run_inprocess_mitm_async(cfg_mgr=cfg_mgr, api_token=api_token, confdir=confdir))


addons = [_LazyMitmEntry()]
