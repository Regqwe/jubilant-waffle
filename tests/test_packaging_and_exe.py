"""Tests for frozen runtime path resolution, app_entry self-test, and Level 3 network control endpoints."""

from __future__ import annotations

from pathlib import Path
import sys

from fastapi.testclient import TestClient

from tests.conftest import InMemorySecretBackend
from zeronoise import app_entry, runtime_paths
from zeronoise.adapters.network import windows_env
from zeronoise.adapters.network.proxy import build_mitm_addon
from zeronoise.adapters.network.windows_env import (
    WindowsCaManager,
    WindowsSystemProxyManager,
    detect_active_vpn_adapters,
    parse_existing_upstream_proxy,
)
from zeronoise.bootstrap import create_app


def test_runtime_paths_unfrozen_and_simulated_frozen(monkeypatch, tmp_path: Path) -> None:
    assert runtime_paths.is_frozen() is False
    assert runtime_paths.resource_path("config", "defaults.json").exists()
    cmd = runtime_paths.worker_command("--role", "core")
    assert cmd == [sys.executable, "-m", "zeronoise.app_entry", "--role", "core"]

    fake_meipass = tmp_path / "_internal"
    fake_meipass.mkdir()
    fake_exe_dir = tmp_path / "dist"
    fake_exe_dir.mkdir()
    fake_gui = fake_exe_dir / "ZeroNoise.exe"
    fake_cli = fake_exe_dir / "ZeroNoiseCLI.exe"
    fake_gui.write_bytes(b"")
    fake_cli.write_bytes(b"")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_meipass), raising=False)
    monkeypatch.setattr(sys, "executable", str(fake_gui))

    assert runtime_paths.is_frozen() is True
    assert runtime_paths.bundle_root() == fake_meipass.resolve()
    assert runtime_paths.resource_path("config", "defaults.json") == fake_meipass.resolve() / "config" / "defaults.json"
    assert runtime_paths.worker_command("--role", "censor") == [str(fake_gui), "--role", "censor"]
    assert runtime_paths.worker_command("--role", "net", prefer_console=True) == [str(fake_cli), "--role", "net"]


def test_app_entry_self_test_and_mitm_addon_resources(tmp_env) -> None:
    res = app_entry.run_self_test()
    assert res["ok"] is True
    assert res["defaults_exists"] is True
    assert res["prompts_yaml_exists"] is True
    assert res["shell_html_exists"] is True
    assert res["network_ready"] is True
    assert res["agent_js_exists"] is True
    assert res["mitmproxy_importable"] is True
    assert res["mitmproxy_rs_importable"] is True
    assert res["windivert_sys_exists"] is True
    assert res["windows_redirector_exists"] is True

    addon = build_mitm_addon(tmp_env)
    assert b"__ZERONOISE_AGENT_ACTIVE__" in addon.service.agent_js
    assert len(addon.service.agent_css) > 20


def test_inprocess_core_client_direct_calls_and_ws_loop(tmp_env) -> None:
    import asyncio
    import threading
    from zeronoise.adapters.windows.inproc_client import InProcessCoreClient
    from zeronoise.bootstrap import build_container

    container = build_container(env=tmp_env, secret_backend=InMemorySecretBackend())
    container.rule_store.add_rule(
        kind="blocked_keyword",
        value="казино",
        origin="user",
        confidence=1.0,
        reason="test",
    )
    client = InProcessCoreClient(
        container,
        worker_id="censor_test",
        role="overlay",
        topics=["scene", "window", "agent"],
    )
    events: list[dict] = []
    stop_ev = threading.Event()
    try:
        reg = client.post("/api/workers/register", {"worker_id": "censor_test", "role": "overlay", "pid": 42})
        assert reg["worker_id"] == "censor_test"

        win = client.post(
            "/api/window/active",
            {"hwnd": 1001, "pid": 2002, "process_name": "Telegram.exe", "title": "Spam", "bbox": {"x": 0, "y": 0, "w": 800, "h": 600}},
        )
        assert win["process_name"] == "Telegram.exe"

        decs = client.classify_fast(
            [{"id": "obs_1", "source": "uia", "app_or_domain": "telegram.exe", "title": "Шок казино выигрыш"}]
        )
        assert len(decs) == 1 and decs[0]["verdict"] == "BLOCK"

        ag = client.put("/api/agent/config", {"pet_collapsed": True})
        assert ag["pet_collapsed"] is True

        async def _run_brief() -> None:
            task = asyncio.create_task(client.run_ws_loop(on_event=events.append, stop_event=stop_ev))
            await asyncio.sleep(0.1)
            stop_ev.set()
            await task

        asyncio.run(_run_brief())
        assert any(e.get("type") == "hub.snapshot" for e in events)
    finally:
        client.close()
        container.db.close()


def test_network_status_endpoint_and_shell_csp(tmp_env, tmp_path: Path, monkeypatch) -> None:
    # Upstream proxy parser (VPN proxy chaining + loop prevention)
    assert parse_existing_upstream_proxy(0, "127.0.0.1:10808", own_host="127.0.0.1", own_port=8080) == ""
    assert parse_existing_upstream_proxy(1, "127.0.0.1:8080", own_host="127.0.0.1", own_port=8080) == ""
    assert parse_existing_upstream_proxy(1, "127.0.0.1:10808", own_host="127.0.0.1", own_port=8080) == "http://127.0.0.1:10808"
    assert (
        parse_existing_upstream_proxy(1, "http=127.0.0.1:7890;https=127.0.0.1:7890", own_host="127.0.0.1", own_port=8080)
        == "http://127.0.0.1:7890"
    )

    # Verify WindowsSystemProxyManager atomic backup & restore with mocked registry state (never mutates HKCU)
    fake_reg = {"proxy_enable": 1, "proxy_server": "127.0.0.1:10808", "proxy_override": "<local>", "auto_config_url": None}
    mgr = WindowsSystemProxyManager(tmp_path / "proxy_mgr", enabled=True)
    monkeypatch.setattr(mgr, "inspect", lambda: dict(fake_reg))
    monkeypatch.setattr(mgr, "_write_values", lambda m: fake_reg.update(m))
    en = mgr.enable("127.0.0.1", 8080)
    assert en["enabled"] is True
    assert en["upstream_proxy"] == "http://127.0.0.1:10808"
    assert fake_reg["proxy_server"] == "127.0.0.1:8080"
    assert mgr.backup_path.exists()
    res = mgr.restore(own_host="127.0.0.1", own_port=8080)
    assert res["restored"] is True
    assert fake_reg["proxy_server"] == "127.0.0.1:10808"
    assert not mgr.backup_path.exists()

    # Verify CA trust uses native ssl.enum_certificates without spawning PowerShell & VPN check uses hidden flags
    called_subproc = {"count": 0, "flags": []}

    def _spy_subproc_run(cmd, *args, **kwargs):
        called_subproc["count"] += 1
        called_subproc["flags"].append(kwargs.get("creationflags", 0))

        class _Res:
            returncode = 0
            stdout = '[{"Name":"tun0","InterfaceDescription":"sing-tun Tunnel"}]'
            stderr = ""

        return _Res()

    monkeypatch.setattr(windows_env.subprocess, "run", _spy_subproc_run)
    monkeypatch.setattr(windows_env.ssl, "enum_certificates", lambda store: [(b"O=mitmproxy", "x509_asn", True)])
    ca_mgr = WindowsCaManager()
    assert ca_mgr._is_trusted_windows_store() is True
    assert called_subproc["count"] == 0  # Zero subprocesses for CA check

    vpns = detect_active_vpn_adapters(force=True)
    if windows_env.sys.platform == "win32":
        assert any(v["name"] == "tun0" for v in vpns)
        assert called_subproc["flags"][-1] == runtime_paths.CREATE_NO_WINDOW

    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        r_net = client.get("/api/network/status", headers=headers)
        assert r_net.status_code == 200
        data = r_net.json()
        assert data["mode"] == "system_proxy"
        assert "inprocess_available" in data
        assert "ca" in data and "windows_current_user_root_trusted" in data["ca"]
        assert "controller" in data and "vpn_adapters" in data
        assert data["network_worker_online"] is False

        r_logs = client.get("/api/logs", headers=headers)
        assert r_logs.status_code == 200
        assert len(r_logs.json()["entries"]) >= 1

        html_text = client.get("/shell").text
        js_text = client.get("/shell/static/shell.js").text
        assert "btnNetToggle" in html_text
        assert "btnNetWinDivert" in html_text
        assert "btnNetCaInstall" in html_text
        assert "btnHeaderQuit" in html_text
        assert "/favicon.ico" in html_text
        assert "/shell/static/icon.png" in html_text
        assert "liveLogsList" in html_text
        assert "onclick=" not in html_text.lower()
        assert "innerHTML" not in js_text and "eval(" not in js_text
        assert "windivert_available" in data
        assert "active_mode" in data

        fav = client.get("/favicon.ico")
        assert fav.status_code == 200
        assert fav.content[:4] == b"\x00\x00\x01\x00"
        icon_png = client.get("/shell/static/icon.png")
        assert icon_png.status_code == 200
        assert icon_png.content.startswith(b"\x89PNG\r\n\x1a\n")


def test_multisize_ico_tray_menu_quit_and_clean_shutdown(tmp_env) -> None:
    import struct
    import threading
    from zeronoise.adapters.windows.desktop_shell import DesktopShellRunner, _MENU_QUIT_APP
    from zeronoise.adapters.windows.win32_common import destroy_icon, load_icon_from_file
    from zeronoise.bootstrap import build_container
    from zeronoise.adapters.http.app import build_fastapi_app

    ico_path = runtime_paths.resource_path("assets", "zeronoise.ico")
    assert ico_path.exists()
    raw_ico = ico_path.read_bytes()
    reserved, ico_type, count = struct.unpack("<HHH", raw_ico[:6])
    assert reserved == 0 and ico_type == 1 and count >= 7

    if sys.platform == "win32":
        h16 = load_icon_from_file(ico_path, size=16)
        h32 = load_icon_from_file(ico_path, size=32)
        assert h16 > 0 and h32 > 0
        destroy_icon(h16)
        destroy_icon(h32)

    # DesktopShellRunner menu Quit command invokes shutdown callback and stops cleanly
    quit_fired = threading.Event()
    runner = DesktopShellRunner(env=tmp_env, on_shutdown_requested=quit_fired.set)
    try:
        runner._handle_menu_command(_MENU_QUIT_APP)
        assert quit_fired.is_set()
        assert runner._stop.is_set()
    finally:
        runner.client.close()

    # POST /api/app/shutdown returns HTTP 200 first and triggers shutdown_callbacks cleanly
    container = build_container(env=tmp_env, secret_backend=InMemorySecretBackend())
    cb_fired = threading.Event()
    container.shutdown_callbacks.append(cb_fired.set)
    app = build_fastapi_app(container)
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}
    try:
        with TestClient(app) as client:
            r = client.post("/api/app/shutdown", headers=headers)
            assert r.status_code == 200 and r.json()["shutting_down"] is True
            assert cb_fired.wait(timeout=1.5)
    finally:
        container.db.close()


def test_windivert_local_mode_spec_and_network_start_routes(tmp_env, monkeypatch) -> None:
    from zeronoise.adapters.http.app import build_fastapi_app
    from zeronoise.bootstrap import build_container

    container = build_container(env=tmp_env, secret_backend=InMemorySecretBackend())
    net_cfg = container.config_manager.get_network()
    assert net_cfg.mode == "system_proxy"
    assert net_cfg.build_local_mode_spec() == "regular"
    forced = net_cfg.build_local_mode_spec(force_local=True)
    assert forced.startswith("local:") and "browser.exe" in forced
    assert net_cfg.build_proxy_mode_spec(mode_override="local") == forced

    if sys.platform == "win32":
        assert windows_env.is_local_redirector_available() is True

    calls: list[dict] = []

    def _fake_start(*, auto_install_ca: bool = True, mode: str | None = None, allow_fallback: bool = True) -> dict:
        calls.append({"auto_install_ca": auto_install_ca, "mode": mode, "allow_fallback": allow_fallback})
        eff = mode or "local"
        return {"started": True, "running": True, "mode": eff, "active_mode": eff}

    monkeypatch.setattr(container.network_controller, "start", _fake_start)
    app = build_fastapi_app(container)
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}
    try:
        with TestClient(app) as client:
            r1 = client.post("/api/network/start-uac", headers=headers)
            assert r1.status_code == 200
            assert r1.json()["launched"] is True
            assert r1.json()["active_mode"] == "local"
            assert calls[-1] == {"auto_install_ca": True, "mode": "local", "allow_fallback": False}

            r2 = client.post("/api/network/start", headers=headers)
            assert r2.status_code == 200
            assert calls[-1] == {"auto_install_ca": True, "mode": None, "allow_fallback": True}

            r3 = client.post("/api/network/start", headers=headers, json={"mode": "system_proxy"})
            assert r3.status_code == 200
            assert calls[-1] == {"auto_install_ca": True, "mode": "system_proxy", "allow_fallback": False}
            assert "btnNetSysProxy" in client.get("/shell").text
    finally:
        container.db.close()


def test_transparent_proxy_safety_guard_preserves_proxies_and_vpns(tmp_env) -> None:
    import asyncio
    import base64
    from types import SimpleNamespace
    from mitmproxy import options
    from mitmproxy.proxy import layers
    from mitmproxy.tools import dump
    from zeronoise.adapters.network.proxy import (
        TransparentProxySafetyAddon,
        _insert_safety_guard,
        is_proxy_tunnel_prefix,
        is_real_quic_initial,
    )
    from zeronoise.config import ConfigManager

    # 1. Config excludes msedgewebview2.exe and bypasses VPN/proxy/DoH domains + dynamic PAC hosts
    net_cfg = ConfigManager(tmp_env).get_network()
    assert "msedgewebview2.exe" not in net_cfg.target_browser_processes
    for host in ("browsec.com", "postls.com", "sotavpn.com", "dns.google", "cloudflare-dns.com"):
        assert net_cfg.is_sni_bypassed(host)

    pac_js = (
        "function FindProxyForURL(url, host) {"
        " if (host === 'gemini.google.com') return 'PROXY 161.0.20.209:8000';"
        " if (host === 'example.org') return 'HTTPS nl1.proxy-vpn.example:443; SOCKS5 10.0.0.5:1080';"
        " return 'DIRECT'; }"
    )
    pac_b64 = base64.b64encode(pac_js.encode("utf-8")).decode("ascii")
    extracted = windows_env.extract_proxy_hosts_from_pref_obj(
        {"mode": "pac_script", "pac_url": f"data:application/x-ns-proxy-autoconfig;base64,{pac_b64}"}
    )
    assert "161.0.20.209" in extracted
    assert "nl1.proxy-vpn.example" in extracted
    assert "10.0.0.5" in extracted

    rx = net_cfg.build_mitmproxy_ignore_hosts_regex(extra_hosts=extracted)
    import re as _re

    pat = _re.compile(rx, _re.IGNORECASE)
    assert pat.match("161.0.20.209:8000")
    assert pat.match("sub.nl1.proxy-vpn.example:443")
    assert not pat.match("www.youtube.com:443")

    # 2. Pure protocol detectors
    assert is_proxy_tunnel_prefix(b"CONNECT gemini.google.com:443 HTTP/1.1\r\nHost: gemini.google.com:443\r\n\r\n")
    assert is_proxy_tunnel_prefix(b"\x05\x01\x00")  # SOCKS5
    assert is_proxy_tunnel_prefix(b"\x04\x01\x01\xbb")  # SOCKS4
    assert is_proxy_tunnel_prefix(b"GET http://example.com/ HTTP/1.1\r\nProxy-Connection: keep-alive\r\n\r\n")
    assert not is_proxy_tunnel_prefix(b"\x16\x03\x01\x02\x00")  # Normal TLS ClientHello
    assert not is_proxy_tunnel_prefix(b"GET /watch?v=123 HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n")

    assert is_real_quic_initial(b"\xc0\x00\x00\x00\x01" + b"\x00" * 20)  # QUIC v1 Initial
    assert not is_real_quic_initial(b"\x01\x00\x00\x00" + b"\x00" * 20)  # WireGuard/VPN UDP on 443

    # 3. TransparentProxySafetyAddon decisions
    class TransparentProxy:
        pass

    class DummyTlsLayer:
        pass

    def _make_nl(*, proto="tcp", addr=("www.youtube.com", 443), data=b"", layer_stack=None, sni=""):
        ctx_obj = SimpleNamespace(
            layers=list(layer_stack) if layer_stack is not None else [TransparentProxy()],
            client=SimpleNamespace(transport_protocol=proto, sni=sni),
            server=SimpleNamespace(address=addr),
            options=SimpleNamespace(proxy_debug=False),
        )
        return SimpleNamespace(context=ctx_obj, layer=None, data_client=lambda: data)

    guard = TransparentProxySafetyAddon(initial_bypass_hosts=["161.0.20.209", "browsec.com"])

    # 3a. Non-80/443 TCP ports (e.g. GeminiProxy :8000, GCM :5228, :8443) -> raw TCPLayer(ignore=True)
    nl_8000 = _make_nl(addr=("161.0.20.209", 8000), data=b"CONNECT accounts.google.com:443 HTTP/1.1\r\n\r\n")
    guard.next_layer(nl_8000)
    assert isinstance(nl_8000.layer, layers.TCPLayer) and nl_8000.layer.flow is None

    nl_5228 = _make_nl(addr=("64.233.180.188", 5228), data=b"\x16\x03\x01\x00\x20")
    guard.next_layer(nl_5228)
    assert isinstance(nl_5228.layer, layers.TCPLayer) and nl_5228.layer.flow is None

    # 3b. DNS UDP 53 & non-QUIC UDP 443 (VPN) -> raw UDPLayer(ignore=True)
    nl_dns = _make_nl(proto="udp", addr=("8.8.8.8", 53), data=b"\x12\x34\x01\x00")
    guard.next_layer(nl_dns)
    assert isinstance(nl_dns.layer, layers.UDPLayer) and nl_dns.layer.flow is None

    nl_vpn_udp = _make_nl(proto="udp", addr=("104.253.23.25", 443), data=b"\x04\x00\x00\x00" + b"\xaa" * 32)
    guard.next_layer(nl_vpn_udp)
    assert isinstance(nl_vpn_udp.layer, layers.UDPLayer) and nl_vpn_udp.layer.flow is None

    # 3c. Plaintext CONNECT on port 443 -> raw TCPLayer(ignore=True) + learned
    nl_conn = _make_nl(addr=("198.51.100.10", 443), data=b"CONNECT youtube.com:443 HTTP/1.1\r\n\r\n")
    guard.next_layer(nl_conn)
    assert isinstance(nl_conn.layer, layers.TCPLayer) and nl_conn.layer.flow is None
    assert guard.matches_bypass("198.51.100.10")

    # 3d. Inner TLS CONNECT (unknown HTTPS proxy on 443) -> raw TCPLayer(ignore=True) + learns SNI
    nl_inner = _make_nl(
        addr=("203.0.113.5", 443),
        data=b"CONNECT youtube.com:443 HTTP/1.1\r\nProxy-Authorization: Basic abc\r\n\r\n",
        layer_stack=[TransparentProxy(), DummyTlsLayer(), DummyTlsLayer()],
        sni="nl7.unknown-vpn-proxy.example",
    )
    guard.next_layer(nl_inner)
    assert isinstance(nl_inner.layer, layers.TCPLayer) and nl_inner.layer.flow is None
    assert guard.matches_bypass("nl7.unknown-vpn-proxy.example")

    # 3e. Pinned TLS client failure -> auto-learns SNI
    guard.tls_failed_client(
        SimpleNamespace(
            context=SimpleNamespace(
                layers=[TransparentProxy()],
                client=SimpleNamespace(sni="pinned.vpn-api.example"),
                server=SimpleNamespace(address=("203.0.113.9", 443)),
            )
        )
    )
    assert guard.matches_bypass("pinned.vpn-api.example")

    # 3f. Normal YouTube HTTPS on port 443 -> NOT bypassed (left for NextLayer + ZeroNoiseMitmAddon)
    nl_yt = _make_nl(addr=("142.251.152.4", 443), data=b"\x16\x03\x01\x00\x05hello")
    guard.next_layer(nl_yt)
    assert nl_yt.layer is None

    # 4. Addon chain ordering puts TransparentProxySafetyAddon strictly BEFORE NextLayer
    async def _check_order() -> None:
        m = dump.DumpMaster(options.Options(), with_termlog=False, with_dumper=False)
        _insert_safety_guard(m, TransparentProxySafetyAddon())
        names = [type(a).__name__ for a in m.addons.chain]
        assert names.index("TransparentProxySafetyAddon") < names.index("NextLayer")

    asyncio.run(_check_order())


def test_windivert_blocked_with_active_tun_vpn_and_native_browser_shield(tmp_env, monkeypatch) -> None:
    from zeronoise.adapters.network import proxy as proxy_mod
    from zeronoise.adapters.windows import censor_overlay as co
    from zeronoise.adapters.windows.system_workers import UiaComReader
    from zeronoise.bootstrap import build_container
    from zeronoise.core.domain.models import ActiveWindowContext, BBox

    # 1. WinDivert MUST refuse to start when an active TUN/VPN adapter (e.g. tun0 / sing-tun) is present
    container = build_container(env=tmp_env, secret_backend=InMemorySecretBackend())
    try:
        monkeypatch.setattr(
            container.network_controller.ca_manager,
            "status",
            lambda: {"windows_current_user_root_trusted": True},
        )
        monkeypatch.setattr(
            proxy_mod,
            "detect_active_vpn_adapters",
            lambda force=False, allow_blocking=False: [{"name": "tun0", "description": "sing-tun Tunnel"}],
        )
        res = container.network_controller.start(auto_install_ca=False, mode="local", allow_fallback=False)
        assert res["started"] is False
        assert "TUN-VPN" in res["error"] and "tun0" in res["error"]
    finally:
        container.db.close()

    # 2. Browser omnibox URL normalization & rule matching
    assert UiaComReader._normalize_browser_url_candidate("youtube.com/shorts/dQw4w9WgXcQ") == "https://youtube.com/shorts/dQw4w9WgXcQ"
    assert UiaComReader._normalize_browser_url_candidate("обычный поисковый запрос") == ""
    assert co.match_browser_url_rule(
        "https://www.youtube.com/shorts/dQw4w9WgXcQ",
        blocked_url_patterns=["/shorts/", "/reels/"],
    ) == "/shorts/"
    assert co.match_browser_url_rule(
        "https://x.com/home",
        blocked_domains=["x.com"],
    ) == "x.com"
    assert co.match_browser_url_rule(
        "https://x.com/home",
        blocked_domains=["x.com"],
        allowed_domains=["x.com"],
    ) == ""
    assert co.match_browser_url_rule(
        "http://127.0.0.1:8765/shell",
        blocked_url_patterns=["/shell"],
    ) == ""

    # 3. Native Browser Viewport Shield covers /shorts/ viewport (keeping top chrome clickable), clears on navigation,
    #    and masks Shorts + keyword cards (thumbnails + titles) without touching educational cards
    renderer = co.LightCensorOverlayRenderer(env=tmp_env, enable_sensors=False)
    renderer._blocked_url_patterns = ["/shorts/"]
    renderer._blocked_keywords = ["девушк* -учеба"]
    renderer._filter_mode = "focus"
    renderer._censorship_mode = "strict_hide"

    fg_browser = ActiveWindowContext(
        hwnd=77701,
        pid=1234,
        process_name="browser.exe",
        title="YouTube — Яндекс Браузер",
        bbox=BBox(x=0, y=0, w=1920, h=1080),
    )
    monkeypatch.setattr(co, "get_foreground_window_info", lambda: fg_browser)
    monkeypatch.setattr(co, "is_window_visible_and_not_minimized", lambda _h: True)
    monkeypatch.setattr(co, "get_foreground_hwnd", lambda: fg_browser.hwnd)

    # 3a. Active tab is /shorts/ -> shields content viewport leaving top ~116px tabs/address bar clickable
    monkeypatch.setattr(UiaComReader, "read_browser_address_url", classmethod(lambda cls, h, b: "https://www.youtube.com/shorts/abc123"))
    assert renderer._scan_messages_once() is True
    assert "browser_url_block" in renderer._message_masks
    shield = renderer._message_masks["browser_url_block"]
    assert shield["y"] >= 72 and shield["y"] <= 120  # tabs + back button + address bar stay exposed!
    assert shield["h"] >= 900

    # 3b. User navigates back to YouTube Home -> URL shield disappears and only Shorts/keyword cards are masked
    renderer._last_browser_scan_ts = 0.0
    monkeypatch.setattr(UiaComReader, "read_browser_address_url", classmethod(lambda cls, h, b: "https://www.youtube.com/"))
    monkeypatch.setattr(
        UiaComReader,
        "probe_browser_visible_cards",
        classmethod(
            lambda cls, h, rect: [
                {
                    "text": 'Воспроизвести короткое видео "Он прав? Автор: rasul, 687 тысяч просмотров"',
                    "control_type": "Group",
                    "x": 120,
                    "y": 240,
                    "w": 325,
                    "h": 488,
                },
                {
                    "text": "Красивые девушки на пляже влог",
                    "control_type": "Group",
                    "x": 480,
                    "y": 240,
                    "w": 557,
                    "h": 460,
                },
                {
                    "text": "Лекция по системному программированию и алгоритмам Python",
                    "control_type": "Group",
                    "x": 1080,
                    "y": 240,
                    "w": 557,
                    "h": 460,
                },
            ]
        ),
    )
    assert renderer._scan_messages_once() is True
    assert "browser_url_block" not in renderer._message_masks
    assert len(renderer._message_masks) == 2  # Shorts card + девушки card masked; Python lecture untouched!
    badges = {m["badge_label"] for m in renderer._message_masks.values()}
    assert "Скрыто (Shorts)" in badges
    assert any("девушк*" in b for b in badges)


def test_browser_address_url_defaults_normalization_and_instant_tab_unmask(monkeypatch) -> None:
    import inspect
    from zeronoise.adapters.windows import censor_overlay as co
    from zeronoise.adapters.windows.system_workers import UiaComReader
    from zeronoise.core.domain.models import ActiveWindowContext, BBox

    # 1. Default budgets must reach deep multi-tab browser chrome (e.g. Yandex Browser / Edge)
    sig = inspect.signature(UiaComReader.read_browser_address_url)
    assert int(sig.parameters["max_nodes"].default) >= 400
    assert float(sig.parameters["time_budget_ms"].default) >= 1000.0

    # 1b. When BuildUpdatedCache misses, read_browser_address_url MUST invoke ControlViewWalker fallback
    monkeypatch.setattr(UiaComReader, "_get_session", classmethod(lambda cls: (object(), object(), None, object())))
    monkeypatch.setattr(UiaComReader, "_try_read_cached_addr_bar", classmethod(lambda cls, *a: (False, "")))
    monkeypatch.setattr(
        UiaComReader,
        "_discover_addr_bar_walker",
        classmethod(lambda cls, *a: ("https://www.youtube.com", "", None)),
    )
    assert UiaComReader.read_browser_address_url(12345, BBox(x=0, y=0, w=1114, h=573)) == "https://www.youtube.com"
    monkeypatch.undo()

    # 2. URL candidate normalization
    assert UiaComReader._normalize_browser_url_candidate("www.youtube.com/shorts/abc") == "https://www.youtube.com/shorts/abc"
    assert UiaComReader._normalize_browser_url_candidate("https://www.youtube.com/") == "https://www.youtube.com/"
    assert UiaComReader._normalize_browser_url_candidate("localhost:8765/shell") == "http://localhost:8765/shell"
    assert UiaComReader._normalize_browser_url_candidate("about:blank") == "about:blank"
    assert UiaComReader._normalize_browser_url_candidate("просто поисковый запрос") == ""
    assert UiaComReader._normalize_browser_url_candidate("") == ""

    # 3. Toolbar geometry validation (100%-200% DPI top bar, bottom bar, rejects page-body inputs)
    win_x, win_y, win_w, win_h = 0, 0, 1920, 1080
    top_band = win_y + max(240, int(win_h * 0.28))
    bot_band = (win_y + win_h) - 140
    assert UiaComReader._is_addr_bar_rect_valid(180, 62, 820, 32, win_x, win_y, win_w, win_h, top_band, bot_band)
    assert UiaComReader._is_addr_bar_rect_valid(220, 190, 760, 44, win_x, win_y, win_w, win_h, top_band, bot_band)
    assert UiaComReader._is_addr_bar_rect_valid(220, 1010, 760, 36, win_x, win_y, win_w, win_h, top_band, bot_band)
    assert not UiaComReader._is_addr_bar_rect_valid(400, 520, 600, 36, win_x, win_y, win_w, win_h, top_band, bot_band)
    assert not UiaComReader._is_addr_bar_rect_valid(180, 62, 40, 28, win_x, win_y, win_w, win_h, top_band, bot_band)

    # 4. Instant mask removal on tab switch without waiting for the 280ms idle throttle
    renderer = co.LightCensorOverlayRenderer()
    renderer._filter_mode = "focus"
    renderer._censorship_mode = "strict_hide"
    renderer._blocked_url_patterns = ["/shorts/", "/reels/"]

    state = {
        "title": "Shorts — YouTube — Яндекс Браузер",
        "url": "https://www.youtube.com/shorts/xyz999",
    }
    saw_mask_during_phase_b: list[bool] = []

    def _fg():
        return ActiveWindowContext(
            hwnd=55555,
            pid=4242,
            process_name="browser.exe",
            title=state["title"],
            bbox=BBox(x=0, y=0, w=1920, h=1080),
        )

    def _probe_cards(cls, hwnd, rect):
        saw_mask_during_phase_b.append("browser_url_block" in renderer._message_masks)
        return []

    monkeypatch.setattr(co, "get_foreground_window_info", _fg)
    monkeypatch.setattr(co, "is_window_visible_and_not_minimized", lambda _h: True)
    monkeypatch.setattr(co, "get_foreground_hwnd", lambda: 55555)
    monkeypatch.setattr(UiaComReader, "read_browser_address_url", classmethod(lambda cls, h, b: state["url"]))
    monkeypatch.setattr(UiaComReader, "probe_browser_visible_cards", classmethod(_probe_cards))

    # Tab 1 (/shorts/) -> mask applied
    assert renderer._scan_messages_once() is True
    assert "browser_url_block" in renderer._message_masks

    # Immediate switch to Tab 2 (different title, safe URL) — do NOT clear _last_browser_scan_ts!
    state["title"] = "Python Asyncio Docs — Яндекс Браузер"
    state["url"] = "https://docs.python.org/3/library/asyncio.html"
    assert renderer._scan_messages_once() is True
    assert "browser_url_block" not in renderer._message_masks
    assert saw_mask_during_phase_b == [False]  # URL mask cleared BEFORE Phase B card probe!

    # Immediate switch back to a YouTube Shorts tab whose title happens to mention "ZeroNoise"
    state["title"] = "Обзор ZeroNoise — YouTube Shorts — Яндекс Браузер"
    state["url"] = "https://www.youtube.com/shorts/zn_demo"
    assert renderer._scan_messages_once() is True
    assert "browser_url_block" in renderer._message_masks

    # Switching to ZeroNoise Deck tab clears masks cleanly
    state["title"] = "ZeroNoise Deck — Яндекс Браузер"
    state["url"] = "http://127.0.0.1:8765/shell"
    assert renderer._scan_messages_once() is False
    assert not renderer._message_masks


def test_system_proxy_non_browser_strict_tls_passthrough_and_pid_lookup() -> None:
    import os
    import socket
    import sys
    from types import SimpleNamespace
    from mitmproxy.proxy import layers
    from zeronoise.adapters.network.proxy import TransparentProxySafetyAddon
    from zeronoise.adapters.network.windows_env import find_local_tcp_client_pid, process_name_for_pid

    class HttpProxy:
        pass

    class HttpLayer:
        pass

    class HttpStream:
        pass

    proc_by_port = {
        50001: "curl.exe",
        50002: "powershell.exe",
        50003: "browser.exe",
        50004: "chrome.exe",
        50005: "msedge.exe",
    }
    pid_by_port = {p: idx + 1000 for idx, p in enumerate(proc_by_port)}
    name_by_pid = {idx + 1000: nm for idx, nm in enumerate(proc_by_port.values())}

    logs: list[tuple[str, str, str]] = []
    guard = TransparentProxySafetyAddon(
        initial_bypass_hosts=["accounts.google.com"],
        target_browser_processes=["browser.exe", "chrome.exe", "msedge.exe"],
        client_pid_resolver=lambda _h, port, _srv: pid_by_port.get(int(port), 0),
        process_name_resolver=lambda pid: name_by_pid.get(int(pid), ""),
        on_log=lambda lvl, cat, msg: logs.append((lvl, cat, msg)),
    )

    def _make_proxy_nl(peer_port: int, host: str = "www.microsoft.com"):
        ctx_obj = SimpleNamespace(
            layers=[HttpProxy(), HttpLayer(), HttpStream()],
            client=SimpleNamespace(
                transport_protocol="tcp",
                peername=("127.0.0.1", peer_port),
                sockname=("127.0.0.1", 8080),
                sni="",
            ),
            server=SimpleNamespace(address=(host, 443)),
            options=SimpleNamespace(proxy_debug=False),
        )
        return SimpleNamespace(context=ctx_obj, layer=None, data_client=lambda: b"")

    # 1. Non-browser CLI clients -> raw TCPLayer(ignore=True) preserving strict revocation/pinning
    nl_curl = _make_proxy_nl(50001, "www.microsoft.com")
    guard.next_layer(nl_curl)
    assert isinstance(nl_curl.layer, layers.TCPLayer) and nl_curl.layer.flow is None
    assert any("curl.exe" in m for _l, _c, m in logs)

    nl_pwsh = _make_proxy_nl(50002, "www.youtube.com")
    guard.next_layer(nl_pwsh)
    assert isinstance(nl_pwsh.layer, layers.TCPLayer) and nl_pwsh.layer.flow is None

    # 2. Target browsers -> MITM enabled (layer stays None unless host bypassed)
    for port in (50003, 50004, 50005):
        nl_br = _make_proxy_nl(port, "www.youtube.com")
        guard.next_layer(nl_br)
        assert nl_br.layer is None

    # 3. tls_failed_client in HttpProxy mode auto-bypasses pinned/strict hosts for future connections
    nl_fail_data = SimpleNamespace(
        context=SimpleNamespace(
            layers=[HttpProxy(), HttpLayer()],
            client=SimpleNamespace(sni="pinned.strict-tls.example"),
            server=SimpleNamespace(address=("pinned.strict-tls.example", 443)),
        )
    )
    guard.tls_failed_client(nl_fail_data)
    assert guard.matches_bypass("pinned.strict-tls.example")
    nl_retry = _make_proxy_nl(50003, "pinned.strict-tls.example")
    guard.next_layer(nl_retry)
    assert isinstance(nl_retry.layer, layers.TCPLayer) and nl_retry.layer.flow is None

    # 4. Real OS TCP table lookup on an ephemeral loopback socket pair
    if sys.platform == "win32":
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv_port = srv.getsockname()[1]
            cli.connect(("127.0.0.1", srv_port))
            conn, peer = srv.accept()
            try:
                pid = find_local_tcp_client_pid(peer[0], peer[1], srv_port)
                assert pid == os.getpid()
                pname = process_name_for_pid(pid)
                assert pname in {"python.exe", "pytest.exe"} or pname.endswith(".exe")
            finally:
                conn.close()
        finally:
            cli.close()
            srv.close()


def test_yandex_collapsed_semantic_address_bar_and_ntp_document_priority(monkeypatch) -> None:
    import ctypes
    from zeronoise.adapters.windows import censor_overlay as co
    from zeronoise.adapters.windows import system_workers as sw
    from zeronoise.adapters.windows.system_workers import UiaComReader
    from zeronoise.core.domain.models import ActiveWindowContext, BBox

    # 1. Semantic recognition handles NBSP in Yandex Browser & rejects page search boxes
    assert UiaComReader._is_semantic_addr_bar("Адресная строка и\u00a0строка поиска", "view_1018") is True
    assert UiaComReader._is_semantic_addr_bar("Адресная строка и строка поиска", "") is True
    assert UiaComReader._is_semantic_addr_bar("", "view_1018") is True
    assert UiaComReader._is_semantic_addr_bar("Address and search bar", "") is True
    assert UiaComReader._is_semantic_addr_bar("Поиск", "search-box") is False
    assert UiaComReader._is_semantic_addr_bar("", "") is False

    # 2. Candidate rect validation allows (0,0,0,0) ONLY when semantically identified
    win_x, win_y, win_w, win_h = 0, 0, 1400, 900
    top_band = win_y + max(240, int(win_h * 0.28))
    bot_band = (win_y + win_h) - 140
    assert UiaComReader._is_addr_bar_candidate_rect(0, 0, 0, 0, win_x, win_y, win_w, win_h, top_band, bot_band, is_semantic=True) is True
    assert UiaComReader._is_addr_bar_candidate_rect(0, 0, 0, 0, win_x, win_y, win_w, win_h, top_band, bot_band, is_semantic=False) is False
    assert UiaComReader._is_addr_bar_candidate_rect(300, 500, 420, 36, win_x, win_y, win_w, win_h, top_band, bot_band, is_semantic=False) is False

    # 3. Document fallback ranking prefers active HTTP page over hidden/first chrome://ntp/
    assert (
        UiaComReader._choose_document_fallback_url(
            [
                ("chrome://ntp/", False, 1400 * 820),
                ("http://127.0.0.2:54321/shorts/qa", False, 1400 * 820),
            ]
        )
        == "http://127.0.0.2:54321/shorts/qa"
    )
    assert (
        UiaComReader._choose_document_fallback_url(
            [
                ("https://hidden.example/", True, 1400 * 820),
                ("https://visible.example/", False, 1200 * 700),
            ]
        )
        == "https://visible.example/"
    )

    # 4. End-to-end simulation of Yandex Browser 26.11.2.1267 UIA tree exercising REAL
    #    _discover_addr_bar_walker, _cache_addr_bar, _try_read_cached_addr_bar & read_browser_address_url:
    #    - First Document is hidden chrome://ntp/
    #    - Depth-5/6 Edit ("Адресная строка и\xa0строка поиска", aid="view_1018") has bbox=(0,0,0,0) & ValuePattern URL
    #    - Page <input> inside Document has tempting fake URL and must never be entered/read
    #    - Warm cache must NOT evict the (0,0,0,0) semantic Edit across repeat reads and tab transitions!
    class _Node:
        def __init__(self, nid, *, ct, name="", aid="", off=False, box=(0, 0, 0, 0), val="", children=()):
            self.id = nid
            self.ct = ct
            self.name = name
            self.aid = aid
            self.off = off
            self.box = box
            self.val = val
            self.children = list(children)
            self.next_sib = None
            for i in range(len(self.children) - 1):
                self.children[i].next_sib = self.children[i + 1]

    url_state = {"current": "http://127.0.0.2:54321/lesson/start"}

    ntp_doc = _Node(
        101,
        ct=50030,
        aid="RootWebArea",
        off=True,
        box=(0, 80, 1400, 820),
        val="chrome://ntp/",
        children=[
            _Node(102, ct=50004, name="Поиск Яндекса", aid="ntp-input", box=(300, 220, 600, 40), val="https://yandex.ru/search"),
        ],
    )
    page_input = _Node(202, ct=50004, name="Поиск", aid="page-input", box=(240, 480, 400, 36), val="https://youtube.com/shorts/decoy")
    active_doc = _Node(201, ct=50030, aid="RootWebArea", off=False, box=(0, 80, 1400, 820), val=lambda: url_state["current"], children=[page_input])
    collapsed_edit_1 = _Node(
        301,
        ct=50004,
        name="Адресная строка и\u00a0строка поиска",
        aid="view_1018",
        off=False,
        box=(0, 0, 0, 0),
        val=lambda: url_state["current"],
    )
    collapsed_edit_2 = _Node(
        302,
        ct=50004,
        name="Адресная строка и\u00a0строка поиска",
        aid="view_1018",
        off=False,
        box=(0, 0, 0, 0),
        val=lambda: url_state["current"],
    )
    toolbar = _Node(400, ct=50021, box=(0, 40, 1400, 48), children=[collapsed_edit_1, collapsed_edit_2])
    root_win = _Node(500, ct=50032, name="Yandex", box=(0, 0, 1400, 900), children=[ntp_doc, toolbar, active_doc])

    nodes_by_id = {
        101: ntp_doc,
        102: ntp_doc.children[0],
        201: active_doc,
        202: page_input,
        301: collapsed_edit_1,
        302: collapsed_edit_2,
        400: toolbar,
        500: root_win,
    }

    fake_uia = ctypes.c_void_p(1)
    fake_walker = ctypes.c_void_p(2)
    UiaComReader._clear_addr_bar_cache()
    monkeypatch.setattr(UiaComReader, "_get_session", classmethod(lambda cls: (fake_uia, fake_walker, None, object())))

    old_cr = getattr(UiaComReader._tls, "cache_req_chrome_children", None)
    UiaComReader._tls.cache_req_chrome_children = None
    monkeypatch.setattr(UiaComReader, "_probe_addr_bar_by_point", classmethod(lambda cls, *a: ""))
    monkeypatch.setattr(sw, "_release", lambda _p: None)
    monkeypatch.setattr(ctypes, "WINFUNCTYPE", lambda *_a: (lambda fn: fn))
    monkeypatch.setattr(
        UiaComReader,
        "_read_elem_value",
        classmethod(
            lambda cls, elem, _o: (
                nodes_by_id[int(elem.value)].val()
                if callable(nodes_by_id[int(elem.value)].val)
                else nodes_by_id[int(elem.value)].val
            )
            if int(getattr(elem, "value", 0) or 0) in nodes_by_id
            else ""
        ),
    )
    monkeypatch.setattr(
        UiaComReader,
        "_read_elem_bstr",
        classmethod(
            lambda cls, elem, slot, _o: (
                nodes_by_id[int(elem.value)].name if slot in (23, 55) else nodes_by_id[int(elem.value)].aid
            )
            if int(getattr(elem, "value", 0) or 0) in nodes_by_id
            else ""
        ),
    )
    monkeypatch.setattr(
        UiaComReader,
        "_read_elem_is_offscreen",
        classmethod(
            lambda cls, elem, *, cached: nodes_by_id[int(elem.value)].off
            if int(getattr(elem, "value", 0) or 0) in nodes_by_id
            else False
        ),
    )

    walker_calls = {"count": 0}

    def _fake_vt(ptr):
        pid = int(getattr(ptr, "value", 0) or 0)
        if pid == 1:  # uia
            def _efh(_u, _hwnd, out_ptr):
                walker_calls["count"] += 1
                out_ptr._obj.value = 500
                return 0
            return {6: _efh}
        if pid == 2:  # walker
            def _fc(_w, cur, out_ptr):
                nd = nodes_by_id.get(int(cur.value or 0))
                if nd and nd.children:
                    out_ptr._obj.value = nd.children[0].id
                    return 0
                return 1
            def _ns(_w, cur, out_ptr):
                nd = nodes_by_id.get(int(cur.value or 0))
                if nd and nd.next_sib is not None:
                    out_ptr._obj.value = nd.next_sib.id
                    return 0
                return 1
            return {4: _fc, 6: _ns}

        # Element slots
        def _rc(elem, out_ptr):
            nd = nodes_by_id[int(elem.value)]
            bx, by, bw, bh = nd.box
            out = out_ptr._obj
            out.left, out.top, out.right, out.bottom = bx, by, bx + bw, by + bh
            return 0

        def _ct(elem, out_ptr):
            out_ptr._obj.value = nodes_by_id[int(elem.value)].ct
            return 0

        return {1: (lambda _e: 1), 21: _ct, 43: _rc}

    monkeypatch.setattr(sw, "_vt", _fake_vt)

    hwnd_yx = 91919
    win_box = BBox(x=0, y=0, w=1400, h=900)
    try:
        # Cold read walks real _discover_addr_bar_walker, ignores hidden chrome://ntp/ & decoys,
        # resolves /lesson/start via collapsed (0,0,0,0) semantic Edit, and caches it (is_semantic=True)
        assert UiaComReader.read_browser_address_url(hwnd_yx, win_box) == "http://127.0.0.2:54321/lesson/start"
        assert walker_calls["count"] == 1
        assert hwnd_yx in UiaComReader._tls.addr_bar_cache
        assert UiaComReader._tls.addr_bar_cache[hwnd_yx][1] is True

        # Navigation to /shorts/qa -> warm cache hits immediately without re-walking!
        url_state["current"] = "http://127.0.0.2:54321/shorts/qa"
        assert UiaComReader.read_browser_address_url(hwnd_yx, win_box) == "http://127.0.0.2:54321/shorts/qa"
        assert walker_calls["count"] == 1

        # Also verify document priority when all Edits return empty string: active /shorts/qa beats chrome://ntp/!
        prev_val_state = url_state["current"]
        collapsed_edit_1.val = ""
        collapsed_edit_2.val = ""
        UiaComReader._clear_addr_bar_cache()
        assert UiaComReader.read_browser_address_url(hwnd_yx, win_box) == "http://127.0.0.2:54321/shorts/qa"
        assert walker_calls["count"] == 2
        # Restore Edit value & re-warm cache
        collapsed_edit_1.val = lambda: url_state["current"]
        collapsed_edit_2.val = lambda: url_state["current"]
        url_state["current"] = prev_val_state
        UiaComReader._clear_addr_bar_cache()
        assert UiaComReader.read_browser_address_url(hwnd_yx, win_box) == "http://127.0.0.2:54321/shorts/qa"
        assert walker_calls["count"] == 3

        # LightCensorOverlayRenderer blocks http://127.0.0.2:.../shorts/qa and clears on return to /lesson/start
        renderer = co.LightCensorOverlayRenderer()
        renderer._filter_mode = "focus"
        renderer._censorship_mode = "strict_hide"
        renderer._blocked_url_patterns = ["/shorts/qa"]
        tab_title = {"t": "Урок — Яндекс Браузер"}
        monkeypatch.setattr(
            co,
            "get_foreground_window_info",
            lambda: ActiveWindowContext(hwnd=hwnd_yx, pid=888, process_name="browser.exe", title=tab_title["t"], bbox=win_box),
        )
        monkeypatch.setattr(co, "get_foreground_hwnd", lambda: hwnd_yx)
        monkeypatch.setattr(co, "is_window_visible_and_not_minimized", lambda _h: True)
        monkeypatch.setattr(UiaComReader, "probe_browser_visible_cards", classmethod(lambda cls, h, rect: []))

        assert renderer._scan_messages_once() is True
        assert "browser_url_block" in renderer._message_masks

        url_state["current"] = "http://127.0.0.2:54321/lesson/start"
        renderer._last_browser_scan_ts = 0.0
        assert renderer._scan_messages_once() is True
        assert "browser_url_block" not in renderer._message_masks
    finally:
        UiaComReader._clear_addr_bar_cache()
        UiaComReader._tls.cache_req_chrome_children = old_cr
