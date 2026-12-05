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
    assert res["shell_html_exists"] is True
    assert res["agent_js_exists"] is True
    assert res["mitmproxy_importable"] is True
    assert res["mitmproxy_rs_importable"] is True
    assert res["windivert_sys_exists"] is True
    assert res["windows_redirector_exists"] is True

    addon = build_mitm_addon(tmp_env)
    assert b"__ZERONOISE_AGENT_ACTIVE__" in addon.service.agent_js
    assert len(addon.service.agent_css) > 20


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
        assert "btnNetCaInstall" in html_text
        assert "liveLogsList" in html_text
        assert "onclick=" not in html_text.lower()
        assert "innerHTML" not in js_text and "eval(" not in js_text
