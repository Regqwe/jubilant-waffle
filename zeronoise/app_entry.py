"""Unified single-process entry point for ZeroNoise.exe (plus auxiliary roles)."""

from __future__ import annotations

import argparse
import ctypes
import json
import multiprocessing
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any
import webbrowser

import httpx

from zeronoise.adapters.dpapi_secrets import SecretManager, WindowsDpapiBackend
from zeronoise.adapters.network.windows_env import WindowsSystemProxyManager, launch_elevated_network_worker
from zeronoise.adapters.windows.desktop_shell import DesktopShellRunner, find_edge_executable
from zeronoise.adapters.windows.win32_common import (
    acquire_single_instance_mutex,
    find_window_by_title_substring,
    focus_window,
    release_single_instance_mutex,
    set_app_user_model_id,
    set_window_icon,
)
from zeronoise.config import ConfigManager
from zeronoise.runtime_paths import (
    bundle_root,
    is_frozen,
    log_file_path,
    resource_path,
)


def _attach_parent_console_for_cli() -> None:
    if sys.platform != "win32" or not is_frozen():
        return
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        if ctypes.windll.kernel32.AttachConsole(-1):
            sys.stdout = open("CONOUT$", "w", encoding="utf-8", buffering=1)
            sys.stderr = open("CONOUT$", "w", encoding="utf-8", buffering=1)
    except Exception:
        pass


def _setup_frozen_stdio(role: str, cfg_mgr: ConfigManager) -> None:
    if sys.stdout is not None and sys.stderr is not None:
        return
    lp = log_file_path(role, cfg_mgr.data_dir)
    fh = open(lp, "a", encoding="utf-8", buffering=1)
    if sys.stdout is None:
        sys.stdout = fh
    if sys.stderr is None:
        sys.stderr = fh


def _core_health(base_url: str) -> bool:
    try:
        resp = httpx.get(f"{base_url.rstrip('/')}/api/health", timeout=1.0, trust_env=False)
        return resp.status_code == 200 and resp.json().get("status") == "ok"
    except Exception:
        return False


def _api_token(cfg_mgr: ConfigManager) -> str:
    sec = SecretManager(
        WindowsDpapiBackend(cfg_mgr.data_dir),
        env_engine_keys=cfg_mgr.env.effective_engine_keys(),
        env_api_token=cfg_mgr.env.api_token,
    )
    return sec.get_or_create_api_token()


def _open_deck_fallback(base_url: str, data_dir: Path) -> None:
    existing = find_window_by_title_substring("ZeroNoise Deck", process_name="msedge.exe")
    if existing:
        focus_window(existing)
        return
    url = f"{base_url.rstrip('/')}/shell"
    edge = find_edge_executable()
    if edge:
        profile_dir = data_dir / "shell_edge_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        DesktopShellRunner._clean_edge_crash_state(profile_dir)
        subprocess.Popen(
            [
                edge,
                f"--app={url}",
                f"--user-data-dir={profile_dir}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-session-crashed-bubble",
                "--disable-features=msEdgeSidebarV2",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        ico_p = resource_path("assets", "zeronoise.ico")
        for _ in range(15):
            time.sleep(0.15)
            hwnd = find_window_by_title_substring("ZeroNoise Deck", process_name="msedge.exe")
            if hwnd:
                set_window_icon(hwnd, ico_p)
                break
        return
    webbrowser.open(url)


def run_self_test() -> dict[str, Any]:
    checks: dict[str, Any] = {
        "frozen": is_frozen(),
        "bundle_root": str(bundle_root()),
        "defaults_exists": resource_path("config", "defaults.json").exists(),
        "prompts_yaml_exists": resource_path("config", "prompts.yaml").exists(),
        "shell_html_exists": resource_path("zeronoise", "adapters", "http", "shell", "index.html").exists(),
        "agent_js_exists": resource_path("zeronoise", "adapters", "network", "assets", "agent.js").exists(),
        "mitmproxy_importable": False,
        "mitmproxy_rs_importable": False,
        "windivert_sys_exists": False,
        "windows_redirector_exists": False,
        "local_onnx_runtime_available": False,
    }
    try:
        import mitmproxy  # noqa: F401
        import mitmproxy.tools.dump  # noqa: F401

        checks["mitmproxy_importable"] = True
    except Exception as exc:
        checks["mitmproxy_error"] = f"{type(exc).__name__}: {exc}"

    try:
        import mitmproxy_rs  # noqa: F401
        import mitmproxy_windows

        checks["mitmproxy_rs_importable"] = True
        mw_dir = Path(mitmproxy_windows.__file__).resolve().parent
        b_dir = bundle_root() / "mitmproxy_windows"
        checks["windivert_sys_exists"] = (mw_dir / "WinDivert64.sys").exists() or (b_dir / "WinDivert64.sys").exists()
        checks["windows_redirector_exists"] = (mw_dir / "windows-redirector.exe").exists() or (
            b_dir / "windows-redirector.exe"
        ).exists()
    except Exception as exc:
        checks["mitmproxy_rs_error"] = f"{type(exc).__name__}: {exc}"

    try:
        import numpy  # noqa: F401
        import onnxruntime  # noqa: F401
        import tokenizers  # noqa: F401

        checks["local_onnx_runtime_available"] = True
    except Exception as exc:
        checks["local_onnx_error"] = f"{type(exc).__name__}: {exc}"

    ok = all(
        bool(checks[k])
        for k in (
            "defaults_exists",
            "prompts_yaml_exists",
            "shell_html_exists",
        )
    )
    checks["network_ready"] = all(
        bool(checks[k])
        for k in (
            "agent_js_exists",
            "mitmproxy_importable",
            "mitmproxy_rs_importable",
            "windivert_sys_exists",
            "windows_redirector_exists",
        )
    )
    checks["ok"] = ok
    return checks


def _focus_existing_instance(base_url: str, data_dir: Path, token: str, no_open_deck: bool) -> int:
    if no_open_deck:
        return 0
    existing = find_window_by_title_substring("ZeroNoise Deck", process_name="msedge.exe")
    if existing:
        focus_window(existing)
        return 0
    headers = {"X-ZeroNoise-Token": token}
    try:
        httpx.put(
            f"{base_url.rstrip('/')}/api/agent/config",
            headers=headers,
            json={"drawer_open": True},
            timeout=1.5,
            trust_env=False,
        )
        return 0
    except Exception:
        _open_deck_fallback(base_url, data_dir)
        return 0


def _run_launcher(args: argparse.Namespace, cfg_mgr: ConfigManager) -> int:
    import uvicorn
    from zeronoise.adapters.http.app import build_fastapi_app
    from zeronoise.adapters.windows.censor_overlay import LightCensorOverlayRenderer
    from zeronoise.adapters.windows.inproc_client import InProcessCoreClient
    from zeronoise.bootstrap import build_container

    set_app_user_model_id("ZeroNoise.Desktop.App")

    rt = cfg_mgr.get_runtime()
    net_cfg = cfg_mgr.get_network()
    base_url = f"http://{rt.host}:{rt.port}"
    token = _api_token(cfg_mgr)

    # Single-instance guard (named mutex + core health check)
    mutex_name = f"Local\\ZeroNoiseAppSingleton_{int(rt.port)}"
    acquired, mutex_handle = acquire_single_instance_mutex(mutex_name)
    if not acquired:
        return _focus_existing_instance(base_url, cfg_mgr.data_dir, token, bool(args.no_open_deck))

    if _core_health(base_url):
        release_single_instance_mutex(mutex_handle)
        return _focus_existing_instance(base_url, cfg_mgr.data_dir, token, bool(args.no_open_deck))

    # Recover any stale HKCU proxy left behind by an abrupt previous crash
    recovered = WindowsSystemProxyManager(cfg_mgr.data_dir, enabled=True).recover_stale_proxy_on_startup(
        net_cfg.listen_host,
        net_cfg.listen_port,
    )

    shutdown_event = threading.Event()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, lambda *_a: shutdown_event.set())
            except Exception:
                pass

    container = build_container(config_manager=cfg_mgr)
    container.shutdown_callbacks.append(shutdown_event.set)
    if recovered:
        container.log_hub.emit("WARN", "network", "Восстановлен системный прокси после прошлого аварийного завершения")

    app = build_fastapi_app(container)
    uvi_config = uvicorn.Config(
        app,
        host=rt.host,
        port=rt.port,
        log_level="warning",
        access_log=False,
        timeout_graceful_shutdown=1,
    )
    server = uvicorn.Server(uvi_config)
    server_thread = threading.Thread(target=server.run, name="ZeroNoiseCoreHTTP", daemon=True)
    server_thread.start()

    ready = False
    for _ in range(60):
        if not server_thread.is_alive():
            break
        if _core_health(base_url):
            ready = True
            break
        time.sleep(0.15)

    if not ready:
        server.should_exit = True
        server_thread.join(timeout=3.0)
        try:
            container.db.close()
        except Exception:
            pass
        release_single_instance_mutex(mutex_handle)
        return 1

    censor_runner: LightCensorOverlayRenderer | None = None
    sensors_runner: Any = None
    shell_runner: DesktopShellRunner | None = None
    inproc_clients: list[InProcessCoreClient] = []
    worker_threads: list[threading.Thread] = []

    try:
        if not args.no_censor:
            censor_client = InProcessCoreClient(
                container,
                worker_id="censor_light",
                role="overlay",
                topics=["scene", "policy", "window", "rules", "proposals", "config"],
            )
            inproc_clients.append(censor_client)
            censor_runner = LightCensorOverlayRenderer(
                env=cfg_mgr.env,
                core_client=censor_client,
                enable_sensors=not args.no_sensors,
            )
            t_c = threading.Thread(target=censor_runner.run, name="ZeroNoiseCensor", daemon=True)
            t_c.start()
            worker_threads.append(t_c)
        elif not args.no_sensors:
            from zeronoise.adapters.windows.system_workers import WindowsSensorWorker

            sensors_client = InProcessCoreClient(
                container,
                worker_id="windows_sensors",
                role="sensors",
                topics=["policy", "config"],
            )
            inproc_clients.append(sensors_client)
            sensors_runner = WindowsSensorWorker(env=cfg_mgr.env, client=sensors_client)
            t_s = threading.Thread(target=sensors_runner.run, name="ZeroNoiseSensors", daemon=True)
            t_s.start()
            worker_threads.append(t_s)

        if not args.no_shell:
            shell_client = InProcessCoreClient(
                container,
                worker_id="shell_heavy",
                role="shell",
                topics=["policy", "agent", "shell", "budget", "audit", "decisions", "config", "timer"],
            )
            inproc_clients.append(shell_client)
            shell_runner = DesktopShellRunner(
                env=cfg_mgr.env,
                core_client=shell_client,
                on_shutdown_requested=shutdown_event.set,
            )
            t_sh = threading.Thread(target=shell_runner.run, name="ZeroNoiseShell", daemon=True)
            t_sh.start()
            worker_threads.append(t_sh)

        if args.with_network:
            if net_cfg.mode == "local":
                launch_elevated_network_worker()
            else:
                container.network_controller.start(auto_install_ca=True)

        if not args.no_open_deck:
            if shell_runner is not None:
                for _ in range(20):
                    if any(w.worker_id == "shell_heavy" for w in container.data_hub.list_workers()):
                        break
                    time.sleep(0.15)
                shell_runner._toggle_drawer(True)
            else:
                _open_deck_fallback(base_url, cfg_mgr.data_dir)

        while not shutdown_event.is_set() and server_thread.is_alive():
            shutdown_event.wait(timeout=0.35)
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        shutdown_event.set()
        if shell_runner is not None:
            shell_runner.stop()
        if censor_runner is not None:
            censor_runner.stop()
        if sensors_runner is not None:
            sensors_runner.stop()
        try:
            container.network_controller.stop()
        except Exception:
            pass
        for t in worker_threads:
            t.join(timeout=2.0)
        for c in inproc_clients:
            try:
                c.close()
            except Exception:
                pass
        server.should_exit = True
        server_thread.join(timeout=1.5)
        if server_thread.is_alive():
            server.force_exit = True
            server_thread.join(timeout=1.5)
        try:
            container.db.close()
        except Exception:
            pass
        release_single_instance_mutex(mutex_handle)
        if is_frozen():
            os._exit(0)


def main(argv: list[str] | None = None) -> int:
    multiprocessing.freeze_support()

    parser = argparse.ArgumentParser(
        prog="ZeroNoise",
        description="ZeroNoise Windows 11 Native Suite",
    )
    parser.add_argument(
        "--role",
        choices=[
            "launcher",
            "core",
            "shell",
            "censor",
            "sensors",
            "inspect",
            "net",
            "net-status",
            "net-ca-install",
            "net-ca-remove",
        ],
        default="launcher",
    )
    parser.add_argument("--self-test", action="store_true", help="Проверить ресурсы и модули в бандле")
    parser.add_argument("--self-test-out", default="", help="Сохранить JSON self-test в указанный файл")
    parser.add_argument("--no-shell", action="store_true")
    parser.add_argument("--no-censor", action="store_true")
    parser.add_argument("--no-sensors", action="store_true")
    parser.add_argument("--with-network", action="store_true")
    parser.add_argument("--no-open-deck", action="store_true")
    parser.add_argument("--mode", choices=["", "local", "system_proxy"], default="")
    args = parser.parse_args(argv)

    if args.self_test:
        _attach_parent_console_for_cli()
        res = run_self_test()
        payload = json.dumps(res, ensure_ascii=False, indent=2)
        if args.self_test_out:
            out_p = Path(args.self_test_out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(payload, encoding="utf-8")
        print(payload)
        return 0 if res["ok"] else 1

    cfg_mgr = ConfigManager()
    _setup_frozen_stdio(args.role, cfg_mgr)

    if args.role == "launcher":
        return _run_launcher(args, cfg_mgr)

    if args.role == "core":
        import uvicorn
        from zeronoise.bootstrap import create_app

        rt = cfg_mgr.get_runtime()
        uvicorn.run(
            create_app(),
            host=rt.host,
            port=rt.port,
            log_level="info",
            access_log=True,
        )
        return 0

    if args.role == "shell":
        DesktopShellRunner().run()
        return 0

    if args.role == "censor":
        from zeronoise.adapters.windows.censor_overlay import LightCensorOverlayRenderer

        LightCensorOverlayRenderer().run()
        return 0

    if args.role == "sensors":
        from zeronoise.adapters.windows.system_workers import WindowsSensorWorker

        WindowsSensorWorker().run()
        return 0

    if args.role == "inspect":
        from zeronoise.adapters.windows.region_inspector import NativeRegionInspectorOverlay

        NativeRegionInspectorOverlay().run()
        return 0

    if args.role == "net":
        from zeronoise.adapters.network.proxy import run_inprocess_mitm

        return run_inprocess_mitm(mode_override=args.mode or None)

    if args.role in {"net-status", "net-ca-install", "net-ca-remove"}:
        from zeronoise import net_cli

        cmd_map = {
            "net-status": "status",
            "net-ca-install": "ca-install",
            "net-ca-remove": "ca-remove",
        }
        return net_cli.main([cmd_map[args.role]])

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
