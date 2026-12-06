"""Windows Root CA management, Admin privilege check, and mitmdump local-mode command builder."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import threading
import time
from typing import TYPE_CHECKING, Any

from zeronoise.runtime_paths import app_executable_dir, subprocess_creation_flags, worker_command

if TYPE_CHECKING:
    from zeronoise.config import NetworkConfig


_VPN_ADAPTER_RE = re.compile(
    r"(tun|wintun|sing-tun|wireguard|amnezia|tap|vpn|warp|tailscale|cisco|anyconnect|outline|v2ray|clash|hiddify)",
    re.IGNORECASE,
)
_PROXY_BYPASS_DEFAULTS = (
    "localhost;127.*;[::1];10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;"
    "172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
)
_INTERNET_SETTINGS_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_INTERNET_OPTION_SETTINGS_CHANGED = 39
_INTERNET_OPTION_REFRESH = 37

_vpn_cache_lock = threading.Lock()
_vpn_cache_ts: float = 0.0
_vpn_cache_items: list[dict[str, str]] = []
_vpn_refreshing: bool = False


def parse_existing_upstream_proxy(
    proxy_enable: int | bool,
    proxy_server: str,
    *,
    own_host: str = "127.0.0.1",
    own_port: int = 8080,
) -> str:
    """Extracts an upstream HTTP/HTTPS proxy URL if Windows already routes via another proxy (e.g. v2ray/Clash)."""
    if not proxy_enable:
        return ""
    raw = (proxy_server or "").strip()
    if not raw:
        return ""
    candidate = ""
    scheme = "http"
    if "=" in raw:
        parts: dict[str, str] = {}
        for chunk in raw.split(";"):
            chunk = chunk.strip()
            if "=" in chunk:
                k, v = chunk.split("=", 1)
                parts[k.strip().lower()] = v.strip()
        if "http" in parts:
            candidate = parts["http"]
            scheme = "http"
        elif "https" in parts:
            candidate = parts["https"]
            scheme = "https"
    else:
        candidate = raw

    if not candidate:
        return ""
    if "://" in candidate:
        sc, rest = candidate.split("://", 1)
        if sc.lower() in {"http", "https"}:
            scheme = sc.lower()
        candidate = rest
    candidate = candidate.split("/", 1)[0].strip()
    if not candidate:
        return ""
    own_norm = f"{own_host.strip().lower()}:{int(own_port)}"
    if candidate.lower() == own_norm or candidate.lower() in {f"localhost:{int(own_port)}", f"[::1]:{int(own_port)}"}:
        return ""
    return f"{scheme}://{candidate}"


def _hidden_run_kwargs() -> dict[str, Any]:
    """Ensures Windows subprocesses never flash a terminal window from a console=False GUI .exe."""
    flags = subprocess_creation_flags(hidden=True)
    if sys.platform != "win32":
        return {"creationflags": flags} if flags else {}
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    return {"creationflags": flags, "startupinfo": si}


def _refresh_vpn_adapters_sync() -> list[dict[str, str]]:
    global _vpn_cache_ts, _vpn_cache_items
    cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object Name,InterfaceDescription | ConvertTo-Json -Compress",
    ]
    found: list[dict[str, str]] = []
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            **_hidden_run_kwargs(),
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parsed = json.loads(proc.stdout.strip())
            rows = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
            for r in rows:
                if not isinstance(r, dict):
                    continue
                name = str(r.get("Name") or "").strip()
                desc = str(r.get("InterfaceDescription") or "").strip()
                if _VPN_ADAPTER_RE.search(f"{name} {desc}"):
                    found.append({"name": name, "description": desc})
    except Exception:
        found = []
    now = time.monotonic()
    with _vpn_cache_lock:
        _vpn_cache_ts = now
        _vpn_cache_items = [dict(x) for x in found]
    return found


def detect_active_vpn_adapters(*, force: bool = False, allow_blocking: bool = True) -> list[dict[str, str]]:
    """Detects active Windows VPN/TUN adapters (30s cache, hidden PowerShell, non-blocking option for UI)."""
    global _vpn_refreshing
    if sys.platform != "win32":
        return []
    now = time.monotonic()
    with _vpn_cache_lock:
        fresh = _vpn_cache_ts > 0.0 and (now - _vpn_cache_ts) < 30.0
        cached = [dict(x) for x in _vpn_cache_items]
        if not force and fresh:
            return cached
        if not allow_blocking:
            if not _vpn_refreshing:
                _vpn_refreshing = True

                def _bg() -> None:
                    global _vpn_refreshing
                    try:
                        _refresh_vpn_adapters_sync()
                    finally:
                        with _vpn_cache_lock:
                            _vpn_refreshing = False

                threading.Thread(target=_bg, name="ZeroNoiseVpnProbe", daemon=True).start()
            return cached
    return _refresh_vpn_adapters_sync()


class WindowsCaManager:
    """Checks and manages trust for mitmproxy-ca-cert.cer in Windows CurrentUser\\Root."""

    def __init__(self, confdir: Path | None = None) -> None:
        self.confdir = Path(confdir) if confdir is not None else Path.home() / ".mitmproxy"
        self._trust_cache_ts: float = 0.0
        self._trust_cache_val: bool = False

    @property
    def cer_path(self) -> Path:
        return self.confdir / "mitmproxy-ca-cert.cer"

    @property
    def pem_path(self) -> Path:
        return self.confdir / "mitmproxy-ca-cert.pem"

    def _is_trusted_windows_store(self) -> bool:
        """Checks Windows ROOT store natively in-process via CryptoAPI (zero subprocesses)."""
        if sys.platform != "win32":
            return False
        now = time.monotonic()
        if self._trust_cache_ts > 0.0 and (now - self._trust_cache_ts) < 10.0:
            return self._trust_cache_val
        trusted = False
        try:
            enum_certs = getattr(ssl, "enum_certificates", None)
            if callable(enum_certs):
                for der, encoding, _trust in enum_certs("ROOT"):
                    if encoding == "x509_asn" and b"mitmproxy" in bytes(der).lower():
                        trusted = True
                        break
        except Exception:
            trusted = False
        self._trust_cache_ts = now
        self._trust_cache_val = trusted
        return trusted

    def _firefox_enterprise_roots_enabled(self) -> bool | None:
        if sys.platform != "win32":
            return None
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies\Mozilla\Firefox\Certificates",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "ImportEnterpriseRoots")
                return bool(val)
        except OSError:
            return False

    def status(self) -> dict[str, Any]:
        """Read-only CA status check; never mutates system stores or certificates."""
        return {
            "platform": sys.platform,
            "confdir": str(self.confdir),
            "cer_path": str(self.cer_path),
            "cer_exists": self.cer_path.exists(),
            "pem_exists": self.pem_path.exists(),
            "windows_current_user_root_trusted": self._is_trusted_windows_store(),
            "firefox_import_enterprise_roots": self._firefox_enterprise_roots_enabled(),
        }

    def ensure_ca_files(self) -> dict[str, Any]:
        """Generates mitmproxy CA files in confdir if missing without starting a proxy."""
        if self.cer_path.exists():
            return {"generated": False, "cer_path": str(self.cer_path), "exists": True}
        self.confdir.mkdir(parents=True, exist_ok=True)
        try:
            from mitmproxy.certs import CertStore

            CertStore.from_store(self.confdir, "mitmproxy", 2048)
            return {"generated": True, "cer_path": str(self.cer_path), "exists": self.cer_path.exists()}
        except Exception as exc:
            return {"generated": False, "error": f"{type(exc).__name__}: {exc}", "exists": self.cer_path.exists()}

    def install(self) -> dict[str, Any]:
        """Explicit opt-in installation into CurrentUser\\Root via certutil."""
        if sys.platform != "win32":
            return {"installed": False, "error": "CA store installation is Windows-only"}
        if not self.cer_path.exists():
            self.ensure_ca_files()
        if not self.cer_path.exists():
            return {
                "installed": False,
                "error": f"CA file not found: {self.cer_path}. Failed to generate mitmproxy CA.",
            }
        proc = subprocess.run(
            ["certutil", "-user", "-addstore", "Root", str(self.cer_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            **_hidden_run_kwargs(),
        )
        self._trust_cache_ts = 0.0
        return {
            "installed": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
            "firefox_note": (
                "Для Firefox включите ImportEnterpriseRoots=1 (about:config: "
                "security.enterprise_roots.enabled = true) или политику Firefox."
            ),
        }

    def remove(self) -> dict[str, Any]:
        """Explicit opt-in removal of mitmproxy CA from CurrentUser\\Root."""
        if sys.platform != "win32":
            return {"removed": False, "error": "CA store removal is Windows-only"}
        proc = subprocess.run(
            ["certutil", "-user", "-delstore", "Root", "mitmproxy"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            **_hidden_run_kwargs(),
        )
        self._trust_cache_ts = 0.0
        return {
            "removed": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        }


class WindowsSystemProxyManager:
    """Manages HKCU Internet Settings proxy with atomic backup/restore for parallel VPN compatibility."""

    def __init__(self, data_dir: Path, *, enabled: bool = True) -> None:
        self.data_dir = Path(data_dir)
        self.backup_path = self.data_dir / "system_proxy_backup.json"
        self.enabled = bool(enabled)

    @staticmethod
    def _refresh_wininet() -> None:
        if sys.platform != "win32":
            return
        try:
            wininet = ctypes.windll.wininet
            wininet.InternetSetOptionW(None, _INTERNET_OPTION_SETTINGS_CHANGED, None, 0)
            wininet.InternetSetOptionW(None, _INTERNET_OPTION_REFRESH, None, 0)
        except Exception:
            pass

    def inspect(self) -> dict[str, Any]:
        if sys.platform != "win32":
            return {"proxy_enable": 0, "proxy_server": "", "proxy_override": "", "auto_config_url": ""}
        import winreg

        vals: dict[str, Any] = {
            "proxy_enable": 0,
            "proxy_server": None,
            "proxy_override": None,
            "auto_config_url": None,
        }
        key_map = (
            ("ProxyEnable", "proxy_enable", 0),
            ("ProxyServer", "proxy_server", None),
            ("ProxyOverride", "proxy_override", None),
            ("AutoConfigURL", "auto_config_url", None),
        )
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS_SUBKEY, 0, winreg.KEY_READ) as key:
                for reg_name, out_name, default_val in key_map:
                    try:
                        v, _ = winreg.QueryValueEx(key, reg_name)
                        vals[out_name] = v
                    except FileNotFoundError:
                        vals[out_name] = default_val
        except OSError:
            pass
        return vals

    def _write_values(self, mapping: dict[str, Any]) -> None:
        if sys.platform != "win32":
            return
        import winreg

        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            _INTERNET_SETTINGS_SUBKEY,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            for reg_name, val, reg_type in (
                ("ProxyEnable", mapping.get("proxy_enable", 0), winreg.REG_DWORD),
                ("ProxyServer", mapping.get("proxy_server"), winreg.REG_SZ),
                ("ProxyOverride", mapping.get("proxy_override"), winreg.REG_SZ),
                ("AutoConfigURL", mapping.get("auto_config_url"), winreg.REG_SZ),
            ):
                if val is None:
                    try:
                        winreg.DeleteValue(key, reg_name)
                    except FileNotFoundError:
                        pass
                else:
                    cast_val = int(val) if reg_type == winreg.REG_DWORD else str(val)
                    winreg.SetValueEx(key, reg_name, 0, reg_type, cast_val)
        self._refresh_wininet()

    def _save_backup(self, state: dict[str, Any]) -> None:
        self.backup_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.backup_path.with_name(f"{self.backup_path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.backup_path)

    def enable(self, host: str, port: int) -> dict[str, Any]:
        target = f"{host}:{int(port)}"
        if not self.enabled or sys.platform != "win32":
            return {"enabled": False, "proxy_server": target, "upstream_proxy": ""}
        current = self.inspect()
        cur_server = str(current.get("proxy_server") or "").strip()
        if cur_server.lower() != target.lower() and not self.backup_path.exists():
            self._save_backup(current)

        upstream = parse_existing_upstream_proxy(
            int(current.get("proxy_enable") or 0),
            cur_server,
            own_host=host,
            own_port=port,
        )
        existing_override = str(current.get("proxy_override") or "").strip()
        if existing_override:
            chunks = [c.strip() for c in existing_override.split(";") if c.strip()]
            seen = {c.lower() for c in chunks}
            for item in _PROXY_BYPASS_DEFAULTS.split(";"):
                if item.lower() not in seen:
                    seen.add(item.lower())
                    chunks.append(item)
            merged_override = ";".join(chunks)
        else:
            merged_override = _PROXY_BYPASS_DEFAULTS

        self._write_values(
            {
                "proxy_enable": 1,
                "proxy_server": target,
                "proxy_override": merged_override,
                "auto_config_url": current.get("auto_config_url"),
            }
        )
        return {"enabled": True, "proxy_server": target, "upstream_proxy": upstream}

    def restore(self, *, own_host: str = "127.0.0.1", own_port: int = 8080) -> dict[str, Any]:
        if not self.enabled or sys.platform != "win32":
            return {"restored": False}
        if self.backup_path.exists():
            try:
                saved = json.loads(self.backup_path.read_text(encoding="utf-8"))
                if isinstance(saved, dict):
                    self._write_values(saved)
            except Exception:
                self._write_values({"proxy_enable": 0, "proxy_server": None, "proxy_override": None, "auto_config_url": None})
            try:
                self.backup_path.unlink(missing_ok=True)
            except Exception:
                pass
            return {"restored": True, "from_backup": True}

        current = self.inspect()
        cur_server = str(current.get("proxy_server") or "").strip().lower()
        if cur_server == f"{own_host.strip().lower()}:{int(own_port)}":
            self._write_values(
                {
                    "proxy_enable": 0,
                    "proxy_server": None,
                    "proxy_override": current.get("proxy_override"),
                    "auto_config_url": current.get("auto_config_url"),
                }
            )
            return {"restored": True, "from_backup": False}
        self._refresh_wininet()
        return {"restored": False}

    def recover_stale_proxy_on_startup(self, host: str, port: int) -> bool:
        if not self.enabled or sys.platform != "win32":
            return False
        current = self.inspect()
        cur_server = str(current.get("proxy_server") or "").strip().lower()
        is_stale = self.backup_path.exists() or (
            bool(current.get("proxy_enable")) and cur_server == f"{host.strip().lower()}:{int(port)}"
        )
        if is_stale:
            res = self.restore(own_host=host, own_port=port)
            return bool(res.get("restored"))
        return False


def is_windows_admin() -> bool:
    """Checks whether the current process has Administrator privileges on Windows."""
    if sys.platform != "win32":
        return False
    try:
        shell32 = ctypes.windll.shell32
        shell32.IsUserAnAdmin.restype = wintypes.BOOL
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_mitmproxy_inprocess_available() -> bool:
    return (
        importlib.util.find_spec("mitmproxy") is not None
        and importlib.util.find_spec("mitmproxy_rs") is not None
    )


def launch_elevated_network_worker() -> dict[str, Any]:
    """Launches the Level 3 WinDivert network worker with Windows UAC elevation."""
    cmd = worker_command("--role", "net", prefer_console=True)
    if sys.platform != "win32":
        return {"launched": False, "error": "Windows-only", "command": cmd}
    exe = cmd[0]
    params = subprocess.list2cmdline(cmd[1:]) if len(cmd) > 1 else ""
    shell32 = ctypes.windll.shell32
    shell32.ShellExecuteW.argtypes = [
        wintypes.HWND,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_int,
    ]
    shell32.ShellExecuteW.restype = wintypes.HINSTANCE
    rc = int(shell32.ShellExecuteW(None, "runas", exe, params, str(app_executable_dir()), 1) or 0)
    return {"launched": rc > 32, "shell_execute_rc": rc, "command": cmd}


def find_mitmdump_executable() -> str | None:
    """Locates mitmdump in the active Python environment first, then on PATH."""
    py_dir = Path(sys.executable).resolve().parent
    candidates = [
        py_dir / "mitmdump.exe",
        py_dir / "mitmdump",
        py_dir / "Scripts" / "mitmdump.exe",
    ]
    for cand in candidates:
        if cand.exists() and cand.is_file():
            return str(cand)
    return shutil.which("mitmdump")


def build_mitmdump_command(
    config: NetworkConfig,
    *,
    mitmdump_exe: str,
    entry_script: Path,
    confdir: Path | None = None,
    upstream_proxy: str = "",
) -> list[str]:
    """Builds the argv list to launch mitmdump in Level 3 local WinDivert or system_proxy mode."""
    cmd = [
        mitmdump_exe,
        "--mode",
        config.build_proxy_mode_spec(upstream_proxy=upstream_proxy),
        "--listen-host",
        config.listen_host,
        "--listen-port",
        str(config.listen_port),
        "--ignore-hosts",
        config.build_mitmproxy_ignore_hosts_regex(),
        "--set",
        f"http3={'true' if config.http3_enabled else 'false'}",
        "--set",
        "connection_strategy=lazy",
        "--set",
        "stream_large_bodies=12m",
        "-s",
        str(entry_script),
    ]
    if confdir is not None:
        cmd.extend(["--set", f"confdir={confdir}"])
    return cmd
