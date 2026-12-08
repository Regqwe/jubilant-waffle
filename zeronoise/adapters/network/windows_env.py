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

_ext_cache_lock = threading.Lock()
_ext_cache_ts: float = 0.0
_ext_cache_items: list[dict[str, str]] = []

_proxy_hosts_lock = threading.Lock()
_proxy_hosts_ts: float = 0.0
_proxy_hosts_items: list[str] = []

_PAC_PROXY_RE = re.compile(
    r"\b(?:PROXY|HTTPS|SOCKS|SOCKS4|SOCKS5)\s+(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9._-]+)(?::\d{1,5})?",
    re.IGNORECASE,
)


def extract_proxy_hosts_from_pac_text(pac_text: str) -> list[str]:
    """Extracts external proxy hostnames/IPs referenced inside a PAC script string."""
    hosts: list[str] = []
    seen: set[str] = set()
    for match in _PAC_PROXY_RE.finditer(pac_text or ""):
        host = match.group(1).strip().strip("[]").lower()
        if not host or host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}:
            continue
        if host not in seen:
            seen.add(host)
            hosts.append(host)
    return hosts


def extract_proxy_hosts_from_pref_obj(pref: Any) -> list[str]:
    """Extracts external proxy server hosts/IPs from a Chromium/Yandex proxy preference dict."""
    if not isinstance(pref, dict):
        return []
    hosts: list[str] = []
    seen: set[str] = set()

    def _add(raw_host: str) -> None:
        h = (raw_host or "").strip().strip("[]").lower()
        if "://" in h:
            h = h.split("://", 1)[1]
        h = h.split("/", 1)[0]
        if ":" in h and h.count(":") == 1:
            h = h.split(":", 1)[0]
        if not h or h in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}:
            return
        if h not in seen:
            seen.add(h)
            hosts.append(h)

    pac_url = str(pref.get("pac_url") or "").strip()
    if pac_url.lower().startswith("data:"):
        import base64
        from urllib.parse import unquote

        comma_idx = pac_url.find(",")
        if comma_idx >= 0:
            meta = pac_url[:comma_idx].lower()
            payload = pac_url[comma_idx + 1 :]
            try:
                decoded = (
                    base64.b64decode(payload).decode("utf-8", errors="ignore")
                    if ";base64" in meta
                    else unquote(payload)
                )
            except Exception:
                decoded = ""
            for h in extract_proxy_hosts_from_pac_text(decoded):
                _add(h)
    elif pac_url.lower().startswith(("http://", "https://")):
        _add(pac_url)

    pac_script = pref.get("pac_script")
    if isinstance(pac_script, dict):
        for h in extract_proxy_hosts_from_pac_text(str(pac_script.get("data") or "")):
            _add(h)
        if pac_script.get("url"):
            _add(str(pac_script.get("url")))

    server = pref.get("server")
    if isinstance(server, str) and server.strip():
        for chunk in server.split(";"):
            val = chunk.split("=", 1)[-1].strip()
            _add(val)

    rules = pref.get("rules")
    if isinstance(rules, dict):
        for key in ("singleProxy", "proxyForHttp", "proxyForHttps", "proxyForFtp", "fallbackProxy"):
            item = rules.get(key)
            if isinstance(item, dict) and item.get("host"):
                _add(str(item.get("host")))

    return hosts


def discover_browser_proxy_hosts(*, force: bool = False) -> list[str]:
    """Discovers remote proxy hosts/IPs configured by browser extensions/PAC so transparent mode bypasses them."""
    global _proxy_hosts_ts, _proxy_hosts_items
    if sys.platform != "win32":
        return []
    now = time.monotonic()
    with _proxy_hosts_lock:
        if not force and _proxy_hosts_ts > 0.0 and (now - _proxy_hosts_ts) < 30.0:
            return list(_proxy_hosts_items)

    local_app = Path(os.environ.get("LOCALAPPDATA", ""))
    roots = (
        local_app / "Yandex" / "YandexBrowser" / "User Data",
        local_app / "Google" / "Chrome" / "User Data",
        local_app / "Microsoft" / "Edge" / "User Data",
        local_app / "BraveSoftware" / "Brave-Browser" / "User Data",
    )
    found: list[str] = []
    seen: set[str] = set()
    for root in roots:
        if not root.is_dir():
            continue
        for pref_name in ("Secure Preferences", "Preferences"):
            for pref_file in list(root.glob(f"*/{pref_name}"))[:3]:
                try:
                    raw = pref_file.read_text(encoding="utf-8", errors="ignore")
                    if '"proxy"' not in raw.lower():
                        continue
                    data = json.loads(raw)
                except Exception:
                    continue
                if not isinstance(data, dict):
                    continue
                for h in extract_proxy_hosts_from_pref_obj(data.get("proxy")):
                    if h not in seen:
                        seen.add(h)
                        found.append(h)
                settings = (data.get("extensions") or {}).get("settings") or {}
                if isinstance(settings, dict):
                    for meta in settings.values():
                        if not isinstance(meta, dict) or meta.get("state") == 0:
                            continue
                        prefs = meta.get("preferences")
                        if isinstance(prefs, dict):
                            for h in extract_proxy_hosts_from_pref_obj(prefs.get("proxy")):
                                if h not in seen:
                                    seen.add(h)
                                    found.append(h)
    with _proxy_hosts_lock:
        _proxy_hosts_ts = now
        _proxy_hosts_items = list(found)
    return found


def detect_browser_proxy_extensions(*, force: bool = False) -> list[dict[str, str]]:
    """Detects installed Chromium/Yandex/Edge proxy extensions (e.g. SmartProxy/Browsec) that can override system proxy."""
    global _ext_cache_ts, _ext_cache_items
    if sys.platform != "win32":
        return []
    now = time.monotonic()
    with _ext_cache_lock:
        if not force and _ext_cache_ts > 0.0 and (now - _ext_cache_ts) < 60.0:
            return [dict(x) for x in _ext_cache_items]

    local_app = Path(os.environ.get("LOCALAPPDATA", ""))
    roots = (
        ("YandexBrowser", local_app / "Yandex" / "YandexBrowser" / "User Data"),
        ("Chrome", local_app / "Google" / "Chrome" / "User Data"),
        ("Edge", local_app / "Microsoft" / "Edge" / "User Data"),
        ("Brave", local_app / "BraveSoftware" / "Brave-Browser" / "User Data"),
    )
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for browser_name, root in roots:
        if not root.is_dir():
            continue
        for pref_name in ("Secure Preferences", "Preferences"):
            for pref_file in list(root.glob(f"*/{pref_name}"))[:3]:
                try:
                    raw = pref_file.read_text(encoding="utf-8", errors="ignore")
                    if '"proxy"' not in raw.lower():
                        continue
                    data = json.loads(raw)
                except Exception:
                    continue
                settings = ((data.get("extensions") or {}).get("settings") or {}) if isinstance(data, dict) else {}
                if not isinstance(settings, dict):
                    continue
                for ext_id, meta in settings.items():
                    if not isinstance(meta, dict):
                        continue
                    # state == 0 means explicitly disabled; None/1 means enabled or managed
                    if meta.get("state") == 0:
                        continue
                    manifest = meta.get("manifest") if isinstance(meta.get("manifest"), dict) else {}
                    perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), list) else []
                    has_proxy_perm = any(str(p).strip().lower() == "proxy" for p in perms)
                    if not has_proxy_perm:
                        continue
                    ext_name = str(manifest.get("name") or ext_id).strip()[:64]
                    key = (browser_name, ext_name.lower())
                    if key not in seen:
                        seen.add(key)
                        found.append({"browser": browser_name, "name": ext_name})
    with _ext_cache_lock:
        _ext_cache_ts = now
        _ext_cache_items = [dict(x) for x in found]
    return found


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


class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwState", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


_PROC_NAME_CACHE: dict[int, tuple[str, float]] = {}
_PROC_NAME_LOCK = threading.Lock()


def _tcp_table_rows(af: int) -> list[tuple[int, int, int]]:
    """Returns [(local_port, remote_port, owning_pid)] for all TCP sockets of address family af (read-only)."""
    iphlp = ctypes.windll.iphlpapi
    iphlp.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        ctypes.c_int,
        wintypes.ULONG,
    ]
    iphlp.GetExtendedTcpTable.restype = wintypes.DWORD
    size = wintypes.DWORD(0)
    # TCP_TABLE_OWNER_PID_ALL = 5
    iphlp.GetExtendedTcpTable(None, ctypes.byref(size), False, af, 5, 0)
    if size.value <= 0:
        return []
    for _ in range(3):
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = wintypes.DWORD(len(buf))
        rc = iphlp.GetExtendedTcpTable(buf, ctypes.byref(size), False, af, 5, 0)
        if rc == 0:
            break
        if rc != 122:  # ERROR_INSUFFICIENT_BUFFER
            return []
    else:
        return []
    count = ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD))[0]
    row_t = _MIB_TCPROW_OWNER_PID if af == 2 else _MIB_TCP6ROW_OWNER_PID
    # Row array starts after dwNumEntries, aligned to 4 bytes
    arr = ctypes.cast(ctypes.addressof(buf) + 4, ctypes.POINTER(row_t))
    out: list[tuple[int, int, int]] = []
    for i in range(int(count)):
        row = arr[i]
        port = ((row.dwLocalPort & 0xFF) << 8) | ((row.dwLocalPort >> 8) & 0xFF)
        rport = ((row.dwRemotePort & 0xFF) << 8) | ((row.dwRemotePort >> 8) & 0xFF)
        out.append((port, rport, int(row.dwOwningPid)))
    return out


def find_local_tcp_client_pid(peer_host: str, peer_port: int, server_port: int = 0) -> int:
    """Maps a loopback proxy client endpoint (peer_host:peer_port -> :server_port) to the owning PID (read-only)."""
    if sys.platform != "win32" or not peer_port:
        return 0
    try:
        host = peer_host or ""
        af = 23 if ":" in host and not host.startswith("::ffff:") else 2
        fams = (af, 2) if af == 23 else (af,)
        for fam in fams:
            for local_port, remote_port, pid in _tcp_table_rows(fam):
                if local_port != int(peer_port) or pid <= 0:
                    continue
                if server_port and remote_port != int(server_port):
                    continue
                return pid
    except Exception:
        return 0
    return 0


def process_name_for_pid(pid: int) -> str:
    """Returns the lowercase image name for pid via PROCESS_QUERY_LIMITED_INFORMATION (cached 60s)."""
    if sys.platform != "win32" or pid <= 0:
        return ""
    now = time.monotonic()
    with _PROC_NAME_LOCK:
        hit = _PROC_NAME_CACHE.get(pid)
        if hit is not None and (now - hit[1]) < 60.0:
            return hit[0]
    name = ""
    try:
        k32 = ctypes.windll.kernel32
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = k32.OpenProcess(0x1000, False, wintypes.DWORD(pid))
        if handle:
            try:
                sz = wintypes.DWORD(1024)
                buf = ctypes.create_unicode_buffer(1024)
                if k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(sz)):
                    name = os.path.basename(buf.value).lower()
            finally:
                k32.CloseHandle(handle)
    except Exception:
        name = ""
    with _PROC_NAME_LOCK:
        if len(_PROC_NAME_CACHE) > 2048:
            _PROC_NAME_CACHE.clear()
        _PROC_NAME_CACHE[pid] = (name, now)
    return name


def is_mitmproxy_inprocess_available() -> bool:
    return (
        importlib.util.find_spec("mitmproxy") is not None
        and importlib.util.find_spec("mitmproxy_rs") is not None
    )


def is_local_redirector_available() -> bool:
    """Checks whether mitmproxy_rs WinDivert transparent local redirector is usable on this host."""
    if sys.platform != "win32" or not is_mitmproxy_inprocess_available():
        return False
    try:
        import mitmproxy_rs
        import mitmproxy_windows

        if mitmproxy_rs.local.LocalRedirector.unavailable_reason() is not None:
            return False
        exe = mitmproxy_windows.executable_path()
        return exe.exists() and (exe.parent / "WinDivert64.sys").exists()
    except Exception:
        return False


def launch_elevated_network_worker(*, mode: str = "local") -> dict[str, Any]:
    """Launches the Level 3 WinDivert network worker with Windows UAC elevation."""
    extra = ["--role", "net"]
    if mode in ("local", "system_proxy"):
        extra.extend(["--mode", mode])
    cmd = worker_command(*extra, prefer_console=True)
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
