"""Windows DPAPI (crypt32.dll) secret storage and provider-isolated SecretManager."""

from __future__ import annotations

from abc import ABC, abstractmethod
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import secrets
import sys
import threading


CRYPTPROTECT_UI_FORBIDDEN = 0x1


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


if sys.platform == "win32":
    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(DATA_BLOB),
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB),
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    _kernel32.LocalFree.restype = wintypes.HLOCAL
else:  # pragma: no cover
    _crypt32 = None
    _kernel32 = None


def _make_blob(raw: bytes) -> tuple[DATA_BLOB, ctypes.Array[ctypes.c_byte] | None]:
    if not raw:
        return DATA_BLOB(0, None), None
    buf = (ctypes.c_byte * len(raw)).from_buffer_copy(raw)
    return DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte))), buf


def protect_bytes(data: bytes) -> bytes:
    if sys.platform != "win32" or _crypt32 is None or _kernel32 is None:
        raise RuntimeError("Windows DPAPI is only available on win32")
    in_blob, _buf_ref = _make_blob(data)
    out_blob = DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "ZeroNoiseSecret",
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise OSError(err, f"CryptProtectData failed with WinError {err}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(out_blob.pbData)


def unprotect_bytes(blob: bytes) -> bytes:
    if sys.platform != "win32" or _crypt32 is None or _kernel32 is None:
        raise RuntimeError("Windows DPAPI is only available on win32")
    in_blob, _buf_ref = _make_blob(blob)
    out_blob = DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise OSError(err, f"CryptUnprotectData failed with WinError {err}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(out_blob.pbData)


class BaseSecretBackend(ABC):
    """Base contract for secret storage backends."""

    backend_name: str = "base"

    @abstractmethod
    def read(self, name: str) -> str | None:
        """Reads a stored secret by logical name, or None if absent."""

    @abstractmethod
    def write(self, name: str, value: str) -> None:
        """Persists a secret value atomically."""

    @abstractmethod
    def delete(self, name: str) -> None:
        """Deletes a stored secret if it exists."""


class WindowsDpapiBackend(BaseSecretBackend):
    backend_name = "windows_dpapi"

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def _path_for(self, name: str) -> Path:
        return self.data_dir / f"{name}.dpapi"

    def read(self, name: str) -> str | None:
        path = self._path_for(name)
        if not path.exists():
            return None
        return unprotect_bytes(path.read_bytes()).decode("utf-8")

    def write(self, name: str, value: str) -> None:
        path = self._path_for(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        encrypted = protect_bytes(value.encode("utf-8"))
        tmp_path = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        tmp_path.write_bytes(encrypted)
        os.replace(tmp_path, path)

    def delete(self, name: str) -> None:
        self._path_for(name).unlink(missing_ok=True)


def sanitize_secret(secret: str) -> str:
    """Trims whitespace and stray wrapping quotes from pasted API keys or tokens."""
    cleaned = (secret or "").strip()
    while len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in {"'", '"', "`"}:
        cleaned = cleaned[1:-1].strip()
    return cleaned.strip("'\"`").strip()


def mask_secret(secret: str) -> str:
    cleaned = sanitize_secret(secret)
    if not cleaned:
        return ""
    if len(cleaned) <= 8:
        return "***"
    return "***" + cleaned[-4:]


class SecretManager:
    """Thread-safe secret manager isolating API keys per engine provider."""

    def __init__(
        self,
        backend: BaseSecretBackend,
        *,
        env_engine_keys: dict[str, str] | None = None,
        env_api_token: str = "",
    ) -> None:
        self._backend = backend
        self._env_keys = {k: sanitize_secret(v) for k, v in (env_engine_keys or {}).items()}
        self._env_api_token = sanitize_secret(env_api_token)
        self._lock = threading.RLock()

    @property
    def backend_name(self) -> str:
        return self._backend.backend_name

    @staticmethod
    def _engine_secret_name(provider_id: str) -> str:
        safe = "".join(ch if ch.isalnum() or ch in {"_", "-"} else "_" for ch in provider_id.lower())
        return f"engine_key_{safe}"

    def get_engine_key(self, provider_id: str) -> str:
        name = self._engine_secret_name(provider_id)
        with self._lock:
            stored = self._backend.read(name)
            if stored:
                return sanitize_secret(stored)
            return self._env_keys.get(provider_id, "")

    def set_engine_key(self, provider_id: str, key: str) -> None:
        name = self._engine_secret_name(provider_id)
        cleaned = sanitize_secret(key)
        with self._lock:
            if not cleaned:
                self._backend.delete(name)
            else:
                self._backend.write(name, cleaned)

    def has_engine_key(self, provider_id: str) -> bool:
        try:
            return bool(self.get_engine_key(provider_id))
        except Exception:
            return False

    def masked_engine_key(self, provider_id: str) -> str:
        try:
            return mask_secret(self.get_engine_key(provider_id))
        except Exception:
            return ""

    def get_or_create_api_token(self) -> str:
        if self._env_api_token:
            return self._env_api_token
        with self._lock:
            existing = self._backend.read("api_token")
            if existing:
                return existing.strip()
            token = secrets.token_urlsafe(32)
            self._backend.write("api_token", token)
            return token
