"""Pure domain rules for Windows 11 sensors, critical notifications, and HKCU hygiene validation."""

from __future__ import annotations

from pathlib import PureWindowsPath

from zeronoise.core.domain.models import (
    RegistrySnapshot,
    RegistryTweakSpec,
    ToastNotification,
    TweakAuditItem,
)


# Browsers and IDEs must never be scanned via UIA (accessibility tree activation stalls their UI threads).
FORBIDDEN_UIA_PROCESSES = frozenset(
    {
        "chrome.exe",
        "msedge.exe",
        "brave.exe",
        "firefox.exe",
        "opera.exe",
        "vivaldi.exe",
        "browser.exe",
        "arc.exe",
        "code.exe",
        "devenv.exe",
        "pycharm64.exe",
        "idea64.exe",
        "cursor.exe",
    }
)

_CRITICAL_KEYWORDS = (
    "2fa",
    "verification code",
    "one-time",
    "otp",
    "код подтверждения",
    "входящий звонок",
    "incoming call",
    "security alert",
)

_FORBIDDEN_HIVEROOT_PREFIXES = (
    "hklm",
    "hkey_local_machine",
    "hkcr",
    "hkey_classes_root",
    "hku",
    "hkey_users",
    "hkcc",
    "hkey_current_config",
)


def is_uia_process_allowed(process_name: str, allowed_processes: list[str]) -> bool:
    """Allows UIA reading strictly for whitelisted non-browser/non-IDE executables."""
    base = PureWindowsPath((process_name or "").strip()).name.lower()
    if not base or base in FORBIDDEN_UIA_PROCESSES:
        return False
    allowed = {PureWindowsPath(p.strip()).name.lower() for p in allowed_processes if p and p.strip()}
    return base in allowed


def is_critical_notification(toast: ToastNotification, critical_apps: list[str]) -> bool:
    """Protects calls, alarms, 2FA, and OS security alerts from accidental dismissal."""
    app_hay = f"{toast.app_id} {toast.app_name}".lower()
    for crit in critical_apps:
        token = (crit or "").strip().lower()
        if token and token in app_hay:
            return True

    text_hay = f"{toast.title} {toast.body}".lower()
    return any(kw in text_hay for kw in _CRITICAL_KEYWORDS)


def validate_hkcu_subkey(subkey: str) -> str:
    """Validates and normalizes an HKCU-only relative registry subkey path."""
    raw = (subkey or "").replace("/", "\\").strip().lstrip("\\")
    if not raw or "\x00" in raw or ".." in raw.split("\\"):
        raise ValueError(f"Invalid HKCU subkey: {subkey!r}")
    low = raw.lower()
    first = low.split("\\", 1)[0]
    if first.rstrip(":") in _FORBIDDEN_HIVEROOT_PREFIXES:
        raise ValueError(f"Non-HKCU registry root is forbidden: {subkey!r}")
    if first.rstrip(":") in {"hkcu", "hkey_current_user"}:
        parts = raw.split("\\", 1)
        if len(parts) < 2 or not parts[1].strip():
            raise ValueError(f"Empty HKCU subkey: {subkey!r}")
        raw = parts[1].strip().lstrip("\\")
    return raw


def compute_hygiene_audit(
    specs: list[RegistryTweakSpec],
    current_map: dict[str, RegistrySnapshot],
    backup_map: dict[str, RegistrySnapshot],
) -> list[TweakAuditItem]:
    """Compares declared HKCU tweaks against live values and saved backups."""
    items: list[TweakAuditItem] = []
    for spec in specs:
        current = current_map.get(spec.id, RegistrySnapshot(existed=False))
        is_applied = bool(current.existed and current.value == spec.desired_value)
        has_backup = spec.id in backup_map
        items.append(
            TweakAuditItem(
                spec=spec,
                current=current,
                is_applied=is_applied,
                has_backup=has_backup,
            )
        )
    return items


def compute_bgra_dhash64(width: int, height: int, bgra_bytes: bytes) -> int:
    """Computes a 64-bit horizontal difference hash (dHash) directly from raw top-down BGRA bytes."""
    w = int(width)
    h = int(height)
    if w < 9 or h < 8:
        return 0
    expected = w * h * 4
    if len(bgra_bytes) < expected:
        return 0

    grid_w, grid_h = 9, 8
    luma_rows: list[list[int]] = []
    for gy in range(grid_h):
        sy = min(h - 1, (gy * h) // grid_h)
        row_offset = sy * w * 4
        row_lumas: list[int] = []
        for gx in range(grid_w):
            sx = min(w - 1, (gx * w) // grid_w)
            idx = row_offset + sx * 4
            b = bgra_bytes[idx]
            g = bgra_bytes[idx + 1]
            r = bgra_bytes[idx + 2]
            # Rec.601 integer luminance approximation
            y_val = (29 * b + 150 * g + 77 * r) >> 8
            row_lumas.append(y_val)
        luma_rows.append(row_lumas)

    bits = 0
    for gy in range(grid_h):
        row_lumas = luma_rows[gy]
        for gx in range(8):
            if row_lumas[gx] > row_lumas[gx + 1]:
                bits |= 1 << (gy * 8 + gx)
    return bits


def hamming_distance64(a: int, b: int) -> int:
    """Returns Hamming distance between two 64-bit perceptual hashes."""
    return (int(a) ^ int(b)).bit_count()
