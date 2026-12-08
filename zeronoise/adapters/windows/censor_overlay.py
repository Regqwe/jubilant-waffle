"""Exact-fit frosted-glass & per-message Win32 overlay renderer with <1ms hide on scroll/switch/close."""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path
import re
import threading
import time
from typing import Any

from zeronoise.adapters.windows.system_workers import DwmWindowCapturer, UiaComReader
from zeronoise.adapters.windows.win32_common import (
    CHILDID_SELF,
    CoreWorkerClient,
    EVENT_OBJECT_DESTROY,
    EVENT_OBJECT_HIDE,
    EVENT_OBJECT_LOCATIONCHANGE,
    EVENT_OBJECT_NAMECHANGE,
    EVENT_OBJECT_REORDER,
    EVENT_OBJECT_SHOW,
    EVENT_OBJECT_VALUECHANGE,
    EVENT_SYSTEM_FOREGROUND,
    EVENT_SYSTEM_MINIMIZESTART,
    EVENT_SYSTEM_MOVESIZEEND,
    EVENT_SYSTEM_MOVESIZESTART,
    EVENT_SYSTEM_SCROLLINGEND,
    EVENT_SYSTEM_SCROLLINGSTART,
    HTTRANSPARENT,
    HWND_TOPMOST,
    MSG,
    OBJID_CARET,
    OBJID_CURSOR,
    OBJID_WINDOW,
    SW_HIDE,
    SW_SHOWNOACTIVATE,
    SWP_NOACTIVATE,
    SWP_NOMOVE,
    SWP_NOSIZE,
    SWP_SHOWWINDOW,
    USER32,
    WM_APP,
    WM_DESTROY,
    WM_LBUTTONUP,
    WM_MOUSEHWHEEL,
    WM_MOUSEWHEEL,
    WM_NCHITTEST,
    WM_QUIT,
    WNDPROC,
    WS_EX_LAYERED,
    WS_EX_NOACTIVATE,
    WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST,
    WS_EX_TRANSPARENT,
    WS_POPUP,
    WinEventWatcher,
    enable_per_monitor_dpi_v2,
    encode_bgra_to_png,
    get_foreground_hwnd,
    get_foreground_window_info,
    get_window_rect,
    is_transient_owned_popup,
    is_window_alive,
    is_window_visible_and_not_minimized,
    load_image_file_bgra,
    make_frosted_glass_mask_bgra,
    move_window_noactivate,
    parse_hex_rgb,
    register_window_class,
    render_photo_mask_bgra,
    set_exclude_from_capture,
    update_layered_window_bgra,
)
from zeronoise.config import EnvOverrides
from zeronoise.core.domain.models import normalize_domain
from zeronoise.core.domain.scoring import (
    domain_matches,
    is_app_allowed,
    keyword_matches,
    match_window_policy,
    url_pattern_matches,
)
from zeronoise.core.domain.windows import (
    FORBIDDEN_UIA_PROCESSES,
    compute_bgra_dhash64,
    hamming_distance64,
    is_uia_process_allowed,
)

WM_APP_SYNC = WM_APP + 1
_WM_TIMER = 0x0113

_SHORTS_CARD_RE = re.compile(r"(?:короткое\s+видео|\bshorts?\b|\breels?\b|/shorts/|/reels/)", re.IGNORECASE)


def match_browser_url_rule(
    url: str,
    *,
    blocked_url_patterns: list[str] | tuple[str, ...] = (),
    blocked_domains: list[str] | tuple[str, ...] = (),
    hard_block_domains: list[str] | tuple[str, ...] = (),
    allowed_domains: list[str] | tuple[str, ...] = (),
    allowed_url_patterns: list[str] | tuple[str, ...] = (),
) -> str:
    """Checks a browser omnibox URL: allowed_url_patterns -> allowed_domains -> hard_block -> blocked_domains -> blocked_url_patterns."""
    raw = (url or "").strip()
    if not raw:
        return ""
    low = raw.lower()
    if low.startswith(("about:", "chrome:", "edge:", "browser:", "yandex:", "file:", "javascript:")):
        return ""
    for pat in allowed_url_patterns:
        if url_pattern_matches(raw, pat):
            return ""
    host = normalize_domain(raw)
    if host in {"localhost", "127.0.0.1", "::1"}:
        return ""
    if host:
        for a in allowed_domains:
            if domain_matches(host, a):
                return ""
        for h in hard_block_domains:
            if domain_matches(host, h):
                return h.strip()
        for b in blocked_domains:
            if domain_matches(host, b):
                return b.strip()
    for pat in blocked_url_patterns:
        cleaned = (pat or "").strip().lower()
        if cleaned and cleaned in low:
            return pat.strip()
    return ""

_BROWSER_STATIC_REGION_PROCS = frozenset(
    {
        "browser.exe",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
        "arc.exe",
        "waterfox.exe",
        "librewolf.exe",
    }
)
_UI_CHROME_EXACT = frozenset(
    {
        "seen",
        "type",
        "edit",
        "search",
        "search messages",
        "cancel search",
        "chat menu",
        "info",
        "scroll to top",
        "jump to bottom",
        "translate",
        "translate to english",
        "translate to russian",
        "attach file",
        "voice message",
        "video message",
        "record voice",
        "more",
        "reactions",
        "comments",
        "leave a comment",
        "discuss",
        "name",
        "sender",
        "reply",
        "forward",
        "copy",
        "delete",
        "pin",
        "mute",
        "unmute",
        "send",
        "cancel",
        "ok",
        "close",
        "back",
        "menu",
        "emoji",
        "attach",
        "sticker",
        "gif",
        "unread",
        "all chats",
        "archived",
        "archived chats",
        "saved messages",
        "messages",
        "contacts",
        "calls",
        "settings",
        "поиск",
        "поиск сообщений",
        "отменить поиск",
        "меню чата",
        "информация",
        "перевести",
        "прокрутить вверх",
        "вниз",
        "комментарии",
        "обсудить",
        "прокомментировать",
        "назад",
        "меню",
        "отправить",
        "отмена",
        "изменить",
        "все чаты",
        "непрочитанные",
        "настройки",
        "звонки",
        "контакты",
        "избранное",
    }
)
_UNREAD_SUFFIX_RE = re.compile(r"\s*\(\d+\s*(?:unread\s+chats?|непрочитан\w*)?\)\s*$", re.IGNORECASE)
_UIA_PREFIX_RE = re.compile(r"^(?:(?:Messages|Chats|Folder|Seen)\s+)+", re.IGNORECASE)
_UIA_NOISE_PATTERNS = (
    re.compile(r"\b(?:Sent|Received),?\s+at\s+\d{1,2}:\d{2}(?:\s*[AP]M)?\b", re.IGNORECASE),
    re.compile(r"\bSeen\s+Sender(?:\s+Media\s+type(?:\s+\w+)?)?\b", re.IGNORECASE),
    re.compile(r"\bType\s+Name\b", re.IGNORECASE),
    re.compile(r"\b(?:Photo|Video),\s*(?:Not\s+downloaded,\s*)?(?:-?\d+\.(?:mp4|mov|jpg|png),\s*)?(?:\d{1,2}:\d{2},\s*)?\d+\s*[×x]\s*\d+(?:,\s*[\d.]+\s*[KMG]B)?\b", re.IGNORECASE),
    re.compile(r"\b(?:Muted|Pinned),\s*", re.IGNORECASE),
)


def _clean_uia_message_text(text: str) -> str:
    """Strips Telegram/Qt UIA accessibility boilerplate while preserving the real message/chat text."""
    s = (text or "").strip()
    if not s:
        return ""
    s = _UIA_PREFIX_RE.sub("", s)
    for rx in _UIA_NOISE_PATTERNS:
        s = rx.sub(" ", s)
    s = re.sub(r"[ \t]{2,}", " ", s)
    s = re.sub(r"\n{3,}", "\n\n", s)
    return s.strip(" ,|-\n\t")


def _is_ui_chrome_noise(text: str) -> bool:
    """Returns True for tiny generic desktop app chrome labels (Search, Edit, Seen, Type, Chat menu, etc.)."""
    clean = _UNREAD_SUFFIX_RE.sub("", (text or "").strip()).strip().lower()
    if len(clean) < 4:
        return True
    if clean in _UI_CHROME_EXACT:
        return True
    # Reject pure reaction/counter badges like "👍 12" or "1.2K" (keep short tech names like "C++", "C#")
    if not re.search(r"[a-zа-яё]{2,}|[a-z][+#]{1,2}", clean, re.IGNORECASE):
        return True
    return False


def _bbox_iou(
    a: dict[str, Any] | tuple[int, int, int, int],
    b: dict[str, Any] | tuple[int, int, int, int],
) -> float:
    """Computes intersection-over-union in [0.0, 1.0] for two (x, y, w, h) boxes or mask dicts."""
    if isinstance(a, dict):
        ax, ay, aw, ah = int(a.get("x", 0)), int(a.get("y", 0)), int(a.get("w", 0)), int(a.get("h", 0))
    else:
        ax, ay, aw, ah = int(a[0]), int(a[1]), int(a[2]), int(a[3])
    if isinstance(b, dict):
        bx, by, bw, bh = int(b.get("x", 0)), int(b.get("y", 0)), int(b.get("w", 0)), int(b.get("h", 0))
    else:
        bx, by, bw, bh = int(b[0]), int(b[1]), int(b[2]), int(b[3])
    if aw <= 0 or ah <= 0 or bw <= 0 or bh <= 0:
        return 0.0
    ix0 = max(ax, bx)
    iy0 = max(ay, by)
    ix1 = min(ax + aw, bx + bw)
    iy1 = min(ay + ah, by + bh)
    if ix1 <= ix0 or iy1 <= iy0:
        return 0.0
    inter = (ix1 - ix0) * (iy1 - iy0)
    union = (aw * ah) + (bw * bh) - inter
    if union <= 0:
        return 0.0
    return float(inter) / float(union)


def _point_in_mask(px: int, py: int, obj: dict[str, Any]) -> bool:
    """Returns True when screen point (px, py) lies inside mask dict obj."""
    x = int(obj.get("x", 0))
    y = int(obj.get("y", 0))
    w = int(obj.get("w", 0))
    h = int(obj.get("h", 0))
    return x <= px < (x + w) and y <= py < (y + h)


class LightCensorOverlayRenderer:
    """Renders tight frosted-glass cards matching exact text/region bounds with immediate hide on disappearance."""

    CLASS_NAME = "ZeroNoiseLightCensorClass"

    def __init__(
        self,
        *,
        env: EnvOverrides | None = None,
        core_client: Any = None,
        enable_sensors: bool = False,
    ) -> None:
        self.env = env
        self._provided_client = core_client
        self._enable_sensors = bool(enable_sensors)
        self._lock = threading.RLock()
        self._objects: dict[str, dict[str, Any]] = {}
        self._region_rules: list[dict[str, Any]] = []
        self._message_masks: dict[str, dict[str, Any]] = {}
        self._msg_verdict_cache: dict[tuple[str, str], tuple[str, str, float]] = {}
        self._hwnds: dict[str, int] = {}
        self._own_hwnds: set[int] = set()
        self._hwnd_paint_sig: dict[int, tuple[Any, ...]] = {}
        self._hwnd_pos: dict[int, tuple[int, int, bool]] = {}
        self._hwnd_rect: dict[int, tuple[int, int, int, int, int]] = {}
        self._mask_miss_counts: dict[str, int] = {}
        self._mask_last_seen: dict[str, float] = {}
        self._url_empty_streak: int = 0
        self._url_last_confirmed_ts: float = 0.0
        self._url_block_ctx: tuple[int, str] = (0, "")
        self._last_browser_ctx: tuple[int, str, tuple[int, int, int, int]] = (0, "", (0, 0, 0, 0))
        self._last_msg_ctx: tuple[int, str, tuple[int, int, int, int], int] = (0, "", (0, 0, 0, 0), -1)
        self._censorship_mode: str = "strict_hide"
        self._filter_mode: str = "focus"
        self._mask_opacity: float = 0.42
        self._mask_darkness: float = 0.75
        self._mask_image_enabled: bool = False
        self._mask_image_rev: int = 0
        self._photo_cache: tuple[str, int, int, int, int, bytes] | None = None
        self._paint_cache: dict[tuple[Any, ...], bytes] = {}
        self._blocked_keywords: list[str] = []
        self._blocked_apps: list[str] = []
        self._blocked_title_regexes: list[str] = []
        self._blocked_channels: list[str] = []
        self._blocked_url_patterns: list[str] = []
        self._blocked_domains: list[str] = []
        self._hard_block_domains: list[str] = []
        self._allowed_domains: list[str] = []
        self._allowed_url_patterns: list[str] = []
        self._allowed_apps: list[str] = []
        self._blocked_categories: list[str] = []
        self._custom_prompt: str = ""
        self._semantic_vectors_count: int = 0
        self._last_browser_scan_ts: float = 0.0
        self._last_browser_scan_hwnd: int = 0
        self._last_browser_scan_epoch: int = -1
        self._last_browser_scan_title: str = ""
        self._last_scroll_ts: float = 0.0
        self._uia_allowed_processes: list[str] = [
            "Telegram.exe",
            "Discord.exe",
            "WhatsApp.exe",
            "slack.exe",
            "ms-teams.exe",
            "steam.exe",
            "steamwebhelper.exe",
        ]
        self._active_hwnd: int = 0
        self._scroll_epoch: int = 0
        self._ui_thread_id: int = 0
        self._stop = threading.Event()
        self._scan_wake = threading.Event()
        self._wnd_proc_ref: WNDPROC | None = None
        self._dirty = threading.Event()
        self._client: Any = None
        self._ai_inflight: bool = False
        self._vision_inflight: bool = False
        self._last_had_targets: bool = False

        # Unified active-window / dHash sensor state (enabled in unified launcher mode)
        self._last_sensor_hwnd: int = 0
        self._last_sensor_scan_ts: float = 0.0
        self._last_sensor_classified: tuple[int, str, float] = (0, "", 0.0)
        self._last_dhash_by_hwnd: dict[int, int] = {}

    def _mark_dirty(self) -> None:
        self._dirty.set()
        tid = self._ui_thread_id
        if tid and USER32 is not None:
            try:
                USER32.PostThreadMessageW(wintypes.DWORD(tid), WM_APP_SYNC, 0, 0)
            except Exception:
                pass

    def _clear_message_masks_now(
        self,
        *,
        bump_epoch: bool = False,
        drop_objects_hwnd: int = 0,
        keep_url_block: bool = False,
    ) -> None:
        changed = False
        with self._lock:
            if bump_epoch:
                self._scroll_epoch += 1
            if self._message_masks:
                if keep_url_block and "browser_url_block" in self._message_masks:
                    url_obj = self._message_masks["browser_url_block"]
                    removed = [k for k in self._message_masks.keys() if k != "browser_url_block"]
                    for k in removed:
                        self._mask_miss_counts.pop(k, None)
                        self._mask_last_seen.pop(k, None)
                    if removed:
                        self._message_masks = {"browser_url_block": url_obj}
                        changed = True
                else:
                    self._message_masks = {}
                    self._mask_miss_counts.clear()
                    self._mask_last_seen.clear()
                    self._url_empty_streak = 0
                    self._url_block_ctx = (0, "")
                    changed = True
            elif not keep_url_block:
                self._mask_miss_counts.clear()
                self._mask_last_seen.clear()
                self._url_empty_streak = 0
                self._url_block_ctx = (0, "")
            if drop_objects_hwnd > 0:
                stale_ids = [
                    oid for oid, o in self._objects.items() if int(o.get("target_hwnd") or 0) == drop_objects_hwnd
                ]
                for oid in stale_ids:
                    self._objects.pop(oid, None)
                    changed = True
        if changed:
            self._mark_dirty()

    def stop(self) -> None:
        self._stop.set()
        self._scan_wake.set()
        tid = self._ui_thread_id
        if tid and USER32 is not None:
            try:
                USER32.PostThreadMessageW(wintypes.DWORD(tid), WM_QUIT, 0, 0)
            except Exception:
                pass

    def _effective_alpha(self, obj: dict[str, Any]) -> int:
        if obj.get("explicit_opacity") is not None:
            base_op = float(obj["explicit_opacity"])
        else:
            base_op = float(self._mask_opacity)
        base_op = max(0.0, min(1.0, base_op))
        if base_op <= 0.001:
            return 0
        if self._censorship_mode == "soft_blur":
            scaled = max(0.0, min(0.85, base_op * 0.65))
        elif self._censorship_mode == "focus_full":
            scaled = max(0.0, min(1.0, base_op * 1.20))
        else:
            scaled = base_op
        return int(round(scaled * 255.0))

    def _get_mask_photo(self) -> tuple[int, int, bytes, str] | None:
        if self._client is None:
            return None
        path = Path(self._client.cfg_mgr.data_dir) / "mask_frame.png"
        try:
            st = path.stat()
        except OSError:
            self._photo_cache = None
            return None
        key_prefix = (str(path), int(st.st_mtime_ns), int(st.st_size))
        if (
            self._photo_cache is not None
            and self._photo_cache[0] == key_prefix[0]
            and self._photo_cache[1] == key_prefix[1]
            and self._photo_cache[2] == key_prefix[2]
        ):
            _, _, _, pw, ph, pbgra = self._photo_cache
            return pw, ph, pbgra, f"{key_prefix[1]}_{key_prefix[2]}"
        loaded = load_image_file_bgra(path)
        if loaded is None:
            self._photo_cache = None
            return None
        pw, ph, pbgra = loaded
        self._photo_cache = (key_prefix[0], key_prefix[1], key_prefix[2], pw, ph, pbgra)
        return pw, ph, pbgra, f"{key_prefix[1]}_{key_prefix[2]}"

    def _create_mask_hwnd(self, obj: dict[str, Any]) -> int:
        assert USER32 is not None
        ex_style = WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
        if obj.get("click_through", True):
            ex_style |= WS_EX_TRANSPARENT
        x, y, w, h = int(obj["x"]), int(obj["y"]), max(16, int(obj["w"])), max(12, int(obj["h"]))
        hwnd = int(
            USER32.CreateWindowExW(
                ex_style,
                self.CLASS_NAME,
                str(obj.get("title", "ZeroNoise")),
                WS_POPUP,
                x,
                y,
                w,
                h,
                None,
                None,
                None,
                None,
            )
            or 0
        )
        if hwnd:
            self._own_hwnds.add(hwnd)
            set_exclude_from_capture(hwnd)
        return hwnd

    def _destroy_mask_hwnd(self, hwnd: int) -> None:
        self._own_hwnds.discard(hwnd)
        self._hwnd_paint_sig.pop(hwnd, None)
        self._hwnd_pos.pop(hwnd, None)
        self._hwnd_rect.pop(hwnd, None)
        if USER32 is not None and hwnd:
            USER32.DestroyWindow(wintypes.HWND(hwnd))

    def _paint_or_move_mask(self, hwnd: int, obj: dict[str, Any]) -> None:
        x, y, w, h = int(obj["x"]), int(obj["y"]), max(16, int(obj["w"])), max(12, int(obj["h"]))
        alpha = self._effective_alpha(obj)
        darkness = float(self._mask_darkness)
        use_photo = bool(self._mask_image_enabled)
        fill_rgb = parse_hex_rgb(str(obj.get("color", "#0f172a")), (14, 26, 48))
        accent_rgb = parse_hex_rgb(str(obj.get("accent", "#38bdf8")), (56, 189, 248))
        lbl = str(obj.get("badge_label") or "")

        photo = self._get_mask_photo() if use_photo else None
        photo_sig = photo[3] if photo is not None else ""
        paint_sig = (w, h, alpha, round(darkness, 2), lbl, fill_rgb, accent_rgb, bool(photo is not None), photo_sig)
        prev_sig = self._hwnd_paint_sig.get(hwnd)
        prev_pos = self._hwnd_pos.get(hwnd)
        already_visible = bool(prev_pos is not None and prev_pos[2])
        target_hwnd = int(obj.get("target_hwnd", 0))

        # Fast path 1: identical rect, style, and already visible -> 0 Win32/GDI work
        if prev_sig == paint_sig and prev_pos == (x, y, True):
            return

        # Fast path 2: same size & appearance, only moved (x, y) or re-shown -> 0 DIB allocation
        if prev_sig == paint_sig:
            move_window_noactivate(hwnd, x, y, show=not already_visible)
            self._hwnd_pos[hwnd] = (x, y, True)
            self._hwnd_rect[hwnd] = (target_hwnd, x, y, w, h)
            return

        bgra = self._paint_cache.get(paint_sig)
        if bgra is None:
            if len(self._paint_cache) >= 96:
                self._paint_cache.clear()
            if photo is not None:
                pw, ph, pbgra, _ = photo
                bgra = render_photo_mask_bgra(
                    w,
                    h,
                    pw,
                    ph,
                    pbgra,
                    alpha=alpha,
                    darkness=darkness,
                    border_rgb=accent_rgb,
                    label=lbl,
                )
            else:
                bgra = make_frosted_glass_mask_bgra(
                    w,
                    h,
                    fill_rgb=fill_rgb,
                    alpha=alpha,
                    border_rgb=accent_rgb,
                    label=lbl,
                    darkness=darkness,
                )
            self._paint_cache[paint_sig] = bgra

        update_layered_window_bgra(hwnd, x, y, w, h, bgra)
        assert USER32 is not None
        if not already_visible:
            USER32.ShowWindow(wintypes.HWND(hwnd), SW_SHOWNOACTIVATE)
        self._hwnd_paint_sig[hwnd] = paint_sig
        self._hwnd_pos[hwnd] = (x, y, True)
        self._hwnd_rect[hwnd] = (target_hwnd, x, y, w, h)

    def _reconcile_stationary_masks(
        self,
        existing_masks: dict[str, dict[str, Any]],
        fresh_masks: dict[str, dict[str, Any]],
        *,
        target_hwnd: int,
        prefix: str,
        stationary: bool,
        allowed_boxes: list[tuple[int, int, int, int]],
        occluded_points: list[tuple[int, int]],
        incomplete_scan: bool,
        now: float,
        max_misses_complete: int = 2,
        max_misses_incomplete: int = 4,
    ) -> dict[str, dict[str, Any]]:
        """Stabilizes card/message mask IDs & coordinates across jitter and preserves stationary occluded/missed masks."""
        existing_pool: dict[str, dict[str, Any]] = {
            oid: obj
            for oid, obj in existing_masks.items()
            if oid.startswith(prefix) and int(obj.get("target_hwnd") or 0) == int(target_hwnd)
        }
        reconciled: dict[str, dict[str, Any]] = {}
        matched_existing: set[str] = set()
        remaining_fresh: list[tuple[str, dict[str, Any]]] = []

        def _damp_jitter(ex_obj: dict[str, Any], fr_obj: dict[str, Any]) -> dict[str, Any]:
            out = dict(fr_obj)
            ex, ey, ew, eh = int(ex_obj["x"]), int(ex_obj["y"]), int(ex_obj["w"]), int(ex_obj["h"])
            fx, fy, fw, fh = int(fr_obj["x"]), int(fr_obj["y"]), int(fr_obj["w"]), int(fr_obj["h"])
            if abs(fx - ex) <= 4 and abs(fy - ey) <= 4 and abs(fw - ew) <= 4 and abs(fh - eh) <= 4:
                out["x"], out["y"], out["w"], out["h"] = ex, ey, ew, eh
            return out

        for f_oid, f_obj in fresh_masks.items():
            if f_oid in existing_pool and f_oid not in matched_existing:
                matched_existing.add(f_oid)
                stabilized = _damp_jitter(existing_pool[f_oid], f_obj)
                stabilized["id"] = f_oid
                reconciled[f_oid] = stabilized
                self._mask_miss_counts[f_oid] = 0
                self._mask_last_seen[f_oid] = now
            else:
                remaining_fresh.append((f_oid, f_obj))

        for f_oid, f_obj in remaining_fresh:
            best_oid = ""
            best_iou = 0.72
            for ex_oid, ex_obj in existing_pool.items():
                if ex_oid in matched_existing:
                    continue
                iou = _bbox_iou(ex_obj, f_obj)
                if iou >= best_iou:
                    best_iou = iou
                    best_oid = ex_oid
            if best_oid:
                matched_existing.add(best_oid)
                stabilized = _damp_jitter(existing_pool[best_oid], f_obj)
                stabilized["id"] = best_oid
                reconciled[best_oid] = stabilized
                self._mask_miss_counts[best_oid] = 0
                self._mask_last_seen[best_oid] = now
            else:
                out = dict(f_obj)
                out["id"] = f_oid
                reconciled[f_oid] = out
                self._mask_miss_counts[f_oid] = 0
                self._mask_last_seen[f_oid] = now

        for ex_oid, ex_obj in existing_pool.items():
            if ex_oid in matched_existing:
                continue
            if not stationary:
                self._mask_miss_counts.pop(ex_oid, None)
                self._mask_last_seen.pop(ex_oid, None)
                continue
            if any(_bbox_iou(ex_obj, abox) >= 0.72 for abox in allowed_boxes):
                self._mask_miss_counts.pop(ex_oid, None)
                self._mask_last_seen.pop(ex_oid, None)
                continue
            if any(_point_in_mask(int(px), int(py), ex_obj) for px, py in occluded_points):
                reconciled[ex_oid] = ex_obj
                self._mask_miss_counts[ex_oid] = 0
                self._mask_last_seen[ex_oid] = now
                continue
            misses = self._mask_miss_counts.get(ex_oid, 0) + 1
            limit = max_misses_incomplete if incomplete_scan else max_misses_complete
            last_seen = self._mask_last_seen.get(ex_oid, now)
            if misses < limit and (now - last_seen) < 1.8:
                reconciled[ex_oid] = ex_obj
                self._mask_miss_counts[ex_oid] = misses
            else:
                self._mask_miss_counts.pop(ex_oid, None)
                self._mask_last_seen.pop(ex_oid, None)

        return reconciled

    @staticmethod
    def _clip_box_to_frame(
        x: int,
        y: int,
        w: int,
        h: int,
        frame: Any,
    ) -> tuple[int, int, int, int] | None:
        if frame is None:
            return x, y, w, h
        fx0, fy0 = int(frame.x), int(frame.y)
        fx1, fy1 = fx0 + int(frame.w), fy0 + int(frame.h)
        ix0 = max(fx0, int(x))
        iy0 = max(fy0, int(y))
        ix1 = min(fx1, int(x) + int(w))
        iy1 = min(fy1, int(y) + int(h))
        rw, rh = ix1 - ix0, iy1 - iy0
        if rw < 16 or rh < 12:
            return None
        return ix0, iy0, rw, rh

    @staticmethod
    def _match_foreground_rule(
        fg_proc_low: str,
        fg_title_low: str,
        rule: dict[str, Any],
    ) -> bool:
        rule_proc = str(rule.get("process") or "").lower()
        if not rule_proc or (rule_proc != "*" and rule_proc != fg_proc_low):
            return False
        title_sub = str(rule.get("title_contains") or "").lower()
        if title_sub and title_sub not in fg_title_low:
            return False
        return True

    def _resolve_static_region_masks(
        self,
        region_rules: list[dict[str, Any]],
        filter_mode: str,
        base_opacity: float,
        allowed_apps: list[str] | tuple[str, ...] = (),
    ) -> dict[str, dict[str, Any]]:
        if not region_rules or filter_mode == "paused":
            return {}
        fg_info = get_foreground_window_info()
        if fg_info is None or fg_info.bbox is None or fg_info.bbox.w <= 30 or fg_info.bbox.h <= 30:
            return {}
        if not is_window_visible_and_not_minimized(fg_info.hwnd):
            return {}
        if is_app_allowed(fg_info.process_name, allowed_apps):
            return {}
        proc_low = (fg_info.process_name or "").lower()
        title_low = (fg_info.title or "").lower()
        out: dict[str, dict[str, Any]] = {}
        for entry in region_rules:
            rule = entry.get("rule") if isinstance(entry.get("rule"), dict) else None
            if not rule:
                continue
            if str(rule.get("scope") or "region") == "messages":
                continue
            if not self._match_foreground_rule(proc_low, title_low, rule):
                continue
            # Never stick a giant title-less static pixel rectangle over every tab of a web browser
            rule_rw = float(rule["rw"])
            rule_rh = float(rule["rh"])
            if proc_low in _BROWSER_STATIC_REGION_PROCS and not str(rule.get("title_contains") or "").strip():
                if (rule_rw * rule_rh) >= 0.35:
                    continue
            oid = f"reg_{entry.get('id', '')}"
            op = rule.get("opacity")
            rx = fg_info.bbox.x + int(float(rule["rx"]) * fg_info.bbox.w)
            ry = fg_info.bbox.y + int(float(rule["ry"]) * fg_info.bbox.h)
            rw = max(16, int(float(rule["rw"]) * fg_info.bbox.w))
            rh = max(12, int(float(rule["rh"]) * fg_info.bbox.h))
            clipped = self._clip_box_to_frame(rx, ry, rw, rh, fg_info.bbox)
            if clipped is None:
                continue
            cx, cy, cw, ch = clipped
            reg_obj: dict[str, Any] = {
                "id": oid,
                "target_hwnd": fg_info.hwnd,
                "x": cx,
                "y": cy,
                "w": cw,
                "h": ch,
                "title": str(rule.get("label") or entry.get("reason") or "Скрыто ZeroNoise"),
                "badge_label": str(rule.get("label") or "Скрыто ZeroNoise")[:44],
                "color": "#0e1a30",
                "accent": "#38bdf8",
                "click_through": True,
            }
            if op is not None:
                reg_obj["explicit_opacity"] = float(op)
            out[oid] = reg_obj
        return out

    def _resolve_window_policy_masks(
        self,
        *,
        blocked_apps: list[str],
        blocked_title_regexes: list[str],
        blocked_channels: list[str],
        allowed_apps: list[str] | tuple[str, ...] = (),
        filter_mode: str,
        censorship_mode: str,
    ) -> dict[str, dict[str, Any]]:
        """Covers any foreground desktop/browser window matching blocked_app, blocked_title_regex, or blocked_channel."""
        if filter_mode == "paused" or censorship_mode == "off":
            return {}
        if not blocked_apps and not blocked_title_regexes and not blocked_channels:
            return {}
        fg_info = get_foreground_window_info()
        if fg_info is None or fg_info.bbox is None or fg_info.bbox.w <= 40 or fg_info.bbox.h <= 40:
            return {}
        if fg_info.hwnd in self._own_hwnds or not is_window_visible_and_not_minimized(fg_info.hwnd):
            return {}
        matched = match_window_policy(
            process_name=fg_info.process_name,
            title=fg_info.title,
            blocked_apps=blocked_apps,
            blocked_title_regexes=blocked_title_regexes,
            blocked_channels=blocked_channels,
            allowed_apps=allowed_apps,
        )
        if matched is None:
            return {}
        kind, matched_val = matched
        proc_low = (fg_info.process_name or "").lower()
        bx, by, bw, bh = int(fg_info.bbox.x), int(fg_info.bbox.y), int(fg_info.bbox.w), int(fg_info.bbox.h)
        if kind == "blocked_channel" and proc_low == "telegram.exe" and bw >= 680:
            left_bar = int(bw * 0.34)
            mx, my, mw, mh = bx + left_bar, by + 32, max(160, bw - left_bar - 4), max(80, bh - 36)
        else:
            mx, my, mw, mh = bx + 2, by + 32, max(120, bw - 4), max(80, bh - 36)
        oid = f"winpol_{fg_info.hwnd}"
        return {
            oid: {
                "id": oid,
                "target_hwnd": fg_info.hwnd,
                "x": mx,
                "y": my,
                "w": mw,
                "h": mh,
                "title": f"Скрыто ZeroNoise ({matched_val})",
                "badge_label": f"Скрыто ({matched_val})"[:44],
                "color": "#0e1a30",
                "accent": "#fb7185" if kind == "blocked_app" else "#38bdf8",
                "click_through": True,
            }
        }

    def _tick_sensors_for_window(self, fg: Any, client: Any, *, has_message_targets: bool) -> None:
        now = time.monotonic()
        if (now - self._last_sensor_scan_ts) * 1000.0 < 250.0:
            return
        win_cfg = client.cfg_mgr.get_windows()
        debounce_ms = max(win_cfg.uia_scan_interval_ms, win_cfg.event_debounce_ms)
        if (now - self._last_sensor_scan_ts) * 1000.0 < debounce_ms:
            return
        self._last_sensor_scan_ts = now

        if is_uia_process_allowed(fg.process_name, win_cfg.uia_allowed_processes):
            # When per-message targets are active on this app, let exact message cards handle it
            # instead of spawning a coarse full-pane overlay over the whole window.
            if has_message_targets:
                return
            summary = UiaComReader.read_window_summary(
                hwnd=fg.hwnd,
                process_name=fg.process_name,
                allowed_processes=win_cfg.uia_allowed_processes,
            )
            text = (summary or {}).get("uia_name") or fg.title
            if text:
                prev_hwnd, prev_txt, prev_ts = self._last_sensor_classified
                if prev_hwnd == fg.hwnd and prev_txt == text and (now - prev_ts) < 3.0:
                    return
                self._last_sensor_classified = (fg.hwnd, text, now)
                obs_item = {
                    "id": f"win_{fg.hwnd}",
                    "source": "uia",
                    "app_or_domain": fg.process_name,
                    "title": text[:280],
                    "hwnd": fg.hwnd,
                    "bbox": fg.bbox.__dict__ if fg.bbox else None,
                }
                try:
                    client.classify_fast([obs_item])
                except Exception:
                    pass
            return

        # Trap 2 guard: non-UIA windows use dHash-deduped DWM capture only when vision fallback is enabled
        if not win_cfg.vision_fallback_enabled:
            return
        with self._lock:
            if self._vision_inflight:
                return
            self._vision_inflight = True

        def _vision_worker() -> None:
            try:
                captured = DwmWindowCapturer.capture_hwnd_bgra(fg.hwnd)
                if captured is None:
                    return
                cw, ch, raw_bgra = captured
                dhash = compute_bgra_dhash64(cw, ch, raw_bgra)
                prev_hash = self._last_dhash_by_hwnd.get(fg.hwnd)
                if prev_hash is not None and hamming_distance64(prev_hash, dhash) <= win_cfg.dhash_hamming_threshold:
                    return
                self._last_dhash_by_hwnd[fg.hwnd] = dhash
                png_bytes = encode_bgra_to_png(cw, ch, raw_bgra)
                b64 = base64.b64encode(png_bytes).decode("ascii")
                client.post(
                    "/api/classify",
                    {
                        "items": [
                            {
                                "id": f"vis_{fg.hwnd}_{int(time.time())}",
                                "source": "vision",
                                "app_or_domain": fg.process_name,
                                "title": fg.title[:240],
                                "hwnd": fg.hwnd,
                                "bbox": fg.bbox.__dict__ if fg.bbox else None,
                                "image_b64": b64,
                            }
                        ]
                    },
                )
            except Exception:
                pass
            finally:
                with self._lock:
                    self._vision_inflight = False

        threading.Thread(target=_vision_worker, name="ZeroNoiseVisionSensor", daemon=True).start()

    def _scan_browser_viewport_once(
        self,
        *,
        fg: Any,
        proc_low: str,
        title_low: str,
        scan_epoch: int,
        combined_policy_terms: list[str],
        blocked_url_patterns: list[str],
        blocked_domains: list[str],
        hard_block_domains: list[str],
        allowed_domains: list[str],
        allowed_url_patterns: list[str],
        has_global_abstract: bool,
        client: Any,
    ) -> bool:
        """Filters browser URLs (/shorts/, blocked domains) & visible web cards natively over any VPN/proxy."""
        if "zeronoise deck" in title_low or "заблокировано zeronoise" in title_low:
            self._clear_message_masks_now()
            return False

        has_shorts_rule = any("short" in p.lower() or "reel" in p.lower() for p in blocked_url_patterns)
        has_any_filter = bool(
            combined_policy_terms
            or blocked_url_patterns
            or blocked_domains
            or hard_block_domains
            or has_global_abstract
        )
        if not has_any_filter:
            self._clear_message_masks_now()
            return False

        now = time.monotonic()
        cur_title = str(fg.title or "")
        cur_bbox = (int(fg.bbox.x), int(fg.bbox.y), int(fg.bbox.w), int(fg.bbox.h))
        with self._lock:
            prev_masks = dict(self._message_masks)
            recheck_needed = (
                self._url_empty_streak > 0
                or any(k.startswith("bcard_") and self._mask_miss_counts.get(k, 0) > 0 for k in prev_masks)
            )
        throttle_s = 0.12 if recheck_needed else 0.28

        # Gentle idle throttle on unchanged browser HWND, epoch & tab title to keep CPU near zero
        if (
            self._last_browser_scan_hwnd == fg.hwnd
            and self._last_browser_scan_epoch == scan_epoch
            and self._last_browser_scan_title == cur_title
            and (now - self._last_browser_scan_ts) < throttle_s
        ):
            return True

        # Content viewport excludes top ~112px chrome so tab strip, Back button, and address bar stay clickable
        chrome_top = min(116, max(72, int(fg.bbox.h * 0.11)))
        vp_x = int(fg.bbox.x) + 6
        vp_y = int(fg.bbox.y) + chrome_top
        vp_w = max(80, int(fg.bbox.w) - 12)
        vp_h = max(80, int(fg.bbox.h) - chrome_top - 6)
        content_rect = (vp_x, vp_y, vp_w, vp_h)

        # Phase A: Always run address-bar URL check BEFORE wheel settle pause so scroll never drops URL shield
        tab_url = UiaComReader.read_browser_address_url(fg.hwnd, fg.bbox)
        matched_url_rule = match_browser_url_rule(
            tab_url,
            blocked_url_patterns=blocked_url_patterns,
            blocked_domains=blocked_domains,
            hard_block_domains=hard_block_domains,
            allowed_domains=allowed_domains,
            allowed_url_patterns=allowed_url_patterns,
        )
        if matched_url_rule:
            with self._lock:
                if self._scroll_epoch != scan_epoch:
                    return True
                self._url_empty_streak = 0
                self._url_last_confirmed_ts = now
                self._url_block_ctx = (fg.hwnd, cur_title)
                self._last_browser_scan_ts = now
                self._last_browser_scan_hwnd = fg.hwnd
                self._last_browser_scan_epoch = scan_epoch
                self._last_browser_scan_title = cur_title
                self._last_browser_ctx = (fg.hwnd, cur_title, cur_bbox)

                ux, uy, uw, uh = vp_x, vp_y, vp_w, vp_h
                prev_url_obj = self._message_masks.get("browser_url_block")
                if prev_url_obj is not None and int(prev_url_obj.get("target_hwnd") or 0) == fg.hwnd:
                    px, py = int(prev_url_obj["x"]), int(prev_url_obj["y"])
                    pw, ph = int(prev_url_obj["w"]), int(prev_url_obj["h"])
                    if abs(ux - px) <= 4 and abs(uy - py) <= 4 and abs(uw - pw) <= 4 and abs(uh - ph) <= 4:
                        ux, uy, uw, uh = px, py, pw, ph

                url_masks = {
                    "browser_url_block": {
                        "id": "browser_url_block",
                        "target_hwnd": fg.hwnd,
                        "x": ux,
                        "y": uy,
                        "w": uw,
                        "h": uh,
                        "title": "Скрыто ZeroNoise",
                        "badge_label": f"Скрыто ({matched_url_rule})"[:44],
                        "color": "#0e1a30",
                        "accent": "#38bdf8",
                        "click_through": True,
                    }
                }
                if url_masks != self._message_masks:
                    for k in list(self._message_masks.keys()):
                        if k != "browser_url_block":
                            self._mask_miss_counts.pop(k, None)
                            self._mask_last_seen.pop(k, None)
                    self._message_masks = url_masks
                    self._mark_dirty()
            return True

        # Hysteresis on transient empty URL read for an active URL shield on unchanged (hwnd, title)
        if not (tab_url or "").strip():
            with self._lock:
                if "browser_url_block" in self._message_masks:
                    if (
                        self._url_block_ctx == (fg.hwnd, cur_title)
                        and self._url_empty_streak < 3
                        and (now - self._url_last_confirmed_ts) < 1.5
                    ):
                        self._url_empty_streak += 1
                        self._last_browser_scan_ts = now
                        self._last_browser_scan_hwnd = fg.hwnd
                        self._last_browser_scan_epoch = scan_epoch
                        self._last_browser_scan_title = cur_title
                        return True
        else:
            self._url_empty_streak = 0
            self._url_block_ctx = (0, "")

        # Drop any active full-viewport URL mask once allowed URL, title change, or empty streak expires
        dropped_url_mask = False
        with self._lock:
            self._url_empty_streak = 0
            self._url_block_ctx = (0, "")
            if "browser_url_block" in self._message_masks:
                self._message_masks.pop("browser_url_block", None)
                dropped_url_mask = True
        if dropped_url_mask:
            self._mark_dirty()

        # Skip card probing on internal browser pages or allowlisted domains / excluded URLs
        tab_host = normalize_domain(tab_url)
        if tab_url and (
            tab_url.lower().startswith(("about:", "chrome:", "edge:", "browser:", "yandex:", "file:"))
            or tab_host in {"localhost", "127.0.0.1", "::1"}
            or (tab_host and any(domain_matches(tab_host, a) for a in allowed_domains))
            or any(url_pattern_matches(tab_url, p) for p in allowed_url_patterns)
        ):
            self._last_browser_scan_ts = now
            self._last_browser_scan_hwnd = fg.hwnd
            self._last_browser_scan_epoch = scan_epoch
            self._last_browser_scan_title = cur_title
            self._last_browser_ctx = (fg.hwnd, cur_title, cur_bbox)
            self._clear_message_masks_now()
            return True

        if not (combined_policy_terms or has_global_abstract or has_shorts_rule):
            self._last_browser_scan_ts = now
            self._last_browser_scan_hwnd = fg.hwnd
            self._last_browser_scan_epoch = scan_epoch
            self._last_browser_scan_title = cur_title
            self._clear_message_masks_now()
            return True

        # Let wheel scroll settle for 150ms before probing fresh Phase B card positions
        if self._last_scroll_ts > 0.0 and (now - self._last_scroll_ts) < 0.15:
            return True

        prev_scan_epoch = self._last_browser_scan_epoch
        self._last_browser_scan_ts = now
        self._last_browser_scan_hwnd = fg.hwnd
        self._last_browser_scan_epoch = scan_epoch
        self._last_browser_scan_title = cur_title

        # Phase B: Zero-stall ElementFromPoint grid probe over visible cards (thumbnails + titles)
        probe_t0 = time.monotonic()
        cards = UiaComReader.probe_browser_visible_cards(fg.hwnd, content_rect)
        meta = UiaComReader.get_last_browser_probe_meta(fg.hwnd)
        if float(meta.get("ts") or 0.0) < probe_t0:
            meta = {}

        with self._lock:
            epoch_changed = self._scroll_epoch != scan_epoch
        cur_fg = get_foreground_hwnd()
        if (
            epoch_changed
            or (
                cur_fg
                and cur_fg != fg.hwnd
                and cur_fg not in self._own_hwnds
                and not is_transient_owned_popup(cur_fg, fg.hwnd)
            )
            or not is_window_visible_and_not_minimized(fg.hwnd)
        ):
            self._clear_message_masks_now(keep_url_block=epoch_changed)
            if epoch_changed:
                self._scan_wake.set()
            return True

        new_masks: dict[str, dict[str, Any]] = {}
        allowed_boxes: list[tuple[int, int, int, int]] = []
        ai_batch: list[dict[str, Any]] = []
        occ_counts: dict[str, int] = {}
        domain_or_proc = tab_host or proc_low

        for card in cards:
            raw_txt = str(card.get("text") or "").strip()
            txt = _clean_uia_message_text(raw_txt)
            if not txt or _is_ui_chrome_noise(txt):
                continue
            clipped = self._clip_box_to_frame(
                int(card["x"]),
                int(card["y"]),
                int(card["w"]),
                int(card["h"]),
                fg.bbox,
            )
            if clipped is None:
                continue
            ix, iy, iw, ih = clipped
            if iw < 110 or ih < 60:
                continue

            thash = hashlib.sha256(f"browser|{txt}".encode("utf-8")).hexdigest()[:16]
            occ = occ_counts.get(thash, 0)
            occ_counts[thash] = occ + 1
            stable_oid = f"bcard_{thash}_{occ}"

            if has_shorts_rule and _SHORTS_CARD_RE.search(txt):
                new_masks[stable_oid] = {
                    "id": stable_oid,
                    "target_hwnd": fg.hwnd,
                    "x": ix,
                    "y": iy,
                    "w": iw,
                    "h": ih,
                    "title": "Скрыто ZeroNoise",
                    "badge_label": "Скрыто (Shorts)",
                    "color": "#0e1a30",
                    "accent": "#38bdf8",
                    "click_through": True,
                }
                continue

            matched_kw = next((k for k in combined_policy_terms if keyword_matches(k, txt)), "")
            if matched_kw:
                new_masks[stable_oid] = {
                    "id": stable_oid,
                    "target_hwnd": fg.hwnd,
                    "x": ix,
                    "y": iy,
                    "w": iw,
                    "h": ih,
                    "title": "Скрыто ZeroNoise",
                    "badge_label": f"Скрыто ({matched_kw})"[:40],
                    "color": "#0e1a30",
                    "accent": "#38bdf8",
                    "click_through": True,
                }
                continue

            if has_global_abstract and client is not None:
                with self._lock:
                    cached = self._msg_verdict_cache.get(("browser", thash))
                if cached is not None and (now - cached[2]) < 300.0:
                    if cached[0] == "BLOCK":
                        new_masks[stable_oid] = {
                            "id": stable_oid,
                            "target_hwnd": fg.hwnd,
                            "x": ix,
                            "y": iy,
                            "w": iw,
                            "h": ih,
                            "title": "Скрыто ZeroNoise",
                            "badge_label": f"Скрыто ИИ: {cached[1]}"[:44],
                            "color": "#0e1a30",
                            "accent": "#fcd34d",
                            "click_through": True,
                        }
                    else:
                        allowed_boxes.append((ix, iy, iw, ih))
                elif len(ai_batch) < 16:
                    ai_batch.append({"rid": "browser", "thash": thash, "txt": txt})
            else:
                allowed_boxes.append((ix, iy, iw, ih))

        changed_masks = False
        with self._lock:
            if self._scroll_epoch != scan_epoch:
                return True
            prev_masks = dict(self._message_masks)
            stationary = self._last_browser_ctx == (fg.hwnd, cur_title, cur_bbox) and prev_scan_epoch == scan_epoch
            incomplete_scan = bool(meta.get("budget_exhausted") or meta.get("error"))
            reconciled = self._reconcile_stationary_masks(
                prev_masks,
                new_masks,
                target_hwnd=fg.hwnd,
                prefix="bcard_",
                stationary=stationary,
                allowed_boxes=allowed_boxes,
                occluded_points=list(meta.get("occluded_points") or []),
                incomplete_scan=incomplete_scan,
                now=now,
                max_misses_complete=2,
                max_misses_incomplete=4,
            )
            self._last_browser_ctx = (fg.hwnd, cur_title, cur_bbox)
            if reconciled != self._message_masks:
                self._message_masks = reconciled
                changed_masks = True
            should_spawn_ai = bool(ai_batch and client is not None and not self._ai_inflight)
            if should_spawn_ai:
                self._ai_inflight = True
        if changed_masks:
            self._mark_dirty()

        if should_spawn_ai:
            batch_snapshot = list(ai_batch)

            def _classify_browser_async() -> None:
                obs_payload = [
                    {
                        "id": f"b_{i}",
                        "source": "uia",
                        "app_or_domain": domain_or_proc,
                        "url": tab_url,
                        "title": entry["txt"][:300],
                        "snippet": entry["txt"][300:600],
                    }
                    for i, entry in enumerate(batch_snapshot)
                ]
                has_block = False
                try:
                    resp = client.post("/api/classify", {"items": obs_payload, "force_cloud": True})
                    results = resp.get("results") if isinstance(resp, dict) else []
                    if isinstance(results, list):
                        by_id = {str(r.get("id")): r for r in results if isinstance(r, dict)}
                        ts_now = time.monotonic()
                        with self._lock:
                            for i, entry in enumerate(batch_snapshot):
                                dec = by_id.get(f"b_{i}")
                                if not dec:
                                    continue
                                verdict = str(dec.get("verdict") or "ALLOW").upper()
                                cat = str(dec.get("category") or "фильтр")
                                self._msg_verdict_cache[("browser", entry["thash"])] = (verdict, cat, ts_now)
                                if verdict == "BLOCK":
                                    has_block = True
                            if len(self._msg_verdict_cache) > 500:
                                self._msg_verdict_cache.clear()
                except Exception:
                    pass
                finally:
                    with self._lock:
                        self._ai_inflight = False
                    if has_block:
                        self._last_browser_scan_ts = 0.0
                        self._scan_wake.set()

            threading.Thread(target=_classify_browser_async, name="ZeroNoiseBrowserAI", daemon=True).start()

        return True

    def _scan_messages_once(self) -> bool:
        with self._lock:
            region_rules = list(self._region_rules)
            active_objects = dict(self._objects)
            filter_mode = self._filter_mode
            censorship_mode = self._censorship_mode
            policy_kws = list(self._blocked_keywords)
            policy_channels = list(self._blocked_channels)
            blocked_apps = list(self._blocked_apps)
            blocked_title_regexes = list(self._blocked_title_regexes)
            blocked_url_patterns = list(self._blocked_url_patterns)
            blocked_domains = list(self._blocked_domains)
            hard_block_domains = list(self._hard_block_domains)
            allowed_domains = list(self._allowed_domains)
            allowed_url_patterns = list(self._allowed_url_patterns)
            allowed_apps = list(self._allowed_apps)
            uia_allowed = list(self._uia_allowed_processes)
            has_global_abstract = bool(
                self._custom_prompt or self._blocked_categories or self._semantic_vectors_count > 0
            )
            custom_prompt = self._custom_prompt
            client = self._client
            scan_epoch = self._scroll_epoch

        fg = get_foreground_window_info()
        if self._enable_sensors and client is not None and fg is not None and fg.hwnd != self._last_sensor_hwnd:
            self._last_sensor_hwnd = fg.hwnd
            try:
                client.post("/api/window/active", fg.to_dict())
            except Exception:
                pass

        if filter_mode == "paused" or censorship_mode == "off":
            self._clear_message_masks_now()
            return False

        if fg is not None and fg.hwnd in self._own_hwnds:
            return True

        if fg is None or fg.bbox is None or fg.bbox.w <= 30 or fg.bbox.h <= 30:
            self._clear_message_masks_now()
            return False
        if not is_window_visible_and_not_minimized(fg.hwnd):
            self._clear_message_masks_now()
            return False

        proc_low = (fg.process_name or "").lower()
        title_low = (fg.title or "").lower()
        cur_title = str(fg.title or "")
        cur_bbox = (int(fg.bbox.x), int(fg.bbox.y), int(fg.bbox.w), int(fg.bbox.h))

        if is_app_allowed(fg.process_name, allowed_apps):
            self._clear_message_masks_now()
            return False

        # If a whole-window policy rule already blocks this window (blocked_app / blocked_title_regex),
        # ensure the window overlay refreshes immediately without redundant per-message UIA scanning.
        win_pol_match = match_window_policy(
            process_name=fg.process_name,
            title=fg.title,
            blocked_apps=blocked_apps,
            blocked_title_regexes=blocked_title_regexes,
            blocked_channels=policy_channels,
            allowed_apps=allowed_apps,
        )
        if win_pol_match is not None and (win_pol_match[0] in {"blocked_app", "blocked_title_regex"} or proc_low != "telegram.exe"):
            self._clear_message_masks_now()
            self._mark_dirty()
            return True

        combined_policy_terms: list[str] = []
        seen_terms: set[str] = set()
        for raw_term in [*policy_kws, *policy_channels]:
            clean = str(raw_term).strip().lower()
            if clean and clean not in seen_terms:
                seen_terms.add(clean)
                combined_policy_terms.append(clean)

        # Native browser URL + visible card shield (works over any VPN / proxy extension without WinDivert)
        if proc_low in _BROWSER_STATIC_REGION_PROCS:
            return self._scan_browser_viewport_once(
                fg=fg,
                proc_low=proc_low,
                title_low=title_low,
                scan_epoch=scan_epoch,
                combined_policy_terms=combined_policy_terms,
                blocked_url_patterns=blocked_url_patterns,
                blocked_domains=blocked_domains,
                hard_block_domains=hard_block_domains,
                allowed_domains=allowed_domains,
                allowed_url_patterns=allowed_url_patterns,
                has_global_abstract=has_global_abstract,
                client=client,
            )

        scan_targets: list[dict[str, Any]] = []
        has_right_msg_rule = False
        has_any_msg_rule_for_proc = False
        for e in region_rules:
            rule = e.get("rule") if isinstance(e.get("rule"), dict) else None
            if not rule or str(rule.get("scope") or "region") != "messages":
                continue
            if not self._match_foreground_rule(proc_low, title_low, rule):
                continue
            has_any_msg_rule_for_proc = True
            rx_val = float(rule["rx"])
            rw_val = float(rule["rw"])
            if rx_val >= 0.25 and rw_val >= 0.45:
                has_right_msg_rule = True
            scan_targets.append(
                {
                    "rid": str(e.get("id", "0")),
                    "rx": rx_val,
                    "ry": float(rule["ry"]),
                    "rw": rw_val,
                    "rh": float(rule["rh"]),
                    "keywords": [str(k).strip().lower() for k in (rule.get("keywords") or []) if str(k).strip()],
                    "abstract_prompt": str(rule.get("abstract_prompt") or "").strip(),
                    "explicit_op": float(rule["opacity"]) if rule.get("opacity") is not None else None,
                }
            )

        # Automatic Telegram Sidebar/Search + chat feed per-message filtering
        if proc_low == "telegram.exe":
            tg_kws: list[str] = list(combined_policy_terms)
            seen_tg: set[str] = set(seen_terms)
            for e in region_rules:
                r = e.get("rule") if isinstance(e.get("rule"), dict) else None
                if not r or str(r.get("process") or "").lower() != "telegram.exe":
                    continue
                t_sub = str(r.get("title_contains") or "").strip().lower()
                if t_sub and t_sub not in seen_tg:
                    seen_tg.add(t_sub)
                    tg_kws.append(t_sub)
                for kw in r.get("keywords") or []:
                    clean = str(kw).strip().lower()
                    if clean and clean not in seen_tg:
                        seen_tg.add(clean)
                        tg_kws.append(clean)

            if tg_kws or has_global_abstract:
                scan_targets.append(
                    {
                        "rid": "tg_search",
                        "rx": 0.05 if fg.bbox.w >= 680 else 0.01,
                        "ry": 0.04,
                        "rw": 0.32 if fg.bbox.w >= 680 else 0.98,
                        "rh": 0.94,
                        "keywords": tg_kws,
                        "abstract_prompt": custom_prompt,
                        "explicit_op": None,
                    }
                )
                has_full_channel_mask = (
                    (win_pol_match is not None and win_pol_match[0] == "blocked_channel")
                    or any(int(o.get("target_hwnd") or 0) == fg.hwnd for o in active_objects.values())
                )
                if not has_right_msg_rule and not has_full_channel_mask and fg.bbox.w >= 540:
                    scan_targets.append(
                        {
                            "rid": "tg_feed",
                            "rx": 0.35,
                            "ry": 0.08,
                            "rw": 0.64,
                            "rh": 0.84,
                            "keywords": tg_kws,
                            "abstract_prompt": custom_prompt,
                            "explicit_op": None,
                        }
                    )
        elif (
            not has_any_msg_rule_for_proc
            and proc_low not in FORBIDDEN_UIA_PROCESSES
            and is_uia_process_allowed(fg.process_name, uia_allowed)
            and (combined_policy_terms or has_global_abstract)
        ):
            # Automatic per-message/item UIA filtering for Discord, WhatsApp, Slack, Teams, Steam, etc.
            scan_targets.append(
                {
                    "rid": f"app_{proc_low.replace('.', '_')}",
                    "rx": 0.02,
                    "ry": 0.06,
                    "rw": 0.96,
                    "rh": 0.90,
                    "keywords": list(combined_policy_terms),
                    "abstract_prompt": custom_prompt,
                    "explicit_op": None,
                }
            )

        if self._enable_sensors and client is not None:
            self._tick_sensors_for_window(fg, client, has_message_targets=bool(scan_targets))

        if not scan_targets or proc_low in FORBIDDEN_UIA_PROCESSES:
            self._clear_message_masks_now()
            return False

        # ONE single cached UIA snapshot for ALL targets on fg.hwnd!
        target_rects: dict[str, tuple[int, int, int, int]] = {}
        for target in scan_targets:
            rid = target["rid"]
            cx = fg.bbox.x + int(target["rx"] * fg.bbox.w)
            cy = fg.bbox.y + int(target["ry"] * fg.bbox.h)
            cw = max(24, int(target["rw"] * fg.bbox.w))
            ch = max(16, int(target["rh"] * fg.bbox.h))
            clipped = self._clip_box_to_frame(cx, cy, cw, ch, fg.bbox)
            if clipped is not None:
                target_rects[rid] = clipped

        probe_t0 = time.monotonic()
        items_by_target = UiaComReader.read_visible_messages_in_rects(fg.hwnd, target_rects)
        meta = UiaComReader.get_last_messages_probe_meta(fg.hwnd)
        if float(meta.get("ts") or 0.0) < probe_t0:
            meta = {}

        # Anti-ghosting guard: if user scrolled, minimized, or switched windows WHILE UIA was scanning,
        # discard these stale coordinates immediately and trigger a fresh scan.
        with self._lock:
            epoch_changed = self._scroll_epoch != scan_epoch
        cur_fg = get_foreground_hwnd()
        if (
            epoch_changed
            or (
                cur_fg
                and cur_fg != fg.hwnd
                and cur_fg not in self._own_hwnds
                and not is_transient_owned_popup(cur_fg, fg.hwnd)
            )
            or not is_window_visible_and_not_minimized(fg.hwnd)
        ):
            self._clear_message_masks_now()
            if epoch_changed:
                self._scan_wake.set()
            return True

        new_masks: dict[str, dict[str, Any]] = {}
        allowed_boxes: list[tuple[int, int, int, int]] = []
        ai_batch: list[dict[str, Any]] = []
        now = time.monotonic()

        for target in scan_targets:
            rid = target["rid"]
            items = items_by_target.get(rid) or []
            if not items:
                continue
            rule_kws = list(target["keywords"])
            combined_kws = rule_kws + [k for k in combined_policy_terms if k and k not in rule_kws]
            abs_prompt = str(target["abstract_prompt"] or "")
            use_abstract = bool(abs_prompt or has_global_abstract)
            explicit_op = target["explicit_op"]
            occ_counts: dict[str, int] = {}

            for item in items:
                raw_txt = str(item.get("text") or "").strip()
                txt = _clean_uia_message_text(raw_txt)
                if not txt or _is_ui_chrome_noise(txt):
                    continue
                clipped = self._clip_box_to_frame(
                    int(item["x"]),
                    int(item["y"]),
                    int(item["w"]),
                    int(item["h"]),
                    fg.bbox,
                )
                if clipped is None:
                    continue
                ix, iy, iw, ih = clipped
                # Ignore tiny sticker/reaction/toolbar icon chips (< 64px wide or < 22px tall) so we mask real messages/rows
                if iw < 64 or ih < 22:
                    continue
                thash = hashlib.sha256(f"{abs_prompt}|{txt}".encode("utf-8")).hexdigest()[:16]
                occ = occ_counts.get(thash, 0)
                occ_counts[thash] = occ + 1
                stable_oid = f"msg_{rid}_{thash}_{occ}"

                matched_kw = next((k for k in combined_kws if keyword_matches(k, txt)), "")
                if matched_kw:
                    mask_obj: dict[str, Any] = {
                        "id": stable_oid,
                        "target_hwnd": fg.hwnd,
                        "x": ix,
                        "y": iy,
                        "w": iw,
                        "h": ih,
                        "title": "Скрыто ZeroNoise",
                        "badge_label": f"Скрыто ({matched_kw})"[:40],
                        "color": "#0e1a30",
                        "accent": "#38bdf8",
                        "click_through": True,
                    }
                    if explicit_op is not None:
                        mask_obj["explicit_opacity"] = explicit_op
                    new_masks[stable_oid] = mask_obj
                    continue

                if use_abstract and client is not None:
                    with self._lock:
                        cached = self._msg_verdict_cache.get((rid, thash))
                    if cached is not None and (now - cached[2]) < 300.0:
                        if cached[0] == "BLOCK":
                            mask_obj = {
                                "id": stable_oid,
                                "target_hwnd": fg.hwnd,
                                "x": ix,
                                "y": iy,
                                "w": iw,
                                "h": ih,
                                "title": "Скрыто ZeroNoise",
                                "badge_label": f"Скрыто ИИ: {cached[1]}"[:44],
                                "color": "#0e1a30",
                                "accent": "#fcd34d",
                                "click_through": True,
                            }
                            if explicit_op is not None:
                                mask_obj["explicit_opacity"] = explicit_op
                            new_masks[stable_oid] = mask_obj
                        else:
                            allowed_boxes.append((ix, iy, iw, ih))
                    elif len(ai_batch) < 20:
                        ai_batch.append(
                            {
                                "rid": rid,
                                "thash": thash,
                                "txt": txt,
                                "abs_prompt": abs_prompt,
                            }
                        )
                else:
                    allowed_boxes.append((ix, iy, iw, ih))

        changed_masks = False
        active_prefixes = tuple(f"msg_{t['rid']}_" for t in scan_targets)
        total_items = sum(len(items_by_target.get(t["rid"]) or []) for t in scan_targets)
        with self._lock:
            if self._scroll_epoch != scan_epoch:
                return True
            prev_masks = {
                k: v for k, v in self._message_masks.items() if k.startswith(active_prefixes)
            }
            stationary = self._last_msg_ctx == (fg.hwnd, cur_title, cur_bbox, scan_epoch)
            incomplete_scan = bool(meta.get("truncated") or meta.get("error") or meta.get("fallback_used"))
            reconciled = self._reconcile_stationary_masks(
                prev_masks,
                new_masks,
                target_hwnd=fg.hwnd,
                prefix="msg_",
                stationary=stationary,
                allowed_boxes=allowed_boxes,
                occluded_points=list(meta.get("occluded_points") or []),
                incomplete_scan=incomplete_scan,
                now=now,
                max_misses_complete=2,
                max_misses_incomplete=4,
            )
            self._last_msg_ctx = (fg.hwnd, cur_title, cur_bbox, scan_epoch)
            if reconciled != self._message_masks:
                self._message_masks = reconciled
                changed_masks = True
            should_spawn_ai = bool(ai_batch and client is not None and not self._ai_inflight)
            if should_spawn_ai:
                self._ai_inflight = True
        if changed_masks:
            self._mark_dirty()

        if should_spawn_ai:
            batch_snapshot = list(ai_batch)
            proc_name = fg.process_name or "desktop"

            def _classify_async() -> None:
                # CRITICAL: snippet must ONLY contain item text, NEVER abs_prompt/custom_prompt
                # (putting custom_prompt into snippet caused FastRules L0 keywords to match the prompt itself!).
                obs_payload = [
                    {
                        "id": f"u_{i}",
                        "source": "uia",
                        "app_or_domain": proc_name,
                        "title": entry["txt"][:300],
                        "snippet": entry["txt"][300:600],
                    }
                    for i, entry in enumerate(batch_snapshot)
                ]
                has_block = False
                try:
                    resp = client.post("/api/classify", {"items": obs_payload, "force_cloud": True})
                    results = resp.get("results") if isinstance(resp, dict) else []
                    if isinstance(results, list):
                        by_id = {str(r.get("id")): r for r in results if isinstance(r, dict)}
                        ts_now = time.monotonic()
                        with self._lock:
                            for i, entry in enumerate(batch_snapshot):
                                dec = by_id.get(f"u_{i}")
                                if not dec:
                                    continue
                                verdict = str(dec.get("verdict") or "ALLOW").upper()
                                cat = str(dec.get("category") or "фильтр")
                                self._msg_verdict_cache[(entry["rid"], entry["thash"])] = (verdict, cat, ts_now)
                                if verdict == "BLOCK":
                                    has_block = True
                            if len(self._msg_verdict_cache) > 500:
                                self._msg_verdict_cache.clear()
                except Exception:
                    pass
                finally:
                    with self._lock:
                        self._ai_inflight = False
                    if has_block:
                        self._scan_wake.set()

            threading.Thread(target=_classify_async, name="ZeroNoiseMsgAI", daemon=True).start()

        return True

    def _scan_messages_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._last_had_targets = self._scan_messages_once()
            except Exception:
                self._last_had_targets = False
            self._scan_wake.wait(timeout=0.08 if self._last_had_targets else 0.45)
            self._scan_wake.clear()

    def _sync_windows(self) -> None:
        if USER32 is None:
            return
        with self._lock:
            wanted = dict(self._objects)
            mode = self._censorship_mode
            region_rules = list(self._region_rules)
            filter_mode = self._filter_mode
            base_opacity = self._mask_opacity
            msg_masks = dict(self._message_masks)
            blocked_apps = list(self._blocked_apps)
            blocked_title_regexes = list(self._blocked_title_regexes)
            blocked_channels = list(self._blocked_channels)
            allowed_apps = list(self._allowed_apps)
            fg = get_foreground_hwnd() or self._active_hwnd

        wanted.update(self._resolve_static_region_masks(region_rules, filter_mode, base_opacity, allowed_apps))
        wanted.update(
            self._resolve_window_policy_masks(
                blocked_apps=blocked_apps,
                blocked_title_regexes=blocked_title_regexes,
                blocked_channels=blocked_channels,
                allowed_apps=allowed_apps,
                filter_mode=filter_mode,
                censorship_mode=mode,
            )
        )
        if filter_mode != "paused" and mode != "off":
            wanted.update(msg_masks)

        removed_oids = [oid for oid in list(self._hwnds.keys()) if oid not in wanted]
        added_oids = [oid for oid in wanted.keys() if oid not in self._hwnds]

        # Rebind overlapping HWNDs before create/destroy so stable/renamed boxes reuse existing visible HWNDs
        for new_oid in added_oids:
            new_obj = wanted[new_oid]
            new_target = int(new_obj.get("target_hwnd") or 0)
            best_old_oid = ""
            best_iou = 0.60
            for old_oid in removed_oids:
                old_hwnd = self._hwnds.get(old_oid, 0)
                rect_info = self._hwnd_rect.get(old_hwnd)
                if not rect_info or rect_info[0] != new_target:
                    continue
                iou = _bbox_iou((rect_info[1], rect_info[2], rect_info[3], rect_info[4]), new_obj)
                if iou >= best_iou:
                    best_iou = iou
                    best_old_oid = old_oid
            if best_old_oid:
                self._hwnds[new_oid] = self._hwnds.pop(best_old_oid)
                removed_oids.remove(best_old_oid)

        # Create, paint, and position all wanted HWNDs BEFORE destroying genuinely removed HWNDs (zero gap)
        for oid, obj in wanted.items():
            hwnd = self._hwnds.get(oid)
            if not hwnd:
                hwnd = self._create_mask_hwnd(obj)
                if not hwnd:
                    continue
                self._hwnds[oid] = hwnd

            target_hwnd = int(obj.get("target_hwnd", 0))
            should_hide = False
            if mode == "off" or filter_mode == "paused" or self._effective_alpha(obj) <= 0:
                should_hide = True
            elif target_hwnd > 0:
                if (
                    not is_window_visible_and_not_minimized(target_hwnd)
                    or (
                        fg
                        and fg != target_hwnd
                        and fg not in self._own_hwnds
                        and not is_transient_owned_popup(fg, target_hwnd)
                    )
                    or get_window_rect(target_hwnd) is None
                ):
                    should_hide = True

            if should_hide:
                prev_pos = self._hwnd_pos.get(hwnd)
                if prev_pos is None or prev_pos[2]:
                    USER32.ShowWindow(wintypes.HWND(hwnd), SW_HIDE)
                    self._hwnd_pos[hwnd] = (prev_pos[0] if prev_pos else 0, prev_pos[1] if prev_pos else 0, False)
                continue

            self._paint_or_move_mask(hwnd, obj)

        for oid in removed_oids:
            hwnd = self._hwnds.pop(oid, 0)
            if hwnd:
                self._destroy_mask_hwnd(hwnd)

    def _apply_policy_payload_locked(self, pol: dict[str, Any]) -> None:
        if not isinstance(pol, dict):
            return
        if "censorship_mode" in pol:
            self._censorship_mode = str(pol.get("censorship_mode", self._censorship_mode))
        if "mode" in pol:
            self._filter_mode = str(pol.get("mode", self._filter_mode))
        doms = pol.get("domains") if isinstance(pol.get("domains"), dict) else pol
        if isinstance(doms.get("blocked_keywords"), list):
            self._blocked_keywords = [str(x) for x in doms["blocked_keywords"]]
        if isinstance(doms.get("blocked_apps"), list):
            self._blocked_apps = [str(x) for x in doms["blocked_apps"]]
        if isinstance(doms.get("blocked_title_regexes"), list):
            self._blocked_title_regexes = [str(x) for x in doms["blocked_title_regexes"]]
        if isinstance(doms.get("blocked_channels"), list):
            self._blocked_channels = [str(x) for x in doms["blocked_channels"]]
        if isinstance(doms.get("blocked_url_patterns"), list):
            self._blocked_url_patterns = [str(x) for x in doms["blocked_url_patterns"]]
        if isinstance(doms.get("blocked_domains"), list):
            self._blocked_domains = [str(x) for x in doms["blocked_domains"]]
        if isinstance(doms.get("hard_block_domains"), list):
            self._hard_block_domains = [str(x) for x in doms["hard_block_domains"]]
        if isinstance(doms.get("allowed_domains"), list):
            self._allowed_domains = [str(x) for x in doms["allowed_domains"]]
        if isinstance(doms.get("allowed_url_patterns"), list):
            self._allowed_url_patterns = [str(x) for x in doms["allowed_url_patterns"]]
        if isinstance(doms.get("allowed_apps"), list):
            self._allowed_apps = [str(x) for x in doms["allowed_apps"]]
        if isinstance(pol.get("blocked_categories"), list):
            self._blocked_categories = [str(x) for x in pol["blocked_categories"]]
        if "custom_prompt" in pol:
            self._custom_prompt = str(pol.get("custom_prompt") or "")
        if "semantic_vectors_count" in pol:
            self._semantic_vectors_count = max(0, int(pol.get("semantic_vectors_count") or 0))
        self._last_browser_scan_ts = 0.0

    def _on_hub_event(self, ev: dict[str, Any]) -> None:
        etype = str(ev.get("type", ""))
        payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
        with self._lock:
            if etype == "hub.snapshot":
                scene = payload.get("scene") if isinstance(payload.get("scene"), dict) else {}
                self._objects = {str(o["id"]): o for o in scene.get("objects", []) if isinstance(o, dict)}
                pol = payload.get("policy") if isinstance(payload.get("policy"), dict) else {}
                self._apply_policy_payload_locked(pol)
                win = payload.get("windows") if isinstance(payload.get("windows"), dict) else {}
                if isinstance(win.get("uia_allowed_processes"), list):
                    self._uia_allowed_processes = [str(x) for x in win["uia_allowed_processes"]]
                if win.get("mask_opacity") is not None:
                    self._mask_opacity = max(0.0, min(1.0, float(win["mask_opacity"])))
                if win.get("mask_darkness") is not None:
                    self._mask_darkness = max(0.0, min(1.0, float(win["mask_darkness"])))
                if "mask_image_enabled" in win:
                    self._mask_image_enabled = bool(win["mask_image_enabled"])
                self._paint_cache.clear()
                if isinstance(payload.get("window_region_rules"), list):
                    self._region_rules = list(payload["window_region_rules"])
                self._scan_wake.set()
            elif etype == "scene.updated":
                self._objects = {str(o["id"]): o for o in payload.get("objects", []) if isinstance(o, dict)}
            elif etype == "policy.updated":
                self._apply_policy_payload_locked(payload)
                self._msg_verdict_cache.clear()
                self._mask_miss_counts.clear()
                self._mask_last_seen.clear()
                self._url_empty_streak = 0
                self._url_block_ctx = (0, "")
                self._last_browser_ctx = (0, "", (0, 0, 0, 0))
                self._last_msg_ctx = (0, "", (0, 0, 0, 0), -1)
                if self._filter_mode == "paused" or self._censorship_mode == "off":
                    self._message_masks = {}
                self._scan_wake.set()
            elif etype == "config.updated" and payload.get("section") == "windows":
                cfg = payload.get("config") if isinstance(payload.get("config"), dict) else {}
                if isinstance(cfg.get("uia_allowed_processes"), list):
                    self._uia_allowed_processes = [str(x) for x in cfg["uia_allowed_processes"]]
                if cfg.get("mask_opacity") is not None:
                    self._mask_opacity = max(0.0, min(1.0, float(cfg["mask_opacity"])))
                if cfg.get("mask_darkness") is not None:
                    self._mask_darkness = max(0.0, min(1.0, float(cfg["mask_darkness"])))
                if "mask_image_enabled" in cfg:
                    self._mask_image_enabled = bool(cfg["mask_image_enabled"])
                if cfg.get("mask_image_rev") is not None:
                    self._mask_image_rev = int(cfg["mask_image_rev"])
                    self._photo_cache = None
                self._paint_cache.clear()
            elif etype in {"rules.updated", "proposals.updated"}:
                if isinstance(payload.get("window_region_rules"), list):
                    self._region_rules = list(payload["window_region_rules"])
                if isinstance(payload.get("policy"), dict):
                    self._apply_policy_payload_locked(payload["policy"])
                self._msg_verdict_cache.clear()
                self._mask_miss_counts.clear()
                self._mask_last_seen.clear()
                self._url_empty_streak = 0
                self._url_block_ctx = (0, "")
                self._last_browser_ctx = (0, "", (0, 0, 0, 0))
                self._last_msg_ctx = (0, "", (0, 0, 0, 0), -1)
                self._scan_wake.set()
            elif etype == "window.changed":
                self._active_hwnd = int(payload.get("hwnd") or 0)
                self._last_browser_scan_ts = 0.0
                self._scan_wake.set()
        self._mark_dirty()

    def _on_mouse_input(self, msg_id: int) -> None:
        if msg_id in (WM_MOUSEWHEEL, WM_MOUSEHWHEEL):
            # Always bump _scroll_epoch on wheel scroll so any in-flight UIA scan discards pre-scroll rects,
            # and immediately clear scrollable message/card masks while keeping viewport-pinned URL shield intact.
            self._last_scroll_ts = time.monotonic()
            self._last_browser_scan_ts = 0.0
            self._clear_message_masks_now(bump_epoch=True, keep_url_block=True)
            if self._last_had_targets or self._active_hwnd:
                self._scan_wake.set()
        elif msg_id == WM_LBUTTONUP:
            self._last_browser_scan_ts = 0.0
            if self._last_had_targets or self._message_masks:
                self._scan_wake.set()

    def _on_win_event(self, ev: int, hwnd: int, id_obj: int = 0, id_child: int = 0) -> None:
        if hwnd and hwnd in self._own_hwnds:
            return

        def _is_relevant_hwnd(target_h: int) -> bool:
            if not target_h:
                return True
            if target_h == self._active_hwnd:
                return True
            if any(int(m.get("target_hwnd") or 0) == target_h for m in self._message_masks.values()):
                return True
            return any(int(o.get("target_hwnd") or 0) == target_h for o in self._objects.values())

        if ev == EVENT_SYSTEM_FOREGROUND:
            if not hwnd:
                with self._lock:
                    cur_active = self._active_hwnd
                if cur_active > 0 and is_window_visible_and_not_minimized(cur_active):
                    return
            if hwnd and self._active_hwnd and is_transient_owned_popup(hwnd, self._active_hwnd):
                return
            with self._lock:
                switched = hwnd != self._active_hwnd
                self._active_hwnd = hwnd
                self._last_sensor_scan_ts = 0.0
                self._last_browser_scan_ts = 0.0
            if switched:
                self._clear_message_masks_now(bump_epoch=True)
            self._scan_wake.set()
            self._mark_dirty()
            return
        if ev in (EVENT_SYSTEM_MINIMIZESTART, EVENT_SYSTEM_MOVESIZESTART):
            with self._lock:
                affects = _is_relevant_hwnd(hwnd)
            if affects:
                self._clear_message_masks_now(bump_epoch=True)
                self._mark_dirty()
            return
        if ev == EVENT_SYSTEM_SCROLLINGSTART:
            with self._lock:
                affects = _is_relevant_hwnd(hwnd)
            if affects:
                self._last_scroll_ts = time.monotonic()
                self._last_browser_scan_ts = 0.0
                self._clear_message_masks_now(bump_epoch=True, keep_url_block=True)
                self._scan_wake.set()
            return
        if ev in (EVENT_OBJECT_DESTROY, EVENT_OBJECT_HIDE):
            if id_obj != OBJID_WINDOW or id_child != CHILDID_SELF:
                return
            if hwnd:
                with self._lock:
                    affects = (
                        hwnd == self._active_hwnd
                        or any(int(m.get("target_hwnd") or 0) == hwnd for m in self._message_masks.values())
                        or any(int(o.get("target_hwnd") or 0) == hwnd for o in self._objects.values())
                    )
                if affects:
                    if ev == EVENT_OBJECT_HIDE and USER32 is not None and is_window_visible_and_not_minimized(hwnd):
                        return
                    if (
                        ev == EVENT_OBJECT_DESTROY
                        and USER32 is not None
                        and is_window_alive(hwnd)
                        and is_window_visible_and_not_minimized(hwnd)
                    ):
                        return
                    self._clear_message_masks_now(
                        bump_epoch=True,
                        drop_objects_hwnd=hwnd if ev == EVENT_OBJECT_DESTROY else 0,
                    )
                    self._scan_wake.set()
                    self._mark_dirty()
            return
        if ev == EVENT_OBJECT_LOCATIONCHANGE:
            if id_obj != OBJID_WINDOW or id_child != CHILDID_SELF:
                return
            with self._lock:
                affects = bool(hwnd and _is_relevant_hwnd(hwnd))
            if affects:
                self._scan_wake.set()
                self._mark_dirty()
            return
        if ev in (
            EVENT_SYSTEM_MOVESIZEEND,
            EVENT_SYSTEM_SCROLLINGEND,
            EVENT_OBJECT_NAMECHANGE,
            EVENT_OBJECT_REORDER,
            EVENT_OBJECT_SHOW,
            EVENT_OBJECT_VALUECHANGE,
        ):
            if id_obj in (OBJID_CURSOR, OBJID_CARET):
                return
            with self._lock:
                affects = _is_relevant_hwnd(hwnd)
            if not affects:
                return
            self._scan_wake.set()
            if ev == EVENT_SYSTEM_MOVESIZEEND:
                self._mark_dirty()

    def run(self, *, demo_duration_sec: float | None = None) -> None:
        if USER32 is None:
            return
        enable_per_monitor_dpi_v2()
        self._ui_thread_id = int(ctypes.windll.kernel32.GetCurrentThreadId())

        def _wnd_proc(hwnd, msg, wp, lp):
            if msg == WM_NCHITTEST:
                return HTTRANSPARENT
            if msg == WM_DESTROY:
                return 0
            return USER32.DefWindowProcW(hwnd, msg, wp, lp)

        self._wnd_proc_ref = WNDPROC(_wnd_proc)
        register_window_class(self.CLASS_NAME, self._wnd_proc_ref)

        if demo_duration_sec is not None:
            self._objects = {
                "demo_mask": {
                    "id": "demo_mask",
                    "target_hwnd": 0,
                    "x": 80,
                    "y": 80,
                    "w": 360,
                    "h": 110,
                    "title": "ZeroNoise Light Censor Demo",
                    "badge_label": "ZeroNoise Demo",
                    "color": "#0e1a30",
                    "accent": "#38bdf8",
                    "opacity": 0.42,
                    "click_through": True,
                }
            }
            self._sync_windows()
            end = time.monotonic() + float(demo_duration_sec)
            msg = MSG()
            while time.monotonic() < end:
                if USER32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
                    USER32.TranslateMessage(ctypes.byref(msg))
                    USER32.DispatchMessageW(ctypes.byref(msg))
                time.sleep(0.03)
            for hwnd in list(self._hwnds.values()):
                self._destroy_mask_hwnd(hwnd)
            self._hwnds.clear()
            return

        watcher = WinEventWatcher(self._on_win_event, on_scroll_or_click=self._on_mouse_input)
        watcher.start()
        owns_client = self._provided_client is None
        client = self._provided_client or CoreWorkerClient(
            worker_id="censor_light",
            role="overlay",
            topics=["scene", "policy", "window", "rules", "proposals", "config"],
            env=self.env,
        )
        self._client = client

        import asyncio

        ws_thread = threading.Thread(
            target=lambda: asyncio.run(
                client.run_ws_loop(on_event=self._on_hub_event, stop_event=self._stop)
            ),
            name="ZeroNoiseCensorWS",
            daemon=True,
        )
        ws_thread.start()

        if self._enable_sensors:
            try:
                client.post(
                    "/api/workers/heartbeat",
                    {
                        "worker_id": "censor_light",
                        "role": "overlay",
                        "pid": os.getpid(),
                        "metrics": {
                            "uia_available": UiaComReader.check_available(),
                            "sensors_unified": True,
                            "event_driven": True,
                        },
                    },
                )
            except Exception:
                pass

        scan_thread = threading.Thread(
            target=self._scan_messages_loop,
            name="ZeroNoiseMessageScanner",
            daemon=True,
        )
        scan_thread.start()

        timer_id = int(USER32.SetTimer(None, 0, 180, None) or 0)
        msg = MSG()
        try:
            while not self._stop.is_set():
                if self._dirty.is_set():
                    self._dirty.clear()
                    self._sync_windows()
                ret = USER32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                if ret <= 0 or msg.message == WM_QUIT:
                    break
                if msg.message == WM_APP_SYNC or msg.message == _WM_TIMER:
                    if self._dirty.is_set() or msg.message == _WM_TIMER:
                        self._dirty.clear()
                        self._sync_windows()
                    continue
                USER32.TranslateMessage(ctypes.byref(msg))
                USER32.DispatchMessageW(ctypes.byref(msg))
        except KeyboardInterrupt:
            pass
        finally:
            if timer_id:
                USER32.KillTimer(None, timer_id)
            self._ui_thread_id = 0
            self._stop.set()
            self._scan_wake.set()
            watcher.stop()
            for hwnd in list(self._hwnds.values()):
                self._destroy_mask_hwnd(hwnd)
            self._hwnds.clear()
            if owns_client:
                client.close()
            self._client = None
