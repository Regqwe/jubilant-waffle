"""Heavy Desktop Shell: hideable Liquid Glass perimeter frame, right-side mascot pet, and Edge Command Deck."""

from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from typing import Any

from zeronoise.adapters.windows.glass_renderer import (
    render_glass_border_strip_bgra,
    render_mascot_bgra,
    render_timer_widget_bgra,
)
from zeronoise.adapters.windows.region_inspector import NativeRegionInspectorOverlay
from zeronoise.adapters.windows.win32_common import (
    CoreWorkerClient,
    HTCLIENT,
    HTTRANSPARENT,
    MOD_ALT,
    MOD_CONTROL,
    MSG,
    POINT,
    SW_HIDE,
    SW_SHOWNOACTIVATE,
    ShellTrayIcon,
    TME_LEAVE,
    TRACKMOUSEEVENT,
    USER32,
    WNDPROC,
    WM_APP,
    WM_CLOSE,
    WM_CONTEXTMENU,
    WM_DESTROY,
    WM_ENDSESSION,
    WM_HOTKEY,
    WM_LBUTTONDBLCLK,
    WM_LBUTTONDOWN,
    WM_LBUTTONUP,
    WM_MBUTTONUP,
    WM_MOUSELEAVE,
    WM_MOUSEMOVE,
    WM_NCHITTEST,
    WM_QUERYENDSESSION,
    WM_QUIT,
    WM_RBUTTONUP,
    WS_EX_LAYERED,
    WS_EX_NOACTIVATE,
    WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST,
    WS_EX_TRANSPARENT,
    WS_POPUP,
    close_window_gracefully,
    enable_per_monitor_dpi_v2,
    find_all_windows_by_title_substring,
    find_window_by_title_substring,
    focus_window,
    get_work_area,
    minimize_window,
    position_and_focus_window,
    register_window_class,
    set_exclude_from_capture,
    set_window_icon,
    show_popup_menu,
    update_layered_window_bgra,
)
from zeronoise.config import EnvOverrides
from zeronoise.runtime_paths import resource_path

WM_TRAY_ICON = WM_APP + 20
_MENU_OPEN_DECK = 1001
_MENU_EXPLORE = 1002
_MENU_TOGGLE_PAUSE = 1003
_MENU_TOGGLE_NET = 1004
_MENU_TOGGLE_PET_VIS = 1005
_MENU_TOGGLE_PET_COLLAPSE = 1006
_MENU_TOGGLE_WIDGET_MODE = 1007
_MENU_TIMER_START_FOCUS = 1008
_MENU_TIMER_START_BREAK = 1009
_MENU_TIMER_PAUSE_RESUME = 1010
_MENU_TIMER_STOP = 1011
_MENU_QUIT_APP = 1099


def compute_centered_deck_rect(work_area: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """Computes centered (x, y, w, h) inside the Windows work area for the ZeroNoise Deck."""
    left, top, right, bottom = work_area
    avail_w = max(320, int(right) - int(left))
    avail_h = max(320, int(bottom) - int(top))
    deck_w = min(940, max(640, avail_w - 120))
    deck_h = min(780, max(540, avail_h - 64))
    win_x = int(left) + max(0, (avail_w - deck_w) // 2)
    win_y = int(top) + max(0, (avail_h - deck_h) // 2)
    return win_x, win_y, deck_w, deck_h


_EDGE_CANDIDATES = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
)


def find_edge_executable() -> str | None:
    for p in _EDGE_CANDIDATES:
        if Path(p).exists():
            return p
    return shutil.which("msedge")


class DesktopShellRunner:
    """Manages native Windows system tray, hideable Liquid Glass border, right-side mascot pet, and Edge Command Deck."""

    BORDER_CLASS = "ZeroNoiseGlassBorderClass"
    PET_CLASS = "ZeroNoiseMascotPetClass"
    TRAY_CLASS = "ZeroNoiseTrayHostClass"
    HOTKEY_ID = 101
    HOTKEY_INSPECT_ID = 102

    def __init__(
        self,
        *,
        env: EnvOverrides | None = None,
        border_px: int = 5,
        core_client: Any = None,
        on_shutdown_requested: Any = None,
    ) -> None:
        self.env = env
        self.border_px = max(3, int(border_px))
        self._owns_client = core_client is None
        self._on_shutdown_requested = on_shutdown_requested
        self.client = core_client or CoreWorkerClient(
            worker_id="shell_heavy",
            role="shell",
            topics=["policy", "agent", "shell", "budget", "audit", "decisions", "config", "timer"],
            env=env,
        )
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._border_dirty = threading.Event()
        self._pet_dirty = threading.Event()
        self._tray_tip_dirty = threading.Event()

        self._frame_visible = True
        self._drawer_open = False
        self._filter_mode = "focus"
        self._agent_mode = "sleep"
        self._shell_theme = "newyear_glass"
        self._pet_visible = True
        self._pet_dock_y_ratio = 0.84
        self._pet_collapsed = False
        self._pet_widget_mode = "pet"
        self._timer_state: dict[str, Any] = {
            "phase": "idle",
            "running": False,
            "paused": False,
            "remaining_sec": 1500,
            "total_sec": 1500,
            "progress": 0.0,
            "formatted": "25:00",
        }
        self._local_only = False
        self._alert_count = 0
        self._frame_darkness = 0.75
        self._net_online = False

        self._hovered = False
        self._dragging = False
        self._drag_moved = False
        self._drag_start_y = 0
        self._drag_start_win_y = 0
        self._burst_until = 0.0
        self._phase = 0

        self._border_hwnds: list[int] = []
        self._pet_hwnd: int = 0
        self._tray_hwnd: int = 0
        self._tray_icon: ShellTrayIcon | None = None
        self._taskbar_created_msg: int = 0
        self._tray_balloon_shown: bool = False
        self._deck_was_seen_open: bool = False
        self._ui_thread_id: int = 0
        self._drawer_proc: subprocess.Popen[bytes] | None = None
        self._last_launch_ts: float = 0.0
        self._inspector_runner: NativeRegionInspectorOverlay | None = None
        self._inspector_thread: threading.Thread | None = None
        self._border_proc_ref: WNDPROC | None = None
        self._pet_proc_ref: WNDPROC | None = None
        self._tray_proc_ref: WNDPROC | None = None

        self._border_cache: dict[tuple[Any, ...], bytes] = {}
        self._pet_cache: dict[tuple[Any, ...], bytes] = {}

    def stop(self) -> None:
        self._stop.set()
        tid = self._ui_thread_id
        if tid and USER32 is not None:
            try:
                USER32.PostThreadMessageW(wintypes.DWORD(tid), WM_QUIT, 0, 0)
            except Exception:
                pass

    @staticmethod
    def _icon_path() -> Path:
        return resource_path("assets", "zeronoise.ico")

    def _tray_tooltip(self) -> str:
        with self._lock:
            mode = self._filter_mode
            net = self._net_online
            ts = dict(self._timer_state)
        mode_ru = "Пауза" if mode == "paused" else ("Баланс" if mode == "balanced" else "Фокус")
        net_ru = "Сеть: Вкл" if net else "Сеть: Выкл"
        phase = str(ts.get("phase") or "idle")
        timer_part = ""
        if phase != "idle":
            p_ru = "Перерыв" if phase == "break" else "Таймер"
            timer_part = f" · {p_ru} {ts.get('formatted', '00:00')}"
        return f"ZeroNoise — {mode_ru} · {net_ru}{timer_part}"[:120]

    def _request_full_shutdown(self) -> None:
        cb = self._on_shutdown_requested
        self.stop()
        if callable(cb):
            try:
                cb()
                return
            except Exception:
                pass

        def _post_quit() -> None:
            try:
                self.client.post("/api/app/shutdown", {})
            except Exception:
                pass

        threading.Thread(target=_post_quit, name="ZeroNoiseShutdownReq", daemon=True).start()

    def _show_context_menu(self, anchor_hwnd: int, *, include_pet_collapse: bool = False) -> None:
        with self._lock:
            is_paused = self._filter_mode == "paused"
            pet_vis = self._pet_visible
            pet_col = self._pet_collapsed
            widget_mode = self._pet_widget_mode
            net_on = self._net_online
            ts = dict(self._timer_state)
        t_phase = str(ts.get("phase") or "idle")
        t_running = bool(ts.get("running"))
        items: list[dict[str, Any]] = [
            {"id": _MENU_OPEN_DECK, "label": "Открыть ZeroNoise", "default": True},
            {"id": _MENU_EXPLORE, "label": "Режим исследования (Alt + ИИ)"},
            {"id": _MENU_TOGGLE_PAUSE, "label": "Продолжить фильтрацию" if is_paused else "Пауза фильтрации"},
            {"id": _MENU_TOGGLE_NET, "label": "Выключить сетевой перехват" if net_on else "Включить сетевой перехват"},
            {"separator": True},
            {
                "id": _MENU_TOGGLE_WIDGET_MODE,
                "label": "Показать питомца ИИ вместо таймера" if widget_mode == "timer" else "Показать таймер вместо питомца ИИ",
            },
            {"id": _MENU_TIMER_START_FOCUS, "label": "Старт таймера фокуса"},
            {"id": _MENU_TIMER_START_BREAK, "label": "Начать перерыв (пауза фильтра)"},
        ]
        if t_phase != "idle":
            items.append(
                {
                    "id": _MENU_TIMER_PAUSE_RESUME,
                    "label": "Пауза таймера" if t_running else "Продолжить таймер",
                }
            )
            items.append({"id": _MENU_TIMER_STOP, "label": "Сбросить таймер"})
        items.extend(
            [
                {"separator": True},
                {"id": _MENU_TOGGLE_PET_VIS, "label": "Скрыть виджет" if pet_vis else "Показать виджет"},
            ]
        )
        if include_pet_collapse:
            items.append(
                {
                    "id": _MENU_TOGGLE_PET_COLLAPSE,
                    "label": "Развернуть виджет" if pet_col else "Свернуть виджет в точку",
                }
            )
        items.extend(
            [
                {"separator": True},
                {"id": _MENU_QUIT_APP, "label": "Выйти из ZeroNoise"},
            ]
        )
        cmd = show_popup_menu(anchor_hwnd, items)
        self._handle_menu_command(cmd)

    def _handle_menu_command(self, cmd: int) -> None:
        if cmd == _MENU_OPEN_DECK:
            self._toggle_drawer(True)
        elif cmd == _MENU_EXPLORE:
            self._start_inspector()
            threading.Thread(
                target=lambda: self._safe_post("/api/inspector/session/start", {}),
                daemon=True,
            ).start()
        elif cmd == _MENU_TOGGLE_PAUSE:
            with self._lock:
                next_mode = "focus" if self._filter_mode == "paused" else "paused"
                self._filter_mode = next_mode
            self._border_dirty.set()
            self._pet_dirty.set()
            self._tray_tip_dirty.set()
            threading.Thread(
                target=lambda: self._safe_put("/api/policy", {"mode": next_mode}),
                daemon=True,
            ).start()
        elif cmd == _MENU_TOGGLE_NET:
            with self._lock:
                want_stop = self._net_online

            def _toggle_net() -> None:
                try:
                    res = self.client.post("/api/network/stop" if want_stop else "/api/network/start", {})
                    running = bool(res.get("running")) if isinstance(res, dict) else (not want_stop)
                    with self._lock:
                        self._net_online = running
                    self._tray_tip_dirty.set()
                except Exception:
                    pass

            threading.Thread(target=_toggle_net, name="ZeroNoiseTrayNet", daemon=True).start()
        elif cmd == _MENU_TOGGLE_PET_VIS:
            with self._lock:
                self._pet_visible = not self._pet_visible
                nxt = self._pet_visible
            self._pet_dirty.set()
            self._persist_pet_patch({"pet_visible": nxt})
        elif cmd == _MENU_TOGGLE_PET_COLLAPSE:
            with self._lock:
                self._pet_collapsed = not self._pet_collapsed
                nxt = self._pet_collapsed
            self._pet_dirty.set()
            self._persist_pet_patch({"pet_collapsed": nxt})
        elif cmd == _MENU_TOGGLE_WIDGET_MODE:
            with self._lock:
                nxt = "pet" if self._pet_widget_mode == "timer" else "timer"
                self._pet_widget_mode = nxt
            self._pet_dirty.set()
            self._persist_pet_patch({"pet_widget_mode": nxt})
        elif cmd == _MENU_TIMER_START_FOCUS:
            threading.Thread(
                target=lambda: self._safe_post("/api/timer/action", {"action": "start_focus"}),
                daemon=True,
            ).start()
        elif cmd == _MENU_TIMER_START_BREAK:
            threading.Thread(
                target=lambda: self._safe_post("/api/timer/action", {"action": "start_break"}),
                daemon=True,
            ).start()
        elif cmd == _MENU_TIMER_PAUSE_RESUME:
            threading.Thread(
                target=lambda: self._safe_post("/api/timer/action", {"action": "toggle_pause"}),
                daemon=True,
            ).start()
        elif cmd == _MENU_TIMER_STOP:
            threading.Thread(
                target=lambda: self._safe_post("/api/timer/action", {"action": "stop"}),
                daemon=True,
            ).start()
        elif cmd == _MENU_QUIT_APP:
            self._request_full_shutdown()

    def _safe_post(self, path: str, payload: dict[str, Any]) -> None:
        try:
            self.client.post(path, payload)
        except Exception:
            pass

    def _safe_put(self, path: str, payload: dict[str, Any]) -> None:
        try:
            self.client.put(path, payload)
        except Exception:
            pass

    def _create_tray_window(self) -> None:
        assert USER32 is not None
        hwnd = int(
            USER32.CreateWindowExW(
                WS_EX_TOOLWINDOW,
                self.TRAY_CLASS,
                "ZeroNoise",
                WS_POPUP,
                0,
                0,
                0,
                0,
                None,
                None,
                None,
                None,
            )
            or 0
        )
        if hwnd:
            self._tray_hwnd = hwnd
            USER32.RegisterHotKey(wintypes.HWND(hwnd), self.HOTKEY_ID, MOD_CONTROL | MOD_ALT, ord("Z"))
            USER32.RegisterHotKey(wintypes.HWND(hwnd), self.HOTKEY_INSPECT_ID, MOD_CONTROL | MOD_ALT, ord("X"))
            tray = ShellTrayIcon(
                hwnd=hwnd,
                callback_msg=WM_TRAY_ICON,
                icon_path=self._icon_path(),
                tooltip=self._tray_tooltip(),
            )
            tray.add()
            self._tray_icon = tray

    def _pet_size(self) -> int:
        with self._lock:
            return 28 if self._pet_collapsed else 84

    def _pet_coords(self) -> tuple[int, int, int]:
        left, top, right, bottom = get_work_area()
        size = self._pet_size()
        margin_x = 12
        px = max(left + 8, right - size - margin_x)
        span = max(40, (bottom - top) - size - 24)
        with self._lock:
            ratio = max(0.05, min(0.95, float(self._pet_dock_y_ratio)))
        py = top + 12 + int(span * ratio)
        return px, py, size

    def _create_borders(self) -> None:
        assert USER32 is not None
        left, top, right, bottom = get_work_area()
        w = max(200, right - left)
        h = max(200, bottom - top)
        t = self.border_px

        rects = (
            (left, top, w, t),
            (left, bottom - t, w, t),
            (left, top, t, h),
            (right - t, top, t, h),
        )
        ex = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
        for idx, (rx, ry, rw, rh) in enumerate(rects):
            hwnd = int(
                USER32.CreateWindowExW(
                    ex,
                    self.BORDER_CLASS,
                    f"ZeroNoiseBorder_{idx}",
                    WS_POPUP,
                    rx,
                    ry,
                    rw,
                    rh,
                    None,
                    None,
                    None,
                    None,
                )
                or 0
            )
            if hwnd:
                set_exclude_from_capture(hwnd)
                self._border_hwnds.append(hwnd)

    def _paint_borders(self) -> None:
        if USER32 is None or not self._border_hwnds:
            return
        with self._lock:
            visible = self._frame_visible and self._shell_theme != "off"
            f_mode = self._filter_mode
            a_mode = self._agent_mode
            theme = self._shell_theme
            local_only = self._local_only
            darkness = self._frame_darkness

        if not visible:
            for hwnd in self._border_hwnds:
                USER32.ShowWindow(wintypes.HWND(hwnd), SW_HIDE)
            return

        left, top, right, bottom = get_work_area()
        w = max(200, right - left)
        h = max(200, bottom - top)
        t = self.border_px
        specs = (
            ("top", left, top, w, t),
            ("bottom", left, bottom - t, w, t),
            ("left", left, top, t, h),
            ("right", right - t, top, t, h),
        )
        for hwnd, (edge, rx, ry, rw, rh) in zip(self._border_hwnds, specs):
            cache_key = (edge, rw, rh, theme, f_mode, a_mode, local_only, round(darkness, 2))
            bgra = self._border_cache.get(cache_key)
            if bgra is None:
                if len(self._border_cache) > 16:
                    self._border_cache.clear()
                bgra = render_glass_border_strip_bgra(
                    rw,
                    rh,
                    edge=edge,
                    theme=theme,
                    filter_mode=f_mode,
                    agent_mode=a_mode,
                    local_only=local_only,
                    darkness=darkness,
                )
                self._border_cache[cache_key] = bgra
            update_layered_window_bgra(hwnd, rx, ry, rw, rh, bgra)
            USER32.ShowWindow(wintypes.HWND(hwnd), SW_SHOWNOACTIVATE)

    def _create_pet_window(self) -> None:
        assert USER32 is not None
        px, py, size = self._pet_coords()
        ex = WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
        hwnd = int(
            USER32.CreateWindowExW(
                ex,
                self.PET_CLASS,
                "ZeroNoiseMascotPet",
                WS_POPUP,
                px,
                py,
                size,
                size,
                None,
                None,
                None,
                None,
            )
            or 0
        )
        if hwnd:
            set_exclude_from_capture(hwnd)
            self._pet_hwnd = hwnd
            self._paint_pet()

    def _current_pet_state(self) -> str:
        now = time.monotonic()
        with self._lock:
            if now < self._burst_until:
                return "blocked_burst"
            if self._local_only:
                return "local_only"
            if self._alert_count > 0:
                return "fp_alert"
            if self._filter_mode == "focus":
                return "focus"
            return "sleep"

    def _paint_pet(self) -> None:
        if USER32 is None or not self._pet_hwnd:
            return
        with self._lock:
            visible = self._pet_visible
            theme = self._shell_theme
            collapsed = self._pet_collapsed
            hovered = self._hovered
            alerts = self._alert_count
            phase = self._phase % 12
            widget_mode = self._pet_widget_mode
            t_state = dict(self._timer_state)
        if not visible:
            USER32.ShowWindow(wintypes.HWND(self._pet_hwnd), SW_HIDE)
            return

        px, py, size = self._pet_coords()
        if widget_mode == "timer":
            t_phase = str(t_state.get("phase") or "idle")
            rem_sec = int(t_state.get("remaining_sec") or 0)
            prog = float(t_state.get("progress") or 0.0)
            t_paused = bool(t_state.get("paused"))
            cache_key: tuple[Any, ...] = (
                "timer",
                size,
                t_phase,
                rem_sec,
                round(prog, 2),
                t_paused,
                hovered,
                collapsed,
            )
            bgra = self._pet_cache.get(cache_key)
            if bgra is None:
                if len(self._pet_cache) > 96:
                    self._pet_cache.clear()
                bgra = render_timer_widget_bgra(
                    size,
                    phase=t_phase,
                    remaining_sec=rem_sec,
                    progress=prog,
                    paused=t_paused,
                    hovered=hovered,
                    collapsed=collapsed,
                )
                self._pet_cache[cache_key] = bgra
        else:
            state = self._current_pet_state()
            cache_key = ("pet", size, state, theme, phase, hovered, alerts > 0, collapsed)
            bgra = self._pet_cache.get(cache_key)
            if bgra is None:
                if len(self._pet_cache) > 96:
                    self._pet_cache.clear()
                bgra = render_mascot_bgra(
                    size,
                    state=state,
                    theme=theme,
                    phase=phase,
                    hovered=hovered,
                    alert_count=alerts,
                    collapsed=collapsed,
                )
                self._pet_cache[cache_key] = bgra
        update_layered_window_bgra(self._pet_hwnd, px, py, size, size, bgra)
        USER32.ShowWindow(wintypes.HWND(self._pet_hwnd), SW_SHOWNOACTIVATE)

    @staticmethod
    def _clean_edge_crash_state(profile_dir: Path) -> None:
        """Clears stale Edge crash-restore sessions so only one Command Deck window ever opens."""
        default_dir = profile_dir / "Default"
        sessions_dir = default_dir / "Sessions"
        if sessions_dir.exists():
            for child in sessions_dir.iterdir():
                try:
                    if child.is_file():
                        child.unlink(missing_ok=True)
                except Exception:
                    pass
        prefs_path = default_dir / "Preferences"
        if prefs_path.exists():
            try:
                prefs = json.loads(prefs_path.read_text(encoding="utf-8"))
                if isinstance(prefs, dict):
                    prof = prefs.setdefault("profile", {})
                    if isinstance(prof, dict):
                        prof["exit_type"] = "Normal"
                        prof["exited_cleanly"] = True
                    prefs_path.write_text(json.dumps(prefs, ensure_ascii=False), encoding="utf-8")
            except Exception:
                pass

    def _find_deck_hwnd(self) -> int:
        return find_window_by_title_substring(
            "ZeroNoise Deck",
            exclude_pid=os.getpid(),
            process_name="msedge.exe",
        )

    def _toggle_drawer(self, target_state: bool | None = None) -> None:
        with self._lock:
            next_state = (not self._drawer_open) if target_state is None else bool(target_state)
            self._drawer_open = next_state

        if next_state:
            self._open_drawer_window()
        else:
            self._close_drawer_window(graceful_close=False)

        try:
            self.client.put("/api/agent/config", {"drawer_open": next_state})
        except Exception:
            pass

    def _open_drawer_window(self) -> None:
        win_x, win_y, deck_w, deck_h = compute_centered_deck_rect(get_work_area())
        ico_path = self._icon_path()
        existing_hwnd = self._find_deck_hwnd()
        if existing_hwnd:
            set_window_icon(existing_hwnd, ico_path)
            position_and_focus_window(existing_hwnd, win_x, win_y, deck_w, deck_h, resize=False)
            self._deck_was_seen_open = True
            return
        now = time.monotonic()
        if (now - self._last_launch_ts) < 2.5:
            return
        edge = find_edge_executable()
        if not edge:
            return

        profile_dir = self.client.cfg_mgr.data_dir / "shell_edge_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        self._clean_edge_crash_state(profile_dir)

        url = f"{self.client.base_http}/shell"
        self._last_launch_ts = now
        self._drawer_proc = subprocess.Popen(
            [
                edge,
                f"--app={url}",
                f"--user-data-dir={profile_dir}",
                f"--window-position={win_x},{win_y}",
                f"--window-size={deck_w},{deck_h}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-session-crashed-bubble",
                "--disable-features=msEdgeSidebarV2",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        def _center_after_launch() -> None:
            for _ in range(25):
                if self._stop.is_set():
                    return
                time.sleep(0.15)
                hwnd = self._find_deck_hwnd()
                if hwnd:
                    set_window_icon(hwnd, ico_path)
                    position_and_focus_window(hwnd, win_x, win_y, deck_w, deck_h, resize=True)
                    self._deck_was_seen_open = True
                    return

        threading.Thread(target=_center_after_launch, name="ZeroNoiseDeckCenter", daemon=True).start()

    def _close_drawer_window(self, *, graceful_close: bool = False) -> None:
        hwnds = find_all_windows_by_title_substring(
            "ZeroNoise Deck",
            exclude_pid=os.getpid(),
            process_name="msedge.exe",
        )
        for hwnd in hwnds:
            if graceful_close:
                close_window_gracefully(hwnd)
            else:
                minimize_window(hwnd)
        if graceful_close:
            proc = self._drawer_proc
            self._drawer_proc = None
            if proc is not None and proc.poll() is None:
                try:
                    proc.wait(timeout=0.9)
                except Exception:
                    try:
                        proc.terminate()
                        proc.wait(timeout=0.8)
                    except Exception:
                        pass

    def _start_inspector(self) -> None:
        with self._lock:
            if self._inspector_thread is not None and self._inspector_thread.is_alive():
                return
            shared_client = self.client if hasattr(self.client, "container") else None
            runner = NativeRegionInspectorOverlay(env=self.env, core_client=shared_client)
            self._inspector_runner = runner
            t = threading.Thread(target=runner.run, name="ZeroNoiseRegionInspector", daemon=True)
            self._inspector_thread = t
            t.start()

    def _stop_inspector(self) -> None:
        with self._lock:
            runner = self._inspector_runner
            t = self._inspector_thread
            self._inspector_runner = None
            self._inspector_thread = None
        if runner is not None:
            runner.stop()
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2.0)

    def _persist_pet_patch(self, patch: dict[str, Any]) -> None:
        def _send() -> None:
            try:
                self.client.put("/api/agent/config", patch)
            except Exception:
                pass

        threading.Thread(target=_send, daemon=True).start()

    def _on_hub_event(self, ev: dict[str, Any]) -> None:
        etype = str(ev.get("type", ""))
        payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
        with self._lock:
            if etype == "hub.snapshot":
                pol = payload.get("policy") if isinstance(payload.get("policy"), dict) else {}
                ag = payload.get("agent") if isinstance(payload.get("agent"), dict) else {}
                bud = payload.get("budget") if isinstance(payload.get("budget"), dict) else {}
                workers = payload.get("workers") if isinstance(payload.get("workers"), list) else []
                self._filter_mode = str(pol.get("mode", self._filter_mode))
                self._agent_mode = str(ag.get("mode", self._agent_mode))
                self._frame_visible = bool(ag.get("frame_visible", self._frame_visible))
                self._drawer_open = bool(ag.get("drawer_open", self._drawer_open))
                self._shell_theme = "newyear_glass"
                self._pet_visible = bool(ag.get("pet_visible", self._pet_visible))
                self._pet_dock_y_ratio = float(ag.get("pet_dock_y_ratio", self._pet_dock_y_ratio))
                self._pet_collapsed = bool(ag.get("pet_collapsed", self._pet_collapsed))
                self._pet_widget_mode = "timer" if ag.get("pet_widget_mode") == "timer" else "pet"
                if isinstance(payload.get("timer"), dict) and payload["timer"]:
                    self._timer_state = dict(payload["timer"])
                self._local_only = bool(bud.get("local_only_active", self._local_only))
                self._net_online = any(
                    isinstance(w, dict) and w.get("worker_id") == "network_mitm" and w.get("status") == "online"
                    for w in workers
                )
                win = payload.get("windows") if isinstance(payload.get("windows"), dict) else {}
                if win.get("mask_darkness") is not None:
                    self._frame_darkness = max(0.0, min(1.0, float(win["mask_darkness"])))
                self._border_dirty.set()
                self._pet_dirty.set()
                self._tray_tip_dirty.set()
            elif etype == "config.updated" and payload.get("section") == "windows":
                cfg = payload.get("config") if isinstance(payload.get("config"), dict) else {}
                if cfg.get("mask_darkness") is not None:
                    self._frame_darkness = max(0.0, min(1.0, float(cfg["mask_darkness"])))
                self._border_dirty.set()
            elif etype == "policy.updated":
                self._filter_mode = str(payload.get("mode", self._filter_mode))
                self._border_dirty.set()
                self._pet_dirty.set()
                self._tray_tip_dirty.set()
            elif etype == "worker.registered" and payload.get("worker_id") == "network_mitm":
                self._net_online = True
                self._tray_tip_dirty.set()
            elif etype == "worker.offline" and payload.get("worker_id") == "network_mitm":
                self._net_online = False
                self._tray_tip_dirty.set()
            elif etype in {"budget.updated", "budget.exhausted"}:
                self._local_only = bool(payload.get("local_only_active", etype == "budget.exhausted"))
                self._border_dirty.set()
                self._pet_dirty.set()
            elif etype == "audit.fp_updated":
                self._alert_count = int(payload.get("suspicious_count", 0))
                self._pet_dirty.set()
            elif etype == "audit.fp_resolved":
                self._alert_count = max(0, self._alert_count - 1)
                self._pet_dirty.set()
            elif etype == "decision.blocked":
                self._burst_until = time.monotonic() + 1.8
                self._pet_dirty.set()
            elif etype == "agent.config_updated":
                self._agent_mode = str(payload.get("mode", self._agent_mode))
                self._frame_visible = bool(payload.get("frame_visible", self._frame_visible))
                self._shell_theme = "newyear_glass"
                self._pet_visible = bool(payload.get("pet_visible", self._pet_visible))
                if "pet_dock_y_ratio" in payload:
                    self._pet_dock_y_ratio = float(payload["pet_dock_y_ratio"])
                if "pet_collapsed" in payload:
                    self._pet_collapsed = bool(payload["pet_collapsed"])
                if "pet_widget_mode" in payload:
                    self._pet_widget_mode = "timer" if payload["pet_widget_mode"] == "timer" else "pet"
                want_drawer = bool(payload.get("drawer_open", self._drawer_open))
                if not want_drawer and self._drawer_open:
                    self._drawer_open = False
                    self._close_drawer_window(graceful_close=False)
                elif want_drawer and (not self._drawer_open or not self._find_deck_hwnd()):
                    self._drawer_open = True
                    self._open_drawer_window()
                self._border_dirty.set()
                self._pet_dirty.set()
            elif etype in {"timer.updated", "timer.phase_changed"}:
                if payload:
                    self._timer_state = dict(payload)
                self._pet_dirty.set()
                self._tray_tip_dirty.set()
            elif etype == "drawer.toggle":
                want = bool(payload.get("open", False))
                self._drawer_open = want
                if not want:
                    self._close_drawer_window(graceful_close=False)
                else:
                    self._open_drawer_window()
            elif etype == "inspector.start":
                self._start_inspector()
            elif etype in {"inspector.stop", "inspector.stopped"}:
                self._stop_inspector()
                hwnd = self._find_deck_hwnd()
                if hwnd:
                    focus_window(hwnd)

    def run(self, *, duration_sec: float | None = None) -> None:
        if USER32 is None:
            return
        enable_per_monitor_dpi_v2()
        self._ui_thread_id = int(ctypes.windll.kernel32.GetCurrentThreadId())
        self._taskbar_created_msg = int(USER32.RegisterWindowMessageW("TaskbarCreated") or 0)

        def _border_proc(hwnd, msg, wp, lp):
            if msg == WM_NCHITTEST:
                return HTTRANSPARENT
            if msg == WM_DESTROY:
                return 0
            return USER32.DefWindowProcW(hwnd, msg, wp, lp)

        def _tray_proc(hwnd, msg, wp, lp):
            if self._taskbar_created_msg and msg == self._taskbar_created_msg:
                if self._tray_icon is not None:
                    self._tray_icon.add()
                return 0
            if msg == WM_TRAY_ICON:
                ev_id = int(lp) & 0xFFFF
                if ev_id in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    self._toggle_drawer(True)
                    return 0
                if ev_id in (WM_RBUTTONUP, WM_CONTEXTMENU):
                    self._show_context_menu(hwnd, include_pet_collapse=False)
                    return 0
                return 0
            if msg == WM_HOTKEY and wp == self.HOTKEY_ID:
                self._toggle_drawer()
                return 0
            if msg == WM_HOTKEY and wp == self.HOTKEY_INSPECT_ID:
                self._start_inspector()
                threading.Thread(
                    target=lambda: self._safe_post("/api/inspector/session/start", {}),
                    daemon=True,
                ).start()
                return 0
            if msg in (WM_CLOSE, WM_QUERYENDSESSION, WM_ENDSESSION):
                self._request_full_shutdown()
                return 1 if msg == WM_QUERYENDSESSION else 0
            if msg == WM_DESTROY:
                return 0
            return USER32.DefWindowProcW(hwnd, msg, wp, lp)

        def _pet_proc(hwnd, msg, wp, lp):
            if msg == WM_NCHITTEST:
                return HTCLIENT
            if msg == WM_LBUTTONDOWN:
                pt = POINT()
                USER32.GetCursorPos(ctypes.byref(pt))
                self._dragging = True
                self._drag_moved = False
                self._drag_start_y = int(pt.y)
                _, top, _, bottom = get_work_area()
                size = self._pet_size()
                span = max(40, (bottom - top) - size - 24)
                self._drag_start_win_y = top + 12 + int(span * self._pet_dock_y_ratio)
                USER32.SetCapture(wintypes.HWND(hwnd))
                return 0
            if msg == WM_MOUSEMOVE:
                if not self._hovered:
                    self._hovered = True
                    tme = TRACKMOUSEEVENT(ctypes.sizeof(TRACKMOUSEEVENT), TME_LEAVE, wintypes.HWND(hwnd), 0)
                    USER32.TrackMouseEvent(ctypes.byref(tme))
                    self._pet_dirty.set()
                if self._dragging:
                    pt = POINT()
                    USER32.GetCursorPos(ctypes.byref(pt))
                    dy = int(pt.y) - self._drag_start_y
                    if abs(dy) >= 5:
                        self._drag_moved = True
                    if self._drag_moved:
                        _, top, _, bottom = get_work_area()
                        size = self._pet_size()
                        span = max(40, (bottom - top) - size - 24)
                        new_y = max(top + 12, min(bottom - size - 12, self._drag_start_win_y + dy))
                        self._pet_dock_y_ratio = max(0.05, min(0.95, (new_y - (top + 12)) / span))
                        self._pet_dirty.set()
                return 0
            if msg == WM_MOUSELEAVE:
                if self._hovered:
                    self._hovered = False
                    self._pet_dirty.set()
                return 0
            if msg == WM_LBUTTONUP:
                was_dragged = self._drag_moved
                if self._dragging:
                    self._dragging = False
                    self._drag_moved = False
                    USER32.ReleaseCapture()
                if was_dragged:
                    self._persist_pet_patch({"pet_dock_y_ratio": round(self._pet_dock_y_ratio, 3)})
                else:
                    self._toggle_drawer()
                return 0
            if msg == WM_RBUTTONUP:
                self._show_context_menu(hwnd, include_pet_collapse=True)
                return 0
            if msg == WM_MBUTTONUP:
                with self._lock:
                    nxt = "pet" if self._pet_widget_mode == "timer" else "timer"
                    self._pet_widget_mode = nxt
                self._pet_dirty.set()
                self._persist_pet_patch({"pet_widget_mode": nxt})
                return 0
            if msg == WM_DESTROY:
                return 0
            return USER32.DefWindowProcW(hwnd, msg, wp, lp)

        self._border_proc_ref = WNDPROC(_border_proc)
        self._pet_proc_ref = WNDPROC(_pet_proc)
        self._tray_proc_ref = WNDPROC(_tray_proc)
        register_window_class(self.BORDER_CLASS, self._border_proc_ref)
        register_window_class(self.PET_CLASS, self._pet_proc_ref)
        register_window_class(self.TRAY_CLASS, self._tray_proc_ref)

        self._create_tray_window()
        self._create_borders()
        self._paint_borders()
        self._create_pet_window()

        ws_thread = threading.Thread(
            target=lambda: asyncio.run(
                self.client.run_ws_loop(on_event=self._on_hub_event, stop_event=self._stop)
            ),
            name="ZeroNoiseShellWS",
            daemon=True,
        )
        ws_thread.start()

        deadline = (time.monotonic() + float(duration_sec)) if duration_sec else None
        msg = MSG()
        last_anim = time.monotonic()
        last_deck_poll = time.monotonic()
        try:
            while not self._stop.is_set():
                now = time.monotonic()
                if deadline is not None and now >= deadline:
                    break
                if self._border_dirty.is_set():
                    self._border_dirty.clear()
                    self._paint_borders()

                if self._tray_tip_dirty.is_set():
                    self._tray_tip_dirty.clear()
                    if self._tray_icon is not None:
                        self._tray_icon.update_tip(self._tray_tooltip())

                # Detect Deck closed via [X] -> mark drawer_open=False and inform once via tray balloon
                if (now - last_deck_poll) >= 0.85:
                    last_deck_poll = now
                    if self._deck_was_seen_open and not self._find_deck_hwnd():
                        self._deck_was_seen_open = False
                        with self._lock:
                            self._drawer_open = False
                        if not self._tray_balloon_shown and self._tray_icon is not None:
                            self._tray_balloon_shown = True
                            self._tray_icon.show_balloon(
                                "ZeroNoise работает в трее",
                                "Фильтрация активна. Нажмите ПКМ по иконке в трее → «Выйти из ZeroNoise», чтобы закрыть полностью.",
                            )

                # Gentle breathing: ~1.2 FPS at rest, ~10 FPS on hover/burst (skipped in timer mode unless hovered)
                anim_interval = 0.10 if (self._hovered or now < self._burst_until) else 0.85
                if (now - last_anim) >= anim_interval:
                    last_anim = now
                    if self._pet_widget_mode != "timer":
                        self._phase = (self._phase + 1) % 12
                        self._pet_dirty.set()

                if self._pet_dirty.is_set():
                    self._pet_dirty.clear()
                    self._paint_pet()

                while USER32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
                    if msg.message == WM_QUIT:
                        self._stop.set()
                        break
                    USER32.TranslateMessage(ctypes.byref(msg))
                    USER32.DispatchMessageW(ctypes.byref(msg))
                time.sleep(0.03)
        except KeyboardInterrupt:
            pass
        finally:
            self._ui_thread_id = 0
            self._stop.set()
            if self._tray_icon is not None:
                self._tray_icon.remove()
                self._tray_icon = None
            self._stop_inspector()
            self._close_drawer_window(graceful_close=True)
            if self._tray_hwnd:
                USER32.UnregisterHotKey(wintypes.HWND(self._tray_hwnd), self.HOTKEY_ID)
                USER32.UnregisterHotKey(wintypes.HWND(self._tray_hwnd), self.HOTKEY_INSPECT_ID)
                USER32.DestroyWindow(wintypes.HWND(self._tray_hwnd))
                self._tray_hwnd = 0
            if self._pet_hwnd:
                USER32.DestroyWindow(wintypes.HWND(self._pet_hwnd))
                self._pet_hwnd = 0
            for hwnd in self._border_hwnds:
                USER32.DestroyWindow(wintypes.HWND(hwnd))
            self._border_hwnds.clear()
            if self._owns_client:
                self.client.close()
