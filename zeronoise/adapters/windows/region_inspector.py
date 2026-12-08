"""Pro Non-blocking Hold-Alt + Alt+Wheel Win32 Visual Block Explorer («Исследование»)."""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import os
import queue
import threading
import time
from typing import Any

from zeronoise.adapters.windows.system_workers import DwmWindowCapturer, UiaComReader
from zeronoise.adapters.windows.win32_common import (
    CoreWorkerClient,
    HOOKPROC,
    HTTRANSPARENT,
    MSG,
    MSLLHOOKSTRUCT,
    POINT,
    SW_HIDE,
    SW_SHOWNOACTIVATE,
    USER32,
    VK_ESCAPE,
    VK_MENU,
    WH_MOUSE_LL,
    WM_DESTROY,
    WM_LBUTTONDOWN,
    WM_LBUTTONUP,
    WM_MOUSEMOVE,
    WM_MOUSEWHEEL,
    WM_NCHITTEST,
    WM_QUIT,
    WM_RBUTTONUP,
    WNDPROC,
    WS_EX_LAYERED,
    WS_EX_NOACTIVATE,
    WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST,
    WS_EX_TRANSPARENT,
    WS_POPUP,
    crop_and_downscale_bgra,
    enable_per_monitor_dpi_v2,
    encode_bgra_to_png,
    find_window_at_point,
    get_foreground_hwnd,
    get_virtual_screen_rect,
    is_key_down,
    move_window_noactivate,
    register_window_class,
    render_text_badge_bgra,
    set_exclude_from_capture,
    update_layered_window_bgra,
)
from zeronoise.config import EnvOverrides


def _premul_bgra(r: int, g: int, b: int, alpha: int) -> bytes:
    a = max(0, min(255, int(alpha)))
    return bytes(((b * a) // 255, (g * a) // 255, (r * a) // 255, a))


def _draw_rect_outline(
    buf: bytearray,
    buf_w: int,
    buf_h: int,
    rect: tuple[int, int, int, int],
    *,
    fill_px: bytes,
    border_px_val: bytes,
    thickness: int = 3,
) -> None:
    rx, ry, rw, rh = rect
    x0 = max(0, min(buf_w - 1, int(rx)))
    y0 = max(0, min(buf_h - 1, int(ry)))
    x1 = max(x0 + 1, min(buf_w, int(rx + rw)))
    y1 = max(y0 + 1, min(buf_h, int(ry + rh)))
    cw = x1 - x0
    ch = y1 - y0
    if cw <= 0 or ch <= 0:
        return
    stride = buf_w * 4
    fill_row = fill_px * cw
    border_row = border_px_val * cw
    t = max(1, min(thickness, cw // 2, ch // 2))
    side_px = border_px_val * t
    inner_fill = fill_px * max(0, cw - 2 * t)
    mid_row = side_px + inner_fill + side_px

    for yy in range(y0, y1):
        off = yy * stride + x0 * 4
        if yy < y0 + t or yy >= y1 - t:
            buf[off : off + cw * 4] = border_row
        elif cw >= 2 * t:
            buf[off : off + cw * 4] = mid_row
        else:
            buf[off : off + cw * 4] = fill_row


def render_selection_box_bgra(
    w: int,
    h: int,
    *,
    border_rgb: tuple[int, int, int] = (56, 189, 248),
    fill_rgb: tuple[int, int, int] = (14, 34, 64),
    fill_alpha: int = 44,
    thickness: int = 3,
    label: str = "",
) -> bytes:
    """Renders a per-block lightweight transparent outline box in one fast byte-slice pass."""
    w = max(16, int(w))
    h = max(16, int(h))
    border_px = _premul_bgra(border_rgb[0], border_rgb[1], border_rgb[2], 255)
    fill_px = _premul_bgra(fill_rgb[0], fill_rgb[1], fill_rgb[2], fill_alpha)
    t = max(1, min(int(thickness), w // 2, h // 2))
    border_row = border_px * w
    mid_row = (border_px * t) + (fill_px * max(0, w - 2 * t)) + (border_px * t)
    top_h = min(t, h)
    bot_h = min(t, max(0, h - top_h))
    mid_h = max(0, h - top_h - bot_h)
    buf = bytearray((border_row * top_h) + (mid_row * mid_h) + (border_row * bot_h))

    # Crisp corner L-brackets in white/gold contrast
    corner_len = min(14, max(4, min(w, h) // 4))
    accent_px = _premul_bgra(240, 249, 255, 255)
    accent_span = accent_px * corner_len
    stride = w * 4
    corner_bytes = corner_len * 4
    for y in range(min(3, h)):
        off_l = y * stride
        buf[off_l : off_l + corner_bytes] = accent_span
        off_r = y * stride + (w - corner_len) * 4
        buf[off_r : off_r + corner_bytes] = accent_span
    for y in range(max(0, h - 3), h):
        off_l = y * stride
        buf[off_l : off_l + corner_bytes] = accent_span
        off_r = y * stride + (w - corner_len) * 4
        buf[off_r : off_r + corner_bytes] = accent_span

    if label and w >= 90 and h >= 26:
        badge_w = min(w - 8, 280)
        badge_h = min(22, h - 6)
        badge = render_text_badge_bgra(
            badge_w,
            badge_h,
            label,
            bg_rgb=(10, 20, 38),
            bg_alpha=215,
            border_rgb=border_rgb,
            font_px=12,
            border_px=1,
            center=False,
        )
        badge_stride = badge_w * 4
        for by in range(badge_h):
            src_off = by * badge_stride
            dst_off = (by + 3) * stride + 3 * 4
            buf[dst_off : dst_off + badge_stride] = badge[src_off : src_off + badge_stride]

    return bytes(buf)


class NativeRegionInspectorOverlay:
    """Non-blocking Hold-Alt + Alt+Wheel visual block explorer highlighting each UI element."""

    CLASS_NAME = "ZeroNoiseRegionInspectorClass"

    def __init__(self, *, env: EnvOverrides | None = None, core_client: CoreWorkerClient | None = None) -> None:
        self.env = env
        self._stop = threading.Event()
        self._dirty = threading.Event()
        self._state_lock = threading.RLock()
        self._hud_hwnd: int = 0
        self._hover_hwnd: int = 0
        self._pick_hwnds: list[int] = []
        self._wnd_proc_ref: WNDPROC | None = None
        self._mouse_hook_ref: HOOKPROC | None = None
        self._mouse_hook_handle: int = 0

        self._vx = 0
        self._vy = 0
        self._vw = 1920
        self._vh = 1080

        self._alt_held = False
        self._dragging = False
        self._drag_x0 = 0
        self._drag_y0 = 0
        self._drag_x1 = 0
        self._drag_y1 = 0

        self._cursor_x = 0
        self._cursor_y = 0
        self._probe_x = -99999
        self._probe_y = -99999
        self._last_probe_ts = 0.0
        self._probe_busy = False
        self._probe_wake = threading.Event()
        self._probe_req_xy: tuple[int, int] | None = None
        self._hud_cache_key: tuple[int, str, bool] | None = None
        self._hud_cache_bgra: bytes | None = None
        self._hud_pos: tuple[int, int] | None = None
        self._hover_paint_sig: tuple[int, int, str] | None = None
        self._hover_pos: tuple[int, int] | None = None
        self._hover_visible: bool = False
        self._pick_paint_state: dict[int, tuple[tuple[str, int, int], tuple[int, int], bool]] = {}
        self._hook_thread_id: int = 0
        self._capture_queue: queue.Queue[tuple[int, int, int, int, bool] | None] = queue.Queue(maxsize=16)

        # Chain of UIA ancestor blocks at cursor for Alt+Wheel zoom in/out
        self._hover_target: Any = None
        self._hover_chain: list[dict[str, Any]] = []
        self._chain_depth_idx: int = 0
        self._scale_factor: float = 1.0

        # Picked items: {"hwnd": int, "rect": (sx, sy, sw, sh), "label": str}
        self._picked_blocks: list[dict[str, Any]] = []
        self._pending_click: tuple[int, int, int, int, bool] | None = None
        self._last_paint_ts = 0.0
        self._stopped_via_escape = False
        self._owns_client = core_client is None
        self._client = core_client or CoreWorkerClient(
            worker_id="region_inspector",
            role="inspector",
            topics=["shell"],
            env=env,
        )

    def stop(self) -> None:
        self._stop.set()
        self._probe_wake.set()
        try:
            self._capture_queue.put_nowait(None)
        except Exception:
            pass
        if USER32 is not None and self._hook_thread_id:
            try:
                USER32.PostThreadMessageW(wintypes.DWORD(self._hook_thread_id), WM_QUIT, 0, 0)
            except Exception:
                pass

    def _create_tool_hwnd(self, title: str) -> int:
        assert USER32 is not None
        ex = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
        hwnd = int(
            USER32.CreateWindowExW(
                ex,
                self.CLASS_NAME,
                title,
                WS_POPUP,
                self._vx,
                self._vy,
                160,
                34,
                None,
                None,
                None,
                None,
            )
            or 0
        )
        if hwnd:
            set_exclude_from_capture(hwnd)
        return hwnd

    @staticmethod
    def _is_zeronoise_window(title: str) -> bool:
        return "zeronoise" in (title or "").lower()

    @classmethod
    def _build_selectable_chain(
        cls,
        target_bbox: Any,
        raw_chain: list[dict[str, Any]],
        cursor_x: int,
        cursor_y: int,
    ) -> list[dict[str, Any]]:
        """Filters oversized near-fullscreen UIA panes and synthesizes cursor-centered levels when needed."""
        wb = target_bbox
        win_w = max(48, int(getattr(wb, "w", 0) or 0))
        win_h = max(24, int(getattr(wb, "h", 0) or 0))
        win_x = int(getattr(wb, "x", 0) or 0)
        win_y = int(getattr(wb, "y", 0) or 0)
        win_area = max(1, win_w * win_h)

        filtered: list[dict[str, Any]] = []
        seen_keys: set[tuple[int, int, int, int]] = set()
        hint_name = ""

        for item in raw_chain or []:
            if not isinstance(item, dict):
                continue
            if not hint_name and item.get("name"):
                hint_name = str(item["name"]).replace("\n", " ").strip()[:80]
            box = item.get("bbox")
            if not isinstance(box, dict):
                continue
            bw = int(box.get("w", 0))
            bh = int(box.get("h", 0))
            if bw < 24 or bh < 18:
                continue
            near_full_win = (bw >= win_w - 8 and bh >= win_h - 8) or ((bw * bh) > int(win_area * 0.78))
            if near_full_win:
                continue
            bx = max(win_x, min(win_x + win_w - bw, int(box.get("x", win_x))))
            by = max(win_y, min(win_y + win_h - bh, int(box.get("y", win_y))))
            key = (bx // 8, by // 8, bw // 8, bh // 8)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            copy_item = dict(item)
            copy_item["bbox"] = {"x": bx, "y": by, "w": bw, "h": bh}
            filtered.append(copy_item)

        if len(filtered) < 2:
            specs = [
                (
                    "Сообщение / карточка",
                    min(460, max(160, int(win_w * 0.52))),
                    min(110, max(54, int(win_h * 0.13))),
                ),
                (
                    "Группа сообщений",
                    min(540, max(220, int(win_w * 0.62))),
                    min(270, max(120, int(win_h * 0.30))),
                ),
                (
                    "Лента / колонка",
                    min(620, max(280, int(win_w * 0.66))),
                    min(540, max(240, int(win_h * 0.58))),
                ),
            ]
            cx = max(win_x, min(win_x + win_w, int(cursor_x)))
            cy = max(win_y, min(win_y + win_h, int(cursor_y)))
            for ct_lbl, raw_dw, raw_dh in specs:
                dw = max(48, min(raw_dw, max(48, win_w - 8)))
                dh = max(24, min(raw_dh, max(24, win_h - 8)))
                if (dw * dh) > int(win_area * 0.78) and len(filtered) >= 1:
                    continue
                sx = max(win_x, min(win_x + win_w - dw, cx - dw // 2))
                sy = max(win_y, min(win_y + win_h - dh, cy - dh // 2))
                key = (sx // 8, sy // 8, dw // 8, dh // 8)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                filtered.append(
                    {
                        "name": hint_name,
                        "automation_id": "",
                        "control_type": ct_lbl,
                        "bbox": {"x": sx, "y": sy, "w": dw, "h": dh},
                    }
                )

        filtered.sort(key=lambda entry: int(entry["bbox"]["w"]) * int(entry["bbox"]["h"]))
        return filtered

    def _pick_default_chain_index(self, chain: list[dict[str, Any]]) -> int:
        for i, item in enumerate(chain):
            b = item.get("bbox") or {}
            bw, bh = int(b.get("w", 0)), int(b.get("h", 0))
            if bw >= 95 and bh >= 32:
                return i
        return max(0, len(chain) - 1) if chain else 0

    def _active_block_entry(self) -> tuple[Any, dict[str, Any], tuple[int, int, int, int], str] | None:
        with self._state_lock:
            target = self._hover_target
            chain = list(self._hover_chain)
            idx = self._chain_depth_idx
            scale = float(self._scale_factor)
            cx_cur, cy_cur = self._cursor_x, self._cursor_y
        if target is None or target.bbox is None or not chain:
            return None
        safe_idx = max(0, min(len(chain) - 1, idx))
        chosen = chain[safe_idx]
        box = chosen.get("bbox") if isinstance(chosen.get("bbox"), dict) else None
        if not box:
            return None
        wb = target.bbox
        sx = max(wb.x, min(wb.x + wb.w - 20, int(box["x"])))
        sy = max(wb.y, min(wb.y + wb.h - 16, int(box["y"])))
        sw = max(20, min(wb.x + wb.w - sx, int(box["w"])))
        sh = max(16, min(wb.y + wb.h - sy, int(box["h"])))
        if abs(scale - 1.0) > 1e-3:
            sw_s = max(48, min(wb.w, int(round(sw * scale))))
            sh_s = max(24, min(wb.h, int(round(sh * scale))))
            anchor_x = cx_cur if (wb.x <= cx_cur <= wb.x + wb.w) else (sx + sw // 2)
            anchor_y = cy_cur if (wb.y <= cy_cur <= wb.y + wb.h) else (sy + sh // 2)
            sx = max(wb.x, min(wb.x + wb.w - sw_s, anchor_x - sw_s // 2))
            sy = max(wb.y, min(wb.y + wb.h - sh_s, anchor_y - sh_s // 2))
            sw, sh = sw_s, sh_s
        ct = str(chosen.get("control_type") or "блок")
        nm = str(chosen.get("name") or "").replace("\n", " ").strip()[:32]
        scale_txt = f" ×{scale:.2f}" if abs(scale - 1.0) > 1e-3 else ""
        lvl_txt = f"Уровень {safe_idx + 1}/{len(chain)}{scale_txt} · {ct}" + (f": {nm}" if nm else "")
        return target, chosen, (sx, sy, sw, sh), lvl_txt

    def _paint(self) -> None:
        if USER32 is None or not self._hud_hwnd:
            return
        with self._state_lock:
            alt_held = self._alt_held
            dragging = self._dragging
            dx0, dy0, dx1, dy1 = self._drag_x0, self._drag_y0, self._drag_x1, self._drag_y1
            picked_all = list(self._picked_blocks)

        hover_rect: tuple[int, int, int, int] | None = None
        hover_label = ""
        hud_text = "Исследование: Alt+Тяни ЛКМ (любая рамка) | Alt+Колесо (размер) | Alt+Клик (блок) | Esc (выход)"

        if dragging:
            rx0 = min(dx0, dx1)
            ry0 = min(dy0, dy1)
            rw = max(20, abs(dx1 - dx0))
            rh = max(18, abs(dy1 - dy0))
            hover_rect = (rx0, ry0, rw, rh)
            hover_label = f"Область {rw}×{rh}"
            hud_text = f"Выделение области {rw}×{rh} · отпустите ЛКМ для сохранения"
        elif alt_held:
            active = self._active_block_entry()
            if active is not None:
                target, _chosen, rect, lvl_txt = active
                hover_rect = rect
                hover_label = lvl_txt
                hud_text = f"{target.process_name} · {lvl_txt} · {rect[2]}×{rect[3]} · Колесо: размер · Тяни ЛКМ: своя рамка"
            else:
                hud_text = "Alt зажат — наведите курсор на окно или элемент (Тяни ЛКМ: своя рамка)"

        # Paint top-center compact glass HUD (cached by text/state to avoid re-rasterizing on idle frames)
        hud_w = min(max(320, self._vw - 40), 660)
        hud_h = 32
        hud_x = self._vx + (self._vw - hud_w) // 2
        hud_y = self._vy + 10
        hud_key = (hud_w, hud_text, bool(alt_held))
        hud_pos = (hud_x, hud_y)
        if self._hud_cache_key != hud_key or self._hud_cache_bgra is None:
            self._hud_cache_bgra = render_text_badge_bgra(
                hud_w,
                hud_h,
                hud_text,
                bg_rgb=(10, 22, 44),
                bg_alpha=225,
                border_rgb=(56, 189, 248) if alt_held else (252, 211, 77),
                font_px=13,
                border_px=2,
                center=True,
            )
            self._hud_cache_key = hud_key
            update_layered_window_bgra(self._hud_hwnd, hud_x, hud_y, hud_w, hud_h, self._hud_cache_bgra)
            USER32.ShowWindow(wintypes.HWND(self._hud_hwnd), SW_SHOWNOACTIVATE)
            self._hud_pos = hud_pos
        elif self._hud_pos != hud_pos:
            move_window_noactivate(self._hud_hwnd, hud_x, hud_y)
            self._hud_pos = hud_pos

        # Paint hover/drag outline HWND tightly around the active block (cached by size+label)
        if self._hover_hwnd:
            if hover_rect is not None:
                hx, hy, hw, hh = hover_rect
                hover_sig = (hw, hh, hover_label)
                hover_pos = (hx, hy)
                if hover_sig != self._hover_paint_sig:
                    box_bgra = render_selection_box_bgra(
                        hw,
                        hh,
                        border_rgb=(56, 189, 248),
                        fill_rgb=(14, 42, 78),
                        fill_alpha=46,
                        thickness=3,
                        label=hover_label,
                    )
                    update_layered_window_bgra(self._hover_hwnd, hx, hy, hw, hh, box_bgra)
                    USER32.ShowWindow(wintypes.HWND(self._hover_hwnd), SW_SHOWNOACTIVATE)
                    self._hover_paint_sig = hover_sig
                    self._hover_pos = hover_pos
                    self._hover_visible = True
                elif (not self._hover_visible) or (hover_pos != self._hover_pos):
                    move_window_noactivate(self._hover_hwnd, hx, hy)
                    self._hover_pos = hover_pos
                    self._hover_visible = True
            elif self._hover_visible:
                USER32.ShowWindow(wintypes.HWND(self._hover_hwnd), SW_HIDE)
                self._hover_visible = False

        # Paint up to 12 picked golden frames belonging to foreground window (cached per slot — 0ms on unchanged picks)
        fg = get_foreground_hwnd()
        visible_picks = [
            p for p in picked_all[-12:]
            if not fg or int(p.get("hwnd") or 0) == fg
        ]
        while len(self._pick_hwnds) < len(visible_picks):
            h = self._create_tool_hwnd(f"ZeroNoisePick_{len(self._pick_hwnds)}")
            if not h:
                break
            self._pick_hwnds.append(h)

        for idx, hwnd in enumerate(self._pick_hwnds):
            prev_state = self._pick_paint_state.get(idx)
            if idx >= len(visible_picks):
                if prev_state is None or prev_state[2]:
                    USER32.ShowWindow(wintypes.HWND(hwnd), SW_HIDE)
                    self._pick_paint_state[idx] = (("", 0, 0), (0, 0), False)
                continue
            item = visible_picks[idx]
            px, py, pw, ph = item["rect"]
            p_label = f"#{idx + 1} {item.get('label', '')}".strip()
            p_sig = (p_label, pw, ph)
            p_pos = (px, py)
            if prev_state is not None and prev_state[0] == p_sig:
                if prev_state[2] and prev_state[1] == p_pos:
                    continue
                move_window_noactivate(hwnd, px, py)
                self._pick_paint_state[idx] = (p_sig, p_pos, True)
                continue
            p_bgra = render_selection_box_bgra(
                pw,
                ph,
                border_rgb=(252, 211, 77),
                fill_rgb=(52, 40, 12),
                fill_alpha=36,
                thickness=2,
                label=p_label,
            )
            update_layered_window_bgra(hwnd, px, py, pw, ph, p_bgra)
            USER32.ShowWindow(wintypes.HWND(hwnd), SW_SHOWNOACTIVATE)
            self._pick_paint_state[idx] = (p_sig, p_pos, True)

        self._last_paint_ts = time.monotonic()

    def _run_probe_async(self, x: int, y: int) -> None:
        try:
            target = find_window_at_point(
                x,
                y,
                exclude_pid=os.getpid(),
                exclude_hwnds=self._own_hwnds(),
            )
            if (
                target is None
                or target.bbox is None
                or target.bbox.w <= 24
                or target.bbox.h <= 24
                or self._is_zeronoise_window(target.title)
            ):
                with self._state_lock:
                    self._hover_target = None
                    self._hover_chain = []
                    self._probe_busy = False
                self._dirty.set()
                return

            raw_chain = UiaComReader.read_block_chain_at_point(x, y, window_bbox=target.bbox)
            chain = self._build_selectable_chain(target.bbox, raw_chain, x, y)

            default_idx = self._pick_default_chain_index(chain)
            with self._state_lock:
                self._hover_target = target
                self._hover_chain = chain
                # Preserve user's Alt+Wheel bias clamped to chain length
                self._chain_depth_idx = max(0, min(len(chain) - 1, default_idx + self._chain_depth_bias()))
                self._probe_busy = False
            self._dirty.set()
        except Exception:
            with self._state_lock:
                self._probe_busy = False

    def _chain_depth_bias(self) -> int:
        return int(getattr(self, "_wheel_bias", 0))

    def _own_hwnds(self) -> set[int]:
        s = {self._hud_hwnd, self._hover_hwnd, *self._pick_hwnds}
        return {h for h in s if h}

    def _capture_and_submit(self, x0: int, y0: int, x1: int, y1: int, dragged: bool) -> None:
        try:
            cx = (x0 + x1) // 2 if dragged else x1
            cy = (y0 + y1) // 2 if dragged else y1

            active = self._active_block_entry() if not dragged else None
            if active is not None:
                target, uia_info, (sx, sy, sw, sh), _lbl = active
            else:
                target = find_window_at_point(
                    cx,
                    cy,
                    exclude_pid=os.getpid(),
                    exclude_hwnds=self._own_hwnds(),
                )
                if (
                    target is None
                    or target.bbox is None
                    or target.bbox.w <= 20
                    or target.bbox.h <= 20
                    or self._is_zeronoise_window(target.title)
                ):
                    return
                wb = target.bbox
                uia_info = UiaComReader.read_block_at_point(x1, y1, window_bbox=wb) or {}
                if dragged:
                    sx = max(wb.x, min(wb.x + wb.w - 20, min(x0, x1)))
                    sy = max(wb.y, min(wb.y + wb.h - 16, min(y0, y1)))
                    sw = max(20, min(wb.x + wb.w - sx, abs(x1 - x0)))
                    sh = max(16, min(wb.y + wb.h - sy, abs(y1 - y0)))
                else:
                    ubox = uia_info.get("bbox") if isinstance(uia_info.get("bbox"), dict) else None
                    if ubox and int(ubox.get("w", 0)) >= 20 and int(ubox.get("h", 0)) >= 16:
                        sx = max(wb.x, min(wb.x + wb.w - 20, int(ubox["x"])))
                        sy = max(wb.y, min(wb.y + wb.h - 16, int(ubox["y"])))
                        sw = max(20, min(wb.x + wb.w - sx, int(ubox["w"])))
                        sh = max(16, min(wb.y + wb.h - sy, int(ubox["h"])))
                    else:
                        dw = min(340, max(80, wb.w // 3))
                        dh = min(190, max(56, wb.h // 4))
                        sx = max(wb.x, min(wb.x + wb.w - dw, cx - dw // 2))
                        sy = max(wb.y, min(wb.y + wb.h - dh, cy - dh // 2))
                        sw, sh = dw, dh

            wb = target.bbox
            if wb is None or wb.w <= 20 or wb.h <= 20:
                return

            rx = max(0.0, min(0.98, (sx - wb.x) / float(wb.w)))
            ry = max(0.0, min(0.98, (sy - wb.y) / float(wb.h)))
            rw = max(0.02, min(1.0 - rx, sw / float(wb.w)))
            rh = max(0.02, min(1.0 - ry, sh / float(wb.h)))

            crop_b64 = ""
            cap = DwmWindowCapturer.capture_hwnd_bgra(target.hwnd)
            if cap is not None:
                cw, ch, raw_bgra = cap
                rel_x = int(rx * cw)
                rel_y = int(ry * ch)
                rel_w = max(8, int(rw * cw))
                rel_h = max(8, int(rh * ch))
                out_w, out_h, cropped_bgra = crop_and_downscale_bgra(
                    cw, ch, raw_bgra, rel_x, rel_y, rel_w, rel_h, max_edge=480
                )
                png = encode_bgra_to_png(out_w, out_h, cropped_bgra)
                crop_b64 = base64.b64encode(png).decode("ascii")

            pick_label = str((uia_info or {}).get("name") or (uia_info or {}).get("control_type") or "блок")[:24]
            with self._state_lock:
                self._picked_blocks.append(
                    {"hwnd": target.hwnd, "rect": (sx, sy, sw, sh), "label": pick_label}
                )
            self._dirty.set()

            payload = {
                "process_name": target.process_name,
                "window_title": target.title,
                "hwnd": target.hwnd,
                "rx": round(rx, 4),
                "ry": round(ry, 4),
                "rw": round(rw, 4),
                "rh": round(rh, 4),
                "pixel_x": sx,
                "pixel_y": sy,
                "pixel_w": sw,
                "pixel_h": sh,
                "uia_name": str((uia_info or {}).get("name") or ""),
                "uia_control_type": str((uia_info or {}).get("control_type") or ""),
                "uia_automation_id": str((uia_info or {}).get("automation_id") or ""),
                "note": "",
                "crop_b64": crop_b64,
            }
            self._post_sample_safe(payload)
        except Exception:
            pass

    def _post_sample_safe(self, payload: dict[str, Any]) -> None:
        try:
            self._client.post("/api/inspector/samples", payload)
        except Exception:
            pass

    def _notify_stopped(self) -> None:
        try:
            self._client.post("/api/inspector/session/stop", {})
        except Exception:
            pass

    def run(self, *, duration_sec: float | None = None) -> None:
        if USER32 is None:
            return
        enable_per_monitor_dpi_v2()
        self._vx, self._vy, self._vw, self._vh = get_virtual_screen_rect()
        self._wheel_bias = 0
        self._scale_factor = 1.0

        def _wnd_proc(hwnd, msg, wp, lp):
            if msg == WM_NCHITTEST:
                return HTTRANSPARENT
            if msg == WM_DESTROY:
                return 0
            return USER32.DefWindowProcW(hwnd, msg, wp, lp)

        def _mouse_hook_proc(n_code, w_param, l_param):
            # Must stay strictly sub-millisecond on its own dedicated hook thread: never call COM, UIA, GDI, or HTTP.
            try:
                if n_code >= 0 and l_param:
                    info = ctypes.cast(l_param, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
                    mx = int(info.pt.x)
                    my = int(info.pt.y)
                    msg_id = int(w_param)
                    if msg_id == WM_MOUSEMOVE:
                        self._cursor_x = mx
                        self._cursor_y = my
                        if self._dragging:
                            if abs(mx - self._drag_x1) >= 4 or abs(my - self._drag_y1) >= 4:
                                self._drag_x1 = mx
                                self._drag_y1 = my
                                self._dirty.set()
                    elif msg_id == WM_MOUSEWHEEL and self._alt_held:
                        raw_delta = ctypes.c_short((int(info.mouseData) >> 16) & 0xFFFF).value
                        step = 1 if raw_delta > 0 else -1
                        if self._state_lock.acquire(blocking=False):
                            try:
                                chain_len = len(self._hover_chain)
                                cur_idx = self._chain_depth_idx
                                nxt_idx = max(0, min(chain_len - 1, cur_idx + step)) if chain_len > 0 else 0
                                if chain_len > 1 and nxt_idx != cur_idx:
                                    self._chain_depth_idx = nxt_idx
                                    self._scale_factor = 1.0
                                    self._wheel_bias = max(-4, min(4, int(self._wheel_bias) + step))
                                else:
                                    self._scale_factor = max(0.45, min(2.0, round(self._scale_factor + step * 0.15, 2)))
                            finally:
                                self._state_lock.release()
                        self._dirty.set()
                        return 1
                    elif msg_id == WM_LBUTTONDOWN and self._alt_held:
                        self._dragging = True
                        self._drag_x0 = mx
                        self._drag_y0 = my
                        self._drag_x1 = mx
                        self._drag_y1 = my
                        self._dirty.set()
                        return 1
                    elif msg_id == WM_LBUTTONUP and self._dragging:
                        self._dragging = False
                        dragged = abs(mx - self._drag_x0) >= 12 or abs(my - self._drag_y0) >= 12
                        try:
                            self._capture_queue.put_nowait((self._drag_x0, self._drag_y0, mx, my, dragged))
                        except queue.Full:
                            pass
                        return 1
                    elif msg_id == WM_RBUTTONUP and self._alt_held:
                        self._stopped_via_escape = True
                        self._stop.set()
                        return 1
            except Exception:
                pass
            return USER32.CallNextHookEx(None, n_code, w_param, l_param)

        self._wnd_proc_ref = WNDPROC(_wnd_proc)
        self._mouse_hook_ref = HOOKPROC(_mouse_hook_proc)
        register_window_class(self.CLASS_NAME, self._wnd_proc_ref)

        self._hud_hwnd = self._create_tool_hwnd("ZeroNoiseInspectorHUD")
        self._hover_hwnd = self._create_tool_hwnd("ZeroNoiseInspectorHover")
        if not self._hud_hwnd:
            if self._owns_client:
                self._client.close()
            return

        # Dedicated ultra-lightweight thread exclusively for WH_MOUSE_LL so _paint() / GDI can NEVER stall system mouse input.
        hook_ready = threading.Event()

        def _hook_worker() -> None:
            self._hook_thread_id = int(ctypes.windll.kernel32.GetCurrentThreadId())
            hk = int(USER32.SetWindowsHookExW(WH_MOUSE_LL, self._mouse_hook_ref, None, 0) or 0)
            self._mouse_hook_handle = hk
            hook_ready.set()
            if not hk:
                return
            hmsg = MSG()
            try:
                while not self._stop.is_set() and USER32.GetMessageW(ctypes.byref(hmsg), None, 0, 0) > 0:
                    USER32.TranslateMessage(ctypes.byref(hmsg))
                    USER32.DispatchMessageW(ctypes.byref(hmsg))
            finally:
                if self._mouse_hook_handle:
                    USER32.UnhookWindowsHookEx(wintypes.HANDLE(self._mouse_hook_handle))
                    self._mouse_hook_handle = 0
                self._hook_thread_id = 0

        hook_thread = threading.Thread(target=_hook_worker, name="ZeroNoiseInspectorHook", daemon=True)
        hook_thread.start()
        hook_ready.wait(timeout=1.5)

        self._paint()

        def _probe_worker() -> None:
            while not self._stop.is_set():
                self._probe_wake.wait(timeout=0.5)
                self._probe_wake.clear()
                if self._stop.is_set():
                    break
                with self._state_lock:
                    req = self._probe_req_xy
                    self._probe_req_xy = None
                if req is not None:
                    self._run_probe_async(req[0], req[1])

        def _capture_worker() -> None:
            while not self._stop.is_set():
                try:
                    item = self._capture_queue.get(timeout=0.5)
                except queue.Empty:
                    continue
                if item is None or self._stop.is_set():
                    break
                self._capture_and_submit(*item)

        probe_thread = threading.Thread(target=_probe_worker, name="ZeroNoiseInspectorProbe", daemon=True)
        probe_thread.start()
        capture_thread = threading.Thread(target=_capture_worker, name="ZeroNoiseInspectorCapture", daemon=True)
        capture_thread.start()

        deadline = (time.monotonic() + float(duration_sec)) if duration_sec else None
        msg = MSG()
        try:
            while not self._stop.is_set():
                now = time.monotonic()
                if deadline is not None and now >= deadline:
                    break

                if is_key_down(VK_ESCAPE):
                    self._stopped_via_escape = True
                    self._stop.set()
                    break

                alt_now = is_key_down(VK_MENU)
                if alt_now != self._alt_held:
                    self._alt_held = alt_now
                    if not alt_now:
                        if not self._dragging:
                            with self._state_lock:
                                self._hover_target = None
                                self._hover_chain = []
                    else:
                        pt = POINT()
                        USER32.GetCursorPos(ctypes.byref(pt))
                        self._cursor_x = int(pt.x)
                        self._cursor_y = int(pt.y)
                        self._probe_x = -99999
                    self._dirty.set()

                if (
                    self._alt_held
                    and not self._dragging
                    and not self._probe_busy
                    and (now - self._last_probe_ts) >= 0.13
                    and (abs(self._cursor_x - self._probe_x) >= 8 or abs(self._cursor_y - self._probe_y) >= 8)
                ):
                    self._probe_x = self._cursor_x
                    self._probe_y = self._cursor_y
                    self._last_probe_ts = now
                    with self._state_lock:
                        self._probe_busy = True
                        self._probe_req_xy = (self._probe_x, self._probe_y)
                    self._probe_wake.set()

                if self._dirty.is_set() and (now - self._last_paint_ts) >= 0.045:
                    self._dirty.clear()
                    self._paint()

                while USER32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
                    if msg.message == WM_QUIT:
                        self._stop.set()
                        break
                    USER32.TranslateMessage(ctypes.byref(msg))
                    USER32.DispatchMessageW(ctypes.byref(msg))
                time.sleep(0.015)
        except KeyboardInterrupt:
            pass
        finally:
            self._stop.set()
            self._probe_wake.set()
            try:
                self._capture_queue.put_nowait(None)
            except Exception:
                pass
            if self._hook_thread_id:
                try:
                    USER32.PostThreadMessageW(wintypes.DWORD(self._hook_thread_id), WM_QUIT, 0, 0)
                except Exception:
                    pass
            hook_thread.join(timeout=2.0)
            for h in self._own_hwnds():
                USER32.DestroyWindow(wintypes.HWND(h))
            self._hud_hwnd = 0
            self._hover_hwnd = 0
            self._pick_hwnds.clear()
            self._pick_paint_state.clear()
            self._hover_paint_sig = None
            self._hover_visible = False
            if self._stopped_via_escape:
                self._notify_stopped()
            if self._owns_client:
                self._client.close()
