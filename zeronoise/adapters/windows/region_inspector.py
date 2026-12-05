"""Pro Non-blocking Hold-Alt + Alt+Wheel Win32 Visual Block Explorer («Исследование»)."""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import os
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
    make_frosted_glass_mask_bgra,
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


def render_inspector_overlay_bgra(
    w: int,
    h: int,
    *,
    active_rect: tuple[int, int, int, int] | None = None,
    picked_rects: list[tuple[int, int, int, int]] | None = None,
) -> bytes:
    """Renders transparent click-through block highlights (kept compatible with callers/tests)."""
    return render_block_highlight_bgra(
        w,
        h,
        hover_rect=active_rect,
        picked_rects=picked_rects,
        hotkey_active=active_rect is not None,
    )


def render_block_highlight_bgra(
    w: int,
    h: int,
    *,
    hover_rect: tuple[int, int, int, int] | None = None,
    picked_rects: list[tuple[int, int, int, int]] | None = None,
    hotkey_active: bool = False,
) -> bytes:
    """Draws strictly transparent backdrop with crisp outlines for each discrete block."""
    w = max(1, int(w))
    h = max(1, int(h))
    buf = bytearray(w * h * 4)

    bar_w = min(w - 24, 240)
    if bar_w > 40 and h > 28:
        bar_x = (w - bar_w) // 2
        border_rgb = (56, 189, 248) if hotkey_active else (252, 211, 77)
        _draw_rect_outline(
            buf,
            w,
            h,
            (bar_x, 8, bar_w, 12),
            fill_px=_premul_bgra(10, 22, 42, 195 if hotkey_active else 145),
            border_px_val=_premul_bgra(border_rgb[0], border_rgb[1], border_rgb[2], 235),
            thickness=2,
        )

    for pr in picked_rects or []:
        _draw_rect_outline(
            buf,
            w,
            h,
            pr,
            fill_px=_premul_bgra(252, 211, 77, 42),
            border_px_val=_premul_bgra(252, 211, 77, 250),
            thickness=2,
        )

    if hover_rect is not None:
        _draw_rect_outline(
            buf,
            w,
            h,
            hover_rect,
            fill_px=_premul_bgra(56, 189, 248, 52),
            border_px_val=_premul_bgra(56, 189, 248, 255),
            thickness=3,
        )

    return bytes(buf)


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
    """Renders a per-block lightweight transparent outline box with bright corner accents."""
    w = max(16, int(w))
    h = max(16, int(h))
    buf = bytearray(
        make_frosted_glass_mask_bgra(
            w,
            h,
            fill_rgb=fill_rgb,
            alpha=fill_alpha,
            border_rgb=border_rgb,
            label="",
        )
    )
    border_px = _premul_bgra(border_rgb[0], border_rgb[1], border_rgb[2], 255)
    fill_px = _premul_bgra(fill_rgb[0], fill_rgb[1], fill_rgb[2], fill_alpha)
    _draw_rect_outline(buf, w, h, (0, 0, w, h), fill_px=fill_px, border_px_val=border_px, thickness=thickness)

    # Crisp corner L-brackets in white/gold contrast
    corner_len = min(14, max(4, min(w, h) // 4))
    accent_px = _premul_bgra(240, 249, 255, 255)
    stride = w * 4
    for y in range(min(3, h)):
        off_l = y * stride
        buf[off_l : off_l + corner_len * 4] = accent_px * corner_len
        off_r = y * stride + (w - corner_len) * 4
        buf[off_r : off_r + corner_len * 4] = accent_px * corner_len
    for y in range(max(0, h - 3), h):
        off_l = y * stride
        buf[off_l : off_l + corner_len * 4] = accent_px * corner_len
        off_r = y * stride + (w - corner_len) * 4
        buf[off_r : off_r + corner_len * 4] = accent_px * corner_len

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
        for by in range(badge_h):
            src_off = by * badge_w * 4
            dst_off = (by + 3) * stride + 3 * 4
            buf[dst_off : dst_off + badge_w * 4] = badge[src_off : src_off + badge_w * 4]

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

        # Paint top-center compact glass HUD
        hud_w = min(max(320, self._vw - 40), 660)
        hud_h = 32
        hud_x = self._vx + (self._vw - hud_w) // 2
        hud_y = self._vy + 10
        hud_bgra = render_text_badge_bgra(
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
        update_layered_window_bgra(self._hud_hwnd, hud_x, hud_y, hud_w, hud_h, hud_bgra)
        USER32.ShowWindow(wintypes.HWND(self._hud_hwnd), SW_SHOWNOACTIVATE)

        # Paint hover/drag outline HWND tightly around the active block
        if self._hover_hwnd:
            if hover_rect is not None:
                hx, hy, hw, hh = hover_rect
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
            else:
                USER32.ShowWindow(wintypes.HWND(self._hover_hwnd), SW_HIDE)

        # Paint up to 12 picked golden frames belonging to foreground window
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
            if idx >= len(visible_picks):
                USER32.ShowWindow(wintypes.HWND(hwnd), SW_HIDE)
                continue
            item = visible_picks[idx]
            px, py, pw, ph = item["rect"]
            p_bgra = render_selection_box_bgra(
                pw,
                ph,
                border_rgb=(252, 211, 77),
                fill_rgb=(52, 40, 12),
                fill_alpha=36,
                thickness=2,
                label=f"#{idx + 1} {item.get('label', '')}".strip(),
            )
            update_layered_window_bgra(hwnd, px, py, pw, ph, p_bgra)
            USER32.ShowWindow(wintypes.HWND(hwnd), SW_SHOWNOACTIVATE)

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
            # Must stay sub-millisecond: never call COM, UIA, or HTTP inside hook proc.
            if n_code >= 0 and l_param:
                info = ctypes.cast(l_param, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
                mx = int(info.pt.x)
                my = int(info.pt.y)
                msg_id = int(w_param)
                if msg_id == WM_MOUSEMOVE:
                    self._cursor_x = mx
                    self._cursor_y = my
                    if self._dragging:
                        self._drag_x1 = mx
                        self._drag_y1 = my
                        self._dirty.set()
                elif msg_id == WM_MOUSEWHEEL and self._alt_held:
                    raw_delta = ctypes.c_short((int(info.mouseData) >> 16) & 0xFFFF).value
                    step = 1 if raw_delta > 0 else -1
                    with self._state_lock:
                        chain_len = len(self._hover_chain)
                        cur_idx = self._chain_depth_idx
                        nxt_idx = max(0, min(chain_len - 1, cur_idx + step)) if chain_len > 0 else 0
                        if chain_len > 1 and nxt_idx != cur_idx:
                            self._chain_depth_idx = nxt_idx
                            self._scale_factor = 1.0
                            self._wheel_bias = max(-4, min(4, int(self._wheel_bias) + step))
                        else:
                            self._scale_factor = max(0.45, min(2.0, round(self._scale_factor + step * 0.15, 2)))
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
                    self._pending_click = (self._drag_x0, self._drag_y0, mx, my, dragged)
                    return 1
                elif msg_id == WM_RBUTTONUP and self._alt_held:
                    self._stopped_via_escape = True
                    self._stop.set()
                    return 1
            return USER32.CallNextHookEx(wintypes.HANDLE(self._mouse_hook_handle), n_code, w_param, l_param)

        self._wnd_proc_ref = WNDPROC(_wnd_proc)
        self._mouse_hook_ref = HOOKPROC(_mouse_hook_proc)
        register_window_class(self.CLASS_NAME, self._wnd_proc_ref)

        self._hud_hwnd = self._create_tool_hwnd("ZeroNoiseInspectorHUD")
        self._hover_hwnd = self._create_tool_hwnd("ZeroNoiseInspectorHover")
        if not self._hud_hwnd:
            if self._owns_client:
                self._client.close()
            return

        self._mouse_hook_handle = int(USER32.SetWindowsHookExW(WH_MOUSE_LL, self._mouse_hook_ref, None, 0) or 0)
        self._paint()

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

                if self._pending_click is not None:
                    args = self._pending_click
                    self._pending_click = None
                    threading.Thread(
                        target=self._capture_and_submit,
                        args=args,
                        daemon=True,
                    ).start()

                if (
                    self._alt_held
                    and not self._dragging
                    and not self._probe_busy
                    and (now - self._last_probe_ts) >= 0.06
                    and (abs(self._cursor_x - self._probe_x) >= 4 or abs(self._cursor_y - self._probe_y) >= 4)
                ):
                    self._probe_x = self._cursor_x
                    self._probe_y = self._cursor_y
                    self._last_probe_ts = now
                    self._probe_busy = True
                    threading.Thread(
                        target=self._run_probe_async,
                        args=(self._probe_x, self._probe_y),
                        daemon=True,
                    ).start()

                if self._dirty.is_set() and (now - self._last_paint_ts) >= 0.03:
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
            if self._mouse_hook_handle:
                USER32.UnhookWindowsHookEx(wintypes.HANDLE(self._mouse_hook_handle))
                self._mouse_hook_handle = 0
            for h in self._own_hwnds():
                USER32.DestroyWindow(wintypes.HWND(h))
            self._hud_hwnd = 0
            self._hover_hwnd = 0
            self._pick_hwnds.clear()
            if self._stopped_via_escape:
                self._notify_stopped()
            if self._owns_client:
                self._client.close()
