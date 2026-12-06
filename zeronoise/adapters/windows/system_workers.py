"""Native Windows 11 workers: strictly-HKCU registry adapter, UIA v2 COM reader, and PrintWindow capturer."""

from __future__ import annotations

from collections import deque
import ctypes
from ctypes import wintypes
import os
import sys
import threading
import time
from typing import Any
import uuid

from zeronoise.adapters.windows.win32_common import (
    BITMAPINFO,
    BITMAPINFOHEADER,
    CoreWorkerClient,
    EVENT_OBJECT_LOCATIONCHANGE,
    EVENT_OBJECT_NAMECHANGE,
    EVENT_SYSTEM_FOREGROUND,
    GDI32,
    PW_RENDERFULLCONTENT,
    USER32,
    WinEventWatcher,
    encode_bgra_to_png,
    get_foreground_window_info,
    get_window_rect,
)
from zeronoise.config import EnvOverrides
from zeronoise.core.domain.models import RegistrySnapshot
from zeronoise.core.domain.windows import (
    compute_bgra_dhash64,
    hamming_distance64,
    is_uia_process_allowed,
    validate_hkcu_subkey,
)


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_ulong),
        ("Data2", ctypes.c_ushort),
        ("Data3", ctypes.c_ushort),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _to_guid(guid_str: str) -> _GUID:
    u = uuid.UUID(guid_str)
    return _GUID(u.time_low, u.time_mid, u.time_hi_version, (ctypes.c_ubyte * 8)(*u.bytes[8:]))


def _vt(ptr: ctypes.c_void_p):
    return ctypes.cast(ctypes.cast(ptr, ctypes.POINTER(ctypes.c_void_p))[0], ctypes.POINTER(ctypes.c_void_p))


def _release(ptr: ctypes.c_void_p) -> None:
    if ptr and ptr.value:
        ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(_vt(ptr)[2])(ptr)


class HkcuRegistryAdapter:
    """Implements HkcuRegistryPort strictly inside HKEY_CURRENT_USER (never opens HKLM)."""

    def read_value(self, subkey: str, value_name: str) -> RegistrySnapshot:
        if sys.platform != "win32":
            return RegistrySnapshot(existed=False)
        import winreg

        clean_subkey = validate_hkcu_subkey(subkey)
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, clean_subkey, 0, winreg.KEY_READ) as key:
                val, reg_type = winreg.QueryValueEx(key, value_name)
                type_name = "REG_DWORD" if reg_type == winreg.REG_DWORD else "REG_SZ"
                return RegistrySnapshot(existed=True, value_type=type_name, value=val)
        except FileNotFoundError:
            return RegistrySnapshot(existed=False)

    def write_value(self, subkey: str, value_name: str, value_type: str, value: int | str) -> None:
        if sys.platform != "win32":
            return
        import winreg

        clean_subkey = validate_hkcu_subkey(subkey)
        reg_type = winreg.REG_DWORD if value_type == "REG_DWORD" else winreg.REG_SZ
        cast_val: int | str = int(value) if reg_type == winreg.REG_DWORD else str(value)
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, clean_subkey, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, value_name, 0, reg_type, cast_val)

    def delete_value(self, subkey: str, value_name: str) -> bool:
        if sys.platform != "win32":
            return False
        import winreg

        clean_subkey = validate_hkcu_subkey(subkey)
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, clean_subkey, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, value_name)
                return True
        except FileNotFoundError:
            return False


class UiaComReader:
    """Pure-ctypes CUIAutomation8 + IUIAutomationCacheRequest reader reusing per-thread COM instances."""

    _CLSID_CUIA8 = "E22AD333-B25F-460C-83D0-0581107395C9"
    _IID_IUIA = "30CBE57D-D9D0-452A-AB13-7AC5AC4825EE"
    _UIA_NAME_PROP = 30005
    _tls = threading.local()
    _CONTROL_TYPE_NAMES = {
        50000: "Button",
        50001: "Calendar",
        50002: "CheckBox",
        50003: "ComboBox",
        50004: "Edit",
        50005: "Hyperlink",
        50006: "Image",
        50007: "ListItem",
        50008: "List",
        50009: "Menu",
        50010: "MenuBar",
        50011: "MenuItem",
        50014: "ScrollBar",
        50018: "Tab",
        50019: "TabItem",
        50020: "Text",
        50021: "ToolBar",
        50024: "TreeItem",
        50025: "Custom",
        50026: "Group",
        50030: "Document",
        50032: "Window",
        50033: "Pane",
    }

    @classmethod
    def _read_elem_props(cls, elem: ctypes.c_void_p, oleaut32: Any) -> dict[str, Any]:
        ev = _vt(elem)
        b_name = ctypes.c_void_p()
        hr_n = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(ev[23])(
            elem, ctypes.byref(b_name)
        )
        nm = ""
        if hr_n == 0 and b_name.value:
            nm = ctypes.wstring_at(b_name.value)
            oleaut32.SysFreeString(b_name)

        b_aid = ctypes.c_void_p()
        hr_a = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(ev[29])(
            elem, ctypes.byref(b_aid)
        )
        aid = ""
        if hr_a == 0 and b_aid.value:
            aid = ctypes.wstring_at(b_aid.value)
            oleaut32.SysFreeString(b_aid)

        ct_id = ctypes.c_int(0)
        hr_c = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(ev[21])(
            elem, ctypes.byref(ct_id)
        )
        ct_val = int(ct_id.value) if hr_c == 0 else 0
        ct_nm = cls._CONTROL_TYPE_NAMES.get(ct_val, str(ct_val)) if hr_c == 0 else ""

        rc = wintypes.RECT()
        hr_r = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.RECT))(ev[43])(
            elem, ctypes.byref(rc)
        )
        box = (
            {
                "x": int(rc.left),
                "y": int(rc.top),
                "w": max(0, int(rc.right - rc.left)),
                "h": max(0, int(rc.bottom - rc.top)),
            }
            if hr_r == 0
            else None
        )
        return {
            "name": nm[:240],
            "automation_id": aid[:160],
            "control_type": ct_nm[:80],
            "control_type_id": ct_val,
            "bbox": box,
        }

    @classmethod
    def _reset_session(cls) -> None:
        tls = cls._tls
        for key in ("cache_req_name", "walker", "uia"):
            ptr = getattr(tls, key, None)
            if ptr is not None:
                try:
                    _release(ptr)
                except Exception:
                    pass
                setattr(tls, key, None)

    @classmethod
    def _get_session(cls) -> tuple[ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p | None, Any] | None:
        if sys.platform != "win32":
            return None
        tls = cls._tls
        uia = getattr(tls, "uia", None)
        walker = getattr(tls, "walker", None)
        if uia is not None and uia.value and walker is not None and walker.value:
            return uia, walker, getattr(tls, "cache_req_name", None), tls.oleaut32

        ole32 = ctypes.windll.ole32
        oleaut32 = ctypes.windll.oleaut32
        oleaut32.SysFreeString.argtypes = [ctypes.c_void_p]
        if not getattr(tls, "co_initialized", False):
            # COINIT_MULTITHREADED (0); if thread is already STA, RPC_E_CHANGED_MODE still lets UIA run.
            ole32.CoInitializeEx(None, 0)
            tls.co_initialized = True

        uia = ctypes.c_void_p()
        clsid = _to_guid(cls._CLSID_CUIA8)
        iid = _to_guid(cls._IID_IUIA)
        hr = ole32.CoCreateInstance(ctypes.byref(clsid), None, 1, ctypes.byref(iid), ctypes.byref(uia))
        if hr != 0 or not uia.value:
            return None

        uv = _vt(uia)
        walker = ctypes.c_void_p()
        hr_w = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(uv[14])(
            uia, ctypes.byref(walker)
        )
        if hr_w != 0 or not walker.value:
            _release(uia)
            return None

        cr = ctypes.c_void_p()
        ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(uv[20])(
            uia, ctypes.byref(cr)
        )
        if cr.value:
            crv = _vt(cr)
            ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_int)(crv[3])(cr, cls._UIA_NAME_PROP)
            ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_int)(crv[7])(cr, 2)
        else:
            cr = None

        tls.uia = uia
        tls.walker = walker
        tls.cache_req_name = cr
        tls.oleaut32 = oleaut32
        return uia, walker, cr, oleaut32

    @classmethod
    def read_block_at_point(
        cls,
        x: int,
        y: int,
        *,
        window_bbox: Any | None = None,
    ) -> dict[str, Any] | None:
        """Resolves a meaningful discrete UI block at (x, y) by walking ControlView ancestors cleanly."""
        sess = cls._get_session()
        if sess is None:
            return None
        uia, walker, _cr, oleaut32 = sess
        chain: list[ctypes.c_void_p] = []

        try:
            uv = _vt(uia)
            leaf = ctypes.c_void_p()
            pt = wintypes.POINT(int(x), int(y))
            hr_el = ctypes.WINFUNCTYPE(
                ctypes.c_long,
                ctypes.c_void_p,
                wintypes.POINT,
                ctypes.POINTER(ctypes.c_void_p),
            )(uv[7])(uia, pt, ctypes.byref(leaf))
            if hr_el != 0 or not leaf.value:
                return None
            chain.append(leaf)

            leaf_props = cls._read_elem_props(leaf, oleaut32)
            chosen = dict(leaf_props)

            win_w = int(getattr(window_bbox, "w", 0) or 0)
            win_h = int(getattr(window_bbox, "h", 0) or 0)
            win_area = max(1, win_w * win_h) if (win_w > 0 and win_h > 0) else 0

            leaf_box = leaf_props.get("bbox")
            need_parent = (
                not isinstance(leaf_box, dict)
                or leaf_box["w"] < 110
                or leaf_box["h"] < 42
            )

            if need_parent:
                wv = _vt(walker)
                cur = leaf
                for _ in range(5):
                    parent = ctypes.c_void_p()
                    hr_p = ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.c_void_p,
                        ctypes.POINTER(ctypes.c_void_p),
                    )(wv[3])(walker, cur, ctypes.byref(parent))
                    if hr_p != 0 or not parent.value:
                        break
                    chain.append(parent)
                    props = cls._read_elem_props(parent, oleaut32)
                    pbox = props.get("bbox")
                    if isinstance(pbox, dict):
                        pw, ph = pbox["w"], pbox["h"]
                        too_huge = bool(
                            win_w > 0
                            and win_h > 0
                            and (pw > int(win_w * 0.90) or ph > int(win_h * 0.90) or (pw * ph) > int(win_area * 0.72))
                        )
                        if props.get("control_type_id") == 50032:  # Window root
                            break
                        if pw >= 40 and ph >= 28 and not too_huge:
                            chosen = props
                            if not chosen.get("name") and leaf_props.get("name"):
                                chosen["name"] = leaf_props["name"]
                            if pw >= 110 and ph >= 42:
                                break
                    cur = parent

            chosen.pop("control_type_id", None)
            return chosen
        except Exception:
            cls._reset_session()
            return None
        finally:
            for item in chain:
                _release(item)

    @classmethod
    def read_block_chain_at_point(
        cls,
        x: int,
        y: int,
        *,
        window_bbox: Any | None = None,
        max_depth: int = 8,
    ) -> list[dict[str, Any]]:
        """Returns an ordered [innermost -> parent -> ... container] list of distinct UI blocks at (x, y)."""
        sess = cls._get_session()
        if sess is None:
            return []
        uia, walker, _cr, oleaut32 = sess
        chain_ptrs: list[ctypes.c_void_p] = []

        try:
            uv = _vt(uia)
            leaf = ctypes.c_void_p()
            hr_el = ctypes.WINFUNCTYPE(
                ctypes.c_long,
                ctypes.c_void_p,
                wintypes.POINT,
                ctypes.POINTER(ctypes.c_void_p),
            )(uv[7])(uia, wintypes.POINT(int(x), int(y)), ctypes.byref(leaf))
            if hr_el != 0 or not leaf.value:
                return []
            chain_ptrs.append(leaf)

            win_w = int(getattr(window_bbox, "w", 0) or 0)
            win_h = int(getattr(window_bbox, "h", 0) or 0)
            win_area = max(1, win_w * win_h) if (win_w > 0 and win_h > 0) else 0

            blocks: list[dict[str, Any]] = []
            seen_rects: set[tuple[int, int, int, int]] = set()
            leaf_name = ""

            def _maybe_append(props: dict[str, Any]) -> bool:
                nonlocal leaf_name
                if not leaf_name and props.get("name"):
                    leaf_name = str(props["name"])
                if props.get("control_type_id") == 50032:
                    return False
                box = props.get("bbox")
                if not isinstance(box, dict):
                    return True
                bw, bh = int(box["w"]), int(box["h"])
                if bw < 20 or bh < 16:
                    return True
                if win_w > 0 and win_h > 0 and (bw * bh) > int(win_area * 0.94):
                    return False
                rect_key = (int(box["x"]), int(box["y"]), bw, bh)
                if rect_key not in seen_rects:
                    seen_rects.add(rect_key)
                    entry = dict(props)
                    entry.pop("control_type_id", None)
                    if not entry.get("name") and leaf_name:
                        entry["name"] = leaf_name
                    blocks.append(entry)
                return True

            if _maybe_append(cls._read_elem_props(leaf, oleaut32)):
                wv = _vt(walker)
                cur = leaf
                for _ in range(max_depth):
                    parent = ctypes.c_void_p()
                    hr_p = ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.c_void_p,
                        ctypes.POINTER(ctypes.c_void_p),
                    )(wv[3])(walker, cur, ctypes.byref(parent))
                    if hr_p != 0 or not parent.value:
                        break
                    chain_ptrs.append(parent)
                    if not _maybe_append(cls._read_elem_props(parent, oleaut32)):
                        break
                    cur = parent
            return blocks
        except Exception:
            cls._reset_session()
            return []
        finally:
            for item in chain_ptrs:
                _release(item)

    @classmethod
    def read_visible_messages_in_rect(
        cls,
        hwnd: int,
        clip_rect: tuple[int, int, int, int],
        *,
        max_nodes: int = 520,
        max_items: int = 45,
    ) -> list[dict[str, Any]]:
        """Scans visible ControlView items inside clip_rect via dense spatial ElementFromPoint grid + BFS."""
        if sys.platform != "win32" or not hwnd:
            return []
        cx, cy, cw, ch = clip_rect
        if cw < 40 or ch < 30:
            return []
        cx2, cy2 = cx + cw, cy + ch

        sess = cls._get_session()
        if sess is None:
            return []
        uia, walker, _cr, oleaut32 = sess
        to_release: list[ctypes.c_void_p] = []

        def _get_props(elem: ctypes.c_void_p) -> tuple[str, int, tuple[int, int, int, int] | None]:
            ev = _vt(elem)
            b_name = ctypes.c_void_p()
            hr_n = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(ev[23])(
                elem, ctypes.byref(b_name)
            )
            nm = ""
            if hr_n == 0 and b_name.value:
                nm = ctypes.wstring_at(b_name.value)
                oleaut32.SysFreeString(b_name)

            ct_id = ctypes.c_int(0)
            hr_c = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(ev[21])(
                elem, ctypes.byref(ct_id)
            )
            ct_val = int(ct_id.value) if hr_c == 0 else 0

            rc = wintypes.RECT()
            hr_r = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.RECT))(ev[43])(
                elem, ctypes.byref(rc)
            )
            box = (
                (int(rc.left), int(rc.top), max(0, int(rc.right - rc.left)), max(0, int(rc.bottom - rc.top)))
                if hr_r == 0
                else None
            )
            return nm, ct_val, box

        def _get_parent(wv, node: ctypes.c_void_p) -> ctypes.c_void_p:
            out = ctypes.c_void_p()
            hr = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(
                wv[3]
            )(walker, node, ctypes.byref(out))
            return out if hr == 0 else ctypes.c_void_p()

        def _first_child(wv, parent: ctypes.c_void_p) -> ctypes.c_void_p:
            out = ctypes.c_void_p()
            hr = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(
                wv[4]
            )(walker, parent, ctypes.byref(out))
            return out if hr == 0 else ctypes.c_void_p()

        def _next_sibling(wv, node: ctypes.c_void_p) -> ctypes.c_void_p:
            out = ctypes.c_void_p()
            hr = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(
                wv[6]
            )(walker, node, ctypes.byref(out))
            return out if hr == 0 else ctypes.c_void_p()

        def _collect_child_text(wv, parent: ctypes.c_void_p, limit: int = 16, max_depth: int = 3) -> str:
            parts: list[str] = []
            seen_parts: set[str] = set()

            def _walk(node_ptr: ctypes.c_void_p, depth: int) -> None:
                if len(parts) >= limit or depth > max_depth:
                    return
                ch_ptr = _first_child(wv, node_ptr)
                steps = 0
                while ch_ptr.value and len(parts) < limit and steps < limit:
                    to_release.append(ch_ptr)
                    nm, _, _ = _get_props(ch_ptr)
                    clean = (nm or "").strip()
                    if clean and clean not in seen_parts:
                        seen_parts.add(clean)
                        parts.append(clean)
                    if depth < max_depth and len(parts) < limit:
                        _walk(ch_ptr, depth + 1)
                    steps += 1
                    ch_ptr = _next_sibling(wv, ch_ptr)

            _walk(parent, 1)
            return " ".join(parts)

        results: list[dict[str, Any]] = []
        seen_keys: set[tuple[int, int, int, int]] = set()
        # Button=50000, Edit=50004, ListItem=50007, Text=50020, Custom=50025, Group=50026, DataItem=50029, Document=50030, Pane=50033
        _ITEM_TYPES = {50000, 50004, 50007, 50020, 50025, 50026, 50029, 50030, 50033}

        def _try_append(wv, elem: ctypes.c_void_p, nm: str, ct_val: int, box: tuple[int, int, int, int] | None) -> bool:
            if box is None or ct_val not in _ITEM_TYPES:
                return False
            bx, by, bw, bh = box
            if bw < 50 or bh < 18 or bh > int(ch * 0.95):
                return False
            # Reject whole-container background panes wrapping the entire clip_rect
            if ct_val in {50025, 50026, 50030, 50033} and bw >= int(cw * 0.96) and bh >= int(ch * 0.94):
                return False
            ix0 = max(cx, bx)
            iy0 = max(cy, by)
            ix1 = min(cx2, bx + bw)
            iy1 = min(cy2, by + bh)
            rw, rh = ix1 - ix0, iy1 - iy0
            if rw < 40 or rh < 18:
                return False
            key = (ix0 // 8, iy0 // 8, rw // 8, rh // 8)
            if key in seen_keys:
                return True
            text = (nm or "").strip()
            if not text or (len(text) < 12 and ct_val in {50007, 50025, 50026, 50029, 50030, 50033}):
                deep = _collect_child_text(wv, elem, limit=16, max_depth=3)
                if deep and len(deep) > len(text):
                    text = deep
            if not text or len(text) < 3:
                return False
            seen_keys.add(key)
            results.append(
                {
                    "text": text[:600],
                    "control_type": cls._CONTROL_TYPE_NAMES.get(ct_val, str(ct_val)),
                    "x": ix0,
                    "y": iy0,
                    "w": rw,
                    "h": rh,
                }
            )
            return True

        try:
            uv = _vt(uia)
            wv = _vt(walker)

            # 1. Fast spatial ElementFromPoint grid inside clip_rect (reaches deep Chromium/Telegram messages cleanly)
            step_y = max(34, ch // 18)
            xs = [cx + max(16, int(cw * 0.22)), cx + max(24, int(cw * 0.52)), cx + max(32, int(cw * 0.78))]
            ys = list(range(cy + 18, cy2 - 10, step_y))[:22]
            efp_fn = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, wintypes.POINT, ctypes.POINTER(ctypes.c_void_p))(uv[7])
            for py in ys:
                if len(results) >= max_items:
                    break
                for px in xs:
                    if len(results) >= max_items:
                        break
                    hit = ctypes.c_void_p()
                    if efp_fn(uia, wintypes.POINT(int(px), int(py)), ctypes.byref(hit)) != 0 or not hit.value:
                        continue
                    to_release.append(hit)
                    cur = hit
                    for _ in range(5):
                        nm, ct_val, box = _get_props(cur)
                        if ct_val == 50032:  # Window root
                            break
                        if _try_append(wv, cur, nm, ct_val, box):
                            break
                        parent = _get_parent(wv, cur)
                        if not parent.value:
                            break
                        to_release.append(parent)
                        cur = parent

            if len(results) >= max_items:
                return results

            # 2. Structural ControlView BFS fallback
            root = ctypes.c_void_p()
            hr_root = ctypes.WINFUNCTYPE(
                ctypes.c_long,
                ctypes.c_void_p,
                wintypes.HWND,
                ctypes.POINTER(ctypes.c_void_p),
            )(uv[6])(uia, wintypes.HWND(hwnd), ctypes.byref(root))
            if hr_root != 0 or not root.value:
                return results
            to_release.append(root)

            queue: deque[ctypes.c_void_p] = deque([root])
            visited = 0
            while queue and visited < max_nodes and len(results) < max_items:
                cur = queue.popleft()
                visited += 1
                nm, ct_val, box = _get_props(cur)
                if box is not None and box[2] > 0 and box[3] > 0:
                    bx, by, bw, bh = box
                    if bx >= cx2 or by >= cy2 or (bx + bw) <= cx or (by + bh) <= cy:
                        continue
                    if cur is not root and _try_append(wv, cur, nm, ct_val, box):
                        if ct_val in {50007, 50029}:
                            continue

                ch_ptr = _first_child(wv, cur)
                while ch_ptr.value and (visited + len(queue)) < max_nodes:
                    to_release.append(ch_ptr)
                    queue.append(ch_ptr)
                    ch_ptr = _next_sibling(wv, ch_ptr)

            return results
        except Exception:
            cls._reset_session()
            return results
        finally:
            for item in to_release:
                _release(item)

    @classmethod
    def check_available(cls) -> bool:
        return cls._get_session() is not None

    @classmethod
    def read_window_summary(
        cls,
        *,
        hwnd: int,
        process_name: str,
        allowed_processes: list[str],
    ) -> dict[str, Any] | None:
        if sys.platform != "win32" or not hwnd:
            return None
        if not is_uia_process_allowed(process_name, allowed_processes):
            return None

        sess = cls._get_session()
        if sess is None:
            return None
        uia, _walker, cr, oleaut32 = sess
        el = ctypes.c_void_p()
        try:
            uv = _vt(uia)
            if cr is not None and cr.value:
                # slot 10: ElementFromHandleBuildCache
                hr_el = ctypes.WINFUNCTYPE(
                    ctypes.c_long,
                    ctypes.c_void_p,
                    wintypes.HWND,
                    ctypes.c_void_p,
                    ctypes.POINTER(ctypes.c_void_p),
                )(uv[10])(uia, wintypes.HWND(hwnd), cr, ctypes.byref(el))
            else:
                hr_el = ctypes.WINFUNCTYPE(
                    ctypes.c_long,
                    ctypes.c_void_p,
                    wintypes.HWND,
                    ctypes.POINTER(ctypes.c_void_p),
                )(uv[6])(uia, wintypes.HWND(hwnd), ctypes.byref(el))

            if hr_el != 0 or not el.value:
                return None
            ev = _vt(el)
            bstr = ctypes.c_void_p()
            hr_name = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(ev[23])(
                el, ctypes.byref(bstr)
            )
            name = ""
            if hr_name == 0 and bstr.value:
                name = ctypes.wstring_at(bstr.value)
                oleaut32.SysFreeString(bstr)
            return {"hwnd": hwnd, "process_name": process_name, "uia_name": name}
        except Exception:
            cls._reset_session()
            return None
        finally:
            _release(el)


class DwmWindowCapturer:
    """Targeted per-HWND capture via PrintWindow(PW_RENDERFULLCONTENT) returning BGRA/PNG without capturing overlays."""

    @staticmethod
    def capture_hwnd_bgra(hwnd: int) -> tuple[int, int, bytes] | None:
        if sys.platform != "win32" or USER32 is None or GDI32 is None or not hwnd:
            return None
        box = get_window_rect(hwnd)
        if box is None or box.w <= 16 or box.h <= 16:
            return None
        w, h = min(box.w, 1920), min(box.h, 1200)
        screen_dc = USER32.GetDC(None)
        mem_dc = GDI32.CreateCompatibleDC(screen_dc)
        bmi = BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = w
        bmi.bmiHeader.biHeight = -h
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = 0
        bits_ptr = ctypes.c_void_p()
        hbmp = GDI32.CreateDIBSection(mem_dc, ctypes.byref(bmi), 0, ctypes.byref(bits_ptr), None, 0)
        if not hbmp or not bits_ptr.value:
            GDI32.DeleteDC(mem_dc)
            USER32.ReleaseDC(None, screen_dc)
            return None
        old = GDI32.SelectObject(mem_dc, hbmp)
        try:
            ok = USER32.PrintWindow(wintypes.HWND(hwnd), mem_dc, PW_RENDERFULLCONTENT)
            if not ok:
                return None
            raw = ctypes.string_at(bits_ptr.value, w * h * 4)
            return w, h, raw
        finally:
            GDI32.SelectObject(mem_dc, old)
            GDI32.DeleteObject(hbmp)
            GDI32.DeleteDC(mem_dc)
            USER32.ReleaseDC(None, screen_dc)

    @classmethod
    def capture_hwnd_png(cls, hwnd: int) -> bytes | None:
        captured = cls.capture_hwnd_bgra(hwnd)
        if captured is None:
            return None
        w, h, raw = captured
        return encode_bgra_to_png(w, h, raw)


class WindowsSensorWorker:
    """Event-driven Windows sensor: WinEventHook wakeup + whitelisted UIA + dHash-deduped capture (Trap 2 safe)."""

    def __init__(self, *, env: EnvOverrides | None = None, client: Any = None) -> None:
        self.client = client or CoreWorkerClient(
            worker_id="windows_sensors",
            role="sensors",
            topics=["policy", "config"],
            env=env,
        )
        self._owns_client = client is None
        self._stop = threading.Event()
        self._wake_event = threading.Event()
        self._last_hwnd: int = 0
        self._last_scan_ts: float = 0.0
        self._last_classified: tuple[int, str, float] = (0, "", 0.0)
        self._last_dhash_by_hwnd: dict[int, int] = {}

    def stop(self) -> None:
        self._stop.set()
        self._wake_event.set()

    def run(self, *, duration_sec: float | None = None) -> None:
        watcher = WinEventWatcher(lambda ev, hwnd: self._on_win_event(ev, hwnd))
        watcher.start()
        deadline = (time.monotonic() + duration_sec) if duration_sec else None
        try:
            self.client.post(
                "/api/workers/register",
                {
                    "worker_id": "windows_sensors",
                    "role": "sensors",
                    "pid": os.getpid(),
                    "metrics": {
                        "uia_available": UiaComReader.check_available(),
                        "event_driven": True,
                    },
                },
            )
            self._wake_event.set()
            while not self._stop.is_set():
                if deadline is not None and time.monotonic() >= deadline:
                    break
                wait_sec = 0.8
                if deadline is not None:
                    wait_sec = max(0.05, min(wait_sec, deadline - time.monotonic()))
                self._wake_event.wait(timeout=wait_sec)
                self._wake_event.clear()
                if not self._stop.is_set():
                    self._tick_once()
        except KeyboardInterrupt:
            pass
        finally:
            self._stop.set()
            self._wake_event.set()
            watcher.stop()
            if self._owns_client:
                self.client.close()

    def _on_win_event(self, ev: int, hwnd: int) -> None:
        if ev == EVENT_SYSTEM_FOREGROUND:
            self._last_scan_ts = 0.0
            self._wake_event.set()
        elif ev in {EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_LOCATIONCHANGE} and hwnd == self._last_hwnd:
            self._wake_event.set()

    def _tick_once(self) -> None:
        ctx = get_foreground_window_info()
        if ctx is None:
            return
        if ctx.hwnd != self._last_hwnd:
            self._last_hwnd = ctx.hwnd
            try:
                self.client.post("/api/window/active", ctx.to_dict())
            except Exception:
                pass

        win_cfg = self.client.cfg_mgr.get_windows()
        now = time.monotonic()
        debounce_ms = max(win_cfg.uia_scan_interval_ms, win_cfg.event_debounce_ms)
        if (now - self._last_scan_ts) * 1000.0 < debounce_ms:
            return
        self._last_scan_ts = now

        if is_uia_process_allowed(ctx.process_name, win_cfg.uia_allowed_processes):
            summary = UiaComReader.read_window_summary(
                hwnd=ctx.hwnd,
                process_name=ctx.process_name,
                allowed_processes=win_cfg.uia_allowed_processes,
            )
            text = (summary or {}).get("uia_name") or ctx.title
            if text:
                prev_hwnd, prev_txt, prev_ts = self._last_classified
                if prev_hwnd == ctx.hwnd and prev_txt == text and (now - prev_ts) < 3.0:
                    return
                self._last_classified = (ctx.hwnd, text, now)
                obs_item = {
                    "id": f"win_{ctx.hwnd}",
                    "source": "uia",
                    "app_or_domain": ctx.process_name,
                    "title": text[:280],
                    "hwnd": ctx.hwnd,
                    "bbox": ctx.bbox.__dict__ if ctx.bbox else None,
                }
                try:
                    if ctx.process_name.strip().lower() == "telegram.exe":
                        self.client.post("/api/classify", {"items": [obs_item], "force_cloud": True})
                    else:
                        self.client.classify_fast([obs_item])
                except Exception:
                    pass
                return

        # Trap 2 guard: only capture on event if UIA text was absent, dedupe via 64-bit dHash
        if win_cfg.vision_fallback_enabled:
            captured = DwmWindowCapturer.capture_hwnd_bgra(ctx.hwnd)
            if captured is None:
                return
            cw, ch, raw_bgra = captured
            dhash = compute_bgra_dhash64(cw, ch, raw_bgra)
            prev_hash = self._last_dhash_by_hwnd.get(ctx.hwnd)
            if prev_hash is not None and hamming_distance64(prev_hash, dhash) <= win_cfg.dhash_hamming_threshold:
                return
            self._last_dhash_by_hwnd[ctx.hwnd] = dhash

            import base64

            png_bytes = encode_bgra_to_png(cw, ch, raw_bgra)
            b64 = base64.b64encode(png_bytes).decode("ascii")
            try:
                self.client.post(
                    "/api/classify",
                    {
                        "items": [
                            {
                                "id": f"vis_{ctx.hwnd}_{int(time.time())}",
                                "source": "vision",
                                "app_or_domain": ctx.process_name,
                                "title": ctx.title[:240],
                                "hwnd": ctx.hwnd,
                                "bbox": ctx.bbox.__dict__ if ctx.bbox else None,
                                "image_b64": b64,
                            }
                        ]
                    },
                )
            except Exception:
                pass
