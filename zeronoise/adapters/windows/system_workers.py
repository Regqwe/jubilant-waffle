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
from zeronoise.core.domain.scoring import is_app_allowed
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
    _UIA_BBOX_PROP = 30001
    _UIA_CTRL_TYPE_PROP = 30003
    _UIA_NAME_PROP = 30005
    _UIA_AUTOMATION_ID_PROP = 30011
    _UIA_IS_OFFSCREEN_PROP = 30022
    _tls = threading.local()
    _ATOMIC_ITEM_TYPES = frozenset({50000, 50004, 50005, 50007, 50020, 50024, 50029})
    _WRAPPER_ITEM_TYPES = frozenset({50025, 50026, 50030, 50033})
    _SKIP_TYPES = frozenset({50010, 50014, 50021, 50032})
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
        50029: "DataItem",
        50030: "Document",
        50032: "Window",
        50033: "Pane",
    }

    @classmethod
    def get_last_browser_probe_meta(cls, hwnd: int | None = None, *, max_age_s: float = 1.0) -> dict[str, Any]:
        meta = getattr(cls._tls, "last_browser_probe_meta", None)
        if not isinstance(meta, dict):
            return {}
        if hwnd is not None and int(meta.get("hwnd") or 0) != int(hwnd):
            return {}
        if (time.monotonic() - float(meta.get("ts") or 0.0)) > max_age_s:
            return {}
        return dict(meta)

    @classmethod
    def get_last_messages_probe_meta(cls, hwnd: int | None = None, *, max_age_s: float = 1.0) -> dict[str, Any]:
        meta = getattr(cls._tls, "last_messages_probe_meta", None)
        if not isinstance(meta, dict):
            return {}
        if hwnd is not None and int(meta.get("hwnd") or 0) != int(hwnd):
            return {}
        if (time.monotonic() - float(meta.get("ts") or 0.0)) > max_age_s:
            return {}
        return dict(meta)

    @classmethod
    def _read_elem_pid(cls, elem: ctypes.c_void_p) -> int:
        try:
            ev = _vt(elem)
            pid = ctypes.c_int(0)
            hr = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(ev[20])(
                elem, ctypes.byref(pid)
            )
            return int(pid.value) if hr == 0 else 0
        except Exception:
            return 0

    @classmethod
    def _read_card_elem_props(cls, elem: ctypes.c_void_p, oleaut32: Any) -> dict[str, Any]:
        """Fast 3-RPC element property read for browser cards (skips CurrentAutomationId)."""
        ev = _vt(elem)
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

        b_name = ctypes.c_void_p()
        hr_n = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(ev[23])(
            elem, ctypes.byref(b_name)
        )
        nm = ""
        if hr_n == 0 and b_name.value:
            nm = ctypes.wstring_at(b_name.value)
            oleaut32.SysFreeString(b_name)

        return {
            "name": nm[:240],
            "control_type": ct_nm[:80],
            "control_type_id": ct_val,
            "bbox": box,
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
    def _clear_addr_bar_cache(cls) -> None:
        tls = cls._tls
        cache = getattr(tls, "addr_bar_cache", None)
        if isinstance(cache, dict):
            for entry in list(cache.values()):
                ptr = entry[0] if isinstance(entry, tuple) else entry
                try:
                    _release(ptr)
                except Exception:
                    pass
            cache.clear()

    @classmethod
    def _reset_session(cls) -> None:
        tls = cls._tls
        cls._clear_addr_bar_cache()
        for key in ("cache_req_chrome_children", "cache_req_subtree", "cache_req_name", "walker", "uia"):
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
            ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_int)(crv[7])(cr, 1)
        else:
            cr = None

        cr_sub = ctypes.c_void_p()
        ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(uv[20])(
            uia, ctypes.byref(cr_sub)
        )
        if cr_sub.value:
            crsv = _vt(cr_sub)
            add_p = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_int)(crsv[3])
            for prop_id in (
                cls._UIA_BBOX_PROP,
                cls._UIA_CTRL_TYPE_PROP,
                cls._UIA_NAME_PROP,
                cls._UIA_IS_OFFSCREEN_PROP,
            ):
                add_p(cr_sub, prop_id)
            # TreeScope_Subtree = 7 (Element=1 | Children=2 | Descendants=4)
            ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_int)(crsv[7])(cr_sub, 7)
        else:
            cr_sub = None

        cr_chrome_ch = ctypes.c_void_p()
        ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(uv[20])(
            uia, ctypes.byref(cr_chrome_ch)
        )
        if cr_chrome_ch.value:
            crcv = _vt(cr_chrome_ch)
            add_cp = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_int)(crcv[3])
            for prop_id in (
                cls._UIA_BBOX_PROP,
                cls._UIA_CTRL_TYPE_PROP,
                cls._UIA_NAME_PROP,
                cls._UIA_AUTOMATION_ID_PROP,
                cls._UIA_IS_OFFSCREEN_PROP,
            ):
                add_cp(cr_chrome_ch, prop_id)
            # slot 4: AddPattern(10002 = UIA_ValuePatternId)
            ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_int)(crcv[4])(cr_chrome_ch, 10002)
            # TreeScope_Element | TreeScope_Children = 3 (1 RPC per chrome container, never descends into Document DOM)
            ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_int)(crcv[7])(cr_chrome_ch, 3)
        else:
            cr_chrome_ch = None

        tls.uia = uia
        tls.walker = walker
        tls.cache_req_name = cr
        tls.cache_req_subtree = cr_sub
        tls.cache_req_chrome_children = cr_chrome_ch
        tls.addr_bar_cache = {}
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
    def select_tight_visible_items(
        cls,
        nodes: list[dict[str, Any]],
        clip_rect: tuple[int, int, int, int],
        *,
        max_items: int = 60,
    ) -> list[dict[str, Any]]:
        """Selects exact, non-overlapping tight text/card items inside clip_rect from a cached UIA node tree."""
        cx, cy, cw, ch = clip_rect
        if cw < 24 or ch < 16 or not nodes:
            return []
        cx2, cy2 = cx + cw, cy + ch

        by_id: dict[int, dict[str, Any]] = {}
        children_map: dict[int, list[int]] = {}
        for n in nodes:
            nid = int(n["id"])
            by_id[nid] = n
            pid = n.get("parent_id")
            if pid is not None:
                children_map.setdefault(int(pid), []).append(nid)

        clipped_boxes: dict[int, tuple[int, int, int, int]] = {}
        for nid, n in by_id.items():
            if n.get("is_offscreen"):
                continue
            box = n.get("bbox")
            if not box or len(box) != 4:
                continue
            bx, by, bw, bh = int(box[0]), int(box[1]), int(box[2]), int(box[3])
            if bw < 16 or bh < 12:
                continue
            ix0 = max(cx, bx)
            iy0 = max(cy, by)
            ix1 = min(cx2, bx + bw)
            iy1 = min(cy2, by + bh)
            rw, rh = ix1 - ix0, iy1 - iy0
            if rw >= 16 and rh >= 12:
                clipped_boxes[nid] = (ix0, iy0, rw, rh)

        if not clipped_boxes:
            return []

        def _aggregate_descendant_text(root_id: int, max_depth: int = 3, limit: int = 16) -> str:
            parts: list[str] = []
            seen: set[str] = set()
            stack: list[tuple[int, int]] = [(cid, 1) for cid in reversed(children_map.get(root_id, []))]
            while stack and len(parts) < limit:
                cur_id, d = stack.pop()
                if cur_id not in clipped_boxes:
                    continue
                cn = by_id.get(cur_id)
                if cn is None:
                    continue
                txt = str(cn.get("text") or "").strip()
                if txt and txt not in seen:
                    seen.add(txt)
                    parts.append(txt)
                if d < max_depth and len(parts) < limit:
                    for gcid in reversed(children_map.get(cur_id, [])):
                        stack.append((gcid, d + 1))
            return " ".join(parts)

        eff_text: dict[int, str] = {}
        for nid in clipped_boxes:
            n = by_id[nid]
            # Never emit the window root container itself when it has child controls
            if n.get("parent_id") is None and children_map.get(nid):
                continue
            ct = int(n.get("control_type_id") or 0)
            if ct in cls._SKIP_TYPES:
                continue
            own = str(n.get("text") or "").strip()
            if (not own or len(own) < 12) and ct in ({50000, 50007, 50029} | cls._WRAPPER_ITEM_TYPES):
                deep = _aggregate_descendant_text(nid, max_depth=3, limit=16)
                if len(deep) > len(own):
                    own = deep
            if len(own) >= 2:
                eff_text[nid] = own[:600]

        def _visible_text_children(nid: int) -> list[int]:
            out: list[int] = []
            stack = list(reversed(children_map.get(nid, [])))
            while stack:
                cid = stack.pop()
                if cid not in clipped_boxes:
                    continue
                cct = int(by_id[cid].get("control_type_id") or 0)
                if cct in cls._SKIP_TYPES:
                    continue
                if cid in eff_text:
                    out.append(cid)
                else:
                    stack.extend(reversed(children_map.get(cid, [])))
            return out

        def _has_nested_list_item(nid: int) -> bool:
            stack = list(children_map.get(nid, []))
            while stack:
                cid = stack.pop()
                if cid not in clipped_boxes:
                    continue
                if int(by_id[cid].get("control_type_id") or 0) in {50007, 50029}:
                    return True
                stack.extend(children_map.get(cid, []))
            return False

        suppressed: set[int] = set()
        candidates: list[dict[str, Any]] = []

        # Mark atomic ListItem/DataItem cards first so their inner fragments don't stack duplicate overlays,
        # unless a single much tighter child already holds >=85% of the text (e.g., wide empty-margin chat row).
        for nid, txt in eff_text.items():
            if nid in suppressed:
                continue
            n = by_id[nid]
            ct = int(n.get("control_type_id") or 0)
            rx, ry, rw, rh = clipped_boxes[nid]
            if ct not in {50007, 50029}:
                continue
            if rh > int(ch * 0.78) or _has_nested_list_item(nid):
                suppressed.add(nid)
                continue
            vis_kids = _visible_text_children(nid)
            if len(vis_kids) == 1:
                kid = vis_kids[0]
                _, _, kw, kh = clipped_boxes[kid]
                k_txt = eff_text.get(kid, "")
                if (kw * kh) < int(rw * rh * 0.55) and len(k_txt) >= int(len(txt) * 0.85):
                    # Child is significantly tighter and carries essentially all text -> prefer tighter child.
                    suppressed.add(nid)
                    continue
            # Cohesive card: suppress descendants so we paint ONE exact card over the message/row.
            desc_stack = list(children_map.get(nid, []))
            while desc_stack:
                did = desc_stack.pop()
                suppressed.add(did)
                desc_stack.extend(children_map.get(did, []))

        for nid, txt in eff_text.items():
            if nid in suppressed:
                continue
            n = by_id[nid]
            ct = int(n.get("control_type_id") or 0)
            if ct not in (cls._ATOMIC_ITEM_TYPES | cls._WRAPPER_ITEM_TYPES):
                continue
            rx, ry, rw, rh = clipped_boxes[nid]

            if ct in cls._WRAPPER_ITEM_TYPES:
                # Reject whole-viewport/panel wrappers and wrappers enclosing multiple distinct items
                if (rw >= int(cw * 0.90) and rh >= int(ch * 0.85)) or rh > int(ch * 0.88):
                    continue
                vis_kids = _visible_text_children(nid)
                active_kids = [k for k in vis_kids if k not in suppressed]
                if len(active_kids) >= 2:
                    continue
                if len(active_kids) == 1:
                    k_txt = eff_text.get(active_kids[0], "")
                    if len(k_txt) >= int(len(txt) * 0.85):
                        continue

            candidates.append(
                {
                    "id": nid,
                    "text": txt,
                    "control_type": cls._CONTROL_TYPE_NAMES.get(ct, str(ct)),
                    "x": rx,
                    "y": ry,
                    "w": rw,
                    "h": rh,
                    "_area": rw * rh,
                    "_depth": int(n.get("depth") or 0),
                }
            )

        # Keep tightest/deepest cards first; prune identical-text or near-duplicate overlapping outer boxes
        candidates.sort(key=lambda c: (c["_area"], -c["_depth"]))
        kept: list[dict[str, Any]] = []
        for cand in candidates:
            if len(kept) >= max_items:
                break
            cx0, cy0, cw0, ch0 = cand["x"], cand["y"], cand["w"], cand["h"]
            cx1, cy1 = cx0 + cw0, cy0 + ch0
            c_area = max(1, cand["_area"])
            c_txt = cand["text"].lower()
            redundant = False
            for prev in kept:
                px0, py0, pw0, ph0 = prev["x"], prev["y"], prev["w"], prev["h"]
                px1, py1 = px0 + pw0, py0 + ph0
                ix0, iy0 = max(cx0, px0), max(cy0, py0)
                ix1, iy1 = min(cx1, px1), min(cy1, py1)
                if ix1 <= ix0 or iy1 <= iy0:
                    continue
                inter = (ix1 - ix0) * (iy1 - iy0)
                p_area = max(1, prev["_area"])
                union = c_area + p_area - inter
                iou = inter / float(max(1, union))
                if iou >= 0.82:
                    redundant = True
                    break
                # If cand encloses prev and adds almost no new text, drop the looser outer wrapper
                if inter >= int(p_area * 0.90) and prev["text"].lower() in c_txt and len(c_txt) <= int(len(prev["text"]) * 1.18):
                    redundant = True
                    break
            if not redundant:
                kept.append(cand)

        kept.sort(key=lambda c: (c["y"], c["x"]))
        return [
            {
                "text": c["text"],
                "control_type": c["control_type"],
                "x": c["x"],
                "y": c["y"],
                "w": c["w"],
                "h": c["h"],
            }
            for c in kept
        ]

    @classmethod
    def _collect_cached_subtree_nodes_ex(
        cls,
        hwnd: int,
        union_rect: tuple[int, int, int, int],
        *,
        max_nodes: int = 900,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Captures the window's ControlView tree in ONE COM CacheRequest call and walks it in-process."""
        meta = {"truncated": False, "error": False}
        sess = cls._get_session()
        if sess is None:
            meta["error"] = True
            return [], meta
        uia, _walker, _cr_name, oleaut32 = sess
        cr_sub = getattr(cls._tls, "cache_req_subtree", None)
        if cr_sub is None or not cr_sub.value:
            meta["error"] = True
            return [], meta

        ux, uy, uw, uh = union_rect
        ux2, uy2 = ux + uw, uy + uh
        root = ctypes.c_void_p()
        to_release: list[ctypes.c_void_p] = []

        try:
            uv = _vt(uia)
            # slot 10: ElementFromHandleBuildCache
            hr = ctypes.WINFUNCTYPE(
                ctypes.c_long,
                ctypes.c_void_p,
                wintypes.HWND,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            )(uv[10])(uia, wintypes.HWND(hwnd), cr_sub, ctypes.byref(root))
            if hr != 0 or not root.value:
                meta["error"] = True
                return [], meta
            to_release.append(root)

            nodes: list[dict[str, Any]] = []
            next_id = 0
            # Queue entries: (elem_ptr, parent_id, depth)
            queue: deque[tuple[ctypes.c_void_p, int | None, int]] = deque([(root, None, 0)])
            while queue and len(nodes) < max_nodes:
                elem, parent_id, depth = queue.popleft()
                ev = _vt(elem)

                off = ctypes.c_int(0)
                hr_off = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(ev[70])(
                    elem, ctypes.byref(off)
                )
                is_offscreen = bool(hr_off == 0 and off.value != 0)

                rc = wintypes.RECT()
                hr_rc = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.RECT))(ev[75])(
                    elem, ctypes.byref(rc)
                )
                box: tuple[int, int, int, int] | None = None
                if hr_rc == 0:
                    bw = max(0, int(rc.right - rc.left))
                    bh = max(0, int(rc.bottom - rc.top))
                    if bw > 0 and bh > 0:
                        box = (int(rc.left), int(rc.top), bw, bh)

                # Prune offscreen or out-of-viewport subtrees early (keep root so we descend into children)
                if parent_id is not None:
                    if is_offscreen:
                        continue
                    if box is not None:
                        bx, by, bw, bh = box
                        if bx >= ux2 or by >= uy2 or (bx + bw) <= ux or (by + bh) <= uy:
                            continue

                ct = ctypes.c_int(0)
                hr_ct = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(ev[53])(
                    elem, ctypes.byref(ct)
                )
                ct_val = int(ct.value) if hr_ct == 0 else 0

                b_name = ctypes.c_void_p()
                hr_nm = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(ev[55])(
                    elem, ctypes.byref(b_name)
                )
                nm = ""
                if hr_nm == 0 and b_name.value:
                    nm = ctypes.wstring_at(b_name.value)
                    oleaut32.SysFreeString(b_name)

                cur_id = next_id
                next_id += 1
                nodes.append(
                    {
                        "id": cur_id,
                        "parent_id": parent_id,
                        "text": nm,
                        "control_type_id": ct_val,
                        "bbox": box,
                        "is_offscreen": is_offscreen,
                        "depth": depth,
                    }
                )

                # slot 19: GetCachedChildren -> IUIAutomationElementArray (in-process, 0 COM RPCs)
                arr = ctypes.c_void_p()
                hr_ch = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(ev[19])(
                    elem, ctypes.byref(arr)
                )
                if hr_ch == 0 and arr.value:
                    to_release.append(arr)
                    av = _vt(arr)
                    length = ctypes.c_int(0)
                    ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(av[3])(
                        arr, ctypes.byref(length)
                    )
                    get_el = ctypes.WINFUNCTYPE(
                        ctypes.c_long, ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)
                    )(av[4])
                    for idx in range(int(length.value)):
                        if len(nodes) + len(queue) >= max_nodes:
                            meta["truncated"] = True
                            break
                        cptr = ctypes.c_void_p()
                        if get_el(arr, idx, ctypes.byref(cptr)) == 0 and cptr.value:
                            to_release.append(cptr)
                            queue.append((cptr, cur_id, depth + 1))

            if queue or len(nodes) >= max_nodes:
                meta["truncated"] = True
            return nodes, meta
        except Exception:
            cls._reset_session()
            meta["error"] = True
            return [], meta
        finally:
            for item in to_release:
                _release(item)

    @classmethod
    def _collect_cached_subtree_nodes(
        cls,
        hwnd: int,
        union_rect: tuple[int, int, int, int],
        *,
        max_nodes: int = 900,
    ) -> list[dict[str, Any]]:
        nodes, _meta = cls._collect_cached_subtree_nodes_ex(hwnd, union_rect, max_nodes=max_nodes)
        return nodes

    @classmethod
    def _fallback_point_probe(
        cls,
        clip_rect: tuple[int, int, int, int],
        *,
        max_items: int = 30,
        occluded_out: list[tuple[int, int]] | None = None,
    ) -> list[dict[str, Any]]:
        """Lightweight 12-point ElementFromPoint fallback only when cached subtree returns 0 items."""
        cx, cy, cw, ch = clip_rect
        cx2, cy2 = cx + cw, cy + ch
        sess = cls._get_session()
        if sess is None:
            return []
        uia, walker, _cr, oleaut32 = sess
        to_release: list[ctypes.c_void_p] = []
        nodes: list[dict[str, Any]] = []
        seen_rects: set[tuple[int, int, int, int]] = set()
        next_id = 0
        own_pid = os.getpid()
        try:
            uv = _vt(uia)
            wv = _vt(walker)
            efp_fn = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, wintypes.POINT, ctypes.POINTER(ctypes.c_void_p))(
                uv[7]
            )
            parent_fn = ctypes.WINFUNCTYPE(
                ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
            )(wv[3])
            xs = (cx + int(cw * 0.28), cx + int(cw * 0.65))
            step_y = max(48, ch // 7)
            ys = list(range(cy + 24, cy2 - 12, step_y))[:8]
            for py in ys:
                if len(nodes) >= max_items * 2:
                    break
                for px in xs:
                    hit = ctypes.c_void_p()
                    if efp_fn(uia, wintypes.POINT(int(px), int(py)), ctypes.byref(hit)) != 0 or not hit.value:
                        continue
                    to_release.append(hit)
                    if cls._read_elem_pid(hit) == own_pid:
                        if occluded_out is not None:
                            occluded_out.append((int(px), int(py)))
                        continue
                    cur = hit
                    for depth in range(3):
                        props = cls._read_elem_props(cur, oleaut32)
                        ct_val = int(props.get("control_type_id") or 0)
                        if ct_val == 50032:
                            break
                        bdict = props.get("bbox")
                        if isinstance(bdict, dict):
                            rkey = (bdict["x"], bdict["y"], bdict["w"], bdict["h"])
                            if rkey not in seen_rects and props.get("name"):
                                seen_rects.add(rkey)
                                nodes.append(
                                    {
                                        "id": next_id,
                                        "parent_id": None,
                                        "text": props["name"],
                                        "control_type_id": ct_val,
                                        "bbox": rkey,
                                        "is_offscreen": False,
                                        "depth": 3 - depth,
                                    }
                                )
                                next_id += 1
                                break
                        parent = ctypes.c_void_p()
                        if parent_fn(walker, cur, ctypes.byref(parent)) != 0 or not parent.value:
                            break
                        to_release.append(parent)
                        cur = parent
            return cls.select_tight_visible_items(nodes, clip_rect, max_items=max_items)
        except Exception:
            cls._reset_session()
            return []
        finally:
            for item in to_release:
                _release(item)

    @classmethod
    def read_visible_messages_in_rects(
        cls,
        hwnd: int,
        target_rects: dict[str, tuple[int, int, int, int]],
        *,
        max_nodes: int = 900,
        max_items_per_rect: int = 45,
    ) -> dict[str, list[dict[str, Any]]]:
        """Reads ALL target rects on hwnd in ONE single cached UIA snapshot (10x-20x faster than per-rect RPC)."""
        if sys.platform != "win32" or not hwnd or not target_rects:
            return {rid: [] for rid in target_rects}

        valid_rects = {
            rid: r for rid, r in target_rects.items() if r[2] >= 24 and r[3] >= 16
        }
        if not valid_rects:
            return {rid: [] for rid in target_rects}

        ux0 = min(r[0] for r in valid_rects.values())
        uy0 = min(r[1] for r in valid_rects.values())
        ux1 = max(r[0] + r[2] for r in valid_rects.values())
        uy1 = max(r[1] + r[3] for r in valid_rects.values())
        nodes, sub_meta = cls._collect_cached_subtree_nodes_ex(
            hwnd, (ux0, uy0, ux1 - ux0, uy1 - uy0), max_nodes=max_nodes
        )

        out: dict[str, list[dict[str, Any]]] = {rid: [] for rid in target_rects}
        fallback_used = False
        occluded_points: list[tuple[int, int]] = []
        for rid, rect in valid_rects.items():
            items = cls.select_tight_visible_items(nodes, rect, max_items=max_items_per_rect)
            if not items and not nodes:
                fallback_used = True
                items = cls._fallback_point_probe(
                    rect,
                    max_items=min(30, max_items_per_rect),
                    occluded_out=occluded_points,
                )
            out[rid] = items

        cls._tls.last_messages_probe_meta = {
            "hwnd": int(hwnd),
            "truncated": bool(sub_meta.get("truncated")),
            "error": bool(sub_meta.get("error")),
            "fallback_used": fallback_used,
            "occluded_points": occluded_points,
            "raw_node_count": len(nodes),
            "ts": time.monotonic(),
        }
        return out

    @classmethod
    def read_visible_messages_in_rect(
        cls,
        hwnd: int,
        clip_rect: tuple[int, int, int, int],
        *,
        max_nodes: int = 900,
        max_items: int = 45,
    ) -> list[dict[str, Any]]:
        """Single-rect convenience wrapper over read_visible_messages_in_rects."""
        return cls.read_visible_messages_in_rects(
            hwnd,
            {"single": clip_rect},
            max_nodes=max_nodes,
            max_items_per_rect=max_items,
        ).get("single", [])

    @classmethod
    def _read_elem_value(cls, elem: ctypes.c_void_p, oleaut32: Any) -> str:
        """Reads IUIAutomationValuePattern::CurrentValue (pattern 10002) safely."""
        pat = ctypes.c_void_p()
        try:
            ev = _vt(elem)
            iid_val = _to_guid("A94CD8B1-0844-4CD6-9D2D-640537AB39E9")
            hr_p = ctypes.WINFUNCTYPE(
                ctypes.c_long,
                ctypes.c_void_p,
                ctypes.c_int,
                ctypes.POINTER(_GUID),
                ctypes.POINTER(ctypes.c_void_p),
            )(ev[14])(elem, 10002, ctypes.byref(iid_val), ctypes.byref(pat))
            if hr_p != 0 or not pat.value:
                return ""
            pv = _vt(pat)
            bstr = ctypes.c_void_p()
            hr_v = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(pv[4])(
                pat, ctypes.byref(bstr)
            )
            if hr_v == 0 and bstr.value:
                val = ctypes.wstring_at(bstr.value)
                oleaut32.SysFreeString(bstr)
                return val[:512].strip()
            return ""
        except Exception:
            return ""
        finally:
            _release(pat)

    @classmethod
    def _read_cached_elem_value(cls, elem: ctypes.c_void_p, oleaut32: Any) -> str:
        """Reads cached IUIAutomationValuePattern::CachedValue (pattern 10002), falling back to live ValuePattern."""
        pat = ctypes.c_void_p()
        try:
            ev = _vt(elem)
            iid_val = _to_guid("A94CD8B1-0844-4CD6-9D2D-640537AB39E9")
            # slot 15: GetCachedPatternAs
            hr_p = ctypes.WINFUNCTYPE(
                ctypes.c_long,
                ctypes.c_void_p,
                ctypes.c_int,
                ctypes.POINTER(_GUID),
                ctypes.POINTER(ctypes.c_void_p),
            )(ev[15])(elem, 10002, ctypes.byref(iid_val), ctypes.byref(pat))
            if hr_p == 0 and pat.value:
                pv = _vt(pat)
                bstr = ctypes.c_void_p()
                # slot 6 on IUIAutomationValuePattern is get_CachedValue
                hr_v = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(pv[6])(
                    pat, ctypes.byref(bstr)
                )
                if hr_v == 0 and bstr.value:
                    val = ctypes.wstring_at(bstr.value)
                    oleaut32.SysFreeString(bstr)
                    clean = val[:512].strip()
                    if clean:
                        return clean
        except Exception:
            pass
        finally:
            _release(pat)
        return cls._read_elem_value(elem, oleaut32)

    @classmethod
    def _read_elem_bstr(cls, elem: ctypes.c_void_p, slot: int, oleaut32: Any) -> str:
        bs = ctypes.c_void_p()
        try:
            hr = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(
                _vt(elem)[slot]
            )(elem, ctypes.byref(bs))
            if hr == 0 and bs.value:
                val = ctypes.wstring_at(bs.value)
                oleaut32.SysFreeString(bs)
                return val[:512]
        except Exception:
            pass
        return ""

    @classmethod
    def _read_elem_is_offscreen(cls, elem: ctypes.c_void_p, *, cached: bool) -> bool:
        slot = 70 if cached else 38
        off = ctypes.c_int(0)
        try:
            hr = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(
                _vt(elem)[slot]
            )(elem, ctypes.byref(off))
            return bool(hr == 0 and off.value != 0)
        except Exception:
            return False

    _SEMANTIC_ADDR_IDS = frozenset(
        {"view_1018", "address_edit_box", "urlbar-input", "omnibox", "addressbar"}
    )
    _SEMANTIC_ADDR_NAME_PARTS = (
        "адресная строка",
        "умная строка",
        "введите адрес",
        "address and search bar",
        "address bar",
        "search or enter address",
        "location bar",
        "url bar",
        "omnibox",
        "smartbox",
    )

    @classmethod
    def _is_semantic_addr_bar(cls, name: str, automation_id: str) -> bool:
        aid = (automation_id or "").strip().lower()
        if aid in cls._SEMANTIC_ADDR_IDS:
            return True
        norm_name = " ".join((name or "").replace("\u00a0", " ").split()).lower()
        if not norm_name:
            return False
        return any(part in norm_name for part in cls._SEMANTIC_ADDR_NAME_PARTS)

    @staticmethod
    def _is_internal_browser_url(url: str) -> bool:
        low = (url or "").strip().lower()
        return low.startswith(
            ("chrome:", "about:", "edge:", "browser:", "yandex:", "chrome-extension:", "extension:", "devtools:", "javascript:")
        )

    @staticmethod
    def _normalize_browser_url_candidate(raw: str) -> str:
        val = (raw or "").strip()
        if not val or " " in val or "\n" in val or "\r" in val:
            return ""
        low = val.lower()
        if low.startswith(("http://", "https://")):
            return val
        if low.startswith(("about:", "chrome:", "edge:", "browser:", "yandex:", "file:", "javascript:")):
            return val
        if low == "localhost" or low.startswith(("localhost:", "localhost/")):
            return f"http://{val}"
        # Bare domain/path shown in Chromium/Yandex omnibox (e.g. "youtube.com/shorts/abc")
        if "." in val and not val.startswith(".") and len(val) >= 4:
            return f"https://{val}"
        return ""

    @staticmethod
    def _is_addr_bar_rect_valid(
        bx: int,
        by: int,
        bw: int,
        bh: int,
        win_x: int,
        win_y: int,
        win_w: int,
        win_h: int,
        top_band: int,
        bot_band: int,
    ) -> bool:
        if bw < 100 or bh < 8 or bh > 110:
            return False
        if bx < (win_x - 80) or (bx + bw) > (win_x + win_w + 80):
            return False
        if by < (win_y - 40) or (by + bh) > (win_y + win_h + 40):
            return False
        return by <= top_band or by >= bot_band

    @classmethod
    def _is_addr_bar_candidate_rect(
        cls,
        bx: int,
        by: int,
        bw: int,
        bh: int,
        win_x: int,
        win_y: int,
        win_w: int,
        win_h: int,
        top_band: int,
        bot_band: int,
        *,
        is_semantic: bool,
    ) -> bool:
        if cls._is_addr_bar_rect_valid(bx, by, bw, bh, win_x, win_y, win_w, win_h, top_band, bot_band):
            return True
        # Yandex Browser 26.11+ exposes semantic Edit ("Адресная строка... / view_1018") with collapsed (0,0,0,0) rect
        return bool(is_semantic and bw == 0 and bh == 0)

    @classmethod
    def _choose_document_fallback_url(cls, docs: list[tuple[str, bool, int]]) -> str:
        valid = [(str(u), bool(off), int(area)) for u, off, area in docs if u]
        if not valid:
            return ""
        valid.sort(key=lambda item: (1 if cls._is_internal_browser_url(item[0]) else 0, 1 if item[1] else 0, -item[2]))
        return valid[0][0]

    @classmethod
    def _cache_addr_bar(cls, hwnd: int, elem: ctypes.c_void_p, *, is_semantic: bool = False) -> None:
        if not elem or not elem.value:
            return
        cache = getattr(cls._tls, "addr_bar_cache", None)
        if not isinstance(cache, dict):
            cache = {}
            cls._tls.addr_bar_cache = cache
        prev = cache.pop(hwnd, None)
        if prev is not None:
            _release(prev[0])
        while len(cache) >= 8:
            oldest_k = next(iter(cache))
            old_entry = cache.pop(oldest_k)
            _release(old_entry[0])
        ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(_vt(elem)[1])(elem)
        cache[hwnd] = (ctypes.c_void_p(elem.value), bool(is_semantic), 0.0)

    @classmethod
    def _evict_addr_bar(cls, hwnd: int) -> None:
        cache = getattr(cls._tls, "addr_bar_cache", None)
        if isinstance(cache, dict):
            prev = cache.pop(hwnd, None)
            if prev is not None:
                _release(prev[0])

    @classmethod
    def _try_read_cached_addr_bar(
        cls,
        hwnd: int,
        win_x: int,
        win_y: int,
        win_w: int,
        win_h: int,
        top_band: int,
        bot_band: int,
        oleaut32: Any,
    ) -> tuple[bool, str]:
        cache = getattr(cls._tls, "addr_bar_cache", None)
        if not isinstance(cache, dict) or hwnd not in cache:
            return False, ""
        entry = cache[hwnd]
        if len(entry) >= 3:
            cached_ptr, is_semantic, last_empty_ts = entry[0], bool(entry[1]), float(entry[2])
        else:
            cached_ptr, is_semantic, last_empty_ts = entry[0], False, float(entry[1])
        if not cached_ptr or not cached_ptr.value:
            cache.pop(hwnd, None)
            return False, ""
        try:
            ev = _vt(cached_ptr)
            rc = wintypes.RECT()
            hr_r = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.RECT))(ev[43])(
                cached_ptr, ctypes.byref(rc)
            )
            bw = max(0, int(rc.right - rc.left))
            bh = max(0, int(rc.bottom - rc.top))
            if hr_r != 0 or not cls._is_addr_bar_candidate_rect(
                int(rc.left),
                int(rc.top),
                bw,
                bh,
                win_x,
                win_y,
                win_w,
                win_h,
                top_band,
                bot_band,
                is_semantic=is_semantic,
            ):
                cls._evict_addr_bar(hwnd)
                return False, ""
            if is_semantic and bw == 0 and bh == 0:
                ct = ctypes.c_int(0)
                hr_ct = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(ev[21])(
                    cached_ptr, ctypes.byref(ct)
                )
                if hr_ct != 0 or int(ct.value) not in (50004, 50003):
                    cls._evict_addr_bar(hwnd)
                    return False, ""
            val = cls._read_elem_value(cached_ptr, oleaut32)
            norm = cls._normalize_browser_url_candidate(val)
            if norm:
                return True, norm
            if val:
                if is_semantic:
                    return True, ""
                cls._evict_addr_bar(hwnd)
                return False, ""
            if not is_semantic:
                cls._evict_addr_bar(hwnd)
                return False, ""
            now = time.monotonic()
            if last_empty_ts > 0.0 and (now - last_empty_ts) < 0.35:
                return True, ""
            cache[hwnd] = (cached_ptr, True, now)
            return False, ""
        except Exception:
            cls._evict_addr_bar(hwnd)
            return False, ""

    @classmethod
    def _probe_addr_bar_by_point(
        cls,
        uia: ctypes.c_void_p,
        walker: ctypes.c_void_p,
        oleaut32: Any,
        hwnd: int,
        win_x: int,
        win_y: int,
        win_w: int,
        win_h: int,
        top_band: int,
        bot_band: int,
        deadline: float,
    ) -> str:
        """Fast O(1) cold-start probe on unoccluded top browser chrome via ElementFromPoint."""
        if USER32 is None or win_w < 240:
            return ""
        hwnd_pid = wintypes.DWORD(0)
        USER32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(hwnd_pid))
        target_pid = int(hwnd_pid.value)

        uv = _vt(uia)
        wv = _vt(walker)
        efp_fn = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, wintypes.POINT, ctypes.POINTER(ctypes.c_void_p))(
            uv[7]
        )
        parent_fn = ctypes.WINFUNCTYPE(
            ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
        )(wv[3])

        probe_ys = (win_y + 42, win_y + 72, win_y + 96, win_y + 26)
        probe_xs = (win_x + int(win_w * 0.46), win_x + int(win_w * 0.30))

        for py in probe_ys:
            if py > top_band or time.monotonic() >= deadline:
                break
            for px in probe_xs:
                if time.monotonic() >= deadline:
                    return ""
                pt = wintypes.POINT(int(px), int(py))
                w_at = USER32.WindowFromPoint(pt)
                if not w_at:
                    continue
                root_at = USER32.GetAncestor(w_at, 2)  # GA_ROOT = 2
                if int(root_at or w_at) != int(hwnd):
                    continue

                hit = ctypes.c_void_p()
                if efp_fn(uia, pt, ctypes.byref(hit)) != 0 or not hit.value:
                    continue
                chain: list[ctypes.c_void_p] = [hit]
                try:
                    cur = hit
                    for _ in range(3):
                        cv = _vt(cur)
                        ct = ctypes.c_int(0)
                        if ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(cv[21])(
                            cur, ctypes.byref(ct)
                        ) == 0 and int(ct.value) in (50004, 50003):
                            ep = ctypes.c_int(0)
                            hr_ep = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(
                                cv[20]
                            )(cur, ctypes.byref(ep))
                            if target_pid and hr_ep == 0 and int(ep.value) != target_pid:
                                break
                            nm = cls._read_elem_bstr(cur, 23, oleaut32)
                            aid = cls._read_elem_bstr(cur, 29, oleaut32)
                            is_sem = cls._is_semantic_addr_bar(nm, aid)
                            rc = wintypes.RECT()
                            hr_rc = ctypes.WINFUNCTYPE(
                                ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.RECT)
                            )(cv[43])(cur, ctypes.byref(rc))
                            if hr_rc == 0 and cls._is_addr_bar_candidate_rect(
                                int(rc.left),
                                int(rc.top),
                                max(0, int(rc.right - rc.left)),
                                max(0, int(rc.bottom - rc.top)),
                                win_x,
                                win_y,
                                win_w,
                                win_h,
                                top_band,
                                bot_band,
                                is_semantic=is_sem,
                            ):
                                val = cls._read_elem_value(cur, oleaut32)
                                norm = cls._normalize_browser_url_candidate(val)
                                if norm:
                                    cls._cache_addr_bar(hwnd, cur, is_semantic=is_sem)
                                    return norm
                        parent = ctypes.c_void_p()
                        if parent_fn(walker, cur, ctypes.byref(parent)) != 0 or not parent.value:
                            break
                        chain.append(parent)
                        cur = parent
                finally:
                    for item in chain:
                        _release(item)
        return ""

    @classmethod
    def _discover_addr_bar_walker(
        cls,
        uia: ctypes.c_void_p,
        walker: ctypes.c_void_p,
        oleaut32: Any,
        hwnd: int,
        win_x: int,
        win_y: int,
        win_w: int,
        win_h: int,
        top_band: int,
        bot_band: int,
        max_nodes: int,
        deadline: float,
    ) -> tuple[str, str, ctypes.c_void_p | None]:
        """Guaranteed ControlViewWalker BFS fallback (proven on Yandex Browser chrome) using only 2 RPCs/node.

        Never skips containers on IsOffscreen or a narrow control-type whitelist; never descends into Document (50030).
        Caches the located Edit/ComboBox pointer in addr_bar_cache[hwnd] for ~1-3ms warm repeat reads.
        """
        uv = _vt(uia)
        wv = _vt(walker)
        to_release: list[ctypes.c_void_p] = []
        doc_candidates: list[tuple[str, bool, int]] = []
        geom_fallback: tuple[str, ctypes.c_void_p] | None = None
        empty_edit: ctypes.c_void_p | None = None

        try:
            root = ctypes.c_void_p()
            hr = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, wintypes.HWND, ctypes.POINTER(ctypes.c_void_p))(
                uv[6]
            )(uia, wintypes.HWND(hwnd), ctypes.byref(root))
            if hr != 0 or not root.value:
                return "", "", None
            to_release.append(root)

            first_child_fn = ctypes.WINFUNCTYPE(
                ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
            )(wv[4])
            next_sib_fn = ctypes.WINFUNCTYPE(
                ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
            )(wv[6])

            queue: deque[tuple[ctypes.c_void_p, int]] = deque([(root, 0)])
            visited = 0
            limit_nodes = max(600, int(max_nodes))
            while queue and visited < limit_nodes and time.monotonic() < deadline:
                cur, depth = queue.popleft()
                visited += 1
                cv = _vt(cur)

                ct = ctypes.c_int(0)
                hr_c = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(cv[21])(
                    cur, ctypes.byref(ct)
                )
                ct_val = int(ct.value) if hr_c == 0 else 0

                if ct_val == 50030:  # Document (web page DOM) — NEVER descend!
                    dval = cls._read_elem_value(cur, oleaut32)
                    dnorm = cls._normalize_browser_url_candidate(dval)
                    if dnorm:
                        is_off = cls._read_elem_is_offscreen(cur, cached=False)
                        drc = wintypes.RECT()
                        hr_drc = ctypes.WINFUNCTYPE(
                            ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.RECT)
                        )(cv[43])(cur, ctypes.byref(drc))
                        darea = (
                            max(0, int(drc.right - drc.left)) * max(0, int(drc.bottom - drc.top))
                            if hr_drc == 0
                            else 0
                        )
                        doc_candidates.append((dnorm, is_off, darea))
                    continue

                rc = wintypes.RECT()
                hr_r = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.RECT))(cv[43])(
                    cur, ctypes.byref(rc)
                )
                bx = int(rc.left) if hr_r == 0 else win_x
                by = int(rc.top) if hr_r == 0 else win_y
                bw = max(0, int(rc.right - rc.left)) if hr_r == 0 else 0
                bh = max(0, int(rc.bottom - rc.top)) if hr_r == 0 else 0
                by2 = by + bh

                if depth >= 2 and bw > 0 and bh > 0 and by > top_band and by2 < bot_band:
                    continue

                if ct_val in (50004, 50003):
                    nm = cls._read_elem_bstr(cur, 23, oleaut32)
                    aid = cls._read_elem_bstr(cur, 29, oleaut32)
                    is_sem = cls._is_semantic_addr_bar(nm, aid)
                    if cls._is_addr_bar_candidate_rect(
                        bx, by, bw, bh, win_x, win_y, win_w, win_h, top_band, bot_band, is_semantic=is_sem
                    ):
                        val = cls._read_elem_value(cur, oleaut32)
                        norm = cls._normalize_browser_url_candidate(val)
                        if norm and is_sem:
                            cls._cache_addr_bar(hwnd, cur, is_semantic=True)
                            return norm, cls._choose_document_fallback_url(doc_candidates), None
                        if norm and not is_sem and geom_fallback is None:
                            ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(cv[1])(cur)
                            geom_fallback = (norm, ctypes.c_void_p(cur.value))
                        if not val and ct_val == 50004 and is_sem and empty_edit is None:
                            ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(cv[1])(cur)
                            empty_edit = ctypes.c_void_p(cur.value)
                        if ct_val == 50004:
                            continue

                if depth >= 14:
                    continue
                child = ctypes.c_void_p()
                if first_child_fn(walker, cur, ctypes.byref(child)) == 0 and child.value:
                    to_release.append(child)
                    sib_count = 0
                    c_cur = child
                    while c_cur.value and sib_count < 80 and (visited + len(queue)) < limit_nodes:
                        queue.append((c_cur, depth + 1))
                        sib_count += 1
                        nxt = ctypes.c_void_p()
                        if next_sib_fn(walker, c_cur, ctypes.byref(nxt)) != 0 or not nxt.value:
                            break
                        to_release.append(nxt)
                        c_cur = nxt

            if geom_fallback is not None:
                cls._cache_addr_bar(hwnd, geom_fallback[1], is_semantic=False)
                return geom_fallback[0], cls._choose_document_fallback_url(doc_candidates), None
            return "", cls._choose_document_fallback_url(doc_candidates), empty_edit
        except Exception:
            if empty_edit is not None:
                _release(empty_edit)
            raise
        finally:
            if geom_fallback is not None:
                _release(geom_fallback[1])
            for item in to_release:
                _release(item)

    @classmethod
    def read_browser_address_url(
        cls,
        hwnd: int,
        window_bbox: Any,
        *,
        max_nodes: int = 600,
        time_budget_ms: float = 1200.0,
    ) -> str:
        """Reads the active browser tab URL (~1-3ms warm via per-HWND cache; level-cached chrome + ControlViewWalker fallback for Yandex, never enters Document DOM)."""
        if sys.platform != "win32" or not hwnd or window_bbox is None:
            return ""
        sess = cls._get_session()
        if sess is None:
            return ""
        uia, walker, _cr, oleaut32 = sess
        win_x = int(getattr(window_bbox, "x", 0))
        win_y = int(getattr(window_bbox, "y", 0))
        win_w = int(getattr(window_bbox, "w", 0))
        win_h = int(getattr(window_bbox, "h", 0))
        top_band = win_y + max(240, int(win_h * 0.28))
        bot_band = (win_y + win_h) - 140

        # Fast path 0: per-HWND cached Edit element (~1-3ms, tracks tab switches & SPA pushState automatically)
        hit, cached_url = cls._try_read_cached_addr_bar(
            hwnd, win_x, win_y, win_w, win_h, top_band, bot_band, oleaut32
        )
        if hit:
            return cached_url

        start_ts = time.monotonic()
        total_budget_sec = max(0.05, float(time_budget_ms) / 1000.0)
        deadline = start_ts + total_budget_sec
        fast_deadline = min(deadline, start_ts + min(0.35, total_budget_sec * 0.45))

        # Fast path 1: level-by-level BuildUpdatedCache(TreeScope=3) — 1 RPC per chrome container, skips Document & atomic leaves
        # Never prunes containers on IsOffscreen or narrow control-type whitelists (Yandex custom views).
        cr_ch = getattr(cls._tls, "cache_req_chrome_children", None)
        leaf_skip_types = {50005, 50006, 50014, 50019, 50020, 50038}  # Hyperlink, Image, ScrollBar, TabItem, Text, Separator
        to_release: list[ctypes.c_void_p] = []
        all_doc_candidates: list[tuple[str, bool, int]] = []
        geom_fallback: tuple[str, ctypes.c_void_p] | None = None
        empty_edit_candidate: ctypes.c_void_p | None = None
        walker_empty_edit: ctypes.c_void_p | None = None

        try:
            if cr_ch is not None and cr_ch.value:
                uv = _vt(uia)
                root = ctypes.c_void_p()
                # slot 10: ElementFromHandleBuildCache
                hr = ctypes.WINFUNCTYPE(
                    ctypes.c_long,
                    ctypes.c_void_p,
                    wintypes.HWND,
                    ctypes.c_void_p,
                    ctypes.POINTER(ctypes.c_void_p),
                )(uv[10])(uia, wintypes.HWND(hwnd), cr_ch, ctypes.byref(root))
                if hr == 0 and root.value:
                    to_release.append(root)
                    queue: deque[tuple[ctypes.c_void_p, int, bool]] = deque([(root, 0, True)])
                    nodes_seen = 0
                    rpc_calls = 1
                    max_rpcs = max(24, min(140, int(max_nodes) // 3))

                    while queue and nodes_seen < max_nodes and rpc_calls < max_rpcs and time.monotonic() < fast_deadline:
                        elem, depth, children_cached = queue.popleft()
                        if not children_cached:
                            updated = ctypes.c_void_p()
                            ev0 = _vt(elem)
                            # slot 9: BuildUpdatedCache
                            hr_u = ctypes.WINFUNCTYPE(
                                ctypes.c_long,
                                ctypes.c_void_p,
                                ctypes.c_void_p,
                                ctypes.POINTER(ctypes.c_void_p),
                            )(ev0[9])(elem, cr_ch, ctypes.byref(updated))
                            rpc_calls += 1
                            if hr_u != 0 or not updated.value:
                                continue
                            to_release.append(updated)
                            elem = updated

                        ev = _vt(elem)
                        arr = ctypes.c_void_p()
                        hr_ch = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(ev[19])(
                            elem, ctypes.byref(arr)
                        )
                        if hr_ch != 0 or not arr.value:
                            continue
                        to_release.append(arr)
                        av = _vt(arr)
                        length = ctypes.c_int(0)
                        ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(av[3])(
                            arr, ctypes.byref(length)
                        )
                        get_el = ctypes.WINFUNCTYPE(
                            ctypes.c_long, ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)
                        )(av[4])

                        for idx in range(int(length.value)):
                            if nodes_seen >= max_nodes or time.monotonic() >= fast_deadline:
                                break
                            cptr = ctypes.c_void_p()
                            if get_el(arr, idx, ctypes.byref(cptr)) != 0 or not cptr.value:
                                continue
                            to_release.append(cptr)
                            nodes_seen += 1
                            cv = _vt(cptr)

                            ct = ctypes.c_int(0)
                            if ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(cv[53])(
                                cptr, ctypes.byref(ct)
                            ) != 0:
                                continue
                            ct_val = int(ct.value)

                            rc = wintypes.RECT()
                            hr_rc = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.RECT))(cv[75])(
                                cptr, ctypes.byref(rc)
                            )
                            bx = int(rc.left) if hr_rc == 0 else win_x
                            by = int(rc.top) if hr_rc == 0 else win_y
                            bw = max(0, int(rc.right - rc.left)) if hr_rc == 0 else 0
                            bh = max(0, int(rc.bottom - rc.top)) if hr_rc == 0 else 0
                            by2 = by + bh

                            if ct_val == 50030:  # Document (web page DOM) — NEVER descend; rank visible active doc over hidden NTP
                                dval = cls._read_cached_elem_value(cptr, oleaut32)
                                dnorm = cls._normalize_browser_url_candidate(dval)
                                if dnorm:
                                    d_off = cls._read_elem_is_offscreen(cptr, cached=True)
                                    all_doc_candidates.append((dnorm, d_off, bw * bh))
                                continue

                            if ct_val in leaf_skip_types:
                                continue

                            if ct_val in (50004, 50003):
                                nm = cls._read_elem_bstr(cptr, 55, oleaut32)
                                aid = cls._read_elem_bstr(cptr, 61, oleaut32)
                                if not nm and not aid:
                                    nm = cls._read_elem_bstr(cptr, 23, oleaut32)
                                    aid = cls._read_elem_bstr(cptr, 29, oleaut32)
                                is_sem = cls._is_semantic_addr_bar(nm, aid)
                                if cls._is_addr_bar_candidate_rect(
                                    bx, by, bw, bh, win_x, win_y, win_w, win_h, top_band, bot_band, is_semantic=is_sem
                                ):
                                    val = cls._read_cached_elem_value(cptr, oleaut32)
                                    norm = cls._normalize_browser_url_candidate(val)
                                    if norm and is_sem:
                                        cls._cache_addr_bar(hwnd, cptr, is_semantic=True)
                                        return norm
                                    if norm and not is_sem and geom_fallback is None:
                                        geom_fallback = (norm, cptr)
                                    if not val and ct_val == 50004 and is_sem and empty_edit_candidate is None:
                                        empty_edit_candidate = cptr
                                    if ct_val == 50004:
                                        continue

                            if depth < 16:
                                if bw > 0 and bh > 0 and by > top_band and by2 < bot_band:
                                    continue
                                queue.append((cptr, depth + 1, False))

            # Fallback 2: Proven ControlViewWalker BFS (crosses Yandex custom chrome/provider boundaries where GetCachedChildren stops)
            if time.monotonic() < deadline:
                w_url, w_doc, walker_empty_edit = cls._discover_addr_bar_walker(
                    uia,
                    walker,
                    oleaut32,
                    hwnd,
                    win_x,
                    win_y,
                    win_w,
                    win_h,
                    top_band,
                    bot_band,
                    max_nodes,
                    deadline,
                )
                if w_url:
                    return w_url
                if w_doc:
                    all_doc_candidates.append((w_doc, False, 1))

            if geom_fallback is not None:
                cls._cache_addr_bar(hwnd, geom_fallback[1], is_semantic=False)
                return geom_fallback[0]

            # Fallback 3: top-chrome ElementFromPoint probe for unoccluded custom browser chrome
            if time.monotonic() < deadline:
                efp_url = cls._probe_addr_bar_by_point(
                    uia, walker, oleaut32, hwnd, win_x, win_y, win_w, win_h, top_band, bot_band, deadline
                )
                if efp_url:
                    return efp_url

            chosen_doc = cls._choose_document_fallback_url(all_doc_candidates)
            if chosen_doc:
                return chosen_doc
            if walker_empty_edit is not None:
                cls._cache_addr_bar(hwnd, walker_empty_edit, is_semantic=True)
            elif empty_edit_candidate is not None:
                cls._cache_addr_bar(hwnd, empty_edit_candidate, is_semantic=True)
            return ""
        except Exception:
            cls._reset_session()
            return ""
        finally:
            if walker_empty_edit is not None:
                _release(walker_empty_edit)
            for item in to_release:
                _release(item)

    @classmethod
    def probe_browser_visible_cards(
        cls,
        hwnd: int,
        viewport_rect: tuple[int, int, int, int],
        *,
        max_items: int = 24,
        time_budget_ms: float = 180.0,
    ) -> list[dict[str, Any]]:
        """Zero-stall ElementFromPoint grid probe for visible web cards (thumbnails + titles) without TreeScope_Subtree."""
        if sys.platform != "win32" or not hwnd:
            return []
        vx, vy, vw, vh = viewport_rect
        if vw < 240 or vh < 180:
            return []
        vx2, vy2 = vx + vw, vy + vh
        vp_area = max(1, vw * vh)

        sess = cls._get_session()
        if sess is None:
            cls._tls.last_browser_probe_meta = {
                "hwnd": int(hwnd),
                "budget_exhausted": False,
                "occluded_points": [],
                "points_probed": 0,
                "points_total": 0,
                "error": True,
                "ts": time.monotonic(),
            }
            return []
        uia, walker, _cr, oleaut32 = sess
        deadline = time.monotonic() + (max(15.0, float(time_budget_ms)) / 1000.0)
        to_release: list[ctypes.c_void_p] = []
        raw_cards: list[dict[str, Any]] = []
        seen_keys: set[tuple[int, int, int, int]] = set()
        discovered_boxes: list[tuple[int, int, int, int]] = []
        occluded_points: list[tuple[int, int]] = []
        own_pid = os.getpid()
        points_probed = 0
        budget_exhausted = False
        had_error = False

        # 4x5 grid spanning visible web viewport (skips far-left nav bar & right scrollbar)
        xs = [vx + int(vw * f) for f in (0.17, 0.39, 0.61, 0.83)]
        ys = [vy + int(vh * f) for f in (0.12, 0.30, 0.48, 0.68, 0.86)]
        points_total = len(xs) * len(ys)

        try:
            uv = _vt(uia)
            wv = _vt(walker)
            efp_fn = ctypes.WINFUNCTYPE(
                ctypes.c_long, ctypes.c_void_p, wintypes.POINT, ctypes.POINTER(ctypes.c_void_p)
            )(uv[7])
            parent_fn = ctypes.WINFUNCTYPE(
                ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
            )(wv[3])
            first_child_fn = ctypes.WINFUNCTYPE(
                ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
            )(wv[4])
            next_sib_fn = ctypes.WINFUNCTYPE(
                ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
            )(wv[6])

            def _gather_card_descendants(card_ptr: ctypes.c_void_p, initial_parts: list[str]) -> str:
                parts = list(initial_parts)
                seen_t = {p.lower() for p in parts}
                q: deque[tuple[ctypes.c_void_p, int]] = deque([(card_ptr, 0)])
                vis = 0
                desc_deadline = min(deadline + 0.025, time.monotonic() + 0.04)
                while q and vis < 16 and len(parts) < 8 and time.monotonic() < desc_deadline:
                    el, d = q.popleft()
                    vis += 1
                    if d > 0:
                        pr = cls._read_card_elem_props(el, oleaut32)
                        nm = str(pr.get("name") or "").strip()
                        if nm and len(nm) >= 3 and nm.lower() not in seen_t:
                            seen_t.add(nm.lower())
                            parts.append(nm)
                    if d >= 4:
                        continue
                    ch = ctypes.c_void_p()
                    if first_child_fn(walker, el, ctypes.byref(ch)) == 0 and ch.value:
                        to_release.append(ch)
                        cur_c = ch
                        sc = 0
                        while cur_c.value and sc < 8 and (vis + len(q)) < 16:
                            q.append((cur_c, d + 1))
                            sc += 1
                            nx = ctypes.c_void_p()
                            if next_sib_fn(walker, cur_c, ctypes.byref(nx)) != 0 or not nx.value:
                                break
                            to_release.append(nx)
                            cur_c = nx
                return " ".join(parts)[:600]

            for py in ys:
                if time.monotonic() >= deadline:
                    budget_exhausted = True
                    break
                if len(raw_cards) >= max_items * 2:
                    break
                for px in xs:
                    if time.monotonic() >= deadline:
                        budget_exhausted = True
                        break
                    if any(
                        (bx + 6) <= px < (bx + bw - 6) and (by + 6) <= py < (by + bh - 6)
                        for bx, by, bw, bh in discovered_boxes
                    ):
                        continue
                    points_probed += 1
                    hit = ctypes.c_void_p()
                    if efp_fn(uia, wintypes.POINT(int(px), int(py)), ctypes.byref(hit)) != 0 or not hit.value:
                        continue
                    to_release.append(hit)
                    if cls._read_elem_pid(hit) == own_pid:
                        occluded_points.append((int(px), int(py)))
                        continue

                    chain_nodes: list[tuple[ctypes.c_void_p, dict[str, Any]]] = []
                    cur = hit
                    for _ in range(7):
                        props = cls._read_card_elem_props(cur, oleaut32)
                        ct = int(props.get("control_type_id") or 0)
                        if ct in (50030, 50032):  # Document / Window root
                            break
                        chain_nodes.append((cur, props))
                        parent = ctypes.c_void_p()
                        if parent_fn(walker, cur, ctypes.byref(parent)) != 0 or not parent.value:
                            break
                        to_release.append(parent)
                        cur = parent

                    if not chain_nodes:
                        continue

                    # Pick the discrete card container (e.g. 325x488 Shorts card or 557x460 video card)
                    chosen_ptr: ctypes.c_void_p | None = None
                    chosen_box: tuple[int, int, int, int] | None = None
                    chosen_ct = ""
                    texts: list[str] = []
                    seen_txt: set[str] = set()

                    for ptr, pr in chain_nodes:
                        nm = str(pr.get("name") or "").strip()
                        if nm and len(nm) >= 3 and nm.lower() not in seen_txt:
                            seen_txt.add(nm.lower())
                            texts.append(nm)
                        bdict = pr.get("bbox")
                        if not isinstance(bdict, dict):
                            continue
                        bx, by, bw, bh = int(bdict["x"]), int(bdict["y"]), int(bdict["w"]), int(bdict["h"])
                        if bw < 130 or bh < 68:
                            continue
                        # Reject whole-page/row-shelf wrappers
                        if bw > int(vw * 0.72) or bh > int(vh * 0.78) or (bw * bh) > int(vp_area * 0.48):
                            break
                        # Clip to visible viewport
                        ix0 = max(vx, bx)
                        iy0 = max(vy, by)
                        ix1 = min(vx2, bx + bw)
                        iy1 = min(vy2, by + bh)
                        cw, ch = ix1 - ix0, iy1 - iy0
                        if cw < 120 or ch < 64:
                            continue
                        # Prefer outer card container that wraps thumbnail + title (140..64%w x 110..74%h)
                        if chosen_box is None or (
                            cw <= int(vw * 0.64) and ch <= int(vh * 0.74) and (cw * ch) > (chosen_box[2] * chosen_box[3])
                        ):
                            chosen_ptr = ptr
                            chosen_box = (ix0, iy0, cw, ch)
                            chosen_ct = str(pr.get("control_type") or "Card")

                    if chosen_ptr is None or chosen_box is None:
                        continue
                    qkey = (chosen_box[0] // 14, chosen_box[1] // 14, chosen_box[2] // 14, chosen_box[3] // 14)
                    if qkey in seen_keys:
                        continue
                    seen_keys.add(qkey)

                    combined = " ".join(texts)[:600]
                    # Enrich thumbnail-only hits (short text or channel-only link) with descendant title text
                    if len(combined) < 28 or combined.lower().startswith(("перейти на канал", "go to channel")):
                        combined = _gather_card_descendants(chosen_ptr, texts)
                    if len(combined) < 4:
                        continue
                    discovered_boxes.append(chosen_box)
                    raw_cards.append(
                        {
                            "text": combined,
                            "control_type": chosen_ct,
                            "x": chosen_box[0],
                            "y": chosen_box[1],
                            "w": chosen_box[2],
                            "h": chosen_box[3],
                        }
                    )

            # Deduplicate overlapping boxes (keep card with richer text or tighter fit)
            raw_cards.sort(key=lambda c: (-len(c["text"]), c["w"] * c["h"]))
            kept: list[dict[str, Any]] = []
            for cand in raw_cards:
                if len(kept) >= max_items:
                    break
                cx0, cy0, cw0, ch0 = cand["x"], cand["y"], cand["w"], cand["h"]
                cx1, cy1 = cx0 + cw0, cy0 + ch0
                c_area = max(1, cw0 * ch0)
                dup = False
                for prev in kept:
                    px0, py0, pw0, ph0 = prev["x"], prev["y"], prev["w"], prev["h"]
                    px1, py1 = px0 + pw0, py0 + ph0
                    ix0, iy0 = max(cx0, px0), max(cy0, py0)
                    ix1, iy1 = min(cx1, px1), min(cy1, py1)
                    if ix1 <= ix0 or iy1 <= iy0:
                        continue
                    inter = (ix1 - ix0) * (iy1 - iy0)
                    p_area = max(1, pw0 * ph0)
                    iou = inter / float(max(1, c_area + p_area - inter))
                    if iou >= 0.65 or inter >= int(min(c_area, p_area) * 0.85):
                        dup = True
                        break
                if not dup:
                    kept.append(cand)
            kept.sort(key=lambda c: (c["y"], c["x"]))
            return kept
        except Exception:
            had_error = True
            cls._reset_session()
            return []
        finally:
            cls._tls.last_browser_probe_meta = {
                "hwnd": int(hwnd),
                "budget_exhausted": budget_exhausted,
                "occluded_points": occluded_points,
                "points_probed": points_probed,
                "points_total": points_total,
                "error": had_error,
                "ts": time.monotonic(),
            }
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
        container = getattr(self.client, "container", None)
        eff_policy = (
            container.policy_store.get_policy()
            if container is not None and hasattr(container, "policy_store")
            else self.client.cfg_mgr.get_policy()
        )
        if is_app_allowed(ctx.process_name, eff_policy.domains.allowed_apps):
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
                if prev_hwnd == ctx.hwnd and prev_txt == text and (now - prev_ts) < 30.0:
                    return
                proc_low = ctx.process_name.strip().lower()
                # If per-message region rules exist for Telegram, CensorOverlayRunner handles exact cards
                # (avoid redundant whole-window cloud LLM polling & coarse panel masking).
                if proc_low == "telegram.exe":
                    try:
                        rules_res = self.client.get("/api/rules?enabled_only=true")
                        rules_list = rules_res.get("rules") if isinstance(rules_res, dict) else []
                        has_msg_region = any(
                            r.get("kind") == "blocked_window_region"
                            and "telegram.exe" in str(r.get("value", "")).lower()
                            and '"messages"' in str(r.get("value", "")).lower()
                            for r in (rules_list or [])
                        )
                        if has_msg_region:
                            self._last_classified = (ctx.hwnd, text, now)
                            return
                    except Exception:
                        pass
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
                    if proc_low == "telegram.exe":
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
