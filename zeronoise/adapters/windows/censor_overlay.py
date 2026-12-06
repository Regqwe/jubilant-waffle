"""Light frosted-glass space & per-message Win32 renderer (per-object layered HWNDs, WDA_EXCLUDEFROMCAPTURE)."""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path
import threading
import time
from typing import Any

from zeronoise.adapters.windows.system_workers import DwmWindowCapturer, UiaComReader
from zeronoise.adapters.windows.win32_common import (
    CoreWorkerClient,
    EVENT_OBJECT_DESTROY,
    EVENT_OBJECT_LOCATIONCHANGE,
    EVENT_OBJECT_NAMECHANGE,
    EVENT_SYSTEM_FOREGROUND,
    EVENT_SYSTEM_MINIMIZESTART,
    EVENT_SYSTEM_SCROLLINGEND,
    HTTRANSPARENT,
    MSG,
    SW_HIDE,
    SW_SHOWNOACTIVATE,
    USER32,
    WNDPROC,
    WM_DESTROY,
    WM_NCHITTEST,
    WM_QUIT,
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
    is_window_visible_and_not_minimized,
    load_image_file_bgra,
    make_frosted_glass_mask_bgra,
    parse_hex_rgb,
    register_window_class,
    render_photo_mask_bgra,
    set_exclude_from_capture,
    update_layered_window_bgra,
)
from zeronoise.config import EnvOverrides
from zeronoise.core.domain.windows import (
    FORBIDDEN_UIA_PROCESSES,
    compute_bgra_dhash64,
    hamming_distance64,
    is_uia_process_allowed,
)


class LightCensorOverlayRenderer:
    """Renders translucent frosted-glass masks for static regions and individual filtered messages."""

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
        self._censorship_mode: str = "strict_hide"
        self._filter_mode: str = "focus"
        self._mask_opacity: float = 0.42
        self._mask_darkness: float = 0.75
        self._mask_image_enabled: bool = False
        self._mask_image_rev: int = 0
        self._photo_cache: tuple[str, int, int, int, int, bytes] | None = None
        self._paint_cache: dict[tuple[Any, ...], bytes] = {}
        self._blocked_keywords: list[str] = []
        self._blocked_categories: list[str] = []
        self._custom_prompt: str = ""
        self._active_hwnd: int = 0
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

    def stop(self) -> None:
        self._stop.set()
        self._scan_wake.set()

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
        x, y, w, h = int(obj["x"]), int(obj["y"]), max(24, int(obj["w"])), max(18, int(obj["h"]))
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
            set_exclude_from_capture(hwnd)
            self._paint_mask(hwnd, obj)
        return hwnd

    def _paint_mask(self, hwnd: int, obj: dict[str, Any]) -> None:
        x, y, w, h = int(obj["x"]), int(obj["y"]), max(24, int(obj["w"])), max(18, int(obj["h"]))
        alpha = self._effective_alpha(obj)
        darkness = float(self._mask_darkness)
        use_photo = bool(self._mask_image_enabled)
        fill_rgb = parse_hex_rgb(str(obj.get("color", "#0f172a")), (14, 26, 48))
        accent_rgb = parse_hex_rgb(str(obj.get("accent", "#38bdf8")), (56, 189, 248))
        lbl = str(obj.get("badge_label") or "")

        photo = self._get_mask_photo() if use_photo else None
        photo_sig = photo[3] if photo is not None else ""
        cache_key = (w, h, alpha, round(darkness, 2), lbl, fill_rgb, accent_rgb, bool(photo is not None), photo_sig)
        bgra = self._paint_cache.get(cache_key)
        if bgra is None:
            if len(self._paint_cache) >= 64:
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
            self._paint_cache[cache_key] = bgra
        update_layered_window_bgra(hwnd, x, y, w, h, bgra)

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
    ) -> dict[str, dict[str, Any]]:
        if not region_rules or filter_mode == "paused":
            return {}
        fg_info = get_foreground_window_info()
        if fg_info is None or fg_info.bbox is None or fg_info.bbox.w <= 30 or fg_info.bbox.h <= 30:
            return {}
        if not is_window_visible_and_not_minimized(fg_info.hwnd):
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
            oid = f"reg_{entry.get('id', '')}"
            op = rule.get("opacity")
            reg_obj: dict[str, Any] = {
                "id": oid,
                "target_hwnd": fg_info.hwnd,
                "x": fg_info.bbox.x + int(float(rule["rx"]) * fg_info.bbox.w),
                "y": fg_info.bbox.y + int(float(rule["ry"]) * fg_info.bbox.h),
                "w": max(24, int(float(rule["rw"]) * fg_info.bbox.w)),
                "h": max(18, int(float(rule["rh"]) * fg_info.bbox.h)),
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
            if has_message_targets and (fg.process_name or "").strip().lower() == "telegram.exe":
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

    def _scan_messages_once(self) -> bool:
        with self._lock:
            region_rules = list(self._region_rules)
            active_objects = dict(self._objects)
            filter_mode = self._filter_mode
            censorship_mode = self._censorship_mode
            policy_kws = list(self._blocked_keywords)
            has_global_abstract = bool(self._custom_prompt or self._blocked_categories)
            custom_prompt = self._custom_prompt
            client = self._client

        fg = get_foreground_window_info()
        if self._enable_sensors and client is not None and fg is not None and fg.hwnd != self._last_sensor_hwnd:
            self._last_sensor_hwnd = fg.hwnd
            try:
                client.post("/api/window/active", fg.to_dict())
            except Exception:
                pass

        if filter_mode == "paused" or censorship_mode == "off":
            with self._lock:
                if self._message_masks:
                    self._message_masks = {}
                    self._dirty.set()
            return False

        if fg is None or fg.bbox is None or fg.bbox.w <= 30 or fg.bbox.h <= 30:
            return False
        if not is_window_visible_and_not_minimized(fg.hwnd):
            return False

        proc_low = (fg.process_name or "").lower()
        title_low = (fg.title or "").lower()

        scan_targets: list[dict[str, Any]] = []
        has_right_msg_rule = False
        for e in region_rules:
            rule = e.get("rule") if isinstance(e.get("rule"), dict) else None
            if not rule or str(rule.get("scope") or "region") != "messages":
                continue
            if not self._match_foreground_rule(proc_low, title_low, rule):
                continue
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

        # Automatic Telegram Sidebar/Search + other chat messages filtering
        if proc_low == "telegram.exe":
            tg_kws: list[str] = []
            seen_tg: set[str] = set()
            for kw in policy_kws:
                clean = str(kw).strip().lower()
                if clean and clean not in seen_tg:
                    seen_tg.add(clean)
                    tg_kws.append(clean)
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
                        "rx": 0.06 if fg.bbox.w >= 680 else 0.01,
                        "ry": 0.04,
                        "rw": 0.31 if fg.bbox.w >= 680 else 0.98,
                        "rh": 0.94,
                        "keywords": tg_kws,
                        "abstract_prompt": custom_prompt,
                        "explicit_op": None,
                    }
                )
                has_full_channel_mask = any(
                    int(o.get("target_hwnd") or 0) == fg.hwnd for o in active_objects.values()
                )
                if not has_right_msg_rule and not has_full_channel_mask and fg.bbox.w >= 540:
                    scan_targets.append(
                        {
                            "rid": "tg_feed",
                            "rx": 0.36,
                            "ry": 0.08,
                            "rw": 0.63,
                            "rh": 0.86,
                            "keywords": tg_kws,
                            "abstract_prompt": custom_prompt,
                            "explicit_op": None,
                        }
                    )

        if self._enable_sensors and client is not None:
            self._tick_sensors_for_window(fg, client, has_message_targets=bool(scan_targets))

        if not scan_targets or proc_low in FORBIDDEN_UIA_PROCESSES:
            with self._lock:
                if self._message_masks:
                    self._message_masks = {}
                    self._dirty.set()
            return False

        new_masks: dict[str, dict[str, Any]] = {}
        ai_batch: list[dict[str, Any]] = []
        now = time.monotonic()

        for target in scan_targets:
            rid = target["rid"]
            cx = fg.bbox.x + int(target["rx"] * fg.bbox.w)
            cy = fg.bbox.y + int(target["ry"] * fg.bbox.h)
            cw = max(40, int(target["rw"] * fg.bbox.w))
            ch = max(30, int(target["rh"] * fg.bbox.h))
            rule_kws = list(target["keywords"])
            combined_kws = rule_kws + [k.lower() for k in policy_kws if k and k.lower() not in rule_kws]
            abs_prompt = str(target["abstract_prompt"] or "")
            use_abstract = bool(abs_prompt or has_global_abstract)
            explicit_op = target["explicit_op"]

            items = UiaComReader.read_visible_messages_in_rect(fg.hwnd, (cx, cy, cw, ch))
            if not items:
                continue

            for idx, item in enumerate(items):
                txt = str(item.get("text") or "").strip()
                if not txt:
                    continue
                low_txt = txt.lower()
                matched_kw = next((k for k in combined_kws if k in low_txt), "")
                if matched_kw:
                    oid = f"msg_{rid}_{idx}"
                    mask_obj: dict[str, Any] = {
                        "id": oid,
                        "target_hwnd": fg.hwnd,
                        "x": int(item["x"]),
                        "y": int(item["y"]),
                        "w": int(item["w"]),
                        "h": int(item["h"]),
                        "title": "Скрыто ZeroNoise",
                        "badge_label": f"Скрыто ({matched_kw})"[:40],
                        "color": "#0e1a30",
                        "accent": "#38bdf8",
                        "click_through": True,
                    }
                    if explicit_op is not None:
                        mask_obj["explicit_opacity"] = explicit_op
                    new_masks[oid] = mask_obj
                    continue

                if use_abstract and client is not None:
                    thash = hashlib.sha256(f"{abs_prompt}|{txt}".encode("utf-8")).hexdigest()[:16]
                    with self._lock:
                        cached = self._msg_verdict_cache.get((rid, thash))
                    if cached is not None and (now - cached[2]) < 300.0:
                        if cached[0] == "BLOCK":
                            oid = f"msg_{rid}_{idx}"
                            mask_obj = {
                                "id": oid,
                                "target_hwnd": fg.hwnd,
                                "x": int(item["x"]),
                                "y": int(item["y"]),
                                "w": int(item["w"]),
                                "h": int(item["h"]),
                                "title": "Скрыто ZeroNoise",
                                "badge_label": f"Скрыто ИИ: {cached[1]}"[:44],
                                "color": "#0e1a30",
                                "accent": "#fcd34d",
                                "click_through": True,
                            }
                            if explicit_op is not None:
                                mask_obj["explicit_opacity"] = explicit_op
                            new_masks[oid] = mask_obj
                    elif len(ai_batch) < 20:
                        ai_batch.append(
                            {
                                "rid": rid,
                                "thash": thash,
                                "txt": txt,
                                "abs_prompt": abs_prompt,
                            }
                        )

        # Immediately apply current keyword + cached AI masks so scrolled-off overlays disappear without delay.
        with self._lock:
            if new_masks != self._message_masks:
                self._message_masks = new_masks
                self._dirty.set()
            should_spawn_ai = bool(ai_batch and client is not None and not self._ai_inflight)
            if should_spawn_ai:
                self._ai_inflight = True

        if should_spawn_ai:
            batch_snapshot = list(ai_batch)
            proc_name = fg.process_name or "desktop"

            def _classify_async() -> None:
                obs_payload = [
                    {
                        "id": f"u_{i}",
                        "source": "uia",
                        "app_or_domain": proc_name,
                        "title": entry["txt"][:300],
                        "snippet": str(entry["abs_prompt"] or entry["txt"][300:600]),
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
            self._scan_wake.wait(timeout=0.12 if self._last_had_targets else 0.45)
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
            fg = get_foreground_hwnd() or self._active_hwnd

        wanted.update(self._resolve_static_region_masks(region_rules, filter_mode, base_opacity))
        if filter_mode != "paused" and mode != "off":
            wanted.update(msg_masks)

        # Destroy removed HWNDs
        for oid in list(self._hwnds.keys()):
            if oid not in wanted:
                hwnd = self._hwnds.pop(oid)
                USER32.DestroyWindow(wintypes.HWND(hwnd))

        for oid, obj in wanted.items():
            hwnd = self._hwnds.get(oid)
            if not hwnd:
                hwnd = self._create_mask_hwnd(obj)
                if not hwnd:
                    continue
                self._hwnds[oid] = hwnd

            target_hwnd = int(obj.get("target_hwnd", 0))
            if mode == "off" or filter_mode == "paused" or self._effective_alpha(obj) <= 0:
                USER32.ShowWindow(wintypes.HWND(hwnd), SW_HIDE)
                continue

            if target_hwnd > 0:
                if not is_window_visible_and_not_minimized(target_hwnd) or (fg and fg != target_hwnd):
                    USER32.ShowWindow(wintypes.HWND(hwnd), SW_HIDE)
                    continue
                rect = get_window_rect(target_hwnd)
                if rect is None:
                    USER32.ShowWindow(wintypes.HWND(hwnd), SW_HIDE)
                    continue

            self._paint_mask(hwnd, obj)
            USER32.ShowWindow(wintypes.HWND(hwnd), SW_SHOWNOACTIVATE)

    def _on_hub_event(self, ev: dict[str, Any]) -> None:
        etype = str(ev.get("type", ""))
        payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
        with self._lock:
            if etype == "hub.snapshot":
                scene = payload.get("scene") if isinstance(payload.get("scene"), dict) else {}
                self._objects = {str(o["id"]): o for o in scene.get("objects", []) if isinstance(o, dict)}
                pol = payload.get("policy") if isinstance(payload.get("policy"), dict) else {}
                self._censorship_mode = str(pol.get("censorship_mode", self._censorship_mode))
                self._filter_mode = str(pol.get("mode", self._filter_mode))
                if isinstance(pol.get("blocked_keywords"), list):
                    self._blocked_keywords = [str(x) for x in pol["blocked_keywords"]]
                if isinstance(pol.get("blocked_categories"), list):
                    self._blocked_categories = [str(x) for x in pol["blocked_categories"]]
                if "custom_prompt" in pol:
                    self._custom_prompt = str(pol.get("custom_prompt") or "")
                win = payload.get("windows") if isinstance(payload.get("windows"), dict) else {}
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
                self._censorship_mode = str(payload.get("censorship_mode", self._censorship_mode))
                self._filter_mode = str(payload.get("mode", self._filter_mode))
                doms = payload.get("domains") if isinstance(payload.get("domains"), dict) else {}
                if isinstance(doms.get("blocked_keywords"), list):
                    self._blocked_keywords = [str(x) for x in doms["blocked_keywords"]]
                if isinstance(payload.get("blocked_categories"), list):
                    self._blocked_categories = [str(x) for x in payload["blocked_categories"]]
                if "custom_prompt" in payload:
                    self._custom_prompt = str(payload.get("custom_prompt") or "")
                self._msg_verdict_cache.clear()
                if self._filter_mode == "paused" or self._censorship_mode == "off":
                    self._message_masks = {}
                self._scan_wake.set()
            elif etype == "config.updated" and payload.get("section") == "windows":
                cfg = payload.get("config") if isinstance(payload.get("config"), dict) else {}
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
                self._msg_verdict_cache.clear()
                self._scan_wake.set()
            elif etype == "window.changed":
                self._active_hwnd = int(payload.get("hwnd") or 0)
                self._scan_wake.set()
        self._dirty.set()

    def _on_win_event(self, ev: int, hwnd: int) -> None:
        if ev in {
            EVENT_SYSTEM_FOREGROUND,
            EVENT_SYSTEM_SCROLLINGEND,
            EVENT_SYSTEM_MINIMIZESTART,
            EVENT_OBJECT_LOCATIONCHANGE,
            EVENT_OBJECT_NAMECHANGE,
            EVENT_OBJECT_DESTROY,
        }:
            if ev == EVENT_SYSTEM_FOREGROUND:
                with self._lock:
                    self._active_hwnd = hwnd
                    self._last_sensor_scan_ts = 0.0
                self._scan_wake.set()
            elif ev in {EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_NAMECHANGE, EVENT_SYSTEM_SCROLLINGEND}:
                self._scan_wake.set()
            self._dirty.set()

    def run(self, *, demo_duration_sec: float | None = None) -> None:
        if USER32 is None:
            return
        enable_per_monitor_dpi_v2()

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
                USER32.DestroyWindow(wintypes.HWND(hwnd))
            self._hwnds.clear()
            return

        watcher = WinEventWatcher(self._on_win_event)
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

        msg = MSG()
        try:
            while not self._stop.is_set():
                if self._dirty.is_set():
                    self._dirty.clear()
                    self._sync_windows()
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
            self._scan_wake.set()
            watcher.stop()
            for hwnd in list(self._hwnds.values()):
                USER32.DestroyWindow(wintypes.HWND(hwnd))
            self._hwnds.clear()
            if owns_client:
                client.close()
            self._client = None
