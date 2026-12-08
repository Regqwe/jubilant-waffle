"""Pure-Python premultiplied BGRA procedural renderer for Liquid Glass border strips and the right-side mascot pet."""

from __future__ import annotations

import math

from zeronoise.core.domain.timer import format_mmss


_THEME_ACCENTS = {
    "focus": (103, 232, 249),        # frosted cyan
    "balanced": (253, 211, 77),      # champagne gold
    "paused": (148, 163, 184),       # muted slate
    "agent_active": (196, 181, 253), # aurora violet
    "local_only": (251, 146, 60),    # warm amber
}


def _pack_pm(r: float, g: float, b: float, a: float) -> bytes:
    ai = max(0, min(255, int(round(a * 255.0))))
    if ai == 0:
        return b"\x00\x00\x00\x00"
    ri = max(0, min(ai, int(round(max(0.0, min(255.0, r)) * ai / 255.0))))
    gi = max(0, min(ai, int(round(max(0.0, min(255.0, g)) * ai / 255.0))))
    bi = max(0, min(ai, int(round(max(0.0, min(255.0, b)) * ai / 255.0))))
    return bytes((bi, gi, ri, ai))


def _blend_pixel(
    buf: bytearray,
    w: int,
    h: int,
    x: int,
    y: int,
    rgb: tuple[float, float, float],
    alpha: float,
) -> None:
    """Alpha-composites (src-over) onto a premultiplied BGRA bytearray at (x, y)."""
    if x < 0 or y < 0 or x >= w or y >= h or alpha <= 0.0:
        return
    a_src = max(0.0, min(1.0, float(alpha)))
    idx = (y * w + x) * 4
    db, dg, dr, da = buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]
    inv = 1.0 - a_src
    sr = rgb[0] * a_src
    sg = rgb[1] * a_src
    sb = rgb[2] * a_src
    sa = a_src * 255.0
    out_r = max(0, min(255, int(sr + dr * inv)))
    out_g = max(0, min(255, int(sg + dg * inv)))
    out_b = max(0, min(255, int(sb + db * inv)))
    out_a = max(0, min(255, int(sa + da * inv)))
    buf[idx] = out_b
    buf[idx + 1] = out_g
    buf[idx + 2] = out_r
    buf[idx + 3] = out_a


def _draw_aa_circle(
    buf: bytearray,
    size: int,
    cx: float,
    cy: float,
    radius: float,
    rgb: tuple[float, float, float],
    alpha: float,
) -> None:
    x0 = max(0, int(math.floor(cx - radius - 1.5)))
    x1 = min(size - 1, int(math.ceil(cx + radius + 1.5)))
    y0 = max(0, int(math.floor(cy - radius - 1.5)))
    y1 = min(size - 1, int(math.ceil(cy + radius + 1.5)))
    for y in range(y0, y1 + 1):
        dy = (y + 0.5) - cy
        for x in range(x0, x1 + 1):
            dx = (x + 0.5) - cx
            dist = math.hypot(dx, dy)
            cov = max(0.0, min(1.0, radius + 0.6 - dist))
            if cov > 0.0:
                _blend_pixel(buf, size, size, x, y, rgb, alpha * cov)


def _draw_aa_ring(
    buf: bytearray,
    size: int,
    cx: float,
    cy: float,
    radius: float,
    thickness: float,
    rgb: tuple[float, float, float],
    alpha: float,
) -> None:
    half_t = thickness * 0.5
    x0 = max(0, int(math.floor(cx - radius - half_t - 1.5)))
    x1 = min(size - 1, int(math.ceil(cx + radius + half_t + 1.5)))
    y0 = max(0, int(math.floor(cy - radius - half_t - 1.5)))
    y1 = min(size - 1, int(math.ceil(cy + radius + half_t + 1.5)))
    for y in range(y0, y1 + 1):
        dy = (y + 0.5) - cy
        for x in range(x0, x1 + 1):
            dx = (x + 0.5) - cx
            d_ring = abs(math.hypot(dx, dy) - radius)
            cov = max(0.0, min(1.0, half_t + 0.6 - d_ring))
            if cov > 0.0:
                _blend_pixel(buf, size, size, x, y, rgb, alpha * cov)


def _draw_triangle(
    buf: bytearray,
    size: int,
    p0: tuple[float, float],
    p1: tuple[float, float],
    p2: tuple[float, float],
    rgb: tuple[float, float, float],
    alpha: float,
) -> None:
    def _edge(ax: float, ay: float, bx: float, by: float, px: float, py: float) -> float:
        return (px - ax) * (by - ay) - (py - ay) * (bx - ax)

    x_min = max(0, int(math.floor(min(p0[0], p1[0], p2[0]) - 1)))
    x_max = min(size - 1, int(math.ceil(max(p0[0], p1[0], p2[0]) + 1)))
    y_min = max(0, int(math.floor(min(p0[1], p1[1], p2[1]) - 1)))
    y_max = min(size - 1, int(math.ceil(max(p0[1], p1[1], p2[1]) + 1)))
    area = _edge(p0[0], p0[1], p1[0], p1[1], p2[0], p2[1])
    if abs(area) < 1e-6:
        return
    sign = 1.0 if area > 0 else -1.0
    for y in range(y_min, y_max + 1):
        py = y + 0.5
        for x in range(x_min, x_max + 1):
            px = x + 0.5
            e0 = _edge(p0[0], p0[1], p1[0], p1[1], px, py) * sign
            e1 = _edge(p1[0], p1[1], p2[0], p2[1], px, py) * sign
            e2 = _edge(p2[0], p2[1], p0[0], p0[1], px, py) * sign
            if e0 >= 0.0 and e1 >= 0.0 and e2 >= 0.0:
                _blend_pixel(buf, size, size, x, y, rgb, alpha)


def render_glass_border_strip_bgra(
    w: int,
    h: int,
    *,
    edge: str,
    theme: str,
    filter_mode: str,
    agent_mode: str,
    local_only: bool = False,
    darkness: float = 0.75,
) -> bytes:
    """Renders a fast multi-layer Liquid Glass perimeter strip (0% CPU static cache)."""
    w = max(1, int(w))
    h = max(1, int(h))
    if theme == "off":
        return b"\x00" * (w * h * 4)

    if local_only:
        base_rgb = _THEME_ACCENTS["local_only"]
    elif agent_mode == "active":
        base_rgb = _THEME_ACCENTS["agent_active"]
    else:
        base_rgb = _THEME_ACCENTS.get(filter_mode, _THEME_ACCENTS["focus"])

    lum = max(0.10, 1.0 - 0.90 * max(0.0, min(1.0, float(darkness))))
    is_newyear = theme == "newyear_glass"
    spec_rgb = (242.0 * lum, 250.0 * lum, 255.0 * lum)
    gold_rgb = (252.0 * lum, 211.0 * lum, 77.0 * lum)
    dim_base = (base_rgb[0] * lum, base_rgb[1] * lum, base_rgb[2] * lum)

    if edge in {"top", "bottom"}:
        rows: list[bytes] = []
        for y in range(h):
            dist = y if edge == "top" else (h - 1 - y)
            ratio = dist / max(1, h - 1)
            if dist == 0:
                px = _pack_pm(spec_rgb[0], spec_rgb[1], spec_rgb[2], 0.85 if is_newyear else 0.72)
            else:
                alpha = (1.0 - ratio * 0.78) * (0.68 if is_newyear else 0.52)
                mix = 0.35 if is_newyear else 0.15
                r = dim_base[0] * (1.0 - mix) + spec_rgb[0] * mix
                g = dim_base[1] * (1.0 - mix) + spec_rgb[1] * mix
                b = dim_base[2] * (1.0 - mix) + spec_rgb[2] * mix
                px = _pack_pm(r, g, b, alpha)
            row_bytes = bytearray(px * w)
            if is_newyear and w > 48:
                # Subtle champagne-gold frost sparkle glints near the two corners only
                glint_px = _pack_pm(gold_rgb[0], gold_rgb[1], gold_rgb[2], 0.90 if dist <= 1 else 0.50)
                for cx in (10, 11, w - 12, w - 11):
                    off = cx * 4
                    row_bytes[off : off + 4] = glint_px
            rows.append(bytes(row_bytes))
        return b"".join(rows)

    # Vertical edge ("left" | "right"): build one column profile and replicate across rows
    col_pixels: list[bytes] = []
    for x in range(w):
        dist = x if edge == "left" else (w - 1 - x)
        ratio = dist / max(1, w - 1)
        if dist == 0:
            col_pixels.append(_pack_pm(spec_rgb[0], spec_rgb[1], spec_rgb[2], 0.85 if is_newyear else 0.72))
        else:
            alpha = (1.0 - ratio * 0.78) * (0.68 if is_newyear else 0.52)
            mix = 0.35 if is_newyear else 0.15
            r = dim_base[0] * (1.0 - mix) + spec_rgb[0] * mix
            g = dim_base[1] * (1.0 - mix) + spec_rgb[1] * mix
            b = dim_base[2] * (1.0 - mix) + spec_rgb[2] * mix
            col_pixels.append(_pack_pm(r, g, b, alpha))
    single_row = b"".join(col_pixels)
    return single_row * h


def render_mascot_bgra(
    size: int = 84,
    *,
    state: str = "sleep",
    theme: str = "newyear_glass",
    phase: int = 0,
    hovered: bool = False,
    alert_count: int = 0,
    collapsed: bool = False,
) -> bytes:
    """Renders a translucent Liquid Glass Frost-Owl / Companion Orb mascot in premultiplied BGRA."""
    s = max(16, int(size))
    buf = bytearray(s * s * 4)
    if theme == "off" and collapsed:
        # Subtle tiny dock dot even when perimeter frame is off
        _draw_aa_circle(buf, s, s * 0.5, s * 0.5, s * 0.34, (56.0, 189.0, 248.0), 0.72 if hovered else 0.45)
        return bytes(buf)

    if collapsed:
        cx = s * 0.5
        cy = s * 0.5
        rad = s * 0.38
        accent = _THEME_ACCENTS.get(state, (103.0, 232.0, 249.0))
        _draw_aa_circle(buf, s, cx, cy, rad, (15.0, 23.0, 42.0), 0.78)
        _draw_aa_ring(buf, s, cx, cy, rad, 2.0, accent, 0.92 if hovered else 0.72)
        if alert_count > 0:
            _draw_aa_circle(buf, s, s * 0.78, s * 0.24, s * 0.15, (251.0, 191.0, 36.0), 0.96)
        return bytes(buf)

    bob = math.sin(phase * 0.5) * (s * 0.018)
    cx = s * 0.5
    cy = s * 0.55 + bob
    body_r = s * 0.31

    if state == "local_only":
        rim_rgb = (251.0, 146.0, 60.0)
        eye_rgb = (253.0, 186.0, 116.0)
        base_alpha = 0.82
    elif state == "blocked_burst":
        rim_rgb = (244.0, 63.0, 94.0)
        eye_rgb = (253.0, 164.0, 175.0)
        base_alpha = 0.92
    elif state == "fp_alert":
        rim_rgb = (251.0, 191.0, 36.0)
        eye_rgb = (254.0, 240.0, 138.0)
        base_alpha = 0.88
    elif state == "focus":
        rim_rgb = (56.0, 189.0, 248.0)
        eye_rgb = (186.0, 230.0, 253.0)
        base_alpha = 0.85
    else:  # sleep
        rim_rgb = (125.0, 211.0, 252.0)
        eye_rgb = (203.0, 213.0, 225.0)
        base_alpha = 0.72

    if hovered:
        base_alpha = min(0.96, base_alpha + 0.12)

    # Outer soft frost aura
    _draw_aa_circle(buf, s, cx, cy, body_r + s * 0.06, rim_rgb, 0.18 if not hovered else 0.28)
    # Frosted dark glass core + cyan tint
    _draw_aa_circle(buf, s, cx, cy, body_r, (14.0, 24.0, 46.0), base_alpha)
    _draw_aa_circle(buf, s, cx - body_r * 0.24, cy - body_r * 0.28, body_r * 0.45, (186.0, 230.0, 253.0), 0.18)
    # Specular glass rim
    _draw_aa_ring(buf, s, cx, cy, body_r, 2.2, rim_rgb, 0.90)
    _draw_aa_ring(buf, s, cx - 1.0, cy - 1.0, body_r - 1.5, 1.0, (240.0, 249.0, 255.0), 0.45)

    # Cute minimal face (eyes + tiny beak)
    eye_dx = body_r * 0.34
    eye_y = cy - body_r * 0.06
    if state == "sleep" and (phase % 6) != 0:
        # Calm sleepy crescent eyes
        for side in (-1.0, 1.0):
            ex = cx + side * eye_dx
            _draw_aa_circle(buf, s, ex, eye_y, s * 0.042, eye_rgb, 0.75)
            _draw_aa_circle(buf, s, ex, eye_y - s * 0.015, s * 0.036, (14.0, 24.0, 46.0), 0.90)
    else:
        for side in (-1.0, 1.0):
            ex = cx + side * eye_dx
            _draw_aa_circle(buf, s, ex, eye_y, s * 0.056, eye_rgb, 0.95)
            _draw_aa_circle(buf, s, ex + 1.0, eye_y - 1.0, s * 0.02, (255.0, 255.0, 255.0), 0.95)
    # Minimal gold beak
    _draw_triangle(
        buf,
        s,
        (cx - s * 0.035, cy + body_r * 0.14),
        (cx + s * 0.035, cy + body_r * 0.14),
        (cx, cy + body_r * 0.30),
        (251.0, 191.0, 36.0),
        0.92,
    )

    # Seasonal New Year miniature cap + golden star glint
    if theme == "newyear_glass":
        hat_base_y = cy - body_r * 0.68
        _draw_triangle(
            buf,
            s,
            (cx - body_r * 0.56, hat_base_y),
            (cx + body_r * 0.52, hat_base_y),
            (cx + body_r * 0.25, hat_base_y - s * 0.22),
            (225.0, 29.0, 72.0),
            0.94,
        )
        # Fluffy white trim + pom-pom
        for step in range(-3, 4):
            _draw_aa_circle(
                buf,
                s,
                cx + step * (body_r * 0.14),
                hat_base_y,
                s * 0.038,
                (248.0, 250.0, 252.0),
                0.96,
            )
        _draw_aa_circle(
            buf,
            s,
            cx + body_r * 0.28,
            hat_base_y - s * 0.22,
            s * 0.048,
            (255.0, 255.0, 255.0),
            0.98,
        )
        # Tiny champagne gold star glint near top-left
        _draw_aa_circle(buf, s, s * 0.20, s * 0.22, s * 0.026, (253.0, 224.0, 71.0), 0.85)

    # Notification/Audit alert badge on top-right
    if alert_count > 0:
        _draw_aa_circle(buf, s, s * 0.80, s * 0.22, s * 0.095, (245.0, 158.0, 11.0), 0.98)
        _draw_aa_ring(buf, s, s * 0.80, s * 0.22, s * 0.095, 1.4, (255.0, 255.0, 255.0), 0.90)

    return bytes(buf)


_GLYPHS_5X7: dict[str, tuple[str, ...]] = {
    "0": ("01110", "10001", "10011", "10101", "11001", "10001", "01110"),
    "1": ("00100", "01100", "00100", "00100", "00100", "00100", "01110"),
    "2": ("01110", "10001", "00001", "00110", "01000", "10000", "11111"),
    "3": ("11110", "00001", "00001", "01110", "00001", "00001", "11110"),
    "4": ("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    "5": ("11111", "10000", "10000", "11110", "00001", "00001", "11110"),
    "6": ("01110", "10000", "10000", "11110", "10001", "10001", "01110"),
    "7": ("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    "8": ("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    "9": ("01110", "10001", "10001", "01111", "00001", "00001", "01110"),
    ":": ("00000", "00100", "00100", "00000", "00100", "00100", "00000"),
    "F": ("11111", "10000", "10000", "11110", "10000", "10000", "10000"),
    "B": ("11110", "10001", "10001", "11110", "10001", "10001", "11110"),
    "P": ("11110", "10001", "10001", "11110", "10000", "10000", "10000"),
    "I": ("01110", "00100", "00100", "00100", "00100", "00100", "01110"),
}


def _draw_aa_arc(
    buf: bytearray,
    size: int,
    cx: float,
    cy: float,
    radius: float,
    thickness: float,
    start_deg: float,
    sweep_deg: float,
    rgb: tuple[float, float, float],
    alpha: float,
) -> None:
    if sweep_deg <= 0.5:
        return
    half_t = thickness * 0.5
    x0 = max(0, int(math.floor(cx - radius - half_t - 1.5)))
    x1 = min(size - 1, int(math.ceil(cx + radius + half_t + 1.5)))
    y0 = max(0, int(math.floor(cy - radius - half_t - 1.5)))
    y1 = min(size - 1, int(math.ceil(cy + radius + half_t + 1.5)))
    sweep = min(360.0, max(0.0, float(sweep_deg)))
    for y in range(y0, y1 + 1):
        dy = (y + 0.5) - cy
        for x in range(x0, x1 + 1):
            dx = (x + 0.5) - cx
            dist = math.hypot(dx, dy)
            cov = max(0.0, min(1.0, half_t + 0.6 - abs(dist - radius)))
            if cov <= 0.0:
                continue
            ang = math.degrees(math.atan2(dy, dx))
            rel = (ang - start_deg) % 360.0
            if rel <= sweep:
                _blend_pixel(buf, size, size, x, y, rgb, alpha * cov)


def _draw_pixel_text(
    buf: bytearray,
    size: int,
    text: str,
    center_x: float,
    center_y: float,
    scale: int,
    rgb: tuple[float, float, float],
    alpha: float,
) -> None:
    chars = [ch for ch in text if ch in _GLYPHS_5X7]
    if not chars:
        return
    sc = max(1, int(scale))
    glyph_w = 5 * sc
    glyph_h = 7 * sc
    gap = sc
    total_w = sum((2 * sc if ch == ":" else glyph_w) for ch in chars) + gap * (len(chars) - 1)
    cur_x = int(round(center_x - total_w * 0.5))
    top_y = int(round(center_y - glyph_h * 0.5))
    for ch in chars:
        rows = _GLYPHS_5X7[ch]
        is_colon = ch == ":"
        col_start = 1 if is_colon else 0
        col_end = 3 if is_colon else 5
        for ry, row in enumerate(rows):
            for rx in range(col_start, col_end):
                if row[rx] == "1":
                    px_base = cur_x + (rx - col_start) * sc
                    py_base = top_y + ry * sc
                    for sy in range(sc):
                        for sx in range(sc):
                            _blend_pixel(buf, size, size, px_base + sx, py_base + sy, rgb, alpha)
        cur_x += (2 * sc if is_colon else glyph_w) + gap


def render_timer_widget_bgra(
    size: int = 84,
    *,
    phase: str = "idle",
    remaining_sec: int = 1500,
    progress: float = 0.0,
    paused: bool = False,
    hovered: bool = False,
    collapsed: bool = False,
) -> bytes:
    """Renders the floating Liquid Glass Focus/Break Timer widget in premultiplied BGRA."""
    s = max(16, int(size))
    buf = bytearray(s * s * 4)
    cx = s * 0.5
    cy = s * 0.5

    if paused:
        rim_rgb = (251.0, 191.0, 36.0)
        text_rgb = (254.0, 240.0, 138.0)
    elif phase == "break":
        rim_rgb = (52.0, 211.0, 153.0)
        text_rgb = (167.0, 243.0, 208.0)
    elif phase == "focus":
        rim_rgb = (56.0, 189.0, 248.0)
        text_rgb = (224.0, 242.0, 254.0)
    else:
        rim_rgb = (148.0, 163.0, 184.0)
        text_rgb = (226.0, 232.0, 240.0)

    frac = max(0.0, min(1.0, float(progress)))
    if collapsed:
        rad = s * 0.38
        _draw_aa_circle(buf, s, cx, cy, rad, (15.0, 23.0, 42.0), 0.84)
        _draw_aa_ring(buf, s, cx, cy, rad, 2.0, (71.0, 85.0, 105.0), 0.55)
        sweep = 360.0 * (1.0 - frac) if phase != "idle" else 360.0
        _draw_aa_arc(buf, s, cx, cy, rad, 2.4, -90.0, max(12.0, sweep), rim_rgb, 0.96 if hovered else 0.85)
        return bytes(buf)

    body_r = s * 0.42
    base_alpha = 0.92 if hovered else 0.84
    _draw_aa_circle(buf, s, cx, cy, body_r + s * 0.05, rim_rgb, 0.22 if hovered else 0.14)
    _draw_aa_circle(buf, s, cx, cy, body_r, (12.0, 22.0, 42.0), base_alpha)
    _draw_aa_ring(buf, s, cx, cy, body_r - 2.0, 3.2, (51.0, 65.0, 85.0), 0.55)

    # Progress arc (shows remaining time fraction clockwise from 12 o'clock)
    rem_frac = (1.0 - frac) if phase != "idle" else 1.0
    _draw_aa_arc(buf, s, cx, cy, body_r - 2.0, 3.6, -90.0, max(8.0, 360.0 * rem_frac), rim_rgb, 0.95)
    _draw_aa_ring(buf, s, cx, cy, body_r, 1.2, (240.0, 249.0, 255.0), 0.38)

    label = format_mmss(remaining_sec)
    text_scale = 2 if s >= 76 else 1
    _draw_pixel_text(buf, s, label, cx, cy - s * 0.02, text_scale, text_rgb, 0.98)

    # Bottom phase indicator glyph ("F" / "B" / "P" / "I")
    tag_char = "P" if paused else ("B" if phase == "break" else ("F" if phase == "focus" else "I"))
    _draw_pixel_text(buf, s, tag_char, cx, cy + body_r * 0.56, 1, rim_rgb, 0.92)
    return bytes(buf)
