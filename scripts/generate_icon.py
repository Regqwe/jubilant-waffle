"""Generates crisp 4x-SSAA multi-size Windows icon (assets/zeronoise.ico) and PNG (assets/zeronoise.png) using stdlib only."""

from __future__ import annotations

import math
from pathlib import Path
import struct
import zlib


def _clamp01(v: float) -> float:
    return 0.0 if v < 0.0 else (1.0 if v > 1.0 else v)


def _lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def _smoothstep(edge0: float, edge1: float, x: float) -> float:
    if edge1 == edge0:
        return 0.0 if x < edge0 else 1.0
    t = _clamp01((x - edge0) / (edge1 - edge0))
    return t * t * (3.0 - 2.0 * t)


def _sd_rounded_box(px: float, py: float, bx: float, by: float, r: float) -> float:
    qx = abs(px) - bx + r
    qy = abs(py) - by + r
    return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - r


def _sd_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    pax, pay = px - ax, py - ay
    bax, bay = bx - ax, by - ay
    denom = bax * bax + bay * bay
    h = _clamp01((pax * bax + pay * bay) / denom) if denom > 1e-9 else 0.0
    return math.hypot(pax - bax * h, pay - bay * h)


def _over(
    dst_r: float,
    dst_g: float,
    dst_b: float,
    dst_a: float,
    src_r: float,
    src_g: float,
    src_b: float,
    src_a: float,
) -> tuple[float, float, float, float]:
    out_a = src_a + dst_a * (1.0 - src_a)
    if out_a <= 1e-6:
        return 0.0, 0.0, 0.0, 0.0
    out_r = (src_r * src_a + dst_r * dst_a * (1.0 - src_a)) / out_a
    out_g = (src_g * src_a + dst_g * dst_a * (1.0 - src_a)) / out_a
    out_b = (src_b * src_a + dst_b * dst_a * (1.0 - src_a)) / out_a
    return out_r, out_g, out_b, out_a


def _sample_icon(u: float, v: float) -> tuple[float, float, float, float]:
    """Evaluates normalized icon pixel in [-1, 1] x [-1, 1] -> (r, g, b, a) in [0, 1]."""
    # 1. Windows 11 Fluent rounded-square tile with deep midnight-cyan gradient
    tile_d = _sd_rounded_box(u, v, 0.88, 0.88, 0.24)
    tile_a = 1.0 - _smoothstep(-0.015, 0.015, tile_d)
    if tile_a <= 0.001:
        return 0.0, 0.0, 0.0, 0.0

    # Deep navy to slate-indigo diagonal background + soft cyan radial glow
    diag_t = _clamp01(0.5 + 0.38 * u + 0.45 * v)
    bg_r = _lerp(0.055, 0.032, diag_t)
    bg_g = _lerp(0.115, 0.068, diag_t)
    bg_b = _lerp(0.225, 0.145, diag_t)

    glow = math.exp(-((u + 0.22) ** 2 + (v + 0.30) ** 2) * 2.4)
    bg_r = _clamp01(bg_r + 0.06 * glow)
    bg_g = _clamp01(bg_g + 0.22 * glow)
    bg_b = _clamp01(bg_b + 0.34 * glow)

    r, g, b, a = bg_r, bg_g, bg_b, tile_a

    # Subtle glass rim highlight along tile border
    rim = (1.0 - _smoothstep(0.0, 0.035, abs(tile_d + 0.022))) * (0.55 - 0.35 * v)
    if rim > 0.001:
        r, g, b, a = _over(r, g, b, a, 0.45, 0.84, 1.0, _clamp01(rim * 0.55) * tile_a)

    # 2. Outer serene focus ring (the "Zero" emblem)
    rad = math.hypot(u, v)
    ring_d = abs(rad - 0.48) - 0.072
    ring_a = (1.0 - _smoothstep(-0.016, 0.016, ring_d)) * tile_a
    if ring_a > 0.001:
        ring_t = _clamp01(0.5 + 0.5 * v)
        rr = _lerp(0.55, 0.14, ring_t)
        rg = _lerp(0.92, 0.68, ring_t)
        rb = _lerp(1.00, 0.96, ring_t)
        r, g, b, a = _over(r, g, b, a, rr, rg, rb, ring_a)

    # 3. Three subtle muted noise wave bars inside the ring (visualizing filtered noise)
    bars = (
        (-0.21, 0.15),
        (0.0, 0.27),
        (0.21, 0.17),
    )
    bar_w = 0.055
    for bx, bh in bars:
        bd = _sd_rounded_box(u - bx, v, bar_w, bh, 0.045)
        ba = (1.0 - _smoothstep(-0.015, 0.015, bd)) * tile_a
        if ba > 0.001:
            r, g, b, a = _over(r, g, b, a, 0.56, 0.84, 0.98, ba * 0.88)

    # 4. Crisp dark knockout halo + bright diagonal mute/silence slash across the "Zero"
    slash_dist = _sd_segment(u, v, -0.44, 0.44, 0.44, -0.44)
    halo_a = (1.0 - _smoothstep(0.088, 0.118, slash_dist)) * tile_a
    if halo_a > 0.001:
        r, g, b, a = _over(r, g, b, a, bg_r, bg_g, bg_b, halo_a * 0.92)

    slash_a = (1.0 - _smoothstep(0.048, 0.072, slash_dist)) * tile_a
    if slash_a > 0.001:
        st = _clamp01((u - v + 0.88) / 1.76)
        sr = _lerp(0.88, 0.35, st)
        sg = _lerp(0.97, 0.86, st)
        sb = _lerp(1.00, 1.00, st)
        r, g, b, a = _over(r, g, b, a, sr, sg, sb, slash_a)

    return r, g, b, a


def render_icon_rgba(size: int, *, ssaa: int | None = None) -> bytes:
    """Renders crisp RGBA pixel buffer of size x size using supersampled anti-aliasing."""
    samples = ssaa if ssaa is not None else (4 if size <= 64 else (2 if size <= 128 else 1))
    out = bytearray(size * size * 4)
    inv_s = 1.0 / samples
    inv_n = 1.0 / (samples * samples)
    idx = 0
    for y in range(size):
        for x in range(size):
            ar = ag = ab = aa = 0.0
            for sy in range(samples):
                v = ((y + (sy + 0.5) * inv_s) / size) * 2.0 - 1.0
                for sx in range(samples):
                    u = ((x + (sx + 0.5) * inv_s) / size) * 2.0 - 1.0
                    sr, sg, sb, sa = _sample_icon(u, v)
                    ar += sr * sa
                    ag += sg * sa
                    ab += sb * sa
                    aa += sa
            aa *= inv_n
            if aa <= 1e-5:
                out[idx : idx + 4] = b"\x00\x00\x00\x00"
            else:
                ar = _clamp01((ar * inv_n) / aa)
                ag = _clamp01((ag * inv_n) / aa)
                ab = _clamp01((ab * inv_n) / aa)
                out[idx] = int(round(ar * 255.0))
                out[idx + 1] = int(round(ag * 255.0))
                out[idx + 2] = int(round(ab * 255.0))
                out[idx + 3] = int(round(_clamp01(aa) * 255.0))
            idx += 4
    return bytes(out)


def _encode_rgba_png(w: int, h: int, rgba_bytes: bytes) -> bytes:
    stride = w * 4
    rows = [b"\x00" + rgba_bytes[y * stride : (y + 1) * stride] for y in range(h)]

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(b"".join(rows), level=9)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def generate_ico(
    output_path: Path,
    sizes: tuple[int, ...] = (16, 20, 24, 32, 40, 48, 64, 128, 256),
    png_output_path: Path | None = None,
) -> Path:
    png_frames: list[tuple[int, bytes]] = []
    for sz in sizes:
        rgba = render_icon_rgba(sz)
        png = _encode_rgba_png(sz, sz, rgba)
        png_frames.append((sz, png))
        if png_output_path is not None and sz == 256:
            png_output_path.parent.mkdir(parents=True, exist_ok=True)
            png_output_path.write_bytes(png)

    # ICONDIR header: reserved=0, type=1 (icon), count=N
    header = struct.pack("<HHH", 0, 1, len(png_frames))
    offset = 6 + 16 * len(png_frames)
    entries: list[bytes] = []
    blobs: list[bytes] = []
    for sz, png in png_frames:
        dim = 0 if sz >= 256 else sz
        entry = struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset)
        entries.append(entry)
        blobs.append(png)
        offset += len(png)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(header + b"".join(entries) + b"".join(blobs))
    return output_path


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    ico_out = root / "assets" / "zeronoise.ico"
    png_out = root / "assets" / "zeronoise.png"
    generate_ico(ico_out, png_output_path=png_out)
    print(f"Generated icon: {ico_out} ({ico_out.stat().st_size} bytes) and {png_out} ({png_out.stat().st_size} bytes)")
