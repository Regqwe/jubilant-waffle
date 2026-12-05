"""Generates a multi-size PNG-in-ICO Windows icon at assets/zeronoise.ico using stdlib only."""

from __future__ import annotations

from pathlib import Path
import struct
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from zeronoise.adapters.windows.glass_renderer import render_mascot_bgra


def _bgra_premul_to_rgba_png(w: int, h: int, bgra_bytes: bytes) -> bytes:
    rows: list[bytes] = []
    stride = w * 4
    for y in range(h):
        row = bgra_bytes[y * stride : (y + 1) * stride]
        rgba = bytearray(stride + 1)
        rgba[0] = 0
        for i in range(0, stride, 4):
            b, g, r, a = row[i], row[i + 1], row[i + 2], row[i + 3]
            if a == 0:
                rgba[i + 1 : i + 5] = b"\x00\x00\x00\x00"
            elif a == 255:
                rgba[i + 1] = r
                rgba[i + 2] = g
                rgba[i + 3] = b
                rgba[i + 4] = 255
            else:
                rgba[i + 1] = min(255, (r * 255) // a)
                rgba[i + 2] = min(255, (g * 255) // a)
                rgba[i + 3] = min(255, (b * 255) // a)
                rgba[i + 4] = a
        rows.append(bytes(rgba))

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(b"".join(rows), level=6)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def generate_ico(output_path: Path, sizes: tuple[int, ...] = (32, 64, 128, 256)) -> Path:
    png_frames: list[tuple[int, bytes]] = []
    for sz in sizes:
        bgra = render_mascot_bgra(sz, state="focus", theme="newyear_glass", phase=2, hovered=True)
        png = _bgra_premul_to_rgba_png(sz, sz, bgra)
        png_frames.append((sz, png))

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
    out = generate_ico(root / "assets" / "zeronoise.ico")
    print(f"Generated icon: {out} ({out.stat().st_size} bytes)")
