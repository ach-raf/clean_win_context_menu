"""Generate src-tauri/icons/icon.ico — a small context-menu glyph (three bars).

Pure stdlib: constructs the ICO (BMP-in-ICO, 32bpp) bytes directly.
Re-run:  python scripts/make_icon.py
"""
import struct
from pathlib import Path

BG = (0x16, 0x1A, 0x20)   # dark slate, RGB
FG = (0x4C, 0xC3, 0x8A)   # green accent, RGB


def inside(x, y, size):
    """Rounded square with a small margin."""
    m = max(1, size // 16)
    x0, y0, x1, y1 = m, m, size - 1 - m, size - 1 - m
    if x < x0 or x > x1 or y < y0 or y > y1:
        return False
    rad = max(2, size // 5)
    cx = min(max(x, x0 + rad), x1 - rad)
    cy = min(max(y, y0 + rad), y1 - rad)
    return (x - cx) ** 2 + (y - cy) ** 2 <= rad * rad


def bars(size):
    f = lambda v: max(0, min(size - 1, round(v * size / 32)))
    return [(f(8), f(10), f(7), f(25)), (f(15), f(17), f(7), f(25)), (f(22), f(24), f(7), f(17))]


def make_pixels(size):
    px = [[None] * size for _ in range(size)]
    for y in range(size):
        for x in range(size):
            px[y][x] = BG if inside(x, y, size) else None
    for ya, yb, xa, xb in bars(size):
        for y in range(ya, yb + 1):
            for x in range(xa, xb + 1):
                if inside(x, y, size):
                    px[y][x] = FG
    return px


def bmp_bytes(px, size):
    header = struct.pack('<IiiHHIIiiII', 40, size, size * 2, 1, 32, 0, size * size * 4, 0, 0, 0, 0)
    rows = bytearray()
    for y in range(size - 1, -1, -1):  # bottom-up
        for x in range(size):
            color = px[y][x]
            if color is None:
                rows += b'\x00\x00\x00\x00'
            else:
                r, g, b = color
                rows += struct.pack('BBBB', b, g, r, 255)
    mask_row = ((size + 31) // 32) * 4
    mask = b'\x00' * (mask_row * size)
    return header + bytes(rows) + mask


def ico(sizes, path):
    imgs = [(s, bmp_bytes(make_pixels(s), s)) for s in sizes]
    out = struct.pack('<HHH', 0, 1, len(imgs))
    entries = b''
    data = b''
    offset = 6 + 16 * len(imgs)
    for s, blob in imgs:
        entries += struct.pack('<BBBBHHII', s % 256, s % 256, 0, 0, 1, 32, len(blob), offset)
        data += blob
        offset += len(blob)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes(out + entries + data)
    print(f"wrote {path} ({6 + len(entries) + len(data)} bytes)")


if __name__ == '__main__':
    ico([16, 32, 48], Path(__file__).resolve().parent.parent / 'src-tauri' / 'icons' / 'icon.ico')
