#!/usr/bin/env python3
"""
The Palisade logo: five pointed stakes joined by a rail, cut to the outline of a shield. One source, three outputs:

  gen/logo.json            the outline as WPF path markup, and a Windows icon (.ico, base64) drawn from it
  docs/screens/logo.svg    the same outline for the README

The window draws the outline itself (a Path filled with the brand colour of the theme), so it is sharp at any
size and follows the theme. The window icon is the .ico: WPF turns any other picture into an icon by drawing it
off screen with RenderTargetBitmap, which drew nothing on the Windows 10 test VM while its Remote Desktop session
was disconnected, so the title bar and the taskbar showed no icon. An icon file is used as it is.

The outline is in a 24 x 24 box. The shield's sides run straight down to y=11; a cubic curve then meets the other
side at (12, 22.5). The left half is the right half mirrored, point for point. Everything here is integer and
string arithmetic plus zlib, so two builds write the same bytes (the About window shows the script's SHA-256).

    python3 tools/logo_src.py        # also run by tools/build.py
"""
import base64
import json
import pathlib
import struct
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
GEN = ROOT / 'gen'
DOCS = ROOT / 'docs' / 'screens'

BRAND = (0xE8, 0x70, 0x24)               # Pl.Brand of the Classic theme (src/05_data.ps1): the colour of the icon
LEFT, RIGHT = 3.5, 20.5                  # the shield's sides
P0, P1, P2, P3 = (20.5, 11.0), (20.5, 16.2), (16.9, 19.9), (12.0, 22.5)   # its lower right edge
STAKES, GAP = 5, 1.1                     # stakes side by side, and the space between two of them
TIPS = (1.5, 2.8, 4.2)                   # height of each point, from the middle stake outwards
RISE = 2.0                               # from a stake's point down to its shoulders
RAIL = (8.6, 10.2)                       # top and bottom of the rail that joins the stakes
ICON_SIZES = (16, 20, 24, 32, 40, 48, 64, 96)   # what Windows asks for, from 100 % to 300 % display scaling


def bez(t):
    a, b, c, d = (1 - t) ** 3, 3 * (1 - t) ** 2 * t, 3 * (1 - t) * t * t, t ** 3
    return (a * P0[0] + b * P1[0] + c * P2[0] + d * P3[0], a * P0[1] + b * P1[1] + c * P2[1] + d * P3[1])


def bottom(x):
    """y of the shield's lower edge at x, for x >= 12."""
    if x >= RIGHT:
        return P0[1]
    lo, hi = 0.0, 1.0
    for _ in range(60):
        m = (lo + hi) / 2
        if bez(m)[0] > x:
            lo = m
        else:
            hi = m
    return bez((lo + hi) / 2)[1]


CURVE = [bez(k / 96) for k in range(97)]


def edge(x1, x0, step=0.4):
    """Points of the lower edge from x1 to x0 (x1 > x0 >= 12), about one per `step` units."""
    pts = [(x1, bottom(x1))]
    for q in sorted((q for q in CURVE if x0 < q[0] < x1), key=lambda q: -q[0]):
        if ((q[0] - pts[-1][0]) ** 2 + (q[1] - pts[-1][1]) ** 2) ** 0.5 >= step:
            pts.append(q)
    end = (x0, bottom(x0))
    if len(pts) > 1 and ((end[0] - pts[-1][0]) ** 2 + (end[1] - pts[-1][1]) ** 2) ** 0.5 < step / 2:
        pts.pop()
    pts.append(end)
    return pts


def mirror(pts):
    """The same edge on the other side of x=12, walked in the same direction around the shape."""
    return [(24 - x, y) for x, y in reversed(pts)]


def stakes():
    """Each stake from left to right: x0, x1, tip, shoulder, and its lower edge from x1 to x0."""
    w = (RIGHT - LEFT - (STAKES - 1) * GAP) / STAKES
    mid = STAKES // 2
    out = []
    for i in range(STAKES):
        x0 = LEFT + i * (w + GAP)
        x1 = x0 + w
        tip = TIPS[abs(i - mid)]
        if x0 >= 12:                                  # right of the middle
            low = edge(x1, x0)
        elif x1 <= 12:                                # left of the middle: the mirror of its partner
            low = mirror(edge(24 - x0, 24 - x1))
        else:                                         # the middle stake, which holds the shield's point
            half = edge(x1, 12)
            low = half + mirror(half)[1:]
        out.append((x0, x1, tip, tip + RISE, low))
    return out


def outline():
    """One closed outline, clockwise: along the tops from left to right, then back along the bottoms. Between two
    stakes the walk follows the rail, so the shape is all one piece and fills the same under either fill rule."""
    s = stakes()
    top, bot = RAIL
    pts = []
    for i, (x0, x1, tip, sh, low) in enumerate(s):
        if i > 0:
            pts.append((x0, top))
        pts += [(x0, sh), ((x0 + x1) / 2, tip), (x1, sh)]
        if i < len(s) - 1:
            pts.append((x1, top))
    for i in range(len(s) - 1, -1, -1):
        x0, x1, tip, sh, low = s[i]
        pts += low
        if i > 0:
            pts += [(x0, bot), (s[i - 1][1], bot)]
    clean = []
    for p in pts:
        p = (round(p[0], 2), round(p[1], 2))
        if not clean or clean[-1] != p:
            clean.append(p)
    if clean[-1] == clean[0]:
        clean.pop()
    return clean


def num(v):
    return ('%.2f' % v).rstrip('0').rstrip('.')


def path_markup(pts):
    """WPF path markup; F1 is the nonzero fill rule (the outline does not cross itself, so either rule fills it)."""
    return 'F1 M' + ' L'.join(num(x) + ',' + num(y) for x, y in pts) + ' Z'


def coverage(pts, size, sub=16):
    """How much of each pixel the outline covers: exact along a row, `sub` samples down each pixel."""
    s = size / 24.0
    edges = []
    for i in range(len(pts)):
        (x0, y0), (x1, y1) = pts[i], pts[(i + 1) % len(pts)]
        if y0 != y1:
            edges.append((x0 * s, y0 * s, x1 * s, y1 * s))
    cov = [[0.0] * size for _ in range(size)]
    for py in range(size):
        row = cov[py]
        for k in range(sub):
            y = py + (k + 0.5) / sub
            xs = []
            for x0, y0, x1, y1 in edges:
                if (y0 <= y < y1) or (y1 <= y < y0):
                    xs.append((x0 + (y - y0) * (x1 - x0) / (y1 - y0), 1 if y1 > y0 else -1))
            xs.sort()
            wind, start = 0, 0.0
            for x, d in xs:
                if wind == 0:
                    start = x
                wind += d
                if wind != 0:
                    continue
                a, b = max(start, 0.0), min(x, float(size))
                if b <= a:
                    continue
                ia, ib = int(a), int(b)
                if ia == ib:
                    row[ia] += (b - a) / sub
                    continue
                row[ia] += (ia + 1 - a) / sub
                for j in range(ia + 1, min(ib, size)):
                    row[j] += 1.0 / sub
                if ib < size:
                    row[ib] += (b - ib) / sub
    return cov


def png(size, cov):
    """An RGBA PNG of the outline in the brand colour on a transparent background."""
    raw = bytearray()
    for row in cov:
        raw.append(0)
        for c in row:
            raw += bytes(BRAND) + bytes((int(round(max(0.0, min(1.0, c)) * 255)),))

    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(bytes(raw), 9)) + chunk(b'IEND', b''))


def ico(pts):
    """A Windows icon with one PNG frame per size (the format Windows has read since Vista)."""
    frames = [png(s, coverage(pts, s)) for s in ICON_SIZES]
    head = struct.pack('<HHH', 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    entries = b''
    for s, f in zip(ICON_SIZES, frames):
        entries += struct.pack('<BBBBHHII', s % 256, s % 256, 0, 0, 1, 32, len(f), offset)
        offset += len(f)
    return head + entries + b''.join(frames)


def svg(pts):
    d = 'M' + ' L'.join(num(x) + ',' + num(y) for x, y in pts) + ' Z'
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="96" height="96" role="img" aria-label="Palisade">\n'
            '  <title>Palisade</title>\n'
            '  <path fill="#%02X%02X%02X" d="%s"/>\n</svg>\n' % (BRAND + (d,)))


def main():
    pts = outline()
    data = {
        'about': 'Generated by tools/logo_src.py. path: WPF path markup in a 24 x 24 box. ico: a Windows icon, base64.',
        'path': path_markup(pts),
        'sizes': list(ICON_SIZES),
        'ico': base64.b64encode(ico(pts)).decode('ascii'),
    }
    GEN.mkdir(exist_ok=True)
    (GEN / 'logo.json').write_text(json.dumps(data, indent=1) + '\n', encoding='ascii', newline='\n')
    DOCS.mkdir(parents=True, exist_ok=True)
    (DOCS / 'logo.svg').write_text(svg(pts), encoding='ascii', newline='\n')
    print('logo: %d points, icon %d bytes in %d sizes' % (len(pts), len(base64.b64decode(data['ico'])), len(ICON_SIZES)))


if __name__ == '__main__':
    main()
