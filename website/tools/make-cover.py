#!/usr/bin/env python3
"""Draw assets/pqsee-cover.svg: a Bloch sphere over falling binary digits.

Every shape is a path, so the picture is sharp at any size and needs no fonts.
Needs fontTools, and the STIX Two fonts (SIL Open Font License) for the labels.
The sphere's center and radius are repeated in IMG in assets/pqsee.js.
"""
import math, random, sys
from collections import defaultdict
from pathlib import Path
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen

W, H, CX, CY, R, RY = 2800, 560, 1398, 270.5, 200, 74
FONTS = Path(sys.argv[1] if len(sys.argv) > 1 else '/System/Library/Fonts/Supplemental')
FACE = {k: TTFont(FONTS / f) for k, f in {'i': 'STIXTwoText-Italic.ttf', 'r': 'STIXTwoText.ttf'}.items()}
rnd = random.Random(2430244)
n = lambda v: f'{v:.1f}'.rstrip('0').rstrip('.')

def glyph(face, ch, x, y, size):
    f = FACE[face]; name = f.getBestCmap()[ord(ch)]; k = size / f['head'].unitsPerEm
    pen = SVGPathPen(f.getGlyphSet(), ntos=n)
    f.getGlyphSet()[name].draw(TransformPen(pen, (k, 0, 0, -k, x, y)))
    return pen.getCommands(), f['hmtx'][name][0] * k

def label(items, x, y, size=33):
    """Items: ('i'|'r', char), ('hat', char), 'bar', 'ket' or a gap in pixels. x is the left edge."""
    fill, line = [], []
    for it in items:
        if isinstance(it, (int, float)): x += it
        elif it == 'bar': line.append(f'M{n(x+3)} {n(y-size*.78)}V{n(y+size*.2)}'); x += 7
        elif it == 'ket': line.append(f'M{n(x+2)} {n(y-size*.78)}L{n(x+9)} {n(y-size*.29)}L{n(x+2)} {n(y+size*.2)}'); x += 12
        else:
            d, adv = glyph('i' if it[0] == 'hat' else it[0], it[1], x, y, size); fill.append(d)
            if it[0] == 'hat':
                m = x + adv / 2 + 2; line.append(f'M{n(m-6)} {n(y-size*.6)}L{n(m)} {n(y-size*.78)}L{n(m+6)} {n(y-size*.6)}')
            x += adv
    return f'<path d="{"".join(fill)}" fill="#fff"/><path d="{"".join(line)}" fill="none" stroke="#fff" stroke-width="2"/>'

# Digits, grouped by brightness so each group is one path
groups, glow = defaultdict(list), []
def digit(x, y, s, level):
    if rnd.random() < .5: d = f'M{n(x-2.6*s)} {n(y)}a{n(2.6*s)} {n(4.3*s)} 0 1 0 {n(5.2*s)} 0a{n(2.6*s)} {n(4.3*s)} 0 1 0 {n(-5.2*s)} 0'
    else: d = f'M{n(x-2*s)} {n(y-2.7*s)}l{n(2*s)} {n(-1.6*s)}v{n(8.6*s)}'
    groups[level].append(d)
for c in range(int(W / 20.5) + 1):
    x = 10 + c * 20.5
    end, base = rnd.uniform(370, 465), rnd.uniform(.45, 1)
    if rnd.random() < .34:
        top = rnd.uniform(-60, 150); glow.append(f'<rect x="{n(x-6)}" y="{n(top)}" width="12" height="{n(rnd.uniform(200, 330))}" fill="url(#g)"/>')
    for k in range(int(end / 17.2)):
        y = 6 + k * 17.2; fade = 1 - max(0, y / end - .55) * 1.3
        digit(x, y, rnd.uniform(.72, 1.12), max(1, min(6, round(6 * base * fade * rnd.uniform(.7, 1.1)))))
    if rnd.random() < .6:  # a fainter column behind
        for k in range(rnd.randint(6, 18)): digit(x + 10, 14 + k * 21, 1.15, 1)
digits = ''.join(f'<path d="{"".join(d)}" opacity="{.12 + .115 * l:.2f}"/>' for l, d in sorted(groups.items()))

def dots(a0, a1, count, color, r):
    return ''.join(f'<circle cx="{n(CX+R*math.cos(a))}" cy="{n(CY+RY*math.sin(a))}" r="{r}" fill="{color}"/>'
                   for a in (a0 + (a1 - a0) * i / count for i in range(count)))
PX, PY, FY, XX, XY = 1467, 166, 308, 1335, 332
def arrow(x, y):
    a = math.atan2(y - CY, x - CX); L = 13
    p = [(x, y)] + [(x - L * math.cos(a + s), y - L * math.sin(a + s)) for s in (.5, -.5)]
    return (f'<path d="M{CX} {CY}L{n(x-9*math.cos(a))} {n(y-9*math.sin(a))}" stroke="#fff" stroke-width="3"/>'
            f'<path d="M{"L".join(f"{n(u)} {n(v)}" for u, v in p)}z" fill="#fff"/>')
def arc(r, x1, y1, x2, y2, sweep):
    p = []
    for x, y in ((x1, y1), (x2, y2)):
        h = math.hypot(x - CX, y - CY); p.append((CX + (x - CX) / h * r, CY + (y - CY) / h * r))
    return f'<path d="M{n(p[0][0])} {n(p[0][1])}A{r} {r} 0 0 {sweep} {n(p[1][0])} {n(p[1][1])}" fill="none" stroke="#fff" stroke-width="2"/>'

svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">
<defs>
<linearGradient id="bg" x2="0" y2="1"><stop offset="0" stop-color="#18264f"/><stop offset=".45" stop-color="#0f1a3d"/><stop offset=".8" stop-color="#060820"/><stop offset="1" stop-color="#040414"/></linearGradient>
<linearGradient id="g" x2="0" y2="1"><stop offset="0" stop-color="#0c6fc4" stop-opacity="0"/><stop offset=".5" stop-color="#0c6fc4" stop-opacity=".42"/><stop offset="1" stop-color="#0c6fc4" stop-opacity="0"/></linearGradient>
<radialGradient id="ball" cx=".38" cy=".3" r=".78"><stop offset="0" stop-color="#4fb4f0" stop-opacity=".2"/><stop offset=".65" stop-color="#16407e" stop-opacity=".16"/><stop offset="1" stop-color="#5cc8ff" stop-opacity=".2"/></radialGradient>
</defs>
<rect width="{W}" height="{H}" fill="url(#bg)"/>
{''.join(glow)}
<g fill="none" stroke="#5cc3df" stroke-width="1.35" stroke-linejoin="round">{digits}</g>
<circle cx="{CX}" cy="{CY}" r="{R}" fill="url(#ball)"/>
{dots(math.pi, 2*math.pi, 44, '#b9605f', 3)}
<circle cx="{CX}" cy="{CY}" r="{R}" fill="none" stroke="#5cc8ff" stroke-width="11" opacity=".16"/>
<circle cx="{CX}" cy="{CY}" r="{R}" fill="none" stroke="#5ec5f5" stroke-width="4.5"/>
{dots(0, math.pi, 44, '#f5867c', 3.6)}
<path d="M{PX} {PY}V{FY}L{CX} {CY}" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-dasharray="0 6.4"/>
{arrow(CX, CY-R+4)}{arrow(CX+R-4, CY)}{arrow(XX, XY)}
<path d="M{CX} {CY}L{PX} {PY}" stroke="#fff" stroke-width="3"/><circle cx="{PX}" cy="{PY}" r="5.5" fill="#fff"/>
{arc(35, CX, 0, PX, PY, 1)}{arc(19, PX, FY, XX, XY, 1)}
{label([('hat','z'),8,('r','='),7,'bar',('r','0'),'ket'], 1356, 53)}
{label([('r','−'),('hat','z'),8,('r','='),7,'bar',('r','1'),'ket'], 1338, 520)}
{label(['bar',('i','ψ'),'ket'], 1476, 169)}
{label([('i','θ')], 1403, 229, 31)}{label([('i','φ')], 1388, 318, 31)}
{label([('hat','y')], 1613, 279)}{label([('hat','x')], 1312, 377)}
</svg>
'''
out = Path(__file__).resolve().parent.parent / 'assets/pqsee-cover.svg'
out.write_text(svg); print(out, len(svg))
