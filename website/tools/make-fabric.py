#!/usr/bin/env python3
"""Draw the FABRIC testbed map for the browser demonstration: writes tools/demo/fabric-map.svg, which make-demo.py puts into the page.

Usage: python3 website/tools/make-fabric.py ne_50m_admin_0_countries.geojson
The outlines are the public-domain Natural Earth 1:50m file (github.com/nvkelso/natural-earth-vector, geojson/).
Sites, links and the look follow the FABRIC portal: demo/fabric-topomap.js is assets/data/topomap.js from
github.com/fabric-testbed/fabric-portal (MIT License, Copyright (c) 2020 FABRIC Testbed). Some positions there are moved for display.
"""
import json, math, re, sys
from pathlib import Path

here = Path(__file__).resolve().parent
source = re.sub(r'^\s*//.*$|(?<=[\],}])\s*//.*$', '', (here / 'demo/fabric-topomap.js').read_text(), flags=re.M)
at = {k: (float(x), float(y)) for k, x, y in re.findall(r'"([^"]+)": \[([-\d.]+), ([-\d.]+)\]', source)}
kind = dict(re.findall(r'name: ?"([^"]+)", type: "(\w+)"', source))
part = lambda name: re.findall(r'from: "([^"]+)" ?, to: +"([^"]+)"', re.search(rf'\b{name}: \[(.*?)\n  \]', source, re.S)[1])
W, WEST, EAST, NORTH, SOUTH = 1000, -128, -64, 50.4, 23.6
K = W / (EAST - WEST)
merc = lambda lat: math.degrees(math.log(math.tan(math.pi / 4 + math.radians(lat) / 2)))
H = round((merc(NORTH) - merc(SOUTH)) * K)
xy = lambda p: ((p[0] - WEST) * K, (merc(NORTH) - merc(max(-80, min(84, p[1])))) * K)

land = ''
for f in json.loads(Path(sys.argv[1]).read_text())['features']:
    if f['properties']['ADMIN'] not in ('United States of America', 'Canada', 'Mexico', 'Cuba', 'The Bahamas'): continue
    g = f['geometry']
    for poly in ([g['coordinates']] if g['type'] == 'Polygon' else g['coordinates']):
        for ring in poly:
            pts = [xy(p) for p in ring]
            if max(x for x, _ in pts) < 0 or min(x for x, _ in pts) > W or max(y for _, y in pts) < 0 or min(y for _, y in pts) > H: continue
            out, last = [], None
            for x, y in pts:  # points outside the picture move to its edge, which removes most of them
                p = (round(max(-20, min(W + 20, x))), round(max(-20, min(H + 20, y))))
                if p != last: out.append(p); last = p
            if len(out) > 3: land += 'M' + 'L'.join(f'{x} {y}' for x, y in out) + 'z'

def arc(a, b, n=14):
    """Points on the great circle between two positions."""
    u, v = ([math.cos(math.radians(q)) * math.cos(math.radians(p)), math.cos(math.radians(q)) * math.sin(math.radians(p)), math.sin(math.radians(q))] for p, q in (a, b))
    d = math.acos(sum(x * y for x, y in zip(u, v)))
    for i in range(n + 1):
        s, t = math.sin(d * (1 - i / n)) / math.sin(d), math.sin(d * i / n) / math.sin(d)
        x, y, z = (s * p + t * q for p, q in zip(u, v))
        yield math.degrees(math.atan2(y, x)), math.degrees(math.asin(z))
line = lambda *stops: 'M' + 'L'.join('%.1f %.1f' % xy(p) for a, b in zip(stops, stops[1:]) for p in arc(at[a], at[b]))
shown = [k for k, t in kind.items() if t != 'international' and k != 'HAWI']

# Delay: straight distance between the true city positions, 1.5 times that for the real cable, and light in glass at 204 km per ms.
TRUE = {**at, 'Dallas': (-96.797, 32.777)}
def km(a, b):
    (p, q), (r, s) = [[math.radians(v) for v in TRUE[k]] for k in (a, b)]
    return 6371 * math.acos(math.sin(q) * math.sin(s) + math.cos(q) * math.cos(s) * math.cos(p - r))
ROUTES = {'north': ('New York', 'StarLight', 'Salt Lake City', 'Los Angeles'), 'south': ('New York', 'Washington', 'Atlanta', 'Dallas', 'Los Angeles')}
routes = ''
for name, stops in ROUTES.items():
    length = sum(km(a, b) for a, b in zip(stops, stops[1:]))
    ms = round(1.5 * length / 204)
    print(name, round(length), 'km straight,', ms, 'ms each way')
    routes += f'<path class="route" id="route-{name}" data-ms="{ms}" data-km="{round(length, -1):.0f}" d="{line(*stops)}"/>'

supers = {frozenset(p) for p in part('usa_lines_super')}
links = ''.join(line(a, b) for a, b in part('lines') if a in shown and b in shown and frozenset((a, b)) not in supers)
core = ''.join(line(*p) for p in part('usa_lines_super'))
dots = names = ''
PLACE = {'Seattle': (0, -13), 'Salt Lake City': (0, -13), 'StarLight': (0, -13), 'Washington': (-22, 24), 'Kansas City': (0, 22), 'New York': (16, 20), 'Los Angeles': (-16, 24)}
for name in shown:
    x, y = xy(at[name]); big = kind[name] == 'us_core'
    dots += f'<g class="{"core" if big else "edge"}"><title>{name}</title>' + (f'<circle class="halo" cx="{x:.0f}" cy="{y:.0f}" r="11"/>' if big else '') + f'<circle cx="{x:.0f}" cy="{y:.0f}" r="{6 if big else 3.5}"/></g>'
    if big and name not in ('New York', 'Los Angeles'): dx, dy = PLACE.get(name, (0, 22)); names += f'<text x="{x + dx:.0f}" y="{y + dy:.0f}">{name}</text>'
    if name == 'NCSA': names += f'<text class="small" x="{x - 9:.0f}" y="{y + 4:.0f}" text-anchor="end">NCSA</text>'
people = ''
for who, site, dx, dy, anchor in (('Alice', 'New York', 20, 26, 'start'), ('Bob', 'Los Angeles', -22, 20, 'end')):
    x, y = xy(at[site])
    people += f'<g class="person" id="at-{who.lower()}"><circle class="ring" cx="{x:.0f}" cy="{y:.0f}" r="17"/><text x="{x + dx:.0f}" y="{y + dy:.0f}" text-anchor="{anchor}">{who}<tspan x="{x + dx:.0f}" dy="1.2em">{site}</tspan></text></g>'
svg = f'''<svg id="fabricMap" viewBox="0 0 {W} {H}" role="img" aria-label="Map of FABRIC testbed sites in the United States. Alice is in New York and Bob is in Los Angeles.">
<path class="land" d="{land}"/><path class="link" d="{links}"/><path class="super" d="{core}"/>{routes}
{dots}<g class="names">{names}</g>{people}
<g id="packet" hidden><circle r="9"/><text y="-30"></text></g></svg>
'''
(here / 'demo/fabric-map.svg').write_text(svg)
print(W, H, len(svg), 'bytes')
