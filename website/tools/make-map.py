#!/usr/bin/env python3
"""Write the sovereign PQC world map into index.html.

Usage, from the repository root: python3 website/tools/make-map.py v0.3.18 ne_110m_admin_0_countries.geojson [assets/sovereign-map.svg]
The optional third argument also writes the standalone map that CATALOG.md shows.
The country outlines are the public-domain Natural Earth 1:110m file (github.com/nvkelso/natural-earth-vector, geojson/).
"""
import collections, csv, json, math, re, subprocess, sys
from pathlib import Path

tag, geo = sys.argv[1:3]
text = subprocess.run(['git', 'show', f'{tag}:src/pqsee-rs/data/pqc-identifiers.csv'], check=True, capture_output=True, text=True).stdout
n = collections.Counter(r['origin'] for r in csv.DictReader(l for l in text.splitlines() if l and not l.startswith('#')) if r['kind'] != 'classical')
W, WEST, NORTH, SOUTH = 780, -28, 83, -56   # the map starts in the Atlantic, so East Asia sits near the middle
K = W / 360
Y = lambda lat: math.degrees(math.log(math.tan(math.pi / 4 + math.radians(lat) * 0.8 / 2))) / 0.8 * K  # Miller projection
H = round(Y(NORTH) - Y(SOUTH))
xy = lambda lon, lat: ((lon - WEST) * K, Y(NORTH) - Y(max(-85, min(85, lat))))
OWN, GUIDE = {'China', 'South Korea', 'Japan'}, {'Russia', 'Germany', 'France', 'Netherlands', 'Czechia'}
paths = collections.defaultdict(list)
for f in json.loads(Path(geo).read_text())['features']:
    name, g = f['properties']['ADMIN'], f['geometry']
    if name == 'Antarctica': continue
    for poly in ([g['coordinates']] if g['type'] == 'Polygon' else g['coordinates']):
        lons = [p[0] for p in poly[0]]; lats = [p[1] for p in poly[0]]
        overseas = name == 'France' and max(lons) < -20
        crimea = name == 'Russia' and min(lons) > 32 and max(lons) < 37 and max(lats) < 47  # the file assigns it to Russia; draw it neutral
        kind = 'land' if overseas or crimea else 'own' if name in OWN else 'us' if name == 'United States of America' else 'guide' if name in GUIDE else 'land'
        for shift in (0, 360):
            if max(lons) + shift < WEST or min(lons) + shift > WEST + 360: continue
            for ring in poly:
                pts = [tuple(round(10 * v) for v in xy(a + shift, b)) for a, b in ring]
                if len(set(pts)) < 3: continue  # an empty outline would end the whole path
                d, last = '', None
                for p in pts:
                    if last is None: d = f'M{p[0]} {p[1]}l'
                    elif p != last: d += f'{p[0]-last[0]} {p[1]-last[1]} '
                    else: continue
                    last = p
                paths[kind].append(d.strip() + 'z')
def label(x, y, head, lines, to=None, at=None):
    out = ''
    if to:
        a, b = at; c, d = xy(*to)
        out += f'<path class="lead" d="M{a} {b}L{c:.0f} {d:.0f}"/><circle class="pin" cx="{c:.0f}" cy="{d:.0f}" r="2.6"/>'
    out += f'<text x="{x}" y="{y}"><tspan class="nation">{head}</tspan>' + ''.join(f'<tspan x="{x}" dy="16">{l}</tspan>' for l in lines) + '</text>'
    return out
labels = [
    label(424, 118, f'Japan, {n["Japan"]} identifiers', ['QR-UOV'], (140.5, 37), (420, 118)),
    label(424, 176, f'South Korea, {n["Korea"]} identifiers', ['SMAUG-T, NTRU+', 'HAETAE, AIMer'], (127.5, 35.5), (420, 176)),
    label(212, 268, f'China, {n["China"]} identifiers', ['Aigis-enc, Aigis-sig, SCloud+', 'ML-KEM and ML-DSA variants'], (105, 31), (268, 254)),
    label(496, 238, f'United States (NIST), {n["NIST"]} identifiers', ['ML-KEM, ML-DSA, SLH-DSA', 'LMS, XMSS'], (-108 + 360, 37), (590, 224)),
    label(236, 72, 'Russia', ['Hypericum, Shipovnik']),
    label(6, 30, 'Germany, France,', ['<tspan class="nation">Netherlands, Czechia</tspan>', 'FrodoKEM in guidance'], (9.5, 51), (66, 66)),
]
svg = f'''<!-- sovereign map: made by tools/make-map.py from {tag} -->
<figure class="chart map" id="sovereign-map">
  <h3>National post-quantum algorithms in the PQSee catalog</h3>
  <div class="legend"><span><i class="own"></i>Identifiers in PQSee marked sovereign</span><span><i class="us"></i>U.S. standards from NIST</span><span><i class="guide"></i>Other national candidates or guidance</span></div>
  <div class="scroll" tabindex="0" role="region" aria-label="World map"><svg viewBox="0 0 {W} {H}" role="img" aria-label="World map. PQSee marks identifiers as sovereign for Japan ({n["Japan"]}), South Korea ({n["Korea"]}) and China ({n["China"]}). NIST in the United States accounts for {n["NIST"]}. Russia has two candidates without identifiers. Germany, France, the Netherlands and Czechia include FrodoKEM in national guidance.">
''' + '\n'.join(f'<path class="{k}" transform="scale(.1)" d="{"".join(paths[k])}"/>' for k in ('land', 'guide', 'us', 'own')) + '\n' + '\n'.join(labels) + f'''
</svg></div>
  <figcaption>Counts from PQSee {tag[1:]}, by the origin that the catalog lists. The U.S. count covers NIST’s own entries; many entries from open-source projects also use NIST algorithms. Agencies in the four European countries discuss FrodoKEM, an international design, so PQSee does not mark it sovereign. Outlines: <a href="https://www.naturalearthdata.com/">Natural Earth</a>.</figcaption>
</figure>
<!-- end sovereign map -->'''
page = Path(__file__).resolve().parent.parent / 'index.html'
s = page.read_text(encoding='utf-8')
s, k = re.subn(r'<!-- sovereign map:.*?<!-- end sovereign map -->', lambda m: svg, s, flags=re.S)
assert k == 1, 'marker not found'
page.write_text(s, encoding='utf-8')
print(f'map {W}x{H}, {len(svg)//1024} KB, counts {dict((c, n[c]) for c in ("Japan", "Korea", "China"))}')

# A copy that works on its own, for CATALOG.md: styles, legend and a white background inside the file.
if len(sys.argv) > 3:
    alt = re.search(r'<svg[^>]*aria-label="([^"]*)"', svg)[1]
    body = svg[svg.index('>', svg.index('<svg')) + 1:svg.index('</svg>')].strip()
    Path(sys.argv[3]).write_text(f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="-10 -10 {W + 20} {H + 48}" width="{W + 20}" height="{H + 48}" role="img">
<title>{alt}</title>
<!-- Country outlines: Natural Earth 1:110m, public domain. -->
<style>
text {{ font: 13px "TeX Gyre Heros", "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #1c1d1f; paint-order: stroke; stroke: #fff; stroke-width: 3px; stroke-linejoin: round; }}
.nation {{ font-weight: 700; }}
.land {{ fill: #dfe3e9; }} .guide {{ fill: #a9c6e4; }} .own {{ fill: #0a5cab; }} .us {{ fill: #3c3b6e; }}
.lead {{ fill: none; stroke: #3d4551; }} .pin {{ fill: #1c1d1f; stroke: #fff; stroke-width: 1; }}
</style>
<clipPath id="frame"><rect width="{W}" height="{H}"/></clipPath>
<rect x="-10" y="-10" width="{W + 20}" height="{H + 48}" fill="#fff"/>
<g clip-path="url(#frame)">
{body}
</g>
<rect class="own" x="0" y="{H + 14}" width="12" height="12"/><text x="19" y="{H + 25}">Identifiers in PQSee marked sovereign</text>
<rect class="us" x="268" y="{H + 14}" width="12" height="12"/><text x="287" y="{H + 25}">U.S. standards from NIST</text>
<rect class="guide" x="466" y="{H + 14}" width="12" height="12"/><text x="485" y="{H + 25}">Other national candidates or guidance</text>
</svg>
''', encoding='utf-8')
