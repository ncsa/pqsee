#!/usr/bin/env python3
"""Draw the map of national algorithms in network tools and write it into index.html.

Usage, from the repository root: python3 website/tools/make-coverage.py
The placements come from a search of each project's public source code on December 30, 2026.
Search again and change TOOLS, the date and the text before each release.
"""
import html, re
from pathlib import Path

# Tool, protocols in which its source names post-quantum algorithms, countries whose algorithms it names, how it works.
TLS, SSH, CERT, DNS = 'TLS', 'SSH', 'certificates', 'DNSSEC'
CJK = ['China', 'South Korea', 'Japan']
TOOLS = [
    ('PQSee', [TLS, SSH, CERT, DNS], CJK, 'reads'),
    ('Zeek', [TLS, SSH, CERT], ['China'], 'reads'), ('nDPI', [TLS], ['China'], 'reads'),
    ('testssl.sh', [TLS, CERT], ['China'], 'probes'), ('SSLyze', [TLS], ['China'], 'probes'),
    ('Wireshark', [TLS, SSH, DNS], [], 'reads'), ('pqc-scanner2', [TLS, SSH, CERT], [], 'reads'), ('ZGrab', [TLS, SSH, CERT], [], 'probes'),
    ('Nmap', [TLS, SSH], [], 'probes'), ('pqcscan', [TLS, SSH], [], 'probes'), ('ssh-audit', [SSH], [], 'probes'), ('Suricata', [], [], 'reads'),
]
e = html.escape
cells = {}
for t in TOOLS: cells.setdefault((len(t[1]), len(t[2])), []).append(t)
label = 'Map of twelve network tools. PQSee is at the top right, with algorithms of three countries and four protocols. Zeek, nDPI, testssl.sh and SSLyze name one Chinese identifier. The other seven tools name none.'

def draw(kind, W, L, first, dx, dy, r, gap, levels, zone, own, axis):
    """One drawing: `wide` for most screens, `narrow` for phones."""
    R, T = W - 16, 16
    B = T + 3 * dy + 100
    X, Y = lambda n: L + first + n * dx, lambda n: B - 56 - n * dy
    out = [f'<rect class="plot" x="{L}" y="{T}" width="{R - L}" height="{B - T}"/>',
           f'<rect class="zone" x="{X(4) - zone}" y="{T}" width="{R - X(4) + zone}" height="{Y(3) + 38 - T}"/>']
    out += [f'<path class="grid" d="M{X(n)} {T}V{B}"/>' for n in range(5)] + [f'<path class="grid" d="M{L} {Y(n)}H{R}"/>' for n in range(4)]
    out.append(f'<path class="axis" d="M{L} {T - 6}V{B}H{R + 6}"/><path class="arrow" d="M{L - 5} {T - 4}L{L} {T - 14}L{L + 5} {T - 4}zM{R + 4} {B - 5}L{R + 14} {B}L{R + 4} {B + 5}z"/>')
    for n, (a, b) in enumerate(levels):
        out.append(f'<text class="strong" text-anchor="end" x="{L - 10}" y="{Y(n) + (0 if b else 4)}">{a}</text>' + (f'<text class="small" text-anchor="end" x="{L - 10}" y="{Y(n) + 16}">{b}</text>' if b else ''))
    out += [f'<text class="strong" text-anchor="middle" x="{X(n)}" y="{B + 21}">{n}</text>' for n in range(5)]
    for k, line in enumerate(axis):
        out.append(f'<text class="{"small" if k == len(axis) - 1 else "axis-name"}" text-anchor="middle" x="{(L + R) / 2:g}" y="{B + 46 + 18 * k}">{line}</text>')
    for (x, y), group in cells.items():
        if group[0][0] == 'PQSee':
            px, py = X(x), Y(y)
            out.append(f'<circle class="halo" cx="{px}" cy="{py}" r="{r * 3}"/><circle class="halo in" cx="{px}" cy="{py}" r="{r * 2}"/><circle class="dot own" cx="{px}" cy="{py}" r="{r + 2}"/>'
                       f'<text class="own-name" text-anchor="end" x="{px - own}" y="{py - 3}">PQSee</text><text class="own-sub" text-anchor="end" x="{px - own}" y="{py + 14}">124 sovereign entries</text>')
            continue
        top = Y(y) - gap * (len(group) - 1) / 2
        for i, (name, _, _, how) in enumerate(group):
            out.append(f'<circle class="dot {how}" cx="{X(x)}" cy="{top + gap * i:g}" r="{r}"/><text class="tool" x="{X(x) + r + (6 if r > 6 else 3)}" y="{top + gap * i + 4.5:g}">{e(name)}</text>')
    return f'<svg class="{kind}" viewBox="0 0 {W} {B + 46 + 18 * (len(axis) - 1) + 8}" role="img" aria-label="{label}">\n' + '\n'.join(out) + '\n</svg>'

wide = draw('wide', 780, 164, 52, 124, 98, 7, 21, [('No country', 'none of the algorithms'), ('One country', 'China, one identifier'), ('Two countries', ''), ('Three countries', 'China, South Korea, Japan')], 200, 30,
            ['Protocols with post-quantum names in the source code', 'of TLS, SSH, certificates and DNSSEC'])
narrow = draw('narrow', 412, 80, 20, 67, 84, 6, 18, [('None', ''), ('1 country', ''), ('2 countries', ''), ('3 countries', '')], 172, 24,
              ['Protocols with post-quantum names', 'in the source code: TLS, SSH, certificates, DNSSEC'])
rows = ''.join(f'<tr><td>{e(n)}</td><td>{e(", ".join(p)) or "None"}</td><td>{e(", ".join(c)) or "None"}</td><td>{"Reads traffic" if h == "reads" else "Probes servers"}</td></tr>' for n, p, c, h in TOOLS)
fig = f'''<!-- coverage map: made by tools/make-coverage.py -->
<figure class="chart coverage" id="coverage-map">
  <h3>National algorithms and protocols in twelve network tools</h3>
  <div class="legend"><span><i class="dot pq"></i>PQSee</span><span><i class="dot reads"></i>Reads traffic</span><span><i class="dot probes"></i>Probes servers</span></div>
  {wide}
  {narrow}
  <figcaption>The position shows names in the source code of PQSee 0.3.18 and of the other tools on December 30, 2026. It does not rate the quality of a tool. Zeek gets certificate names from OpenSSL. ZGrab includes its zcrypto library.</figcaption>
  <details class="data"><summary>Show the protocols of each tool</summary>
  <table class="compare-tbl small"><thead><tr><th>Tool</th><th>Protocols</th><th>National algorithms</th><th>Method</th></tr></thead><tbody>{rows}</tbody></table></details>
</figure>
<!-- end coverage map -->'''
p = Path('website/index.html')
s, n = re.subn(r'<!-- coverage map:.*?<!-- end coverage map -->', lambda m: fig, p.read_text(), flags=re.S)
assert n == 1
p.write_text(s)
print(len(TOOLS), 'tools')
