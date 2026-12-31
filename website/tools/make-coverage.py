#!/usr/bin/env python3
"""Draw the map of algorithm families and protocols in network tools and write it into index.html.

Usage, from the repository root: python3 website/tools/make-coverage.py
The placements come from a search of each project's public source code on December 30, 2026, without tests and documentation.
Search again and change TOOLS, the date and the text before each release.
The search used the 37 families of the PQSee 1.1.0 catalog. A draft name counts with its final name: Kyber with ML-KEM,
Dilithium with ML-DSA, SPHINCS+ with SLH-DSA, Falcon with FN-DSA. CECPQ1 counts as NewHope and CECPQ2 as NTRU.
"""
import html, re
from pathlib import Path

TLS, SSH, CERT, DNS, IKE = 'TLS', 'SSH', 'certificates', 'DNSSEC', 'IKEv2'
ALL = ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'FN-DSA', 'HQC', 'FrodoKEM', 'NTRU Prime', 'NTRU', 'NTRU+', 'BIKE', 'Classic McEliece', 'MAYO', 'CROSS', 'SNOVA', 'UOV',
       'QR-UOV', 'MQOM', 'SDitH', 'FAEST', 'SQIsign', 'HAWK', 'XMSS', 'LMS', 'SIKE', 'SIDH', 'NewHope', 'LIMA', 'Picnic', 'Rainbow', 'qTESLA', 'SABER', 'AIMer', 'HAETAE',
       'SMAUG-T', 'SCloud+', 'Aigis-enc', 'Aigis-sig']
# Tool, protocols in which its source names post-quantum algorithms, families it names, how it works, side of the label.
TOOLS = [
    ('PQSee', [TLS, SSH, CERT, DNS, IKE], ALL, 'reads', 'l'),
    ('pqc-scanner2', [TLS, SSH, CERT, IKE], ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'FN-DSA', 'HQC', 'FrodoKEM', 'NTRU Prime', 'NTRU', 'BIKE', 'Classic McEliece', 'MAYO', 'CROSS', 'SNOVA', 'UOV', 'SQIsign', 'HAWK', 'XMSS', 'LMS', 'SABER'], 'reads', 'l'),
    ('Wireshark', [TLS, SSH, CERT, DNS, IKE], ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'FN-DSA', 'HQC', 'FrodoKEM', 'NTRU Prime', 'NTRU', 'BIKE', 'XMSS', 'LMS', 'SIKE', 'SIDH', 'Picnic', 'Rainbow', 'SABER'], 'reads', 'l'),
    ('pqcscan', [TLS, SSH], ['ML-KEM', 'ML-DSA', 'FN-DSA', 'HQC', 'FrodoKEM', 'NTRU Prime', 'BIKE', 'Classic McEliece'], 'probes', 'r'),
    ('Zeek', [TLS, SSH, CERT], ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'NTRU Prime', 'NTRU', 'NewHope'], 'reads', 'r'),
    ('testssl.sh', [TLS, CERT], ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'NewHope'], 'probes', 'r'),
    ('ssh-audit', [SSH], ['ML-KEM', 'ML-DSA', 'NTRU Prime', 'XMSS'], 'probes', 'r'),
    ('nDPI', [TLS], ['ML-KEM', 'ML-DSA', 'SLH-DSA'], 'reads', 'l'),
    ('Nmap', [TLS, SSH], ['ML-KEM', 'ML-DSA', 'NTRU Prime'], 'probes', 'l'),
    ('ZGrab', [TLS, SSH, CERT], ['ML-KEM', 'ML-DSA'], 'probes', 'r'),
    ('SSLyze', [TLS], ['ML-KEM'], 'probes', 'r'), ('Suricata', [], [], 'reads', 'r'),
]
assert all(set(t[2]) <= set(ALL) for t in TOOLS) and len(set(ALL)) == 37
e = html.escape
label = 'Map of twelve network tools. ' + ' '.join(f'{n}: {len(f)} algorithm famil{"y" if len(f) == 1 else "ies"}, {len(p)} protocol{"" if len(p) == 1 else "s"}.' for n, p, f, _, _ in TOOLS)

def draw(kind, W, L, first, dx, unit, r, zone, own, axis):
    """One drawing: `wide` for most screens, `narrow` for phones."""
    R, T = W - 16, 34
    B = round(T + 41 * unit)
    X, Y = lambda n: L + first + n * dx, lambda n: round(B - 14 - n * unit, 1)
    out = [f'<rect class="plot" x="{L}" y="{T}" width="{R - L}" height="{B - T}"/>',
           f'<rect class="zone" x="{X(5) - zone}" y="{T}" width="{R - X(5) + zone}" height="{Y(37) + 36 - T:g}"/>']
    out += [f'<path class="grid" d="M{X(n)} {T}V{B}"/>' for n in range(6)] + [f'<path class="grid" d="M{L} {Y(n)}H{R}"/>' for n in range(0, 36, 5)]
    out.append(f'<path class="axis" d="M{L} {T - 6}V{B}H{R + 6}"/><path class="arrow" d="M{L - 5} {T - 4}L{L} {T - 14}L{L + 5} {T - 4}zM{R + 4} {B - 5}L{R + 14} {B}L{R + 4} {B + 5}z"/>')
    out.append(f'<text class="axis-name" x="{L + 12}" y="{T - 14}">Post-quantum algorithm families</text>')
    out += [f'<text class="strong" text-anchor="end" x="{L - 9}" y="{Y(n) + 4.5:g}">{n}</text>' for n in range(0, 36, 5)]
    out += [f'<text class="strong" text-anchor="middle" x="{X(n)}" y="{B + 21}">{n}</text>' for n in range(6)]
    for k, line in enumerate(axis):
        out.append(f'<text class="{"small" if k == len(axis) - 1 else "axis-name"}" text-anchor="middle" x="{(L + R) / 2:g}" y="{B + 46 + 18 * k}">{line}</text>')
    for name, protocols, families, how, side in TOOLS:
        x, y = X(len(protocols)), Y(len(families))
        if name == 'PQSee':
            out.append(f'<circle class="halo" cx="{x}" cy="{y}" r="{r * 3}"/><circle class="halo in" cx="{x}" cy="{y}" r="{r * 2}"/><circle class="dot own" cx="{x}" cy="{y}" r="{r + 2}"/>'
                       f'<text class="own-name" text-anchor="end" x="{x - own}" y="{y - 3:g}">PQSee</text><text class="own-sub" text-anchor="end" x="{x - own}" y="{y + 14:g}">37 families</text>')
            continue
        gap = r + (6 if r > 6 else 3)
        at = f'x="{x + gap}"' if side == 'r' else f'text-anchor="end" x="{x - gap}"'
        out.append(f'<circle class="dot {how}" cx="{x}" cy="{y}" r="{r}"/><text class="tool" {at} y="{y + 4.5:g}">{e(name)}</text>')
    return f'<svg class="{kind}" viewBox="0 0 {W} {B + 46 + 18 * (len(axis) - 1) + 8}" role="img" aria-label="{label}">\n' + '\n'.join(out) + '\n</svg>'

wide = draw('wide', 780, 44, 40, 125, 11, 7, 150, 30, ['Protocols with post-quantum names in the source code', 'of TLS, SSH, certificates, DNSSEC and IKEv2'])
narrow = draw('narrow', 412, 32, 16, 64, 10.5, 6, 124, 24, ['Protocols with post-quantum names in the code', 'TLS, SSH, certificates, DNSSEC and IKEv2'])
rows = ''.join(f'<tr><td>{e(n)}</td><td>{e(", ".join(p)) or "None"}</td><td>{len(f)}{": " + e(", ".join(f)) if f else ""}</td><td>{"Reads traffic" if h == "reads" else "Probes servers"}</td></tr>' for n, p, f, h, _ in TOOLS)
fig = f'''<!-- coverage map: made by tools/make-coverage.py -->
<figure class="chart coverage" id="coverage-map">
  <h3>Post-quantum algorithms and protocols in twelve network tools</h3>
  <div class="legend"><span><i class="dot pq"></i>PQSee</span><span><i class="dot reads"></i>Reads traffic</span><span><i class="dot probes"></i>Probes servers</span></div>
  {wide}
  {narrow}
  <figcaption>We searched the source code of the other tools on December 30, 2026 for the 37 algorithm families in the PQSee 1.1.0 catalog. A family that PQSee does not have would not be counted. Draft names count with the final name, such as Kyber with ML-KEM. The position does not rate the quality of a tool. Zeek gets certificate names from OpenSSL. ZGrab includes its zcrypto library.</figcaption>
  <details class="data"><summary>Show the protocols and algorithm families of each tool</summary>
  <table class="compare-tbl small"><thead><tr><th>Tool</th><th>Protocols</th><th>Algorithm families</th><th>Method</th></tr></thead><tbody>{rows}</tbody></table></details>
</figure>
<!-- end coverage map -->'''
p = Path('website/index.html')
s, n = re.subn(r'<!-- coverage map:.*?<!-- end coverage map -->', lambda m: fig, p.read_text(), flags=re.S)
assert n == 1
p.write_text(s)
print(len(TOOLS), 'tools')
