#!/usr/bin/env python3
"""Write the sovereign PQC tables into index.html from the catalog of one PQSee release.

Usage, from the repository root: python3 website/tools/make-sovereign.py v0.3.18
"""
import collections, csv, html, re, subprocess, sys
from pathlib import Path

tag = sys.argv[1]
text = subprocess.run(['git', 'show', f'{tag}:src/pqsee-rs/data/pqc-identifiers.csv'], check=True, capture_output=True, text=True).stdout
numbered = [(i, l) for i, l in enumerate(text.splitlines(), 1) if l and not l.startswith('#')]
rows = [dict(r, line=i) for (i, _), r in zip(numbered[1:], csv.DictReader(l for _, l in numbered))
        if r['origin'] in ('China', 'Japan', 'Korea', 'Russia') and r['kind'] != 'classical']  # same rule as is_sovereign_pqc()
e = html.escape
COUNTRY = {'China': 'China', 'Korea': 'South Korea', 'Japan': 'Japan', 'Russia': 'Russia'}
WHERE = {'tls-group': 'TLS key exchange', 'tls-sigscheme': 'TLS signature', 'ssh-kex': 'SSH key exchange', 'x509-oid': 'Certificate'}
SRC = f'https://github.com/ncsa/pqsee/blob/{tag}/src/pqsee-rs'
def lines(path, start, after=''):
    """Link to the parser code that begins with `start`, found in the released source so that line numbers stay right."""
    code = subprocess.run(['git', 'show', f'{tag}:src/pqsee-rs/{path}'], check=True, capture_output=True, text=True).stdout.splitlines()
    first = next(i for i, l in enumerate(code) if l.strip().startswith(after))
    hit = [i for i, l in enumerate(code, 1) if i > first and l.strip().startswith(start)]
    assert len(hit) == 1, (path, start, hit)
    pad = len(code[hit[0]-1]) - len(code[hit[0]-1].lstrip())
    end = next(i for i, l in enumerate(code[hit[0]:], hit[0] + 1) if l.startswith(' ' * pad + '}'))
    return f'{SRC}/{path}#L{hit[0]}-L{end}'
PARSER = {
    'tls-group': lines('src/capture/tls.rs', '40 | 51 => match msg_type'), 'tls-sigscheme': lines('src/capture/tls.rs', '13 => {', after='fn extension('),
    'ssh-kex': lines('src/capture/ssh.rs', 'fn update_kex('), 'x509-oid': lines('src/capture/x509.rs', 'pub fn parse(der'),
}
KIND = {'kem': 'Key exchange', 'hybrid-kem': 'Key exchange, hybrid', 'signature': 'Signature', 'hybrid-signature': 'Signature, hybrid', 'composite-signature': 'Signature, composite'}
NOTE = {
    ('China', 'ML-KEM'): 'NIST algorithm, mostly paired with China’s SM2', ('China', 'ML-DSA'): 'NIST algorithm under Chinese identifiers, some with SM2',
    ('China', 'SCloud+'): 'Paired with NIST curves in SSH', ('China', 'Aigis-enc'): 'Domestic design, alone or with SM2', ('China', 'Aigis-sig'): 'Domestic design, alone or with SM2',
    ('Korea', 'SMAUG-T'): 'Selected by KpqC in January 2025', ('Korea', 'NTRU+'): 'Selected by KpqC in January 2025',
    ('Korea', 'HAETAE'): 'Selected by KpqC in January 2025', ('Korea', 'AIMer'): 'Selected by KpqC in January 2025',
    ('Japan', 'QR-UOV'): 'Research design, also in round 3 of NIST’s call for more signatures',
}
groups = collections.defaultdict(list)
for r in rows: groups[r['origin'], r['family']].append(r)
order = sorted(groups, key=lambda k: (list(COUNTRY).index(k[0]), 'kem' not in groups[k][0]['kind'], k[1]))
summary = []
for i, k in enumerate(order):
    g = groups[k]; first = i == 0 or order[i-1][0] != k[0]
    span = sum(o[0] == k[0] for o in order); total = sum(len(groups[o]) for o in order if o[0] == k[0])
    where = ', '.join(f'<a href="{PARSER[p]}">{w}</a>' for p, w in WHERE.items() if any(r['protocol'] == p for r in g))
    entry = f'{SRC}/data/pqc-identifiers.csv?plain=1#L{min(r["line"] for r in g)}'
    head = f'<td rowspan="{span}">{COUNTRY[k[0]]}<small>{total} identifiers</small></td>' if first else ''
    summary.append(f'      <tr{" class=first" if first else ""}>{head}<td><b><a href="{entry}">{e(k[1])}</a></b><small>{"Key exchange" if "kem" in g[0]["kind"] else "Signature"}. {NOTE[k]}</small></td><td>{where}</td><td class="num">{len(g)}</td></tr>')
def value(r):
    v = f'<code>{e(r["value"])}</code>'
    return f'<a href="{e(r["source"])}">{v}</a>' if r['source'].startswith('https://') and not re.search(r'[;\s]', r['source']) else v
lookup = [f'      <tr><td>{COUNTRY[r["origin"]]}</td><td>{e(r["family"])}</td><td>{WHERE[r["protocol"]]}</td><td>{value(r)}</td><td>{e(r["name"])}</td><td>{KIND[r["kind"]]}</td></tr>'
          for r in sorted(rows, key=lambda r: (order.index((r['origin'], r['family'])), r['protocol']))]
# The classical half of each national hybrid, with its priority in the U.S. guidance (src/pqsee-rs/data/transition-rules.csv).
# These rows come from the current catalog, which has one row for each identifier. Releases up to 0.3.18 cover the same
# identifiers with some ranges and wildcards.
NAT = [r for r in csv.DictReader(l for l in Path('src/pqsee-rs/data/pqc-identifiers.csv').read_text().splitlines() if not l.startswith('#'))
       if r['origin'] in COUNTRY and r['kind'].startswith(('hybrid', 'composite'))]
def released(r):
    """Whether the catalog of the release covers this identifier."""
    for o in rows:
        if o['protocol'] != r['protocol']: continue
        v, w = r['value'], o['value']
        if v == w or w.endswith('.*') and v.startswith(w[:-1]): return True
        if v.startswith('0x') and '-' in w and w.startswith('0x') and int(w.split('-')[0], 16) <= int(v, 16) <= int(w.split('-')[1], 16): return True
    return False
assert all(released(r) for r in NAT), [r['value'] for r in NAT if not released(r)]
PARTNER = [('SM2', r'sm2', 'Transition quickly', 'China’s national curve. The U.S. wording covers it without naming it'),
           ('P-256', r'\bp256_', 'Transition quickly', ''), ('X25519', r'\bx25519_', 'Transition quickly', ''), ('X448', r'\bx448_', 'Transition quickly', ''),
           ('P-384', r'\bp384_|nistp384', 'Deprecated after 2028', ''), ('P-521', r'\bp521_|nistp521', 'Deprecated after 2028', '')]
pairs, placed, quick = [], 0, 0
for name, pattern, priority, note in PARTNER:
    g = [r for r in NAT if re.search(pattern, r['name'], re.I)]; placed += len(g)
    by = '; '.join(f'''{COUNTRY[c]}: {", ".join(f"<span class='nb'>{x}</span>" for x in sorted({r["family"] for r in g if r["origin"] == c}))}''' for c in COUNTRY if any(r['origin'] == c for r in g))
    pairs.append(f'      <tr><td><span class="nb">{name}</span>{f"<small>{note}</small>" if note else ""}</td><td>{priority}</td><td>{by}</td><td class="num">{len(g)}</td></tr>')
    if priority == 'Transition quickly': quick += len(g)
assert placed == len(NAT), (placed, len(NAT))
pair_table = f'''<!-- sovereign pairs: made by tools/make-sovereign.py from {tag} -->
<p>The sovereign entries include {len(NAT)} identifiers that join a post-quantum algorithm with a classical one. In {quick} of them, the classical half is a method to transition quickly.</p>
<div class="compare-wrap">
  <table class="compare-tbl stack sov-pairs">
    <thead><tr><th>Classical half</th><th>U.S. priority</th><th>Joined with</th><th>Identifiers</th></tr></thead>
    <tbody>
{chr(10).join(pairs)}
    </tbody>
  </table>
</div>
<!-- end sovereign pairs -->'''
status = collections.Counter(r['status'] for r in rows)
assert set(status) == {'experimental', 'draft'}, status
out = f'''<!-- sovereign tables: made by tools/make-sovereign.py from {tag} -->
<div class="compare-wrap">
  <table class="compare-tbl sov">
    <thead><tr><th>Country</th><th>Algorithm</th><th>Where PQSee looks</th><th>Identifiers</th></tr></thead>
    <tbody>
{chr(10).join(summary)}
    </tbody>
  </table>
</div>
<p>In the table, each algorithm links to its first entry in the catalog file. Each location links to the source code that parses that field.</p>
<p>None of the {len(rows)} is a finished standard: {status['experimental']} are experimental and {status['draft']} come from internet drafts. Test software often uses unassigned numbers, and another program could use the same number for a different algorithm. Check the key sizes before relying on a match.</p>
<details class="data lookup" id="sovereign-lookup"><summary>Look up all {len(rows)} sovereign identifiers</summary>
  <div class="lookup-bar"><label for="sovFind">Search by country, algorithm, code or name</label><input id="sovFind" type="search" autocomplete="off" placeholder="SMAUG-T, 0x11EE, Japan"><span id="sovCount" role="status">{len(rows)} of {len(rows)}</span></div>
  <div class="lookup-rows" tabindex="0" role="region" aria-label="Sovereign identifiers"><table class="compare-tbl small" id="sovTable">
    <thead><tr><th>Country</th><th>Algorithm</th><th>Where</th><th>Identifier</th><th>Name</th><th>Type</th></tr></thead>
    <tbody>
{chr(10).join(lookup)}
    </tbody>
  </table></div>
  <p class="sub">Version {tag[1:]}. Each identifier links to its source. An entry that ends in <code>*</code>, or shows a range, covers several codes.</p>
</details>
<!-- end sovereign tables -->'''
page = Path(__file__).resolve().parent.parent / 'index.html'
s = page.read_text()
s, k = re.subn(r'<!-- sovereign pairs:.*?<!-- end sovereign pairs -->', lambda m: pair_table, s, flags=re.S)
assert k == 1
s, n = re.subn(r'<!-- sovereign tables:.*?<!-- end sovereign tables -->', lambda m: out, s, flags=re.S)
assert n == 1, 'markers not found'
page.write_text(s); print(len(rows), 'identifiers,', len(order), 'algorithm rows')
