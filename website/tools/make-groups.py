#!/usr/bin/env python3
"""Write tls-groups.php, the names of TLS groups that connection.php looks up, from the PQSee catalog.

Usage, from the repository root: python3 website/tools/make-groups.py
"""
import csv, re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
rows = [r for r in csv.DictReader(l for l in (ROOT.parent / 'src/pqsee-rs/data/pqc-identifiers.csv').read_text().splitlines() if l and l[0] != '#') if r['protocol'] == 'tls-group']
# The classical groups of the IANA registry, with the names of OpenSSL.
CLASSICAL = """x25519 x448 P-256 P-384 P-521 prime192v1 prime256v1 secp160k1 secp160r1 secp160r2 secp192k1 secp192r1 secp224k1 secp224r1 secp256k1 secp256r1
secp384r1 secp521r1 sect163k1 sect163r1 sect163r2 sect193r1 sect193r2 sect233k1 sect233r1 sect239k1 sect283k1 sect283r1 sect409k1 sect409r1 sect571k1 sect571r1
brainpoolP256r1 brainpoolP384r1 brainpoolP512r1 brainpoolP256r1tls13 brainpoolP384r1tls13 brainpoolP512r1tls13 ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192
SM2 curveSM2""".split()
plain = lambda name: re.sub('[^a-z0-9]', '', name.lower())


def names(r):
    # Without the origin in brackets. A name of several words describes a range.
    texts = re.sub(r'\(.*?\)', '', r['name']).split(' / ') + r['aliases'].split(';')
    return {plain(text) for text in texts if text.strip() and ' ' not in text.strip()}


found = {'pqc': set(), 'classical': set(map(plain, CLASSICAL))}
for r in rows:
    found['classical' if r['kind'] == 'classical' else 'pqc'] |= names(r)
assert not found['pqc'] & found['classical'], found['pqc'] & found['classical']
lines = [f'    "{kind}" => [{", ".join(f"{chr(34)}{name}{chr(34)} => 1" for name in sorted(group))}],' for kind, group in found.items()]
(ROOT / 'tls-groups.php').write_text('<?php\n// Made by tools/make-groups.py from the PQSee catalog. Names in lower case, only letters and digits.\nreturn [\n' + '\n'.join(lines) + '\n];\n')
print({kind: len(group) for kind, group in found.items()})
