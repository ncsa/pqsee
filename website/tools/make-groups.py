#!/usr/bin/env python3
"""Write tls-groups.php and certificate-signatures.php, the names and numbers that connection.php looks up, from the PQSee catalog.

Usage, from the repository root: python3 website/tools/make-groups.py
"""
import csv, re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
catalog = list(csv.DictReader(l for l in (ROOT.parent / 'src/pqsee-rs/data/pqc-identifiers.csv').read_text().splitlines() if l and l[0] != '#'))
# The classical groups of the IANA registry, with the names of OpenSSL.
CLASSICAL = """x25519 x448 P-256 P-384 P-521 prime192v1 prime256v1 secp160k1 secp160r1 secp160r2 secp192k1 secp192r1 secp224k1 secp224r1 secp256k1 secp256r1
secp384r1 secp521r1 sect163k1 sect163r1 sect163r2 sect193r1 sect193r2 sect233k1 sect233r1 sect239k1 sect283k1 sect283r1 sect409k1 sect409r1 sect571k1 sect571r1
brainpoolP256r1 brainpoolP384r1 brainpoolP512r1 brainpoolP256r1tls13 brainpoolP384r1tls13 brainpoolP512r1tls13 ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192
SM2 curveSM2""".split()
# The classical signatures of certificates: the names of OpenSSL, and their OIDs.
SIGNATURES = """md2WithRSAEncryption=1.2.840.113549.1.1.2 md5WithRSAEncryption=1.2.840.113549.1.1.4 sha1WithRSAEncryption=1.2.840.113549.1.1.5
sha1WithRSA=1.3.14.3.2.29 rsassaPss=1.2.840.113549.1.1.10 sha256WithRSAEncryption=1.2.840.113549.1.1.11 sha384WithRSAEncryption=1.2.840.113549.1.1.12
sha512WithRSAEncryption=1.2.840.113549.1.1.13 sha224WithRSAEncryption=1.2.840.113549.1.1.14 ecdsa-with-SHA1=1.2.840.10045.4.1 ecdsa-with-SHA224=1.2.840.10045.4.3.1
ecdsa-with-SHA256=1.2.840.10045.4.3.2 ecdsa-with-SHA384=1.2.840.10045.4.3.3 ecdsa-with-SHA512=1.2.840.10045.4.3.4 ED25519=1.3.101.112 ED448=1.3.101.113
dsaWithSHA1=1.2.840.10040.4.3 dsa_with_SHA224=2.16.840.1.101.3.4.3.1 dsa_with_SHA256=2.16.840.1.101.3.4.3.2 SM2-with-SM3=1.2.156.10197.1.501""".split()
plain = lambda name: re.sub('[^a-z0-9]', '', name.lower())


def names(r):
    # Without the origin in brackets. A name of several words describes a range.
    texts = re.sub(r'\(.*?\)', '', r['name']).split(' / ') + r['aliases'].split(';')
    return {plain(text) for text in texts if text.strip() and ' ' not in text.strip()}


def write(file, protocol, classical, note, keys):
    found = {'pqc': set(), 'classical': set(classical)}
    for r in catalog:
        if r['protocol'] == protocol:
            found['classical' if r['kind'] == 'classical' else 'pqc'] |= keys(r)
    assert not found['pqc'] & found['classical'], found['pqc'] & found['classical']
    lines = [f'    "{kind}" => [{", ".join(f"{chr(34)}{name}{chr(34)} => 1" for name in sorted(group))}],' for kind, group in found.items()]
    (ROOT / file).write_text(f'<?php\n// Made by tools/make-groups.py from the PQSee catalog. {note}\nreturn [\n' + '\n'.join(lines) + '\n];\n')
    print(file, {kind: len(group) for kind, group in found.items()})


write('tls-groups.php', 'tls-group', map(plain, CLASSICAL), 'Names in lower case, only letters and digits.', names)
write('certificate-signatures.php', 'x509-oid', [part if i else plain(part) for pair in SIGNATURES for i, part in enumerate(pair.split('='))],
      'Names in lower case, only letters and digits, and OIDs. An OID that ends in .* stands for all below it.', lambda r: names(r) | {r['value']})
