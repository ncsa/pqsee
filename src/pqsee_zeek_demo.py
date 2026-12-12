#!/usr/bin/env python3
"""PQSee demonstration: count post-quantum cryptography (PQC) in Zeek TLS and SSH logs.

This single file is for demonstration only. It reads the JSON logs that Zeek writes
(ssl.log, x509.log and ssh.log) and prints how many TLS connections, certificates
and SSH sessions use a PQC algorithm.

The main PQSee program is `pqsee`, written in Rust (src/pqsee-rs). Use it for a live
network interface, packet captures, live statistics and large log archives.

    uv run src/pqsee_zeek_demo.py data/sample              # print the adoption summary
    uv run src/pqsee_zeek_demo.py data/sample results      # also write the CSV tables
    python3 src/pqsee_zeek_demo.py data/sample             # the same without uv

The input is a directory of Zeek logs (ssl.log, x509.log, ssh.log, plain or .gz), a
directory of hourly archives (YYYY-MM-DD/ssl.HH:00:00-HH:00:00.log.gz), or log files.
Zeek must write JSON (LogAscii::use_json=T). Python 3.8 or newer, standard library only.

The output holds algorithm names, dates and counts. It never holds an address or a name.
"""
# The next lines tell `uv run` that this file needs Python 3.8 or newer and no package.
# /// script
# requires-python = ">=3.8"
# dependencies = []
# ///
import argparse
import csv
import gzip
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

# ----------------------------------------------------------------------------------------
# 1. The catalog: the names that Zeek logs, and which of them are PQC.
#    `pqsee` holds the same lists in src/pqsee-rs/src/catalog.rs.
# ----------------------------------------------------------------------------------------

MISSING = "(missing)"
UNLISTED = "(unlisted)"
FAILED = "Algorithm negotiation failed"
UNAVAILABLE = {MISSING, FAILED}

# The NIST CSOR assigns signature OIDs 17-19 to ML-DSA, 20-31 to SLH-DSA, 32-34 to
# HashML-DSA and 35-46 to HashSLH-DSA. Zeek logs OpenSSL's long name for an OID it
# knows (OpenSSL 3.5+), otherwise the dotted OID. Short names are listed as well.
PQ_CERTIFICATES = """
ML-DSA-44 ML-DSA-65 ML-DSA-87 falcon1024 falcon512 mldsa44 mldsa65 mldsa87
id-ml-dsa-44 id-ml-dsa-65 id-ml-dsa-87
SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f SLH-DSA-SHA2-192s SLH-DSA-SHA2-192f
SLH-DSA-SHA2-256s SLH-DSA-SHA2-256f SLH-DSA-SHAKE-128s SLH-DSA-SHAKE-128f
SLH-DSA-SHAKE-192s SLH-DSA-SHAKE-192f SLH-DSA-SHAKE-256s SLH-DSA-SHAKE-256f
id-slh-dsa-sha2-128s id-slh-dsa-sha2-128f id-slh-dsa-sha2-192s id-slh-dsa-sha2-192f
id-slh-dsa-sha2-256s id-slh-dsa-sha2-256f id-slh-dsa-shake-128s id-slh-dsa-shake-128f
id-slh-dsa-shake-192s id-slh-dsa-shake-192f id-slh-dsa-shake-256s id-slh-dsa-shake-256f
HASH-ML-DSA-44-WITH-SHA512 HASH-ML-DSA-65-WITH-SHA512 HASH-ML-DSA-87-WITH-SHA512
id-hash-ml-dsa-44-with-sha512 id-hash-ml-dsa-65-with-sha512 id-hash-ml-dsa-87-with-sha512
SLH-DSA-SHA2-128s-WITH-SHA256 SLH-DSA-SHA2-128f-WITH-SHA256 SLH-DSA-SHA2-192s-WITH-SHA512
SLH-DSA-SHA2-192f-WITH-SHA512 SLH-DSA-SHA2-256s-WITH-SHA512 SLH-DSA-SHA2-256f-WITH-SHA512
SLH-DSA-SHAKE-128s-WITH-SHAKE128 SLH-DSA-SHAKE-128f-WITH-SHAKE128
SLH-DSA-SHAKE-192s-WITH-SHAKE256 SLH-DSA-SHAKE-192f-WITH-SHAKE256
SLH-DSA-SHAKE-256s-WITH-SHAKE256 SLH-DSA-SHAKE-256f-WITH-SHAKE256
""".split() + [f"2.16.840.1.101.3.4.3.{n}" for n in range(17, 47)]

# ML-KEM (FIPS 203) subject public keys, CSOR OIDs 2.16.840.1.101.3.4.4.1-3.
PQ_CERTIFICATE_KEYS = """
ML-KEM-512 ML-KEM-768 ML-KEM-1024 id-alg-ml-kem-512 id-alg-ml-kem-768 id-alg-ml-kem-1024
2.16.840.1.101.3.4.4.1 2.16.840.1.101.3.4.4.2 2.16.840.1.101.3.4.4.3
""".split()

CERTIFICATE_KEYS = ["id-ecPublicKey", "rsaEncryption"]

CERTIFICATE_SIGNATURES = """
ecdsa-with-SHA1 ecdsa-with-SHA256 ecdsa-with-SHA384 md5WithRSAEncryption sha1WithRSA
sha1WithRSAEncryption sha256WithRSAEncryption sha384WithRSAEncryption
sha512WithRSAEncryption shaWithRSAEncryption
""".split()

TLS_VERSIONS = "DTLSv10 DTLSv12 DTLSv13 SSLv2 SSLv3 TLSv10 TLSv11 TLSv12 TLSv13".split()

TLS_SUITES = """
SSLv20_CK_RC2_128_CBC_WITH_MD5 TLS_AES_128_CCM_8_SHA256 TLS_AES_128_CCM_SHA256
TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256
TLS_DHE_PSK_WITH_AES_128_GCM_SHA256 TLS_DHE_PSK_WITH_AES_256_GCM_SHA384
TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA TLS_DHE_RSA_WITH_AES_128_CBC_SHA
TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 TLS_DHE_RSA_WITH_AES_128_CCM
TLS_DHE_RSA_WITH_AES_128_CCM_8 TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
TLS_DHE_RSA_WITH_AES_256_CBC_SHA TLS_DHE_RSA_WITH_AES_256_CBC_SHA256
TLS_DHE_RSA_WITH_AES_256_CCM TLS_DHE_RSA_WITH_AES_256_CCM_8
TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256
TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384 TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA
TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA
TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256 TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
TLS_DHE_RSA_WITH_SEED_CBC_SHA TLS_DH_ANON_WITH_AES_256_CBC_SHA
TLS_DH_ANON_WITH_AES_256_GCM_SHA384 TLS_DH_ANON_WITH_RC4_128_MD5
TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
TLS_ECDHE_ECDSA_WITH_AES_128_CCM TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256 TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384
TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256 TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384
TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA
TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384 TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384
TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384
TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_RSA_WITH_NULL_SHA
TLS_ECDHE_RSA_WITH_RC4_128_SHA TLS_ECDH_ANON_WITH_AES_128_CBC_SHA
TLS_ECDH_ANON_WITH_AES_256_CBC_SHA TLS_ECDH_ANON_WITH_NULL_SHA TLS_NULL_WITH_NULL_NULL
TLS_PSK_WITH_AES_128_CBC_SHA TLS_PSK_WITH_AES_128_CBC_SHA256 TLS_PSK_WITH_AES_128_CCM_8
TLS_PSK_WITH_AES_128_GCM_SHA256 TLS_PSK_WITH_AES_256_CBC_SHA TLS_RSA_WITH_3DES_EDE_CBC_SHA
TLS_RSA_WITH_AES_128_CBC_SHA TLS_RSA_WITH_AES_128_CBC_SHA256 TLS_RSA_WITH_AES_128_CCM
TLS_RSA_WITH_AES_128_CCM_8 TLS_RSA_WITH_AES_128_GCM_SHA256 TLS_RSA_WITH_AES_256_CBC_SHA
TLS_RSA_WITH_AES_256_CBC_SHA256 TLS_RSA_WITH_AES_256_CCM TLS_RSA_WITH_AES_256_CCM_8
TLS_RSA_WITH_AES_256_GCM_SHA384 TLS_RSA_WITH_ARIA_128_GCM_SHA256
TLS_RSA_WITH_ARIA_256_GCM_SHA384 TLS_RSA_WITH_CAMELLIA_128_CBC_SHA
TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256 TLS_RSA_WITH_CAMELLIA_256_CBC_SHA
TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256 TLS_RSA_WITH_IDEA_CBC_SHA TLS_RSA_WITH_RC4_128_MD5
TLS_RSA_WITH_RC4_128_SHA TLS_RSA_WITH_SEED_CBC_SHA
""".split()

# Numeric group aliases follow the IANA TLS Supported Groups registry.
TLS_GROUPS = """
curveSM2 ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192 secp256r1 secp384r1 secp521r1
x25519 x448
""".split()

# Zeek 9 names the pure ML-KEM code points 512-514 MLKEM512/768/1024; older Zeek logs
# unknown-512..514. 65072-65074 are Cloudflare's pre-standard Kyber code points
# (X25519Kyber512Draft00, X25519Kyber768Draft00Old, P256Kyber768Draft00). 16696 is
# CECPQ2, Google's 2019 HRSS+X25519 experiment.
PQ_TLS_GROUPS = """
MLKEM1024X448 MLKEM512X25519 SecP256r1Kyber768Draft00 SecP256r1MLKEM512 SecP256r1MLKEM768
SecP384r1MLKEM1024 X25519Kyber768Draft00 X25519MLKEM768 curveSM2MLKEM768 unknown-25497
unknown-25498 unknown-4585 unknown-4586 unknown-4587 unknown-4588 unknown-4589
unknown-4590 unknown-4591
MLKEM512 MLKEM768 MLKEM1024 unknown-512 unknown-513 unknown-514
unknown-65072 unknown-65073 unknown-65074 CECPQ2 unknown-16696
""".split()

SSH_EXCHANGES = """
curve25519-sha256 curve25519-sha256@libssh.org curve448-sha512
diffie-hellman-group-exchange-sha1 diffie-hellman-group-exchange-sha256
diffie-hellman-group1-sha1 diffie-hellman-group14-sha1 diffie-hellman-group14-sha256
diffie-hellman-group16-sha512 ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521
""".split()

# draft-ietf-sshm-mlkem-hybrid-kex, OpenSSH 8.0-8.4's experimental sntrup4591761, and the
# pre-standard Kyber round 3 hybrids of draft-kampanakis-curdle-ssh-pq-ke (OQS-OpenSSH).
PQ_SSH_EXCHANGES = """
mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com
mlkem768nistp256-sha256 mlkem1024nistp384-sha384 sntrup4591761x25519-sha512@tinyssh.org
x25519-kyber-512r3-sha256-d00@amazon.com ecdh-nistp256-kyber-512r3-sha256-d00@openquantumsafe.org
ecdh-nistp384-kyber-768r3-sha384-d00@openquantumsafe.org
ecdh-nistp521-kyber-1024r3-sha512-d00@openquantumsafe.org
""".split()

SSH_HOST_KEYS = """
ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 rsa-sha2-256 rsa-sha2-512
ssh-ed25519 ssh-ed25519-cert-v01@openssh.com ssh-rsa
""".split()

PQ_SSH_HOST_KEYS = """
mldsa-44-ecdsa-p256-sha256 mldsa-65-ecdsa-p256-sha256 mldsa-87-ecdsa-p384-sha384
ssh-falcon1024 ssh-falcon512 ssh-mldsa44 ssh-mldsa44-ed25519
ssh-mldsa44-ed25519-cert-v01@openssh.com ssh-mldsa44-ed25519@openssh.com ssh-mldsa65
ssh-mldsa87 ssh-mldsa87-p384 ssh-sphincs-sha256-128f-robust
ssh-sphincs-shake256-128f-robust
ssh-mldsa-44 ssh-mldsa-65 ssh-mldsa-87 ssh-sphincssha2128fsimple ssh-sphincssha2256fsimple
""".split()


def classify(classical, pqc=()):
    """Map every accepted name to True when it is PQC."""
    labels = dict.fromkeys(classical, False)
    labels.update(dict.fromkeys(pqc, True))
    return labels


# One entry for each Zeek field that the analysis reads.
LABELS = {
    "version": classify(TLS_VERSIONS),                                    # ssl.log
    "cipher": classify(TLS_SUITES),                                       # ssl.log
    "curve": classify(TLS_GROUPS, PQ_TLS_GROUPS),                         # ssl.log
    "kex_alg": classify(SSH_EXCHANGES, PQ_SSH_EXCHANGES),                 # ssh.log
    "host_key_alg": classify(SSH_HOST_KEYS, PQ_SSH_HOST_KEYS),            # ssh.log
    "certificate.key_alg": classify(CERTIFICATE_KEYS, PQ_CERTIFICATES + PQ_CERTIFICATE_KEYS),  # x509.log
    "certificate.sig_alg": classify(CERTIFICATE_SIGNATURES, PQ_CERTIFICATES),                  # x509.log
}

# Whole-line patterns of the first PQSee shell scripts, counted in the column
# pqsee_full_log_matches. The adoption numbers come from the JSON fields above.
TLS_SCREEN = re.compile(
    r"mldsa44|mldsa65|mldsa87|falcon512|falcon1024|0x0807|0x0808|0x0809|0x080a|0x080b|"
    r"2\.16\.840\.1\.101\.3\.4\.3\.1[7-9]|1\.3\.9999\.3\.[14]|"
    r"X25519MLKEM768|X25519Kyber768Draft00|unknown-65074|unknown-12109|"
    r"MLKEM512|MLKEM768|MLKEM1024|SecP256r1Kyber768Draft00|CECPQ2|unknown-16696|"
    r'"unknown-(51[2-4]|458[5-9]|459[01]|2549[78]|6507[23])"|0x0904|0x0905|0x0906|'
    r"2\.16\.840\.1\.101\.3\.4\.3\.(2[0-9]|3[0-9]|4[0-6])|2\.16\.840\.1\.101\.3\.4\.4\.[1-3]|"
    r"ML-DSA-(44|65|87)|SLH-DSA-|ML-KEM-(512|768|1024)|"
    r"id-ml-dsa-|id-slh-dsa-|id-hash-ml-dsa-|id-hash-slh-dsa-|id-alg-ml-kem-")
SSH_SCREEN = re.compile(
    r"mldsa-44-ecdsa-p256-sha256|mldsa-65-ecdsa-p256-sha256|mldsa-87-ecdsa-p384-sha384|"
    r"ssh-mldsa44|ssh-mldsa65|ssh-mldsa87|ssh-falcon512|ssh-falcon1024|"
    r"ssh-sphincs-shake256-128f-robust|ssh-sphincs-sha256-128f-robust|"
    r"sntrup761x25519-sha512|mlkem768x25519-sha256|"
    r"mlkem768nistp256-sha256|mlkem1024nistp384-sha384|sntrup4591761x25519-sha512|"
    r"kyber-(512|768|1024)r3|ssh-mldsa-(44|65|87)|ssh-sphincssha2")


def label(row, field):
    """The catalog name of a field, or a placeholder. A name outside the catalog is never printed."""
    value = row.get(field)
    if value is None or value in ("", "-"):
        return MISSING
    if not isinstance(value, str):
        raise ValueError("A Zeek algorithm field is not text.")
    if value in LABELS[field]:
        return value
    tls = field in ("version", "cipher", "curve")
    if value == FAILED and not tls:
        return FAILED
    # Zeek writes a TLS code point that it cannot name as unknown-<number>.
    if tls and re.fullmatch(r"unknown-[0-9]{1,5}", value) and int(value[8:]) <= 65535:
        return f"unknown-{int(value[8:])}"
    return UNLISTED


# ----------------------------------------------------------------------------------------
# 2. Reading: find the logs and count one record after another.
# ----------------------------------------------------------------------------------------

PLAIN = re.compile(r"(ssl|ssh|x509)\.log(\.gz)?")
HOURLY = re.compile(r"(ssl|ssh|x509)\.(\d{2})[:_]00[:_]00-(\d{2})[:_]00[:_]00\.log\.gz")
NOT_JSON = "Zeek logs must be JSON, one record per line (LogAscii::use_json=T)."


def find_logs(source):
    """List (protocol, path, day, hour). Day and hour are None for a log that Zeek has not rotated."""
    if source.is_file():
        match = PLAIN.fullmatch(source.name) or re.match(r"(ssl|ssh|x509)\.", source.name)
        if not match:
            raise ValueError("Name a Zeek ssl, ssh or x509 log, or a directory that holds them.")
        return [(match.group(1), source, None, None)]
    if not source.is_dir():
        raise ValueError("Give a directory of Zeek logs, a directory of hourly archives, or Zeek log files.")
    plain = [(PLAIN.fullmatch(path.name).group(1), path, None, None)
             for path in sorted(source.iterdir()) if path.is_file() and PLAIN.fullmatch(path.name)]
    if plain:
        return plain
    hourly = []
    for path in sorted(source.glob("????-??-??/*.log.gz")):
        match = HOURLY.fullmatch(path.name)
        if match:
            try:
                datetime.strptime(path.parent.name, "%Y-%m-%d")
            except ValueError:
                raise ValueError("A directory of hourly archives must be named YYYY-MM-DD.") from None
            hourly.append((match.group(1), path, path.parent.name, int(match.group(2))))
    return hourly


class Counts:
    """The counts of one protocol, for one day or for the whole input."""

    def __init__(self):
        self.hours = set()            # (day, hour) pairs that hold records
        self.screen = 0               # lines that match the whole-line pattern
        self.algorithms = Counter()   # TLS: (version, cipher, group, established); SSH and X.509: field pairs
        self.responders = set()       # servers with a PQC host key; only their number is reported
        self.pq_host_with_hybrid = 0
        self.pq_host_with_address = 0


def scan(logs):
    """Count every record. Returns {(day, protocol): Counts} and {protocol: Counts}."""
    daily, totals = defaultdict(Counts), defaultdict(Counts)
    for protocol, path, archive_day, archive_hour in logs:
        screen = SSH_SCREEN if protocol == "ssh" else TLS_SCREEN
        if archive_day:
            for n in (daily[archive_day, protocol], totals[protocol]):
                n.hours.add((archive_day, archive_hour))
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                    day, hour = archive_day, archive_hour
                    if day is None:
                        stamp = datetime.fromtimestamp(row["ts"], timezone.utc)
                        day, hour = stamp.date().isoformat(), stamp.hour
                except (ValueError, KeyError, TypeError, AttributeError, OverflowError, OSError):
                    raise ValueError(NOT_JSON) from None

                if protocol == "ssl":
                    established = "true" if row.get("established") is True else "false"
                    key = (label(row, "version"), label(row, "cipher"), label(row, "curve"), established)
                elif protocol == "ssh":
                    key = (label(row, "kex_alg"), label(row, "host_key_alg"))
                else:
                    key = (label(row, "certificate.key_alg"), label(row, "certificate.sig_alg"))

                responder = None
                if protocol == "ssh" and LABELS["host_key_alg"].get(key[1]) \
                        and row.get("id.resp_h") not in (None, "", "-"):
                    try:
                        responder = ipaddress.ip_address(row["id.resp_h"])
                    except ValueError:
                        raise ValueError("An SSH record has an invalid server address.") from None

                for n in (daily[day, protocol], totals[protocol]):
                    n.hours.add((day, hour))
                    n.screen += bool(screen.search(line))
                    n.algorithms[key] += 1
                    if protocol == "ssh" and LABELS["host_key_alg"].get(key[1]):
                        n.pq_host_with_hybrid += bool(LABELS["kex_alg"].get(key[0]))
                        if responder is not None:
                            n.responders.add(responder)
                            n.pq_host_with_address += 1
    return daily, totals


# ----------------------------------------------------------------------------------------
# 3. Output: the adoption summary on the screen, and the CSV tables on request.
# ----------------------------------------------------------------------------------------

def adoption(hist, index, labels):
    """(records, records that name an algorithm, PQC records) of one field."""
    records = sum(hist.values())
    known = sum(count for key, count in hist.items() if key[index] not in UNAVAILABLE)
    pqc = sum(count for key, count in hist.items() if labels.get(key[index]))
    return records, known, pqc


def established_only(hist):
    return {key: count for key, count in hist.items() if key[3] == "true"}


def summary(daily, totals):
    days = sorted({day for day, _ in daily})
    if not days:
        return "No TLS, SSH or X.509 records were found, so there is no PQC adoption to report.\n"
    span = days[0] if len(days) == 1 else f"{days[0]} to {days[-1]}"
    measures = (
        # title, protocol, position in the key, Zeek field, unit, completed handshakes only
        ("TLS key exchange", "ssl", 2, "curve", "connections", False),
        ("  completed handshakes only", "ssl", 2, "curve", "connections", True),
        ("SSH key exchange", "ssh", 0, "kex_alg", "sessions", False),
        ("SSH server host key", "ssh", 1, "host_key_alg", "sessions", False),
        ("X.509 certificate key", "x509", 0, "certificate.key_alg", "certificates", False),
        ("X.509 certificate signature", "x509", 1, "certificate.sig_alg", "certificates", False),
    )
    text = f"PQC adoption, {span} (UTC):\n"
    for title, protocol, index, field, unit, completed in measures:
        if protocol not in totals:
            continue
        hist = totals[protocol].algorithms
        _, known, pqc = adoption(established_only(hist) if completed else hist, index, LABELS[field])
        share = f"{100 * pqc / known:5.1f}%" if known else "    -"
        names = []
        if not completed:
            seen = Counter()
            for key, count in hist.items():
                if LABELS[field].get(key[index]):
                    seen[key[index]] += count
            ranked = sorted(seen.items(), key=lambda item: (-item[1], item[0]))
            names = [f"{name} {count}" for name, count in ranked[:3]]
            if len(ranked) > 3:
                names.append(f"+{len(ranked) - 3} more")
        counts = f"{pqc} of {known} {unit}"
        text += f"  {title:<29} {counts:<26} {share}  {', '.join(names)}".rstrip() + "\n"
    return text + "Counts include only records that name an algorithm; certificates count once per day.\n"


def write_table(path, header, rows):
    with path.open("w", newline="") as stream:
        table = csv.writer(stream)
        table.writerow(header)
        table.writerows(rows)


def write_tables(directory, daily, totals):
    """Write the six CSV tables of `pqsee analyze`."""
    def daily_row(day, n, protocol, measure, hist, index, field, screen=""):
        records, known, pqc = adoption(hist, index, LABELS[field])
        percent = f"{100 * pqc / known:.6f}" if known else ""
        return day, len(n.hours), protocol, measure, records, known, pqc, percent, screen

    daily_rows, host_rows = [], []
    scopes = sorted(daily.items()) + [(("TOTAL", protocol), n) for protocol, n in sorted(totals.items())]
    for (day, protocol), n in scopes:
        hist = n.algorithms
        if protocol == "ssl":
            daily_rows.append(daily_row(day, n, "TLS", "hybrid_key_exchange", hist, 2, "curve", n.screen))
            daily_rows.append(daily_row(day, n, "TLS", "hybrid_key_exchange_established_only",
                                        established_only(hist), 2, "curve"))
        elif protocol == "ssh":
            daily_rows.append(daily_row(day, n, "SSH", "hybrid_key_exchange", hist, 0, "kex_alg", n.screen))
            host = daily_row(day, n, "SSH", "host_key", hist, 1, "host_key_alg")
            daily_rows.append(host)
            host_rows.append((day, host[6], n.pq_host_with_hybrid, n.pq_host_with_address, len(n.responders)))
        else:
            daily_rows.append(daily_row(day, n, "X.509", "certificate_public_key", hist, 0, "certificate.key_alg"))
            daily_rows.append(daily_row(day, n, "X.509", "certificate_signature", hist, 1,
                                        "certificate.sig_alg", n.screen))
    write_table(directory / "daily-adoption.csv",
                ("archive_date", "hours", "protocol", "measure", "log_records_in_scope",
                 "records_with_algorithm", "pqc_records", "pqc_pct_of_records_with_algorithm",
                 "pqsee_full_log_matches"), daily_rows)
    write_table(directory / "ssh-host-key-summary.csv",
                ("archive_date", "pqc_host_key_records", "with_hybrid_kex", "with_responder_address",
                 "distinct_responder_addresses"), host_rows)

    # How often each name appears, by field.
    fields = {"ssl": [(2, "curve"), (3, "established")], "ssh": [(0, "kex_alg"), (1, "host_key_alg")],
              "x509": [(0, "certificate.key_alg"), (1, "certificate.sig_alg")]}
    algorithm_rows = []
    for protocol, columns in fields.items():
        if protocol not in totals:
            continue
        for index, field in columns:
            counts = Counter()
            for key, count in totals[protocol].algorithms.items():
                counts[key[index]] += count
            algorithm_rows.extend((protocol, field, value, count) for value, count in
                                  sorted(counts.items(), key=lambda item: (-item[1], item[0])))
    write_table(directory / "algorithm-totals.csv", ("protocol_log", "field", "value", "records"), algorithm_rows)

    # The PQC names only, one column for each field.
    pq_fields = ("kex_alg", "host_key_alg", "curve", "certificate.key_alg", "certificate.sig_alg")
    pq_counts = defaultdict(Counter)
    for _, field, value, count in algorithm_rows:
        if field in pq_fields and LABELS[field].get(value):
            pq_counts[value][field] += count
    write_table(directory / "pqc-algorithms.csv", ("algorithm", *pq_fields),
                ((value, *(counts[field] for field in pq_fields)) for value, counts in sorted(pq_counts.items())))

    # TLS: version, cipher suite and group together, and how many handshakes completed.
    outcome_header = ("dimension", "value", "records", "established_false", "established_true",
                      "with_recorded_group", "hybrid_group", "established_with_recorded_group",
                      "established_with_hybrid_group")
    pairs, outcomes = defaultdict(Counter), defaultdict(Counter)
    if "ssl" in totals:
        for (version, cipher, group, status), count in totals["ssl"].algorithms.items():
            pairs[version, cipher, group][status] += count
            keys = [("cipher", cipher), ("curve", group), ("population", "all_tls_records")]
            if cipher not in UNAVAILABLE:
                keys.append(("population", "recorded_cipher"))
            if group not in UNAVAILABLE:
                keys.append(("population", "recorded_group"))
            for key in keys:
                row = outcomes[key]
                row["records"] += count
                row["established_" + status] += count
                if group not in UNAVAILABLE:
                    row["with_recorded_group"] += count
                    if status == "true":
                        row["established_with_recorded_group"] += count
                if LABELS["curve"].get(group):
                    row["hybrid_group"] += count
                    if status == "true":
                        row["established_with_hybrid_group"] += count
    write_table(directory / "tls-cipher-group-pairs.csv",
                ("zeek_version", "cipher_suite", "key_exchange_group", "records",
                 "established_false", "established_true"),
                ((*key, c["false"] + c["true"], c["false"], c["true"]) for key, c in sorted(pairs.items())))
    order = sorted(outcomes, key=lambda key: (key[0], -outcomes[key]["records"], key[1]))
    write_table(directory / "tls-handshake-outcomes.csv", outcome_header,
                ((*key, *(outcomes[key][name] for name in outcome_header[2:])) for key in order))


def main():
    parser = argparse.ArgumentParser(
        description="Demonstration: count post-quantum cryptography in Zeek TLS and SSH logs.",
        epilog="This file is a demonstration. The main program is pqsee (Rust), in src/pqsee-rs.")
    parser.add_argument("input", type=Path,
                        help="directory of Zeek JSON logs (ssl.log, x509.log, ssh.log), "
                             "directory of hourly archives, or one log file")
    parser.add_argument("output", nargs="?", type=Path, help="new directory for the CSV tables (optional)")
    args = parser.parse_args()
    if args.output is not None and args.output.exists():
        parser.error("The output directory exists. Choose a new one.")
    try:
        logs = find_logs(args.input)
        if not logs:
            raise ValueError("No ssl, ssh or x509 log was found.")
        daily, totals = scan(logs)
        if args.output is not None:
            args.output.mkdir(parents=True)
            write_tables(args.output, daily, totals)
    except (ValueError, OSError) as error:
        # An OS error can name a path, so only our own messages are printed.
        sys.exit(str(error) if isinstance(error, ValueError) else "Could not read the logs or write the tables.")
    sys.stdout.write(summary(daily, totals))
    if args.output is not None:
        print(f"CSV tables: {args.output}")


if __name__ == "__main__":
    main()
