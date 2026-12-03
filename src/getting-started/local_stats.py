"""Local connection statistics and client-prefix counts for the getting-started reports."""
import gzip
import ipaddress
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from campus_analysis.algorithms import LABELS
from campus_analysis.report import UNAVAILABLE


def records(archives, protocols):
    for archive in archives:
        if archive.protocol in protocols:
            with gzip.open(archive.path, "rb") as stream:
                for line in stream:
                    yield archive.protocol, json.loads(line)


@dataclass
class Adoption:
    known: int = 0
    pq: int = 0

    def observe(self, row, name):
        value = row.get(name)
        if value in (None, "", "-") or value in UNAVAILABLE:
            return False
        self.known += 1
        matched = LABELS[name].get(value, False)
        self.pq += int(matched)
        return matched


@dataclass
class ProtocolStats:
    records: int = 0
    kex: Adoption = field(default_factory=Adoption)
    established_kex: Adoption = field(default_factory=Adoption)
    host_key: Adoption = field(default_factory=Adoption)
    ciphers: Counter = field(default_factory=Counter)
    established_ciphers: Counter = field(default_factory=Counter)
    networks: dict = field(default_factory=lambda: defaultdict(Counter))


def connection_stats(archives):
    fingerprints = set()
    for _, row in records(archives, {"x509"}):
        if row.get("fingerprint") and any(LABELS[k].get(row.get(k))
                                          for k in ("certificate.sig_alg", "certificate.key_alg")):
            fingerprints.add(row["fingerprint"])
    stats = {"ssl": ProtocolStats(), "ssh": ProtocolStats()}
    for proto, row in records(archives, stats):
        counts = stats[proto]
        counts.records += 1
        established = proto == "ssl" and row.get("established") is True
        if proto == "ssh":
            pq_kex = counts.kex.observe(row, "kex_alg")
            pq_key = counts.host_key.observe(row, "host_key_alg")
            matched = pq_kex or pq_key
            cipher = row.get("cipher_alg")
            cipher_labels = LABELS["cipher_alg"]
        else:
            matched = counts.kex.observe(row, "curve") or any(
                fp in fingerprints for fp in (row.get("cert_chain_fps") or [])
            )
            if established:
                counts.established_kex.observe(row, "curve")
            cipher = row.get("cipher")
            cipher_labels = LABELS["cipher"]
        if cipher and cipher != "-" and cipher not in UNAVAILABLE:
            label = cipher if cipher in cipher_labels else "(unlisted)"
            counts.ciphers[label] += 1
            if established:
                counts.established_ciphers[label] += 1
        try:
            address = ipaddress.ip_address(row.get("id.orig_h"))
        except ValueError:
            continue
        prefix = ipaddress.ip_network((address, 16 if address.version == 4 else 48), strict=False)
        group = counts.networks[prefix]
        group["records"] += 1
        group["pqc"] += int(matched)
        group["established_pqc"] += int(established and matched)
    return stats


def network_order(prefix):
    return prefix.version, int(prefix.network_address)
