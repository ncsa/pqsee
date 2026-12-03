#!/usr/bin/env python3
"""Analyze rotated Zeek JSON logs and publish aggregate CSVs."""
import argparse
import errno
import gzip
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

if __package__:
    from .algorithms import LABELS
    from .report import publish
else:  # Support running analyze.py directly from a checkout.
    from algorithms import LABELS
    from report import publish

HERE = Path(__file__).resolve().parent
TLS_LABEL_ARGS = [" ".join(LABELS[k]) for k in ("version", "cipher", "curve")]
FIELDS = {"ssh": ("kex_alg", "host_key_alg"), "x509": ("certificate.key_alg", "certificate.sig_alg")}
ARCHIVE = re.compile(r"(ssl|ssh|x509)\.(\d{2}):00:00-(\d{2}):00:00\.log\.gz")
MISSING = "(missing)"
FAILED = "Algorithm negotiation failed"

# Historical campus full-line screens. These counts are retained for comparison
# with the original shell workflow. Adoption is calculated from the JSON fields.
TLS_SCREEN = (r"mldsa44|mldsa65|mldsa87|falcon512|falcon1024|0x0807|0x0808|0x0809|0x080a|0x080b|"
              r"2\.16\.840\.1\.101\.3\.4\.3\.1[7-9]|1\.3\.9999\.3\.[14]|"
              r"X25519MLKEM768|X25519Kyber768Draft00|unknown-65074|unknown-12109")
SSH_SCREEN = (r"mldsa-44-ecdsa-p256-sha256|mldsa-65-ecdsa-p256-sha256|mldsa-87-ecdsa-p384-sha384|"
              r"ssh-mldsa44|ssh-mldsa65|ssh-mldsa87|ssh-falcon512|ssh-falcon1024|"
              r"ssh-sphincs-shake256-128f-robust|ssh-sphincs-sha256-128f-robust|"
              r"sntrup761x25519-sha512|mlkem768x25519-sha256")


def public_label(record, key):
    value = record.get(key)
    if value is None or value in ("", "-"):
        return MISSING
    if not isinstance(value, str):
        raise ValueError("Invalid algorithm field")
    if value == FAILED or value in LABELS[key]:
        return value
    return "(unlisted)"


@dataclass
class Archive:
    path: Path
    day: str
    protocol: str
    size: int
    mtime: int

    def check(self):
        stat = self.path.stat()
        if (stat.st_size, stat.st_mtime_ns) != (self.size, self.mtime):
            raise ValueError("Input changed during the scan")


@dataclass
class Counts:
    hours: int = 0
    screen: int = 0
    algorithms: Counter = field(default_factory=Counter)
    responders: set = field(default_factory=set)
    pq_host_with_hybrid: int = 0
    pq_host_with_address: int = 0

    def merge(self, other):
        self.hours += other.hours
        self.screen += other.screen
        self.algorithms.update(other.algorithms)
        self.responders.update(other.responders)
        self.pq_host_with_hybrid += other.pq_host_with_hybrid
        self.pq_host_with_address += other.pq_host_with_address


def discover(root, start, end):
    archives = []
    for path in sorted(root.glob("????-??-??/*.log.gz")):
        match = ARCHIVE.fullmatch(path.name)
        if not match:
            continue
        protocol, hour, finish = match.groups()
        stamp = datetime.fromisoformat(path.parent.name).replace(hour=int(hour))
        if int(finish) != (stamp.hour+1) % 24:
            raise ValueError("Expected an hourly archive interval")
        if (start and stamp < start) or (end and stamp >= end):
            continue
        stat = path.stat()
        archives.append(Archive(path, stamp.date().isoformat(), protocol, stat.st_size, stat.st_mtime_ns))
    if not archives:
        raise ValueError("No matching hourly JSON log archives")
    return archives


def compressed_command(path, command, valid=(0,)):
    # Capture totals only. Neither tool's diagnostics nor input paths are exported.
    with subprocess.Popen(["gzip", "-cd", "--", path], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as unzip:
        try:
            result = subprocess.run(command, stdin=unzip.stdout, capture_output=True,
                                    env={**os.environ, "LC_ALL": "C"})
        finally:
            unzip.stdout.close()
        if unzip.wait() or result.returncode not in valid:
            raise ValueError("Invalid compressed input or counting command failed")
    return result.stdout


def scan(job):
    archive, tls_binary, salt = job
    proto = archive.protocol
    try:
        archive.check()
        n = Counts(hours=1)
        pattern = SSH_SCREEN if proto == "ssh" else TLS_SCREEN
        n.screen = int(compressed_command(archive.path, ["grep", "-aEc", pattern], valid=(0, 1)))
        if proto == "ssl":
            data = compressed_command(archive.path, [tls_binary, *TLS_LABEL_ARGS])
            for line in data.decode("ascii").splitlines():
                version, cipher, group, no, yes = line.split("\t")
                if int(no):
                    n.algorithms[version, cipher, group, "false"] += int(no)
                if int(yes):
                    n.algorithms[version, cipher, group, "true"] += int(yes)
        else:
            with gzip.open(archive.path, "rb") as stream:
                for line in stream:
                    row = json.loads(line)
                    a, b = (public_label(row, k) for k in FIELDS[proto])
                    n.algorithms[a, b] += 1
                    if proto == "ssh" and LABELS["host_key_alg"].get(b):
                        n.pq_host_with_hybrid += int(LABELS["kex_alg"].get(a, False))
                        if row.get("id.resp_h") not in (None, "", "-"):
                            address = ipaddress.ip_address(row["id.resp_h"]).packed
                            n.responders.add(hashlib.blake2b(address, key=salt, digest_size=16).digest())
                            n.pq_host_with_address += 1
        archive.check()
        return archive.day, proto, n
    except Exception:
        raise ValueError(f"Could not analyze {archive.day} {proto} archive") from None


def boundary(value):
    for fmt in ("%Y-%m-%dT%H", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            pass
    raise argparse.ArgumentTypeError("Use YYYY-MM-DD or YYYY-MM-DDTHH in archive time")


def parse_args(description=__doc__, input_help="Directory containing YYYY-MM-DD protocol archives"):
    parser = argparse.ArgumentParser(
        description=description,
        epilog="Requires gzip and grep. TLS analysis also requires a C++17 compiler, "
               "pkg-config and json-c development headers. Dates use the archive clock.",
    )
    parser.add_argument("input", type=Path, help=input_help)
    parser.add_argument("output", nargs="?", type=Path,
                        help="New CSV directory (default: pqsee-results, numbered if it exists)")
    parser.add_argument("--start", type=boundary, help="First archive hour, inclusive")
    parser.add_argument("--end", type=boundary, help="Last boundary, exclusive")
    parser.add_argument("--jobs", type=int, default=1, help="Concurrent archive workers")
    args = parser.parse_args()
    if args.jobs < 1 or (args.start and args.end and args.start >= args.end):
        parser.error("Specify a positive worker count and an increasing interval")
    if args.output is not None and args.output.exists():
        parser.error("Output already exists. Choose a new directory.")
    return args


def publish_directory(tables, output):
    if output is not None:
        tables.rename(output)
        return output

    number = 1
    while True:
        candidate = Path("pqsee-results" if number == 1 else f"pqsee-results-{number}")
        number += 1
        if candidate.exists() or candidate.is_symlink():
            continue
        try:
            tables.rename(candidate)
        except OSError as exc:
            # Two runs can finish between the existence check and the rename.
            if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
                continue
            raise
        return candidate


def main(args=None):
    if args is None:
        args = parse_args()
    parent = args.output.parent.resolve() if args.output is not None else Path.cwd()
    archives = discover(args.input, args.start, args.end)
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        scratch = Path(tmp)
        binary = scratch / "tls_counts"
        if any(a.protocol == "ssl" for a in archives):
            flags = subprocess.check_output(["pkg-config", "--cflags", "--libs", "json-c"], text=True).split()
            subprocess.run(["c++", "-O3", "-std=c++17", HERE/"tls_counts.cc", "-o", binary, *flags], check=True)
        salt = os.urandom(32)
        daily = defaultdict(Counts)
        totals = defaultdict(Counts)
        with ProcessPoolExecutor(max_workers=args.jobs) as pool:
            for day, proto, n in pool.map(scan, ((a, binary, salt) for a in archives)):
                daily[day, proto].merge(n)
                totals[proto].merge(n)
        product = scratch / "tables"
        product.mkdir()
        publish(product, daily, totals, LABELS)
        output = publish_directory(product, args.output)
    print(f"Published aggregate CSVs in {output}. Hourly archives analyzed: {len(archives)}.")


def cli(args=None):
    try:
        main(args)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        # Unexpected input and OS errors may contain absolute paths or record values.
        sys.exit(str(exc) if isinstance(exc, ValueError) and str(exc).startswith("Could not analyze ")
                 else "Analysis failed. Check the archive layout, time range, build dependencies and output permissions.")


if __name__ == "__main__":
    cli()
