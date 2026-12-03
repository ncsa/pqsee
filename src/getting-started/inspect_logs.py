"""Field-based SSH, certificate and network reports for the getting-started guide."""
import argparse
import csv
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

from campus_analysis.algorithms import LABELS
from campus_analysis.analyze import boundary, discover, public_label
from inputs import archive_input
from render_report import write_report
from local_stats import connection_stats, records, network_order


def ssh_report(archives, writer):
    writer.writerow(["Src", "Dest", "Key Exchange", "Encryption", "PQC (Y/N)", "Host Key"])
    for _, row in records(archives, {"ssh"}):
        kex = public_label(row, "kex_alg")
        flag = LABELS["kex_alg"].get(kex)
        writer.writerow([row.get("id.orig_h", ""), row.get("id.resp_h", ""), kex,
                         public_label(row, "cipher_alg"), {True: "Y", False: "N", None: "unknown"}[flag],
                         public_label(row, "host_key_alg")])


def certificate_report(archives, writer):
    counts = Counter()
    for _, row in records(archives, {"x509"}):
        signature = public_label(row, "certificate.sig_alg")
        if LABELS["certificate.sig_alg"].get(signature):
            counts[signature] += 1
    writer.writerow(["algorithm", "certificate_field", "records"])
    for signature, count in sorted(counts.items()):
        writer.writerow([signature, "certificate.sig_alg", count])


def network_report(archives, writer):
    stats = connection_stats(archives)
    ssh, tls = stats["ssh"].networks, stats["ssl"].networks
    writer.writerow(["client_network", "ssh_pqc", "tls_pqc", "total_pqc", "tls_pqc_established"])
    for prefix in sorted(ssh.keys() | tls.keys(), key=network_order):
        a, b = ssh.get(prefix, Counter()), tls.get(prefix, Counter())
        writer.writerow([prefix, a["pqc"], b["pqc"], a["pqc"] + b["pqc"], b["established_pqc"]])


def main():
    reports = {"ssh": ssh_report, "certificates": certificate_report, "networks": network_report}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", choices=[*reports, "report"])
    parser.add_argument("input", type=Path, nargs="?", default=os.environ.get("INPUT_ZEEK_LOGS"),
                        help="Hourly JSON archive or packet capture (default: INPUT_ZEEK_LOGS)")
    parser.add_argument("--start", type=boundary, help="First archive hour, inclusive")
    parser.add_argument("--end", type=boundary, help="Last boundary, exclusive")
    args = parser.parse_args()
    if args.input is None:
        parser.error("Supply an input or set INPUT_ZEEK_LOGS.")
    if args.start and args.end and args.start >= args.end:
        parser.error("The end must follow the start.")
    with archive_input(args.input) as root:
        archives = discover(root, args.start, args.end)
        if args.report == "report":
            write_report(archives, sys.stdout)
        else:
            reports[args.report](archives, csv.writer(sys.stdout, lineterminator="\n"))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(str(exc)) from None
