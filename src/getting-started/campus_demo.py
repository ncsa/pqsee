"""Run from the repository root with `uv run src/getting-started/campus_demo.py`."""
import csv
import gzip
import json
import subprocess
import tempfile
from pathlib import Path


def write_log(day, protocol, records):
    with gzip.open(day / f"{protocol}.00:00:00-01:00:00.log.gz", "wt") as stream:
        for record in records:
            stream.write(json.dumps(record) + "\n")


def main():
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        archive = root / "archive"
        day = archive / "2000-01-01"
        day.mkdir(parents=True)
        results = root / "results"

        suite = {"version": "TLSv13", "cipher": "TLS_AES_128_GCM_SHA256"}
        write_log(day, "ssl", [
            {**suite, "curve": "X25519MLKEM768", "established": True},
            {**suite, "curve": "X25519MLKEM768", "established": False},
            {**suite, "curve": "x25519", "established": True},
        ])
        write_log(day, "ssh", [
            {"kex_alg": "mlkem768x25519-sha256", "host_key_alg": "ssh-ed25519"},
        ])
        write_log(day, "x509", [
            {"certificate.key_alg": "rsaEncryption", "certificate.sig_alg": "sha256WithRSAEncryption"},
        ])

        subprocess.run(["pqsee-campus", str(archive), str(results)], check=True)
        with (results / "tls-handshake-outcomes.csv").open(newline="") as stream:
            cipher = next(row for row in csv.DictReader(stream)
                          if row["dimension"] == "cipher" and row["value"] == suite["cipher"])
        print(f"{cipher['value']}: selected in {cipher['records']} sessions, "
              f"established in {cipher['established_true']}")
        with (results / "daily-adoption.csv").open(newline="") as stream:
            totals = {(row["protocol"], row["measure"]): row for row in csv.DictReader(stream)
                      if row["archive_date"] == "TOTAL"}
        for label, protocol, measure in [
            ("TLS hybrid groups among selected groups", "TLS", "hybrid_key_exchange"),
            ("TLS hybrid groups among established sessions with a group", "TLS", "hybrid_key_exchange_established_only"),
            ("SSH hybrid key exchanges", "SSH", "hybrid_key_exchange"),
            ("X.509 post-quantum certificate signatures", "X.509", "certificate_signature"),
        ]:
            row = totals[protocol, measure]
            print(f"{label}: {row['pqc_records']}/{row['records_with_algorithm']}")


if __name__ == "__main__":
    main()
