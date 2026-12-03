"""Write a synthetic Zeek X.509 archive for the checkout quickstart."""
import gzip
import json
import os
import tempfile
from pathlib import Path


SAMPLE_DIR = Path(__file__).resolve().parent


def prepare_sample():
    if any(SAMPLE_DIR.glob("????-??-??/*.log.gz")):
        return
    day = SAMPLE_DIR / "2025-01-01"
    day.mkdir(exist_ok=True)
    archive = day / "x509.00:00:00-01:00:00.log.gz"
    ml_dsa_44 = "2.16.840.1.101.3.4.3.17"
    records = [
        {"certificate.key_alg": "rsaEncryption", "certificate.sig_alg": "sha256WithRSAEncryption"},
        {"certificate.key_alg": ml_dsa_44, "certificate.sig_alg": "ecdsa-with-SHA256"},
        {"certificate.key_alg": ml_dsa_44, "certificate.sig_alg": ml_dsa_44},
        {"certificate.sig_alg": "ecdsa-with-SHA256"},
    ]
    with tempfile.TemporaryDirectory(dir=day) as work:
        staged = Path(work) / archive.name
        with gzip.open(staged, "wt", encoding="utf-8") as stream:
            for record in records:
                stream.write(json.dumps(record) + "\n")
        try:
            os.link(staged, archive)
        except FileExistsError:
            pass  # Another invocation finished writing the same example.


if __name__ == "__main__":
    prepare_sample()
