"""Generate the SSH, TLS and X.509 example archives locally."""
import gzip
import json
import os
import tempfile
from pathlib import Path


SAMPLE_DIR = Path(__file__).resolve().parents[2] / "data/sample"


def example_records():
    ml_dsa_44 = "2.16.840.1.101.3.4.3.17"
    certificates = [
        {"certificate.key_alg": "rsaEncryption", "certificate.sig_alg": "sha256WithRSAEncryption"},
        {"certificate.key_alg": ml_dsa_44, "certificate.sig_alg": "ecdsa-with-SHA256"},
        {"certificate.key_alg": ml_dsa_44, "certificate.sig_alg": ml_dsa_44},
        {"certificate.sig_alg": "ecdsa-with-SHA256"},
    ]
    ssh = []
    for client, server, kex, cipher, host_key in [
        ("192.0.2.10", "198.51.100.20", "mlkem768x25519-sha256", "aes256-ctr", "ssh-mldsa44"),
        ("192.0.2.11", "198.51.100.20", "curve25519-sha256", "aes256-ctr", "ssh-ed25519"),
        ("192.0.2.12", "203.0.113.30", "sntrup761x25519-sha512@openssh.com", "chacha20-poly1305@openssh.com", "ssh-ed25519"),
        ("192.0.2.13", "203.0.113.30", "diffie-hellman-group14-sha256", "aes128-ctr", "ssh-ed25519"),
    ]:
        ssh.append({"id.orig_h": client, "id.resp_h": server, "id.resp_p": 22,
                    "kex_alg": kex, "cipher_alg": cipher, "host_key_alg": host_key})
    suite = {"version": "TLSv13", "cipher": "TLS_AES_128_GCM_SHA256"}
    tls = [
        {**suite, "id.orig_h": "192.0.2.10", "curve": "X25519MLKEM768", "established": True},
        {**suite, "id.orig_h": "198.51.100.10", "curve": "X25519MLKEM768", "established": False},
        {**suite, "id.orig_h": "192.0.2.11", "curve": "x25519", "established": True},
    ]
    return {"x509": certificates, "ssh": ssh, "ssl": tls}


def prepare_sample():
    day = SAMPLE_DIR / "2025-01-01"
    logs = {day / f"{proto}.00:00:00-01:00:00.log.gz": records
            for proto, records in example_records().items()}
    existing = set(SAMPLE_DIR.glob("????-??-??/*.log.gz"))
    if existing == logs.keys() or existing - logs.keys():
        return
    # Extend an older generated sample without mixing examples into user logs.
    for archive in existing:
        with gzip.open(archive, "rt", encoding="utf-8") as stream:
            for expected in logs[archive]:
                line = stream.readline()
                if not line or json.loads(line) != expected:
                    return
            if stream.readline():
                return
    day.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=day) as work:
        for archive in logs.keys() - existing:
            staged = Path(work) / archive.name
            with gzip.open(staged, "wt", encoding="utf-8") as stream:
                for record in logs[archive]:
                    stream.write(json.dumps(record) + "\n")
            try:
                os.link(staged, archive)
            except FileExistsError:
                pass  # Another invocation published this archive first.


if __name__ == "__main__":
    prepare_sample()
