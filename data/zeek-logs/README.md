# Zeek logs of synthetic PQC traffic

These are the `ssl.log`, `ssh.log` and `x509.log` files that Zeek 9.0.2 writes for two synthetic captures of the [PQC capture dataset](../pqc-pcaps/README.md): [`profiles/01-tls-standards.pcap`](../pqc-pcaps/profiles/01-tls-standards.pcap) and [`profiles/03-ssh.pcap`](../pqc-pcaps/profiles/03-ssh.pcap). Use them to see what a Zeek sensor records for post-quantum TLS, certificates and SSH, and to try PQSee without installing Zeek.

| Folder | `ssl.log` records | `ssh.log` records | `x509.log` records |
| --- | --- | --- | --- |
| [`zeek-9.0.2/`](zeek-9.0.2) | 11 | 6 | 5 |

The logs are JSON, one record per line, as written by `zeek -C -r <capture> LogAscii::use_json=T`. The traffic is synthetic: every address is `127.0.0.1`, server names end in `.example.org`, and keys and signatures are random bytes.

## Run PQSee on them

From the repository root:

```sh
pqsee analyze data/zeek-logs/zeek-9.0.2 zeek-9-results --summary
```

PQSee accepts a folder of plain Zeek logs like these, as well as rotated hourly archives and packet captures. [PQSee in detail](../../src/getting-started/DETAILS.md#6-logs-from-zeek) shows the output.

## What Zeek logs

`ssl.log`:

| `version` | `curve` | Records |
| --- | --- | --- |
| `TLSv12` | `x25519` | 4 |
| `TLSv13` | `MLKEM768` | 1 |
| `TLSv13` | `SecP256r1MLKEM768` | 1 |
| `TLSv13` | `SecP384r1MLKEM1024` | 1 |
| `TLSv13` | `X25519MLKEM768` | 3 |
| `TLSv13` | `x25519` | 1 |

`ssh.log`:

| `kex_alg` | `host_key_alg` | Records |
| --- | --- | --- |
| `curve25519-sha256` | `ssh-ed25519` | 1 |
| `frodokem976x25519-sha512` | `ssh-ed25519` | 1 |
| `mlkem1024nistp384-sha384` | `ssh-mldsa44-ed25519` | 1 |
| `mlkem768x25519-sha256` | `ssh-mldsa-65` | 1 |
| `scloudp192aesnistp384-sha384` | `ssh-ed25519` | 1 |
| `sntrup761x25519-sha512` | `ssh-ed25519` | 1 |

`x509.log`:

| `certificate.key_alg` | `certificate.sig_alg` | Records |
| --- | --- | --- |
| `1.3.6.1.5.5.7.6.37` | (empty) | 1 |
| `ML-DSA-65` | `ML-DSA-87` | 1 |
| `ML-DSA-87` | `ML-DSA-87` | 1 |
| `SLH-DSA-SHA2-128s` | `SLH-DSA-SHA2-128s` | 1 |
| `rsaEncryption` | `sha256WithRSAEncryption` | 1 |

Zeek logs the type and length of post-quantum certificate keys that its OpenSSL knows:

| `certificate.key_alg` | `certificate.key_type` | `certificate.key_length` |
| --- | --- | --- |
| `1.3.6.1.5.5.7.6.37` | not logged | not logged |
| `ML-DSA-65` | `ML-DSA-65` | 15616 |
| `ML-DSA-87` | `ML-DSA-87` | 20736 |
| `SLH-DSA-SHA2-128s` | `SLH-DSA-SHA2-128s` | 256 |
| `rsaEncryption` | `rsa` | 2048 |

Zeek does not log the signature algorithm of a certificate whose signature OID its OpenSSL does not know (the empty `certificate.sig_alg` above), the client's signature scheme offers, or the signature a TLS 1.2 server makes. Zeek writes more logs for these captures (`conn.log`, `quic.log`, `smtp.log`, `weird.log`); they are not included.
