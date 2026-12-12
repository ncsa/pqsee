# PQSee Overview: Find out how much of your network traffic uses post-quantum cryptography (PQC)

[![Release v0.2.3](https://img.shields.io/badge/release-v0.2.3-blue)](https://github.com/ncsa/pqsee/releases/tag/v0.2.3)
[![PQSee on crates.io](https://img.shields.io/crates/v/pqsee.svg)](https://crates.io/crates/pqsee)
[![Release builds](https://github.com/ncsa/pqsee/actions/workflows/release.yml/badge.svg)](https://github.com/ncsa/pqsee/actions/workflows/release.yml)

PQSee measures the amount of post-quantum cryptography (PQC) in TLS and SSH on your network. It reads Zeek logs, a raw packet capture, or a live network interface and tells you which PQC algorithms appear and how often. Organizations can use it to build a cryptographic inventory, set a baseline before a migration, and see how and where quantum-safe algorithms are deployed today. PQSee comes from NSF-funded research at the National Center for Supercomputing Applications (NCSA) at the University of Illinois Urbana Champaign, and on the FABRIC testbed.

**New to PQSee? Start with the [Getting Started guide](src/getting-started/README.md).** It takes you from installation to your first adoption report.

## PQC Terms
These are the algorithm names you will see in the logs and in PQSee's output:

- **ML-KEM**, for key exchange. NIST standard FIPS 203. Appears in hybrids such as `X25519MLKEM768` (TLS) and `mlkem768x25519-sha256` (SSH). Early deployments used a pre-standard version, `X25519Kyber768Draft00`.
- **sntrup761**, for key exchange. Not a NIST standard. OpenSSH used it by default before switching to ML-KEM. Appears as `sntrup761x25519-sha512`.
- **ML-DSA (formerly Dilithium)**, for signatures. NIST standard FIPS 204.
- **SLH-DSA (formerly SPHINCS+)**, for signatures. NIST standard FIPS 205. 
- **Falcon**, for signatures. NIST's name for it is FN-DSA.

## What PQSee Looks For
PQSee checks these fields in Zeek logs against lists of known PQC algorithm names:

| Measurement | Zeek log | Fields | Examples |
| --- | --- | --- | --- |
| TLS key exchange | `ssl.log` | `curve` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519Kyber768Draft00` |
| TLS certificate | `x509.log` | `certificate.key_alg`, `certificate.sig_alg` | `2.16.840.1.101.3.4.3.17` (ML-DSA-44), `ML-DSA-65`, `falcon512` |
| SSH key exchange | `ssh.log` | `kex_alg` | `mlkem768x25519-sha256`, `sntrup761x25519-sha512` |
| SSH server host key | `ssh.log` | `host_key_alg` | `ssh-mldsa44`, `mldsa-44-ecdsa-p256-sha256` (hybrid), `ssh-falcon512`, `ssh-sphincs-sha256-128f-robust` |

The full lists are in the [PQC catalog](CATALOG.md).

![PQSee capturing local test traffic with PQC and classical SSH, DNSSEC, TLS and QUIC](src/getting-started/demo/live-en0.gif)

*30-second loopback demo with local TLS and QUIC connections and replayed SSH and DNSSEC samples.*

## Get started

### Read raw Zeek logs with Python

From the repository root, run the [Python demo](src/pqsee_zeek_demo.py) with [uv](https://docs.astral.sh/uv/).

```sh
uv run src/pqsee_zeek_demo.py data/sample
```

Replace `data/sample` with the folder containing your Zeek JSON logs. See [Getting Started](src/getting-started/README.md#1-read-raw-zeek-logs) for installation commands and expected output.

### Live capture

Download [PQSee 0.2.3](https://github.com/ncsa/pqsee/releases/tag/v0.2.3) and follow the [live capture instructions](src/getting-started/README.md#2-live-capture) to watch live traffic with the Rust CLI. It also reads packet captures and Zeek archives.

Install the Rust CLI from [crates.io](https://crates.io/crates/pqsee) with [Cargo](https://rustup.rs).

```sh
cargo install pqsee --locked
pqsee --version
```

### Sample data

PQSee has an extensive catalog of sample data in [data/pqc-pcaps](data/pqc-pcaps/README.md). It holds packet captures (pcap) that cover 300 PQC identifiers of 36 algorithm families from NIST, IETF, and [sovereign PQC](CATALOG.md#sovereign-pqc-signatures) in TLS, QUIC, X.509 certificates, SSH, and DNSSEC.

## Publications, Citations, and Acknowledgements

![PQSee Pipeline](pipeline_v2.png)

**Known Limitations**

- **TLS 1.3 hides certificates.** TLS 1.3 encrypts the server's certificate, so a passive monitor such as `pqsee` or Zeek cannot log it. Certificate counts mostly reflect TLS 1.2 and earlier traffic.
- **Some names are experimental.** `ssh-falcon*`, `ssh-sphincs-*-robust`, and the Falcon certificate OIDs `1.3.9999.3.1` and `1.3.9999.3.4` come from experimental implementations that no standard defines, so a match usually indicates a test system. `pqsee` matches the `1.3.9999` OIDs with `--extended` only.

Please cite the following paper when using PQSee’s statistics on PQC adoption.

Sowa, Jakub, Bach Hoang, Advaith Yeluru, Steven Qie, Anita Nikolich, Ravishankar
Iyer, and Phuong Cao. "Post-quantum cryptography (pqc) network instrument:
Measuring pqc adoption rates and identifying migration pathways." In 2024 IEEE
International Conference on Quantum Computing and Engineering (QCE), vol. 1, pp.
1835-1846. IEEE, 2024. DOI
[10.1109/QCE60285.2024.00213](https://ieeexplore.ieee.org/abstract/document/10821264)

```bibtex
@inproceedings{sowa2024post,
  title={Post-quantum cryptography (pqc) network instrument: Measuring pqc adoption rates and identifying migration pathways},
  author={Sowa, Jakub and Hoang, Bach and Yeluru, Advaith and Qie, Steven and Nikolich, Anita and Iyer, Ravishankar and Cao, Phuong},
  booktitle={2024 IEEE International Conference on Quantum Computing and Engineering (QCE)},
  volume={1},
  pages={1835--1846},
  year={2024},
  organization={IEEE}
}
```

This material is based upon work supported by the National Science Foundation
under Grant No. 2402940. Principal Investigator: Phuong Cao, Co-PI: Anita Nikolich, Santiago Nuñez-Corrales, Ravishankar Iyer.

Any opinions, findings, and conclusions or recommendations expressed in this
material are those of the author(s) and do not necessarily reflect the views of
the National Science Foundation.

![NSF Logo](https://nsf-gov-resources.nsf.gov/unified-nav/logo-desktop.png "NSF Logo")
