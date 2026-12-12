# PQSee Overview: Find out how much of your network traffic uses post-quantum cryptography (PQC)

PQSee measures the amount of post-quantum cryptography (PQC) in TLS and SSH on your network. It reads Zeek logs, a raw packet capture, or a live network interface and tells you which PQC algorithms appear and how often. Organizations can use it to build a cryptographic inventory, set a baseline before a migration, and see how and where quantum-safe algorithms are deployed today. PQSee comes from NSF-funded research at the National Center for Supercomputing Applications (NCSA) at the University of Illinois, and on the FABRIC testbed.

**New to PQSee? Start with the [Getting Started guide](src/getting-started/README.md).** It takes you from installation to your first adoption report.

## PQC Terms
These are the algorithm names you will see in the logs and in PQSee's output:

- **ML-KEM**, for key exchange. NIST standard FIPS 203. Appears in hybrids such as `X25519MLKEM768` (TLS) and `mlkem768x25519-sha256` (SSH). Early deployments used a pre-standard version, `X25519Kyber768Draft00`.
- **sntrup761**, for key exchange. Not a NIST standard. OpenSSH used it by default before switching to ML-KEM. Appears as `sntrup761x25519-sha512`.
- **ML-DSA (formerly Dilithium)**, for signatures. NIST standard FIPS 204.
- **SLH-DSA (formerly SPHINCS+)**, for signatures. NIST standard FIPS 205. 
- **Falcon**, for signatures. NIST's name for it is FN-DSA.

![Recording of pqsee on a live network interface: the clients on the left, the seven network layers in the middle, the servers on the right, and a hexdump of handshake bytes below](src/getting-started/demo/live-en0.svg)

## What PQSee Looks For
PQSee checks these fields in Zeek logs against lists of known PQC algorithm names:

- **TLS key exchange:** the `curve` field in `ssl.log`. Examples: `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519Kyber768Draft00`
- **TLS certificate:** the `certificate.key_alg` and `certificate.sig_alg` fields in `x509.log`. Examples: `2.16.840.1.101.3.4.3.17` (ML-DSA-44), `ML-DSA-65`, `falcon512`
- **SSH key exchange:** the `kex_alg` field in `ssh.log`. Examples: `mlkem768x25519-sha256`, `sntrup761x25519-sha512`
- **SSH server host key:** the `host_key_alg` field in `ssh.log`. Examples: `ssh-mldsa44`, `mldsa-44-ecdsa-p256-sha256` (hybrid), `ssh-falcon512`, `ssh-sphincs-sha256-128f-robust`

The full lists are in the [PQC catalog](CATALOG.md).

## Get started

The [Getting Started guide](src/getting-started/README.md) walks you through:

1. Installing PQSee on Linux, macOS, or Windows
2. Running it on a synthetic sample and reading the results
3. Running it on your own Zeek logs, a packet capture, or a live network interface
4. Reading the adoption report and comparing it with published rates

PQSee has two programs, one for each kind of input:

- **PQC Zeek log parsing:** [`pqsee_zeek_demo.py`](pqsee_zeek_demo.py), one Python file for demonstration, reads Zeek `ssl.log`, `x509.log`, and `ssh.log` and prints the PQC statistics (`uv run pqsee_zeek_demo.py data/sample`).
- **PQC live network view:** `pqsee`, the main program, written in Rust, captures from a live network interface and shows the PQC statistics live. It also reads packet captures and Zeek logs.

## Known Limitations
- **TLS 1.3 hides certificates.** TLS 1.3 encrypts the server's certificate, so a passive monitor such as `pqsee` or Zeek cannot log it. Certificate counts mostly reflect TLS 1.2 and earlier traffic.
- **Some names are experimental.** `ssh-falcon*`, `ssh-sphincs-*-robust`, and the Falcon certificate OIDs `1.3.9999.3.1` and `1.3.9999.3.4` come from experimental implementations that no standard defines, so a match usually indicates a test system. `pqsee` matches the `1.3.9999` OIDs with `--extended` only.

## Sample data

PQSee has an extensive catalog of sample data in [data/pqc-pcaps](data/pqc-pcaps/README.md):

- 391 packet captures (7.3 MB) with PQC in TLS, QUIC, X.509 certificates, SSH, and DNSSEC
- 300 PQC identifiers (code points, OIDs, and names) of 36 algorithm families
- 11 origins, among them NIST, IETF, Open Quantum Safe, OpenSSH, and national programs
- 1,704 planted items, and `pqsee` finds all of them

## Project Background and Data Pipeline


![PQSee Pipeline](pipeline_v2.png)

## Publications

Please cite when referring to statistics of state of PQC adoption:

Sowa, Jakub, Bach Hoang, Advaith Yeluru, Steven Qie, Anita Nikolich, Ravishankar
Iyer, and Phuong Cao. "Post-quantum cryptography (pqc) network instrument:
Measuring pqc adoption rates and identifying migration pathways." In 2024 IEEE
International Conference on Quantum Computing and Engineering (QCE), vol. 1, pp.
1835-1846. IEEE, 2024. DOI
[10.1109/QCE60285.2024.00213](https://ieeexplore.ieee.org/abstract/document/10821264)

## BibTeX and citations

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

## Acknowledgements

This material is based upon work supported by the National Science Foundation
under Grant No. 2402940

Any opinions, findings, and conclusions or recommendations expressed in this
material are those of the author(s) and do not necessarily reflect the views of
the National Science Foundation.

![NSF Logo](https://nsf-gov-resources.nsf.gov/unified-nav/logo-desktop.png "NSF Logo")
