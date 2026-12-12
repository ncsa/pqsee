# PQSee Overview: Find out how much of your network traffic uses post-quantum cryptography (PQC)

[![Release v0.2.3](https://img.shields.io/badge/release-v0.2.3-blue)](https://github.com/ncsa/pqsee/releases/tag/v0.2.3)
[![PQSee version on crates.io](https://img.shields.io/crates/v/pqsee.svg?logo=rust&logoColor=white)](https://crates.io/crates/pqsee)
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
PQSee checks the Zeek log fields below against its [catalog of 307 PQC identifiers across 36 algorithm families](CATALOG.md).

| Measurement | Zeek log | Fields | Examples |
| --- | --- | --- | --- |
| TLS key exchange | `ssl.log` | `curve` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519Kyber768Draft00` |
| TLS certificate | `x509.log` | `certificate.key_alg`, `certificate.sig_alg` | `2.16.840.1.101.3.4.3.17` (ML-DSA-44), `ML-DSA-65`, `falcon512` |
| SSH key exchange | `ssh.log` | `kex_alg` | `mlkem768x25519-sha256`, `sntrup761x25519-sha512` |
| SSH server host key | `ssh.log` | `host_key_alg` | `ssh-mldsa44`, `mldsa-44-ecdsa-p256-sha256` (hybrid), `ssh-falcon512`, `ssh-sphincs-sha256-128f-robust` |

## Getting started

The [Getting Started guide](src/getting-started/README.md) walks you through:

<details>
<summary><strong>1. Installing PQSee and the tools it needs</strong></summary>

Start in an empty, writable folder. Run the command for your platform to download the [PQSee 0.2.3 binary](https://github.com/ncsa/pqsee/releases/tag/v0.2.3), verify its [SHA-256 checksum](https://github.com/ncsa/pqsee/releases/download/v0.2.3/SHA256SUMS), and print the version. Use the same folder for the remaining steps. No Rust, Python, or Zeek installation is required.

**Windows CMD or PowerShell (x64)**

```cmd
cmd.exe /d /c "curl.exe -fsSL https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Windows-x86_64.exe -o pqsee.exe && certutil -hashfile pqsee.exe SHA256 | findstr /ix 6fd6d9caa8dd9bbd7e70c8a7b08c47ebab96ee606dd7d9e57a08178d22b67c12 && .\pqsee.exe --version"
```

**WSL 2, macOS and Linux**

```sh
base=https://github.com/ncsa/pqsee/releases/download/v0.2.3 && file=pqsee-0.2.3-$(uname -s)-$(uname -m) && curl -fsSL "$base/$file" -o pqsee && sum=$(sha256sum pqsee 2>/dev/null || shasum -a 256 pqsee) && curl -fsSL "$base/SHA256SUMS" | grep -Fx "${sum%% *}  $file" && chmod +x ./pqsee && ./pqsee --version
```

Continue when you see `pqsee 0.2.3`. The sample in step 2 uses `tar` on Windows and `unzip` on the other platforms.

</details>

<details>
<summary><strong>2. Running it on a synthetic sample and reading the results</strong></summary>

Download and extract the [synthetic Zeek logs](data/sample), then run PQSee.

**Windows CMD or PowerShell**

```cmd
cmd.exe /d /c "curl.exe -fsSL https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-sample.zip -o sample.zip && tar.exe -xf sample.zip && .\pqsee.exe analyze sample --summary"
```

**WSL 2, macOS and Linux**

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-sample.zip -o sample.zip && unzip -qo sample.zip && ./pqsee analyze sample --summary
```

The sample shows PQC key exchange in **2 of 3 TLS connections (66.7%)** and **2 of 4 SSH sessions (50%)**. These percentages count records that name a key exchange. The [sample packet captures](data/pqc-pcaps/README.md) cover additional algorithms and protocols. You can also [run PQSee on your own Zeek logs](src/getting-started/DETAILS.md#8-your-own-captures-and-logs).

</details>

<details>
<summary><strong>3. Running it on a live packet capture</strong></summary>

**Windows CMD or PowerShell (as Administrator)**

```cmd
.\pqsee.exe analyze -i auto --live --extended --system-info --duration 30
```

**WSL 2, macOS and Linux**

```sh
sudo ./pqsee analyze -i auto --live --extended --system-info --duration 30
```

</details>

<details>
<summary><strong>4. Creating an adoption report and comparing it with published rates</strong></summary>

Run this example on the sample from step 2, or replace `sample` with your own log folder or capture file. Choose a new output folder for each report.

**Windows CMD or PowerShell**

```cmd
cmd.exe /d /c ".\pqsee.exe analyze sample adoption-report --summary && type adoption-report\daily-adoption.csv"
```

**WSL 2, macOS and Linux**

```sh
./pqsee analyze sample adoption-report --summary && cat adoption-report/daily-adoption.csv
```

Compare your traffic with the [published rates](src/getting-started/DETAILS.md#9-published-baselines-for-comparison) using the same protocol, time period, and denominator. For the NCSA OpenSSH comparison, use the SSH `hybrid_key_exchange` row in [daily-adoption.csv](src/getting-started/DETAILS.md#daily-adoptioncsv) and calculate `100 × pqc_records / log_records_in_scope`. The sample gives 50% (2 of 4). Use your own traffic to measure adoption at your site.

</details>

![PQSee capturing local test traffic with PQC and classical SSH, DNSSEC, TLS and QUIC](src/getting-started/demo/live-en0.svg)

*30-second loopback demo with local TLS and QUIC connections and replayed SSH and DNSSEC samples.*

### Live capture in one command

To run the live capture example above, run the command below to download verified [PQSee binaries](https://github.com/ncsa/pqsee/releases/download/v0.2.3/SHA256SUMS) built from its [source code](http://localhost/src/getting-started/README.md) on GitHub.

**Windows CMD or PowerShell (needs to open a new terminal as an Administrator)**

```cmd
cmd.exe /d /c "curl.exe -fsSL https://github.com/astral-sh/uv/releases/latest/download/uv-x86_64-pc-windows-msvc.zip -o uv.zip && tar.exe -xf uv.zip uv.exe && curl.exe -fsSL https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Windows-x86_64.exe -o pqsee.exe && certutil -hashfile pqsee.exe SHA256 | findstr /ix 6fd6d9caa8dd9bbd7e70c8a7b08c47ebab96ee606dd7d9e57a08178d22b67c12 && .\uv.exe run --no-project -- .\pqsee.exe analyze -i auto --live --extended --system-info --duration 30"
```

**macOS, Linux, and WSL 2 (x86-64 or ARM64)**

```sh
curl -fsSL https://astral.sh/uv/install.sh | UV_UNMANAGED_INSTALL="$PWD" sh && base=https://github.com/ncsa/pqsee/releases/download/v0.2.3 && file=pqsee-0.2.3-$(uname -s)-$(uname -m) && curl -fsSL "$base/$file" -o pqsee && sum=$(sha256sum pqsee 2>/dev/null || shasum -a 256 pqsee) && curl -fsSL "$base/SHA256SUMS" | grep -Fx "${sum%% *}  $file" && chmod +x ./pqsee && ./uv run --no-project -- sudo ./pqsee analyze -i auto --live --extended --system-info --duration 30
```

Open an HTTPS site during the capture (Note: In WSL 2, generate traffic, e.g., SSH, inside the Linux distribution because WSL can only see its local interface).

## Publications, Citations, and Acknowledgements

**Known Limitations**

- **TLS 1.3 hides certificates.** TLS 1.3 encrypts the server's certificate, so a passive monitor such as `pqsee` or Zeek cannot log it. Certificate counts mostly reflect TLS 1.2 and earlier traffic.
- **Some names are experimental.** `ssh-falcon*`, `ssh-sphincs-*-robust`, and the Falcon certificate OIDs `1.3.9999.3.1` and `1.3.9999.3.4` come from experimental implementations that no standard defines, so a match usually indicates a test system. `pqsee` matches the `1.3.9999` OIDs with `--extended` only.

Please cite the following paper when using PQSee’s statistics on PQC adoption.

Sowa, Jakub, Bach Hoang, Advaith Yeluru, Steven Qie, Anita Nikolich, Ravishankar
Iyer, and Phuong Cao. "*Post-quantum cryptography (pqc) network instrument:
Measuring pqc adoption rates and identifying migration pathways.*" In 2024 IEEE
International Conference on Quantum Computing and Engineering (QCE), vol. 1, pp. 1835-1846. IEEE, 2024. DOI [10.1109/QCE60285.2024.00213](https://ieeexplore.ieee.org/abstract/document/10821264)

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

![PQSee Pipeline](pipeline_v2.png)

This material is based upon work supported by the National Science Foundation
under Grant No. 2402940. Principal Investigator: Phuong Cao, Co-PI: Anita Nikolich, Santiago Nuñez-Corrales, Ravishankar Iyer.

Any opinions, findings, and conclusions or recommendations expressed in this
material are those of the author(s) and do not necessarily reflect the views of
the National Science Foundation.

![NSF Logo](https://nsf-gov-resources.nsf.gov/unified-nav/logo-desktop.png "NSF Logo")
