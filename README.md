<h1 align="center">
  <a id="pqsee" name="pqsee" href="#pqsee"><img src="assets/logo.png" width="56" height="56" alt="PQSee logo" align="absmiddle"></a>
  PQSee<br>
  Measure PQC adoption on your network
</h1>

<p align="center">
  <a href="https://github.com/ncsa/pqsee/releases/latest"><img src="https://badgen.net/github/release/ncsa/pqsee?icon=github&amp;label=release" alt="Latest GitHub release"></a>
  <a href="https://crates.io/crates/pqsee"><img src="https://badgen.net/crates/d/pqsee?icon=rust&amp;label=downloads" alt="crates.io downloads"></a>
  <a href="https://github.com/verus-lang/verus"><img src="https://badgen.net/badge/formal%20verification/Verus/blue" alt="Formal verification with Verus"></a>
  <a href="https://arxiv.org/abs/2604.24869"><img src="https://badgen.net/badge/publication/IEEE%20QCE%202026/00629B" alt="IEEE QCE 2026 paper (arXiv)"></a>
</p>

<p align="center">
  <a href="#live-pqc-capture">Demo</a> ·
  <a href="src/getting-started/README.md">Getting Started</a> ·
  <a href="https://postquantum.web.illinois.edu/">postquantum.web.illinois.edu</a> ·
  <a href="CATALOG.md">PQC Catalog</a> ·
  <a href="src/getting-started/DETAILS.md">Documentation</a> ·
  <a href="https://github.com/ncsa/pqsee/blob/main/src/getting-started/DETAILS.md#11-speed-memory-and-coverage-next-to-zeek-and-tshark">Performance</a>
</p>

<p align="center">
  <a href="https://postquantum.web.illinois.edu/demo/"><img src="assets/try-in-browser.svg" width="460" alt="Try PQSee in your browser: a Linux virtual machine in WebAssembly, nothing to install"></a>
</p>

**PQSee** is a free, open-source tool that identifies and measures the use of post-quantum cryptography (PQC) in network traffic. It analyzes existing Zeek logs, packet capture files (PCAPs), or live network traffic across TLS, SSH, IPsec VPNs (IKEv2), WireGuard (also Tailscale and NetBird), DNSSEC and X.509 certificates. 

With the most extensive PQC algorithms catalog, PQSee recognizes [1,299 PQC identifiers](CATALOG.md), including 167 for [sovereign PQC](CATALOG.md#sovereign-pqc-signatures), and runs on Linux, Windows, macOS, FreeBSD, and [OpenWrt and Ubiquiti routers](docs/ROUTERS.md).

It helps network operators and security teams answer four questions:
- **Discovery:** Which post-quantum and hybrid cryptographic algorithms are present on my network?
- **Adoption:** What percentage of observed TLS and SSH connections use post-quantum or hybrid key exchange?
- **Deployment:** Which algorithms are advertised by clients and which are actually negotiated?
- **Migration:** How is PQC adoption on my network changing over time?

Use PQSee to build a network-based cryptographic inventory, establish a migration baseline, and track progress toward post-quantum readiness. PQSee supports three ways to analyze network traffic.

| Input | Best suited for |
|---|---|
| **Zeek logs** | Organizations that use Zeek and want to measure historical and ongoing PQC adoption. |
| **Packet captures (PCAPs)** | Network engineers analyzing traffic or testing specific applications. |
| **Live capture** | Users who want to observe cryptographic negotiations in real time on a network interface. |

**New to PQSee? Start with the [Getting Started guide](src/getting-started/README.md).** It takes you from installation to your first report. No existing Zeek deployment is required.

**[View the December 17 PQSee Webinar and Tutorial Slides (PDF)](docs/pdf/pqsee-tutorial.pdf)**
## Getting started

PQSee works in your browser, using a lightweight Linux VM to demonstrate its parsing capabilities.

<p align="center">
  <a href="https://postquantum.web.illinois.edu/demo/"><img src="assets/try-in-browser.svg" width="460" alt="Try PQSee in your browser: a Linux virtual machine in WebAssembly, nothing to install"></a>
</p>

You can also try PQSee on sample data on your local computer. It takes one command, and you do not need administrator rights. Run it in an empty folder:

**macOS, Linux and WSL 2**

<!-- pqsee:sample -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.sh && bash install.sh sample
```

**Windows CMD or PowerShell**

<!-- pqsee:sample -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.cmd && call .\install.cmd sample"
```

**Next, follow the [Getting Started guide](src/getting-started/README.md)** to read your results and measure your own network.

<details>
<summary><strong>All commands</strong></summary>

Each command downloads [PQSee 1.1.0](https://github.com/ncsa/pqsee/releases/tag/v1.1.0), verifies its [SHA-256 checksum](https://github.com/ncsa/pqsee/releases/download/v1.1.0/SHA256SUMS), and runs it. You can also [build from source](src/getting-started/README.md#build-from-source).

**Install only**

<!-- pqsee:install -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.sh && bash install.sh
```

<!-- pqsee:install -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.cmd && call .\install.cmd"
```

**Analyze a packet capture or Zeek logs** (JSON format)

<!-- pqsee:analyze -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.sh && bash install.sh analyze /path/to/zeek-logs
```

<!-- pqsee:analyze -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.cmd && call .\install.cmd analyze C:\zeek-logs"
```

**Capture live traffic** (needs administrator rights)

<!-- pqsee:live -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.sh && bash install.sh live --duration 300
```

<!-- pqsee:live -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.cmd && call .\install.cmd live --duration 300"
```

**Create a [community report](src/getting-started/README.md#share-your-pqc-adoption-data-optional)** (needs administrator rights, looks up your approximate location through [IPinfo](https://ipinfo.io/), and sends the report to the PQSee intake service)

<!-- pqsee:community -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.sh && bash install.sh community --duration 300
```

<!-- pqsee:community -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.cmd && call .\install.cmd community --duration 300"
```

</details>

## Distributions

PQSee is widely available for clouds, servers and routers.

<details>
<summary><strong>Packages and install commands for each system</strong></summary>

These packages install `pqsee` for every user of the machine. After that, type `pqsee` in place of `./pqsee` in the guides.

| System | Package | Processors |
|---|---|---|
| macOS | [Homebrew](#user-content-macos-homebrew) | Apple silicon, Intel |
| RHEL, Rocky Linux, AlmaLinux and Fedora | [DNF](#user-content-rhel-dnf) (`.rpm`) | x86-64, ARM64 |
| Ubuntu and Debian | [DEB](#user-content-ubuntu-deb) (`.deb`) | x86-64, ARM64 |
| Windows | [winget](#user-content-windows-winget), waiting for Microsoft's approval | x86-64, ARM64 |
| Arch Linux | [PKGBUILD](#user-content-arch-linux), not in the AUR | x86-64, ARM64 |
| Alpine Linux | [APK](#user-content-alpine-linux) (`.apk`) | x86-64, ARM64 |
| NixOS and Nix | [Flake](#user-content-nix) | x86-64, ARM64, Apple silicon |
| FreeBSD 14 and later | [pkg](#user-content-freebsd) (`.pkg`) | x86-64 |
| OpenWrt and Ubiquiti routers | [Router guide](docs/ROUTERS.md) | x86-64, ARM64, ARMv7, MIPS |
| Docker, Podman and Apptainer | [Container image](docs/PLATFORMS.md#containers) | x86-64, ARM64, ARMv7, RISC-V, IBM Power, IBM Z |
| Kubernetes | Node agent, [with community report](deploy/k8s/daemonset.yaml) or [without](deploy/k8s/daemonset-local.yaml) ([guide](deploy/k8s/README.md)), or a [Helm chart](docs/PLATFORMS.md#helm-chart) | x86-64, ARM64 |
| OpenBSD, NetBSD, OPNsense, VyOS, MikroTik, clouds and more | [Platform guide](docs/PLATFORMS.md), which lists every platform | see the guide |

### macOS (Homebrew)

```sh
brew tap ncsa/pqsee https://github.com/ncsa/pqsee
brew install ncsa/pqsee/pqsee
```

`brew upgrade pqsee` installs a newer release.

### RHEL (DNF)

```sh
sudo curl -fsSLo /etc/yum.repos.d/pqsee.repo https://ncsa.github.io/pqsee/rpm/pqsee.repo
sudo dnf install pqsee
```

DNF asks once to accept the PQSee signing key, `96D2 ADEF 1B33 FC95 59C0 FC73 9CC0 0121 3363 9E15`. `sudo dnf upgrade pqsee` installs a newer release.

### Ubuntu (DEB)

```sh
sudo curl -fsSLo /etc/apt/sources.list.d/pqsee.sources https://ncsa.github.io/pqsee/pqsee.sources
sudo apt update
sudo apt install pqsee
```

The file adds the PQSee repository and its signing key. `sudo apt upgrade` installs newer releases.

### Windows (winget)

```cmd
winget install --id NCSA.PQSee --exact
```

This works once Microsoft accepts PQSee into the winget catalog. Until then, use the [Windows command](#getting-started) above.

### Arch Linux

```sh
curl -fsSLO https://raw.githubusercontent.com/ncsa/pqsee/main/packaging/aur/PKGBUILD
makepkg -si
```

PQSee is not in the Arch User Repository (AUR), so AUR helpers such as `yay` do not find it. To update, run the same commands again after a release.

### Alpine Linux

```sh
wget https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Alpine-x86_64.apk
doas apk add --allow-untrusted ./pqsee-1.1.0-Alpine-x86_64.apk
```

On ARM64, replace `x86_64` with `aarch64`. The package is not signed, hence `--allow-untrusted`.

### Nix

```sh
nix --extra-experimental-features "nix-command flakes" profile install github:ncsa/pqsee
```

This builds PQSee from source. For live capture, run `sudo $(command -v pqsee) live`.

### FreeBSD

```sh
pkg add https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-FreeBSD-x86_64.pkg
```

Run it as root. `pqsee contribute` also needs `pkg install curl`.

After installation, watch your own traffic with `sudo pqsee live`.

</details>

## What PQSee Measures

PQSee recognizes [1,299 PQC identifiers](CATALOG.md): standardized, experimental and hybrid algorithms, 369 of them [labeled old](CATALOG.md#old-pending-unsure-and-unknown-identifiers), including [sovereign PQC](CATALOG.md#sovereign-pqc-signatures) from national cryptography programs in China, South Korea and Japan.

<details>
<summary><strong>Sovereign PQC</strong></summary>

In a [sample capture](src/getting-started/DETAILS.md#3-algorithms-and-fields-that-zeek-does-not-log), PQSee identifies [SMAUG-T](https://kpqc.cryptolab.co.kr/smaug-t) for key exchange and [HAETAE](https://kpqc.cryptolab.co.kr/haetae) for signatures, both from [South Korea’s KpqC program](https://www.kpqc.or.kr/contents/03_exhibit/sub_03.html).

</details>

PQSee looks for PQC in these log fields. DNSSEC, IKEv2 and WireGuard results need the `--extended` option.

| Measurement | Log | Fields | Examples |
| --- | --- | --- | --- |
| TLS key exchange | `ssl.log` | `curve` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519Kyber768Draft00` |
| TLS certificate | `x509.log` | `certificate.key_alg`, `certificate.sig_alg` | `2.16.840.1.101.3.4.3.17` (ML-DSA-44), `ML-DSA-65`, `falcon512` |
| SSH key exchange and server host key | `ssh.log` | `kex_alg`, `host_key_alg` | **Key exchange** `mlkem768x25519-sha256`, `sntrup761x25519-sha512`<br>**Host key** `ssh-mldsa44`, `mldsa-44-ecdsa-p256-sha256` (hybrid), `ssh-falcon512`, `ssh-sphincssha256128frobust` |
| DNSSEC signatures and keys | `dnssec.log` | `rrtype`, `algorithm`, `private_algorithm` | `RRSIG` or `DNSKEY` with algorithm `18` (ML-DSA-44) or `19` (MTL-ML-DSA-44) |
| IPsec VPN key exchange (IKEv2) | `ike.log` | `key_exchange`, `additional_key_exchanges` | `35` (ML-KEM-512), `36` (ML-KEM-768), `37` (ML-KEM-1024) |
| WireGuard key exchange, also Tailscale and NetBird ([limits](docs/LIMITS.md#wireguard-tailscale-and-netbird)) | `wireguard.log` | `key_exchange`, `cipher_suite` | `X25519MLKEM768` (Tailscale 1.106 and later) |

 
- **[Live dashboard](src/getting-started/README.md#2-live-capture)** — Distinguish algorithms offered by clients from those actually negotiated.
- **[CSV reports](src/getting-started/DETAILS.md#7-output-files)** — Track daily PQC adoption counts and percentages over time.


## Understanding PQSee's Results

PQSee measures cryptographic activity visible in the traffic and logs provided. Results depend on the monitoring location, observation period and available protocol metadata.

Support for a post-quantum algorithm does not necessarily mean it was negotiated. Similarly, the use of post-quantum key exchange does not establish that certificate signatures or other components of a connection are quantum-resistant.

## PQC Terms
These are the algorithm names you will see in the logs and in PQSee's output:

- **ML-KEM**, for key exchange. NIST standard FIPS 203. Appears in hybrids such as `X25519MLKEM768` (TLS) and `mlkem768x25519-sha256` (SSH). Early deployments used a pre-standard version, `X25519Kyber768Draft00`.
- **sntrup761**, for key exchange. Not a NIST standard. OpenSSH used it by default before switching to ML-KEM. Appears as `sntrup761x25519-sha512`.
- **ML-DSA (formerly Dilithium)**, for signatures. NIST standard FIPS 204.
- **SLH-DSA (formerly SPHINCS+)**, for signatures. NIST standard FIPS 205. 
- **Falcon**, for signatures. NIST's name for it is FN-DSA.



## Live PQC capture

![PQSee capturing local test traffic with PQC and classical SSH, DNSSEC, TLS and QUIC](src/getting-started/demo/live-en0.svg)

*30-second replay of test traffic with TLS, QUIC, SSH, DNSSEC, IKEv2 and WireGuard. It includes sovereign PQC from South Korea: **SMAUG-T** (shown as SMAUG-T5), a key exchange algorithm selected in the country's [KpqC competition](https://www.kpqc.or.kr/), which PQSee marks in orange as `SOVEREIGN PQC`.*

To run it on your own traffic, follow [Live capture](src/getting-started/README.md#2-live-capture) in the Getting Started guide.

## Publications, Citations, and Acknowledgements

### Project team

- **Principal investigator:** [Phuong Cao](https://pcao3.web.engr.illinois.edu/)
- **Co-principal investigators:**
  - [Anita Nikolich](https://ischool.illinois.edu/people/anita-nikolich)
  - [Santiago Núñez-Corrales](https://www.ornl.gov/staff/santiago-nunez-corrales/), Lead Quantum HPC Scientist at Oak Ridge National Laboratory
  - [Ravishankar Iyer](https://iti.illinois.edu/people/profile/rkiyer)

### How to cite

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

Chou, Matthew, and Phuong Cao. "*Network Impact of Post-Quantum Certificate
Chain Sizes on Time to First Byte in TLS Deployments.*" In IEEE International
Conference on Quantum Computing and Engineering (QCE), 2026. arXiv [2604.24869](https://arxiv.org/abs/2604.24869)

```bibtex
@inproceedings{chou2026network,
  title={Network Impact of Post-Quantum Certificate Chain Sizes on Time to First Byte in {TLS} Deployments},
  author={Chou, Matthew and Cao, Phuong},
  booktitle={IEEE International Conference on Quantum Computing and Engineering (QCE)},
  year={2026},
  eprint={2604.24869},
  archivePrefix={arXiv}
}
```

### Funding and acknowledgements

<a href="https://www.nsf.gov/awardsearch/show-award/?AWD_ID=2430244"><img src="https://nsf-gov-resources.nsf.gov/unified-nav/logo-desktop.png" height="60" alt="NSF Logo"></a>

This material is based upon work supported by the [National Science Foundation](https://www.nsf.gov/) under [Grant No. 2430244][nsf-award].

[PQSee][project] grew out of [NSF-funded research][nsf-award] at the [National Center for Supercomputing Applications (NCSA)][ncsa] at the [University of Illinois Urbana-Champaign][uiuc] and on the [FABRIC testbed][fabric]. We thank the [NCSA Cybersecurity](https://wiki.ncsa.illinois.edu/spaces/cybersec/pages/39951647/NCSA+Cybersecurity+Staff) team for supporting PQSee.

> Any opinions, findings, and conclusions or recommendations expressed in this material are those of the author(s) and do not necessarily reflect the views of the National Science Foundation.

## FAQ

### How do I contribute?

Paste one command. It installs PQSee, measures your network for five minutes, and sends a community report to the PQSee project.

**macOS, Linux and WSL 2** (asks for your `sudo` password)

<!-- pqsee:community -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.sh && bash install.sh community --duration 300
```

**Windows CMD or PowerShell** (choose "Run as administrator" when you open it)

<!-- pqsee:community -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.cmd && call .\install.cmd community --duration 300"
```

**Other systems:** install PQSee from the [list of distributions](#distributions), such as Homebrew, DNF, DEB or FreeBSD, then run:

```sh
sudo pqsee contribute --duration 300
```

Leave out `sudo` if you are already root. Routers use other options; see the [router guide](docs/ROUTERS.md#send-a-community-report).

The report holds algorithm counts, your approximate location and network, and your computer's operating system, kernel and processor. It never holds IP addresses, host names or packets. PQSee finds the location through [IPinfo](https://ipinfo.io/), which sees your public IP address. Stopping early with `q` or Ctrl-C still sends the report. Run it only on a network you have permission to measure. See [what the report contains](community-pqc-adoption/README.md).

### Does reporting stay local or go to the cloud?

Reporting stays local. PQSee writes its results to a folder on your computer and uploads nothing.

Data leaves your computer only when you run `pqsee contribute` (short: `pqsee -c`). It sends a community report and its metadata to the PQSee intake service when the capture ends. It also looks up your approximate location through [IPinfo](https://ipinfo.io/), which sees your public IP address. A community report holds algorithm counts, approximate location, network number (ASN) and machine details. It never holds IP addresses, host names or packets. See [what the files contain](community-pqc-adoption/README.md#what-the-csv-contains).

### How is PQSee verified and tested?

PQSee reads untrusted network traffic, so we check its critical parts in two ways.

**Formal verification** proves properties for every input, within stated assumptions.

- [Verus](src/pqsee-rs/VERUS.md) checks the Rust code that ships: 149 proof obligations (functions, lemmas, loops and constants) in 19 modules. They cover the decoding of TLS, QUIC, SSH, DNS, X.509 and IKEv2 fields, IP fragment reassembly, and the limits on connections and buffered data. They also cover which records have a valid date, when a SYN opens a new connection, where DNS over TCP starts without a SYN, and when an IKEv2 negotiation gets its record.
- [ReFlex](ReFlex.md) checks a separate port of the stream logic: TCP reassembly, TLS handshake buffering and QUIC CRYPTO reassembly. It also covers sequences of packets on reused ports, DNS over TCP without a SYN, and IKEv2 negotiations. Comparison tests support that the port matches the Rust code; they do not prove it.

**Testing** covers the whole program on sample inputs.

- The test suite runs on Linux, macOS and Windows for each pull request. It also parses randomly damaged captures, to check that they do not crash or hang PQSee.
- With `--zeek 9`, the logs matched Zeek 9.0.2 on [391 test captures](src/pqsee-rs/zeek-match/ZEEK-MATCH.md), apart from a list of known differences.
- Before each release, a build run installs the main Linux packages and runs them.

Packet capture, most protocol state machines, algorithm names, reports and cryptography are tested but not proved. ReFlex.md lists [what we trust and what is not proved](ReFlex.md#trusted-without-proof).

### How was AI used to build PQSee?

The principal investigator, Phuong Cao, carefully designed PQSee, directed the [PQC catalog](CATALOG.md), checked facts against PQC implementations and specifications, defined the Zeek-compatible protocol parsers, and directed their cross-verification with formal proofs in [Verus](src/pqsee-rs/VERUS.md) and [ReFlex](ReFlex.md).

AI gave significant support in writing code, tests, proofs and documentation, in DevOps, and in building the release packages for each distribution. The principal investigator directed and reviewed this work.

## Architecture and Data Pipeline

[![PQSee architecture: traffic, packet parser, analysis, local results, and the optional community report](architecture.png)](docs/pdf/architecture.pdf)

**PQSee keeps every step on your machine; only `pqsee contribute` sends data.** (1) PQSee reads a network interface, capture files or Zeek logs. (2) The parser decodes packets, rebuilds streams and reads the handshakes. (3) The analysis matches the logged algorithms against the PQC catalog and counts them. (4) The dashboard and the CSV reports show the results. The thick arrow marks the one path off your machine: `pqsee contribute` looks up your approximate location through IPinfo, then sends the community report. [ReFlex.md](ReFlex.md) lists the parts that we verified and the parts that we did not.

[![PQSee pipeline with all 29 items completed](pipeline_v2.png)](docs/pdf/pipeline_v2.pdf)

[project]: https://pqsee.com/
[nsf-award]: https://www.nsf.gov/awardsearch/show-award/?AWD_ID=2430244
[ncsa]: https://www.ncsa.illinois.edu/
[uiuc]: https://illinois.edu/
[fabric]: https://fabric-testbed.net/
