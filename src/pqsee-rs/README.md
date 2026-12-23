# pqsee

[![Latest GitHub release](https://img.shields.io/github/v/release/ncsa/pqsee?label=release&logo=github&cacheSeconds=300)](https://github.com/ncsa/pqsee/releases/latest)
[![PQSee version on crates.io](https://img.shields.io/crates/v/pqsee.svg?logo=rust&logoColor=white&label=crates.io&color=orange&cacheSeconds=300)](https://crates.io/crates/pqsee)
[![Release builds](https://github.com/ncsa/pqsee/actions/workflows/release.yml/badge.svg?branch=main)](https://github.com/ncsa/pqsee/actions/workflows/release.yml)
[![crates.io downloads](https://img.shields.io/crates/d/pqsee?logo=rust&logoColor=white&label=downloads&cacheSeconds=3600)](https://crates.io/crates/pqsee)
[![License: Apache-2.0](https://img.shields.io/crates/l/pqsee?cacheSeconds=86400)](https://github.com/ncsa/pqsee/blob/main/src/pqsee-rs/LICENSE)
[![Formal verification with ReFlex](https://img.shields.io/badge/formal%20verification-ReFlex-blue)](https://github.com/ncsa/pqsee/blob/main/ReFlex.md)

`pqsee` measures post-quantum cryptography (PQC) in TLS, QUIC, X.509 certificates, SSH, and DNSSEC. It parses packets itself, from a capture file or a live network interface, and it also reads Zeek logs. The [Getting Started guide](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md) covers raw Zeek logs and live capture, and [PQSee in detail](https://github.com/ncsa/pqsee/blob/main/src/getting-started/DETAILS.md) shows each command with the output that it prints.

## Install

Use [Cargo](https://rustup.rs) to install the CLI from crates.io.

```sh
cargo install --locked --version 0.3.18 pqsee
pqsee --version
pqsee --help
```

To analyze a local packet capture, run `pqsee analyze capture.pcap capture-results`.

Without Rust, use the command for your platform in an empty, writable folder. It downloads [PQSee 0.3.18](https://github.com/ncsa/pqsee/releases/tag/v0.3.18), verifies the binary against the release’s [SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.18/SHA256SUMS) and opens the live dashboard for five minutes.

<!-- pqsee:live -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v0.3.18/install.sh && bash install.sh live --duration 300
```

<!-- pqsee:live -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v0.3.18/install.cmd && call .\install.cmd live --duration 300"
```

The Windows command works in Command Prompt and PowerShell. Live capture needs `sudo` or an Administrator window.

## Interactive dashboard

Run `pqsee analyze capture.pcap --live --tui --extended` to replay a recording in an 80×24 terminal, or `pqsee analyze -i auto --live --tui --extended --system-info --duration 300` with capture privileges to watch live traffic for five minutes. The [dashboard](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md#interactive-dashboard) reads top to bottom: the PQC share over time, a table of the four TCP/IP layers with client offers, PQC in use and the top algorithm, then recent PQC events and the catalog identifiers seen. Press `t` to list the servers of the TLS, QUIC and SSH key exchanges with whether the server or the client should upgrade, and `r` to mask their names. Use the arrow keys to move through the rows, `d` to list a row's algorithms, `?` for every key and `q` to finish.

![PQSee dashboard in the NEON theme during a 30-second loopback capture](https://raw.githubusercontent.com/ncsa/pqsee/main/src/getting-started/demo/live-en0.svg)

## Optional community reports

[PQSee 0.3.18](https://github.com/ncsa/pqsee/releases/tag/v0.3.18) writes a 31-column community CSV with [counts and percentages for each recognized algorithm](https://github.com/ncsa/pqsee/tree/main/community-pqc-adoption#algorithm-details). With capture privileges, run `pqsee contribute` (short: `pqsee -c`). It watches live traffic for 300 seconds, then sends the CSV and a second metadata CSV, which describes the machine and the traffic, to the PQSee intake service. `--note` adds a short note to the metadata. PQSee uses system curl to ask IPinfo for your approximate location. IPinfo sees your public IP. The CSV also includes city, region, country, network number (ASN), OS family and version, link speed, PQSee version, duration and aggregate counts. Neither file contains IP addresses or raw packets.

`pqsee contribute` is the only command that sends anything. Every other command keeps its results local. If the upload fails, PQSee opens the [intake page](https://ncsa.github.io/pqsee/intake/) with the report filled in. See the [submission guide](https://github.com/ncsa/pqsee/tree/main/community-pqc-adoption) for details.

## Build from source

`pqsee` is a Rust program, and [rustup](https://rustup.rs) installs the Rust toolchain. The crate uses the Rust 2024 edition. We build with Rust 1.100. Cargo downloads the dependencies from crates.io. The build needs no libpcap, no OpenSSL, and no Zeek.

```sh
git clone --branch v0.3.18 https://github.com/ncsa/pqsee
cd pqsee/src/pqsee-rs
cargo build --release
export PATH="$PWD/target/release:$PATH"
pqsee --version
```

The program is the single file `target/release/pqsee`. Copy it to any directory on your `PATH`.

`pqsee` builds on Linux, macOS, FreeBSD, OpenBSD, NetBSD, and Windows. For live capture on Windows, run `pqsee analyze -i auto --live --tui --extended --system-info --duration 300` in an Administrator Command Prompt. Both `analyze` and `capture` support `-i auto` on all of them. This chooses the default IPv4 interface or falls back to IPv6. To select a Windows adapter manually, use `netsh interface show interface` and specify its name with `-i`. [PQSee in detail](https://github.com/ncsa/pqsee/blob/main/src/getting-started/DETAILS.md#install-pqsee-on-linux-macos-or-windows) has the steps for each system.

A sensor often has no development tools. For such a host, build a static Linux binary on another Linux machine and copy the file to the sensor.

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## Run

Run the examples from the top folder of the repository.

```sh
cd ../..
pqsee analyze data/pqc-pcaps/real/real-handshakes.pcap capture-results
```

| Command | Purpose |
|---|---|
| `pqsee live` (short: `pqsee -l`) | Open the live dashboard on the default interface. Short for `pqsee analyze -i auto --live --tui --extended --system-info` |
| `pqsee contribute` (short: `pqsee -c`) | Measure for 300 seconds, then send a [community report](#optional-community-reports) |
| `pqsee analyze INPUT [OUTPUT]` | Count the PQC in a capture, a folder of captures, standard input (`-`), a folder of Zeek JSON logs, or a Zeek archive, and write CSV reports |
| `pqsee analyze -i INTERFACE [OUTPUT]` | Capture on a live interface until `--duration`, `--packets`, or Ctrl-C, then report |
| `pqsee analyze -i INTERFACE --live [OUTPUT]` | The same, with a live view during the capture: the PQC at each of the four TCP/IP layers, client offers against use, and the latest handshake header bytes (`--tui` opens the interactive dashboard; `--refresh` sets the interval; `--extended` adds client offers, TLS 1.2 signatures, QUIC, and DNSSEC) |
| `pqsee capture INPUT... --output DIR` | Write hourly Zeek-style `ssl`, `ssh`, and `x509` logs from captures or from a live interface (`-i`) |
| `pqsee enrich INPUT OUTPUT` | Write k-anonymized tables of network prefixes, domains, and AS numbers from a Zeek archive |

The option `--extended` adds the fields that Zeek does not log, the DNSSEC records, and the report by origin and endorsement. On a machine with little memory, such as a router, add `--lite` to a live command ([router guide](https://github.com/ncsa/pqsee/blob/main/docs/ROUTERS.md)). Each command prints its options with `--help`.

## Test

```sh
cargo test --release
```

## Source layout

| Path | Content |
|---|---|
| `src/main.rs` | Command line |
| `src/capture/` | Packet parser: capture files and live interfaces, TCP reassembly, tunnels, TLS, QUIC, X.509, SSH, and DNSSEC |
| `src/analyze.rs`, `src/report.rs` | Counts from Zeek-style logs and the CSV reports |
| `src/extended.rs`, `src/identifiers.rs`, `src/unlisted.rs` | Extended report, identifier catalog, and size matching for identifiers that no catalog lists |
| `src/enrich.rs`, `src/asn.rs`, `src/net.rs` | k-anonymized tables by network prefix, domain, and AS number |
| `data/pqc-identifiers.csv` | Catalog of PQC identifiers, each with its source |
| `data/pqc-sizes.csv` | Key, signature, and ciphertext sizes, each with its source |

The enricher labels a short list of research and education networks. In this repository the site-specific entries of that list hold reserved example values: shared address space (RFC 6598), documentation AS numbers (RFC 5398), and `example.edu` names.

## License

The pqsee Rust crate is licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0).
