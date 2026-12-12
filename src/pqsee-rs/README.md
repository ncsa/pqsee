# pqsee

`pqsee` measures post-quantum cryptography (PQC) in TLS, QUIC, X.509 certificates, SSH, and DNSSEC. It parses packets itself, from a capture file or a live network interface, and it also reads Zeek logs. The [Getting Started guide](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md) covers raw Zeek logs and live capture, and [PQSee in detail](https://github.com/ncsa/pqsee/blob/main/src/getting-started/DETAILS.md) shows each command with the output that it prints.

## Install

Use [Cargo](https://rustup.rs) to install the CLI from crates.io.

```sh
cargo install pqsee --locked
pqsee --version
pqsee --help
```

To analyze a local packet capture, run `pqsee analyze capture.pcap capture-results`.

## Build from source

`pqsee` is a Rust program, and [rustup](https://rustup.rs) installs the Rust toolchain. The crate uses the Rust 2024 edition. We build with Rust 1.100. Cargo downloads the dependencies from crates.io. The build needs no libpcap, no OpenSSL, and no Zeek.

```sh
git clone https://github.com/ncsa/pqsee
cd pqsee/src/pqsee-rs
cargo build --release
export PATH="$PWD/target/release:$PATH"
pqsee --version
```

The program is the single file `target/release/pqsee`. Copy it to any directory on your `PATH`.

`pqsee` builds on Linux, macOS, and Windows. For live capture on Windows, run `pqsee analyze -i auto --live --extended --system-info --duration 30` in an Administrator Command Prompt. Both `analyze` and `capture` support `-i auto` on all three systems. This chooses the default IPv4 interface or falls back to IPv6. To select a Windows adapter manually, use `netsh interface show interface` and specify its name with `-i`. [PQSee in detail](https://github.com/ncsa/pqsee/blob/main/src/getting-started/DETAILS.md#install-pqsee-on-linux-macos-or-windows) has the steps for each system.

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
| `pqsee analyze INPUT [OUTPUT]` | Count the PQC in a capture, a folder of captures, standard input (`-`), a folder of Zeek JSON logs, or a Zeek archive, and write CSV reports |
| `pqsee analyze -i INTERFACE [OUTPUT]` | Capture on a live interface until `--duration`, `--packets`, or Ctrl-C, then report |
| `pqsee analyze -i INTERFACE --live [OUTPUT]` | The same, with a live view during the capture: the PQC at each of the seven network layers, between clients and servers, and a hexdump of the latest handshake fields (`--refresh` sets the interval; `--extended` adds client offers, TLS 1.2 signatures, QUIC, and DNSSEC) |
| `pqsee capture INPUT... --output DIR` | Write hourly Zeek-style `ssl`, `ssh`, and `x509` logs from captures or from a live interface (`-i`) |
| `pqsee enrich INPUT OUTPUT` | Write k-anonymized tables of network prefixes, domains, and AS numbers from a Zeek archive |

The option `--extended` adds the fields that Zeek does not log, the DNSSEC records, and the report by origin and endorsement. Each command prints its options with `--help`.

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
