# PQSee 0.2.3

[Install PQSee 0.2.3 from crates.io](https://crates.io/crates/pqsee/0.2.3) or [watch the 30-second live demo](https://github.com/ncsa/pqsee/blob/v0.2.3/src/getting-started/demo/live-en0.gif).

```sh
cargo install pqsee --version 0.2.3 --locked
```

## Live capture and replay

- The header shows the local start time, accumulated PQC records and distinct PQC identifiers seen across the catalog. Each record counts once even when several fields use PQC.
- Client offers and observed algorithm use have separate totals. The arrows are gone, and offers alone do not increase the PQC record count.
- With `--extended`, the Transport gauge shows the PQC share of observed QUIC server key exchanges. Network and Data Link show counts only.
- Settings now leads with the PQC catalog size. With `--system-info`, the OS, kernel and CPU share one line.

The updated demo uses local TLS and QUIC connections and replayed SSH and DNSSEC samples. Its percentages reflect the test traffic.

## Download PQSee 0.2.3

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.2.3/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-sample.zip) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

Save the executable as `pqsee.exe` on Windows or `pqsee` elsewhere. Open a terminal in the download folder. For a 30-second live view, run the command for your system.

| Terminal | Command |
|---|---|
| Windows CMD as Administrator | `pqsee.exe analyze -i auto --live --extended --system-info --duration 30` |
| macOS, Linux, WSL 2 | `chmod +x ./pqsee && sudo ./pqsee analyze -i auto --live --extended --system-info --duration 30` |

To try the sample without capture privileges, extract the sample ZIP and run `pqsee.exe analyze sample --summary` on Windows or `./pqsee analyze sample --summary` on macOS and Linux.

<!-- checksums:start -->
## SHA-256 checksums

Built by [GitHub Actions run 48999891970](https://github.com/ncsa/pqsee/actions/runs/48999891970) at commit 15f1118029bec0784886edf2d9d3621ce6adf7b1.

```text
65aaa9c765566074e1828eca530376b33e6feb744eb6b67bc1d50fd5549d09f4  pqsee-0.2.3-Darwin-arm64
291dfd86a42a6f904b6239627dbb1b3fb7447acd53cd9c3e9c6ede59119545ac  pqsee-0.2.3-Darwin-x86_64
5f84b0168c80030007ff2b5150ac74c80a9830a6bcbee13a7b0543b2aaf31f09  pqsee-0.2.3-Linux-aarch64
d3fc51b8be962a65d2640f9885d223734829d3d60eb962807dd797cba1ea7cb7  pqsee-0.2.3-Linux-x86_64
6fd6d9caa8dd9bbd7e70c8a7b08c47ebab96ee606dd7d9e57a08178d22b67c12  pqsee-0.2.3-Windows-x86_64.exe
6bfab53a008d7790319c2a11e34ac44304c81fc24522c3d66af09f33e7302722  pqsee-0.2.3-sample.zip
```
<!-- checksums:end -->

# PQSee 0.2.2

Use `--system-info` with `pqsee analyze --live` or `pqsee capture --live` to show the OS, kernel version, CPU, interface, and TCP and UDP counts at the bottom of the live view and final report. During replay, the system details describe the computer running PQSee.

The [Getting Started guide](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md) now uses this flag for live capture. Omit it to keep system details private. The CSV files are unchanged.

## Download PQSee 0.2.2

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.2.2/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-sample.zip) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

Save the executable as `pqsee.exe` on Windows or `pqsee` elsewhere. Open a terminal in the download folder. For a 20-second live view, run the command for your system.

| Terminal | Command |
|---|---|
| Windows CMD as Administrator | `pqsee.exe analyze -i auto --live --extended --system-info --duration 20` |
| macOS, Linux, WSL 2 | `chmod +x ./pqsee && sudo ./pqsee analyze -i auto --live --extended --system-info --duration 20` |

To try the sample without capture privileges, extract the sample ZIP and run `pqsee.exe analyze sample --summary` on Windows or `./pqsee analyze sample --summary` on macOS and Linux.

<!-- checksums:start -->
## SHA-256 checksums

Built by [GitHub Actions run 48988796644](https://github.com/ncsa/pqsee/actions/runs/48988796644) at commit c9f81d2cb0e47abe3bc9b26bd442f443b126da6f.

```text
ef34649e13b49d41bde3681fbf4e53d6f2a040584a5ace79601ef44ac092f2ba  pqsee-0.2.2-Darwin-arm64
1fb3f0f17c6c9d0e5e53ab49d0cb0ca6b7679bcfaf2ec8d572d8fe5dcc9229d0  pqsee-0.2.2-Darwin-x86_64
c2e2999042789fdc094546e82cfc57992f3dd524b66ca8f3506f14f234053438  pqsee-0.2.2-Linux-aarch64
63458a58be4cd9e22ec604ba3212c7259779f2eea0398b055660fb5afe9cadb5  pqsee-0.2.2-Linux-x86_64
934f7dc694d3427b52fc6c09f02e7860db8e92bb30bb2b76085aae0368fd9b3d  pqsee-0.2.2-Windows-x86_64.exe
82d25088ea56e3e69ca17e59d0afc464608daa6c198e6934509605a36bb8a0de  pqsee-0.2.2-sample.zip
```
<!-- checksums:end -->

# PQSee 0.2.1

PQSee can now capture traffic directly in Windows Command Prompt using built-in Packet Monitor and ETW. On Windows, macOS, Linux, and WSL 2, use `-i auto` to select the default interface. You can still specify a name such as `-i "Wi-Fi"`.

## Download PQSee 0.2.1

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.2.1/pqsee-0.2.1-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.1/pqsee-0.2.1-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.1/pqsee-0.2.1-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.1/pqsee-0.2.1-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.1/pqsee-0.2.1-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.2.1/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.2.1/pqsee-0.2.1-sample.zip) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

Save the executable as `pqsee.exe` on Windows or `pqsee` elsewhere. Open a terminal in the download folder. For a 20-second live view, run the command for your system.

| Terminal | Command |
|---|---|
| Windows CMD as Administrator | `pqsee.exe analyze -i auto --live --extended --duration 20` |
| macOS, Linux, WSL 2 | `chmod +x ./pqsee && sudo ./pqsee analyze -i auto --live --extended --duration 20` |

To try the sample without capture privileges, extract the sample ZIP and run `pqsee.exe analyze sample --summary` on Windows or `./pqsee analyze sample --summary` on macOS and Linux.

The crate now uses the Rust 2024 edition. See [Build from Source](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md#build-from-source).

<!-- checksums:start -->
## SHA-256 checksums

Built by [GitHub Actions run 48984739239](https://github.com/ncsa/pqsee/actions/runs/48984739239) at commit 708010f6453a6b8bfa50f4f05f164cfaee025e1b.

```text
101dab3dc1a75a1d05a36ac9a0cf739c9b3c4aae5a78bd60e372b3a6cd318d75  pqsee-0.2.1-Darwin-arm64
6c962940cbb6fb4cdd29c6945d33a69aef10d106781e05e5fc90dae05d434574  pqsee-0.2.1-Darwin-x86_64
af3c937cc57f4ee5911e78c9ea887388e4967f260bf5e441a75fdaaeb951558c  pqsee-0.2.1-Linux-aarch64
d39445972fa95f7e272e70b3c393918f261fc789dc04aa894ed39206809f04ec  pqsee-0.2.1-Linux-x86_64
3d8d9e2d1a75a1b135b04e9a54146feebe04f123626041f0ea4a2713f0461a2f  pqsee-0.2.1-Windows-x86_64.exe
b2c436ecd0bdccb5250edb8a93e79c2186be18704f6a0306aa3fb0aada4fbeaf  pqsee-0.2.1-sample.zip
```
<!-- checksums:end -->

# PQSee 0.2.0

PQSee measures post-quantum cryptography (PQC) in TLS and SSH traffic. This release adds a one-command start for Zeek logs, a live view of a network interface, and a full PQC catalog.

## Zeek log parsing in one Python file

[`pqsee_zeek_demo.py`](src/pqsee_zeek_demo.py) reads Zeek `ssl.log`, `x509.log`, and `ssh.log` and prints the PQC share of TLS connections, SSH sessions, and certificates. It needs no installation beyond [uv](https://docs.astral.sh/uv/getting-started/installation/), and it is a demonstration for Zeek logs only.

```sh
uv run src/pqsee_zeek_demo.py data/sample
```

## Live view of PQC at each network layer

`pqsee`, the main program in Rust, captures from a network interface and shows PQC live, with no Zeek installed.

```sh
sudo pqsee analyze -i en0 --live --extended --duration 20 live-results
```

- The seven network layers stand in the middle, the clients on the left, and the servers on the right.
- Each line gives the PQC share of one protocol field, such as the TLS key exchange or the SSH host key.
- Each algorithm carries the tag `[pqc]` or `[classical]`.
- A hexdump shows the first bytes of the latest handshake fields. The view shows no address and no host name.
- `--live` also replays a capture file at the pace of its time stamps.

## PQC catalog with sovereign PQC

[`CATALOG.md`](CATALOG.md) lists the 336 identifiers of 40 algorithm families that `pqsee` matches: TLS groups and signature schemes, X.509 object identifiers, SSH names, and DNSSEC algorithm numbers. Each identifier links to the document that assigns it.

- 196 of the identifiers are post-quantum signatures.
- The section on [sovereign PQC](CATALOG.md#sovereign-pqc-signatures) covers national programs outside the NIST standards, among them China, South Korea, Japan, and Russia.
- The dataset [`data/pqc-pcaps`](data/pqc-pcaps/README.md) holds packet captures for 300 PQC identifiers to test a monitor or a parser.

## Start here

The [Getting Started guide](src/getting-started/README.md) shows both programs in two steps.
