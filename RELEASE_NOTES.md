# PQSee 0.2.1 (unreleased)

The crate now uses the Rust 2024 edition.

The Windows build adds live capture through the built-in Packet Monitor. See the [Windows setup instructions](src/getting-started/DETAILS.md#windows).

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
