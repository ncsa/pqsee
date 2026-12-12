# Getting started with PQSee

PQSee measures post-quantum cryptography (PQC) in Transport Layer Security (TLS) and Secure Shell (SSH) traffic. This page shows its two uses. One Python file parses Zeek logs, and the main program, `pqsee`, parses a live network interface. [PQSee in detail](DETAILS.md) has everything else.

## 1. Zeek logs: static parsing with the Python file

You need Git and [uv](https://docs.astral.sh/uv/getting-started/installation/). uv runs the file with Python 3.8 or newer, and it downloads Python if the machine has none.

```sh
git clone https://github.com/ncsa/pqsee
cd pqsee
uv run pqsee_zeek_demo.py data/sample
```

The folder [`data/sample`](../../data/sample) holds three small Zeek logs: three TLS records, four SSH records, and four certificates. The command prints the PQC statistics of these logs.

```console
$ uv run pqsee_zeek_demo.py data/sample
PQC adoption, 2025-01-01 (UTC):
  TLS key exchange              2 of 3 connections          66.7%  X25519MLKEM768 2
    completed handshakes only   1 of 2 connections          50.0%
  SSH key exchange              2 of 4 sessions             50.0%  mlkem768x25519-sha256 1, sntrup761x25519-sha512@openssh.com 1
  SSH server host key           1 of 4 sessions             25.0%  ssh-mldsa44 1
  X.509 certificate key         2 of 3 certificates         66.7%  2.16.840.1.101.3.4.3.17 2
  X.509 certificate signature   1 of 4 certificates         25.0%  2.16.840.1.101.3.4.3.17 1
Counts include only records that name an algorithm; certificates count once per day.
```

Each line gives the records with a PQC algorithm, the records that name an algorithm, the share, and the PQC names.

- **TLS key exchange.** 66.7% (2/3) of the connections selected the hybrid group `X25519MLKEM768`. One of the two did not complete its handshake, so the next line reads 50.0% (1/2).
- **SSH key exchange.** 50.0% (2/4) of the sessions used a hybrid exchange, one with ML-KEM and one with sntrup761.
- **SSH server host key.** 25.0% (1/4) of the sessions had a server with an ML-DSA-44 host key.
- **X.509 certificates.** The object identifier `2.16.840.1.101.3.4.3.17` is ML-DSA-44. It is the public key of 2 certificates and the signature of 1 certificate.

For your own logs, name the folder that holds `ssl.log`, `ssh.log`, and `x509.log` in JSON (`LogAscii::use_json=T`). A second, new folder name saves the counts as six CSV tables. The output holds algorithm names, dates, and counts, and it holds no address.

```sh
uv run pqsee_zeek_demo.py /path/to/zeek-logs
uv run pqsee_zeek_demo.py /path/to/zeek-logs my-tables
```

The Python file is a demonstration, and it reads Zeek logs only.

## 2. A live interface: live parsing with `pqsee`

![Recording of pqsee analyze -i en0 --live --extended --duration 20 on macOS: the clients on the left, the seven network layers in the middle, the servers on the right, and a hexdump of handshake bytes below](demo/live-en0.svg)

*`pqsee` measures PQC on the interface `en0` of a Mac for 20 seconds.*

`pqsee` is a Rust program, and it is the main program of PQSee. It reads the packets of a network interface itself, so it needs no Zeek. Build it in the folder of step 1 with Cargo, which [rustup](https://rustup.rs) installs.

```sh
cargo build --release --manifest-path src/pqsee-rs/Cargo.toml
```

Then capture for 20 seconds with the live view. Replace `en0` with your interface: `ifconfig -l` lists the interfaces on macOS, and `ip -br link` lists them on Linux. Reading packets needs `sudo`, and each run needs a new output folder.

```sh
sudo src/pqsee-rs/target/release/pqsee analyze -i en0 --live --extended --duration 20 live-results
```

The live view updates every second, and it needs a terminal of 110 columns and 40 rows.

- **Middle:** the seven network layers. Each line is one protocol field, with its PQC share and the count as `part/all`.
- **Left:** the clients that offer a PQC algorithm.
- **Right:** the algorithms that the servers select, each with the tag `[pqc]` or `[classical]`.
- **`WIRE`:** the first bytes of the latest handshake fields. The view shows no address and no host name.

After the 20 seconds, `pqsee` prints a report and writes six CSV tables to `live-results`. The recording ended with this report.

```text
PQC adoption, 2026-12-12 (UTC):
  TLS key exchange              96 of 120 connections       80.0%  X25519MLKEM768 86, MLKEM1024 2, MLKEM512 2, +3 more
    completed handshakes only   94 of 117 connections       80.3%
  SSH key exchange              5 of 6 sessions             83.3%  mlkem768x25519-sha256 3, sntrup761x25519-sha512 1, sntrup761x25519-sha512@openssh.com 1
  SSH server host key           0 of 6 sessions              0.0%
  X.509 certificate key         0 of 5 certificates          0.0%
  X.509 certificate signature   0 of 5 certificates          0.0%
Counts include only records that name an algorithm; certificates count once per day.
```

A post-quantum key exchange protected 80.0% (96/120) of the TLS connections and 83.3% (5/6) of the SSH sessions. No certificate and no SSH host key was post-quantum. The capture holds the traffic of one Mac and test handshakes that we sent during the recording, so these shares describe the recording only.

Live capture works on Linux and macOS. Cargo needs a C compiler on the machine, and [the install section](DETAILS.md#install-pqsee-on-linux-macos-or-windows) has the commands for Linux, macOS, and Windows.

## More

[PQSee in detail](DETAILS.md) continues with these topics.

- [Installation on Linux, macOS, and Windows](DETAILS.md#install-pqsee-on-linux-macos-or-windows)
- [A packet capture in place of a live interface](DETAILS.md#1-pqc-in-a-raw-packet-capture)
- [The live view, line by line](DETAILS.md#2-a-live-pqc-handshake-on-a-network-interface)
- [The extended report: algorithms and fields that Zeek does not log](DETAILS.md#3-algorithms-and-fields-that-zeek-does-not-log)
- [PQC in DNSSEC](DETAILS.md#4-pqc-in-dnssec)
- [Zeek-style logs from a capture](DETAILS.md#5-zeek-style-logs-from-a-capture) and [logs from Zeek 8 and Zeek 9](DETAILS.md#6-logs-from-zeek-8-and-zeek-9)
- [The output files](DETAILS.md#7-output-files)
- [Your own captures, logs, and archives](DETAILS.md#8-your-own-captures-and-logs)
- [Published baselines for comparison](DETAILS.md#9-published-baselines-for-comparison)
- [Error messages](DETAILS.md#error-messages)
