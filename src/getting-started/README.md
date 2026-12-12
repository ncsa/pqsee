# Getting started with PQSee

PQSee measures post-quantum cryptography (PQC) in Transport Layer Security (TLS) and Secure Shell (SSH) traffic. The quick start below needs one command: a Python file reads sample Zeek logs and prints the PQC statistics. The sections after the quick start install the main program, `pqsee`, and show its live view, packet captures, and reports.

| Program | Input | Purpose |
|---|---|---|
| [`pqsee_zeek_demo.py`](../../pqsee_zeek_demo.py), one Python file | Zeek logs | A demonstration: PQC statistics in one command |
| `pqsee`, a Rust program | A live network interface, packet captures, and Zeek logs | The main program: live statistics and site reports |

We built every example in this repository from synthetic traffic or from traffic that we recorded on a loopback interface. The examples contain no real addresses.

## Quick start: PQC statistics from sample Zeek logs

You need Git and [uv](https://docs.astral.sh/uv/getting-started/installation/). uv runs the file with Python 3.8 or newer, and it downloads Python if the machine has none. The file uses the Python standard library only.

```sh
git clone https://github.com/ncsa/pqsee
cd pqsee
uv run pqsee_zeek_demo.py data/sample
```

The folder [`data/sample`](../../data/sample) holds three Zeek logs that we wrote by hand: three TLS records in `ssl.log`, four SSH records in `ssh.log`, and four certificates in `x509.log`. The last command prints these statistics.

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

To keep the counts, name a new folder after the input. The file then writes six CSV tables to that folder, and [step 7](#7-output-files) explains each table.

```sh
uv run pqsee_zeek_demo.py data/sample sample-tables
```

For your own Zeek logs, name the folder that holds `ssl.log`, `ssh.log`, and `x509.log`. Zeek must write the logs in JSON (`LogAscii::use_json=T`). The output holds algorithm names, dates, and counts, and it holds no address.

```sh
uv run pqsee_zeek_demo.py /path/to/zeek-logs
```

Without uv, `python3 pqsee_zeek_demo.py data/sample` prints the same statistics.

The Python file is a demonstration, and it reads Zeek logs only. For a live network interface, a packet capture, or a large archive, install `pqsee` as the next sections describe. `pqsee` prints the same statistics for the same logs, as [step 7](#7-output-files) shows for this sample.

## The main program `pqsee`

`pqsee` is one Rust program. It parses packets itself, so it runs on a raw packet capture or a live interface with no Zeek installed. Each section below gives a command and the output that it prints.

`pqsee` reads TLS, QUIC, X.509 certificates, SSH, and DNS Security Extensions (DNSSEC). It accepts four inputs, and none of them requires Zeek on the machine that runs `pqsee`.

| Input | Example in this repository |
|---|---|
| A packet capture (`.pcap` or `.pcapng`, also gzip-compressed), a folder of captures, or packets on standard input | [`data/pqc-pcaps`](../../data/pqc-pcaps/README.md), 391 captures |
| A live network interface, as `tcpdump -i` reads it | your own machine |
| A folder of Zeek logs as Zeek writes them (`ssl.log`, `ssh.log`, and `x509.log` in JSON) | [`data/zeek-logs`](../../data/zeek-logs/README.md) from Zeek 8.0.6 and Zeek 9.0.2, and [`data/sample`](../../data/sample) |
| A Zeek archive with one folder per day and hourly `*.log.gz` files | your own archive |

## Install `pqsee` on Linux, macOS, or Windows

`pqsee` is one Rust program in a single executable file. At run time it needs no Zeek, no libpcap, and no other software. Its source is in [`src/pqsee-rs`](../pqsee-rs/README.md), and Cargo builds it on all three systems. [rustup](https://rustup.rs) installs Cargo and the Rust toolchain.

| System | Capture files and Zeek logs | Live interface (`-i`) |
|---|---|---|
| Linux | yes | yes, as root or with the capability `cap_net_raw` |
| macOS | yes | yes, with `sudo` or with read access to `/dev/bpf*` |
| Windows | yes | no. Use WSL 2, or record a capture file first |

We build and test `pqsee` on Linux and macOS. For Windows, we checked only that the source compiles. We have not run `pqsee` on a Windows machine yet, so treat the native Windows build as untested.

### Linux

Install Git, a C compiler, and rustup. Cargo uses the C compiler as its linker. The first command below is for Debian and Ubuntu. On Fedora and Red Hat systems, use `sudo dnf install git gcc curl`.

```sh
sudo apt install git build-essential curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
```

The commands below clone this repository, build `pqsee`, and add it to the `PATH` of the current shell. The last command prints the version, `pqsee 0.2.0`.

```sh
git clone https://github.com/ncsa/pqsee
cd pqsee
cargo build --release --manifest-path src/pqsee-rs/Cargo.toml
export PATH="$PWD/src/pqsee-rs/target/release:$PATH"
pqsee --version
```

A live capture (step 2) needs the right to read packets. Run `pqsee` as root with `sudo`, or grant the capability once with the command below. `ip -br link` lists the interfaces. The loopback interface is `lo`, and the first Ethernet interface is often `eth0`.

```sh
sudo setcap cap_net_raw+ep src/pqsee-rs/target/release/pqsee
```

### macOS

Install the Apple command line tools, which include Git and the linker, and then rustup.

```sh
xcode-select --install
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
```

Then run the five commands of the Linux section, from `git clone` to `pqsee --version`. They are the same on macOS.

A live capture reads a BPF device. Run `pqsee` with `sudo`, or use an account that can read `/dev/bpf*`. `ifconfig -l` lists the interfaces. The loopback interface is `lo0`, and the first network interface is usually `en0`.

### Windows

The simplest way on Windows is the Windows Subsystem for Linux (WSL 2). Run `wsl --install` in an administrator PowerShell, restart, open the Ubuntu terminal, and follow the Linux section. Every command of this guide then works as written. A live capture in WSL 2 reads the interface of the Linux environment, so it sees the traffic of programs that run in WSL.

`pqsee` also builds as a native Windows program. Install [Git for Windows](https://git-scm.com/download/win) and rustup from [rustup.rs](https://rustup.rs). The rustup installer offers to install the Visual Studio C++ build tools that Cargo needs. Then build in PowerShell.

```powershell
git clone https://github.com/ncsa/pqsee
cd pqsee
cargo build --release --manifest-path src\pqsee-rs\Cargo.toml
$env:Path = "$PWD\src\pqsee-rs\target\release;$env:Path"
pqsee --version
```

The native program reads capture files and Zeek logs. It has no live capture, and `-i` prints an error. To measure the traffic of a Windows machine, record a capture file with a tool such as Wireshark, and give the file to `pqsee analyze` as in step 1. The examples of this guide use a POSIX shell. In PowerShell, write each command on one line and leave out the `$` prompt.

### After the build

The example captures and logs are in the same repository. Run every command of this guide from its top folder, `pqsee`. [`src/pqsee-rs/README.md`](../pqsee-rs/README.md) describes the commands, the tests, the source layout, and a static build for a sensor without development tools.

![Recording of pqsee analyze -i en0 --live --extended --duration 20 on macOS: the clients on the left, the seven network layers in the middle, the servers on the right, and a hexdump of handshake bytes below](demo/live-en0.svg)

*`pqsee` measures PQC on the interface `en0` of a Mac for 20 seconds. The live view shows the seven network layers between the clients and the servers. Step 2 explains the command and the numbers.*

## 1. PQC in a raw packet capture

One command reads a capture and counts the PQC in it. The capture below, [`real-handshakes.pcap`](../../data/pqc-pcaps/real/README.md), holds real handshakes. We ran OpenSSL, LibreSSL, curl, Node.js, Go, Java, Chrome, Firefox, OpenSSH, and other software against test servers on one machine, each client with its own defaults.

```console
$ pqsee analyze data/pqc-pcaps/real/real-handshakes.pcap capture-results
Parsed 1 capture: 2294 packets (2278 TCP, 16 UDP, 0 tunneled, 0 other), 103 connections; wrote 76 ssl, 7 ssh and 7 x509 records to 3 hourly files
Published aggregate CSVs in capture-results. Hourly archives analyzed: 3.
PQC adoption, 2026-12-11 (UTC):
  TLS key exchange              17 of 66 connections        25.8%  X25519MLKEM768 17
    completed handshakes only   17 of 66 connections        25.8%
  SSH key exchange              4 of 7 sessions             57.1%  mlkem768x25519-sha256 2, mlkem768nistp256-sha256 1, sntrup761x25519-sha512 1
  SSH server host key           1 of 7 sessions             14.3%  ssh-mldsa44-ed25519@openssh.com 1
  X.509 certificate key         3 of 7 certificates         42.9%  ML-DSA-87 2, SLH-DSA-SHA2-128s 1
  X.509 certificate signature   6 of 7 certificates         85.7%  ML-DSA-87 4, SLH-DSA-SHA2-128s 2
Counts include only records that name an algorithm; certificates count once per day.
$ cat capture-results/pqc-algorithms.csv
algorithm,kex_alg,host_key_alg,curve,certificate.key_alg,certificate.sig_alg
ML-DSA-87,0,0,0,2,4
SLH-DSA-SHA2-128s,0,0,0,1,2
X25519MLKEM768,0,0,17,0,0
mlkem768nistp256-sha256,1,0,0,0,0
mlkem768x25519-sha256,2,0,0,0,0
sntrup761x25519-sha512,1,0,0,0,0
ssh-mldsa44-ed25519@openssh.com,0,1,0,0,0
```

The line that starts with `Parsed` reports what `pqsee` read: 2,294 packets in 103 connections. `pqsee` wrote the TLS, SSH, and certificate records to temporary logs in the format of Zeek's `ssl.log`, `ssh.log`, and `x509.log`, counted them, and deleted the logs.

The hybrid group `X25519MLKEM768` protects 25.8% (17/66) of the TLS connections that recorded a group. A hybrid key exchange protects 57.1% (4/7) of the SSH sessions: three with ML-KEM and one with sntrup761. One SSH server presented a composite ML-DSA host key.

Three of the seven certificates carry a post-quantum key, and six carry an ML-DSA-87 or SLH-DSA signature. The capture shows these certificates because the handshakes used TLS 1.2 (see [Known limitations](../../README.md#known-limitations)). We gave the test servers post-quantum certificates on purpose, so the certificate share describes the test setup and says nothing about adoption.

The folder `capture-results` holds six files of comma-separated values (CSV). The file `pqc-algorithms.csv` has one row for each PQC algorithm in the capture, and step 7 explains every file. Each capture in [`data/pqc-pcaps`](../../data/pqc-pcaps/README.md) runs the same way.

## 2. A live PQC handshake on a network interface

![Terminal with a run of sudo pqsee analyze -i en0 on macOS: 37 of 42 TLS connections (88.1%) used X25519MLKEM768](demo/sample-run.png)

*A live capture on the interface `en0` of a Mac, stopped with Ctrl-C after 1,973 packets. The hybrid group `X25519MLKEM768` protected 88.1% (37/42) of the TLS connections.*

`pqsee` reads packets from a live interface with `-i`, as `tcpdump -i` does. It captures until the time limit (`--duration`, in seconds), the packet limit (`--packets`), or Ctrl-C, and then prints the same report as in step 1. With `--live`, it also shows a live view during the capture: the PQC of each network layer, between the clients and the servers. `pqsee` uses a packet socket on Linux and a BPF device on macOS, so it needs no libpcap.

This step makes one post-quantum handshake and one classical handshake on the loopback interface, and `pqsee` captures both. The handshakes need OpenSSL 3.5 or newer, the first release with the hybrid group `X25519MLKEM768`. In the first terminal, create a test certificate and start a TLS server.

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -subj /CN=localhost -days 1
openssl s_server -accept 127.0.0.1:4433 -cert cert.pem -key key.pem -www
```

In the second terminal, start a ten-second capture with the live view on the loopback interface (`lo0` on macOS, `lo` on Linux). In the third terminal, connect twice within the ten seconds: once with the classical group X25519 and once with the hybrid group.

```text
$ openssl s_client -connect 127.0.0.1:4433 -groups X25519 </dev/null 2>/dev/null | grep "Temp Key"
Peer Temp Key: X25519, 253 bits
$ openssl s_client -connect 127.0.0.1:4433 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep group
Negotiated TLS1.3 group: X25519MLKEM768
```

During the capture, the second terminal shows the live view. After ten seconds, it prints the report below the view. We recorded this trace on macOS 26 with OpenSSL 4.1.1.

```text
$ pqsee analyze -i lo0 --live --duration 10 live-results
Listening on lo0 (loopback). Stop with Ctrl-C.
PQSee 0.2.0 live · post-quantum cryptography on lo0 · 231 packets · 3 records                00:00:10 elapsed
─────────────────────────────────────────────────────────────────────────────────────────────────────────────
CLIENT offers            layer and measure  share   part/all     SERVER selects
                       ┏━ 7 APPLICATION ━━ kex ░░░░░░   0.0% ┓
──────────────────────▶┃ SSH key exchange    0.0%        0/1 ┃─▶ [classical] curve25519-sha256 1
──────────────────────▶┃ SSH host key        0.0%        0/1 ┃─▶ [classical] ssh-ed25519 1
                       ┣━ 6 PRESENTATION ━ kex ███░░░  50.0% ┫
──────────────────────▶┃ TLS key exchange   50.0%        1/2 ┃─▶ [pqc] X25519MLKEM768 1 [classical] x25519 1
──────────────────────▶┃ X.509 signature        -        0/0 ┃─▶ no record yet
──────────────────────▶┃ X.509 public key       -        0/0 ┃─▶ no record yet
                       ┣━ 5 SESSION ━━━━━━ kex ██░░░░  33.3% ┫
──────────────────────▶┃ session keys       33.3%        1/3 ┃─▶ [pqc] TLS 1 [classical] TLS 1, SSH 1
                       ┣━ 4 TRANSPORT ━━━━ pkt ██████ 100.0% ┫
──────────────────────▶┃ TCP packets        98.7%    228/231 ┃─▶ 228 segments · 7 connections
──────────────────────▶┃ UDP packets         1.3%      3/231 ┃─▶ 3 datagrams · 0 QUIC connections
                       ┣━ 3 NETWORK ━━━━━━ pkt ██████ 100.0% ┫
──────────────────────▶┃ IPv4 packets      100.0%    231/231 ┃─▶ 231 packets
──────────────────────▶┃ IPv6 packets        0.0%      0/231 ┃─▶ 0 packets
                       ┣━ 2 DATA LINK ━━━━ pkt ██████ 100.0% ┫
──────────────────────▶┃ Loopback frames   100.0%    231/231 ┃─▶ 231 frames · 81.7 kB · 0 without IP
                       ┣━ 1 PHYSICAL ━━━━━━━━━━━━━━━━━━━━━━━━┫
──────────────────────▶┃ lo0                             6/s ┃─▶ 16.6 kbit/s · promiscuous on
WIRE      latest fields┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛   first bytes as they were captured
00:00:05 L6 TLS ServerHello key_share  [pqc] X25519MLKEM768 (0x11ec)  1,124 bytes
  0000  11 ec 04 60 f1 90 68 5f ec 81 c5 bb  a0 22 38 27 51 99 ed 65 ef ba ef 18  │...`..h_....."8'Q..e....│
  0018  23 98 32 8a bf 45 22 56 b3 d2 4f 37  ad b3 c6 44 0c e1 4d aa c6 df 2a e9  │#.2..E"V..O7...D..M...*.│
00:00:04 L7 SSH client KEXINIT kex_algorithms  [classical] curve25519-sha256  331 bytes
  0000  63 75 72 76 65 32 35 35 31 39 2d 73  68 61 32 35 36 2c 63 75 72 76 65 32  │curve25519-sha256,curve2│
  0018  35 35 31 39 2d 73 68 61 32 35 36 40  6c 69 62 73 73 68 2e 6f 72 67 2c 65  │5519-sha256@libssh.org,e│



─────────────────────────────────────────────────────────────────────────────────────────────────────────────
Settings  stop after 10 s · refresh 1 s · fields Zeek 9 · output live-results · catalog of 336 identifiers
          unlisted identifiers that may be PQC 0
Captured 231 packets on lo0.
Parsed the live capture: 231 packets (228 TCP, 3 UDP, 0 tunneled, 0 other), 7 connections; wrote 2 ssl, 1 ssh and 0 x509 records to 2 hourly files
Published aggregate CSVs in live-results. Hourly archives analyzed: 2.
PQC adoption, 2026-12-12 (UTC):
  TLS key exchange              1 of 2 connections          50.0%  X25519MLKEM768 1
    completed handshakes only   1 of 2 connections          50.0%
  SSH key exchange              0 of 1 sessions              0.0%
  SSH server host key           0 of 1 sessions              0.0%
Counts include only records that name an algorithm; certificates count once per day.
$ cat live-results/pqc-algorithms.csv
algorithm,kex_alg,host_key_alg,curve,certificate.key_alg,certificate.sig_alg
X25519MLKEM768,0,0,1,0,0
```

`pqsee` read 231 packets in seven connections on `lo0`, and two of the connections were the TLS handshakes of this step. The hybrid group `X25519MLKEM768` protected one of the two (50%), and the report lists the classical connection in the denominator. The machine of this trace also had one SSH session on the loopback interface, and it used a classical key exchange. Your counts will differ, because other programs also use the loopback interface.

The live view places the seven layers of the OSI model in the middle, the clients on the left, and the servers on the right. Each layer has a title line with a share and a bar, and one line for each protocol field that `pqsee` reads at that layer. An arrow leads from the client to each line, and a second arrow leads from the line to the server.

| Layer | Lines | Share on the title line |
|---|---|---|
| 7 Application | SSH key exchange and host key, DNSSEC signatures and keys | SSH key exchanges that are post-quantum |
| 6 Presentation | TLS key exchange and TLS 1.2 signature, X.509 signature and public key | TLS key exchanges that are post-quantum |
| 5 Session | The key exchanges of TLS and SSH together | Sessions with post-quantum keys |
| 4 Transport | QUIC key exchange, TCP packets, UDP packets | Packets with TCP or UDP |
| 3 Network | IPv4 packets, IPv6 packets | Packets with IP |
| 2 Data link | Frames of the interface | Frames that `pqsee` read |
| 1 Physical | The interface with its packet rate and bit rate | None |

A line of layers 7 to 5 gives the PQC share and the count as `part/all`: the records with a PQC algorithm and all records that name an algorithm. The server side names the algorithms and their records. The tag `[pqc]` marks a post-quantum or hybrid algorithm of the catalog, and `[classical]` marks every other named algorithm. The tag `[unlisted]` marks a code point that no table names. The client side shows how many clients offer a PQC algorithm, and it needs `--extended`. Layers 4 to 1 carry the handshakes, and `pqsee` reads no PQC there. Their lines give the share of the captured packets that have each protocol.

The OSI model has no exact place for TLS. The view lists TLS at layer 6, where the model places encryption, and it counts the session keys at layer 5. QUIC is a transport protocol that carries a TLS 1.3 handshake, so its line stands at layer 4.

`WIRE` shows the first 48 bytes of the latest handshake fields as `pqsee` captured them. Each line has the offset, the bytes in hexadecimal, and the same bytes as text. In the trace, the server key share starts with `11 ec`, the code point of `X25519MLKEM768`, and `04 60`, the length of 1,120 bytes. The view shows four kinds of fields: the TLS `key_share` extension, the SSH `kex_algorithms` list, the X.509 `signatureAlgorithm`, and the first eight bytes of a DNSSEC signature record. None of these bytes holds an address, a host name, a certificate key, or a signature. `Settings` repeats the options of the run and the size of the catalog.

A connection enters the view when its handshake ends. `pqsee` redraws the view in place every second, and `--refresh` sets another interval in seconds. The full view needs a terminal of 110 columns and 40 rows. A narrower terminal cuts the server side, and a shorter terminal drops the lines at the bottom. The certificate lines stay empty here, because TLS 1.3 encrypts the server certificate.

With `--extended`, the view adds the client side, the TLS 1.2 server signatures, the QUIC line, and the DNSSEC keys and signatures. The QUIC line counts the key shares of the QUIC Initial packets as they pass. The TLS lines count a QUIC handshake when its connection ends, as the report does. The recording above step 1 shows this larger view.

When standard error is a file or a pipe, `pqsee` writes one line for each interval. The lines below are from a second run of this step with `2> live.log`.

```text
[00:00:02] 22 packets
[00:00:03] 60 packets; TLS key exchange 1 of 1
[00:00:04] 96 packets; TLS key exchange 1 of 1
[00:00:05] 146 packets; TLS key exchange 1 of 2
```

A live capture needs the right to read packets, as the install section describes for each system. The account of this trace can read `/dev/bpf*`, so the command has no `sudo`.

The same option reads a production interface, typically `eth0` on Linux and `en0` on macOS. The picture at the top of this step shows such a run on `en0`. The second command below writes logs in place of counts, as in step 5.

```sh
sudo pqsee analyze -i eth0 --live --duration 600 live-results
sudo pqsee capture -i eth0 --live --extended --output live-logs
```

The recording above step 1 shows 20 seconds on `en0` of a Mac with `--live --extended`. `pqsee` read 8,496 packets in 193 connections. The capture has the traffic of the Mac and test traffic that we sent to public servers during the recording:

- 17 TLS handshakes with OpenSSL. Twelve went to the [Open Quantum Safe test server](https://test.openquantumsafe.org), two for each of the groups `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512`, `MLKEM768`, and `MLKEM1024`. Five went to public websites, three of them with TLS 1.2.
- Three HTTP/3 requests with curl, which use QUIC.
- Six SSH sessions to public Git servers. Five used a post-quantum key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`, or `sntrup761x25519-sha512@openssh.com`), and one used `curve25519-sha256`.
- Seven DNS queries with the DNSSEC flag.

The last frame of the view reads 80.3% (94/117) for the TLS key exchange, and the first report line reads 80.0% (96/120). The view counts a connection when `pqsee` writes its record. The report also counts three connections that were still open when the capture ended. Post-quantum key exchange protected 83.3% (5/6) of the SSH sessions, and layer 5 reads 80.5% (99/123) for TLS and SSH together. At layer 4, 66.7% (2/3) of the QUIC handshakes selected `X25519MLKEM768`. TCP had 77.8% (6,610/8,496) of the packets, and UDP had 21.9% (1,864/8,496).

Every signature line of the recording stays at zero: five certificates, 22 TLS 1.2 server signatures, six SSH host keys, seven DNSSEC signatures, and six DNSSEC keys were all classical. We know of no public server that presents a PQC certificate, a PQC host key, or a PQC DNSSEC signature. Steps 3 and 4 use synthetic captures for these.

`pqsee` reads Ethernet, loopback, and raw IP interfaces. It keeps the records in temporary files until the capture ends, so set a limit for an unattended run.

## 3. Algorithms and fields that Zeek does not log

By default, `pqsee` records the fields that Zeek 9 records, so a site without Zeek can compare its numbers with a site that runs Zeek. The option `--extended` adds the fields that Zeek omits: the algorithms that a client offers, the signature that a TLS 1.2 server makes, TLS in QUIC and after STARTTLS, certificates with a second (alternative) key, SSH host key offers, and DNSSEC records. `pqsee` identifies each code point with a catalog of 336 entries, which covers experimental code points and the algorithms of national programs outside NIST.

The synthetic capture below carries algorithms from South Korea, China, Japan, and Russia.

```console
$ pqsee analyze --extended data/pqc-pcaps/profiles/02-tls-sovereign.pcap sovereign-results
Parsed 1 capture: 395 packets (395 TCP, 0 tunneled, 0 other), 10 connections; wrote 10 ssl, 0 ssh and 10 x509 records to 2 hourly files
Published aggregate CSVs in sovereign-results. Hourly archives analyzed: 2.
PQC adoption, 2025-12-11 (UTC):
  TLS key exchange              2 of 9 connections          22.2%  X25519MLKEM768 1, curveSM2MLKEM768 1
    completed handshakes only   2 of 9 connections          22.2%
  X.509 certificate key         0 of 10 certificates         0.0%
  X.509 certificate signature   2 of 3 certificates         66.7%  ML-DSA-65 2
Counts include only records that name an algorithm; certificates count once per day.

Extended PQC report, 2025-12-11 (identifier catalog: 336 entries):
Signatures in use:
  TLS 1.2 server signature             1 of 5 handshakes             20.0%  haetae2 (KpqC oqs-provider fork) 1
  X.509 certificate signature          8 of 10 certificates          80.0%  ML-DSA-65 2, HAETAE (Bouncy Castle) 2, AIMer (Bouncy Castle) 2, +2 more
  X.509 certificate key                8 of 10 certificates          80.0%  HAETAE (Bouncy Castle) 2, QR-UOV (OQS) 1, AIMer (Bouncy Castle) 1, +4 more
Signatures offered:
  TLS client signature schemes         3 of 10 handshakes            30.0%  haetae2 (KpqC oqs-provider fork) 2, aimer128f (KpqC oqs-provider fork) 2, QR-UOV (OQS) 1
Key exchange in use:
  TLS key exchange                     4 of 9 handshakes             44.4%  X25519MLKEM768 1, curveSM2MLKEM768 1, eFrodoKEM and hybrids (OQS) 1, +1 more
Key exchange offered:
  TLS client groups                    4 of 10 handshakes            40.0%  X25519MLKEM768 1, curveSM2MLKEM768 1, eFrodoKEM and hybrids (OQS) 1, +1 more
  TLS client key shares                4 of 4 handshakes            100.0%  X25519MLKEM768 1, curveSM2MLKEM768 1, eFrodoKEM and hybrids (OQS) 1, +1 more
National algorithms that are not post-quantum:
  sm2sig_sm3 2 (TLS client signature schemes), GOST R 34.10-2012 curves 1 (TLS client groups), TLS_GOSTR341112_256 suites 1 (TLS cipher suite), TLS_GOSTR341112_256 suites 1 (TLS client cipher suites), gost2012_256 1 (X.509 certificate key), gostr34102012 1 (TLS client signature schemes), +2 more
By origin (post-quantum records; a record counts once in each measure):
  Korea            in use 10           offered 4
  China            in use 3            offered 2
  NIST             in use 3            offered 2
  Japan            in use 2            offered 1
  OQS              in use 1            offered 2
  Bouncy Castle    in use 1            offered 0
  IETF             in use 1            offered 0
By endorsement (post-quantum records; a record counts once in each measure):
  KpqC             in use 10           offered 4
  KCMVP            in use 4            offered 4
  NIST             in use 4            offered 4
  CRYPTREC         in use 2            offered 4
  NIST-round3      in use 2            offered 1
  CRYPTREC-draft   in use 2            offered 0
Unlisted identifiers that may be post-quantum (in no catalog, not a known classical algorithm):
  X.509 certificate signature          1.2.643.99.1             1 records  OID under the Russia arc; post-quantum sized; sizes up to 16376 bytes; sizes match Hypericum_b_128_20
  X.509 certificate key                1.2.643.99.1             1 records  OID under the Russia arc; sizes up to 64 bytes; sizes match SLH-DSA-256s, SLH-DSA-256f, AIMer-256f
None in this traffic: TLS 1.2 client signature, Stapled OCSP response signature, X.509 alternative signature, X.509 alternative key, X.509 delta certificate signature, X.509 delta certificate key, DNSSEC signature (RRSIG), DNSSEC key (DNSKEY), DNSSEC delegation (DS), TLS client certificate schemes, TLS delegated credential schemes, TLS 1.2 certificate request schemes.
In use: a peer selected or sent the algorithm. Offered: a peer listed it. Shares are of the records that carry the field.
```

The first report counts two of the nine connections, because Zeek has names for two of the hybrid groups in this capture. The extended report counts four of nine: the catalog also identifies an eFrodoKEM group from Open Quantum Safe (OQS) and one more group. The same report lists the signatures in use and on offer, among them HAETAE and AIMer from South Korea.

The `By origin` lines count the post-quantum records by the program that defined each algorithm. The `By endorsement` lines count them by the programs that approve each algorithm.

The `Unlisted identifiers` lines report code points that no catalog entry covers. For each one, `pqsee` reports the sizes of its keys and signatures and the known algorithms with the same sizes. A size match is evidence only, because two algorithms can share a size.

The folder `sovereign-results` holds the six CSV files of step 1 and five more files, `extended-*.csv`, with the counts of this report. Step 4 covers DNSSEC. [PQC signatures supported](../../CATALOG.md) lists every signature identifier in the catalog.

## 4. PQC in DNSSEC

DNSSEC signs DNS records. A zone states its signature algorithm with a number in its DNSKEY, DS, and RRSIG records. The [IANA registry](https://www.iana.org/assignments/dns-sec-alg-numbers/) has two post-quantum numbers: 18 for ML-DSA-44 and 19 for ML-DSA-44 in MTL mode. With `--extended`, `pqsee` reads these records from the DNS answers on port 53. Zeek's `dns.log` gives the number of a DNSKEY or DS record only as text, and it omits the algorithm of an RRSIG record.

The folder [`data/pqc-pcaps/dnssec`](../../data/pqc-pcaps/README.md#simulated-dnssec-zones) simulates a validating resolver that looks up names in zones signed with PQC. The capture below simulates an algorithm rollover: the zone signs every record set with ECDSA P-256 (algorithm 13) and with ML-DSA-44 (algorithm 18). The resolver asks for the DS records, the DNSKEY set, an address, and a missing name.

```console
$ pqsee analyze --extended data/pqc-pcaps/dnssec/zone-rollover-ecdsa-to-mldsa44.pcap rollover-results
Parsed 1 capture: 47 packets (39 TCP, 8 UDP, 0 tunneled, 0 other), 3 connections; wrote 0 ssl, 0 ssh, 13 dnssec and 0 x509 records to 1 hourly files
Published aggregate CSVs in rollover-results. Hourly archives analyzed: 1.
No TLS, SSH or X.509 records were found, so there is no PQC adoption to report.

Extended PQC report, 2025-12-11 (identifier catalog: 336 entries):
Signatures in use:
  DNSSEC signature (RRSIG)             3 of 7 answers                42.9%  MLDSA44 3
  DNSSEC key (DNSKEY)                  2 of 4 answers                50.0%  MLDSA44 2
  DNSSEC delegation (DS)               1 of 2 answers                50.0%  MLDSA44 1
By origin (post-quantum records; a record counts once in each measure):
  NIST             in use 6            offered 0
By endorsement (post-quantum records; a record counts once in each measure):
  CRYPTREC-draft   in use 6            offered 0
  KCMVP            in use 6            offered 0
  NIST             in use 6            offered 0
DNSSEC signature algorithms (RRSIG):
   13 ECDSAP256SHA256      4 answers, 2 zones, signatures up to 64 bytes
   18 MLDSA44              3 answers, 1 zones, signatures up to 2420 bytes  <- post-quantum
In use: a peer selected or sent the algorithm. Offered: a peer listed it. Shares are of the records that carry the field.
```

ML-DSA-44 signs 42.9% (3/7) of the signed answers. The DNSKEY answer, the address, and the denial each carry both algorithms, and the DS answer carries only the ECDSA signature of the parent zone. The DNSKEY line counts the key-signing key and the zone-signing key of each algorithm.

The capture has three TCP connections for four lookups. An ML-DSA-44 signature has 2,420 bytes, and the resolver accepts 1,232 bytes over UDP. The server therefore truncates three of the four answers, and the resolver repeats those queries over TCP.

Test deployments sign with algorithms that have no number yet. The next capture has two such zones with Falcon-512. One zone uses number 17, as the [deSEC proof of concept](https://github.com/desec-io/pqc-dnssec) does; the registry assigns 17 to the classical algorithm SM2SM3. The other zone uses the private algorithm 253, which puts a domain name before the key. The capture also has a real SM2SM3 zone and an ML-DSA-44 zone.

```console
$ pqsee analyze --extended data/pqc-pcaps/dnssec/zone-testbed-code-points.pcap testbed-results
Parsed 1 capture: 115 packets (83 TCP, 32 UDP, 0 tunneled, 0 other), 7 connections; wrote 0 ssl, 0 ssh, 28 dnssec and 0 x509 records to 1 hourly files
Published aggregate CSVs in testbed-results. Hourly archives analyzed: 1.
No TLS, SSH or X.509 records were found, so there is no PQC adoption to report.

Extended PQC report, 2025-12-11 (identifier catalog: 336 entries):
Signatures in use:
  DNSSEC signature (RRSIG)             3 of 16 answers               18.8%  MLDSA44 3
  DNSSEC key (DNSKEY)                  2 of 8 answers                25.0%  MLDSA44 2
  DNSSEC delegation (DS)               1 of 4 answers                25.0%  MLDSA44 1
By origin (post-quantum records; a record counts once in each measure):
  NIST             in use 6            offered 0
By endorsement (post-quantum records; a record counts once in each measure):
  CRYPTREC-draft   in use 6            offered 0
  KCMVP            in use 6            offered 0
  NIST             in use 6            offered 0
DNSSEC signature algorithms (RRSIG):
   17 SM2SM3               6 answers, 2 zones, signatures up to 666 bytes  <- larger than any classical algorithm: possibly post-quantum
   13 ECDSAP256SHA256      4 answers, 1 zones, signatures up to 64 bytes
   18 MLDSA44              3 answers, 1 zones, signatures up to 2420 bytes  <- post-quantum
  253 PRIVATEDNS [falcon512.alg.zone.test] 3 answers, 1 zones, signatures up to 666 bytes  <- larger than any classical algorithm: possibly post-quantum
Unlisted identifiers that may be post-quantum (in no catalog, not a known classical algorithm):
  DNSSEC signature (RRSIG)             17                       3 records  number of SM2SM3, but larger than it allows; post-quantum sized; sizes up to 666 bytes; sizes match Falcon-512, QR-UOV-3q127L10, QR-UOV-5q31L10
  DNSSEC signature (RRSIG)             253 [falcon512.alg.zone.test] 3 records  private-use algorithm number; post-quantum sized; sizes up to 666 bytes; sizes match Falcon-512, QR-UOV-3q127L10, QR-UOV-5q31L10
  DNSSEC key (DNSKEY)                  17                       2 records  number of SM2SM3, but larger than it allows; post-quantum sized; sizes up to 897 bytes; sizes match Falcon-512
  DNSSEC key (DNSKEY)                  253 [falcon512.alg.zone.test] 2 records  private-use algorithm number; post-quantum sized; sizes up to 897 bytes; sizes match Falcon-512
  DNSSEC delegation (DS)               253                      1 records  private-use algorithm number
In use: a peer selected or sent the algorithm. Offered: a peer listed it. Shares are of the records that carry the field.
```

The `Unlisted identifiers` lines report both Falcon-512 zones. A key of 897 bytes exceeds the 64 bytes of an SM2SM3 key, and the key and signature sizes match Falcon-512. The report keeps these two zones outside the PQC share, because a size match is evidence only. The file `extended-dnssec.csv` in the output folder has one row for each algorithm number and record type.

## 5. Zeek-style logs from a capture

`pqsee capture` writes the logs and skips the counts. It writes hourly archives with the file names of Zeek's log rotation, so a tool that reads a Zeek archive can read them.

```console
$ pqsee capture --extended data/pqc-pcaps/profiles/02-tls-sovereign.pcap --output capture-logs
Zeek 9 logs: 395 packets (395 TCP, 0 tunneled, 0 other), 10 connections; wrote 10 ssl, 0 ssh and 10 x509 records to 2 hourly files
$ ls capture-logs/2025-12-11
ssl.23:00:00-00:00:00.log.gz
x509.23:00:00-00:00:00.log.gz
```

Each line of a log is one JSON record with Zeek's field names. With `--extended`, a record also has fields that start with `pqsee.`, such as `pqsee.group` (the code point of the selected group) and `pqsee.client_key_share_bytes` (the size of each client key share). Without `--extended`, a record has the fields of Zeek 9, and `--zeek 8` selects the fields of Zeek 8.

## 6. Logs from Zeek 8 and Zeek 9

A site that runs Zeek can give its logs to `pqsee`. The folder [`data/zeek-logs`](../../data/zeek-logs/README.md) holds the logs that Zeek 8.0.6 and Zeek 9.0.2 wrote for the same two synthetic captures: TLS 1.3, TLS 1.2 with post-quantum certificates, and SSH. Give `pqsee` a folder with `ssl.log`, `ssh.log`, and `x509.log`. The option `--summary` prints the report, which `pqsee` prints for a capture by default.

```console
$ pqsee analyze data/zeek-logs/zeek-9.0.2 zeek-9-results --summary
Published aggregate CSVs in zeek-9-results. Hourly archives analyzed: 3.
PQC adoption, 2025-12-11 (UTC):
  TLS key exchange              6 of 11 connections         54.5%  X25519MLKEM768 3, MLKEM768 1, SecP256r1MLKEM768 1, +1 more
    completed handshakes only   5 of 10 connections         50.0%
  SSH key exchange              3 of 6 sessions             50.0%  mlkem1024nistp384-sha384 1, mlkem768x25519-sha256 1, sntrup761x25519-sha512 1
  SSH server host key           2 of 6 sessions             33.3%  ssh-mldsa-65 1, ssh-mldsa44-ed25519 1
  X.509 certificate key         3 of 5 certificates         60.0%  ML-DSA-65 1, ML-DSA-87 1, SLH-DSA-SHA2-128s 1
  X.509 certificate signature   3 of 4 certificates         75.0%  ML-DSA-87 2, SLH-DSA-SHA2-128s 1
Counts include only records that name an algorithm; certificates count once per day.
$ pqsee analyze data/zeek-logs/zeek-8.0.6 zeek-8-results
Published aggregate CSVs in zeek-8-results. Hourly archives analyzed: 3.
$ diff -r zeek-8-results zeek-9-results
```

`diff` prints nothing, so `pqsee` reports the same algorithms and counts from both Zeek versions. The logs themselves differ in two places.

| Log | Field | Zeek 8.0.6 | Zeek 9.0.2 |
|---|---|---|---|
| `x509.log` | `certificate.key_type` and `certificate.key_length` | logged for the RSA certificate only | also logged for the ML-DSA and SLH-DSA certificates |
| `ssh.log` | host key fingerprint | `host_key` | `host_key_fingerprint` |

`pqsee` takes the certificate algorithms from `certificate.key_alg` and `certificate.sig_alg`. Both Zeek versions log these two fields, so the counts do not depend on the fields that changed. [`data/zeek-logs/README.md`](../../data/zeek-logs/README.md) lists every value in the two sets of logs.

Zeek logs hold less than a capture holds. `--extended` runs on Zeek logs too, and its report lists the measures that the logs cannot supply.

## 7. Output files

The sample in [`data/sample`](../../data/sample) is the smallest input and shows each output file in a few lines. We wrote its three Zeek logs by hand: three TLS records, four SSH records, and four certificates. The quick start read the same sample with the Python file, and `pqsee` prints the same statistics.

```console
$ pqsee analyze data/sample sample-results --summary
Published aggregate CSVs in sample-results. Hourly archives analyzed: 3.
PQC adoption, 2025-01-01 (UTC):
  TLS key exchange              2 of 3 connections          66.7%  X25519MLKEM768 2
    completed handshakes only   1 of 2 connections          50.0%
  SSH key exchange              2 of 4 sessions             50.0%  mlkem768x25519-sha256 1, sntrup761x25519-sha512@openssh.com 1
  SSH server host key           1 of 4 sessions             25.0%  ssh-mldsa44 1
  X.509 certificate key         2 of 3 certificates         66.7%  2.16.840.1.101.3.4.3.17 2
  X.509 certificate signature   1 of 4 certificates         25.0%  2.16.840.1.101.3.4.3.17 1
Counts include only records that name an algorithm; certificates count once per day.
$ cat sample-results/pqc-algorithms.csv
algorithm,kex_alg,host_key_alg,curve,certificate.key_alg,certificate.sig_alg
2.16.840.1.101.3.4.3.17,0,0,0,2,1
X25519MLKEM768,0,0,2,0,0
mlkem768x25519-sha256,1,0,0,0,0
sntrup761x25519-sha512@openssh.com,1,0,0,0,0
ssh-mldsa44,0,1,0,0,0
```

### `pqc-algorithms.csv`

This file has one row for each PQC algorithm that `pqsee` found. Each column after the first counts the records that carry the algorithm in one Zeek field: `kex_alg` and `host_key_alg` from `ssh.log`, `curve` from `ssl.log`, and the two certificate fields from `x509.log`. One certificate can count in both certificate columns.

The first row shows ML-DSA-44 twice as a certificate's public key algorithm and once as its signature algorithm. The last row shows one SSH server host key. The file `algorithm-totals.csv` adds the classical algorithms and the records with a missing field.

X.509 certificates identify an algorithm with an object identifier (OID). The sample has the OID of ML-DSA-44 only. The [NIST algorithm register](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) has the full list.

| OID | Algorithm |
|---|---|
| `2.16.840.1.101.3.4.3.17` | id-ml-dsa-44 |
| `2.16.840.1.101.3.4.3.18` | id-ml-dsa-65 |
| `2.16.840.1.101.3.4.3.19` | id-ml-dsa-87 |

### `daily-adoption.csv`

This file has the adoption rate for each day and protocol, with the counts behind each rate.

```console
$ head -7 sample-results/daily-adoption.csv | cut -d, -f1-8
archive_date,hours,protocol,measure,log_records_in_scope,records_with_algorithm,pqc_records,pqc_pct_of_records_with_algorithm
2025-01-01,1,SSH,hybrid_key_exchange,4,4,2,50.000000
2025-01-01,1,SSH,host_key,4,4,1,25.000000
2025-01-01,1,TLS,hybrid_key_exchange,3,3,2,66.666667
2025-01-01,1,TLS,hybrid_key_exchange_established_only,2,2,1,50.000000
2025-01-01,1,X.509,certificate_public_key,4,3,2,66.666667
2025-01-01,1,X.509,certificate_signature,4,4,1,25.000000
```

The column `log_records_in_scope` counts all records of the protocol. The column `records_with_algorithm` counts the records that list an algorithm, and it is the denominator of the rate. After the last day, the file has a `TOTAL` row for each measure.

Hybrid TLS accounts for 66.7% (2/3) of the selected groups and 50% (1/2) of the established sessions with a recorded group. A selected group does not show that the handshake completed, so report the two rates separately.

SSH uses a hybrid key exchange in 50% (2/4) of the records, and 25% (1/4) of the sessions had a post-quantum host key. Key exchange and server authentication are two separate measurements.

### Other files

| File | Content |
|---|---|
| `algorithm-totals.csv` | Every value in each field, with the classical algorithms and the missing values |
| `ssh-host-key-summary.csv` | Daily counts of SSH connections with a PQC host key, and the count of distinct servers that presented one |
| `tls-cipher-group-pairs.csv` | TLS records by TLS version, cipher suite, and key exchange group, split by handshake completion |
| `tls-handshake-outcomes.csv` | Completed and incomplete TLS handshakes by cipher suite and key exchange group |

The files hold dates, algorithm names, and counts. They hold no addresses and no host names.

## 8. Your own captures and logs

Each run needs a new output folder. Without an output folder on the command line, `pqsee` writes to `pqsee-results`, or to a numbered folder if `pqsee-results` exists.

For a packet capture, pass a `.pcap` or `.pcapng` file, a folder of rotated capture files, or `-` for standard input. `pqsee` reads Ethernet, VLAN, MPLS, PPPoE, Linux cooked, and raw IP captures. It unwraps GRE, ERSPAN, VXLAN, Geneve, GTP-U, Teredo, and IP-in-IP tunnels. For a live interface, use `-i` as in step 2.

```sh
pqsee analyze /path/to/traffic.pcap my-capture-results
tcpdump -r /path/to/traffic.pcap -w - 'port 443 or port 22' | pqsee analyze - filtered-results
```

For Zeek logs before rotation, pass the folder that holds `ssl.log`, `ssh.log`, and `x509.log`, as in step 6. The logs must be JSON (`LogAscii::use_json=T`) with Zeek's default epoch timestamps. `pqsee` groups the records by UTC hour.

```sh
pqsee analyze /path/to/zeek-logs logs-results --summary
```

For a Zeek archive, pass the folder that holds one subfolder per day, with the name `YYYY-MM-DD`. In an archive, `pqsee` reads the hourly files with names such as `ssh.00:00:00-01:00:00.log.gz`, `ssl.00:00:00-01:00:00.log.gz`, and `x509.00:00:00-01:00:00.log.gz`. It skips every other file without a warning, so check the file names first. Start with one day: `--start` is inclusive and `--end` is exclusive. The option `--jobs` sets the count of hourly files that `pqsee` reads at once.

```sh
pqsee analyze /path/to/zeek-archive day-results --start 2025-01-01 --end 2025-01-02 --jobs 4 --summary
```

A site report needs the observation scope next to every rate: the network or sensor, the hours of coverage, the numerator, and the denominator. For a rate over several days, add the daily counts and divide the sums.

## 9. Published baselines for comparison

Two published figures give reference points for a site measurement. The two figures count different things, so keep the dates and the units with every rate.

| Sector | Baseline | Matching value in a `pqsee` report |
|---|---|---|
| Research and education, NCSA | Sowa et al. measured 0.029% hybrid adoption (6,044 of 20,556,816 OpenSSH connections) in 2023 and 2024. The exchange was sntrup761 with X25519. [NCSA study, Fig. 2](https://arxiv.org/pdf/2408.00054) | Compare SSH connections with SSH connections. The baseline divides by all OpenSSH connections, which `log_records_in_scope` in `daily-adoption.csv` matches. The `SSH key exchange` line of the report divides by the sessions that list a key exchange. |
| Industry, Cloudflare | On September 29, 2026, Cloudflare reported that about 70% of the HTTPS requests from browsers to its edge used hybrid ML-KEM. [Cloudflare measurement](https://blog.cloudflare.com/post-quantum-visibility/) | The `completed handshakes only` line is the closest local value. One TLS session can carry several requests, and local traffic includes clients that are not browsers. |

Figure 2 of the NCSA study compared its SSH baseline with about 1.78% TLS adoption at Cloudflare in the same period. For a later site measurement, select the same dates and the browser traffic filter in [Cloudflare Radar](https://radar.cloudflare.com/post-quantum), and record the period with the result. The sample of step 7 shows the arithmetic only; a site needs its own traffic to assess deployment.

## Error messages

| Message | Cause and fix |
|---|---|
| `Output already exists. Choose a new directory.` | The output folder exists. Choose a new name or remove the folder. |
| `Could not read the capture: … not a pcap or pcapng file` | The file is not a packet capture, or a tool other than gzip compressed it. |
| `Found no SSH, TLS, X.509 or DNSSEC records in 1 capture` | The capture has no traffic that `pqsee` analyzes. `pqsee` counts DNSSEC records with `--extended` only. |
| `Warning: stopped reading at a damaged or cut-off packet` | The capture ends inside a packet, for example because someone copied the file during the capture. `pqsee` keeps the packets before that point. |
| `Live capture failed: no permission to capture on eth0` | The account cannot read packets. Run `pqsee` as root or grant the capability, as in step 2. |
| `Could not read the Zeek logs: Zeek logs must be JSON, one record per line, with epoch timestamps (LogAscii::use_json=T).` | The folder holds Zeek's tab-separated logs, or JSON logs with ISO 8601 timestamps. Add `LogAscii::use_json=T` to the Zeek command, or `redef LogAscii::use_json = T;` to the site configuration. |
| `Analysis failed. Check the archive layout, time range and output permissions.` | Check that each day folder has the name `YYYY-MM-DD`, that the hourly files have the names of step 8, and that `--start` and `--end` fall inside the archive. |
