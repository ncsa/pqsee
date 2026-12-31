# PQSee in detail

This page continues [Getting started](README.md), which shows the installer, the sample Zeek logs and the live view of `pqsee`. This page covers the rest: the installation on each system, packet captures, the live view line by line, the extended report, DNSSEC, Zeek logs, the output files, and the error messages. Each section gives a command and the output that it prints.

`pqsee` is one Rust program, and it is the main program of PQSee. It parses packets itself, so it runs on a raw packet capture or a live interface with no Zeek installed.

`pqsee` reads Transport Layer Security (TLS), QUIC, X.509 certificates, Secure Shell (SSH), and DNS Security Extensions (DNSSEC). It accepts four inputs, and none of them requires Zeek on the machine that runs `pqsee`.

| Input | Example in this repository |
|---|---|
| A packet capture (`.pcap` or `.pcapng`, also gzip-compressed), a folder of captures, or packets on standard input | [`data/pqc-pcaps`](../../data/pqc-pcaps/README.md), 391 captures |
| A live network interface, as `tcpdump -i` reads it | your own machine |
| A folder of Zeek logs as Zeek writes them (`ssl.log`, `ssh.log`, and `x509.log` in JSON) | [`data/zeek-logs`](../../data/zeek-logs/README.md) from Zeek 9.0.2, and [`data/sample`](../../data/sample) |
| A Zeek archive with one folder per day and hourly `*.log.gz` files | your own archive |

We built every example in this repository from synthetic traffic or from traffic that we recorded on a loopback interface. The examples contain no real addresses.

## Install `pqsee` on Linux, macOS, or Windows

`pqsee` is one Rust program in a single executable file. At run time it needs no Zeek, no libpcap, and no other software. Its source is in [`src/pqsee-rs`](../pqsee-rs/README.md), and Cargo builds it on each system below. [rustup](https://rustup.rs) installs Cargo and the Rust toolchain. The README has [ready-made packages](../../README.md#distributions), and [routers](../../docs/ROUTERS.md) and [other platforms](../../docs/PLATFORMS.md) have their own guides.

| System | Capture files and Zeek logs | Live interface (`-i`) |
|---|---|---|
| Linux | yes | yes, as root or with the capability `cap_net_raw` |
| macOS | yes | yes, with `sudo` or with read access to `/dev/bpf*` |
| FreeBSD 14 and later (x86-64) | yes | yes, as root or with read access to `/dev/bpf` |
| OpenBSD 8.0 and NetBSD 11 (x86-64) | yes | yes, as root or with read access to `/dev/bpf` |
| Windows | yes | yes, in an elevated CMD or PowerShell window with built-in Packet Monitor |

### Linux and WSL 2

Install curl, unzip, a C compiler, and rustup. Cargo uses the C compiler as its linker. The first command below is for Debian and Ubuntu. On Fedora and Red Hat systems, use `sudo dnf install unzip gcc curl`.

```sh
sudo apt install unzip build-essential curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
```

Start in an empty folder so the extracted `pqsee/` directory has its own path. The commands below download and extract the PQSee 1.1.0 source ZIP, build `pqsee`, and add it to the `PATH` of the current shell. The last command prints the installed version.

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-source.zip -o pqsee.zip
unzip -q pqsee.zip
cd pqsee
cargo build --release --locked --manifest-path src/pqsee-rs/Cargo.toml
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

Then run the [Linux download and build commands](#linux-and-wsl-2), from `curl -fsSL` through `pqsee --version`.

A live capture reads a BPF device. Run `pqsee` with `sudo`, or use an account that can read `/dev/bpf*`. `ifconfig -l` lists the interfaces. The loopback interface is `lo0`, and the first network interface is usually `en0`.

### Windows

The [Windows quick start](README.md#1-install-pqsee-and-run-the-sample) downloads and verifies the prebuilt binary. Since version 0.3.16, that program contains the Visual C++ runtime, so it starts on a PC without the Visual C++ Redistributable. To build from source instead, install [rustup](https://rustup.rs) and accept the Visual Studio C++ build tools if prompted. Open a new Command Prompt or PowerShell window and run these commands.

```cmd
curl.exe -fsSL https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-source.zip -o pqsee.zip
tar.exe -xf pqsee.zip
cd pqsee
cargo build --release --locked --manifest-path src/pqsee-rs/Cargo.toml
```

For live capture, open **Command Prompt or PowerShell as Administrator** in the folder containing `pqsee.exe`. For the source build above, that folder is `pqsee\src\pqsee-rs\target\release`.

```cmd
.\pqsee.exe analyze -i auto --live --tui --extended --system-info --duration 300
```

`.\pqsee.exe live --duration 300` is the same command. Visit a new HTTPS site while the dashboard runs. Press `q` to finish early or wait five minutes for PQSee to write the report in the current directory. For printed updates, omit `--tui`. Omit `--duration 300` for an open-ended run. To select an adapter yourself, run `netsh interface show interface` and replace `-i auto` with a name such as `-i "Wi-Fi"` or `-i Ethernet`.

PQSee starts the built-in `pktmon.exe` for the selected adapter and reads its binary events through Event Tracing for Windows (ETW). We tested Wi-Fi and Ethernet on Windows 11. This requires a version of Packet Monitor that supports `pktmon list --json` and real-time capture. It does not require PowerShell, WSL, or Npcap. Packet Monitor captures host traffic without enabling promiscuous mode. The loopback example below is for Linux and macOS.

With a VPN such as Tailscale, `-i auto` can choose the VPN adapter, where Packet Monitor sees no packets. Choose the physical adapter instead, for example `-i Ethernet`. Traffic inside the VPN stays encrypted there.

If Packet Monitor is already running, PQSee leaves that session alone. Check `pktmon status` and wait for the session to end. Existing Packet Monitor filters can limit what you see. Some Windows builds create a temporary ETL file containing packet data. PQSee removes its temporary directory on normal exit. After a forced termination, check `pktmon status` and look for leftover `%TEMP%\pqsee-etw-*` folders.

### After the build

The example captures and logs are in the same repository. Run every command of this page from the extracted `pqsee` folder. [`src/pqsee-rs/README.md`](../pqsee-rs/README.md) describes the commands, the tests, the source layout, and a static build for a sensor without development tools.

![PQSee capturing local test traffic with PQC and classical SSH, DNSSEC, TLS and QUIC](demo/live-en0.svg)

*In this [30-second demo](demo/live-en0.gif), `pqsee` measures PQC on the loopback interface `lo0` of a Mac. The live view counts client offers and observed algorithms separately. Step 2 explains the command and the numbers.*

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
Counts include only records that name an algorithm; a certificate counts once in 24 hours.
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

Three of the seven certificates carry a post-quantum key, and six carry an ML-DSA-87 or SLH-DSA signature. The capture shows these certificates because the handshakes used TLS 1.2, which sends certificates in clear (see [X.509 certificates and signatures](../../data/pqc-pcaps/real/README.md#x509-certificates-and-signatures)). We gave the test servers post-quantum certificates on purpose, so the certificate share describes the test setup and says nothing about adoption.

The folder `capture-results` holds six files of comma-separated values (CSV). The file `pqc-algorithms.csv` has one row for each PQC algorithm in the capture, and step 7 explains every file. Each capture in [`data/pqc-pcaps`](../../data/pqc-pcaps/README.md) runs the same way.

## 2. A live PQC handshake on a network interface

Both `pqsee analyze` and `pqsee capture` accept `-i auto` to select the default IPv4 interface or, if unavailable, the default IPv6 interface. To choose a specific interface, use `-i NAME`. It captures until the time limit (`--duration`, in seconds), the packet limit (`--packets`), or Ctrl-C, and then prints the same report as in step 1. With `--live`, it also shows a live view during the capture: the PQC of each network layer, between the clients and the servers. `pqsee live` (short: `pqsee -l`) is short for `pqsee analyze -i auto --live --tui --extended --system-info`. `pqsee` reads a TPACKET_V3 ring of a packet socket on Linux, a BPF device on macOS, and [Packet Monitor on Windows](#windows). `--cidr` limits the parsing to packets to or from the networks it names, as in [a SPAN port or network tap](#a-span-port-or-network-tap).

Add `--system-info` to `analyze --live` or `capture --live` to show the local OS, kernel, CPU, interface, and TCP and UDP counts below the printed live view and in the final report. The interactive stack stays centered when system information is enabled. During replay, the machine details describe the computer running PQSee and the network counts come from the recording. PQSee leaves system information out of the CSV files, except the metadata that [`pqsee contribute`](#community-reports) writes.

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

During the capture, the second terminal shows the live view. After ten seconds, it prints the report below the view, then the session summary. We recorded this trace with PQSee 0.3.16 on macOS 27 with OpenSSL 4.1.1.

```text
$ sudo pqsee analyze -i lo0 --live --duration 10 live-results
Listening on lo0 (loopback). Stop with Ctrl-C.
PQSee 0.3.16 live · post-quantum cryptography on lo0 · 134 packets · 2 records                         00:00:10 elapsed
Started 2026-12-22 12:38:03 CST · 1 PQC record · 1/1253 unique PQC identifier used
Client offers            TCP/IP layers      share   part/all     Server Accepted Algo
                       ┏━ 4 APPLICATION ━━ kex ███░░░  50.0% ┓
                       ┃ TLS key exchange   50.0%        1/2 ┃   [pqc] X25519MLKEM768 1 [classical] x25519 1
                       ┃ X.509 signature        -        0/0 ┃   no record yet
                       ┃ X.509 public key       -        0/0 ┃   no record yet
                       ┃ session keys       50.0%        1/2 ┃   [pqc] TLS 1 [classical] TLS 1
                       ┃ SSH key exchange       -        0/0 ┃   no record yet
                       ┃ SSH host key           -        0/0 ┃   no record yet
                       ┣━ 3 TRANSPORT ━━━━━━━━━━━━━━━━━━━━━━━┫
                       ┃ TCP packets        98.5%    132/134 ┃   132 segments · 12 connections
                       ┃ UDP packets         1.5%      2/134 ┃   2 datagrams · 0 QUIC connections
                       ┣━ 2 INTERNET ━━━━━━━━━━━━━━━━━━━━━━━━┫
                       ┃ IPv4 packets                134/134 ┃   134 packets
                       ┃ IPv6 packets                  0/134 ┃   0 packets
                       ┣━ 1 LINK ━━━━━━━━━━━━━━━━━━━━━━━━━━━━┫
                       ┃ Loopback frames             134/134 ┃   134 frames · 52.3 kB · 0 without IP
                       ┃ lo0                             8/s ┃   21.4 kbit/s · promiscuous on
WIRE      latest fields┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛   hex of algorithm headers only, no keys or payload
00:00:06 L4 TLS ServerHello key_share  [pqc] X25519MLKEM768 (0x11ec)  1,124 bytes  127.0.0.1:4433
  0000  11 ec 04 60                                                               │...`                    │

───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
Settings  PQC catalog 1253 identifiers · stop after 10 s · refresh 1 s · output live-results
          unlisted identifiers that may be PQC 0
Captured 134 packets on lo0.
Parsed the live capture: 134 packets (132 TCP, 2 UDP, 0 tunneled, 0 other), 12 connections; wrote 2 ssl, 0 ssh and 0 x509 records to 1 hourly files
Published aggregate CSVs in live-results. Hourly archives analyzed: 1.
PQC adoption, 2026-12-22 (UTC):
  TLS key exchange              1 of 2 connections          50.0%  X25519MLKEM768 1
    completed handshakes only   1 of 2 connections          50.0%
Counts include only records that name an algorithm; a certificate counts once in 24 hours.

PQSee live session summary: lo0 · 00:00:10 · 134 packets · 52.3 kB · 12 TCP and 0 QUIC connections
┌──────────────────┬─────────┬───────┬─────────────────────────┐
│ Measure          │ PQC/all │ Share │ Top algorithm in use    │
├──────────────────┼─────────┼───────┼─────────────────────────┤
│ TLS key exchange │     1/2 │ 50.0% │ [pqc] X25519MLKEM768 1  │
├──────────────────┼─────────┼───────┼─────────────────────────┤
│ All records      │     1/2 │ 50.0% │ 1 unique PQC identifier │
└──────────────────┴─────────┴───────┴─────────────────────────┘
$ cat live-results/pqc-algorithms.csv
algorithm,kex_alg,host_key_alg,curve,certificate.key_alg,certificate.sig_alg
X25519MLKEM768,0,0,1,0,0
```

`pqsee` read 134 packets in 12 connections on `lo0`, and two of the connections were the TLS handshakes of this step. The hybrid group `X25519MLKEM768` protected one of the two (50%), and the report lists the classical connection in the denominator. The `WIRE` line shows the server's key share in the hybrid handshake. Your counts will differ, because other programs also use the loopback interface.

Each row summarizes one field across the capture. Client offers and observed algorithms have independent totals. For example, a TLS client can advertise PQC signature schemes even when the server signature is encrypted or uses a classical scheme. The TLS 1.2 signature row counts all visible client signature offers on the left and only visible TLS 1.2 server signatures in the middle.

The printed view and wire headers use the layer numbers below. In the [interactive dashboard](README.md#interactive-dashboard), the headings show layer names and the number keys select layers.

| TCP/IP layer | Measurements | Share on the title line |
|---|---|---|
| 4 Application | TLS, X.509, session keys, SSH and DNSSEC | TLS and SSH sessions with post-quantum keys |
| 3 Transport | QUIC key exchange, TCP and UDP packets | Post-quantum QUIC server key shares with `--extended` |
| 2 Internet | IPv4 and IPv6 packets | None |
| 1 Link | Frames, interface, packet rate and bit rate | None |

Application rows show the PQC share and the count as `part/all`. The numerator counts records with a PQC algorithm. The denominator counts all records that name an algorithm. The right column lists algorithms and their counts. The tag `[pqc]` marks a post-quantum or hybrid algorithm of the catalog, and `[classical]` marks every other named algorithm. The tag `[unlisted]` marks a code point that no table names. With `--extended`, the left column counts offers that include PQC. The QUIC row counts individual key shares. TCP and UDP show their share of all packets. The Internet and Link rows show counts and rates.

`WIRE` shows algorithm headers, and each TLS or QUIC line ends with the server. For TLS, it displays the group and key length only. In the trace above, `11 ec` identifies `X25519MLKEM768` and `04 60` specifies a key share of 1,120 bytes; the 1,124 bytes on the line above it include these four header bytes. Other fields include the SSH `kex_algorithms` list, the X.509 `signatureAlgorithm` and the first eight bytes of a DNSSEC signature record. `Settings` repeats the options of the run and the size of the catalog.

A connection enters the view when its handshake ends. `pqsee` redraws the view in place every second, and `--refresh` sets another interval in seconds. The full printed view needs a terminal of 110 columns and 40 rows. A narrower terminal clips the right column, and a shorter terminal drops the lines at the bottom. The certificate lines stay empty here, because TLS 1.3 encrypts the server certificate.

With `--extended`, the view adds the client side, the TLS 1.2 server signatures, the QUIC line, and the DNSSEC keys and signatures. The QUIC line counts the key shares of the QUIC Initial packets as they pass. The TLS lines count a QUIC handshake when its connection ends, as the report does. The recording above step 1 shows these measurements in the [interactive dashboard](README.md#interactive-dashboard).

When standard error is a file or a pipe, `pqsee` writes one line for each interval. The lines below are from a second, five-second run of this step with `2> live.log`.

```text
[00:00:01] 4 packets
[00:00:02] 54 packets; TLS key exchange 1 of 1
[00:00:03] 68 packets; TLS key exchange 1 of 1
[00:00:04] 74 packets; TLS key exchange 1 of 1
[00:00:05] 123 packets; TLS key exchange 1 of 2
```

A live capture needs the right to read packets, as the install section describes for each system. This trace uses `sudo`. An account that can read `/dev/bpf*` on macOS, or a binary with `cap_net_raw` on Linux, needs no `sudo`.

The same option reads a production interface, typically `eth0` on Linux and `en0` on macOS. The second command below writes logs in place of counts, as in step 5.

```sh
sudo pqsee analyze -i eth0 --live --system-info --duration 600 live-results
sudo pqsee capture -i eth0 --live --extended --system-info --output live-logs
```

The dashboard opens in the NEON theme when the terminal is a modern emulator with UTF-8, such as one that sets `TERM=xterm-256color` or `COLORTERM=truecolor`. Other terminals, such as the Linux console, get the classic theme. Press `v` to cycle through the classic, NEON and MATRIX themes, or start with `PQSEE_THEME=classic`, `neon` or `matrix`.

The `Algorithms Seen` panel counts the classical algorithms in use by their priority in the U.S. guidance of December 30, 2026, and the sovereign PQC:

| Row | Algorithms |
|---|---|
| `Mitigate now` | DSA, RSA and Diffie-Hellman under 2,048 bits, curves under 224 bits |
| `Quickly` | P-256, X25519, Ed25519 and the other curves except P-384 and P-521 |
| `After 2028` | P-384, P-521, and RSA and Diffie-Hellman of 2,048 bits or more |
| `Size not known` | RSA, Diffie-Hellman or ECDSA in a record that does not show the size or the curve |
| `Sovereign PQC` | Post-quantum algorithms of national programs and research in Asia, of the 167 identifiers in the [catalog](../../CATALOG.md) |

Each algorithm counts once, so `x25519` in TLS and `curve25519-sha256` in SSH are both X25519. A hybrid counts as PQC only. A zero does not cover what PQSee cannot read: VPN key exchanges other than IKEv2 and WireGuard, these two without `--extended`, and pairing-based cryptography. A tall terminal also shows the PQC identifiers seen of each type.

The sovereign row turns bold orange when the count is above zero, and the top line of the dashboard adds a bold orange `SOVEREIGN PQC` marker with the count (`SOV` in a narrow terminal). Press `d` once to list the algorithms of the selected row, again to list those of each priority, and a third time to list each sovereign PQC algorithm with its origin, type and record count. The next press closes the list. To see the row in a replay, run `pqsee analyze data/pqc-pcaps/profiles/02-tls-sovereign.pcap --live --tui --extended`.

We recorded the 30-second demo above step 1 with PQSee 0.3.13 in the NEON theme on the Mac’s loopback interface. The catalog of that version had 935 PQC identifiers, so the recording shows that number.

```sh
sudo env PQSEE_THEME=neon pqsee analyze -i lo0 --live --tui --extended --refresh 0.3 --duration 30 test-traffic
```

Over local sockets, we replayed the TLS, SSH and DNSSEC handshakes of [`real-handshakes.pcap`](../../data/pqc-pcaps/real/README.md), ML-DSA-44 DNSSEC answers from the sample captures, one [SMAUG-T5 handshake](../../data/pqc-pcaps/tls13-key-exchange/0xFE4B-smaug-t5-kpqc-oqs-provider-fork.pcap), and QUIC handshakes that we had recorded with public web servers. The final view shows PQC in 60 of 139 records (43.2%). These counts reflect the mix we chose for the test.

- Four of seven SSH key exchanges were hybrid: ML-KEM-768 with X25519 (two) or P-256 (one), and sntrup761 with X25519 (one). The other three used Curve25519, ECDH P-256 and Diffie-Hellman group 14.
- Eight of 17 DNSSEC signatures used ML-DSA-44, and the rest were classical. The DNSKEY row counts individual keys, so its total differs from the signature count.
- The final live view shows 17 TLS key exchanges using X25519MLKEM768, one using SMAUG-T5 and 48 using x25519 or secp384r1. In many classical ones, the client offered X25519MLKEM768 and the server chose x25519, so **UPGRADE TARGETS** names those servers.
- SMAUG-T5 is one of the algorithms that South Korea's KpqC competition selected. It turns on the orange `SOVEREIGN PQC` marker, and the third press of `d` lists it with its origin.
- Seven of 15 QUIC connections used X25519MLKEM768 and eight used X25519. The QUIC row shows 46.7% PQC use.

`pqsee` reads Ethernet, loopback, and raw IP interfaces. It keeps the records in temporary files until the capture ends, so set a limit for an unattended run.

### A SPAN port or network tap

On every system but Windows, `pqsee` reads a switch SPAN (mirror) port or a network tap like any other interface. Connect the mirror to a spare interface, bring it up without an IP address, and capture on it.

```sh
sudo ip link set eth1 up
sudo pqsee analyze -i eth1 --live --tui --extended span-results
```

Promiscuous mode is on by default on these systems, so the interface keeps frames addressed to other machines. `--no-promiscuous` turns it off. The decoder removes 802.1Q and QinQ VLAN tags, MPLS labels, GRE, ERSPAN types I to III, VXLAN, Geneve and MikroTik's TZSP. Remote SPAN (RSPAN or ERSPAN) and cloud traffic mirroring therefore reach the inner TLS, QUIC and SSH connections. The live view counts these packets as tunneled.

- **Mirror both directions.** The client's offer and the server's choice travel in opposite directions. Configure the SPAN session to copy both received and transmitted traffic. Otherwise, key exchanges appear incomplete.
- **Not Windows.** [Packet Monitor on Windows](#windows) captures with promiscuous mode off, so it never receives frames that the mirror sends to other machines. WSL 2 sees only its own virtual network.
- **Busy links.** `pqsee` parses packets in a single process. On Linux it reads them from a 128 MiB ring that it shares with the kernel, and the live view shows how many packets the kernel dropped. It tracks at most 1,000,000 TCP and 1,000,000 QUIC connections; `--max-connections` sets a lower limit where memory is short. [PQSee limits on busy links](../../docs/LIMITS.md) gives the numbers.
- **Little memory.** `--lite` captures without the ring, with a 1 MiB queue, and tracks 5,000 connections each for TCP and QUIC. It drops packets sooner on a busy link. See [Small machines and routers](../../docs/LIMITS.md#small-machines-and-routers).
- **Only your networks.** `--cidr 141.142.0.0/16,192.17.0.0/16` parses only packets to or from those networks and counts the others as skipped. To keep the other packets in the kernel, pipe a filtered `tcpdump` into `pqsee`, as [LIMITS.md](../../docs/LIMITS.md#filtering-in-the-kernel-on-a-high-volume-interface) shows.
- **Faster than PQSee reads.** Write rotating captures with `tcpdump` and analyze the folder, or pipe `tcpdump` into `pqsee`.

```sh
sudo pqsee analyze -i eth1 --live --cidr 141.142.0.0/16,192.17.0.0/16 span-results
sudo tcpdump -i eth1 -w '/data/span-%Y%m%d%H%M.pcap' -G 300
pqsee analyze /data/ span-results
sudo tcpdump -i eth1 -w - | pqsee analyze - span-results
```

A SPAN port carries other people's traffic. Contribute a [community report](#community-reports) only if you may publish measurements of that network. The report's link speed is that of the mirror interface, not that of the mirrored link.

### A capture file in the live view

`--live` also accepts a capture file, a folder of captures, or packets on standard input. `pqsee` then replays the packets at the pace of their time stamps and shows the same view. A replay needs no `sudo`, so it suits a demonstration or a capture from another machine.

```sh
pqsee analyze data/pqc-pcaps/real/real-handshakes.pcap --live --extended --speed 4 replay-results
```

`--speed` sets the pace of the replay. With `--speed 4`, four seconds of the capture pass in each second, and `--speed 0` reads the file without a pause. A pause in the capture lasts at most two seconds in the replay, so an idle hour in a capture does not stop the view. Ctrl-C stops the replay, and `pqsee` still prints the report for the packets that it read.

The view of a replay differs from the view of an interface in three places. The lines below are from the command above.

```text
PQSee 0.3.16 live · replay of real-handshakes.pcap · 2,294 packets · 115 records        00:04:25 capture time
                       ┃ capture file                    3/s ┃   4.8 kbit/s · replay at 4x
Settings  PQC catalog 1253 identifiers · replay at 4x · refresh 1 s · extended fields · output replay-results
```

The title line gives the file name, and its clock shows the time in the capture: 4 minutes and 25 seconds for this file. The line of layer 1 reads `capture file`, and `pqsee` calculates its two rates over the capture time. `Settings` gives the pace in place of the stop condition. The report and the CSV tables are the same with and without `--live`.

## 3. Algorithms and fields that Zeek does not log

By default, `pqsee` records the fields that Zeek 9 records, so a site without Zeek can compare its numbers with a site that runs Zeek. The option `--extended` adds more fields, most of which Zeek does not log.

What PQSee shows that the default logs of Zeek 9.0.2 do not:

- **Algorithm names.** Zeek writes many draft, vendor and national TLS groups as `unknown-N`, and leaves a certificate signature blank when its OpenSSL does not know the algorithm. The logs of PQSee keep the number, or the OID with `--extended`, and its reports name the algorithm from the catalog.
- **SSH.** The host key fingerprint and the login outcome for key exchanges that Zeek does not know, such as FrodoKEM.
- **Certificates.** The key type and length of ML-KEM keys, and certificates that OpenSSL rejects.
- **With `--extended`.** The algorithms that TLS and SSH clients offer, the signature that a TLS 1.2 server makes, certificates with a second (alternative) key, DNSSEC algorithms, the key exchange of IPsec VPNs (IKEv2) and of WireGuard, also as Tailscale and NetBird use it, and the algorithms of a TLS connection whose SYN-ACK is missing from the capture. For TLS client offers, Zeek has the optional policy `ssl-log-ext`.

TLS after STARTTLS, for example in SMTP, is the other way around: Zeek logs it, and PQSee does so only with `--extended`.

`pqsee` identifies each code point with a catalog of 1,334 entries (1,299 PQC and 35 classical), which covers experimental code points and the algorithms of national programs outside NIST. `--catalog FILE` replaces the built-in catalog with your own copy of [`pqc-identifiers.csv`](../pqsee-rs/data/pqc-identifiers.csv). The extended tables then use only your catalog. The enriched tables and `transition-status.csv` use it together with the fixed list of the default counts.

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
Counts include only records that name an algorithm; a certificate counts once in 24 hours.

Extended PQC report, 2025-12-11 (identifier catalog: 1334 entries):
Signatures in use:
  TLS 1.2 server signature             1 of 5 handshakes             20.0%  haetae2 (KpqC oqs-provider fork) 1
  X.509 certificate signature          8 of 10 certificates          80.0%  ML-DSA-65 2, haetae2 (Bouncy Castle) 2, aimer128f (Bouncy Castle) 2, +2 more
  X.509 certificate key                8 of 10 certificates          80.0%  haetae2 (Bouncy Castle) 2, qruov1q127L3v156m54 (Bouncy Castle 1.85-1.87) 1, aimer128f (Bouncy Castle) 1, +4 more
Signatures offered:
  TLS client signature schemes         3 of 10 handshakes            30.0%  haetae2 (KpqC oqs-provider fork) 2, aimer128f (KpqC oqs-provider fork) 2, qruov1q31l10shake (OQS) 1
Key exchange in use:
  TLS key exchange                     4 of 9 handshakes             44.4%  X25519MLKEM768 1, curveSM2MLKEM768 1, x25519_efrodo640aes (OQS) 1, +1 more
Key exchange offered:
  TLS client groups                    4 of 10 handshakes            40.0%  X25519MLKEM768 1, curveSM2MLKEM768 1, x25519_efrodo640aes (OQS) 1, +1 more
  TLS client key shares                4 of 4 handshakes            100.0%  X25519MLKEM768 1, curveSM2MLKEM768 1, x25519_efrodo640aes (OQS) 1, +1 more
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
  X.509 certificate signature          1.2.643.99.1             1 record  OID under the Russia arc; post-quantum sized; sizes up to 16376 bytes; sizes match Hypericum_b_128_20
  X.509 certificate key                1.2.643.99.1             1 record  OID under the Russia arc; sizes up to 64 bytes
None in this traffic: TLS 1.2 client signature, Stapled OCSP response signature, X.509 alternative signature, X.509 alternative key, X.509 delta certificate signature, X.509 delta certificate key, DNSSEC signature (RRSIG), DNSSEC key (DNSKEY), DNSSEC delegation (DS), TLS client certificate schemes, TLS delegated credential schemes, TLS 1.2 certificate request schemes.
In use: a peer selected or sent the algorithm. Offered: a peer listed it. Shares are of the records that carry the field.
```

The first report counts two of the nine connections, because Zeek has names for two of the hybrid groups in this capture. The extended report counts four of nine: the catalog also identifies an eFrodoKEM group from Open Quantum Safe (OQS) and one more group. The same report lists the signatures in use and on offer, among them HAETAE and AIMer from South Korea.

The `By origin` lines count the post-quantum records by the program that defined each algorithm. The `By endorsement` lines count them by the programs that approve each algorithm.

The `Unlisted identifiers` lines report code points that no catalog entry covers. For each one, `pqsee` reports the sizes of its keys and signatures and the known algorithms with the same sizes. A size match is evidence only, because two algorithms can share a size.

The folder `sovereign-results` holds the six CSV files of step 1 and six more files, `extended-*.csv`, with the counts of this report. Step 4 covers DNSSEC and IPsec VPNs. [PQC signatures supported](../../CATALOG.md) lists every signature identifier in the catalog, with its [limitations and assumptions](../../CATALOG.md#limitations-and-assumptions).

## 4. PQC in DNSSEC and IPsec VPNs

DNSSEC signs DNS records. A zone states its signature algorithm with a number in its DNSKEY, DS, and RRSIG records. The [IANA registry](https://www.iana.org/assignments/dns-sec-alg-numbers/) has two post-quantum numbers: 18 for ML-DSA-44 and 19 for ML-DSA-44 in MTL mode. With `--extended`, `pqsee` reads these records from the DNS answers on ports 53 and 5353. Zeek's `dns.log` gives the number of a DNSKEY or DS record only as text, and it omits the algorithm of an RRSIG record.

The folder [`data/pqc-pcaps/dnssec`](../../data/pqc-pcaps/README.md#simulated-dnssec-zones) simulates a validating resolver that looks up names in zones signed with PQC. The capture below simulates an algorithm rollover: the zone signs every record set with ECDSA P-256 (algorithm 13) and with ML-DSA-44 (algorithm 18). The resolver asks for the DS records, the DNSKEY set, an address, and a missing name.

```console
$ pqsee analyze --extended data/pqc-pcaps/dnssec/zone-rollover-ecdsa-to-mldsa44.pcap rollover-results
Parsed 1 capture: 47 packets (39 TCP, 8 UDP, 0 tunneled, 0 other), 3 connections; wrote 0 ssl, 0 ssh, 13 dnssec and 0 x509 records to 1 hourly files
Published aggregate CSVs in rollover-results. Hourly archives analyzed: 1.
No TLS, SSH or X.509 records were found, so this summary has nothing to count.

Extended PQC report, 2025-12-11 (identifier catalog: 1334 entries):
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
   18 MLDSA44              3 answers, 1 zone, signatures up to 2420 bytes  <- post-quantum
In use: a peer selected or sent the algorithm. Offered: a peer listed it. Shares are of the records that carry the field.
```

ML-DSA-44 signs 42.9% (3/7) of the signed answers. The DNSKEY answer, the address, and the denial each carry both algorithms, and the DS answer carries only the ECDSA signature of the parent zone. The DNSKEY line counts the key-signing key and the zone-signing key of each algorithm.

The capture has three TCP connections for four lookups. An ML-DSA-44 signature has 2,420 bytes, and the resolver accepts 1,232 bytes over UDP. The server therefore truncates three of the four answers, and the resolver repeats those queries over TCP.

Test deployments sign with algorithms that have no number yet. The next capture has two such zones with Falcon-512. One zone uses number 17, as the [deSEC proof of concept](https://github.com/desec-io/pqc-dnssec) does; the registry assigns 17 to the classical algorithm SM2SM3. The other zone uses the private algorithm 253, which puts a domain name before the key. The capture also has a real SM2SM3 zone and an ML-DSA-44 zone.

```console
$ pqsee analyze --extended data/pqc-pcaps/dnssec/zone-testbed-code-points.pcap testbed-results
Parsed 1 capture: 115 packets (83 TCP, 32 UDP, 0 tunneled, 0 other), 7 connections; wrote 0 ssl, 0 ssh, 28 dnssec and 0 x509 records to 1 hourly files
Published aggregate CSVs in testbed-results. Hourly archives analyzed: 1.
No TLS, SSH or X.509 records were found, so this summary has nothing to count.

Extended PQC report, 2025-12-11 (identifier catalog: 1334 entries):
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
   13 ECDSAP256SHA256      4 answers, 1 zone, signatures up to 64 bytes
   18 MLDSA44              3 answers, 1 zone, signatures up to 2420 bytes  <- post-quantum
  253 PRIVATEDNS [falcon512.alg.zone.test] 3 answers, 1 zone, signatures up to 666 bytes  <- larger than any classical algorithm: possibly post-quantum
Unlisted identifiers that may be post-quantum (in no catalog, not a known classical algorithm):
  DNSSEC signature (RRSIG)             17                       3 records  number of SM2SM3, but larger than it allows; post-quantum sized; sizes up to 666 bytes; sizes match Falcon-512, QR-UOV-3q127L10, QR-UOV-5q31L10
  DNSSEC signature (RRSIG)             253 [falcon512.alg.zone.test] 3 records  private-use algorithm number; post-quantum sized; sizes up to 666 bytes; sizes match Falcon-512, QR-UOV-3q127L10, QR-UOV-5q31L10
  DNSSEC key (DNSKEY)                  17                       2 records  number of SM2SM3, but larger than it allows; post-quantum sized; sizes up to 897 bytes; sizes match Falcon-512
  DNSSEC key (DNSKEY)                  253 [falcon512.alg.zone.test] 2 records  private-use algorithm number; post-quantum sized; sizes up to 897 bytes; sizes match Falcon-512
  DNSSEC delegation (DS)               253                      1 record  private-use algorithm number
In use: a peer selected or sent the algorithm. Offered: a peer listed it. Shares are of the records that carry the field.
```

The `Unlisted identifiers` lines report both Falcon-512 zones. A key of 897 bytes exceeds the 64 bytes of an SM2SM3 key, and the key and signature sizes match Falcon-512. The report keeps these two zones outside the PQC share, because a size match is evidence only. The file `extended-dnssec.csv` in the output folder has one row for each algorithm number and record type.

### IPsec VPNs

IPsec VPNs agree on their keys with IKEv2. The first exchange of a tunnel is not encrypted and lists the algorithms, so a monitor can see whether a VPN uses ML-KEM. Zeek has no parser for IKE. With `--extended`, `pqsee` reads this exchange on UDP ports 500 and 4500, writes an `ike` log with one record for each negotiation that the responder accepted, and adds it to the report.

A hybrid tunnel first does a classical key exchange and then an additional one ([RFC 9370](https://www.rfc-editor.org/rfc/rfc9370)) with ML-KEM. IANA assigned [35, 36 and 37](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml) to ML-KEM-512, ML-KEM-768 and ML-KEM-1024. strongSwan 6.1.0 made the capture below, one of nine in [`data/ikev2-pcaps`](../../data/ikev2-pcaps/README.md).

```console
$ pqsee analyze --extended data/ikev2-pcaps/hybrid-768.pcap vpn-results
Parsed 1 capture: 7 packets (0 TCP, 7 UDP, 0 tunneled, 0 other), 1 connections; wrote 0 ssl, 0 ssh, 1 ike and 0 x509 records to 1 hourly files
Published aggregate CSVs in vpn-results. Hourly archives analyzed: 1.
No TLS, SSH or X.509 records were found, so this summary has nothing to count.

Extended PQC report, 2026-12-31 (identifier catalog: 1334 entries):
Key exchange in use:
  IKEv2 key exchange                   1 of 1 negotiations          100.0%  ML-KEM-768 1
Key exchange offered:
  IKEv2 initiator key exchanges        1 of 1 negotiations          100.0%  ML-KEM-768 1
By origin (post-quantum records; a record counts once in each measure):
  NIST             in use 1            offered 1
By endorsement (post-quantum records; a record counts once in each measure):
  CRYPTREC         in use 1            offered 1
  KCMVP            in use 1            offered 1
  NIST             in use 1            offered 1
IKEv2 key exchanges of VPN tunnels (the additional ones run encrypted):
  ecp384 + ML-KEM-768                  1 negotiation
None in this traffic: DNSSEC signature (RRSIG), DNSSEC key (DNSKEY), DNSSEC delegation (DS).
In use: a peer selected or sent the algorithm. Offered: a peer listed it. Shares are of the records that carry the field.
```

The file `extended-ike.csv` has one row for each combination of key exchanges, with its [transition priority](#transition-statuscsv). The column `both_support_ppk` says `yes`, `no` or `unknown`: whether both sides support a post-quantum preshared key ([RFC 8784](https://www.rfc-editor.org/rfc/rfc8784)), an older way to protect a VPN that needs no ML-KEM. `no` means that at least one side does not support it. It is `unknown` when the capture does not show enough to tell, for example when it lacks one side of the exchange. Whether they used the key is encrypted, so these tunnels do not count as PQC. [Limits](../../docs/LIMITS.md#ikev2-ipsec-vpns) lists what else a monitor cannot see.

### WireGuard, Tailscale and NetBird

WireGuard does not negotiate algorithms. Its version fixes them, and no message names them. With `--extended`, `pqsee` tells the cipher suite from the type and the size of the two handshake messages, on any UDP port:

| Handshake | Initiation and response | Cipher suite in the `wireguard` log | Key exchange |
|---|---|---|---|
| WireGuard, NetBird, Tailscale before 1.106 | 148 and 92 bytes | `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` | `x25519` |
| Tailscale 1.106 and later, on both sides | 1,348 and 1,196 bytes | `Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s` | `X25519MLKEM768` |

Both encrypt with ChaCha20-Poly1305 and hash with BLAKE2s. The larger messages carry an ML-KEM-768 key and ciphertext, as in [Tailscale's version of WireGuard](https://github.com/tailscale/wireguard-go). WireGuard sends no identifier for the key exchange, so `pqsee` writes the name that the same combination has in TLS. The columns `status` and `value` of the extended tables are then those of the TLS group; Tailscale's handshake itself is not a standard.

Two Tailscale 1.106.6 clients made the capture below, one of five in [`data/wireguard-pcaps`](../../data/wireguard-pcaps/README.md).

```console
$ pqsee analyze --extended data/wireguard-pcaps/tailscale-hybrid.pcap wireguard-results
Published aggregate CSVs in wireguard-results. Hourly archives analyzed: 1.
No TLS, SSH or X.509 records were found, so this summary has nothing to count.

Extended PQC report, 2026-12-31 (identifier catalog: 1334 entries):
Key exchange in use:
  WireGuard key exchange               2 of 2 handshakes            100.0%  X25519MLKEM768 2
By origin (post-quantum records; a record counts once in each measure):
  NIST             in use 2            offered 0
By endorsement (post-quantum records; a record counts once in each measure):
  CRYPTREC         in use 2            offered 0
  KCMVP            in use 2            offered 0
  NIST             in use 2            offered 0
WireGuard key exchanges (a preshared key, which can add post-quantum protection, is not visible):
  X25519MLKEM768                       2 handshakes, Tailscale
None in this traffic: DNSSEC signature (RRSIG), DNSSEC key (DNSKEY), DNSSEC delegation (DS).
In use: a peer selected or sent the algorithm. Offered: a peer listed it. Shares are of the records that carry the field.
```

The file `extended-wireguard.csv` has one row for each combination of product, peer discovery, cipher suite and key exchange, with its [transition priority](#transition-statuscsv).

- `product` is `Tailscale` when its larger messages, its mark for a repeated handshake or its discovery messages show it. It is empty otherwise.
- `peer_discovery` is `disco` for Tailscale's discovery messages and `ICE` for the STUN messages that NetBird sends between two peers. Other products use ICE too, so `ICE` alone does not prove NetBird.

**`x25519` does not prove that a tunnel lacks post-quantum protection.** WireGuard can mix in a preshared key, and no message shows whether it does. NetBird puts the result of its [ML-KEM or Rosenpass exchange](https://docs.netbird.io/client/post-quantum-cryptography) there. These tunnels count as `x25519`, and [Limits](../../docs/LIMITS.md#wireguard-tailscale-and-netbird) lists what else a monitor cannot see.

## 5. Zeek-style logs from a capture

`pqsee capture` writes the logs and skips the counts. It writes hourly archives with the file names of Zeek's log rotation, so a tool that reads a Zeek archive can read them.

```console
$ pqsee capture --extended data/pqc-pcaps/profiles/02-tls-sovereign.pcap --output capture-logs
PQSee native logs: 395 packets (395 TCP, 0 tunneled, 0 other), 10 connections; wrote 10 ssl, 0 ssh and 10 x509 records to 2 hourly files
$ ls capture-logs/2025-12-11
ssl.23:00:00-00:00:00.log.gz
x509.23:00:00-00:00:00.log.gz
```

Each line of a log is one JSON record with Zeek's field names. With `--extended`, a record also has fields that start with `pqsee.`, such as `pqsee.group` (the code point of the selected group) and `pqsee.client_key_share_bytes` (the size of each client key share). Without `--extended` and without a `--zeek` flag, a record is PQSee's own reading: it names ML-KEM certificate keys, accepts certificates OpenSSL rejects, and infers SSH authentication for key exchanges Zeek does not know. `--local-net NETWORK` names a local network besides the private ones, for the direction in `ssh.log`. `--zeek 9` selects the fields and blind spots of Zeek 9 exactly.

## 6. Logs from Zeek

A site that runs Zeek can give its logs to `pqsee`. The folder [`data/zeek-logs`](../../data/zeek-logs/README.md) holds the logs that Zeek 9.0.2 wrote for two synthetic captures: TLS 1.3, TLS 1.2 with post-quantum certificates, and SSH. Give `pqsee` a folder with `ssl.log`, `ssh.log`, and `x509.log`. The option `--summary` prints the report, which `pqsee` prints for a capture by default.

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
Counts include only records that name an algorithm; a certificate counts once for each log record.
```

`pqsee` takes the certificate algorithms from `certificate.key_alg` and `certificate.sig_alg`. [`data/zeek-logs/README.md`](../../data/zeek-logs/README.md) lists the values in the logs. PQSee is tested with Zeek 9.

Zeek logs hold less than a capture holds. `--extended` runs on Zeek logs too, and its report lists the measures that the logs cannot supply.

## 7. Output files

The file names and columns below stay the same in each 1.x release; [what stays stable](../../docs/STABILITY.md) has the details.

The sample in [`data/sample`](../../data/sample) is the smallest input and shows each output file in a few lines. We wrote its three Zeek logs by hand: three TLS records, four SSH records, and four certificates. [Getting started](README.md) analyzes the same sample with the installer's `sample` mode.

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
Counts include only records that name an algorithm; a certificate counts once for each log record.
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

The column `log_records_in_scope` counts all records of the protocol. The column `records_with_algorithm` counts the records that list an algorithm, and it is the denominator of the rate. The ninth column, `pqsee_full_log_matches`, is a cross-check: it counts the log lines that contain any known PQC name, so it can exceed the PQC records. After the last day, the file has a `TOTAL` row for each measure.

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

### `transition-status.csv`

On December 30, 2026, NIST published [new transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines), and five U.S. agencies [named the algorithms to replace first](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography). This file gives the priority of each algorithm in the records, and the report prints the same priorities after the adoption lines. The other examples on this page leave these lines out.

The recommendations are based on version 0.1.0 of NIST's [status data](https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.json) and on the joint statement of the agencies. That data does not list X25519, X448, secp256k1, Brainpool or SM2 curves, so their priority comes from the joint statement.

```console
Transition priority under the U.S. guidance (NIST, NSA, CISA) of 2026-12-30:
  Transition quickly        SSH host key           ssh-ed25519 3
                            SSH key exchange       curve25519-sha256 1
                            TLS key exchange       x25519 1
  Deprecated after 2028     SSH key exchange       diffie-hellman-group14-sha256 1
  Not determined            certificate signature  ecdsa-with-SHA256 2
                            certificate key        RSA, size not logged 1
                            certificate signature  sha256WithRSAEncryption 1
  PQC, not a NIST standard  SSH key exchange       sntrup761x25519-sha512@openssh.com 1
PQSee reads VPN key exchanges only for IKEv2 and WireGuard, with --extended. It does not read IKEv1 or detect pairing-based cryptography.
```

| `transition` | Meaning |
|---|---|
| `mitigate-immediately` | NIST disallows it now, or the agencies name it as most vulnerable: DSA, RSA and Diffie-Hellman under 2,048 bits, curves under 224 bits |
| `transition-quickly` | Deprecated now and disallowed after 2027, or named by the agencies: P-256, X25519, Ed25519 and the other curves except P-384 and P-521. NIST also deprecates the binary curves of 409 and 571 bits now, but disallows them after 2032 |
| `deprecated-after-2028` | Acceptable through 2028: P-384, P-521, and RSA and Diffie-Hellman of 2,048 bits or more |
| `not-determined` | The record does not show the size or the curve that decides, or no rule lists the algorithm |
| `post-quantum-not-nist` | Post-quantum, without a NIST-standardized component, such as `sntrup761x25519-sha512` |
| `post-quantum` | Post-quantum or hybrid with a NIST-standardized algorithm, such as `X25519MLKEM768` |

The priority does not change the PQC counts. A certificate key is listed by its curve or size, so P-256 and P-384 certificates are separate. The signature on a certificate is made with the issuer's key, whose curve and size the record does not show. The rules and their sources are in [`transition-rules.csv`](../pqsee-rs/data/transition-rules.csv), and the column `rules_date` gives their date, because NIST revises its dates. In the live view, press `d` for the priority of each algorithm in a row, or `t` for the priority of what each server chose, on a terminal at least 95 columns wide.

This table does not cover VPN key exchanges. With `--extended`, `extended-ike.csv` has the priority of each IKEv2 key exchange, also of groups 22, 23 and 24, and `extended-wireguard.csv` that of each WireGuard key exchange. PQSee does not read IKEv1 or detect pairing-based cryptography.

### Tables by network, domain and port

`pqsee analyze` with `--enrich` writes six more tables. `pqsee enrich INPUT OUTPUT` writes only these tables from a Zeek archive.

```sh
pqsee analyze /path/to/zeek-logs enriched-results --summary --enrich
```

| File | Records by |
|---|---|
| `network-prefixes.csv` | /16 network prefix of the clients and servers |
| `domains.csv` | registered domain, such as `example.org` or `example.co.nz`, by the registry suffixes of the [Public Suffix List](https://publicsuffix.org/), with international names in their DNS form, such as `xn--bcher-kva.example`; a name whose registered domain is written with separate accents or wide letters is under `(other)` for certificates and left out for TLS connections; names below a hosting service, such as `github.io`, count as one domain |
| `asn-adoption.csv` | network number (ASN), from an offline [ip2asn](https://iptoasn.com/) table given with `--asn-tsv FILE`; if ranges overlap, the smallest one counts, and of two equal ones the later row; an address whose range has the number 0 belongs to no network; without a table, TLS is left out and SSH names only a few large networks |
| `ports-services.csv` | port and service |
| `ssh-versions.csv` | SSH software version; `pqc_pct` is the share of all sessions, also those that agreed on no algorithm |
| `tls-readiness.csv` | session resumption, by domain; `resumed_pct` is the share of the records that say whether they resumed a session, and `records` also counts the others; the certificate size column always says `(unknown)`, because Zeek logs do not give it |

The first four tables end with a `transition` column, the priority of the algorithm in that row.

These tables name networks and domains, so review them before you share them. A prefix, domain or ASN with fewer than 50 records goes into an `Other` row, and `tls-readiness.csv` leaves such a domain out; `--min-count` changes that number. A connection between two addresses of one network counts once toward that number and once in `asn-adoption.csv`, while `network-prefixes.csv` lists it for the client and for the server. `pqsee enrich` also takes `--top-asns` and `--top-domains` (networks and domains kept, 50 each, besides the `Other` rows), `--edu-only` (research and education networks and `.edu` domains; the prefix and port tables stay empty, and `ssh-versions.csv` still covers all sessions) and `--us-only` (networks that the table places in the United States, so it needs `--asn-tsv`). A log line that is not JSON or not valid UTF-8 stops the run with an error. If a folder holds a log two times, for example compressed and not, PQSee reads it once and gives a warning. PQSee keeps these tables on your computer, and `pqsee contribute` does not write them.

### Community reports

PQSee keeps every result on your computer. Only `pqsee contribute` (short: `pqsee -c`) sends anything: it measures for 300 seconds, adds `community-pqc-adoption-<id>.csv` and `community-pqc-adoption-<id>-metadata.csv` to the output folder, and sends both to the PQSee intake service. Besides the algorithm counts, the two files hold the OS, kernel, CPU, link speed, and the network (ASN) and city-level location from IPinfo, which sees your public IP address. They hold no addresses, host names or packets. Stopping early with `q` or Ctrl-C still sends the report of the traffic so far. If the upload fails, PQSee opens the [intake page](https://ncsa.github.io/pqsee/intake/) with the report filled in. It then exits with status 3, as it does when the capture had no TLS, SSH or X.509 record to report. The [community guide](../../community-pqc-adoption/README.md) lists every column. To contribute from each node of a Kubernetes cluster, use the [node agent](../../deploy/k8s/README.md).

## 8. Your own captures and logs

Each run needs a new output folder. Without an output folder on the command line, `pqsee` writes to `pqsee-results`, or to a numbered folder if `pqsee-results` exists.

For a packet capture, pass a `.pcap` or `.pcapng` file, a folder of capture files, or `-` for standard input. `pqsee` reads several files together, in the order of their packet times. Files that follow each other, as `tcpdump` writes them with `-C` or `-G`, count as one capture, so a connection can go on in the next file. Files of the same time, for example from two sensors, keep separate connections; a connection that both sensors saw counts twice. A file follows another one if it starts after its end, or up to 10 milliseconds before, within the last tenth of its time. Read captures of two sensors in separate runs if one starts only when the other ends. If each file holds one direction of the traffic, join them first with `mergecap`. Packets without a time are left out with a warning. `pqsee` reads Ethernet, VLAN, MPLS, PPPoE, Linux cooked, and raw IP captures. It unwraps GRE, ERSPAN, VXLAN, Geneve, GTP-U, Teredo, and IP-in-IP tunnels. For a live interface, use `-i` as in step 2.

```sh
pqsee analyze /path/to/traffic.pcap my-capture-results
tcpdump -r /path/to/traffic.pcap -w - 'port 443 or port 22' | pqsee analyze - filtered-results
```

For Zeek logs before rotation, pass the folder that holds `ssl.log`, `ssh.log`, and `x509.log`, as in step 6. The logs must be JSON (`LogAscii::use_json=T`) with Zeek's default epoch timestamps. `pqsee` groups the records by UTC hour.

```sh
pqsee analyze /path/to/zeek-logs logs-results --summary
```

A folder can hold more than one kind of input. `pqsee` then reads only one, so that no connection counts twice: the hourly archives first, then packet captures, then logs before rotation. It prints a warning about the others.

For a Zeek archive, pass the folder that holds one subfolder per day, with the name `YYYY-MM-DD`. The files need the [names below](#file-names-of-zeek-logs). Start with one day: `--start` is inclusive and `--end` is exclusive. The option `--jobs` sets the count of hourly files that `pqsee` reads at once.

```sh
pqsee analyze /path/to/zeek-archive day-results --start 2025-01-01 --end 2025-01-02 --jobs 4 --summary
```

### Prepare the input files

Put the logs or captures into one folder of their own, or mount the directory that holds them, before you run `pqsee`. PQSee assumes that this folder is self-contained:

- **It holds the files themselves.** PQSee does not support symbolic links (soft links) or hard links, to files or to folders. A linked file can be skipped, or counted more than once.
- **File names have small letters**, extensions included: `ssl.log.gz` and `monday.pcap`, not `SSL.log`, `ssl.log.GZ` or `Monday.PCAP`. A file with capital letters can be skipped without a warning.
- **Each file is there once.** Leave out second copies, also under another name.

PQSee does not check these points. Some versions handle some of these cases, but none of that is a promise, and results from such input can be wrong. If your archive uses links or capital letters, copy the files with their contents first (`cp -RL archive input` follows the links), rename them, and delete second copies.

### File names of Zeek logs

PQSee finds Zeek logs by their names. It skips files with other names without a warning, so check the names first.

| Input | Required names |
|---|---|
| Hourly archive | `YYYY-MM-DD/ssl.HH:00:00-HH:00:00.log.gz`, and the same with `ssh` and `x509` |
| Hourly archive, with `--extended` | also `dnssec`, `ike` and `wireguard`, which `pqsee capture --extended` writes |
| Logs before rotation, all in one folder | `ssl.log`, `ssh.log`, `x509.log`, each also as `.log.gz` |
| `pqsee enrich` | `ssl.*.log.gz`, `ssh.*.log.gz`, `x509.*.log.gz`, also in subfolders |

- All letters are small, and the files are no links: see [Prepare the input files](#prepare-the-input-files).
- The two times of an hourly file are the full hour and the next one, such as `ssl.09:00:00-10:00:00.log.gz` and `ssl.23:00:00-00:00:00.log.gz`. `pqsee analyze` skips a file for a part of an hour, such as `ssl.09:12:41-10:00:00.log.gz`.
- An underscore can stand for each colon, as in `ssl.09_00_00-10_00_00.log.gz`, because Windows allows no colons.
- The records count for the day and hour in the name.

One log missing is no error. Without `x509` files, for example, the report has no certificates.

A site report needs the observation scope next to every rate: the network or sensor, the hours of coverage, the numerator, and the denominator. For a rate over several days, add the daily counts and divide the sums.

## 9. Published baselines for comparison

Two published figures give reference points for a site measurement. The two figures count different things, so keep the dates and the units with every rate.

| Sector | Baseline | Matching value in a `pqsee` report |
|---|---|---|
| Research and education, NCSA | Sowa et al. measured 0.029% hybrid adoption (6,044 of 20,556,816 OpenSSH connections) in 2023 and 2024. The exchange was sntrup761 with X25519. [NCSA study, Fig. 2](https://arxiv.org/pdf/2408.00054) | Compare SSH connections with SSH connections. The baseline divides by all OpenSSH connections, which `log_records_in_scope` in `daily-adoption.csv` matches. The `SSH key exchange` line of the report divides by the sessions that list a key exchange. |
| Industry, Cloudflare | On September 29, 2026, Cloudflare reported that about 70% of the HTTPS requests from browsers to its edge used hybrid ML-KEM. [Cloudflare measurement](https://blog.cloudflare.com/post-quantum-visibility/) | The `completed handshakes only` line is the closest local value. One TLS session can carry several requests, and local traffic includes clients that are not browsers. |

Figure 2 of the NCSA study compared its SSH baseline with about 1.78% TLS adoption at Cloudflare in the same period. For a later site measurement, select the same dates and the browser traffic filter in [Cloudflare Radar](https://radar.cloudflare.com/post-quantum), and record the period with the result. The sample of step 7 shows the arithmetic only; a site needs its own traffic to assess deployment.

## 10. How we check the parsers

PQSee follows the current standards: [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) for TLS 1.3, which replaced RFC 8446 in July 2026, [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024) for the hybrid groups, [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001) for QUIC, and RFC [9881](https://www.rfc-editor.org/rfc/rfc9881), [9909](https://www.rfc-editor.org/rfc/rfc9909) and [9935](https://www.rfc-editor.org/rfc/rfc9935) for post-quantum keys in certificates. Two collections made by others check the parsers.

| Collection | What it checks | When |
|---|---|---|
| Note 000014, "Cryptographic standards in Lean", of [crypto-notes](https://github.com/anthropics/crypto-notes) (Anthropic) | QUIC packets of quic-go, Chromium, curl and Firefox; 24 valid and malformed Hello messages; the three hybrid groups; 23 correct and malformed public keys | In each run of [`standards_vectors.rs`](../pqsee-rs/tests/standards_vectors.rs); its [data folder](../pqsee-rs/tests/crypto-notes/README.md) lists the origin of each file |
| [Certificates of the IETF Hackathon](https://github.com/IETF-Hackathon/pqc-certificates/tree/950431193399) | 2,192 different certificates from PQC implementations. PQSee read the same key algorithm, signature algorithm and sizes as a second decoder in all of them | Once, on December 22, 2026; the certificates are not in this repository |

Note 000008 of crypto-notes has sample signatures of MQOM and SDitH. They confirm the level 1 sizes of these two algorithms in the PQSee [size table](../pqsee-rs/data/pqc-sizes.csv). The Hackathon's list of object identifiers is the source of the catalog's ISO identifiers for Classic McEliece.

Zeek 9 has no parser for IKEv2. For that, PQSee matched two others, the IPsec package of Corelight for Zeek and tshark, in 42 captures with 10,414 negotiations. Most of these are random ones made for the test. The [test](../pqsee-rs/zeek-match/ZEEK-MATCH.md#ikev2) lists them.

These checks compare what PQSee reads with what the message says. They do not verify signatures, which PQSee never does.

PQSee's [catalog](../../CATALOG.md) names 1,299 PQC identifiers for network traffic, more than the other open-source monitor that we checked. Its parser covers the fields that carry 1,292 of them; the other seven are HPKE identifiers, which the catalog lists but PQSee does not read from packets. In that check, on December 22, 2026, the catalog had 975 PQC identifiers. The default logs of the other monitor, a widely used one, named about 126 of them, and 81 of those are SSH names that it copies from the traffic.

## 11. Speed, memory and coverage next to Zeek and tshark

We compared PQSee 1.1.0 with Zeek 9.0.2 and tshark 5.0.1 on December 31, 2026, on one laptop with an Apple M4 Pro and macOS. Each tool read the same capture files from memory. The files repeat the TLS and SSH connections of [`real-handshakes.pcap`](../../data/pqc-pcaps/real/README.md) with new addresses and start times.

"Same protocols" limits a tool to TLS, SSH and X.509, as PQSee is. PQSee wrote the logs of Zeek 9 (`--zeek 9`). It found as many TLS and SSH handshakes as Zeek with the same protocols.

### Packets per second

<img src="plots/speed.svg" width="560" alt="Bar chart of packets read per second. PQSee reads 1.41 million with handshakes only and 2.42 million with bulk data. Zeek with the same protocols reads 0.31 and 0.62 million, tshark 0.17 and 0.20 million.">

The bars show the median of five runs, and the black lines show the slowest and the fastest run.

| Tool | Handshakes only: time | Peak memory | With bulk data: time | Peak memory |
|---|---|---|---|---|
| PQSee | 0.40 s | 63 MB | 0.23 s | 63 MB |
| Zeek, same protocols | 1.84 s | 146 MB | 0.87 s | 149 MB |
| Zeek, defaults | 2.30 s | 188 MB | 1.06 s | 188 MB |
| tshark, same protocols | 3.28 s | 906 MB | 2.75 s | 1,078 MB |
| tshark, defaults | 3.57 s | 907 MB | 2.96 s | 1,086 MB |

The first capture has 565,000 packets of 20,600 short connections. The second has 544,964 packets of 6,180 connections, and we assumed the sizes of its bulk data. The times include the start of each tool, about 0.2 seconds for Zeek. With their defaults, Zeek and tshark also read other protocols, and Zeek writes more logs.

### Memory and the connection limit

<img src="plots/memory.svg" width="560" alt="Line chart of peak memory from 1,000 to 64,000 open connections. At 64,000, PQSee uses 1,352 MB, Zeek 1,807 MB and tshark 2,320 MB. PQSee with --lite stays near 10 MB above 5,000 connections.">

In this test all connections are in the middle of their handshake at the same time, which is the worst case for memory. Each point is the median of three runs. With 64,000 such connections, PQSee took 1,352 MB, Zeek 1,807 MB and tshark 2,320 MB.

<img src="plots/limit.svg" width="560" alt="Line chart of the share of TLS handshakes found. PQSee, Zeek and tshark find all from 1,000 to 64,000 open connections. PQSee with --lite finds all up to 5,000 and none from 6,000.">

PQSee, Zeek and tshark found the same handshakes at each step. PQSee tracks up to 1,000,000 connections, and this test did not reach that limit.

With `--lite`, PQSee tracks 5,000 connections. Up to that number it found all handshakes and used as much memory as without the option. From 6,000 on it found none, because each new packet pushed out a connection whose handshake was not complete. On a real link, a handshake is lost this way only when packets of 5,000 other connections arrive between two of its own. On a busy link, raise the limit with `--max-connections`.

### PQC identifiers recognized

<img src="plots/algorithms.svg" width="560" alt="Stacked bars of 354 PQC identifiers in use. PQSee with --extended names 354. Zeek names 156, shows 137 as a number and leaves out 61. tshark names 101 and shows 253 as a number.">

The [test captures](../../data/pqc-pcaps/README.md) use 354 PQC identifiers: numbers of TLS groups, names in SSH and object identifiers in certificates. An identifier counts once for each use, so one that names both a key and a signature counts twice. Counted the same way, they are 348 catalog entries with 345 different names, because some algorithms have more than one identifier.

| Use | Identifiers | PQSee `--extended` | Zeek | tshark |
|---|---|---|---|---|
| TLS key exchange | 60 | 60 | 10 | 18 |
| SSH key exchange | 30 | 30 | 30 | 30 |
| SSH host key | 51 | 51 | 51 | 51 |
| Certificate key | 121 | 121 | 34 | 1 |
| Certificate signature | 92 | 92 | 31 | 1 |

This comparison favors PQSee, because we made the captures from its catalog. Most of the identifiers are experimental and rare in real traffic. All three tools name X25519MLKEM768, the hybrid group of current browsers, and SSH sends its algorithms by name.

### What the comparison does not show

- The captures come from one machine and hold few different certificates. They have no QUIC, IPv6, lost packets or packets out of order.
- Reading a file does not show how much live traffic a tool can follow without loss. For that, see [PQSee limits on busy links](../../docs/LIMITS.md).
- Other programs ran on the laptop. We have not repeated the test on a server.

The limited versions of the two tools ran with these commands:

```sh
zeek -b -C base/protocols/ssl base/protocols/ssh base/files/x509 LogAscii::use_json=T -r FILE
tshark -n --only-protocols null,eth,ethertype,ip,ipv6,tcp,tls,ssh,x509af,x509ce,x509if,x509sat,pkix1explicit,pkix1implicit \
  -Y 'tls.handshake.type in {2,11,12} || ssh.message_code==20' -T fields -e tls.handshake.extensions_key_share_group -r FILE
```

`null` lets tshark read loopback captures such as `real-handshakes.pcap`; the timed captures are Ethernet. tshark also printed the versions, ciphers, addresses, times and certificate algorithms.

## Error messages

| Message | Cause and fix |
|---|---|
| `Output already exists. Choose a new directory.` | The output folder exists. Choose a new name or remove the folder. |
| `Could not read the capture: … not a pcap or pcapng file` | The file is not a packet capture, or a tool other than gzip compressed it. |
| `Found no SSH, TLS or X.509 records in 1 capture` | The capture has no connection of these protocols whose start `pqsee` can read. It looks for DNSSEC, IKEv2 and WireGuard only with `--extended`, and then the message lists them too. |
| `Warning: stopped reading at a damaged or cut-off packet` | The capture ends inside a packet, for example because someone copied the file during the capture. `pqsee` keeps the packets before that point. |
| `Live capture failed: no permission to capture on eth0` | The account cannot read packets. Run `pqsee` as root or grant the capability, as in step 2. |
| `Could not read the Zeek logs: Zeek logs must be JSON, one record per line, with epoch timestamps (LogAscii::use_json=T).` | The folder holds Zeek's tab-separated logs, or JSON logs with ISO 8601 timestamps. Add `LogAscii::use_json=T` to the Zeek command, or `redef LogAscii::use_json = T;` to the site configuration. |
| `Analysis failed. Check the archive layout, time range and output permissions.` | Check that each day folder has the name `YYYY-MM-DD`, that the hourly files have the names of step 8, and that `--start` and `--end` fall inside the archive. |
