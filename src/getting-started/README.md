# Getting started with PQSee

PQSee measures how much of your network traffic uses post-quantum cryptography (PQC). It reads a live interface, a packet capture or Zeek logs, and reports the algorithms it finds in TLS, SSH, QUIC, X.509, DNSSEC, IPsec VPNs (IKEv2) and WireGuard. It looks at how connections are set up, not at the data they carry.

1. [Install PQSee and run the sample](#1-install-pqsee-and-run-the-sample)
2. [Capture live traffic](#2-live-capture)
3. [Analyze captures or Zeek logs](#3-analyze-packet-captures-or-zeek-logs)

PQSee runs on macOS, Windows, Linux, FreeBSD, OpenBSD, NetBSD, routers, containers and Kubernetes. This guide uses macOS, Linux and Windows. For any other system, start with [Other platforms and packages](#other-platforms-and-packages).

## 1. Install PQSee and run the sample

Run this in an empty folder. It downloads [PQSee 1.1.0](https://github.com/ncsa/pqsee/releases/tag/v1.1.0), verifies its [SHA-256 checksum](https://github.com/ncsa/pqsee/releases/download/v1.1.0/SHA256SUMS), and analyzes a small set of sample logs. You do not need administrator rights, Rust or Zeek.

**macOS, Linux and WSL 2** (needs `curl`)

<!-- pqsee:sample -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.sh && bash install.sh sample
```

**Windows CMD or PowerShell**

<!-- pqsee:sample -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.cmd && call .\install.cmd sample"
```

The installer picks the program for your processor: x86-64 or ARM64 on all three systems, and also RISC-V, IBM Power (little-endian) or IBM Z on Linux.

You should see:

```text
PQC adoption, 2025-01-01 (UTC):
  TLS key exchange              2 of 3 connections          66.7%  X25519MLKEM768 2
    completed handshakes only   1 of 2 connections          50.0%
  SSH key exchange              2 of 4 sessions             50.0%  mlkem768x25519-sha256 1, sntrup761x25519-sha512@openssh.com 1
  SSH server host key           1 of 4 sessions             25.0%  ssh-mldsa44 1
  X.509 certificate key         2 of 3 certificates         66.7%  2.16.840.1.101.3.4.3.17 2
  X.509 certificate signature   1 of 4 certificates         25.0%  2.16.840.1.101.3.4.3.17 1
Counts include only records that name an algorithm; a certificate counts once for each log record.
```

- `X25519MLKEM768` is a hybrid key exchange: classical X25519 combined with post-quantum ML-KEM.
- `2.16.840.1.101.3.4.3.17` is the identifier for ML-DSA-44, a post-quantum signature.
- TLS 1.3 encrypts certificates, so on real traffic the X.509 rows mostly reflect TLS 1.2 and earlier.

Each run also saves CSV files in `pqsee-results`, then `pqsee-results-2`, and so on.

**The steps below use the program you just installed.** On Windows, type `.\pqsee.exe` in place of `./pqsee` or `sudo ./pqsee`. If you installed a package instead, such as Homebrew, DNF or DEB, type `pqsee` in place of `./pqsee`.

### Other platforms and packages

| Your system | Start here |
| --- | --- |
| macOS, Linux or FreeBSD, installed for every user with a package manager | [Packages and install commands](../../README.md#distributions) |
| OpenBSD and NetBSD | [Programs for x86-64](../../docs/PLATFORMS.md#openbsd-and-netbsd) |
| Raspberry Pi | [32-bit and 64-bit steps](../../docs/PLATFORMS.md#raspberry-pi) |
| OpenWrt and Ubiquiti routers | [Router guide](../../docs/ROUTERS.md) |
| MikroTik, OPNsense, pfSense and VyOS | [Routers and firewalls](../../docs/PLATFORMS.md#mikrotik) |
| Docker, Podman, Synology, QNAP and Apptainer | [Containers](../../docs/PLATFORMS.md#containers) |
| Kubernetes and OpenShift | [Manifests or Helm chart](../../docs/PLATFORMS.md#kubernetes) |
| AWS, Google Cloud and Azure | [Traffic mirroring](../../docs/PLATFORMS.md#cloud-traffic-mirroring) |

The [platform guide](../../docs/PLATFORMS.md) lists every system and processor, and says what we tested on each. Some have not been tested on real hardware.

## 2. Live capture

This opens the dashboard on your default interface for five minutes. It needs administrator rights.

**One command: download PQSee and start the capture**

You can skip step 1. This command downloads PQSee if it is not in the folder yet, then asks for your password to capture.

<!-- pqsee:live -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.sh && bash install.sh live --duration 300
```

On Windows, first open PowerShell with **Run as administrator**:

<!-- pqsee:live -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.cmd && call .\install.cmd live --duration 300"
```

If you have PQSee from step 1, use the shorter commands below.

**macOS, Linux and WSL 2**

```sh
sudo ./pqsee live --duration 300
```

**Windows CMD or PowerShell**

On Windows, you do not need `sudo`. Open the Start menu, type **PowerShell**, right-click it and choose **Run as administrator**. Use `cd` to go to the folder that contains `pqsee.exe`, then run:

```cmd
.\pqsee.exe live --duration 300
```

We have not tested live capture on Windows on ARM.

**Start a new connection while it runs.** PQSee only sees connections that begin during the capture. Open a website, or run `curl -I https://github.com` in a second terminal.

| To | Do this |
| --- | --- |
| Choose an interface | Add `-i` and its name, such as `-i eth0`, `-i en0` or `-i "Wi-Fi"` |
| Measure more than one computer | Run PQSee on a machine that receives mirrored traffic (a SPAN port or tap), and choose that interface |
| Run longer | Change `300`, or leave out `--duration 300` and press `q` to stop |
| Get plain text instead of the dashboard | Add `--plain` |
| Contribute your data | Run `sudo ./pqsee contribute` instead. `pqsee live` never sends anything. See [Share your PQC adoption data](#share-your-pqc-adoption-data-optional) |

### Interactive dashboard

![The PQSee dashboard during a test capture, showing TLS and QUIC algorithm details, header bytes and upgrade targets](demo/live-en0.svg)

- **OFFERED** is how often clients offered PQC.
- **PQC IN USE** is how often PQC was actually negotiated. This is your adoption rate.
- **TOP ALGORITHM** is the most common algorithm on that row: `✓` for PQC, `✗` for classical.

**Press `t` to see what to upgrade.** PQSee lists each server it saw and which side is holding back PQC:

| Upgrade | Meaning | What to do |
| --- | --- | --- |
| `server` | The client offered PQC, but the server chose a classical key exchange | Update the server’s TLS library or OpenSSH, or enable its hybrid groups |
| `client` | The client did not offer PQC | Update the browser, library or SSH client |
| `?` | PQSee could not see the client’s offer | Check both sides |
| `none` | The connection already uses PQC | Nothing |

Other useful keys: `d` lists the algorithms on a row, `r` hides server names and addresses before you take a screenshot, `?` shows more keys, and `q` quits and saves.

<details>
<summary><strong>Try the dashboard with a recording (no administrator rights)</strong></summary>

This replays [recorded handshakes](../../data/pqc-pcaps/real) in a little over a minute.

**macOS, Linux and WSL 2**

<!-- pqsee:replay -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.sh && bash install.sh && curl -fsSLO https://raw.githubusercontent.com/ncsa/pqsee/v1.1.0/data/pqc-pcaps/real/real-handshakes.pcap && ./pqsee analyze real-handshakes.pcap --live --tui --extended --refresh 0.5
```

**Windows CMD or PowerShell**

<!-- pqsee:replay -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.cmd && call .\install.cmd && curl.exe -fsSLO https://raw.githubusercontent.com/ncsa/pqsee/v1.1.0/data/pqc-pcaps/real/real-handshakes.pcap && .\pqsee.exe analyze real-handshakes.pcap --live --tui --extended --refresh 0.5"
```

</details>

<details>
<summary><strong>How PQSee counts</strong></summary>

- A record with several PQC algorithms counts once.
- Client offers never count as PQC in use.
- Each percentage divides PQC records by the records that name an algorithm. A dash means there are none yet.
- The APPLICATION row combines TLS and SSH key exchanges. QUIC key shares have their own row as they pass; when a QUIC connection ends, its handshake also counts as TLS.
- **Unique PQC Seen** counts different algorithms, out of the 1,299 PQC identifiers in the [catalog](../../CATALOG.md). The catalog has 1,334 identifiers; the other 35 are classical.
- **Algorithms Seen** counts the classical algorithms in use by how soon the U.S. guidance replaces them, and the sovereign PQC. Each algorithm counts once, so X25519 in TLS and in SSH is one.
- With Encrypted Client Hello, PQSee shows the server’s address instead of its name.

</details>

## 3. Analyze packet captures or Zeek logs

This step does not need administrator rights.

**Packet capture** (`.pcap` or `.pcapng`)

```sh
./pqsee analyze capture.pcap --extended
```

`--extended` adds DNSSEC, IPsec VPNs (IKEv2), WireGuard (also Tailscale and NetBird), client offers, TLS after STARTTLS, and the names in the [PQC catalog](../../CATALOG.md). `pqsee live` turns it on for you.

**Zeek logs** (a folder with `ssl.log`, `ssh.log` or `x509.log`)

```sh
./pqsee analyze /path/to/zeek-logs --summary
```

The logs must be in JSON format. If PQSee rejects them, [change Zeek’s log format](DETAILS.md#error-messages).

To name the results folder, add it after the input path. See [what each CSV file contains](DETAILS.md#7-output-files) and [published rates to compare with](DETAILS.md#9-published-baselines-for-comparison).

## Share your PQC adoption data (optional)

PQSee keeps all results on your computer. It sends data only when you run `pqsee contribute`.

You can contribute a short measurement to help show how PQC use is growing. This command captures five minutes of traffic, saves two CSV files on your computer, and sends them to the PQSee intake service when the capture ends. Share only measurements you have permission to publish.

**What the files contain**

- **The report:** algorithm names and counts, your approximate city, region and country, your network number (ASN), operating system version, link speed and capture length.
- **The [metadata file](../../community-pqc-adoption/README.md#the-metadata-file):** your processor and kernel, the capture date, packet and record counts, and an optional note.

Neither file contains IP addresses or raw packets.

**Note:** PQSee looks up your approximate location through [IPinfo](https://ipinfo.io/), which sees your public IP address.

**macOS, Linux and WSL 2**

```sh
sudo ./pqsee contribute
```

**Windows CMD or PowerShell**, opened with **Run as administrator** in the folder that contains `pqsee.exe`

```cmd
.\pqsee.exe contribute
```

Start a new connection while it runs. Press **q** or **Ctrl-C** to stop early; the report of the traffic so far is still sent. PQSee tries the upload up to three times. If it still fails, PQSee opens the intake page with the report filled in, and nothing is sent until you select **Submit CSV** there. To choose an interface, add `-i` and its name. `--duration 600` measures for ten minutes, and `--note "campus Wi-Fi"` adds a short note. See the [community guide](../../community-pqc-adoption/README.md#submit-a-report) for more. Routers use [other options](../../docs/ROUTERS.md#send-a-community-report).

## Build from Source

With [Rust](https://rustup.rs/) and a [C compiler](DETAILS.md#install-pqsee-on-linux-macos-or-windows) installed, run:

```sh
cargo install --locked --version 1.1.0 pqsee
```

## Troubleshooting and details

- **`Found no ... records`:** no connection of the listed protocols started during the capture. Run it again and open a website while it runs. The capture can still have DNSSEC, IKEv2 or WireGuard, which `pqsee` reads only with `--extended`.
- **Still nothing:** check the interface on the `Listening on` line. A VPN can change the default. List interfaces with `ip -br link` (Linux), `ifconfig -l` (macOS, FreeBSD and NetBSD), `ifconfig` (OpenBSD) or `netsh interface show interface` (Windows).
- **`No PQSee binary for ...`:** the installer has no program for your system. Look for it in the [platform guide](../../docs/PLATFORMS.md), or [build from source](#build-from-source).
- **You already have a folder named `pqsee`:** the installer puts the program inside it. Type `./pqsee/pqsee` in place of `./pqsee`.
- **Little memory, or a router:** add `--lite`. The [router guide](../../docs/ROUTERS.md) covers OpenWrt and Ubiquiti.
- **WSL 2:** PQSee sees only traffic inside WSL. To capture Windows traffic, run the Windows version.
- **`no permission to capture on ...` (Linux):** run PQSee with `sudo`, for example `sudo ./pqsee live`. To run it without `sudo`, allow this program to capture once: `sudo setcap cap_net_raw+ep ./pqsee`. Repeat this after each update. Anyone who can run that file can then capture traffic, so use `sudo` on a shared computer.
- **Windows capture fails:** run `pktmon status` to check whether another Packet Monitor session is running.
- **Missing `curl`:** on Ubuntu or Debian, run `sudo apt install curl`.

For more, see [PQSee in detail](DETAILS.md) and its list of [error messages](DETAILS.md#error-messages).
