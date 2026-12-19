# Getting started with PQSee

PQSee measures how much of your network traffic uses post-quantum cryptography (PQC). It reads a live interface, a packet capture or Zeek logs, and reports the algorithms it finds in TLS, SSH, QUIC, X.509 and DNSSEC. It looks at how connections are set up, not at the data they carry.

1. [Install PQSee and run the sample](#1-install-pqsee-and-run-the-sample)
2. [Capture live traffic](#2-live-capture)
3. [Analyze captures or Zeek logs](#3-analyze-packet-captures-or-zeek-logs)

## 1. Install PQSee and run the sample

Run this in an empty folder. It downloads [PQSee 0.3.10](https://github.com/ncsa/pqsee/releases/tag/v0.3.10), verifies its [SHA-256 checksum](https://github.com/ncsa/pqsee/releases/download/v0.3.10/SHA256SUMS), and analyzes a small set of sample logs. You do not need administrator rights, Rust or Zeek.

**macOS, Linux and WSL 2** (x86-64 or ARM64, with `curl` and `unzip`)

<!-- pqsee:sample -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v0.3.10/install.sh && bash install.sh sample
```

**Windows CMD or PowerShell** (x64)

<!-- pqsee:sample -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v0.3.10/install.cmd && call .\install.cmd sample"
```

You should see:

```text
PQC adoption, 2025-01-01 (UTC):
  TLS key exchange              2 of 3 connections          66.7%  X25519MLKEM768 2
    completed handshakes only   1 of 2 connections          50.0%
  SSH key exchange              2 of 4 sessions             50.0%  mlkem768x25519-sha256 1, sntrup761x25519-sha512@openssh.com 1
  SSH server host key           1 of 4 sessions             25.0%  ssh-mldsa44 1
  X.509 certificate key         2 of 3 certificates         66.7%  2.16.840.1.101.3.4.3.17 2
  X.509 certificate signature   1 of 4 certificates         25.0%  2.16.840.1.101.3.4.3.17 1
Counts include only records that name an algorithm; certificates count once per day.
```

- `X25519MLKEM768` is a hybrid key exchange: classical X25519 combined with post-quantum ML-KEM.
- `2.16.840.1.101.3.4.3.17` is the identifier for ML-DSA-44, a post-quantum signature.
- TLS 1.3 encrypts certificates, so on real traffic the X.509 rows mostly reflect TLS 1.2 and earlier.

Each run also saves CSV files in `pqsee-results`, then `pqsee-results-2`, and so on.

**The steps below use the program you just installed.** On Windows, type `.\pqsee.exe` in place of `./pqsee` or `sudo ./pqsee`.

## 2. Live capture

This opens the dashboard on your default interface for five minutes. It needs administrator rights.

**macOS, Linux and WSL 2**

```sh
sudo ./pqsee analyze -i auto --live --tui --extended --duration 300
```

**Windows CMD or PowerShell** (x64)

On Windows, you do not need `sudo`. Open the Start menu, type **PowerShell**, right-click it and choose **Run as administrator**. Use `cd` to go to the folder that contains `pqsee.exe`, then run:

```cmd
.\pqsee.exe analyze -i auto --live --tui --extended --duration 300
```

**Start a new connection while it runs.** PQSee only sees connections that begin during the capture. Open a website, or run `curl -I https://github.com` in a second terminal.

| To | Do this |
| --- | --- |
| Choose an interface | Replace `auto` with its name, such as `eth0`, `en0` or `"Wi-Fi"` |
| Measure more than one computer | Run PQSee on a machine that receives mirrored traffic (a SPAN port or tap), and choose that interface |
| Run longer | Change `300`, or leave out `--duration 300` and press `q` to stop |
| Get plain text instead of the dashboard | Leave out `--tui` |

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
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v0.3.10/install.sh && bash install.sh && curl -fsSLO https://raw.githubusercontent.com/ncsa/pqsee/v0.3.10/data/pqc-pcaps/real/real-handshakes.pcap && ./pqsee analyze real-handshakes.pcap --live --tui --extended --refresh 0.5
```

**Windows CMD or PowerShell** (x64)

<!-- pqsee:replay -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v0.3.10/install.cmd && call .\install.cmd && curl.exe -fsSLO https://raw.githubusercontent.com/ncsa/pqsee/v0.3.10/data/pqc-pcaps/real/real-handshakes.pcap && .\pqsee.exe analyze real-handshakes.pcap --live --tui --extended --refresh 0.5"
```

</details>

<details>
<summary><strong>How PQSee counts</strong></summary>

- A record with several PQC algorithms counts once.
- Client offers never count as PQC in use.
- Each percentage divides PQC records by the records that name an algorithm. A dash means there are none yet.
- The APPLICATION row combines TLS and SSH key exchanges. QUIC has its own row.
- **Unique PQC Seen** counts different algorithms, out of the 935 PQC identifiers in the [catalog](../../CATALOG.md). The catalog has 970 identifiers; the other 35 are classical.
- With Encrypted Client Hello, PQSee shows the server’s address instead of its name.

</details>

## 3. Analyze packet captures or Zeek logs

This step does not need administrator rights.

**Packet capture** (`.pcap` or `.pcapng`)

```sh
./pqsee analyze capture.pcap --extended
```

`--extended` adds QUIC, DNSSEC and client offers.

**Zeek logs** (a folder with `ssl.log`, `ssh.log` or `x509.log`)

```sh
./pqsee analyze /path/to/zeek-logs --summary
```

The logs must be in JSON format. If PQSee rejects them, [change Zeek’s log format](DETAILS.md#error-messages).

To name the results folder, add it after the input path. See [what each CSV file contains](DETAILS.md#7-output-files) and [published rates to compare with](DETAILS.md#9-published-baselines-for-comparison).
## Share your PQC adoption data (optional)

You can contribute a short measurement to help show how PQC use is growing. This command captures five minutes of traffic, saves two CSV files on your computer, and then asks whether you want to share them. **Nothing is submitted automatically.**

**What the files contain**

- **The report:** algorithm names and counts, your approximate city, region and country, your network number (ASN), operating system version, link speed and capture length.
- **The [metadata file](../../community-pqc-adoption/README.md#the-metadata-file):** your processor and kernel, the capture date, packet and record counts, and an optional note.

Neither file contains IP addresses or raw packets.

**Note:** PQSee looks up your approximate location through [IPinfo](https://ipinfo.io/), which sees your public IP address even if you don't share the report.

**Windows CMD or PowerShell** (x64), opened with **Run as administrator** in the folder that contains `pqsee.exe`

```sh
sudo ./pqsee analyze -i auto --live --extended --system-info --duration 300 --community-pqc-adoption
```

Start a new connection while it runs. When it finishes:

1. Review both files in your terminal. Share only measurements you have permission to publish.
2. Press **Enter** to keep them private, **y** to open a prefilled GitHub issue, or **p** to print the link. **The link contains both files**, so opening it sends them to GitHub.
3. On GitHub, select **Create issue**. Your GitHub name and both files become public.

You can also [share by Box or email](../../community-pqc-adoption/README.md#share-by-box-or-email) or [submit saved files later](../../community-pqc-adoption/README.md#submit-a-saved-csv).

## Build from Source

With [Rust](https://rustup.rs/) and a [C compiler](DETAILS.md#install-pqsee-on-linux-macos-or-windows) installed, run:

```sh
cargo install --locked --version 0.3.10 pqsee
```

## Troubleshooting and details

- **`Found no SSH, TLS, X.509 or DNSSEC records`:** no new connection started during the capture. Run it again and open a website while it runs.
- **Still nothing:** check the interface on the `Listening on` line. A VPN can change the default. List interfaces with `ip -br link` (Linux), `ifconfig -l` (macOS) or `netsh interface show interface` (Windows).
- **WSL 2:** PQSee sees only traffic inside WSL. To capture Windows traffic, run the Windows version.
- **Windows capture fails:** run `pktmon status` to check whether another Packet Monitor session is running.
- **Missing `curl` or `unzip`:** on Ubuntu or Debian, run `sudo apt install curl unzip`.

For more, see [PQSee in detail](DETAILS.md) and its list of [error messages](DETAILS.md#error-messages).
