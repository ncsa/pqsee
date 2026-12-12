# Getting started with PQSee

## 1. Read raw Zeek logs

Analyze the [sample Zeek JSON logs](../../data/sample) with the Windows binary or the [Python demo](../pqsee_zeek_demo.py). Both show the same key exchange rates.

<details>
<summary><strong>Windows CMD or PowerShell (x64) — prebuilt binary</strong></summary>

In an empty, writable folder, download [PQSee 0.2.3](https://github.com/ncsa/pqsee/releases/tag/v0.2.3) and verify its SHA-256 checksum. These commands work in both shells, including Windows PowerShell 5.1.

```cmd
cmd.exe /d /c "curl.exe -fsSL https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Windows-x86_64.exe -o pqsee.exe && certutil -hashfile pqsee.exe SHA256 | findstr /ix 6fd6d9caa8dd9bbd7e70c8a7b08c47ebab96ee606dd7d9e57a08178d22b67c12 && .\pqsee.exe --version"
```

Once you see `pqsee 0.2.3`, download the sample logs and print the summary.

```cmd
cmd.exe /d /c "curl.exe -fsSL https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-sample.zip -o sample.zip && tar.exe -xf sample.zip && .\pqsee.exe analyze sample --summary"
```

To create an [adoption report](DETAILS.md#7-output-files) and display the daily rates, run the following command in the same folder.

```cmd
cmd.exe /d /c ".\pqsee.exe analyze sample adoption-report --summary && type adoption-report\daily-adoption.csv"
```

To analyze your own logs, replace `zeek-logs` with the folder containing your JSON logs.

```cmd
.\pqsee.exe analyze "zeek-logs" --summary
```

</details>

<details>
<summary><strong>Windows CMD or PowerShell — Python demo</strong></summary>

If you need [uv](https://docs.astral.sh/uv/), install it and reopen Command Prompt or PowerShell so the new command is available.

```cmd
winget.exe install --id astral-sh.uv -e
```

Run these commands in a writable folder. If you already have the repository, run only the last line from its root.

```cmd
curl.exe -fsSL https://github.com/ncsa/pqsee/archive/refs/heads/main.zip -o pqsee.zip
tar.exe -xf pqsee.zip
cd pqsee-main
uv run src/pqsee_zeek_demo.py data/sample
```

</details>

<details>
<summary><strong>WSL 2 / macOS / Linux — Python demo</strong></summary>

Open a terminal in a writable folder. You need `curl` and `unzip`.

```sh
curl -fsSL https://github.com/ncsa/pqsee/archive/refs/heads/main.zip -o pqsee.zip
unzip -q pqsee.zip
cd pqsee-main
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
uv run src/pqsee_zeek_demo.py data/sample
```

</details>

**Expected Python demo output**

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

The sample shows post-quantum key exchange in **2 of 3 TLS connections** and **2 of 4 SSH sessions**.

**Use your own logs with Python.** Replace `data/sample` with the folder containing your JSON `ssl.log`, `ssh.log`, or `x509.log` files. To save six CSV tables, add a new output folder as the last argument.

```sh
uv run src/pqsee_zeek_demo.py "/path/to/zeek-logs" results
```

## 2. Live capture

Choose your platform to download [PQSee 0.2.3](https://github.com/ncsa/pqsee/releases/tag/v0.2.3) and capture 30 seconds of traffic. If you already have the executable in your current folder, run only the last line.

<details>
<summary><strong>Windows CMD or PowerShell (x64)</strong></summary>

Open Command Prompt or PowerShell **as Administrator** in a writable folder. If you already verified `pqsee.exe` in step 1, open that folder and skip the download.

```cmd
cmd.exe /d /c "curl.exe -fsSL https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Windows-x86_64.exe -o pqsee.exe && certutil -hashfile pqsee.exe SHA256 | findstr /ix 6fd6d9caa8dd9bbd7e70c8a7b08c47ebab96ee606dd7d9e57a08178d22b67c12 && .\pqsee.exe --version"
```

After the checksum matches and the command prints `pqsee 0.2.3`, start the capture.

```cmd
.\pqsee.exe analyze -i auto --live --extended --system-info --duration 30
```

</details>

<details>
<summary><strong>WSL 2 / macOS / Linux</strong></summary>

Run these commands in your terminal. For WSL 2, use a Linux terminal inside your distribution.

```sh
curl -fsSL "https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-$(uname -s)-$(uname -m)" -o pqsee
chmod +x ./pqsee
sudo ./pqsee analyze -i auto --live --extended --system-info --duration 30
```

</details>

Open a new HTTPS site during the capture. PQSee selects the default network interface, updates the display every second, and saves the final CSV files in `pqsee-results`.

### Read the live view

![PQSee capturing local test traffic with PQC and classical SSH, DNSSEC, TLS and QUIC](demo/live-en0.svg)

The header counts each accumulated PQC record once, even if several fields match. **PQC unique records seen** counts distinct catalog identifiers in use and shows the total catalog size after the slash. Client offers alone do not count.

The start time uses local time with a seasonal zone abbreviation such as CST or CDT. With `--system-info`, the bottom of the live view and final report shows the OS, kernel version, CPU, interface, and TCP and UDP counts. Omit the flag to hide these details.

For the full view with the footer, use a terminal at least 110 columns wide and 42 rows tall. Each row summarizes the capture across many records. The left column counts offers that include PQC. The middle shows observed usage by layer. The **Server Accepted Algo** column shows server selections for handshakes, observed algorithms for certificates and DNSSEC, and traffic details for packet rows.

The demo uses a local build on `lo0`. It combines local TLS and QUIC connections with SSH and DNSSEC samples sent over loopback. The Transport gauge shows 50% because seven of the 14 observed QUIC server key shares were hybrid.

Nine of 14 client signature offers included PQC. All five visible TLS 1.2 server signatures were classical. The two totals cover different sets of records.

`WIRE` shows the first bytes of the latest handshake fields.

## Build from Source

Use this option to build the latest code from the main branch with Rust 2024. Choose one platform and run the commands in a new folder. See [build prerequisites](DETAILS.md#install-pqsee-on-linux-macos-or-windows) if you need a C compiler.

<details>
<summary><strong>Windows CMD or PowerShell</strong></summary>

If you need Rust, install rustup and accept the Visual Studio C++ build tools if prompted.

```cmd
winget.exe install --id Rustlang.Rustup -e
```

Reopen Command Prompt or PowerShell after installation. Run these commands in an empty, writable folder.

```cmd
curl.exe -fsSL https://github.com/ncsa/pqsee/archive/refs/heads/main.zip -o pqsee.zip
tar.exe -xf pqsee.zip
cd pqsee-main
cargo install --locked --path src/pqsee-rs
pqsee --version
```

</details>

<details>
<summary><strong>WSL 2 / macOS / Linux</strong></summary>

Run these commands in your terminal. For WSL 2, use the terminal inside your Linux distribution.

```sh
curl -fsSL https://github.com/ncsa/pqsee/archive/refs/heads/main.zip -o pqsee.zip
unzip -q pqsee.zip
cd pqsee-main
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"
cargo install --locked --path src/pqsee-rs
pqsee --version
```

</details>

From `pqsee-main`, run `pqsee analyze data/sample --summary` to check the build.

## Troubleshooting and details

- **Missing `winget` on Windows?** Install [App Installer](https://apps.microsoft.com/detail/9nblggh4nns1) from the Microsoft Store.
- **Missing tools?** On Ubuntu or Debian, run `sudo apt install curl unzip`. On Windows, use the built-in `curl.exe` and `tar.exe` commands.
- **Build failed?** PQSee uses the Rust 2024 edition. Check the [compiler and build prerequisites](DETAILS.md#install-pqsee-on-linux-macos-or-windows) for your system.
- **Wrong interface or no default route?** Check the `Listening on` line. `-i auto` picks the default IPv4 route, falling back to IPv6. A VPN can change that choice. Replace `-i auto` with `-i "Wi-Fi"`, `-i en0`, or `-i eth0` to select an interface yourself. List interfaces with `netsh interface show interface` on Windows, `ifconfig -l` on macOS, or `ip -br link` on Linux and WSL 2.
- **No handshakes in WSL 2?** PQSee captures traffic on the selected [WSL network interface](https://learn.microsoft.com/en-us/windows/wsl/networking). It does not see all traffic across the Windows host. While capture is running, open a second terminal in the same WSL distribution and run `curl -I https://example.com` to generate an HTTPS handshake. To capture traffic from a Windows browser, run PQSee in Command Prompt or PowerShell as Administrator.
- **Windows capture fails?** Use PQSee 0.2.2 or later. Check `pktmon status` for an existing session. PQSee uses [Windows Packet Monitor and ETW](DETAILS.md#windows) without an extra driver.
- **Want a longer capture?** Omit `--duration 30` and press Ctrl+C to finish. If the output folder already exists, PQSee adds a number to the new folder.
- **Windows cannot find uv?** Reopen Command Prompt or PowerShell in `pqsee-main` and run `uv run src/pqsee_zeek_demo.py data/sample`.

See [the sample live report](DETAILS.md#2-a-live-pqc-handshake-on-a-network-interface), [how to read a packet capture](DETAILS.md#1-pqc-in-a-raw-packet-capture), [the CSV files](DETAILS.md#7-output-files), or [more troubleshooting](DETAILS.md#error-messages).
