# Getting started with PQSee

## 1. Read raw Zeek logs

Run the [Python script](../pqsee_zeek_demo.py) with [uv](https://docs.astral.sh/uv/). It reads Zeek JSON logs and prints a summary. Choose your platform to download the [sample logs](../../data/sample) and script, install uv, and run the example. If you already have uv and the repository, run only the last line from the repository root.

<details>
<summary><strong>Windows CMD</strong></summary>

Open Command Prompt in a writable folder. Windows includes both `curl` and `tar`.

```cmd
curl -fsSL https://github.com/ncsa/pqsee/archive/refs/heads/main.zip -o pqsee.zip
tar -xf pqsee.zip
cd pqsee-main
winget install --id astral-sh.uv -e
set "PATH=%LOCALAPPDATA%\Microsoft\WinGet\Links;%PATH%"
uv run src/pqsee_zeek_demo.py data/sample
```

</details>

<details>
<summary><strong>WSL 2 / macOS / Linux</strong></summary>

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

**Expected terminal output**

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

**Use your own logs.** Replace `data/sample` with the folder containing your JSON `ssl.log`, `ssh.log`, or `x509.log` files. To save six CSV tables, add a new output folder as the last argument.

```sh
uv run src/pqsee_zeek_demo.py "/path/to/zeek-logs" results
```

## 2. Live capture

Choose your platform to download [PQSee 0.2.2](https://github.com/ncsa/pqsee/releases/tag/v0.2.2) and capture 20 seconds of traffic. If you already have the executable in your current folder, run only the last line.

<details>
<summary><strong>Windows CMD</strong></summary>

Open Command Prompt **as Administrator** in a writable folder.

```cmd
curl -fsSL https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-Windows-x86_64.exe -o pqsee.exe
pqsee.exe analyze -i auto --live --extended --system-info --duration 20
```

</details>

<details>
<summary><strong>WSL 2 / macOS / Linux</strong></summary>

Run these commands in your terminal. For WSL 2, use a Linux terminal inside your distribution.

```sh
curl -fsSL "https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-$(uname -s)-$(uname -m)" -o pqsee
chmod +x ./pqsee
sudo ./pqsee analyze -i auto --live --extended --system-info --duration 20
```

</details>

Open a new HTTPS site during the capture. PQSee selects the default network interface, updates the display every second, and saves the final CSV files in `pqsee-results`.

### Read the live view

![PQSee displaying a 20-second capture on macOS](demo/live-en0.svg)

With `--system-info`, the bottom of the live view and final report shows the OS, kernel version, CPU, interface, and TCP and UDP counts. Omit the flag to hide these details.

For the full view with the footer, use a terminal at least 110 columns wide and 43 rows tall. The left side shows client offers, the middle shows counts by network layer, and the right side shows server selections. `WIRE` shows the first bytes of the latest handshake fields.

## Build from Source

Use this option to build the latest code from the main branch with Rust 2024. Choose one platform and run the commands in a new folder. See [build prerequisites](DETAILS.md#install-pqsee-on-linux-macos-or-windows) if you need a C compiler.

<details>
<summary><strong>Windows CMD</strong></summary>

Open Command Prompt. Accept the Visual Studio C++ build tools if prompted.

```cmd
curl -fsSL https://github.com/ncsa/pqsee/archive/refs/heads/main.zip -o pqsee.zip
tar -xf pqsee.zip
cd pqsee-main
winget install --id Rustlang.Rustup -e
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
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
- **Missing tools?** On Ubuntu or Debian, run `sudo apt install curl unzip`. On Windows, use the built-in `curl` and `tar` commands.
- **Build failed?** PQSee uses the Rust 2024 edition. Check the [compiler and build prerequisites](DETAILS.md#install-pqsee-on-linux-macos-or-windows) for your system.
- **Wrong interface or no default route?** Check the `Listening on` line. `-i auto` picks the default IPv4 route, falling back to IPv6. A VPN can change that choice. Replace `-i auto` with `-i "Wi-Fi"`, `-i en0`, or `-i eth0` to select an interface yourself. List interfaces with `netsh interface show interface` on Windows, `ifconfig -l` on macOS, or `ip -br link` on Linux and WSL 2.
- **No handshakes in WSL 2?** PQSee captures traffic on the selected [WSL network interface](https://learn.microsoft.com/en-us/windows/wsl/networking). It does not see all traffic across the Windows host. While capture is running, open a second terminal in the same WSL distribution and run `curl -I https://example.com` to generate an HTTPS handshake. To capture traffic from a Windows browser, run PQSee in Windows CMD as Administrator.
- **Windows capture fails?** Use PQSee 0.2.2 or later. Check `pktmon status` for an existing session. PQSee uses [Windows Packet Monitor and ETW](DETAILS.md#windows) without an extra driver.
- **Want a longer capture?** Omit `--duration 20` and press Ctrl+C to finish. If the output folder already exists, PQSee adds a number to the new folder.
- **Windows cannot find uv?** Reopen Command Prompt in `pqsee-main` and run `uv run src/pqsee_zeek_demo.py data/sample`.

See [the sample live report](DETAILS.md#2-a-live-pqc-handshake-on-a-network-interface), [how to read a packet capture](DETAILS.md#1-pqc-in-a-raw-packet-capture), [the CSV files](DETAILS.md#7-output-files), or [more troubleshooting](DETAILS.md#error-messages).
