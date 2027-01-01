# PQSee hands-on tutorial

**Measuring post-quantum key exchange with Zeek logs and packet captures**

Anita Nikolich, Phuong Cao and Ryan Walker · NCSA, University of Illinois Urbana-Champaign · December 17, 2026

**Before the session, complete Step 1.** It installs PQSee, runs a sample and downloads the recording. You can then work offline. The 20-minute lab uses public files and requires no administrator access, live traffic, Rust or Zeek.

**During the session, [start at Step 2](#2-read-the-zeek-logs).** You'll compare what two clients offered with what their servers chose, then explain what a result of 100% means.

[Install](#1-download-and-install-pqsee) · [Read the logs](#2-read-the-zeek-logs) · [Select a day](#3-select-one-day) · [Analyze packets](#4-analyze-the-recording) · [Replay](#5-replay-the-handshakes) · [Filter](#6-isolate-tcp-port-9443) · [Report](#7-explain-the-100-result) · [Troubleshooting](#troubleshooting)

## 1. Download and install PQSee

Open a terminal and paste **one** block for your system. It creates `pqsee-lab` in your home directory and installs [PQSee 0.3.9](https://github.com/ncsa/pqsee/releases/tag/v0.3.9) there to match the slides. The installer checks the program and sample archive against the release [SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.9/SHA256SUMS).

### macOS, Linux or WSL 2

Use Terminal on macOS or a Linux shell with Bash and `curl`. In WSL 2, use your Linux home directory.

```sh
mkdir -p "$HOME/pqsee-lab" &&
cd "$HOME/pqsee-lab" &&
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.sh &&
bash install.sh sample &&
curl -fsSLo lab.pcap https://raw.githubusercontent.com/ncsa/pqsee/v0.3.9/data/pqc-pcaps/real/real-handshakes.pcap &&
./pqsee --version &&
ls -lh sample/ssl.log sample/ssh.log lab.pcap
```

### Windows x64

Open **PowerShell** as a regular user. For the rest of the lab, expand the **Windows PowerShell** sections under the shell commands.

```powershell
New-Item -ItemType Directory -Force -Path "$HOME\pqsee-lab" | Out-Null
Set-Location "$HOME\pqsee-lab"
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.cmd && call .\install.cmd sample"
curl.exe -fsSLo lab.pcap https://raw.githubusercontent.com/ncsa/pqsee/v0.3.9/data/pqc-pcaps/real/real-handshakes.pcap
.\pqsee.exe --version
Get-Item .\sample\ssl.log, .\sample\ssh.log, .\lab.pcap
```

### Check your setup

![Sample output with PQSee 0.3.9, two hybrid TLS exchanges out of three and two hybrid SSH exchanges out of four](assets/tutorial/sample-summary.png)

**You're ready** if you see `pqsee 0.3.9`, **2 of 3** for TLS, **2 of 4** for SSH and a `lab.pcap` file of about 1.2 MB. The installer saved the logs in `sample/` and the first reports in `pqsee-results/`.

You can stop here until the session. Step 6 uses `tcpdump` or Wireshark's TShark to filter a saved file. If you have neither, follow the pictures and counts in Steps 6 and 7.

## 2. Read the Zeek logs

**Start here during the session.** Return to the lab folder. Keep this terminal open for the remaining steps. Read the first record of each log, then run PQSee on the folder.

```sh
cd "$HOME/pqsee-lab"
head -n 1 sample/ssl.log
head -n 1 sample/ssh.log
./pqsee analyze sample zeek-results --summary
```

<details>
<summary>Windows PowerShell</summary>

```powershell
Set-Location "$HOME\pqsee-lab"
Get-Content .\sample\ssl.log -TotalCount 1
Get-Content .\sample\ssh.log -TotalCount 1
.\pqsee.exe analyze sample zeek-results --summary
```

</details>

The terminal prints a full JSON record on each line. Find these fields.

| TLS in `ssl.log` | SSH in `ssh.log` |
| --- | --- |
| ![TLS curve X25519MLKEM768 and established true](assets/tutorial/tls-fields.png) | ![SSH key exchange mlkem768x25519-sha256 and host key ssh-mldsa44](assets/tutorial/ssh-fields.png) |
| `curve` gives the selected group. `established` tells you whether the handshake completed. | `kex_alg` gives the key exchange. `host_key_alg` describes how the server authenticated itself. |

A **hybrid** exchange combines a classical algorithm such as X25519 with a post-quantum mechanism such as ML-KEM. Why does the TLS result change from **2 of 3** to **1 of 2** when you count only completed handshakes?

```sh
cat sample/ssl.log
cat zeek-results/tls-handshake-outcomes.csv
```

<details>
<summary>Windows PowerShell</summary>

```powershell
Get-Content .\sample\ssl.log
Get-Content .\zeek-results\tls-handshake-outcomes.csv
```

</details>

![Three TLS records. The first hybrid and third classical handshakes completed. The second hybrid handshake did not.](assets/tutorial/tls-outcomes.png)

Record 2 names the hybrid group but has `established: false`. Counting only completed handshakes removes that record from both the hybrid count and the total.

## 3. Select one day

Build one hour of archived TLS logs from the sample. Ask PQSee for January 1, 2025. The start date is included and the end date is excluded.

```sh
mkdir -p archive/2025-01-01
gzip -c sample/ssl.log > archive/2025-01-01/ssl.00:00:00-01:00:00.log.gz
./pqsee analyze archive day-results --start 2025-01-01 --end 2025-01-02 --summary
```

<details>
<summary>Windows PowerShell</summary>

Windows uses underscores in the hourly filename. These commands use the built-in .NET gzip compressor.

```powershell
$day = New-Item -ItemType Directory -Force -Path .\archive\2025-01-01
$log = [IO.File]::ReadAllBytes((Resolve-Path .\sample\ssl.log).Path)
$file = [IO.File]::Create((Join-Path $day.FullName 'ssl.00_00_00-01_00_00.log.gz'))
$gzip = [IO.Compression.GZipStream]::new($file, [IO.Compression.CompressionMode]::Compress)
try { $gzip.Write($log, 0, $log.Length) } finally { $gzip.Dispose() }
.\pqsee.exe analyze archive day-results --start 2025-01-01 --end 2025-01-02 --summary
```

</details>

![January 1 timeline with one hour of data from midnight to 01:00 and 23 hours without a log](assets/tutorial/archive-hours.png)

**Check the time window.** PQSee finds two hybrid exchanges out of three. Only the first hour has a file. The other 23 hours tell us nothing about traffic.

## 4. Analyze the recording

Switch from the synthetic logs to `lab.pcap`, the [public recording](https://github.com/ncsa/pqsee/tree/v0.3.9/data/pqc-pcaps/real) you downloaded in Step 1. Applications on one computer exchanged these packets over its loopback interface.

```sh
./pqsee analyze lab.pcap packet-results --summary
grep ',TLS,hybrid_key_exchange,' packet-results/daily-adoption.csv
```

<details>
<summary>Windows PowerShell</summary>

```powershell
.\pqsee.exe analyze lab.pcap packet-results --summary
Select-String -SimpleMatch ',TLS,hybrid_key_exchange,' .\packet-results\daily-adoption.csv
```

</details>

![Recording summary showing 17 of 66 hybrid TLS exchanges and 4 of 7 hybrid SSH exchanges](assets/tutorial/packet-summary.png)

Check for **2,294 packets**. Of 76 TLS records, 66 name a group and 17 of those are hybrid **(25.8%)**. The remaining ten have no group to classify. SSH has **4 of 7** hybrid exchanges **(57.1%)**. These are different data from Step 2, so the percentages cannot establish a trend.

## 5. Replay the handshakes

Widen your terminal to about 102 columns by 36 rows. Watch the clock at the top and press **`p` near 00:00:09**. Here `--live` replays the saved recording. It reads no traffic from your network.

```sh
PQSEE_THEME=neon ./pqsee analyze lab.pcap --live --tui --extended --speed 1 --refresh 0.25 run1-results
```

<details>
<summary>Windows PowerShell</summary>

```powershell
$env:PQSEE_THEME = 'neon'
.\pqsee.exe analyze lab.pcap --live --tui --extended --speed 1 --refresh 0.25 run1-results
```

</details>

**`p` freezes the display.** PQSee keeps reading packets and can finish while the screen is frozen. If you miss the moment, use the pictures below.

![Frozen dashboard at nine seconds showing the chart, application rows, packet counts, recent events and unique identifiers](assets/tutorial/replay.png)

Read the dashboard from top to bottom.

1. **Chart.** The header counts 10 of 14 records across several protocols. For the TLS rate, read **TLS key exchange**.
2. **Layer table.** Press `4`, select **TLS key exchange** with the arrows and press `d`. All seven client offers included a hybrid group. Only three selections used it. The other four used classical `x25519`.
3. **Recent events.** Find port 9443 on the left. The panel on the right counts distinct identifiers. Repeated events can leave that count unchanged.

![TLS details showing seven offers, three selections of X25519MLKEM768 and four selections of x25519](assets/tutorial/offers-and-selections.png)

### Compare the same offer on two ports

Press **`t`** for **Upgrade Targets**. Find the two rows starting with `c0.legacy` and `c0.pq.`. Both clients offered `X25519MLKEM768` in the ClientHello. Which server selected it?

![Upgrade Targets table showing the client offer and server choice for each test endpoint](assets/tutorial/upgrade-targets.png)

| Test endpoint | ServerHello from the recording | What happened |
| --- | --- | --- |
| `c0.legacy.demo.test:9445` | ![Frame 194 selected x25519, group 29](assets/tutorial/server-hello-9445.png) | Frame 194 selected the classical group. Ask the service owner to check the configuration. |
| `c0.pq.demo.test:9443` | ![Frame 70 selected X25519MLKEM768, group 4588](assets/tutorial/server-hello-9443.png) | Frame 70 selected the hybrid group. We'll isolate this port next. |

Each row describes an observed exchange. A single selection cannot establish every group the server supports.

Press `s` to save the displayed text in `pqsee-live-snapshot.txt`. Press `p` to resume the display. **Let the replay finish** for a complete report. Pressing `q` saves partial results.

<details>
<summary>Dashboard keys and the final replay count</summary>

![Keyboard help including p to freeze, t for targets, r to mask names, s to save text and question mark for help](assets/tutorial/dashboard-keys.png)

Press `3`, `2` or `1` to jump to transport, internet or link statistics. Press `c` to hide the chart, `r` to mask endpoint names on screen and `?` for help. Rename the snapshot before saving another.

The completed replay in `run1-results/daily-adoption.csv` has **21 of 70** hybrid TLS exchanges. The `--extended` option includes four additional STARTTLS exchanges, all hybrid. Step 4 counted **17 of 66** in the same recording.

</details>

## 6. Isolate TCP port 9443

Keep requests **to** port 9443 and replies **from** it. The filter reads `lab.pcap` and writes a smaller file called `service.pcap`. It needs no capture privileges.

```sh
tcpdump -nr lab.pcap -w service.pcap 'tcp port 9443'
./pqsee analyze service.pcap service-results --summary
```

<details>
<summary>Windows PowerShell or a computer with TShark</summary>

On Windows with Wireshark in its default location, run the following in PowerShell.

```powershell
& "$env:ProgramFiles\Wireshark\tshark.exe" -n -r lab.pcap -Y "tcp.port == 9443" -w service.pcap
.\pqsee.exe analyze service.pcap service-results --summary
```

On macOS or Linux with TShark, use this block instead of the `tcpdump` block.

```sh
tshark -n -r lab.pcap -Y 'tcp.port == 9443' -w service.pcap
./pqsee analyze service.pcap service-results --summary
```

</details>

![Filtered summary with seven hybrid TLS selections out of seven known groups](assets/tutorial/service-summary.png)

**Check your result.** The filter kept **297 of 2,294 packets**. PQSee wrote **15 TLS records** and reports **7 of 7** hybrid exchanges. What happened to the other eight records?

<details>
<summary>Optional second replay of the filtered file</summary>

```sh
PQSEE_THEME=neon ./pqsee analyze service.pcap --live --tui --extended --speed 1 --refresh 0.25 run2-results
```

**Windows PowerShell**

```powershell
$env:PQSEE_THEME = 'neon'
.\pqsee.exe analyze service.pcap --live --tui --extended --speed 1 --refresh 0.25 run2-results
```

Near `00:00:42` on the recording clock, press `p` and expand **TLS key exchange** with `d`. This frame shows 7 hybrid offers out of 11 offers and 7 hybrid selections out of 7 known selections.

![Filtered replay showing seven hybrid selections and eleven offers so far](assets/tutorial/service-replay.png)

</details>

## 7. Explain the 100% result

Open the report for the filtered recording. If you skipped the filter, read the same two rows in the picture.

```sh
grep ',TLS,hybrid_key_exchange,' service-results/daily-adoption.csv
grep '^curve,' service-results/tls-handshake-outcomes.csv
```

<details>
<summary>Windows PowerShell</summary>

```powershell
Select-String -SimpleMatch ',TLS,hybrid_key_exchange,' .\service-results\daily-adoption.csv
Select-String -Pattern '^curve,' .\service-results\tls-handshake-outcomes.csv
```

</details>

![Dated and TOTAL rows from daily-adoption.csv, each with the counts 15, 7 and 7](assets/tutorial/service-csv.png)

Read the **dated row** once. The `TOTAL` row repeats it because this recording covers one day.

| CSV field | Count | Meaning |
| --- | ---: | --- |
| `log_records_in_scope` | 15 | TLS records on port 9443 |
| `records_with_algorithm` | 7 | Records naming a selected group |
| `pqc_records` | 7 | Records naming a hybrid group |

**Hybrid share** is 7 ÷ 7 = **100%**. **Field coverage** is 7 ÷ 15 = **46.7%**. The outcomes file lists eight records with a missing group. Their key exchange is unknown. If no record names a group, report the hybrid share as unavailable.

**What would you tell the service owner?**

> In the December 11, 2026 loopback recording on TCP port 9443, 7 of 15 TLS records named a group. All seven selected X25519MLKEM768. The other eight records had no group to classify.

## 8. Apply the lab to an approved service

**Optional after the session.** Agree on one service, sensor and time window with the service owner. Ask the network team for an approved recording that includes both directions of a test connection. Check for dropped packets. Keep local packets, names and logs off the shared screen.

For an approved file named `site.pcap` in a private working directory with PQSee, run the following.

```sh
./pqsee analyze site.pcap site-results --summary
```

<details>
<summary>Windows PowerShell</summary>

```powershell
.\pqsee.exe analyze site.pcap site-results --summary
```

</details>

Report the total, known and hybrid counts separately for TLS and SSH. Share only approved aggregates.

## 9. Compare before and after an upgrade

Consider two **illustrative** windows of 100 TLS records each for the same service.

![Before the upgrade, 45 hybrid, 45 other known and 10 unknown. Afterward, 48 hybrid, 12 other known and 40 unknown.](assets/tutorial/before-and-after.png)

| Measurement | Before | After |
| --- | ---: | ---: |
| Hybrid share | 45/90 = 50% | 48/60 = 80% |
| Field coverage | 90/100 = 90% | 60/100 = 60% |

The sensor saw three more hybrid exchanges and 30 fewer records with a known group. Check for missing hours, packet loss and changes in the client mix before attributing the increase to the upgrade. Repeat with the same sensor, hours, version and analysis options.

## Troubleshooting

| If you see this | Try this |
| --- | --- |
| Download failed | Check access to GitHub and [the recording](https://raw.githubusercontent.com/ncsa/pqsee/v0.3.9/data/pqc-pcaps/real/real-handshakes.pcap). If downloads are blocked, ask for the matching release binary, `sample/` and `lab.pcap`. |
| `pqsee` or `lab.pcap` cannot be found | Return to the lab folder with the first line of Step 2. Use `./pqsee` on macOS or Linux and `.\pqsee.exe` in PowerShell. |
| `Output already exists` | Choose a fresh report folder such as `zeek-results-2`. Use that name in later commands that read the report. |
| No log records | Check that each log line contains a JSON object with a numeric `ts` timestamp. Renaming a tab-separated file does not convert it. |
| No archived hours | Check the date folder, hourly filename and exclusive end date in Step 3. |
| Dashboard closes too fast | Use the pictures in Step 5 or rerun with `--speed 0.25` and a fresh output folder. |
| No groups after filtering | Use TCP port `9443`, check both directions and confirm that the trace includes the handshake. |

[Getting started](src/getting-started/README.md) · [Output files](src/getting-started/DETAILS.md#7-output-files) · [PQC catalog](CATALOG.md) · [Back to setup](#1-download-and-install-pqsee)
