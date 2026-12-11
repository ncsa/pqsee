# Getting Started with PQSee

This guide takes you through PQSee step by step. You will run it on a packet capture of real post-quantum handshakes, on logs written by Zeek 8 and Zeek 9, and on a small synthetic sample. Then you will learn to read each output, run PQSee on your own Zeek logs or packet capture, and create an adoption report.

PQSee finds evidence of post-quantum cryptography (PQC) in TLS and SSH traffic. It reads the algorithms Zeek recorded during key exchange, SSH server authentication, and X.509 certificate processing. It takes three kinds of input:

| Input | Example in this repository | Needs Zeek installed |
|---|---|---|
| A packet capture (`.pcap`, `.pcapng`). PQSee runs Zeek on it. | [`data/pqc-pcaps`](../../data/pqc-pcaps/README.md), 384 captures | yes |
| A folder of Zeek logs as Zeek writes them (`ssl.log`, `ssh.log`, `x509.log`, in JSON) | [`data/zeek-logs`](../../data/zeek-logs/README.md), from Zeek 8.0.6 and Zeek 9.0.2 | no |
| A Zeek archive: one folder per day with hourly `*.log.gz` files | `data/sample`, written on first use | no |

All the example data is synthetic or was recorded on a loopback interface. It has no real addresses.

## What you need

- Python 3.8 or newer and [uv](https://docs.astral.sh/uv/getting-started/installation/). The first `uv run` sets up PQSee's environment, so it needs internet access.
- The analyzer also uses `gzip` and `grep`.
- A C++17 compiler (`c++`), `pkg-config`, and the json-c development headers and library. PQSee compiles a small helper to read TLS logs. Every example includes TLS logs, so you need these from step 1 on.
- Zeek 8.2.0 or newer to generate logs or process packet captures (step 1). You can run the Zeek log examples and the sample (steps 2 and 3), or analyze existing JSON logs, without installing Zeek. [Zeek installation](https://docs.zeek.org/en/current/install.html)
- For your own data: read access to gzip-compressed Zeek logs in JSON format (one record per line), or to a packet capture.

## 1. Run PQSee on a packet capture

One command reads a capture and counts the PQC in it. [`real-handshakes.pcap`](../../data/pqc-pcaps/real/README.md) holds real handshakes: OpenSSL, LibreSSL, curl, Python, Node.js, Go, Java, Chrome, Firefox and OpenSSH, each with its own defaults, talking to test servers on one machine.

```sh
git clone https://github.com/ncsa/pqsee
cd pqsee
uv run analyze.py data/pqc-pcaps/real/real-handshakes.pcap capture-results
```

PQSee runs Zeek on the capture and writes six CSV files to `capture-results`. With Zeek 9.0.2 the terminal shows:

```console
$ uv run analyze.py data/pqc-pcaps/real/real-handshakes.pcap capture-results
Published aggregate CSVs in capture-results. Hourly archives analyzed: 3.
$ cat capture-results/pqc-algorithms.csv
algorithm,kex_alg,host_key_alg,curve,certificate.key_alg,certificate.sig_alg
ML-DSA-87,0,0,0,2,4
SLH-DSA-SHA2-128s,0,0,0,1,2
X25519MLKEM768,0,0,19,0,0
mlkem768nistp256-sha256,1,0,0,0,0
mlkem768x25519-sha256,2,0,0,0,0
sntrup761x25519-sha512,1,0,0,0,0
ssh-mldsa44-ed25519@openssh.com,0,1,0,0,0
$ head -7 capture-results/daily-adoption.csv | cut -d, -f3-8
protocol,measure,log_records_in_scope,records_with_algorithm,pqc_records,pqc_pct_of_records_with_algorithm
SSH,hybrid_key_exchange,7,7,4,57.142857
SSH,host_key,7,7,1,14.285714
TLS,hybrid_key_exchange,78,68,19,27.941176
TLS,hybrid_key_exchange_established_only,68,68,19,27.941176
X.509,certificate_public_key,7,7,3,42.857143
X.509,certificate_signature,7,7,6,85.714286
```

How to read it:

- **TLS:** 19 handshakes selected the hybrid group `X25519MLKEM768`. That is 27.9% of the 68 handshakes with a recorded group.
- **SSH:** 4 of 7 sessions used a hybrid key exchange (three with ML-KEM, one with sntrup761), and one server presented a composite ML-DSA host key.
- **Certificates:** 3 of 7 certificates carry a post-quantum key (two ML-DSA-87, one SLH-DSA), and 6 are signed with ML-DSA-87 or SLH-DSA. They are visible because those handshakes used TLS 1.2 (see [Known limitations](../../README.md#known-limitations)).

Step 4 explains each file and column. Every capture in [`data/pqc-pcaps`](../../data/pqc-pcaps/README.md) works the same way, for example `data/pqc-pcaps/profiles/01-tls-standards.pcap`. That dataset also has captures with experimental and national algorithms. `analyze.py` counts the algorithms on its list ([`algorithms.py`](../campus_analysis/algorithms.py)) and reports any other name as `(unlisted)`.

## 2. Run PQSee on Zeek 8 and Zeek 9 logs

If you already have Zeek logs, PQSee reads them directly, and you do not need Zeek on the machine where you run PQSee. [`data/zeek-logs`](../../data/zeek-logs/README.md) holds the logs that Zeek 8.0.6 and Zeek 9.0.2 wrote for the same two synthetic captures (TLS 1.3, TLS 1.2 with post-quantum certificates, and SSH). Point PQSee at a folder with `ssl.log`, `ssh.log` and `x509.log`:

```console
$ uv run analyze.py data/zeek-logs/zeek-9.0.2 zeek-9-results
Published aggregate CSVs in zeek-9-results. Hourly archives analyzed: 3.
$ cat zeek-9-results/pqc-algorithms.csv
algorithm,kex_alg,host_key_alg,curve,certificate.key_alg,certificate.sig_alg
ML-DSA-65,0,0,0,1,0
ML-DSA-87,0,0,0,1,2
MLKEM768,0,0,1,0,0
SLH-DSA-SHA2-128s,0,0,0,1,1
SecP256r1MLKEM768,0,0,1,0,0
SecP384r1MLKEM1024,0,0,1,0,0
X25519MLKEM768,0,0,3,0,0
mlkem1024nistp384-sha384,1,0,0,0,0
mlkem768x25519-sha256,1,0,0,0,0
sntrup761x25519-sha512,1,0,0,0,0
ssh-mldsa-65,0,1,0,0,0
ssh-mldsa44-ed25519,0,1,0,0,0
$ uv run analyze.py data/zeek-logs/zeek-8.0.6 zeek-8-results
Published aggregate CSVs in zeek-8-results. Hourly archives analyzed: 3.
$ diff -r zeek-8-results zeek-9-results
```

`diff` prints nothing: PQSee reports the same algorithms and counts from both Zeek versions. The logs themselves differ:

| Log | Field | Zeek 8.0.6 | Zeek 9.0.2 |
|---|---|---|---|
| `x509.log` | `certificate.key_type`, `certificate.key_length` | logged for the RSA certificate only | also logged for the ML-DSA and SLH-DSA certificates |
| `ssh.log` | host key fingerprint | `host_key` | `host_key_fingerprint` |

PQSee reads the algorithm from `certificate.key_alg` and `certificate.sig_alg`, which both versions log, so it does not depend on the fields that changed. [`data/zeek-logs/README.md`](../../data/zeek-logs/README.md) lists every value in the two sets of logs.

The helper scripts of step 5 read these folders too:

```console
$ INPUT_ZEEK_LOGS=data/zeek-logs/zeek-9.0.2 src/getting-started/extract_ssh_pqc_signatures.sh
Src,Dest,Key Exchange,Encryption,PQC (Y/N),Host Key
127.0.0.1,127.0.0.1,mlkem768x25519-sha256,chacha20-poly1305@openssh.com,Y,ssh-mldsa-65
127.0.0.1,127.0.0.1,mlkem1024nistp384-sha384,chacha20-poly1305@openssh.com,Y,ssh-mldsa44-ed25519
127.0.0.1,127.0.0.1,sntrup761x25519-sha512,chacha20-poly1305@openssh.com,Y,ssh-ed25519
127.0.0.1,127.0.0.1,(unlisted),chacha20-poly1305@openssh.com,unknown,ssh-ed25519
127.0.0.1,127.0.0.1,(unlisted),chacha20-poly1305@openssh.com,unknown,ssh-ed25519
127.0.0.1,127.0.0.1,curve25519-sha256,chacha20-poly1305@openssh.com,N,ssh-ed25519
```

The two `(unlisted)` rows are key exchanges that `analyze.py` does not have on its list: `frodokem976x25519-sha512` and `scloudp192aesnistp384-sha384`, experimental names for hybrids with FrodoKEM and with China's SCloud+. The synthetic captures carry them on purpose, to show what a tool does with a name it does not know.

## 3. Run the sample to get acquainted with the output

The sample is the smallest input: a Zeek archive with a few hand-written records, which PQSee writes on first use.

```sh
export INPUT_ZEEK_LOGS=./data/sample
uv run analyze.py "$INPUT_ZEEK_LOGS"
```

The sample contains three TLS records, four SSH records, and four certificates. The command prints the directory containing six aggregate CSVs. The first run writes to `pqsee-results`. Later runs use `pqsee-results-2`, `pqsee-results-3`, and so on. Set `RESULTS` to the directory printed by your run.

```sh
RESULTS=pqsee-results
cat "$RESULTS/pqc-algorithms.csv"
```

For a user-level installation of the archive analyzer, run `./install.sh`. From the checkout, `pqsee-campus "$INPUT_ZEEK_LOGS"` then analyzes the prepared sample archives.

## 4. Read the results

### `pqc-algorithms.csv`

Start with this file. Each row is a PQC algorithm PQSee found. The other columns count the log records where it appeared, one column per Zeek field. A certificate can count in both certificate columns. These rows are from the sample:

| algorithm | kex_alg | host_key_alg | curve | certificate.key_alg | certificate.sig_alg |
|---|---:|---:|---:|---:|---:|
| 2.16.840.1.101.3.4.3.17 | 0 | 0 | 0 | 2 | 1 |
| ssh-mldsa44 | 0 | 1 | 0 | 0 | 0 |

The first row shows ML-DSA-44 twice as the subject's public key algorithm and once as the issuer's certificate signature algorithm. The SSH row shows one server host key. For classical algorithms and missing fields, see `algorithm-totals.csv`. For adoption rates and their denominators, see `daily-adoption.csv`.

X.509 certificates name algorithms with object identifiers (OIDs). The ML-DSA OIDs are:

| X.509 ASN.1 object identifier | Algorithm |
|---|---|
| `2.16.840.1.101.3.4.3.17` | id-ml-dsa-44 |
| `2.16.840.1.101.3.4.3.18` | id-ml-dsa-65 |
| `2.16.840.1.101.3.4.3.19` | id-ml-dsa-87 |

Only ML-DSA-44 appears in this sample. See the [NIST algorithm register](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) for the full list.

### The other files

- `daily-adoption.csv`: adoption rates by day and protocol, with the counts behind each rate.
- `algorithm-totals.csv`: every value seen in each field, including classical algorithms and missing values.
- `ssh-host-key-summary.csv`: daily counts of SSH connections with a PQC host key, and how many distinct servers presented one.
- `tls-cipher-group-pairs.csv`: TLS records by TLS version, cipher suite and key-exchange group, split by whether the handshake completed.
- `tls-handshake-outcomes.csv`: completed and incomplete TLS handshakes by cipher suite and key-exchange group.

These files contain algorithm names, dates and counts, but no IP addresses.

## 5. Look at SSH connections, client networks and certificates

Three helper scripts show more detail. Run them from the repository root. Each reads `INPUT_ZEEK_LOGS` and prints CSV.

These helpers show client addresses and networks. With real traffic, keep their output local. They are also different from the older scripts with the same names in `src/separated_scripts`.

### SSH connections

```sh
src/getting-started/extract_ssh_pqc_signatures.sh
```

This prints one row per SSH connection. For the sample:

```csv
Src,Dest,Key Exchange,Encryption,PQC (Y/N),Host Key
192.0.2.10,198.51.100.20,mlkem768x25519-sha256,aes256-ctr,Y,ssh-mldsa44
192.0.2.11,198.51.100.20,curve25519-sha256,aes256-ctr,N,ssh-ed25519
192.0.2.12,203.0.113.30,sntrup761x25519-sha512@openssh.com,chacha20-poly1305@openssh.com,Y,ssh-ed25519
192.0.2.13,203.0.113.30,diffie-hellman-group14-sha256,aes128-ctr,N,ssh-ed25519
```

The `PQC (Y/N)` column describes the key exchange only:

- `Y`: a recognized hybrid key exchange
- `N`: a recognized classical key exchange
- `unknown`: the key exchange is missing, failed or not recognized. The Key Exchange column then shows `(missing)`, `Algorithm negotiation failed` or `(unlisted)`.

The host key is shown separately, so a connection can use PQC key exchange with a classical host key, as the third row does. See [Zeek's SSH log fields](https://docs.zeek.org/en/current/scripts/base/protocols/ssh/main.zeek.html) for what each field means.

### Client networks

```sh
src/getting-started/count_unique_client_ip_prefix.sh
```

This counts PQC records for each client network. For the sample:

```csv
client_network,ssh_pqc,tls_pqc,total_pqc,tls_pqc_established
192.0.0.0/16,2,1,3,1
198.51.0.0/16,0,1,1,0
```

How the counts work:

- Client addresses (`id.orig_h`) are grouped by IPv4 `/16` or IPv6 `/48`.
- An SSH record counts if its key exchange or server host key is PQC.
- A TLS record counts if its selected group is hybrid, or if its server certificate chain matches an X.509 record with a PQC key or signature.
- Each record counts once, even when several fields match.
- `tls_pqc_established` counts only the TLS records Zeek marked as established, because a group can be selected for a handshake that later fails.
- Records without a usable client address count only in the protocol-wide totals.

See [Zeek's TLS log fields](https://docs.zeek.org/en/current/scripts/base/protocols/ssl/main.zeek.html) for what each field means.

### Certificate signatures

```sh
src/getting-started/count_tls_pqc_signatures.sh
```

This counts PQC algorithms in the `certificate.sig_alg` field of `x509.log`. For the sample:

```csv
algorithm,certificate_field,records
2.16.840.1.101.3.4.3.17,certificate.sig_alg,1
```

A certificate record on its own does not identify the client or show that a TLS session completed.

## 6. Run PQSee on your own logs or packet capture

**A Zeek archive.** Start with a single day. Point `INPUT_ZEEK_LOGS` at the folder that holds one subfolder per day, named `YYYY-MM-DD`. In an archive PQSee reads only hourly files named like `ssh.00:00:00-01:00:00.log.gz`, `ssl.00:00:00-01:00:00.log.gz` and `x509.00:00:00-01:00:00.log.gz`, and skips any other file without a warning, so check your file names first.

Change the dates below to a day in your logs. `--start` is inclusive and `--end` is exclusive. The output folder (`day-results` here) must not exist yet.

```sh
export INPUT_ZEEK_LOGS=/path/to/zeek-archive
uv run analyze.py "$INPUT_ZEEK_LOGS" day-results --start 2025-01-01 --end 2025-01-02
```

**Zeek logs that are not rotated.** Pass the folder that holds `ssl.log`, `ssh.log` and `x509.log`, as in step 2. The logs must be JSON (`LogAscii::use_json=T`). PQSee groups the records by UTC hour itself.

```sh
uv run analyze.py /path/to/zeek-logs logs-results
```

**A packet capture.** Pass a `.pcap` or `.pcapng` file, as in step 1. PQSee runs Zeek on it, groups the SSH, TLS and X.509 records by UTC hour, and deletes the temporary logs when it finishes. Certificate fields appear only if Zeek could see the certificates (see [Known limitations](../../README.md#known-limitations)). See [Zeek's quick start](https://docs.zeek.org/en/current/quickstart.html) for more on reading captures.

```sh
uv run analyze.py /path/to/traffic.pcap my-capture-results
```

## 7. Create the adoption report

The [example report](example-report.md) shows adoption rates, the most common negotiated ciphers, and PQC record counts for each client network. To create the same report from the sample:

```sh
uv run src/getting-started/inspect_logs.py report ./data/sample > "$RESULTS/report.md"
cat "$RESULTS/report.md"
```
Run this in the same terminal as step 3, so `RESULTS` is still set. In a new terminal, run `RESULTS=pqsee-results` first.

For your own report, use the same input and dates as step 6. 

```sh
uv run src/getting-started/inspect_logs.py report "$INPUT_ZEEK_LOGS" \
  --start 2025-01-01 --end 2025-01-02 > day-results/report.md
```

In the sample, hybrid TLS accounts for **2 of 3 selected groups (66.67%)** and **1 of 2 established sessions with a recorded group (50%)**. SSH uses hybrid key exchange in **2 of 4 records (50%)**. The DNS section marks adoption and network counts **not measured** because PQSee's getting-started workflow covers TLS and SSH. 

## 8. Compare with published baselines
Two published figures make useful reference points. They count different things, so keep the dates and units with every rate you compare.

| Sector | What the baseline counted | What to use from your report |
|---|---|---|
| Research and education (R&E) · NCSA | Sowa et al. reported **0.029%** hybrid adoption (6,044 of 20,556,816 OpenSSH connections) in their 2023–24 study. The observed exchange was sntrup761/X25519. [NCSA study, Fig. 2](https://arxiv.org/pdf/2408.00054) | Compare SSH connections with SSH connections. The comparison table uses all local SSH records as the denominator. The main SSH section also shows the rate among records with an identified exchange. |
| Industry · Cloudflare | On September 29, 2026, Cloudflare reported that **about 70%** of browser-generated HTTPS requests reaching its edge used hybrid ML-KEM. [Cloudflare measurement](https://blog.cloudflare.com/post-quantum-visibility/) | Use the established TLS rate with a recorded group as the closest local indicator. One TLS session can carry several requests, and the local traffic may include non-browser clients. |

For historical context, Figure 2 of the NCSA study compared its SSH baseline with about **1.78% TLS adoption at Cloudflare** during the earlier comparison period. For a later site measurement, select the same dates and browser traffic filter in Cloudflare Radar and record the period with your result. The synthetic sample illustrates the arithmetic. Use real site traffic to assess deployment. [NCSA study](https://arxiv.org/pdf/2408.00054) · [Cloudflare Radar](https://radar.cloudflare.com/post-quantum)

## Troubleshooting
- **"Output already exists. Choose a new directory."** Pick a new output folder name, or remove the old folder.
- **"Install Zeek 8.2.0 or newer to read a packet capture."** Zeek is not installed or not on your `PATH`. It is needed only for packet captures.
- **"Zeek found no SSH, TLS or X.509 records in the capture."** The capture contains no traffic PQSee can analyze.
- **"Zeek logs must be JSON, one record per line (LogAscii::use_json=T)."** The folder holds Zeek's default tab-separated logs. Write JSON logs: add `LogAscii::use_json=T` to the Zeek command, or `redef LogAscii::use_json = T;` to the site configuration.
- **`uv` cannot download packages.** The first run needs internet access to set up PQSee's environment.
- **"Analysis failed. Check the archive layout, time range, build dependencies and output permissions."** The most common cause is a missing C++ compiler, `pkg-config` or json-c library (see [What you need](#what-you-need)). Also check that your day folders are named `YYYY-MM-DD` and that your `--start` and `--end` dates fall within them.
