# Getting started with PQSee

This guide takes you through PQSee step by step. You will run it on a small synthetic sample, learn to read each output, then run it on your own Zeek logs or a packet capture and create an adoption report.
PQSee finds evidence of post-quantum cryptography (PQC) in TLS and SSH traffic. It reads the algorithms Zeek recorded during key exchange, SSH server authentication, and X.509 certificate processing.

## What you need

- Python 3.8 or newer and [uv](https://docs.astral.sh/uv/getting-started/installation/). The first `uv run` sets up PQSee's environment, so it needs internet access.
- The analyzer also uses `gzip` and `grep`.
- A C++17 compiler (`c++`), `pkg-config`, and the json-c development headers and library. PQSee compiles a small helper to read TLS logs. The sample includes TLS logs, so you need these for step 1 too.
- Zeek 8.2.0 or newer to generate logs or process packet captures. You can run the sample or analyze existing JSON archives without installing Zeek. [Zeek installation](https://docs.zeek.org/en/current/install.html)
- For your own data: read access to gzip-compressed Zeek logs in JSON format (one record per line), or to a packet capture.

## 1. Run the sample to get acquainted with pqsee

```sh
git clone https://github.com/ncsa/pqsee
cd pqsee
export INPUT_ZEEK_LOGS=./data/sample
uv run analyze.py "$INPUT_ZEEK_LOGS"
```

The sample contains three TLS records, four SSH records, and four certificates. The command prints the directory containing six aggregate CSVs. The first run writes to `pqsee-results`. Later runs use `pqsee-results-2`, `pqsee-results-3`, and so on. Set `RESULTS` to the directory printed by your run.

```sh
RESULTS=pqsee-results
cat "$RESULTS/pqc-algorithms.csv"
```

For a user-level installation of the archive analyzer, run `./install.sh`. From the checkout, `pqsee-campus "$INPUT_ZEEK_LOGS"` then analyzes the prepared sample archives.

## 2. Read the results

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

## 3. Look at SSH connections, client networks and certificates

Three helper scripts show more detail. Run them from the repository root. Each reads `INPUT_ZEEK_LOGS` and prints CSV.

These helpers show client addresses and networks. With real traffic, keep their output local. They are also different from the older scripts with the same names in `src/separated_scripts`.

### SSH connections

```sh
src/getting-started/extract_ssh_pqc_signatures.sh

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
- `unknown`: the key exchange is missing, failed or not recognized

The host key is shown separately, so a connection can use PQC key exchange with a classical host key, as the third row does. See [Zeek's SSH log fields](https://docs.zeek.org/en/current/scripts/base/protocols/ssh/main.zeek.html) for what each field means.

### Client networks

src/getting-started/count_unique_client_ip_prefix.sh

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


### Certificate signatures
```sh
src/getting-started/count_tls_pqc_signatures.sh
```

This counts PQC algorithms in the `certificate.sig_alg` field of `x509.log`. For the sample:


| Src | Dest | Key Exchange | Encryption | PQC (Y/N) | Host Key |
|---|---|---|---|:---:|---|
| 192.0.2.10 | 198.51.100.20 | mlkem768x25519-sha256 | aes256-ctr | Y | ssh-mldsa44 |
| 192.0.2.11 | 198.51.100.20 | curve25519-sha256 | aes256-ctr | N | ssh-ed25519 |

**Network counts.** The prefix helper groups the client address (`id.orig_h`) by IPv4 /16 or IPv6 /48. An SSH record qualifies if the key exchange or server host key uses PQC. A TLS record qualifies if the selected group is hybrid or an observed server-chain fingerprint matches an X.509 record with a PQC key or signature in the input. Each qualifying record counts once. A TLS selection can appear before the handshake completes, so the last column counts the subset Zeek marked established. Records with no usable client address contribute only to the protocol-wide statistics. [Zeek TLS fields](https://docs.zeek.org/en/current/scripts/base/protocols/ssl/main.zeek.html)

```csv
client_network,ssh_pqc,tls_pqc,total_pqc,tls_pqc_established
192.0.0.0/16,2,1,3,1
198.51.0.0/16,0,1,1,0
```

**Certificate signatures.** The TLS certificate helper counts recognized PQC algorithms in `x509.log`'s `certificate.sig_alg` field. In the sample it prints the following row. A certificate record alone identifies neither the client nor a completed TLS session.

```csv
algorithm,certificate_field,records
2.16.840.1.101.3.4.3.17,certificate.sig_alg,1
```

## 4. Run pqsee on your own logs or packet capture

Start with a single day. Point `INPUT_ZEEK_LOGS` at the folder that holds one subfolder per day, for example `2025-01-01/ssh.00:00:00-01:00:00.log.gz`. PQSee reads files whose names begin with `ssh.`, `ssl.` and `x509.`

Change the dates below to a day in your logs. `--start` is inclusive and `--end` is exclusive. The output folder (`day-results` here) must not exist yet.

```sh
export INPUT_ZEEK_LOGS=/path/to/zeek-archive
uv run analyze.py "$INPUT_ZEEK_LOGS" day-results --start 2025-01-01 --end 2025-01-02
```

To analyze a packet capture, pass a `.pcap` or `.pcapng` file instead. PQSee runs Zeek on it, groups the SSH, TLS and X.509 records by UTC hour, and deletes the temporary logs when it finishes. Certificate fields appear only if Zeek could see the certificates (see [Known limitations](../../README.md#known-limitations)). See [Zeek's quick start](https://docs.zeek.org/en/current/quickstart.html) for more on reading captures.

```sh
uv run analyze.py /path/to/traffic.pcap capture-results
```

## 5. Create the adoption report

The [example report](example-report.md) shows adoption rates, the most common negotiated ciphers, and PQC record counts for each client network. To create the same report from the sample:

```sh
uv run src/getting-started/inspect_logs.py report ./data/sample > "$RESULTS/report.md"
cat "$RESULTS/report.md"
```

For your own report, use the same input as step 4. 

```sh
uv run src/getting-started/inspect_logs.py report "$INPUT_ZEEK_LOGS" \
  --start 2025-01-01 --end 2025-01-02 > day-results/report.md
```

In the sample, hybrid TLS accounts for **2 of 3 selected groups (66.67%)** and **1 of 2 established sessions with a recorded group (50%)**. SSH uses hybrid key exchange in **2 of 4 records (50%)**. The DNS section marks adoption and network counts **not measured** because PQSee's getting-started workflow covers TLS and SSH. DNSSEC authenticates records with digital signatures.

## 6. Compare with published baselines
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
- **`uv` cannot download packages.** The first run needs internet access to set up PQSee's environment.
