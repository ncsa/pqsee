# Community PQC adoption

Share one live observation through a GitHub issue. You only need a GitHub account. Participation is optional. Only contribute measurements you have permission to publish. The [latest successful summary](https://github.com/ncsa/pqsee/actions/workflows/community-pqc-adoption.yml?query=is%3Asuccess) summarizes accepted reports.

## Submit a report

1. Follow [Getting Started](../src/getting-started/README.md#share-your-pqc-adoption-data-optional) to generate a report. The command uses `--live` without `--tui` so you can answer the sharing prompt after capture. Use ordinary traffic on a network you control. Leave out replays, synthetic tests and overlapping captures.
2. Review the entire `community-pqc-adoption-<id>.csv` and `community-pqc-adoption-<id>-metadata.csv` in your results folder. A public contribution associates your GitHub account with the location, network, machine and counts. Closed issues and pull requests remain public. If anything is sensitive, keep the files local.
3. Choose **y** to open the prefilled GitHub issue or **p** to print a link for another device. Press **Enter** to keep the report local. The link contains both CSV files. Opening it sends the data to GitHub and may leave it in browser history.
4. Review the title and both CSV blocks, then select **Create issue**. The workflow checks the report and its metadata, adds them to [submissions](submissions/) and closes the issue. An identical report closes without a second commit. Invalid reports stay open for review. You can delete the metadata block before you create the issue. The report alone is still accepted.

### Share by Box or email

Instead of the GitHub prompt, add one or both options to the capture command. They do not need a GitHub account.

- `--share-box URL` opens a Box upload link, such as a Box File Request page, and the results folder. Drop both CSV files on the page.
- `--share-email ADDRESS` opens a draft in your mail app with both CSV files in the body. A draft too long for a mail link asks you to attach the two files instead.

```sh
bash install.sh community --duration 300 --share-box https://app.box.com/f/0123abcd --share-email pqc-reports@example.org
```

PQSee prints both files before it opens anything, and nothing is sent until you upload the files or send the email. `--community-note "campus Wi-Fi"` adds a short note to the metadata. Letters, digits, spaces and simple punctuation are kept, and commas become semicolons.

### Submit a saved CSV

If the terminal is noninteractive or the link is too long, [open a report issue](https://github.com/ncsa/pqsee/issues/new?title=Community+PQC+adoption+report). Keep the title `Community PQC adoption report`. Paste the entire report CSV, including the header, inside one code block as shown below. You can add the metadata CSV in a second code block after one blank line. Replace the placeholders. Include no other text, logs or attachments.

````text
```csv
<paste the report CSV here>
```

```csv
<paste the metadata CSV here>
```
````

### Alternative submission by pull request

1. [Fork PQSee](https://github.com/ncsa/pqsee/fork). In your fork, open `community-pqc-adoption/submissions/`, choose **Add file → Upload files**, and add only the report CSV and, optionally, its metadata CSV with their original names. Commit to a new branch such as `community-report`. Leave out packet captures, logs, screenshots and the rest of the results folder.
2. Run the following command as your regular user. Replace `octocat` with your GitHub username and `community-report` with your branch name.

   ```sh
   pqsee community-pr octocat:community-report
   ```

   PQSee prints the link and opens a prefilled pull request against `ncsa/pqsee:main`. For SSH sessions, add `--print-only` and open the link on your own device. You can also use **Contribute → Open pull request** in your fork. Review the changes before choosing **Create pull request**.
3. The workflow checks the filenames, schema, location and network fields, counts and percentages, and that the metadata matches its report. The filename uses the first 16 hex digits of the SHA-256 of the CSV with LF line endings. An identical file already present cannot be added twice. GitHub automatically squash-merges a ready pull request only when it adds one valid report, with or without its metadata, to `main`. Drafts stay open. Changes to existing files, code or multiple reports do not qualify. Validation checks the format and arithmetic. It cannot verify the origin of a measurement.

## What the CSV contains

- The version of PQSee that generated the report (`pqsee_version`), OS family, OS version (such as `macOS 26.7.3` or `Ubuntu 24.04.1 LTS`) and elapsed capture time in seconds. Older submissions keep their original version.
- Approximate city, state or region, two-letter country code and autonomous system number (`asn`, such as `AS38`) of the public internet connection. After capture, PQSee calls [IPinfo](https://ipinfo.io/) over HTTPS with system curl. IPinfo sees the requesting public IP. PQSee keeps the AS number and drops the organization name. The report excludes IP addresses, coordinates, timestamps, hostnames and interface names. A VPN or proxy can change the result. Unavailable fields stay blank.
- The negotiated link speed of the capture interface in Mbit/s (`link_speed_mbps`), when the system reports one. Wi-Fi reports the current rate.
- Aggregate TLS, SSH and X.509 counts by measure. Each percentage divides PQC records by records with an observed algorithm. An empty percentage means the denominator was zero.

### The metadata file

`community-pqc-adoption-<id>-metadata.csv` carries the same ID as its report and has three columns: `section`, `field` and `value`. The validator accepts only these sections and fields.

| Section | Fields |
|---|---|
| `capture` | `pqsee_version`, `os`, `os_version`, `kernel`, `cpu`, `link_speed_mbps`, `asn`, `duration_seconds` and `capture_date` (the UTC day) |
| `traffic` | `packets`, `tcp_segments`, `udp_datagrams`, `tunneled`, `other_packets`, `connections`, `ssl_records`, `ssh_records`, `x509_records` and `dnssec_records` |
| `extended` | One row for each extended measure with records, such as `TLS.client_groups.offered`, with PQC records over records that carry the field, such as `49/52` |
| `origin`, `endorsed_by` | PQC records by catalog origin or endorsement, such as `NIST.TLS.key_exchange.in_use` |
| `note` | Your `--community-note` text, or blank |

The version, OS, OS version, duration, ASN and link speed must match the report. The metadata adds the CPU model, kernel and capture day, which the report leaves out.

The summary pools counts separately for each measure. A single connection can contribute to several measures. Larger captures carry more weight. These voluntary observations cannot establish global adoption rates.

## Algorithm details

[PQSee 0.3.10](https://github.com/ncsa/pqsee/releases/tag/v0.3.10) writes a 31-column CSV: the 28 columns of PQSee 0.3.1 to 0.3.7, with `os_version`, `asn` and `link_speed_mbps`. The importer also accepts older 12-, 21- and 28-column files. Only the 28- and 31-column formats include counts for individual algorithms.

Each protocol and measure has one summary row with the seven algorithm fields blank. Detail rows follow it, with the measurement totals blank. This keeps totals from being counted twice. For example, a capture with 68 TLS key exchanges could produce these three detail rows.

| `algorithm_name` | `algorithm_family` | `algorithm_type` | `algorithm_origin` | `standardization_status` | `algorithm_records` | `algorithm_percentage` |
|---|---|---|---|---|---:|---:|
| X25519MLKEM768 | ML-KEM | hybrid-kem | NIST | standard | 53 | 77.941176 |
| x25519 | ECDH | classical | | | 10 | 14.705882 |
| secp256r1 | ECDH | classical | | | 5 | 7.352941 |

- Names, families, types, origins and statuses come from the [identifier catalog](../src/pqsee-rs/data/pqc-identifiers.csv) and [recognized classical labels](../src/pqsee-rs/data/community-classical.csv). Origin describes the catalog attribution, independent of the contributor’s location. Unavailable metadata stays blank.
- Aliases for the same catalog entry share one count. Unrecognized identifiers stay unnamed and contribute to an aggregate bucket. Review the CSV before sharing, since uncommon combinations can reveal information about your network.
- `algorithm_records` counts observations of that algorithm. `algorithm_percentage` is 100 times that count divided by `records_with_algorithm` for the same protocol and measure, including unclassified values. The workflow checks counts against each type and recomputes pooled percentages from counts.
- A long CSV may exceed the prefilled issue URL limit. Use the saved CSV instructions above or submit the file by pull request.

## Compare PQC and classical use

The 21-, 28- and 31-column formats include nine counters for each protocol and measure. The workflow uses these counters to compare PQC and classical use. Older 12-column reports contribute only to the overall adoption summary.

### Example of a 30-second report

These illustrative counts show the shape of the data. Traffic volume and protocol mix vary. Each row counts a single field on a connection, session or certificate. The completed TLS row is a subset of the first row. Never add these rows to estimate unique connections.

| Protocol and measure | Example PQC type | PQC | Classical | Unclassified | PQC share | Classical share | PQC / classical |
|---|---|---:|---:|---:|---:|---:|---:|
| TLS key exchange | Hybrid ML-KEM | 160 | 40 | 2 | 80% | 20% | 4.00 |
| TLS key exchange, completed only | Hybrid ML-KEM | 144 | 36 | 1 | 80% | 20% | 4.00 |
| SSH key exchange | Hybrid ML-KEM or NTRU Prime | 6 | 4 | 0 | 60% | 40% | 1.50 |
| SSH host key | ML-DSA signature | 1 | 9 | 0 | 10% | 90% | 0.11 |
| X.509 certificate public key | ML-DSA key | 2 | 18 | 0 | 10% | 90% | 0.11 |
| X.509 certificate signature | ML-DSA signature | 0 | 20 | 0 | 0% | 100% | 0.00 |

**PQC share** divides PQC by PQC plus classical. **Classical share** uses the same denominator. **PQC / classical** gives the number of PQC observations per classical observation. A dash means the denominator is zero. The first row has four PQC exchanges per classical exchange. The original CSV percentage includes the two unclassified values and gives 160 / 202, or 79.21%.

Each hybrid or composite counts once on the PQC side. Unclassified values stay separate. Missing values and failed negotiations are outside both shares. Client offers do not count as negotiated algorithms. A hybrid key exchange can coexist with a classical certificate. The summary pools counts within each measure before calculating shares.

### Catalog types and report columns

The [identifier catalog](../CATALOG.md) defines 970 identifiers: 935 PQC and 35 classical. The table shows how many catalog entries map to each counter. The CSV counts observations in the captured traffic.

| Counter | Catalog entries | Example |
|---|---:|---|
| `kem` | 95 | MLKEM768 |
| `hybrid_kem` | 140 | X25519MLKEM768, mlkem768x25519-sha256 |
| `signature` | 395 | ML-DSA-44, SLH-DSA |
| `hybrid_signature` | 260 | OQS hybrid signatures |
| `composite_signature` | 37 | ssh-mldsa44-ed25519 |
| `stateful_signature` | 8 | XMSS, LMS |
| `other_pqc` | — | Recognized PQC label without a matching catalog type |
| `classical` | 35 | Catalog entries such as SM2, plus standard classical labels such as X25519, RSA and ECDSA |
| `unclassified` | — | Observed value without a recognized classification |

The first seven counters sum to `pqc_records`. All nine sum to `records_with_algorithm`. The 935 PQC entries span the full catalog, including identifiers outside these six measures. The community CSV currently has no separate QUIC or DNSSEC rows. Capture details discarded by the standard log analysis cannot be recovered from these totals.

Run `cargo run -q --manifest-path src/pqsee-tools/Cargo.toml -- community-summary` at the repository root to reproduce the summary locally.
