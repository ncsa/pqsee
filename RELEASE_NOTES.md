# PQSee 1.1.0

## Stable from this release on

- Commands, options, output files, columns and exit statuses keep working in each 1.x release. [What stays stable](https://github.com/ncsa/pqsee/blob/v1.1.0/docs/STABILITY.md) lists them, and what can still change, such as the catalog.

- PQSee is compatible with Zeek 9. The option `--zeek 8`, which wrote logs in the form of Zeek 8, is gone; `--zeek 9` stays.

## IPsec VPNs (IKEv2)

- With `--extended`, PQSee reads the start of an IPsec tunnel, from captures and live traffic. The new `ike` log has the key exchange that both sides agreed on, any additional key exchange with ML-KEM, and whether both sides support a post-quantum preshared key. Zeek has no parser for IKE.
- The results are in the extended report, in the live view, and in the new file [`extended-ike.csv`](https://github.com/ncsa/pqsee/blob/v1.1.0/src/getting-started/DETAILS.md#ipsec-vpns), which gives the transition priority of each key exchange.
- The [catalog](https://github.com/ncsa/pqsee/blob/v1.1.0/CATALOG.md) has three new PQC entries, for ML-KEM-512, ML-KEM-768 and ML-KEM-1024 in IKEv2.
- We tested the parser on nine setups of strongSwan 6.1.0, among them hybrids with ML-KEM-768 and ML-KEM-1024, ML-KEM alone, a fallback to a classical key exchange, and a refused tunnel. The log of PQSee matched what strongSwan selected in all nine. The [captures](https://github.com/ncsa/pqsee/blob/v1.1.0/data/ikev2-pcaps/README.md) are in the repository. Equipment of other vendors is not tested yet.
- Zeek 9 with Corelight's [IPsec package](https://github.com/corelight/zeek-spicy-ipsec) and tshark read the same values as PQSee, in these captures, in 27 public test captures and in 5,723 random negotiations. In two public captures with damaged messages, and in 4,672 random negotiations with cut-off packets, only tshark is the reference. The [comparison](https://github.com/ncsa/pqsee/blob/v1.1.0/src/pqsee-rs/zeek-match/ZEEK-MATCH.md#ikev2) can be repeated.
- Verus checks how PQSee finds the parts of an IKEv2 message, and that a negotiation gives at most one record.
- PQSee does not see tunnels that were set up before the capture, or whether the ML-KEM step or a preshared key was used, because that part is encrypted. It does not read IKEv1. [Limits](https://github.com/ncsa/pqsee/blob/v1.1.0/docs/LIMITS.md#ikev2-ipsec-vpns) has the details.

## WireGuard, Tailscale and NetBird

- With `--extended`, PQSee reads WireGuard handshakes on any UDP port, from captures and live traffic. The new `wireguard` log has the cipher suite and the key exchange of each handshake. The messages do not name them, so PQSee tells them from the type and size of the messages.
- Tailscale 1.106 and later add ML-KEM-768 to the handshake. PQSee shows these tunnels as `X25519MLKEM768`, and plain WireGuard, NetBird and older Tailscale as `x25519`.
- The results are in the extended report, in the live view, and in the new file [`extended-wireguard.csv`](https://github.com/ncsa/pqsee/blob/v1.1.0/src/getting-started/DETAILS.md#wireguard-tailscale-and-netbird).
- We tested it on recordings of WireGuard in the Linux kernel, with and without a preshared key, of Tailscale 1.106.6 with itself and with 1.104.7, and of NetBird 0.85.0. The [captures](https://github.com/ncsa/pqsee/blob/v1.1.0/data/wireguard-pcaps/README.md) are in the repository.
- `x25519` does not prove that a tunnel lacks post-quantum protection: NetBird and Rosenpass put it in a preshared key, which no message shows. PQSee cannot tell NetBird from other products that use ICE, and it does not read tunnels through a relay. [Limits](https://github.com/ncsa/pqsee/blob/v1.1.0/docs/LIMITS.md#wireguard-tailscale-and-netbird) has the details.

## Which algorithms to replace first

- PQSee marks each classical algorithm with its transition priority under the U.S. guidance of December 30, 2026: NIST's [transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) and the [joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) of five agencies. P-256, X25519 and Ed25519 are to be replaced quickly. P-384, P-521 and RSA of 2,048 bits or more have until the end of 2028 before NIST deprecates them. The recommendations are based on version 0.1.0 of NIST's [status data](https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.json) and on the joint statement.
- The priorities are in the new table [`transition-status.csv`](https://github.com/ncsa/pqsee/blob/v1.1.0/src/getting-started/DETAILS.md#transition-statuscsv), the printed summary, the live view and a new last column, `transition`, of four enriched tables. Certificates are listed by curve or key size. The priorities do not change the PQC counts.
- The live view counts the algorithms in use in the new panel `Algorithms Seen`: to mitigate now, to replace quickly, to replace after 2028, of unknown size, and sovereign PQC. Press `d` twice to list them. It takes the place of the panel `Unique PQC Seen`, whose total stays in the bottom line.

## Counts that can change

- The default report counts SecP384r1MLKEM768 (TLS group 4592) as PQC. Before, only `--extended`, live and community reports did. Percentages can rise slightly on networks that use it, so analyze older logs again before you compare them with new results.
- A new connection on reused ports counts as a new connection, as in Zeek, also when the former server opens it. Failed SSH negotiations and the random GREASE values of TLS clients are no longer counted. A connection whose SYN-ACK was captured before its SYN, or without it, is read in full on any port. Zeek does the same for TLS.
- With `--enrich`, the `posture` column takes PQC from the full catalog, as the `transition` column does. SSH sessions with BIKE or SCloud+ were `Modern Classical` there before, and a name such as `curve25519-sha256@falcon.example` counted as PQC because of its domain. Algorithms to mitigate now, such as `secp192r1`, are `Legacy / Weak`, and `domains.csv` names a certificate signature by its OID where OpenSSL has no name for it.
- `domains.csv` and `tls-readiness.csv` find the registered domain with the [Public Suffix List](https://publicsuffix.org/). Before, sites below suffixes such as `co.nz` counted as one domain, which could then pass `--min-count`. An international domain name counts once, whether a log has it in its own script or in its DNS form (`xn--`). `network-prefixes.csv` lists loopback, link-local and other reserved addresses as `Internal` for TLS, as it did for SSH.
- A connection between two addresses of one network counts once in `asn-adoption.csv` and toward `--min-count`. Before, it counted twice, so 25 such connections passed the default minimum of 50.
- `asn-adoption.csv` has one row name for each network number, also when the ASN table spells its owner in different ways. The `Other` row no longer takes one of the places of `--top-asns` and `--top-domains`.
- Where a log has the number of a TLS group, the number decides in the extended and community reports, in `transition-status.csv` and in the tables of `--enrich`. Before, a name with other capitalization counted as PQC in the extended report and not in the community report. The default summary and `daily-adoption.csv` still go by the logged name, so that they stay comparable with earlier versions. In the same way, the OID decides for a certificate key whose name is not known. Where a log has `unknown-29` or a dotted OID in place of a name that PQSee knows, those tables use the name.
- The summary says how certificates count: once in 24 hours when PQSee reads packets, and once for each record of a Zeek log.
- With `--edu-only`, a network has the same name and ecosystem in its TLS and SSH rows, and `ports-services.csv` leaves out SSH as it did TLS.
- Community reports count SSH algorithms with the full catalog, as they do for TLS and certificates. Before, a report could show 0 for BIKE while its metadata showed 1. Certificate algorithms and TLS groups that a log has only as an OID or a number now count too.
- The default counts still use a shorter, fixed list. The summary now has lines for TLS, SSH and certificate algorithms outside that list, which `--extended` counts. With `--catalog`, they follow your catalog, also its names for TLS groups and certificates that a log has only as a number or an OID. So do the tables of `--enrich` and `transition-status.csv`: there, PQC is what the fixed list or your catalog has.

## A larger catalog

- The [catalog](https://github.com/ncsa/pqsee/blob/v1.1.0/CATALOG.md) has 1,299 PQC entries, up from 975. Most of the new ones come from older Open Quantum Safe releases and IETF drafts.
- New labels mark 369 identifiers as old, 31 as pending at IANA, and 72 as unsure because different projects gave them to different algorithms.
- Sovereign algorithms, from national programs and research in Asia, account for 167 entries. Each is now one identifier: earlier versions had 124 entries, some of which covered several identifiers or repeated others. So PQSee now tells the P-256, X25519, P-384 and X448 hybrids of SMAUG-T apart. The catalog page has a world map.

## Fixes

- The live view counts a QUIC connection whose server refuses the post-quantum offer with a HelloRetryRequest. Before, the `TRANSPORT (QUIC)` row left it out and showed too high a share of PQC. The tables and the report were right.
- `RECENT PQC EVENTS` in the live view shows up to 13 events, as many as fit beside `Algorithms Seen`. Before, it stopped at six.
- Names masked in the live view stay masked after you quit.
- PQSee sets limits on unfinished SSH version lines and QUIC data, so that malformed traffic cannot fill the memory. [Limits](https://github.com/ncsa/pqsee/blob/v1.1.0/docs/LIMITS.md) lists each one.
- PQSee reads nested IP fragments, and live capture on Linux continues when the packet ring cannot be mapped.
- `pqsee contribute` leaves out packets that arrived before it started, and exits with code 3 when it sent nothing, also when the capture held no records.
- When a live capture breaks off, for example because the interface went away, PQSee keeps the results so far, sends no community report and exits with code 1. Before, it could report success.
- PCAP files whose header says that frames end with a checksum (FCS) are read. Before, PQSee skipped all their packets.
- With `--us-only` or `--edu-only`, SSH addresses outside the filtered `--asn-tsv` table stay unmapped. Before, a filter that left no rows brought back the built-in ranges. `--us-only` without a table is now an error, because the built-in ranges have no countries. `--us-only` also leaves out IPv6 addresses, because the table has no country for them.
- The live view counts sovereign PQC by use and no longer adds what clients only offer. It shows the right curve for Brainpool, SCloud+ and s2n-tls hybrids, and lists certificates on curves under 224 bits, such as `prime192v1`, under `Mitigate now`. Ed25519, Ed448 and SM2 keys in DNSSEC, and DSA, Brainpool and SM2 signatures in TLS 1.2, are in their priority groups. A key share shows the server name wherever the name stands in the ClientHello.
- After `--tui`, the last frame and the messages print in order. On Windows, the arrow and page keys work. The last frame includes the connections that were still open.
- `pqsee contribute` no longer takes a proxy's or a login page's answer for a sent report.
- `pqsee enrich` stops with an error at a log line that is not JSON or not valid UTF-8, and gives the file and the line. Before, it skipped such lines, so a Zeek log in the tab-separated format gave empty tables, and it dropped broken bytes, which could turn one algorithm name into another.
- PQSee reads two identical files once and gives a warning: an hourly log under both forms of its file name, or a log or capture next to its `.gz` copy, in a folder or on the command line of `pqsee capture`, also when the paths differ. Two different files for one hour are both read, and the hour counts once. PQSee does not support links or capital letters in the names of input files: put the files themselves into one folder or mounted directory first. [The guide](https://github.com/ncsa/pqsee/blob/v1.1.0/src/getting-started/DETAILS.md#prepare-the-input-files) has the requirements.
- `ssl.log` can hold compressed data. Before, PQSee read the compressed bytes as JSON and stopped with an error.
- `resumed_pct` in `tls-readiness.csv` is the share of the records that say whether they resumed a session. Before, records without that field counted as not resumed. Without any such record, the cell is empty.
- `domains.csv` lists a post-quantum certificate signature under its name in the catalog, also where the log has only its OID, as `transition-status.csv` does.
- The tables of `--enrich` list a post-quantum TLS group under its name in the catalog, also where the log has only its number. Before, such a group could have two rows.
- If ranges of the `--asn-tsv` table overlap, the smallest range that holds an address names it. Before, a small range inside a large one hid the rest of the large one. Of two equal ranges, the later row counts. A range of another country with `--us-only`, or one with the number 0, names no network and does not fall back to the larger range around it.
- The full-screen view lists the IKE groups 23 and 24 as `DH small subgroup`. They have 2,048 bits, and their small subgroup is why they are under `Mitigate now`.
- The recent events, the details and the upgrade targets of the full-screen view use the names, types and priorities of `--catalog`.
- PQSee stops with an error at a day folder or capture file that it may not read, and at a record of a log before rotation whose time is not a date, for example because `ts` is in milliseconds. Before, it left them out without a message. Hourly archives take the hour from the file name. Damaged lines of an ASN table, and lines whose address range is reversed, are left out with a warning. This includes lines with too few columns or without tabs, so a CSV file given to `--asn-tsv` no longer passes as an empty table.
- The logs of one capture have the same order in each run. Before, connections of the same time that were open at its end could change places.
- Captured packets with a time outside the years 1 to 9999, or without a time (pcapng Simple Packet Blocks), are left out with a warning. Before, one such packet could hide the connections after it, and packets without a time counted under January 1, 1970.
- PQSee reads several captures together, in the order of their packet times. Before, it read one file after the other, so captures of the same hours, for example from two sensors, could put connections under a wrong day or leave out certificates. Captures of the same time keep separate connections, also when they use the same addresses.
- `--start` and `--end` leave out a day or an hour before its files are checked, so a wrong file name there no longer stops the analysis. A `dnssec.log` before rotation is read only with `--extended`.
- A capture in a folder whose file header is damaged or cut off is left out with a warning. Before, there was no message. A capture that PQSee may not read no longer stops the analysis of hourly archives in the same folder.
- `--extended` stops with an error at a line of an hourly DNSSEC log that is not valid UTF-8, as PQSee does for the other logs.
- The installer mode `live` takes `--plain` and `--output` together with the options of `pqsee analyze`, such as `--packets`. The mode `sample` no longer writes into a folder named `sample` that is already there.
- The Kubernetes agent reads `TRUE` and `1` as `true`, and stops when `DRY_RUN` or `RUN_ONCE` has an unknown or empty value. Before, any value of `DRY_RUN` other than `true` sent reports. With `RUN_ONCE=true`, it exits with the status of `pqsee`; before, it always exited with 0.
- `--min-count` takes a positive number. Before, 0 or a negative number kept each network and domain in the tables of `--enrich` without a message.
- PQSee uses an ASN table only if you give one with `--asn-tsv`. Before, a program built from source also used a table in the folder it was built from.
- The decisions behind three groups of fixes are now verified with Verus in the code that ships: which records have a date, when a SYN opens a new connection, and where DNS over TCP starts without a SYN. With the two modules for IKEv2, Verus now checks 149 obligations in 19 modules.
- [ReFlex](https://github.com/ncsa/pqsee/blob/v1.1.0/ReFlex.md) now also covers packet sequences for reused ports, DNS over TCP and IKEv2 negotiations, with 181 obligations. The notes for 0.3.15 said that its proofs hold on 32-bit processors, but that check had left a 64-bit assumption in place. They have now been proved for both, without a change to PQSee.
- The extended report no longer takes the domain name of a private DNSSEC algorithm (253) for an OID.
- `extended-unlisted.csv` counts a record once when its list repeats an identifier.
- PQSee reads compressed captures from a pipe that delivers the first byte alone, and default logs next to hourly DNSSEC logs.
- `pqsee enrich` reads only logs named `ssl.`, `ssh.` and `x509.`, and skips others such as `openssl.`.
- PQSee reads fragmented IPv6 packets with extension headers after the fragment header, GTP-U packets with a sequence number only, and UDP datagrams of length 0. It reads an SSH key exchange that starts before the other side's version line. With `--extended`, PQSee also reads a TLS, SSH or DNSSEC connection without a captured SYN-ACK, and a ClientHello after STARTTLS that comes in small pieces.
- A folder that holds hourly archives next to packet captures or to logs before rotation gives a warning, and PQSee reads the archives. Before, one `ssh.log` could hide a whole archive.
- With a custom `--catalog`, the live view shows a post-quantum algorithm that the catalog lacks as `unlisted`. Before, it called it classical.
- The live view no longer lists a failed SSH negotiation as a classical algorithm, and the extended report names Zeek's `ssl-log-ext` policy only for the fields that need it.
- PQSee no longer crashes when the program that reads its output ends first, as in `pqsee analyze ... | head`.
- Corrections to the installers, the Kubernetes and Helm files, and the documentation.
- The Nix flake no longer offers Intel Macs. The macOS download for Intel remains.

[Getting Started](https://github.com/ncsa/pqsee/blob/v1.1.0/src/getting-started/README.md) · [PQSee 1.1.0 on crates.io](https://crates.io/crates/pqsee/1.1.0)

## Download PQSee 1.1.0

Choose one file for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Windows-x86_64.exe) |
| Windows | ARM64 | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Windows-aarch64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Linux-aarch64) |
| Linux | RISC-V 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Linux-riscv64) |
| Linux | IBM Power (little-endian) | [pqsee](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Linux-ppc64le) |
| Linux | IBM Z | [pqsee](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Linux-s390x) |
| Ubuntu and Debian | Intel or AMD 64-bit | [.deb](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee_1.1.0_amd64.deb) |
| Ubuntu and Debian | ARM64 | [.deb](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee_1.1.0_arm64.deb) |
| RHEL and Fedora | Intel or AMD 64-bit | [.rpm](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-1.x86_64.rpm) |
| RHEL and Fedora | ARM64 | [.rpm](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-1.aarch64.rpm) |
| Alpine Linux | Intel or AMD 64-bit | [.apk](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Alpine-x86_64.apk) |
| Alpine Linux | ARM64 | [.apk](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Alpine-aarch64.apk) |
| FreeBSD 14 and later | Intel or AMD 64-bit | [.pkg](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-FreeBSD-x86_64.pkg) |
| OpenBSD 8.0 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-OpenBSD-8.0-x86_64) |
| NetBSD 11 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-NetBSD-x86_64) |
| Containers and Kubernetes | see the [platform guide](https://github.com/ncsa/pqsee/blob/v1.1.0/docs/PLATFORMS.md) | `ghcr.io/ncsa/pqsee` |
| Routers | see the [router guide](https://github.com/ncsa/pqsee/blob/v1.1.0/docs/ROUTERS.md) | [install-router.sh](https://github.com/ncsa/pqsee/releases/download/v1.1.0/install-router.sh) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v1.1.0/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v1.1.0/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.18

## Parsers checked against Anthropic's crypto-notes

- PQSee now tests its TLS 1.3, QUIC and X.509 parsers with vectors from [crypto-notes](https://github.com/anthropics/crypto-notes), which Anthropic published under the MIT license or CC0. We thank Anthropic for sharing this work. The vectors come from the note "Cryptographic standards in Lean" and include data from Zeek, Botan and The Illustrated QUIC Connection; the [data folder](https://github.com/ncsa/pqsee/blob/v0.3.18/src/pqsee-rs/tests/crypto-notes/README.md) credits each source. The tests found no parsing errors.
- PQSee also read 2,192 certificates of the [IETF Hackathon](https://github.com/IETF-Hackathon/pqc-certificates) and agreed with a second decoder on the algorithms and sizes in all of them.
- The catalog has 1,010 identifiers, 975 of them PQC. New are 16 ISO identifiers for Classic McEliece and 22 entries for older test certificates of Entrust and OpenCA.
- PQSee can suggest FAEST, MQOM, SDitH and HQC for an unknown identifier by its key and signature or ciphertext sizes. The sizes come from liboqs; sample signatures in crypto-notes confirm the level 1 sizes of MQOM and SDitH.
- The documentation cites RFC 9846, which replaced RFC 8446 as the TLS 1.3 standard in July 2026.

[Getting Started](https://github.com/ncsa/pqsee/blob/v0.3.18/src/getting-started/README.md) · [PQSee 0.3.18 on crates.io](https://crates.io/crates/pqsee/0.3.18)

## Download PQSee 0.3.18

Choose one file for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Windows-x86_64.exe) |
| Windows | ARM64 | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Windows-aarch64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Linux-aarch64) |
| Linux | RISC-V 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Linux-riscv64) |
| Linux | IBM Power (little-endian) | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Linux-ppc64le) |
| Linux | IBM Z | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Linux-s390x) |
| Ubuntu and Debian | Intel or AMD 64-bit | [.deb](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee_0.3.18_amd64.deb) |
| Ubuntu and Debian | ARM64 | [.deb](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee_0.3.18_arm64.deb) |
| RHEL and Fedora | Intel or AMD 64-bit | [.rpm](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-1.x86_64.rpm) |
| RHEL and Fedora | ARM64 | [.rpm](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-1.aarch64.rpm) |
| Alpine Linux | Intel or AMD 64-bit | [.apk](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Alpine-x86_64.apk) |
| Alpine Linux | ARM64 | [.apk](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Alpine-aarch64.apk) |
| FreeBSD 14 and later | Intel or AMD 64-bit | [.pkg](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-FreeBSD-x86_64.pkg) |
| OpenBSD 8.0 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-OpenBSD-8.0-x86_64) |
| NetBSD 11 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-NetBSD-x86_64) |
| Containers and Kubernetes | see the [platform guide](https://github.com/ncsa/pqsee/blob/v0.3.18/docs/PLATFORMS.md) | `ghcr.io/ncsa/pqsee` |
| Routers | see the [router guide](https://github.com/ncsa/pqsee/blob/v0.3.18/docs/ROUTERS.md) | [install-router.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.18/install-router.sh) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.18/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.18/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.18/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.17

## More platforms

- PQSee runs on OpenBSD 8.0 and NetBSD 11, with live capture.
- New programs for Windows on ARM and for Linux on RISC-V, IBM Power and IBM Z. We have not tried live capture on these.
- A small container image, `ghcr.io/ncsa/pqsee`, for Docker, Podman, Apptainer and MikroTik routers, on six kinds of processors.
- A [Helm chart](https://github.com/ncsa/pqsee/blob/v0.3.17/docs/PLATFORMS.md#helm-chart) for Kubernetes, with an option for OpenShift. It sends no community report unless you turn that on.
- PQSee unpacks TZSP, the format in which MikroTik routers stream a copy of their traffic.
- A [platform guide](https://github.com/ncsa/pqsee/blob/v0.3.17/docs/PLATFORMS.md) for these systems and for OPNsense, pfSense, VyOS, Raspberry Pi, network switches, and traffic mirroring on AWS, Google Cloud and Azure. It says what we tested on each and what we did not.

[Getting Started](https://github.com/ncsa/pqsee/blob/v0.3.17/src/getting-started/README.md) · [PQSee 0.3.17 on crates.io](https://crates.io/crates/pqsee/0.3.17)

## Download PQSee 0.3.17

Choose one file for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Windows-x86_64.exe) |
| Windows | ARM64 | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Windows-aarch64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Linux-aarch64) |
| Linux | RISC-V 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Linux-riscv64) |
| Linux | IBM Power (little-endian) | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Linux-ppc64le) |
| Linux | IBM Z | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Linux-s390x) |
| Ubuntu and Debian | Intel or AMD 64-bit | [.deb](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee_0.3.17_amd64.deb) |
| Ubuntu and Debian | ARM64 | [.deb](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee_0.3.17_arm64.deb) |
| RHEL and Fedora | Intel or AMD 64-bit | [.rpm](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-1.x86_64.rpm) |
| RHEL and Fedora | ARM64 | [.rpm](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-1.aarch64.rpm) |
| Alpine Linux | Intel or AMD 64-bit | [.apk](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Alpine-x86_64.apk) |
| Alpine Linux | ARM64 | [.apk](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Alpine-aarch64.apk) |
| FreeBSD 14 and later | Intel or AMD 64-bit | [.pkg](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-FreeBSD-x86_64.pkg) |
| OpenBSD 8.0 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-OpenBSD-8.0-x86_64) |
| NetBSD 11 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-NetBSD-x86_64) |
| Containers and Kubernetes | see the [platform guide](https://github.com/ncsa/pqsee/blob/v0.3.17/docs/PLATFORMS.md) | `ghcr.io/ncsa/pqsee` |
| Routers | see the [router guide](https://github.com/ncsa/pqsee/blob/v0.3.17/docs/ROUTERS.md) | [install-router.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.17/install-router.sh) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.17/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.17/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.17/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.16

## Windows fix and catalog corrections

- PQSee now starts on Windows PCs that do not have the Microsoft Visual C++ runtime. The 0.3.15 program stopped with a missing `VCRUNTIME140.dll`; the runtime is now part of the program.
- The catalog has 972 identifiers, 937 of them PQC. New are the FrodoKEM hybrid code points of oqs-provider 0.6 and earlier (`0x2F00`-`0x2F05` and `0x2F80`-`0x2F83`).
- Corrected origins and names: the LMS and Kyber identifiers in GmSSL count as NIST, not China, so the live view now shows 124 sovereign identifiers instead of 126. The QR-UOV and composite FrodoKEM identifiers of Bouncy Castle carry its name.
- The [catalog page](https://github.com/ncsa/pqsee/blob/v0.3.16/CATALOG.md) links more of its sources and lists its [limitations and assumptions](https://github.com/ncsa/pqsee/blob/v0.3.16/CATALOG.md#limitations-and-assumptions).
- Kubernetes: a second [node agent](https://github.com/ncsa/pqsee/blob/v0.3.16/deploy/k8s/README.md) analyzes traffic without sending a community report.

[Getting Started](https://github.com/ncsa/pqsee/blob/v0.3.16/src/getting-started/README.md) · [PQSee 0.3.16 on crates.io](https://crates.io/crates/pqsee/0.3.16)

## Download PQSee 0.3.16

Choose one file for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-Linux-aarch64) |
| Ubuntu and Debian | Intel or AMD 64-bit | [.deb](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee_0.3.16_amd64.deb) |
| Ubuntu and Debian | ARM64 | [.deb](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee_0.3.16_arm64.deb) |
| RHEL and Fedora | Intel or AMD 64-bit | [.rpm](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-1.x86_64.rpm) |
| RHEL and Fedora | ARM64 | [.rpm](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-1.aarch64.rpm) |
| Alpine Linux | Intel or AMD 64-bit | [.apk](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-Alpine-x86_64.apk) |
| Alpine Linux | ARM64 | [.apk](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-Alpine-aarch64.apk) |
| FreeBSD 14 and later | Intel or AMD 64-bit | [.pkg](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-FreeBSD-x86_64.pkg) |
| Routers | see the [router guide](https://github.com/ncsa/pqsee/blob/v0.3.16/docs/ROUTERS.md) | [install-router.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.16/install-router.sh) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.16/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.16/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.16/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.15

## Routers, FreeBSD and more Linux distributions

- `--lite` runs PQSee on machines with little memory. On Linux it captures straight from the interface, without the 128 MiB buffer, and it tracks 5,000 TCP and 5,000 QUIC connections. On OpenWrt with 128 MB of memory it takes about 5.5 MB. On a busy link it drops packets sooner.
- Small binaries for OpenWrt and Ubiquiti routers, with an installer and a [router guide](https://github.com/ncsa/pqsee/blob/v0.3.15/docs/ROUTERS.md). We tested them on virtual and emulated machines, not on Ubiquiti hardware.
- PQSee runs on FreeBSD 14 and later, with live capture and a `.pkg` package.
- Signed APT and DNF repositories, so `apt upgrade` and `dnf upgrade` install new releases. If you installed the 0.3.14 package, add the repository once.
- An `.apk` for Alpine Linux, a PKGBUILD for Arch Linux and a Nix flake. The README has the [commands for each system](https://github.com/ncsa/pqsee/blob/v0.3.15/README.md#distributions).
- The [ReFlex](https://github.com/ncsa/pqsee/blob/v0.3.15/ReFlex.md) proofs were run again on this source. They also hold on 32-bit processors.

[Getting Started](https://github.com/ncsa/pqsee/blob/v0.3.15/src/getting-started/README.md) · [PQSee 0.3.15 on crates.io](https://crates.io/crates/pqsee/0.3.15)

## Download PQSee 0.3.15

Choose one file for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-Linux-aarch64) |
| Ubuntu and Debian | Intel or AMD 64-bit | [.deb](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee_0.3.15_amd64.deb) |
| Ubuntu and Debian | ARM64 | [.deb](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee_0.3.15_arm64.deb) |
| RHEL and Fedora | Intel or AMD 64-bit | [.rpm](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-1.x86_64.rpm) |
| RHEL and Fedora | ARM64 | [.rpm](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-1.aarch64.rpm) |
| Alpine Linux | Intel or AMD 64-bit | [.apk](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-Alpine-x86_64.apk) |
| Alpine Linux | ARM64 | [.apk](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-Alpine-aarch64.apk) |
| FreeBSD 14 and later | Intel or AMD 64-bit | [.pkg](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-FreeBSD-x86_64.pkg) |
| Routers | see the [router guide](https://github.com/ncsa/pqsee/blob/v0.3.15/docs/ROUTERS.md) | [install-router.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.15/install-router.sh) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.15/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.15/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.15/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.14

## Packages for macOS, RHEL and Ubuntu

- PQSee now comes as a Homebrew formula, an `.rpm` for RHEL, Rocky Linux, AlmaLinux and Fedora, and a `.deb` for Ubuntu and Debian. The README has the [commands for each system](https://github.com/ncsa/pqsee/blob/v0.3.14/README.md#distributions). The packages are not signed.
- The guides now match the program: when `pqsee contribute` looks up the location, its `--note` option and its three upload attempts.
- The Kubernetes guide shows how to build a local image and how to restart the agents after a configuration change.

The program itself is the same as 0.3.13.

[Getting Started](https://github.com/ncsa/pqsee/blob/v0.3.14/src/getting-started/README.md) · [PQSee 0.3.14 on crates.io](https://crates.io/crates/pqsee/0.3.14)

## Download PQSee 0.3.14

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-0.3.14-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-0.3.14-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-0.3.14-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-0.3.14-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-0.3.14-Linux-aarch64) |
| Ubuntu and Debian | Intel or AMD 64-bit | [.deb](https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee_0.3.14_amd64.deb) |
| Ubuntu and Debian | ARM64 | [.deb](https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee_0.3.14_arm64.deb) |
| RHEL and Fedora | Intel or AMD 64-bit | [.rpm](https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-0.3.14-1.x86_64.rpm) |
| RHEL and Fedora | ARM64 | [.rpm](https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-0.3.14-1.aarch64.rpm) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.14/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-0.3.14-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.14/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.14/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.13

## Verified limits and safer uploads

- The connection limit, the budgets for held bytes and IP fragment reassembly are now verified with Verus, in the code that ships. With them, Verus checks 89 functions and lemmas in 14 modules. The [ReFlex](https://github.com/ncsa/pqsee/blob/v0.3.13/ReFlex.md) proof of TCP delivery covers the new reassembly code.
- Memory stays bounded under hostile traffic. IP fragments that never complete, one-byte out-of-order segments and connections without data take far less memory. A million bare SYNs to port 443 take 0.9 GB instead of 2.5 GB.
- `--max-connections` sets how many TCP and QUIC connections PQSee tracks at once, for machines and containers with little memory. The default stays 1,000,000 each.
- A longer retransmission of a TCP segment that PQSee already holds now adds its extra bytes; they were dropped before. A stray IP fragment past the end of a datagram no longer holds the datagram back.
- `pqsee contribute` tries an upload up to three times. If all fail, it opens the intake page as before and exits with status 3. It opens the interface before it looks up the location, so a missing permission shows before IPinfo is contacted.
- The Kubernetes node agent tracks up to 50,000 connections each for TCP and QUIC, spreads the first capture of the nodes over 10 minutes, and logs a report that could not be sent. The memory limit is now 768 MiB and the grace period 120 seconds.
- Tests and lints run on Linux, macOS and Windows for each pull request, with randomly damaged captures among them.

## What is trusted, and what is not proved

- **Trusted:** the Verus verifier, its solver and library, the Rust compiler, one-line wrappers of Rust's hash map, ordered set and sort, and that the separate ReFlex port behaves as the Rust code does. Tests support the last two.
- **Not proved:** that the callers report what a connection really holds, real memory use (the proofs bound the bytes PQSee counts, with an estimated overhead), capture and IP decoding, most protocol state machines, algorithm names, logs and reports, uploads, the Kubernetes agent, cryptography, and speed.
- **Weaker than before:** for TCP, the ReFlex proof now says that every delivered byte was observed at its own offset, no longer that each chunk comes from a single segment.

[ReFlex.md](https://github.com/ncsa/pqsee/blob/v0.3.13/ReFlex.md#trusted-without-proof) has the full list.

[Getting Started](https://github.com/ncsa/pqsee/blob/v0.3.13/src/getting-started/README.md) · [PQSee 0.3.13 on crates.io](https://crates.io/crates/pqsee/0.3.13)

## Download PQSee 0.3.13

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.13/pqsee-0.3.13-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.13/pqsee-0.3.13-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.13/pqsee-0.3.13-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.13/pqsee-0.3.13-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.13/pqsee-0.3.13-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.13/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.13/pqsee-0.3.13-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.13/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.13/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.13/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.12

## New crates.io keywords

- On crates.io, PQSee is now listed under the keywords `post-quantum`, `pqc`, `tls`, `quic` and `ml-kem`, in place of `pqc`, `tls`, `ssh`, `pcap` and `zeek`. The program is the same as in [PQSee 0.3.11](https://github.com/ncsa/pqsee/releases/tag/v0.3.11).

[Getting Started](https://github.com/ncsa/pqsee/blob/v0.3.12/src/getting-started/README.md) · [PQSee 0.3.12 on crates.io](https://crates.io/crates/pqsee/0.3.12)

## Download PQSee 0.3.12

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.12/pqsee-0.3.12-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.12/pqsee-0.3.12-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.12/pqsee-0.3.12-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.12/pqsee-0.3.12-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.12/pqsee-0.3.12-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.12/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.12/pqsee-0.3.12-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.12/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.12/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.12/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.11

## pqsee live, pqsee contribute, --cidr and a Kubernetes node agent

- `pqsee live` (short: `pqsee -l`) watches PQC on the interface of the default route until you press `q` or Ctrl-C. It is short for `pqsee analyze -i auto --live --tui --extended --system-info`, and its results stay on your computer.
- `pqsee contribute` (short: `pqsee -c`) measures for 300 seconds and sends the community report and its metadata to the PQSee intake service. Stopping early with `q` or Ctrl-C still sends the report of the traffic so far. If the upload fails, PQSee opens the [intake page](https://ncsa.github.io/pqsee/intake/) with the report filled in. It is the only command that sends anything.
- `--community-pqc-adoption`, `--share-box`, `--share-email` and `pqsee community-pr` are gone; `pqsee contribute` replaces them. The installers' `community` mode runs `pqsee contribute`.
- The live view shows a HOST row with the kernel, CPU model, and, with `contribute`, the network and city-level location that the report will carry, and a LINK row with the link type and its negotiated speed. The columns stay aligned at 10 and 100 Gbit/s rates.
- `--cidr 141.142.0.0/16,192.17.0.0/16` parses only packets to or from those networks. The others are counted and skipped before TCP reassembly.
- On Linux, PQSee reads packets from a 128 MiB TPACKET_V3 ring shared with the kernel, as Zeek's AF_PACKET plugin does, and the live view counts the packets the kernel dropped. PQSee tracks at most 1,000,000 TCP and 1,000,000 QUIC connections and 256 MiB of out-of-order data, for busy SPAN ports.
- The metadata records `bytes` (all captured bytes) and `parsed_bytes` (bytes passed to the TLS, SSH, QUIC and DNS parsers).
- [PQSee limits on busy links](https://github.com/ncsa/pqsee/blob/v0.3.11/docs/LIMITS.md) covers the capture path, memory limits, `--cidr`, and a kernel filter with tcpdump for high-volume interfaces.
- [The Kubernetes node agent](https://github.com/ncsa/pqsee/blob/v0.3.11/deploy/k8s/README.md) runs `pqsee contribute` on each node from a DaemonSet. Each release publishes its image as `ghcr.io/ncsa/pqsee-node-agent`.

[Getting Started](https://github.com/ncsa/pqsee/blob/v0.3.11/src/getting-started/README.md) · [PQSee 0.3.11 on crates.io](https://crates.io/crates/pqsee/0.3.11)

## Download PQSee 0.3.11

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.11/pqsee-0.3.11-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.11/pqsee-0.3.11-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.11/pqsee-0.3.11-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.11/pqsee-0.3.11-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.11/pqsee-0.3.11-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.11/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.11/pqsee-0.3.11-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.11/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.11/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.11/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.10

## Sovereign PQC, QUIC servers and a session summary

- The `Unique PQC Seen` panel ends with a `Sovereign PQC` row: the post-quantum algorithms of national programs from China, Japan, Korea and Russia in the traffic, of the 60 in the catalog. The row and a `SOVEREIGN PQC` marker on the top line turn bold orange when one appears.
- Press `d` once for the algorithms of the selected row and again for each sovereign PQC algorithm with its origin, type and record count.
- QUIC key exchanges appear in the recent events as soon as the server key share passes, with the server name and port. Wire lines also end with the server.
- When a live capture or replay ends, by `q`, Ctrl-C or `--duration`, PQSee prints a summary table of each measure, its PQC share and its top algorithm.
- The dashboard opens in the NEON theme on a modern UTF-8 terminal and in the classic theme elsewhere, such as the Linux console. `PQSEE_THEME=classic`, `neon` or `matrix` still chooses one.
- The installer's `live` and `community` modes and the commands in the guides capture for 300 seconds instead of 60.
- [PQSee in detail](https://github.com/ncsa/pqsee/blob/v0.3.10/src/getting-started/DETAILS.md#a-span-port-or-network-tap) explains how to capture from a SPAN port or network tap, and its live view example is new.

[Getting Started](https://github.com/ncsa/pqsee/blob/v0.3.10/src/getting-started/README.md) · [PQSee 0.3.10 on crates.io](https://crates.io/crates/pqsee/0.3.10)

## Download PQSee 0.3.10

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.10/pqsee-0.3.10-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.10/pqsee-0.3.10-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.10/pqsee-0.3.10-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.10/pqsee-0.3.10-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.10/pqsee-0.3.10-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.10/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.10/pqsee-0.3.10-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.10/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.10/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.10/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.9

## Clearer messages when sharing cannot open an app

- `--share-box` now says to open the Box link in your browser when no browser starts. Before, it pointed to GitHub.
- `--share-email` lists the address and both files to attach when no mail app opens, such as over SSH or on a server.
- PQSee no longer prints the opener's own errors, such as the text browsers that `xdg-open` tries on a headless Linux system.

Tested on Rocky Linux 9.9 over Ethernet and Windows 11 over Wi-Fi: both reports and their metadata pass the community validator.

[Community reporting guide](https://github.com/ncsa/pqsee/blob/v0.3.9/community-pqc-adoption/README.md#share-by-box-or-email) · [PQSee 0.3.9 on crates.io](https://crates.io/crates/pqsee/0.3.9)

## Download PQSee 0.3.9

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.9/pqsee-0.3.9-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.9/pqsee-0.3.9-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.9/pqsee-0.3.9-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.9/pqsee-0.3.9-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.9/pqsee-0.3.9-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.9/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.9/pqsee-0.3.9-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.9/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.8

## Network and system details in community reports

- `--community-pqc-adoption` now writes a 31-column CSV. It adds the OS version (such as `macOS 26.7.3`), the autonomous system number of the public connection (such as `AS38`) and the link speed of the capture interface in Mbit/s. PQSee keeps the AS number and drops the organization name that IPinfo returns.
- A second file, `community-pqc-adoption-<id>-metadata.csv`, lists the kernel, CPU, capture day, packet and record counts, extended shares, PQC records by origin and endorsement, and an optional note. Rows have the form `section,field,value`. Add the note with `--community-note "campus Wi-Fi"`.
- The validator accepts every metadata field only from an allowlist and checks that the metadata matches its report. Older 12-, 21- and 28-column reports remain valid, and a report without metadata is still accepted.

## Share by Box or email

- `--share-box URL` opens a Box upload link and the results folder, so you can drop both files on the page. `--share-email ADDRESS` opens a mail draft with both files in the body, or asks you to attach them when the draft is too long for a mail link.
- PQSee prints both files before it opens anything. Nothing is sent until you upload the files or send the email. Without these options, the GitHub issue prompt now carries both files in two code blocks.

[Community reporting guide](https://github.com/ncsa/pqsee/blob/v0.3.8/community-pqc-adoption/README.md) · [PQSee 0.3.8 on crates.io](https://crates.io/crates/pqsee/0.3.8)

## Download PQSee 0.3.8

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.8/pqsee-0.3.8-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.8/pqsee-0.3.8-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.8/pqsee-0.3.8-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.8/pqsee-0.3.8-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.8/pqsee-0.3.8-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.8/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.8/pqsee-0.3.8-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.8/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.8/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.8/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.7

## MATRIX theme

- Press `v` to cycle through the classic, NEON and MATRIX themes, or start with `PQSEE_THEME=matrix`. MATRIX shows green text on a black background, with white titles, bright green PQC algorithms and red classical algorithms. Frames are square, bars are shaded, and half-width katakana fall behind the chart trace at about eight frames a second. The layout and numbers match the other themes.
- A short notice names the theme after each switch. `scripts/live.sh --matrix` starts a live capture in it.

## Servers first in recent events

- **RECENT PQC EVENTS** now shows the server right after the time, then the type and the algorithm. The column is as wide as the longest server shown, so the rows stay aligned. On narrow screens, the algorithm keeps its full name and the server column appears when at least 10 columns remain.

[Dashboard guide](https://github.com/ncsa/pqsee/blob/v0.3.7/src/getting-started/README.md#interactive-dashboard) · [PQSee 0.3.7 on crates.io](https://crates.io/crates/pqsee/0.3.7)

## Download PQSee 0.3.7

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.7/pqsee-0.3.7-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.7/pqsee-0.3.7-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.7/pqsee-0.3.7-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.7/pqsee-0.3.7-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.7/pqsee-0.3.7-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.7/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.7/pqsee-0.3.7-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.7/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.7/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.7/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.6

## What to upgrade

The interactive dashboard now names the servers behind each key exchange, so it shows what needs to change, not only how much PQC is in use.

- Press `t` for **UPGRADE TARGETS**. Each row lists a server and port, the protocol (TLS, QUIC or SSH), the key exchange the client offered, the one the server chose, and who should upgrade: the server, the client, or neither. Servers that turned down an offered PQC group come first. Press `r` to mask server names before sharing a screenshot.
- **RECENT PQC EVENTS** shows the server of each event and lists the newest first by record time, even when records arrive out of order.
- **TOP ALGORITHM** marks PQC with ✓ and classical algorithms with ✗, and names the classical algorithm when a row has no PQC.
- The panel that counts catalog identifiers is now called **Unique PQC Seen**.
- Press `v`, or set `PQSEE_THEME=neon`, for the NEON theme: the same layout and colors with rounded frames, segmented bars and a step trace.

## Fixes

- **PQC records** and the chart of the PQC share of records now count both the application layer and the transport layer (QUIC server key shares). Before, they counted the application layer only.
- An oversized QUIC handshake message now stays rejected when it arrives in several CRYPTO frames. [ReFlex](https://github.com/ncsa/pqsee/blob/v0.3.6/ReFlex.md) found the bug while checking a port of PQSee's stream handling with Verus. After rejecting a 16,641-byte handshake, one byte over the limit, the QUIC reader could forward a later fragment without a TLS record header. It now checks the stored length on every delivery.

## Formal verification

- [ReFlex.md](https://github.com/ncsa/pqsee/blob/v0.3.6/ReFlex.md) summarizes the formal checks. Verus verifies 46 functions in 12 parser modules. ReFlex verifies 81 proof obligations for the TCP, TLS and QUIC stream handling of a separate port, which matched the corrected Rust code on 3,059 input sequences. The README and crate badges now link to it.

## Commands and documentation

- The live one-liners and installers capture for 60 seconds by default instead of 30.
- `scripts/live.sh` builds PQSee and opens the dashboard on live traffic, with optional background TLS, QUIC and SSH connections. Under `sudo`, it builds as the invoking user.
- The crate now builds without compiler or Clippy warnings.
- New dashboard recording in the README and Getting Started, in the NEON theme with upgrade targets.

[Dashboard guide](https://github.com/ncsa/pqsee/blob/v0.3.6/src/getting-started/README.md#interactive-dashboard) · [PQSee 0.3.6 on crates.io](https://crates.io/crates/pqsee/0.3.6)

## Download PQSee 0.3.6

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.6/pqsee-0.3.6-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.6/pqsee-0.3.6-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.6/pqsee-0.3.6-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.6/pqsee-0.3.6-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.6/pqsee-0.3.6-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.6/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.6/pqsee-0.3.6-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.6/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.6/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.6/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.5

## Documentation and badges

- The [crates.io page](https://crates.io/crates/pqsee) now shows the release, crates.io, build, download, license and Verus badges, the one-line installers for macOS, Linux, WSL 2 and Windows, and the four-layer interactive dashboard with its recording.
- The main README adds download, license and Verus badges and repeats the live-capture one-liners below the demo.
- The dashboard recording in the README and Getting Started now plays automatically for every viewer. Before, it showed only the first frame on systems with reduced motion turned on.

The program is unchanged from 0.3.4 apart from the version number.

[Dashboard guide](https://github.com/ncsa/pqsee/blob/v0.3.5/src/getting-started/README.md#interactive-dashboard) · [PQSee 0.3.5 on crates.io](https://crates.io/crates/pqsee/0.3.5)

## Download PQSee 0.3.5

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.5/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.5/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.5/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.4

## One-line commands in Getting Started

Every command in [Getting Started](https://github.com/ncsa/pqsee/blob/v0.3.4/src/getting-started/README.md) now fits on one line and works in Windows CMD, PowerShell, macOS, Linux and WSL 2. We tested the Windows commands on Windows 11 in CMD and PowerShell 5.1.

- **Zeek logs:** `install.sh` and `install.cmd` analyze the sample or your own logs.
- **Dashboard without root:** one command installs PQSee and replays real PQC handshakes in the interactive dashboard.

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/install.sh | bash && curl -fsSLO https://raw.githubusercontent.com/ncsa/pqsee/main/data/pqc-pcaps/real/real-handshakes.pcap && ./pqsee analyze real-handshakes.pcap --live --tui --extended --refresh 0.5
```

- **Build from source:** `cargo install --locked pqsee` builds the latest release from crates.io.
- **New recording:** a 30-second loopback capture shows the 0.3.3 dashboard expanding TLS and QUIC algorithm lists and header bytes.

The program is unchanged from 0.3.3 apart from the version number.

[Dashboard guide](https://github.com/ncsa/pqsee/blob/v0.3.4/src/getting-started/README.md#interactive-dashboard) · [PQSee 0.3.4 on crates.io](https://crates.io/crates/pqsee/0.3.4)

## Download PQSee 0.3.4

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.4/pqsee-0.3.4-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.4/pqsee-0.3.4-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.4/pqsee-0.3.4-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.4/pqsee-0.3.4-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.4/pqsee-0.3.4-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.4/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.4/pqsee-0.3.4-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.4/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.4/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.4/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.3

## One-line install, log analysis and live view

Each command downloads the release for your system, checks it against `SHA256SUMS`, and keeps `pqsee` in the current folder. The Windows command works in both CMD and PowerShell.

| Task | macOS, Linux and WSL 2 | Windows CMD or PowerShell |
|---|---|---|
| Install | `curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/install.sh \| bash` | `cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/latest/download/install.cmd && install.cmd"` |
| Sample logs | `… \| bash -s -- sample` | `… && install.cmd sample"` |
| Your logs | `… \| bash -s -- analyze PATH` | `… && install.cmd analyze C:\zeek-logs"` |
| Live view | `… \| bash -s -- live` | `… && install.cmd live"` (as Administrator) |

The live view runs for 30 seconds unless you pass `--duration` or `--packets`. Extra arguments go to `pqsee`.

## Interactive dashboard layout

- The dashboard reads top to bottom: status, chart, one layer table with **OFFERED**, **PQC IN USE** and **TOP PQC ALGORITHM** columns, then **RECENT PQC EVENTS** beside **PQC IDS SEEN**.
- The cursor walks every table row with the arrow keys or `j`/`k`. Press `d` to list the selected row's algorithms with their shares, and `?` to show every key.
- Windows consoles now enable ANSI colors before drawing.

## Verified parsers

All 46 Verus proofs pass with one copy of each parser. The seven merged functions agree with their previous versions on 3,000,000 generated inputs, including DNS name compression and DER child walks. The documentation now states what each proof covers.

[Dashboard guide](https://github.com/ncsa/pqsee/blob/v0.3.3/src/getting-started/README.md#interactive-dashboard) · [PQSee 0.3.3 on crates.io](https://crates.io/crates/pqsee/0.3.3)

## Download PQSee 0.3.3

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.3/pqsee-0.3.3-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.3/pqsee-0.3.3-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.3/pqsee-0.3.3-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.3/pqsee-0.3.3-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.3/pqsee-0.3.3-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.3/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.3/pqsee-0.3.3-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.3/pqsee-source.zip) · [Installers: install.sh](https://github.com/ncsa/pqsee/releases/download/v0.3.3/install.sh) · [install.cmd](https://github.com/ncsa/pqsee/releases/download/v0.3.3/install.cmd) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.2

## Interactive dashboard layout

The four network layers now sit directly below the chart. A one-row margin above **Client PQC Offers** separates the client count from the chart axis.

- Keyboard shortcuts and the distinct PQC ID count have their own line below the tables. Press `?` for more shortcuts.
- **Observed IDs** shows how many distinct identifiers PQSee has seen in each catalog category. Repeated observations count once.
- At 80×24, the dashboard still shows three recent events. Press `c` to hide the chart and see six events and all six catalog types.

[Dashboard guide](https://github.com/ncsa/pqsee/blob/v0.3.2/src/getting-started/README.md#interactive-dashboard) · [PQSee 0.3.2 on crates.io](https://crates.io/crates/pqsee/0.3.2)

## Download PQSee 0.3.2

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.2/pqsee-0.3.2-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.2/pqsee-0.3.2-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.2/pqsee-0.3.2-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.2/pqsee-0.3.2-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.2/pqsee-0.3.2-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.2/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.2/pqsee-0.3.2-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.2/pqsee-source.zip) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.1

## Interactive PQC dashboard

Use `--live --tui --extended` with `analyze` or `capture` to follow PQC use in an 80×24 terminal. Try it with a recording you already have.

```sh
pqsee analyze capture.pcap --live --tui --extended --refresh 0.5
```

- Compare client offers with observed PQC use across four TCP/IP layers. The chart tracks the share of records using PQC on a fixed 0–100% scale.
- Read recent events by local time, catalog type and algorithm. Hybrid entries show their classical and post-quantum components when known.
- Press `c` to toggle the chart, `p` to freeze the display, `d` for details, `h` for header bytes, `s` to save a snapshot or `q` to finish.
- TLS key share previews now show only the group and length. The key bytes stay out of the display.

The printed live view also uses four layers. PQSee falls back to that view when terminal input or output is redirected. See the [dashboard guide](https://github.com/ncsa/pqsee/blob/v0.3.1/src/getting-started/README.md#interactive-dashboard) and [Verus verification scope](https://github.com/ncsa/pqsee/blob/v0.3.1/src/pqsee-rs/VERUS.md).

## Download PQSee 0.3.1

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.1/pqsee-0.3.1-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.1/pqsee-0.3.1-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.1/pqsee-0.3.1-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.1/pqsee-0.3.1-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.1/pqsee-0.3.1-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.1/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.1/pqsee-0.3.1-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.1/pqsee-source.zip) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.3.0

## A formally verified parser, native by default

PQSee 0.3.0 puts the Verus-verified capture parser on `main`. Forty-five functions across twelve modules are proved against the public protocol specifications: TLS handshake and record framing, ClientHello and ServerHello body layout, QUIC packet-number protection and salt derivation, HKDF label expansion, SSH packet framing and KEXINIT parsing, DNS header and name parsing, and the DER element walk behind X.509 reading. The cryptographic primitives themselves — HKDF, AES-GCM, SHA-256 — stay inside their crates; what Verus proves is the framing, buffering, and glue around them. See [VERUS.md](https://github.com/ncsa/pqsee/blob/v0.3.0/src/pqsee-rs/VERUS.md) for the verified scope, the remaining unverified boundaries, and the proof-extension roadmap.

Capture output is now PQSee's own by default. Native mode reads the wire as completely as the parser can: it names ML-KEM certificate keys, accepts certificates that OpenSSL rejects for non-minimal DER encodings, and infers SSH authentication outcomes for key exchanges Zeek's analyzer does not know, such as FrodoKEM. Use `--zeek 9` when a downstream tool needs Zeek 9.0.x logs exactly; compatibility mode reproduces Zeek's blind spots as well as its fields, and `--zeek 8` keeps the Zeek 8 personality.

The 1:1 matching harness against Zeek 9.0.2 passes the full local corpus (391 of 391 captures) and the TLS, SSH and QUIC subset of Zeek 9's own test traces (130 of 130) with zero unregistered differences. DTLS over UDP, TLS inside SOCKS tunnels, and STARTTLS on nonstandard ports are the registered divergences; DTLS parsing is future work. The corpus catalog check finds all 1704 planted measures.

## Download PQSee 0.3.0

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.3.0/pqsee-0.3.0-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.0/pqsee-0.3.0-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.0/pqsee-0.3.0-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.0/pqsee-0.3.0-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.3.0/pqsee-0.3.0-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.0/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.3.0/pqsee-0.3.0-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.3.0/pqsee-source.zip) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

# PQSee 0.2.6

## Compare PQC and classical algorithms

Optional community reports now include [algorithm details](https://github.com/ncsa/pqsee/tree/v0.2.6/community-pqc-adoption#algorithm-details) for TLS, SSH and X.509. The 28-column CSV has one summary row per measure and separate rows for algorithm name, family, type, origin, standardization status, count and percentage. PQSee combines aliases and keeps unknown identifiers unnamed.

The community summary compares PQC and classical counts and shares by measure. Hybrid and composite algorithms count once toward PQC. The comparison excludes unclassified observations. Individual algorithm percentages use all records with an observed algorithm. The importer still accepts 12- and 21-column reports.

Add `--community-pqc-adoption` to either live command below to opt in. IPinfo sees your public IP during the location lookup. Review the CSV before opening the prefilled GitHub issue. Its URL contains your approximate location and counts. Press Enter to keep the file local.

[Community reporting guide](https://github.com/ncsa/pqsee/blob/v0.2.6/src/getting-started/README.md#share-a-community-pqc-adoption-report-optional) · [PQSee 0.2.6 on crates.io](https://crates.io/crates/pqsee/0.2.6)

## Download PQSee 0.2.6

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.2.6/pqsee-0.2.6-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.6/pqsee-0.2.6-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.6/pqsee-0.2.6-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.6/pqsee-0.2.6-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.6/pqsee-0.2.6-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.2.6/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.2.6/pqsee-0.2.6-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.2.6/pqsee-source.zip) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

Save the executable as `pqsee.exe` on Windows or `pqsee` elsewhere. Open a terminal in the download folder. For a 30-second live view, run the command for your system.

| Terminal | Command |
|---|---|
| Windows CMD or PowerShell as Administrator | `.\pqsee.exe analyze -i auto --live --extended --system-info --duration 30` |
| macOS, Linux, WSL 2 | `chmod +x ./pqsee && sudo ./pqsee analyze -i auto --live --extended --system-info --duration 30` |

To try the sample without capture privileges, extract the sample ZIP and run `.\pqsee.exe analyze sample --summary` on Windows or `./pqsee analyze sample --summary` on macOS and Linux.

<!-- checksums:start -->
## SHA-256 checksums

Built by [GitHub Actions run 49083955086](https://github.com/ncsa/pqsee/actions/runs/49083955086) at commit b88a3b4210c6aa627d2e857c7b16bd1408807a6a.

```text
d1144ac774e3cb2e57dbdf7762fe0ab8547a0acb00b6f2ff86b72de6c22f6c20  pqsee-0.2.6-Darwin-arm64
74bc405cb5f69c771d44288c65151bcb6f800087a7623ef0f0dbba285beaea93  pqsee-0.2.6-Darwin-x86_64
35a130640662c16484039610d623173e710a41b9bae9645c9483de68fd375bff  pqsee-0.2.6-Linux-aarch64
1fd45fd7d073b103d29b82136e2263d411152e2ef29c56af94de676b5ebbcfa1  pqsee-0.2.6-Linux-x86_64
42380719c0d8f660aec8647f46c6e456d928a9d17c9dac34362be073324864b8  pqsee-0.2.6-Windows-x86_64.exe
fe174f1121edf5189e57f1a1a817fb36b4c8e092bb9ec3878466943c20a1d989  pqsee-0.2.6-sample.zip
d1144ac774e3cb2e57dbdf7762fe0ab8547a0acb00b6f2ff86b72de6c22f6c20  pqsee-Darwin-arm64
74bc405cb5f69c771d44288c65151bcb6f800087a7623ef0f0dbba285beaea93  pqsee-Darwin-x86_64
35a130640662c16484039610d623173e710a41b9bae9645c9483de68fd375bff  pqsee-Linux-aarch64
1fd45fd7d073b103d29b82136e2263d411152e2ef29c56af94de676b5ebbcfa1  pqsee-Linux-x86_64
42380719c0d8f660aec8647f46c6e456d928a9d17c9dac34362be073324864b8  pqsee-Windows-x86_64.exe
fe174f1121edf5189e57f1a1a817fb36b4c8e092bb9ec3878466943c20a1d989  pqsee-sample.zip
b5550b6f81bf8c90c06e7c54135c37f2c4cdb69caba56d19ab1d6f0a79494b92  pqsee-source.zip
```
<!-- checksums:end -->

# PQSee 0.2.5

## Optional community PQC adoption reports

Add `--community-pqc-adoption` to live analysis to save a local CSV with the PQSee version, OS family, capture duration, approximate location and aggregate TLS, SSH and X.509 counts. Only this flag requests a location from IPinfo using system curl. IPinfo sees your public IP. The CSV excludes IP addresses and raw packets.

Review the CSV in your terminal. Press Enter to keep it local, type `p` to print a link, or type `y` to open a prefilled GitHub issue. The URL contains the CSV. Creating the issue makes the report public. GitHub Actions validates the report, skips identical files and closes accepted or duplicate submissions.

For contributors who prefer a fork, `pqsee community-pr OWNER:BRANCH` opens a prefilled pull request for an already committed CSV.

[Community reporting guide](https://github.com/ncsa/pqsee/blob/v0.2.5/src/getting-started/README.md#share-a-community-pqc-adoption-report-optional) · [PQSee 0.2.5 on crates.io](https://crates.io/crates/pqsee/0.2.5)

## Download PQSee 0.2.5

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.2.5/pqsee-0.2.5-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.5/pqsee-0.2.5-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.5/pqsee-0.2.5-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.5/pqsee-0.2.5-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.5/pqsee-0.2.5-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.2.5/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.2.5/pqsee-0.2.5-sample.zip) · [Source ZIP](https://github.com/ncsa/pqsee/releases/download/v0.2.5/pqsee-source.zip) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

Save the executable as `pqsee.exe` on Windows or `pqsee` elsewhere. Open a terminal in the download folder. For a 30-second live view, run the command for your system.

| Terminal | Command |
|---|---|
| Windows CMD or PowerShell as Administrator | `.\pqsee.exe analyze -i auto --live --extended --system-info --duration 30` |
| macOS, Linux, WSL 2 | `chmod +x ./pqsee && sudo ./pqsee analyze -i auto --live --extended --system-info --duration 30` |

To try the sample without capture privileges, extract the sample ZIP and run `.\pqsee.exe analyze sample --summary` on Windows or `./pqsee analyze sample --summary` on macOS and Linux.

<!-- checksums:start -->
## SHA-256 checksums

Built by [GitHub Actions run 49078490073](https://github.com/ncsa/pqsee/actions/runs/49078490073) at commit 2911b727bcafc7105325d9f4a39c1a4ba7f07220.

```text
3d2a4c7b03d3902a096b6e52b79566449737419bc1a8bfe7757174b5b58ff69f  pqsee-0.2.5-Darwin-arm64
beaa3196bc696e789a3896b0fe18682340c71a9ca941fef4a2b2cc5781203815  pqsee-0.2.5-Darwin-x86_64
e5d576261d9b448872df6d0ae197c90dd081baaff4a268d9448b6ee5dcae5fbc  pqsee-0.2.5-Linux-aarch64
b42dd75c3700244e9ba3952d870c1b65bc02b7cd506a5cd5556e05dc96d65c68  pqsee-0.2.5-Linux-x86_64
2aa7e30e8538bc6fe55916c4180517337d3d01931c8e1f8b64dab433a1910cc9  pqsee-0.2.5-Windows-x86_64.exe
94214f7331db1aa0a56c5944c10db0fece9bac8cbfefa79e17406381eb8a83b8  pqsee-0.2.5-sample.zip
3d2a4c7b03d3902a096b6e52b79566449737419bc1a8bfe7757174b5b58ff69f  pqsee-Darwin-arm64
beaa3196bc696e789a3896b0fe18682340c71a9ca941fef4a2b2cc5781203815  pqsee-Darwin-x86_64
e5d576261d9b448872df6d0ae197c90dd081baaff4a268d9448b6ee5dcae5fbc  pqsee-Linux-aarch64
b42dd75c3700244e9ba3952d870c1b65bc02b7cd506a5cd5556e05dc96d65c68  pqsee-Linux-x86_64
2aa7e30e8538bc6fe55916c4180517337d3d01931c8e1f8b64dab433a1910cc9  pqsee-Windows-x86_64.exe
94214f7331db1aa0a56c5944c10db0fece9bac8cbfefa79e17406381eb8a83b8  pqsee-sample.zip
4761ce590f76b2463cd1fc660268fb360b02903e09378ee425a7b56eceee82e5  pqsee-source.zip
```
<!-- checksums:end -->

# PQSee 0.2.4

The live header counts distinct PQC identifiers as soon as a TLS or QUIC server sends a key share. Repeated observations of the same identifier across transports count once. The PQC record count still advances when a log record is written.

The live header and Settings now use the 307 post-quantum and hybrid identifiers in the catalog. The full catalog includes 29 additional classical identifiers. CSV reports are unchanged.

[PQSee on crates.io](https://crates.io/crates/pqsee)

## Download PQSee 0.2.4

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.2.4/pqsee-0.2.4-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.4/pqsee-0.2.4-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.4/pqsee-0.2.4-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.4/pqsee-0.2.4-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.4/pqsee-0.2.4-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.2.4/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.2.4/pqsee-0.2.4-sample.zip) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

Save the executable as `pqsee.exe` on Windows or `pqsee` elsewhere. Open a terminal in the download folder. For a 30-second live view, run the command for your system.

| Terminal | Command |
|---|---|
| Windows CMD or PowerShell as Administrator | `.\pqsee.exe analyze -i auto --live --extended --system-info --duration 30` |
| macOS, Linux, WSL 2 | `chmod +x ./pqsee && sudo ./pqsee analyze -i auto --live --extended --system-info --duration 30` |

To try the sample without capture privileges, extract the sample ZIP and run `.\pqsee.exe analyze sample --summary` on Windows or `./pqsee analyze sample --summary` on macOS and Linux.

<!-- checksums:start -->
## SHA-256 checksums

Built by [GitHub Actions run 49075060017](https://github.com/ncsa/pqsee/actions/runs/49075060017) at commit 348b6ad6cc8234bb72320dfc4edbe884b6b7c672.

```text
48415df7876be8df31b2effca044db5a369919f61a6ce5c58762f048f9cfe9b2  pqsee-0.2.4-Darwin-arm64
d7e71ebf73763778eaa53daaa30b1d0406e13dc63795e9d03a94edc52f0060df  pqsee-0.2.4-Darwin-x86_64
93e8ac5988f684ae540ef2db3ae60f5a6bc31779dd239df48d5c31555b191fc7  pqsee-0.2.4-Linux-aarch64
9b8fdadfeeb67342fcb9ffe9d7a788fc3a73df6a8b704eeaff20c4f25ce32cfe  pqsee-0.2.4-Linux-x86_64
230f8ca49e3944ab37af3170e9009936dce6bb5da3b03821e77944a39bd6b79d  pqsee-0.2.4-sample.zip
b7a8e1a15e081c99e46853d5efabe7518f28baa633b5455d66cc4fbe23fb58da  pqsee-0.2.4-Windows-x86_64.exe
48415df7876be8df31b2effca044db5a369919f61a6ce5c58762f048f9cfe9b2  pqsee-Darwin-arm64
d7e71ebf73763778eaa53daaa30b1d0406e13dc63795e9d03a94edc52f0060df  pqsee-Darwin-x86_64
93e8ac5988f684ae540ef2db3ae60f5a6bc31779dd239df48d5c31555b191fc7  pqsee-Linux-aarch64
9b8fdadfeeb67342fcb9ffe9d7a788fc3a73df6a8b704eeaff20c4f25ce32cfe  pqsee-Linux-x86_64
230f8ca49e3944ab37af3170e9009936dce6bb5da3b03821e77944a39bd6b79d  pqsee-sample.zip
8017dc0b5997c9f3ca637dcaca54681c92df8896dd2aeb623fbd7b8df323ed2a  pqsee-source.zip
b7a8e1a15e081c99e46853d5efabe7518f28baa633b5455d66cc4fbe23fb58da  pqsee-Windows-x86_64.exe
```
<!-- checksums:end -->

# PQSee 0.2.3

[Install PQSee 0.2.3 from crates.io](https://crates.io/crates/pqsee/0.2.3) or [watch the 30-second live demo](https://github.com/ncsa/pqsee/blob/v0.2.3/src/getting-started/demo/live-en0.gif).

```sh
cargo install pqsee --version 0.2.3 --locked
```

## Live capture and replay

- The header shows the local start time, accumulated PQC records and distinct PQC identifiers seen across the catalog. Each record counts once even when several fields use PQC.
- Client offers and observed algorithm use have separate totals. The arrows are gone, and offers alone do not increase the PQC record count.
- With `--extended`, the Transport gauge shows the PQC share of observed QUIC server key exchanges. Network and Data Link show counts only.
- Settings now leads with the PQC catalog size. With `--system-info`, the OS, kernel and CPU share one line.

The updated demo uses local TLS and QUIC connections and replayed SSH and DNSSEC samples. Its percentages reflect the test traffic.

## Download PQSee 0.2.3

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.2.3/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.2.3/pqsee-0.2.3-sample.zip) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

Save the executable as `pqsee.exe` on Windows or `pqsee` elsewhere. Open a terminal in the download folder. For a 30-second live view, run the command for your system.

| Terminal | Command |
|---|---|
| Windows CMD as Administrator | `pqsee.exe analyze -i auto --live --extended --system-info --duration 30` |
| macOS, Linux, WSL 2 | `chmod +x ./pqsee && sudo ./pqsee analyze -i auto --live --extended --system-info --duration 30` |

To try the sample without capture privileges, extract the sample ZIP and run `pqsee.exe analyze sample --summary` on Windows or `./pqsee analyze sample --summary` on macOS and Linux.

<!-- checksums:start -->
## SHA-256 checksums

Built by [GitHub Actions run 48999891970](https://github.com/ncsa/pqsee/actions/runs/48999891970) at commit 15f1118029bec0784886edf2d9d3621ce6adf7b1.

```text
65aaa9c765566074e1828eca530376b33e6feb744eb6b67bc1d50fd5549d09f4  pqsee-0.2.3-Darwin-arm64
291dfd86a42a6f904b6239627dbb1b3fb7447acd53cd9c3e9c6ede59119545ac  pqsee-0.2.3-Darwin-x86_64
5f84b0168c80030007ff2b5150ac74c80a9830a6bcbee13a7b0543b2aaf31f09  pqsee-0.2.3-Linux-aarch64
d3fc51b8be962a65d2640f9885d223734829d3d60eb962807dd797cba1ea7cb7  pqsee-0.2.3-Linux-x86_64
6fd6d9caa8dd9bbd7e70c8a7b08c47ebab96ee606dd7d9e57a08178d22b67c12  pqsee-0.2.3-Windows-x86_64.exe
6bfab53a008d7790319c2a11e34ac44304c81fc24522c3d66af09f33e7302722  pqsee-0.2.3-sample.zip
```
<!-- checksums:end -->

# PQSee 0.2.2

Use `--system-info` with `pqsee analyze --live` or `pqsee capture --live` to show the OS, kernel version, CPU, interface, and TCP and UDP counts at the bottom of the live view and final report. During replay, the system details describe the computer running PQSee.

The [Getting Started guide](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md) now uses this flag for live capture. Omit it to keep system details private. The CSV files are unchanged.

## Download PQSee 0.2.2

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.2.2/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.2.2/pqsee-0.2.2-sample.zip) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

Save the executable as `pqsee.exe` on Windows or `pqsee` elsewhere. Open a terminal in the download folder. For a 20-second live view, run the command for your system.

| Terminal | Command |
|---|---|
| Windows CMD as Administrator | `pqsee.exe analyze -i auto --live --extended --system-info --duration 20` |
| macOS, Linux, WSL 2 | `chmod +x ./pqsee && sudo ./pqsee analyze -i auto --live --extended --system-info --duration 20` |

To try the sample without capture privileges, extract the sample ZIP and run `pqsee.exe analyze sample --summary` on Windows or `./pqsee analyze sample --summary` on macOS and Linux.

<!-- checksums:start -->
## SHA-256 checksums

Built by [GitHub Actions run 48988796644](https://github.com/ncsa/pqsee/actions/runs/48988796644) at commit c9f81d2cb0e47abe3bc9b26bd442f443b126da6f.

```text
ef34649e13b49d41bde3681fbf4e53d6f2a040584a5ace79601ef44ac092f2ba  pqsee-0.2.2-Darwin-arm64
1fb3f0f17c6c9d0e5e53ab49d0cb0ca6b7679bcfaf2ec8d572d8fe5dcc9229d0  pqsee-0.2.2-Darwin-x86_64
c2e2999042789fdc094546e82cfc57992f3dd524b66ca8f3506f14f234053438  pqsee-0.2.2-Linux-aarch64
63458a58be4cd9e22ec604ba3212c7259779f2eea0398b055660fb5afe9cadb5  pqsee-0.2.2-Linux-x86_64
934f7dc694d3427b52fc6c09f02e7860db8e92bb30bb2b76085aae0368fd9b3d  pqsee-0.2.2-Windows-x86_64.exe
82d25088ea56e3e69ca17e59d0afc464608daa6c198e6934509605a36bb8a0de  pqsee-0.2.2-sample.zip
```
<!-- checksums:end -->

# PQSee 0.2.1

PQSee can now capture traffic directly in Windows Command Prompt using built-in Packet Monitor and ETW. On Windows, macOS, Linux, and WSL 2, use `-i auto` to select the default interface. You can still specify a name such as `-i "Wi-Fi"`.

## Download PQSee 0.2.1

Choose one executable for your system. WSL 2 uses the Linux build. No Rust, Python, Zeek, or extra capture driver is required to run the binary.

| System | Processor | Download |
|---|---|---|
| Windows | Intel or AMD 64-bit | [pqsee.exe](https://github.com/ncsa/pqsee/releases/download/v0.2.1/pqsee-0.2.1-Windows-x86_64.exe) |
| macOS | Apple silicon | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.1/pqsee-0.2.1-Darwin-arm64) |
| macOS | Intel | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.1/pqsee-0.2.1-Darwin-x86_64) |
| Linux and WSL 2 | Intel or AMD 64-bit | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.1/pqsee-0.2.1-Linux-x86_64) |
| Linux and WSL 2 | ARM64 | [pqsee](https://github.com/ncsa/pqsee/releases/download/v0.2.1/pqsee-0.2.1-Linux-aarch64) |

[SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.2.1/SHA256SUMS) · [Sample Zeek logs](https://github.com/ncsa/pqsee/releases/download/v0.2.1/pqsee-0.2.1-sample.zip) · [Getting Started](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md)

Save the executable as `pqsee.exe` on Windows or `pqsee` elsewhere. Open a terminal in the download folder. For a 20-second live view, run the command for your system.

| Terminal | Command |
|---|---|
| Windows CMD as Administrator | `pqsee.exe analyze -i auto --live --extended --duration 20` |
| macOS, Linux, WSL 2 | `chmod +x ./pqsee && sudo ./pqsee analyze -i auto --live --extended --duration 20` |

To try the sample without capture privileges, extract the sample ZIP and run `pqsee.exe analyze sample --summary` on Windows or `./pqsee analyze sample --summary` on macOS and Linux.

The crate now uses the Rust 2024 edition. See [Build from Source](https://github.com/ncsa/pqsee/blob/main/src/getting-started/README.md#build-from-source).

<!-- checksums:start -->
## SHA-256 checksums

Built by [GitHub Actions run 48984739239](https://github.com/ncsa/pqsee/actions/runs/48984739239) at commit 708010f6453a6b8bfa50f4f05f164cfaee025e1b.

```text
101dab3dc1a75a1d05a36ac9a0cf739c9b3c4aae5a78bd60e372b3a6cd318d75  pqsee-0.2.1-Darwin-arm64
6c962940cbb6fb4cdd29c6945d33a69aef10d106781e05e5fc90dae05d434574  pqsee-0.2.1-Darwin-x86_64
af3c937cc57f4ee5911e78c9ea887388e4967f260bf5e441a75fdaaeb951558c  pqsee-0.2.1-Linux-aarch64
d39445972fa95f7e272e70b3c393918f261fc789dc04aa894ed39206809f04ec  pqsee-0.2.1-Linux-x86_64
3d8d9e2d1a75a1b135b04e9a54146feebe04f123626041f0ea4a2713f0461a2f  pqsee-0.2.1-Windows-x86_64.exe
b2c436ecd0bdccb5250edb8a93e79c2186be18704f6a0306aa3fb0aada4fbeaf  pqsee-0.2.1-sample.zip
```
<!-- checksums:end -->

# PQSee 0.2.0

PQSee measures post-quantum cryptography (PQC) in TLS and SSH traffic. This release adds a live view of a network interface and a full PQC catalog.

## Live view of PQC at each network layer

`pqsee`, the main program in Rust, captures from a network interface and shows PQC live, with no Zeek installed.

```sh
sudo pqsee analyze -i en0 --live --extended --duration 20 live-results
```

- The seven network layers stand in the middle, the clients on the left, and the servers on the right.
- Each line gives the PQC share of one protocol field, such as the TLS key exchange or the SSH host key.
- Each algorithm carries the tag `[pqc]` or `[classical]`.
- A hexdump shows the first bytes of the latest handshake fields. The view shows no address and no host name.
- `--live` also replays a capture file at the pace of its time stamps.

## PQC catalog with sovereign PQC

[`CATALOG.md`](CATALOG.md) lists the 336 identifiers of 40 algorithm families that `pqsee` matches: TLS groups and signature schemes, X.509 object identifiers, SSH names, and DNSSEC algorithm numbers. Each identifier links to the document that assigns it.

- 196 of the identifiers are post-quantum signatures.
- The section on [sovereign PQC](CATALOG.md#sovereign-pqc-signatures) covers national programs outside the NIST standards, among them China, South Korea, Japan, and Russia.
- The dataset [`data/pqc-pcaps`](data/pqc-pcaps/README.md) holds packet captures for 300 PQC identifiers to test a monitor or a parser.

## Start here

The [Getting Started guide](src/getting-started/README.md) shows both programs in two steps.
