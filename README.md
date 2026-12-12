# PQSee Overview: Find out how much of your network traffic uses post-quantum cryptography (PQC)

PQSee measures the amount of post-quantum cryptography (PQC) in TLS and SSH on your network. It reads a raw packet capture, a live network interface, or Zeek logs, and it reports which PQC algorithms appear and how often. Organizations can use it to build a cryptographic inventory, set a baseline before a migration, and see how and where quantum-safe algorithms are deployed today. PQSee comes from NSF-funded research at the National Center for Supercomputing Applications (NCSA) at the University of Illinois, and on the FABRIC testbed.

![Recording of pqsee analyze -i en0 --live --duration 15 on macOS: the live statistics update every second, and the report follows](src/getting-started/demo/live-en0.gif)

*`pqsee` measures PQC on a live interface with statistics that update every second: 15 seconds on `en0` of a Mac. The [Getting Started guide](src/getting-started/README.md) explains the command and the numbers.*

The [Getting Started guide](src/getting-started/README.md) gives each `pqsee` command with the output that it prints, for a packet capture, a live interface, and Zeek logs. `pqsee` is one Rust program that parses packets itself, so it needs no Zeek. Its source is in [`src/pqsee-rs`](src/pqsee-rs/README.md), and the guide starts with the build commands.

## Contents

- **Use it:** [Get started](#get-started) · [Rust source](src/pqsee-rs/README.md) · [PQC capture dataset](data/pqc-pcaps/README.md) · [Zeek 8 and Zeek 9 sample logs](data/zeek-logs/README.md)
- **Understand it:** [PQC terms](#pqc-terms) · [What PQSee looks for](#what-pqsee-looks-for) · [Data pipeline](#project-background-and-data-pipeline) · [Known limitations](#known-limitations) · [Sample data](#sample-data)
- **Reference:** [PQC signatures supported](#pqc-signatures-supported), by protocol: [TLS](#tls) · [X.509 certificates](#x509-certificates) · [SSH](#ssh) · [DNSSEC](#dnssec) · [Sovereign PQC signatures](#sovereign-pqc-signatures)
- **More:** [Publications](#publications) · [BibTeX and citations](#bibtex-and-citations) · [Acknowledgements](#acknowledgements)

## Get started

The [Getting Started guide](src/getting-started/README.md) starts with the build of `pqsee` from [`src/pqsee-rs`](src/pqsee-rs/README.md). It then has nine steps:

1. Count the PQC in a packet capture of real handshakes, with one command and no Zeek
2. Capture a live PQC handshake on a network interface, with statistics that update during the capture
3. Report the algorithms and fields that Zeek does not log
4. Measure PQC in DNSSEC with simulated zones
5. Write Zeek-style logs from a capture
6. Read logs from Zeek 8 and Zeek 9
7. Read the output files
8. Run `pqsee` on your own captures and logs
9. Compare a site measurement with published baselines

The first step is one command on [`real-handshakes.pcap`](data/pqc-pcaps/real/README.md), a capture of real handshakes from OpenSSL, OpenSSH, Chrome, Firefox, and other software.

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
Counts include only records that name an algorithm; certificates count once per day.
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

## PQC Terms
These are the algorithm names you will see in the logs and in PQSee's output:

- **ML-KEM**, for key exchange. NIST standard FIPS 203. Appears in hybrids such as `X25519MLKEM768` (TLS) and `mlkem768x25519-sha256` (SSH). Early deployments used a pre-standard version, `X25519Kyber768Draft00`.
- **sntrup761**, for key exchange. Not a NIST standard. OpenSSH used it by default before switching to ML-KEM. Appears as `sntrup761x25519-sha512`.
- **ML-DSA (formerly Dilithium)**, for signatures. NIST standard FIPS 204.
- **SLH-DSA (formerly SPHINCS+)**, for signatures. NIST standard FIPS 205. 
- **Falcon**, for signatures. NIST's name for it is FN-DSA.

## What PQSee Looks For
`pqsee` matches the fields below against its catalog of PQC identifiers. The fields have Zeek's names: `pqsee` reads them from Zeek logs, and it writes the same fields when it parses a capture or a live interface.

- **TLS key exchange:** the `curve` field in `ssl.log`. Examples: `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519Kyber768Draft00`
- **TLS certificate:** the `certificate.key_alg` and `certificate.sig_alg` fields in `x509.log`. Examples: `2.16.840.1.101.3.4.3.17` (ML-DSA-44), `ML-DSA-65`, `falcon512`
- **SSH key exchange:** the `kex_alg` field in `ssh.log`. Examples: `mlkem768x25519-sha256`, `sntrup761x25519-sha512`
- **SSH server host key:** the `host_key_alg` field in `ssh.log`. Examples: `ssh-mldsa44`, `mldsa-44-ecdsa-p256-sha256` (hybrid), `ssh-falcon512`, `ssh-sphincs-sha256-128f-robust`

The catalog has 336 identifiers. [PQC signatures supported](#pqc-signatures-supported) lists every signature identifier in it, including the algorithms of national programs outside NIST.

## Project Background and Data Pipeline


![PQSee Pipeline](pipeline_v2.png)

## Known Limitations
- **DNSSEC needs packets.** `pqsee` counts the algorithms of DNSKEY, DS, and RRSIG records with `--extended` on a packet capture or a live interface (see [DNSSEC](#dnssec)). It does not read Zeek's `dns.log`. The [IANA DNSSEC algorithm registry](https://www.iana.org/assignments/dns-sec-alg-numbers/) lists the algorithm numbers.
- **TLS 1.3 hides certificates.** TLS 1.3 encrypts the server's certificate, so a passive monitor such as `pqsee` or Zeek cannot log it. Certificate counts mostly reflect TLS 1.2 and earlier traffic.
- **Zeek 8 logs fewer certificate fields than Zeek 9.** Zeek 8.0.6 logs the key type and key length for the RSA certificate only, and Zeek 9.0.2 also logs them for the ML-DSA and SLH-DSA certificates. `pqsee` counts certificates from `certificate.key_alg` and `certificate.sig_alg`, which both versions log, so its counts are the same for both (see [`data/zeek-logs`](data/zeek-logs/README.md)).
- **Some names are experimental.** `ssh-falcon*`, `ssh-sphincs-*-robust`, and the Falcon certificate OIDs `1.3.9999.3.1` and `1.3.9999.3.4` come from experimental implementations that no standard defines, so a match usually indicates a test system. `pqsee` matches the `1.3.9999` OIDs with `--extended` only.

## Sample data

**PQC capture dataset.** [`data/pqc-pcaps`](data/pqc-pcaps/README.md) has 391 packet captures with post-quantum cryptography in TLS, QUIC, X.509 certificates, SSH and DNSSEC, for testing a monitor or a parser: one capture for each of 300 post-quantum identifiers (NIST and IETF standards, experimental code points, and the algorithms of national programs), in varied combinations and tunnel types, plus one capture of real handshakes from OpenSSL, OpenSSH, Chrome, Firefox and other software. Every flow uses loopback addresses. `index.csv` and `expected.csv` say what each capture holds.

**Zeek 8 and Zeek 9 logs.** [`data/zeek-logs`](data/zeek-logs/README.md) has the `ssl.log`, `ssh.log` and `x509.log` files that Zeek 8.0.6 and Zeek 9.0.2 write for two of the synthetic captures, with a comparison of what each version logs. PQSee reads these folders directly, so you can try it without installing Zeek.

**Sample logs.** [`data/sample`](data/sample) has three hand-written Zeek logs (`ssl.log`, `ssh.log`, and `x509.log`) with 11 records. Step 7 of the [Getting Started guide](src/getting-started/README.md) uses them to explain each output file.

<!-- pqc-signatures:start -->
<!-- Generated from the PQSee identifier catalog. Do not edit by hand. -->
## PQC signatures supported

PQSee recognizes 196 post-quantum signature identifiers (single values, code ranges and OID arcs). They are listed below by protocol. The list comes from the PQSee identifier catalog; each identifier links to the document that assigns it.

The tables have a column for the parser:

- **Rust parser**: what the PQSee Rust parser (`pqsee`) reads from a raw packet capture, without Zeek. It writes Zeek-style logs with extra `pqsee.*` fields. The Rust parser is not in this repository yet.

The other columns:

- **Type**: *pure* is a post-quantum signature on its own. *Composite* and *hybrid* combine it with RSA, ECDSA or EdDSA. *Stateful hash-based* is XMSS or LMS.
- **Status**: *standard*, *draft* (IETF draft or provisional registration), *vendor*, *experimental* (Open Quantum Safe and other test code points) or *obsolete* (superseded names that old software still sends).

### TLS

TLS signature schemes come from the [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme) and from the Open Quantum Safe provider. Zeek's `ssl.log` has no signature scheme field. The optional `policy/protocols/ssl/ssl-log-ext` script adds the schemes that a client offers, as numbers. Every other use of a scheme must be parsed from the capture. The default analysis does not count TLS signature schemes.

| What the handshake shows | Rust parser |
| --- | --- |
| Schemes that a client offers (`signature_algorithms`) | yes |
| Schemes that a client accepts in certificates (`signature_algorithms_cert`) | yes: `pqsee.client_signature_algorithms_cert` |
| Scheme that signs a TLS 1.2 ServerKeyExchange | yes: `pqsee.server_signature`, and its size `pqsee.server_signature_bytes` |
| Schemes that a TLS 1.2 server accepts from the client (CertificateRequest) | yes: `pqsee.certificate_request_signature_algorithms` |
| Scheme of a TLS 1.2 client CertificateVerify | yes: `pqsee.client_signature`, and its size `pqsee.client_signature_bytes` |
| Schemes that a client accepts in a delegated credential | yes: `pqsee.client_delegated_credential_algorithms` |
| Signature algorithm of a stapled OCSP response (TLS 1.2) | yes: `pqsee.ocsp_sig_alg_oid` |
| TLS after STARTTLS (SMTP, IMAP, POP3, FTP, XMPP, LDAP, PostgreSQL, MySQL) on any port | yes: `pqsee.starttls` names the protocol |
| Connections captured without their SYN | yes |
| Scheme of a TLS 1.3 CertificateVerify | encrypted |

| Code point | Signature scheme | Family | Type | Origin | Status | Rust parser |
| --- | --- | --- | --- | --- | --- | --- |
| [`0x0904`](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) | mldsa44 | ML-DSA | pure | NIST | draft | yes |
| [`0x0905`](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) | mldsa65 | ML-DSA | pure | NIST | draft | yes |
| [`0x0906`](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) | mldsa87 | ML-DSA | pure | NIST | draft | yes |
| [`0x0911`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_128s | SLH-DSA | pure | NIST | draft | yes |
| [`0x0912`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_128f | SLH-DSA | pure | NIST | draft | yes |
| [`0x0913`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_192s | SLH-DSA | pure | NIST | draft | yes |
| [`0x0914`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_192f | SLH-DSA | pure | NIST | draft | yes |
| [`0x0915`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_256s | SLH-DSA | pure | NIST | draft | yes |
| [`0x0916`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_256f | SLH-DSA | pure | NIST | draft | yes |
| [`0x0917`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_128s | SLH-DSA | pure | NIST | draft | yes |
| [`0x0918`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_128f | SLH-DSA | pure | NIST | draft | yes |
| [`0x0919`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_192s | SLH-DSA | pure | NIST | draft | yes |
| [`0x091A`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_192f | SLH-DSA | pure | NIST | draft | yes |
| [`0x091B`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_256s | SLH-DSA | pure | NIST | draft | yes |
| [`0x091C`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_256f | SLH-DSA | pure | NIST | draft | yes |
| [`0xFF06-0xFF09`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | ML-DSA hybrids (OQS) | ML-DSA | hybrid | OQS | experimental | yes |
| [`0xFED7-0xFEE0`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | Falcon and hybrids (OQS) | FN-DSA | pure | OQS | experimental | yes |
| [`0xFF7B-0xFF82`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MAYO and hybrids (OQS) | MAYO | pure | OQS | experimental | yes |
| [`0xFF83-0xFF94`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SNOVA and hybrids (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`0xFE00-0xFE03`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | UOV (OQS) | UOV | pure | OQS | experimental | yes |
| [`0xFE04-0xFE09`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | FAEST (OQS) | FAEST | pure | OQS | experimental | yes |
| [`0xFE0A`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SDitH (OQS) | SDitH | pure | OQS | experimental | yes |
| [`0xFE10-0xFE14`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SDitH (OQS) | SDitH | pure | OQS | experimental | yes |
| [`0xFE15-0xFE1A`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SQIsign (OQS) | SQIsign | pure | OQS | experimental | yes |
| [`0xFE1B-0xFE20`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | QR-UOV (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`0xFF53`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | CROSS (OQS) | CROSS | pure | OQS | experimental | yes |
| [`0xFF99`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM (OQS) | MQOM | pure | OQS | experimental | yes |
| [`0xFF9A`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM (OQS) | MQOM | pure | OQS | experimental | yes |
| [`0xFFA5`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM (OQS) | MQOM | pure | OQS | experimental | yes |
| [`0xFFA6`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM (OQS) | MQOM | pure | OQS | experimental | yes |
| [`0xFFB1`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM (OQS) | MQOM | pure | OQS | experimental | yes |
| [`0xFFB2`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM (OQS) | MQOM | pure | OQS | experimental | yes |
| [`0xFF32-0xFF7A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | MAYO/SNOVA/UOV/CROSS/MQOM (OQS 0.12) | NIST on-ramp | pure | OQS | experimental | yes |
| [`0xFE4D`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | haetae2 (KpqC oqs-provider fork) | HAETAE | pure | Korea | experimental | yes |
| [`0xFE50`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | haetae3 (KpqC oqs-provider fork) | HAETAE | pure | Korea | experimental | yes |
| [`0xFE53`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | haetae5 (KpqC oqs-provider fork) | HAETAE | pure | Korea | experimental | yes |
| [`0xFE4F`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_haetae2 (KpqC oqs-provider fork) | HAETAE | hybrid | Korea | experimental | yes |
| [`0xFE52`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_haetae3 (KpqC oqs-provider fork) | HAETAE | hybrid | Korea | experimental | yes |
| [`0xFE55`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_haetae5 (KpqC oqs-provider fork) | HAETAE | hybrid | Korea | experimental | yes |
| [`0xFE31`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer128s (KpqC oqs-provider fork) | AIMer | pure | Korea | experimental | yes |
| [`0xFE56`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer128f (KpqC oqs-provider fork) | AIMer | pure | Korea | experimental | yes |
| [`0xFE34`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer192s (KpqC oqs-provider fork) | AIMer | pure | Korea | experimental | yes |
| [`0xFE58`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer192f (KpqC oqs-provider fork) | AIMer | pure | Korea | experimental | yes |
| [`0xFE37`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer256s (KpqC oqs-provider fork) | AIMer | pure | Korea | experimental | yes |
| [`0xFE5A`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer256f (KpqC oqs-provider fork) | AIMer | pure | Korea | experimental | yes |
| [`0xFE33`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_aimer128s (KpqC oqs-provider fork) | AIMer | hybrid | Korea | experimental | yes |
| [`0xFE57`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_aimer128f (KpqC oqs-provider fork) | AIMer | hybrid | Korea | experimental | yes |
| [`0xFE36`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_aimer192s (KpqC oqs-provider fork) | AIMer | hybrid | Korea | experimental | yes |
| [`0xFE59`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_aimer192f (KpqC oqs-provider fork) | AIMer | hybrid | Korea | experimental | yes |
| [`0xFE39`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_aimer256s (KpqC oqs-provider fork) | AIMer | hybrid | Korea | experimental | yes |
| [`0xFE5B`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_aimer256f (KpqC oqs-provider fork) | AIMer | hybrid | Korea | experimental | yes |

### X.509 certificates

Certificates are identified by the OIDs of their public key (`certificate.key_alg` in Zeek's `x509.log`) and of the issuer's signature (`certificate.sig_alg`). A trailing `.*` matches every OID below the arc. Certificates are visible in TLS 1.2 and earlier handshakes only, because TLS 1.3 encrypts them.

Zeek prints OpenSSL's name for an algorithm. When OpenSSL does not know the OID, Zeek logs the dotted OID as the key algorithm and an empty signature algorithm (checked with Zeek 8.0.6 and 9.0.2). A certificate that is signed with such an algorithm therefore cannot be recognized in `x509.log`. This is the case for 61 of the 92 identifiers below. The Rust parser always records both OIDs, as `pqsee.key_alg_oid` and `pqsee.sig_alg_oid`, with the key and signature sizes (`pqsee.key_bytes`, `pqsee.sig_bytes`).

A certificate can also carry a second, post-quantum key and signature in extensions while its own algorithms are classical. Zeek does not log these. The Rust parser records the alternative key and signature of X.509 (2019) (`pqsee.alt_key_alg_oid`, `pqsee.alt_sig_alg_oid`), the algorithms of a chameleon delta certificate (`pqsee.delta_key_alg_oid`, `pqsee.delta_sig_alg_oid`), and whether the certificate names a related certificate (`pqsee.related_certificate`, RFC 9763).

This count is for a Zeek built with OpenSSL 4.1. ML-DSA and SLH-DSA names need OpenSSL 3.5 or newer.

| OID | Algorithm | Family | Type | Origin | Status | Rust parser |
| --- | --- | --- | --- | --- | --- | --- |
| [`2.16.840.1.101.3.4.3.17`](https://www.rfc-editor.org/rfc/rfc9881) | ML-DSA-44 | ML-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.18`](https://www.rfc-editor.org/rfc/rfc9881) | ML-DSA-65 | ML-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.19`](https://www.rfc-editor.org/rfc/rfc9881) | ML-DSA-87 | ML-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.20`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-128s | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.21`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-128f | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.22`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-192s | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.23`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-192f | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.24`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-256s | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.25`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-256f | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.26`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-128s | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.27`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-128f | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.28`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-192s | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.29`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-192f | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.30`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-256s | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.31`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-256f | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.32`](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) | HASH-ML-DSA-44-WITH-SHA512 | ML-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.33`](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) | HASH-ML-DSA-65-WITH-SHA512 | ML-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.34`](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) | HASH-ML-DSA-87-WITH-SHA512 | ML-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.35`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-128s-WITH-SHA256 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.36`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-128f-WITH-SHA256 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.37`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-192s-WITH-SHA512 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.38`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-192f-WITH-SHA512 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.39`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-256s-WITH-SHA512 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.40`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-256f-WITH-SHA512 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.41`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-128s-WITH-SHAKE128 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.42`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-128f-WITH-SHAKE128 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.43`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-192s-WITH-SHAKE256 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.44`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-192f-WITH-SHAKE256 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.45`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-256s-WITH-SHAKE256 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.46`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-256f-WITH-SHAKE256 | SLH-DSA | pure | NIST | standard | yes |
| [`1.3.6.1.5.5.7.6.37`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA44-RSA2048-PSS-SHA256 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.38`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA44-RSA2048-PKCS15-SHA256 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.39`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA44-Ed25519-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.40`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA44-ECDSA-P256-SHA256 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.41`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-RSA3072-PSS-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.42`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-RSA3072-PKCS15-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.43`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-RSA4096-PSS-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.44`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-RSA4096-PKCS15-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.45`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-ECDSA-P256-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.46`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-ECDSA-P384-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.47`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-ECDSA-brainpoolP256r1-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.48`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-Ed25519-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.49`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-ECDSA-P384-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.50`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-ECDSA-brainpoolP384r1-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.51`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-Ed448-SHAKE256 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.52`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-RSA3072-PSS-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.53`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-RSA4096-PSS-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.54`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-ECDSA-P521-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`2.16.840.1.114027.80.8.1.*`](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/) | Composite ML-DSA prototype | ML-DSA | composite | IETF | obsolete | yes |
| [`2.16.840.1.114027.80.9.1.*`](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/) | Composite ML-DSA prototype | ML-DSA | composite | IETF | obsolete | yes |
| [`1.3.6.1.5.5.7.6.34`](https://www.rfc-editor.org/rfc/rfc9802) | XMSS | XMSS | stateful hash-based | NIST | standard | yes |
| [`1.3.6.1.5.5.7.6.35`](https://www.rfc-editor.org/rfc/rfc9802) | XMSS^MT | XMSS | stateful hash-based | NIST | standard | yes |
| [`1.2.840.113549.1.9.16.3.17`](https://www.rfc-editor.org/rfc/rfc9708) | id-alg-hss-lms-hashsig | LMS | stateful hash-based | NIST | standard | yes |
| [`1.2.840.113549.1.9.16.3.17.1`](https://github.com/guanzhi/GmSSL/blob/master/src/x509_alg.c) | LMS (GmSSL) | LMS | stateful hash-based | China | experimental | yes |
| [`1.3.9999.3.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | Falcon and hybrids (OQS) | FN-DSA | pure | OQS | experimental | yes |
| [`1.3.9999.7.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | ML-DSA hybrids (OQS) | ML-DSA | hybrid | OQS | experimental | yes |
| [`1.3.9999.8.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MAYO and hybrids (OQS) | MAYO | pure | OQS | experimental | yes |
| [`1.3.9999.10.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SNOVA and hybrids (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.11.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM and hybrids (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.9.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | UOV hybrids (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | FAEST hybrids (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SDitH hybrids (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.14.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SQIsign hybrids (OQS) | SQIsign | hybrid | OQS | experimental | yes |
| [`1.3.9999.15.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | QR-UOV hybrids (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.6.*`](https://github.com/open-quantum-safe/oqs-provider/blob/0.5.3/oqs-template/generate.yml) | SPHINCS+ (OQS legacy) | SPHINCS+ | pure | OQS | obsolete | yes |
| [`1.3.9999.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | Other OQS experimental | OQS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | UOV (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | FAEST (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SDitH (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.19.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SQIsign (OQS) | SQIsign | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | QR-UOV (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | CROSS (OQS) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.2.267.*`](https://github.com/open-quantum-safe/oqs-provider/blob/0.5.3/oqs-template/generate.yml) | Dilithium/Kyber round 3 (legacy) | Dilithium | pure | OQS | obsolete | yes |
| [`1.3.6.1.4.1.22554.2.18.*`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | HAETAE (Bouncy Castle) | HAETAE | pure | Korea | experimental | yes |
| [`1.3.6.1.4.1.22554.2.20.*`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | AIMer (Bouncy Castle) | AIMer | pure | Korea | experimental | yes |
| [`1.3.9999.100.1`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | haetae2 (oqs-provider-with-kpqc) | HAETAE | pure | Korea | experimental | yes |
| [`1.3.9999.100.2`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | haetae3 (oqs-provider-with-kpqc) | HAETAE | pure | Korea | experimental | yes |
| [`1.3.9999.100.3`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | haetae5 (oqs-provider-with-kpqc) | HAETAE | pure | Korea | experimental | yes |
| [`1.3.9999.100.4`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer128f (oqs-provider-with-kpqc) | AIMer | pure | Korea | experimental | yes |
| [`1.3.9999.100.5`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer128s (oqs-provider-with-kpqc) | AIMer | pure | Korea | experimental | yes |
| [`1.3.9999.100.6`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer192f (oqs-provider-with-kpqc) | AIMer | pure | Korea | experimental | yes |
| [`1.3.9999.100.7`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer192s (oqs-provider-with-kpqc) | AIMer | pure | Korea | experimental | yes |
| [`1.3.9999.100.8`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer256f (oqs-provider-with-kpqc) | AIMer | pure | Korea | experimental | yes |
| [`1.3.9999.100.9`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer256s (oqs-provider-with-kpqc) | AIMer | pure | Korea | experimental | yes |
| [`1.2.156.10197.1.304.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | ML-DSA-44 (tlcp-pqc fork) | ML-DSA | pure | China | experimental | yes |
| [`1.2.156.10197.1.306.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | Aigis-sig1 (tlcp-pqc fork) | Aigis-sig | pure | China | experimental | yes |
| [`1.2.156.10197.1.505.*`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | ML-DSA with SM3 (tlcp-pqc fork) | ML-DSA | pure | China | experimental | yes |
| [`1.2.156.10197.1.506.*`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | ML-DSA + SM2 with SM3 (tlcp-pqc fork) | ML-DSA | composite | China | experimental | yes |
| [`1.2.156.10197.1.508.*`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | ML-DSA + SM2 key (tlcp-pqc fork) | ML-DSA | composite | China | experimental | yes |
| [`1.2.156.10197.1.509.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | Aigis-sig1 with SM3 (tlcp-pqc fork) | Aigis-sig | pure | China | experimental | yes |
| [`1.2.156.10197.1.510.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | Aigis-sig1 + SM2 with SM3 (tlcp-pqc fork) | Aigis-sig | composite | China | experimental | yes |
| [`1.2.156.10197.1.512.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | Aigis-sig1 + SM2 key (tlcp-pqc fork) | Aigis-sig | composite | China | experimental | yes |

### SSH

SSH signatures are the server host key algorithms. Zeek logs the negotiated algorithm by name, whatever the name is, so every identifier below can appear in `ssh.log`. The algorithms that each side offers and the host key that the server actually sends must be parsed from the capture. `*` matches any text.

| What the key exchange shows | Rust parser |
| --- | --- |
| Negotiated host key algorithm | yes: `host_key_alg` |
| Host key algorithms that the client and the server offer | yes: `pqsee.client_host_key_algorithms`, `pqsee.server_host_key_algorithms` |
| Type of the host key that the server sends, and the algorithm of its signature | yes: `pqsee.host_key_type`, `pqsee.host_key_signature`, and their sizes `pqsee.host_key_bytes`, `pqsee.host_key_signature_bytes` |

| Host key algorithm | Family | Type | Origin | Status | Rust parser |
| --- | --- | --- | --- | --- | --- |
| [`ssh-mldsa-44`](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`ssh-ml-dsa-44`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | obsolete | yes |
| [`ssh-mldsa44`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | obsolete | yes |
| [`mldsa-44`](https://datatracker.ietf.org/doc/draft-rpe-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`x509v3-mldsa-44`](https://datatracker.ietf.org/doc/draft-rpe-ssh-x509-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`ssh-mldsa-65`](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`ssh-ml-dsa-65`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | obsolete | yes |
| [`ssh-mldsa65`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | obsolete | yes |
| [`mldsa-65`](https://datatracker.ietf.org/doc/draft-rpe-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`x509v3-mldsa-65`](https://datatracker.ietf.org/doc/draft-rpe-ssh-x509-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`ssh-mldsa-87`](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`ssh-ml-dsa-87`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | obsolete | yes |
| [`ssh-mldsa87`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | obsolete | yes |
| [`mldsa-87`](https://datatracker.ietf.org/doc/draft-rpe-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`x509v3-mldsa-87`](https://datatracker.ietf.org/doc/draft-rpe-ssh-x509-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`ssh-mldsa44-ed25519`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-mldsa87-p384`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-mldsa44-ed25519-cert`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-mldsa87-p384-cert`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-mldsa44-ed25519@openssh.com`](https://github.com/openssh/openssh-portable/blob/V_10_4_P1/ssh-mldsa-eddsa.c) | ML-DSA | composite | OpenSSH | obsolete | yes |
| [`ssh-mldsa44-ed25519-cert-v01@openssh.com`](https://github.com/openssh/openssh-portable/blob/V_10_4_P1/ssh-mldsa-eddsa.c) | ML-DSA | composite | OpenSSH | obsolete | yes |
| [`ssh-mldsa65-ed25519@openssh.com`](https://datatracker.ietf.org/doc/draft-miller-sshm-mldsa65-ed25519-composite-sigs/) | ML-DSA | composite | OpenSSH | draft | yes |
| [`ssh-mldsa44-es256`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-mldsa65-es256`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-mldsa65-ed25519`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-mldsa87-es384`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-mldsa87-ed448`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-ed25519-ml-dsa-65`](https://datatracker.ietf.org/doc/draft-josefsson-ssh-ed25519mldsa65/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-xmss@openssh.com`](https://github.com/openssh/openssh-portable/blob/V_10_0_P2/ssh-xmss.c) | XMSS | stateful hash-based | OpenSSH | obsolete | yes |
| [`ssh-xmss-cert-v01@openssh.com`](https://github.com/openssh/openssh-portable/blob/V_10_0_P2/ssh-xmss.c) | XMSS | stateful hash-based | OpenSSH | obsolete | yes |
| [`ssh-falcon512`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | FN-DSA | pure | OQS | experimental | yes |
| [`ssh-falcon1024`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | FN-DSA | pure | OQS | experimental | yes |
| [`ssh-mayo2`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | MAYO | pure | OQS | experimental | yes |
| [`ssh-mayo3`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | MAYO | pure | OQS | experimental | yes |
| [`ssh-mayo5`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | MAYO | pure | OQS | experimental | yes |
| [`ssh-slhdsapuresha2128f`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | SLH-DSA | pure | OQS | experimental | yes |
| [`ssh-slhdsapuresha2256f`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | SLH-DSA | pure | OQS | experimental | yes |
| [`ssh-rsa3072-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes |
| [`ssh-ecdsa-nistp256-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes |
| [`ssh-ecdsa-nistp384-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes |
| [`ssh-ecdsa-nistp521-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes |
| [`ssh-p256-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes |
| [`ssh-sphincssha2128fsimple`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | obsolete | yes |
| [`ssh-sphincssha2256fsimple`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | obsolete | yes |
| [`ssh-sphincssha256128frobust`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | obsolete | yes |
| [`ssh-sphincsshake256128frobust`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | obsolete | yes |
| [`ssh-sphincsharaka128frobust`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | obsolete | yes |
| [`ssh-dilithium2`](https://github.com/open-quantum-safe/openssh/blob/OQS-v8/ssh-oqs.c) | Dilithium | pure | OQS | obsolete | yes |
| [`ssh-dilithium3`](https://github.com/open-quantum-safe/openssh/blob/OQS-v8/ssh-oqs.c) | Dilithium | pure | OQS | obsolete | yes |
| [`ssh-dilithium5`](https://github.com/open-quantum-safe/openssh/blob/OQS-v8/ssh-oqs.c) | Dilithium | pure | OQS | obsolete | yes |
| [`ssh-picnic*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v7.9/ssh-oqs.c) | Picnic | pure | OQS | obsolete | yes |

### DNSSEC

DNSSEC signatures are identified by the algorithm number of DNSKEY, DS and RRSIG records, from the [IANA DNSSEC algorithm registry](https://www.iana.org/assignments/dns-sec-alg-numbers/). Zeek writes the number of DNSKEY and DS records into the `answers` field of `dns.log`, as text such as `DNSKEY 13` and `DS 13 2`. It does not log the algorithm of an RRSIG record, which is the signature itself. `pqsee capture --extended` reads DNS answers on UDP and TCP port 53 and writes a `dnssec` log: one record per DNSKEY, CDNSKEY, DS, CDS and RRSIG algorithm in an answer, with the zone, the key and signature sizes, and the domain name or OID of a private algorithm (numbers 253 and 254), which is where test deployments of unregistered algorithms appear. A test deployment can also reuse the number of a classical algorithm: the [deSEC proof of concept](https://github.com/desec-io/pqc-dnssec) signs with Falcon-512 under number 17, which the registry assigns to SM2SM3. `pqsee analyze --extended` reports such records as unlisted and names the algorithms whose key and signature sizes match. The [`dnssec/`](data/pqc-pcaps/dnssec) folder of the capture dataset simulates the resolution of zones signed with each of these.

| Algorithm number | Mnemonic | Family | Type | Origin | Status | Rust parser |
| --- | --- | --- | --- | --- | --- | --- |
| [`18`](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml) | MLDSA44 | ML-DSA | pure | NIST | draft | yes: DNSKEY, DS and RRSIG |
| [`19`](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml) | MTLMLDSA44 | ML-DSA | pure | NIST | draft | yes: DNSKEY, DS and RRSIG |

### Sovereign PQC signatures

Several countries select or approve post-quantum algorithms outside the NIST standards. None of these algorithms has an IANA-assigned TLS code point. Where identifiers exist, they are OIDs of one library, private-use code points of research forks, or values of an IETF draft; the rest have no identifier at all. Zeek cannot name such traffic: an unknown signature OID is logged as an empty `certificate.sig_alg`, and an unknown TLS code point appears only as a number in a client's offer.

| Country or bloc | Body or program | Algorithms or profiles | Approach | What PQSee searches for |
| --- | --- | --- | --- | --- |
| China | ICCS NGCC program, CACR competition | Aigis-enc, Aigis-sig, LAC, SCloud+, HuFu, plus 84 NGCC public-key candidates | Independent domestic algorithms; NGCC round 1 evaluation runs through June 2027; SM2 hybrids are live in Tongsuo | `curveSM2MLKEM768`, the SCloud+ SSH key exchange names, the Tongsuo and tlcp-pqc OIDs below `1.2.156`; the sizes of Aigis, LAC, PolarLAC, SCloud+ and HuFu; SM2, SM3 and SM4 are named as national classical algorithms |
| South Korea | KpqC | SMAUG-T, NTRU+ (KEMs); HAETAE, AIMer (signatures) | Domestic algorithms next to NIST; finalized in 2025-2026; Korean Standard (KS) adoption and sector pilots | the Bouncy Castle OIDs, the code points and OIDs of the KpqC oqs-provider forks, the sizes of all four algorithms, and unlisted OIDs below `1.2.410` |
| Japan | CRYPTREC; academic and telecom R&D, hybrid QKD-PQC | QR-UOV (signature); NEC-IBM QKD-PQC TLS proxy | Aligned with NIST; QR-UOV is in NIST's additional signatures round 3; enterprise proxies are live | the QR-UOV code points and OIDs of oqs-provider and Bouncy Castle, the QR-UOV sizes, and unlisted OIDs below `1.2.392`. The QKD-PQC proxy has no published identifier |
| Russia | Rosstandart TC 26 (GOST R 34) | Hypericum, Shipovnik (paired with the Streebog hash) | Full algorithmic independence; a GOST standard track outside NIST | the sizes of Hypericum and Shipovnik, which have no published identifier; unlisted OIDs below `1.2.643`; GOST R 34.10-2012 is named as a national classical algorithm |
| Germany | BSI (TR-02102-1) | FrodoKEM, with mandatory classical-PQC hybrids | Approves conservative primitives outside the NIST selection; strict hybrid mandate | the FrodoKEM and Classic McEliece identifiers and sizes, alone and as hybrids; unlisted OIDs below the German arcs |
| France | ANSSI | FrodoKEM, with mandatory hybrid KEMs and signatures | A conservative backup outside NIST; rules tied to the 2027 product qualification | the FrodoKEM identifiers and sizes, composite and hybrid signatures, and unlisted OIDs below `1.2.250` |
| Netherlands and Czechia | NLNCSA, NÚKIB | FrodoKEM, Classic McEliece, and the NIST suite | Hedging across assumptions with conservative KEMs outside NIST | the FrodoKEM and Classic McEliece identifiers and sizes |
| India | DST (NQM), TEC, RBI Q-SAFE | Indigenous PQC hardware and PKI; composite PQC-QKD | Aligned with NIST for interoperability; domestic stacks first | no algorithm of its own with a published name or identifier was found, so the NIST identifiers apply; unlisted OIDs below India's arcs are flagged |
| United Arab Emirates | UAE Cyber Security Council and National Crypto Center | A controlled sovereign migration pathway | A dual-track framework that separates sovereign critical infrastructure | no algorithm of its own with a published name or identifier was found, so the NIST identifiers apply; unlisted OIDs below the UAE's arcs are flagged |

The Rust parser finds sovereign algorithms in two ways, both from the raw capture and without Zeek:

1. **By identifier**, for the identifiers that exist. They are listed below.
2. **By size**, for everything else. `pqsee capture --extended` records the size of every public key, signature and key share. `pqsee analyze --extended` then writes `extended-unlisted.csv`: every identifier that is in no catalog and is not a known classical algorithm, with a verdict. The verdict says whether it is a private-use code point (TLS SignatureScheme `0xFE00-0xFFFF`, TLS group `0xFE00-0xFEFF`, DNSSEC 253 and 254), whether its OID is below a national arc (`1.2.<n>` or `2.16.<n>` for China 156, Korea 410, Japan 392, Russia 643, Germany 276, France 250, the Netherlands 528, Czechia 203, India 356 and the UAE 784), and whether it is *post-quantum sized* (larger than any elliptic-curve key or signature). It also names the parameter sets of the PQSee size table whose key and signature sizes match.

Identifiers named *fork* come from research forks that use private-use code points. Other software can use the same value for another algorithm, so check the sizes too.

Sovereign signature identifiers that PQSee names:

| Nation | Protocol | Identifier | Algorithm | Type | Status | Rust parser |
| --- | --- | --- | --- | --- | --- | --- |
| Japan | TLS | [`0xFE1B-0xFE20`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | QR-UOV (OQS) | pure | experimental | yes |
| Korea | TLS | [`0xFE4D`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | haetae2 (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE50`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | haetae3 (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE53`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | haetae5 (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE4F`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_haetae2 (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE52`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_haetae3 (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE55`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_haetae5 (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE31`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer128s (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE56`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer128f (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE34`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer192s (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE58`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer192f (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE37`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer256s (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE5A`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer256f (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE33`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_aimer128s (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE57`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_aimer128f (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE36`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_aimer192s (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE59`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_aimer192f (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE39`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_aimer256s (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE5B`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_aimer256f (KpqC oqs-provider fork) | hybrid | experimental | yes |
| China | X.509 | [`1.2.840.113549.1.9.16.3.17.1`](https://github.com/guanzhi/GmSSL/blob/master/src/x509_alg.c) | LMS (GmSSL) | stateful hash-based | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | QR-UOV hybrids (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | QR-UOV (OQS) | pure | experimental | yes |
| Korea | X.509 | [`1.3.6.1.4.1.22554.2.18.*`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | HAETAE (Bouncy Castle) | pure | experimental | yes |
| Korea | X.509 | [`1.3.6.1.4.1.22554.2.20.*`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | AIMer (Bouncy Castle) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.1`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | haetae2 (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.2`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | haetae3 (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.3`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | haetae5 (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.4`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer128f (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.5`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer128s (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.6`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer192f (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.7`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer192s (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.8`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer256f (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.9`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer256s (oqs-provider-with-kpqc) | pure | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.304.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | ML-DSA-44 (tlcp-pqc fork) | pure | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.306.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | Aigis-sig1 (tlcp-pqc fork) | pure | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.505.*`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | ML-DSA with SM3 (tlcp-pqc fork) | pure | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.506.*`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | ML-DSA + SM2 with SM3 (tlcp-pqc fork) | composite | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.508.*`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | ML-DSA + SM2 key (tlcp-pqc fork) | composite | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.509.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | Aigis-sig1 with SM3 (tlcp-pqc fork) | pure | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.510.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | Aigis-sig1 + SM2 with SM3 (tlcp-pqc fork) | composite | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.512.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | Aigis-sig1 + SM2 key (tlcp-pqc fork) | composite | experimental | yes |

Sovereign key exchange (KEM) identifiers that PQSee names. Zeek logs the selected TLS group and the negotiated SSH key exchange, by name or as `unknown-<number>`; the Rust parser also reads what each side offers and the sizes of the key shares.

| Nation | Protocol | Identifier | Algorithm | Type | Status |
| --- | --- | --- | --- | --- | --- |
| China | TLS | [`0x11EE`](https://datatracker.ietf.org/doc/draft-yang-tls-hybrid-sm2-mlkem/) | curveSM2MLKEM768 | hybrid | draft |
| China | TLS | [`0xFEFE`](https://www.ietf.org/archive/id/draft-yang-tls-hybrid-sm2-mlkem-02.txt) | curveSM2MLKEM768 (draft test value) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE00-0xFE0F`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | eFrodoKEM and hybrids (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE23-0xFE2F`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | FrodoKEM and hybrids (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0x0203-0x0205`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | FrodoKEM (OQS &lt;= 0.6) | pure | obsolete |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem-640-aes-sha256`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/README.md) | frodokem-640-aes-sha256 (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem-640-shake-sha256`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/README.md) | frodokem-640-shake-sha256 (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem-976-aes-sha384`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/README.md) | frodokem-976-aes-sha384 (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem-976-shake-sha384`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/README.md) | frodokem-976-shake-sha384 (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem-1344-aes-sha512`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/README.md) | frodokem-1344-aes-sha512 (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem-1344-shake-sha512`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/README.md) | frodokem-1344-shake-sha512 (OQS) | pure | experimental |
| China | X.509 | [`2.16.840.1.101.3.4.22.4`](https://github.com/guanzhi/GmSSL/blob/master/src/x509_alg.c) | Kyber KEM (GmSSL) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | X.509 | [`1.3.6.1.4.1.22554.5.12.*`](https://datatracker.ietf.org/doc/draft-song-lamps-pq-composite-frodokem/) | Composite FrodoKEM prototype | hybrid | draft |
| Korea | X.509 | [`1.3.6.1.4.1.22554.5.10.*`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | NTRU+ (Bouncy Castle) | pure | experimental |
| Korea | X.509 | [`1.3.6.1.4.1.22554.5.11.*`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | SMAUG-T (Bouncy Castle) | pure | experimental |
| Korea | TLS | [`0xFE46-0xFE47`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | smaug_t1 hybrids (KpqC oqs-provider fork) | hybrid | experimental |
| Korea | TLS | [`0xFE48`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | smaug_t3 (KpqC oqs-provider fork) | pure | experimental |
| Korea | TLS | [`0xFE49-0xFE4A`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | smaug_t3 hybrids (KpqC oqs-provider fork) | hybrid | experimental |
| Korea | TLS | [`0xFE4B`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | smaug_t5 (KpqC oqs-provider fork) | pure | experimental |
| Korea | TLS | [`0xFE4C`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_smaug_t5 (KpqC oqs-provider fork) | hybrid | experimental |
| China | SSH | [`scloudp192aesnistp384-sha384`](https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.txt) | scloudp192aesnistp384-sha384 | hybrid | draft |
| China | SSH | [`scloudp192shakenistp384-sha384`](https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.txt) | scloudp192shakenistp384-sha384 | hybrid | draft |
| China | SSH | [`scloudp256aesnistp521-sha512`](https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.txt) | scloudp256aesnistp521-sha512 | hybrid | draft |
| China | SSH | [`scloudp256shakenistp521-sha512`](https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.txt) | scloudp256shakenistp521-sha512 | hybrid | draft |
| China | X.509 | [`1.2.156.10197.1.1001`](https://github.com/Tongsuo-Project/Tongsuo/blob/OSPP2025/crypto/objects/objects.txt) | SM2DH-MLKEM768-HYBRID (Tongsuo) | hybrid | experimental |
| China | X.509 | [`1.2.156.10197.1.303.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | ML-KEM-512 (tlcp-pqc fork) | pure | experimental |
| China | X.509 | [`1.2.156.10197.1.305.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | Aigis-enc1 (tlcp-pqc fork) | pure | experimental |
| China | X.509 | [`1.2.156.10197.1.507.*`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | ML-KEM + SM2 (tlcp-pqc fork) | hybrid | experimental |
| China | X.509 | [`1.2.156.10197.1.511.1`](https://github.com/NorthAdb/tlcp-pqc/tree/633bdb6970459eb304c97e2b12c1a1da13388f37) | Aigis-enc1 + SM2 (tlcp-pqc fork) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.7.*`](https://www.ietf.org/archive/id/draft-ietf-lamps-frodokem-certificates-00.txt) | FrodoKEM (ISO arc) | pure | draft |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem976x25519-sha512`](https://www.ietf.org/archive/id/draft-josefsson-ssh-frodokem-00.txt) | frodokem976x25519-sha512 | hybrid | draft |
| Europe (BSI, NLNCSA, NÚKIB) | SSH | [`mceliece6688128x25519-sha512`](https://www.ietf.org/archive/id/draft-josefsson-ssh-mceliece-02.txt) | mceliece6688128x25519-sha512 | hybrid | draft |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.3.6.1.4.1.22554.5.1.*`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | Classic McEliece (Bouncy Castle) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | X.509 | [`1.3.6.1.4.1.22554.5.2.*`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | FrodoKEM (Bouncy Castle) | pure | experimental |

Sovereign algorithms that PQSee recognizes by size. *Identifier* says whether the catalog has an identifier for the algorithm; where it says *none*, the size match is the only way to name it. KEM rows match the key shares of TLS and SSH key exchanges, alone or next to an X25519, X448, P-256, P-384 or P-521 share. *Largest* marks a signature size that is the maximum of a reference implementation; shorter signatures down to 80% of it also match.

| Nation | Algorithm | Parameter set | Type | Public key (bytes) | Signature or ciphertext (bytes) | Identifier | Rust parser |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Korea | HAETAE | [HAETAE-2](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 992 | 1474 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | HAETAE | [HAETAE-3](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 1472 | 2349 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | HAETAE | [HAETAE-5](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 2080 | 2948 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | AIMer | [AIMer-128f](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 32 | 5888 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | AIMer | [AIMer-128s](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 32 | 4160 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | AIMer | [AIMer-192f](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 48 | 13056 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | AIMer | [AIMer-192s](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 48 | 9120 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | AIMer | [AIMer-256f](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 64 | 25120 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | AIMer | [AIMer-256s](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 64 | 17056 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | SMAUG-T | [SMAUG-T1](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | kem | 672 | 672 | yes | by size, in `extended-unlisted.csv` |
| Korea | SMAUG-T | [SMAUG-T3](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | kem | 1088 | 992 | yes | by size, in `extended-unlisted.csv` |
| Korea | SMAUG-T | [SMAUG-T5](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | kem | 1440 | 1376 | yes | by size, in `extended-unlisted.csv` |
| Korea | NTRU+ | [NTRU+KEM768](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | kem | 1152 | 1152 | yes | by size, in `extended-unlisted.csv` |
| Korea | NTRU+ | [NTRU+KEM864](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | kem | 1296 | 1296 | yes | by size, in `extended-unlisted.csv` |
| Korea | NTRU+ | [NTRU+KEM1152](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | kem | 1728 | 1728 | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-sig | [Aigis-sig-1](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | signature | 1056 | 1852 (largest) | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-sig | [Aigis-sig-2](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | signature | 1312 | 2445 (largest) | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-sig | [Aigis-sig-3](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | signature | 1568 | 3046 (largest) | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-sig+ | [Aigis-sig+-1](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | signature | 928 | 2015 (largest) | none | by size, in `extended-unlisted.csv` |
| China | Aigis-sig+ | [Aigis-sig+-2](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | signature | 1824 | 4533 (largest) | none | by size, in `extended-unlisted.csv` |
| China | Aigis-sig+ | [Aigis-sig+-3](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | signature | 4672 | 9134 (largest) | none | by size, in `extended-unlisted.csv` |
| China | HuFu | [HuFu-1](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-1/submission-pkg/HuFu-submission-noKATs.zip) | signature | 1083424 | 2495 (largest) | none | by size, in `extended-unlisted.csv` |
| China | HuFu | [HuFu-3](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-1/submission-pkg/HuFu-submission-noKATs.zip) | signature | 2228256 | 3580 (largest) | none | by size, in `extended-unlisted.csv` |
| China | HuFu | [HuFu-5](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-1/submission-pkg/HuFu-submission-noKATs.zip) | signature | 3657888 | 4560 (largest) | none | by size, in `extended-unlisted.csv` |
| China | Aigis-enc | [Aigis-enc-1](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 672 | 736 | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-enc | [Aigis-enc-2](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 896 | 992 | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-enc | [Aigis-enc-3](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 992 | 1056 | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-enc | [Aigis-enc-4](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 1440 | 1568 | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-enc+ | [Aigis-enc+-1](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 656 | 896 | none | by size, in `extended-unlisted.csv` |
| China | Aigis-enc+ | [Aigis-enc+-2](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 1312 | 1664 | none | by size, in `extended-unlisted.csv` |
| China | Aigis-enc+ | [Aigis-enc+-3](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 2624 | 3584 | none | by size, in `extended-unlisted.csv` |
| China | LAC | [LAC-128](https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-2/submissions/LAC-Round2.zip) | kem | 544 | 712 | none | by size, in `extended-unlisted.csv` |
| China | LAC | [LAC-192](https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-2/submissions/LAC-Round2.zip) | kem | 1056 | 1188 | none | by size, in `extended-unlisted.csv` |
| China | LAC | [LAC-256](https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-2/submissions/LAC-Round2.zip) | kem | 1056 | 1424 | none | by size, in `extended-unlisted.csv` |
| China | PolarLAC | [PolarLAC-Light](https://github.com/openHiTLS/PQCP/blob/168d5a940350b77bdd906591c1f276a842c1a406/src/polarlac/src/polarlac.c) | kem | 544 | 576 | none | by size, in `extended-unlisted.csv` |
| China | PolarLAC | [PolarLAC-128](https://github.com/openHiTLS/PQCP/blob/168d5a940350b77bdd906591c1f276a842c1a406/src/polarlac/src/polarlac.c) | kem | 544 | 640 | none | by size, in `extended-unlisted.csv` |
| China | PolarLAC | [PolarLAC-256](https://github.com/openHiTLS/PQCP/blob/168d5a940350b77bdd906591c1f276a842c1a406/src/polarlac/src/polarlac.c) | kem | 1056 | 1280 | none | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-128](https://github.com/scloudplus/scloudplus/tree/088920a10bb5bb8e8270c6fc26ca2ea28cb5d609/Implementations/Reference_Implementation) | kem | 6096 | 6160 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-192](https://github.com/scloudplus/scloudplus/tree/088920a10bb5bb8e8270c6fc26ca2ea28cb5d609/Implementations/Reference_Implementation) | kem | 11456 | 12645 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-256](https://github.com/scloudplus/scloudplus/tree/088920a10bb5bb8e8270c6fc26ca2ea28cb5d609/Implementations/Reference_Implementation) | kem | 16296 | 17925 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-384](https://github.com/scloudplus/scloudplus/tree/088920a10bb5bb8e8270c6fc26ca2ea28cb5d609/Implementations/Reference_Implementation) | kem | 33296 | 33600 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-512](https://github.com/scloudplus/scloudplus/tree/088920a10bb5bb8e8270c6fc26ca2ea28cb5d609/Implementations/Reference_Implementation) | kem | 48016 | 48320 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-128 (TLS draft 02)](https://www.ietf.org/archive/id/draft-wang-tls-hybrid-ecdh-scloud-02.txt) | kem | 7200 | 5456 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-192 (TLS draft 02)](https://www.ietf.org/archive/id/draft-wang-tls-hybrid-ecdh-scloud-02.txt) | kem | 11136 | 10832 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-256 (TLS draft 02)](https://www.ietf.org/archive/id/draft-wang-tls-hybrid-ecdh-scloud-02.txt) | kem | 18744 | 16916 | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-1q7L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 20641 | 331 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-1q31L3](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 23641 | 157 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-1q31L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 12266 | 435 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-1q127L3](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 24256 | 200 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-1q127L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 11041 | 541 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-3q7L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 55141 | 489 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-3q31L3](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 70976 | 233 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-3q31L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 34391 | 643 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-3q127L3](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 71884 | 292 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-3q127L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 35454 | 821 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-5q7L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 135391 | 662 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-5q31L3](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 158405 | 306 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-5q31L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 58516 | 807 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-5q127L3](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 173660 | 392 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-5q127L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 63541 | 1039 (largest) | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | FrodoKEM | [FrodoKEM-640](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/frodokem.md) | kem | 9616 | 9752 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | FrodoKEM | [FrodoKEM-976](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/frodokem.md) | kem | 15632 | 15792 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | FrodoKEM | [FrodoKEM-1344](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/frodokem.md) | kem | 21520 | 21696 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | FrodoKEM | [eFrodoKEM-640](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/frodokem.md) | kem | 9616 | 9720 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | FrodoKEM | [eFrodoKEM-976](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/frodokem.md) | kem | 15632 | 15744 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | FrodoKEM | [eFrodoKEM-1344](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/frodokem.md) | kem | 21520 | 21632 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, NLNCSA, NÚKIB) | Classic McEliece | [mceliece348864](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/classic_mceliece.md) | kem | 261120 | 96 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, NLNCSA, NÚKIB) | Classic McEliece | [mceliece460896](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/classic_mceliece.md) | kem | 524160 | 156 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, NLNCSA, NÚKIB) | Classic McEliece | [mceliece6688128](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/classic_mceliece.md) | kem | 1044992 | 208 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, NLNCSA, NÚKIB) | Classic McEliece | [mceliece6960119](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/classic_mceliece.md) | kem | 1047319 | 194 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, NLNCSA, NÚKIB) | Classic McEliece | [mceliece8192128](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/classic_mceliece.md) | kem | 1357824 | 208 | yes | by size, in `extended-unlisted.csv` |
| Russia | Hypericum | [Hypericum_b_128_20](https://github.com/QAPP-tech/hypericum_tc26/blob/main/include/params.h) | signature | 64 | 16376 (largest) | none | by size, in `extended-unlisted.csv` |
| Russia | Hypericum | [Hypericum_m_128_20](https://github.com/QAPP-tech/hypericum_tc26/blob/main/include/params.h) | signature | 64 | 9772 (largest) | none | by size, in `extended-unlisted.csv` |
| Russia | Hypericum | [Hypericum_b_256_20](https://github.com/QAPP-tech/hypericum_tc26/blob/main/include/params.h) | signature | 64 | 27392 (largest) | none | by size, in `extended-unlisted.csv` |
| Russia | Hypericum | [Hypericum_m_256_20](https://github.com/QAPP-tech/hypericum_tc26/blob/main/include/params.h) | signature | 64 | 13484 (largest) | none | by size, in `extended-unlisted.csv` |
| Russia | Hypericum | [Hypericum_b_256_64](https://github.com/QAPP-tech/hypericum_tc26/blob/main/include/params.h) | signature | 64 | 59132 (largest) | none | by size, in `extended-unlisted.csv` |
| Russia | Hypericum | [Hypericum_m_256_64](https://github.com/QAPP-tech/hypericum_tc26/blob/main/include/params.h) | signature | 64 | 18932 (largest) | none | by size, in `extended-unlisted.csv` |
| Russia | Shipovnik | [Shipovnik](https://github.com/QAPP-tech/shipovnik_tc26/blob/master/include/shipovnik/params.h) | signature | 181 | 1072662 (largest) | none | by size, in `extended-unlisted.csv` |

Limits: TLS 1.3 encrypts the server's certificate and CertificateVerify, so in TLS 1.3 only the client's offers and the key shares are visible. A size match is evidence, not proof: two algorithms can share a size (ML-DSA-44 and Aigis-sig-2 both have 1312-byte keys).
<!-- pqc-signatures:end -->

## Publications

Please cite when referring to statistics of state of PQC adoption:

Sowa, Jakub, Bach Hoang, Advaith Yeluru, Steven Qie, Anita Nikolich, Ravishankar
Iyer, and Phuong Cao. "Post-quantum cryptography (pqc) network instrument:
Measuring pqc adoption rates and identifying migration pathways." In 2024 IEEE
International Conference on Quantum Computing and Engineering (QCE), vol. 1, pp.
1835-1846. IEEE, 2024. DOI
[10.1109/QCE60285.2024.00213](https://ieeexplore.ieee.org/abstract/document/10821264)

## BibTeX and citations

```bibtex
@inproceedings{sowa2024post,
  title={Post-quantum cryptography (pqc) network instrument: Measuring pqc adoption rates and identifying migration pathways},
  author={Sowa, Jakub and Hoang, Bach and Yeluru, Advaith and Qie, Steven and Nikolich, Anita and Iyer, Ravishankar and Cao, Phuong},
  booktitle={2024 IEEE International Conference on Quantum Computing and Engineering (QCE)},
  volume={1},
  pages={1835--1846},
  year={2024},
  organization={IEEE}
}
```

## Acknowledgements

This material is based upon work supported by the National Science Foundation
under Grant No. 2430244

Any opinions, findings, and conclusions or recommendations expressed in this
material are those of the author(s) and do not necessarily reflect the views of
the National Science Foundation.

![NSF Logo](https://nsf-gov-resources.nsf.gov/unified-nav/logo-desktop.png "NSF Logo")
