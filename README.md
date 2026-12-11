# PQSee Overview: Find out how much of your network traffic uses post-quantum cryptography (PQC)

PQSee measures the amount of post-quantum cryptography (PQC) in TLS and SSH on your network. It reads Zeek logs or a raw packet capture and tells you which PQC algorithms appear and how often. Organizations can use it to build a cryptographic inventory, set a baseline before a migration, and see how and where quantum-safe algorithms are deployed today. PQSee comes from NSF-funded research at the National Center for Supercomputing Applications (NCSA) at the University of Illinois, and on the FABRIC testbed.

**New to PQSee? Start with the [Getting Started guide](src/getting-started/README.md).** It takes you from installation to your first adoption report. To see what you will end up with, look at the [example adoption report](src/getting-started/example-report.md).


## PQC Terms
These are the algorithm names you will see in the logs and in PQSee's output:

- **ML-KEM**, for key exchange. NIST standard FIPS 203. Appears in hybrids such as `X25519MLKEM768` (TLS) and `mlkem768x25519-sha256` (SSH). Early deployments used a pre-standard version, `X25519Kyber768Draft00`.
- **sntrup761**, for key exchange. Not a NIST standard. OpenSSH used it by default before switching to ML-KEM. Appears as `sntrup761x25519-sha512`.
- **ML-DSA (formerly Dilithium)**, for signatures. NIST standard FIPS 204.
- **SLH-DSA (formerly SPHINCS+)**, for signatures. NIST standard FIPS 205. 
- **Falcon**, for signatures. NIST's name for it is FN-DSA.

## What PQSee Looks For
PQSee checks these fields in Zeek logs against lists of known PQC algorithm names:

- **TLS key exchange:** the `curve` field in `ssl.log`. Examples: `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519Kyber768Draft00`
- **TLS certificate:** the `certificate.key_alg` and `certificate.sig_alg` fields in `x509.log`. Examples: `2.16.840.1.101.3.4.3.17` (ML-DSA-44), `ML-DSA-65`, `falcon512`
- **SSH key exchange:** the `kex_alg` field in `ssh.log`. Examples: `mlkem768x25519-sha256`, `sntrup761x25519-sha512`
- **SSH server host key:** the `host_key_alg` field in `ssh.log`. Examples: `ssh-mldsa44`, `mldsa-44-ecdsa-p256-sha256` (hybrid), `ssh-falcon512`, `ssh-sphincs-sha256-128f-robust`

The full lists are in [`src/campus_analysis/algorithms.py`](src/campus_analysis/algorithms.py). To recognize a new algorithm, add it there.

<!-- pqc-signatures:start -->
<!-- Generated from the PQSee identifier catalog. Do not edit by hand. -->
## PQC signatures supported

PQSee recognizes 159 post-quantum signature identifiers (single values, code ranges and OID arcs). They are listed below by protocol. The list comes from the PQSee identifier catalog; each identifier links to the document that assigns it.

Two columns say where each signature can be seen:

- **Zeek**: what a stock Zeek 9 writes to its logs.
- **Rust parser**: what the PQSee Rust parser (`pqsee`) reads from a raw packet capture, without Zeek. It writes Zeek-style logs with extra `pqsee.*` fields. The Rust parser is not in this repository yet.

The other columns:

- **Type**: *pure* is a post-quantum signature on its own. *Composite* and *hybrid* combine it with RSA, ECDSA or EdDSA. *Stateful hash-based* is XMSS or LMS.
- **Status**: *standard*, *draft* (IETF draft or provisional registration), *vendor*, *experimental* (Open Quantum Safe and other test code points) or *obsolete* (superseded names that old software still sends).

### TLS

TLS signature schemes come from the [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme) and from the Open Quantum Safe provider. Zeek's `ssl.log` has no signature scheme field. The optional `policy/protocols/ssl/ssl-log-ext` script adds the schemes that a client offers, as numbers. Every other use of a scheme must be parsed from the capture. The default analysis does not count TLS signature schemes.

| What the handshake shows | Zeek | Rust parser |
| --- | --- | --- |
| Schemes that a client offers (`signature_algorithms`) | only with `policy/protocols/ssl/ssl-log-ext`: `sigalgs` and `hashalgs`, the low and high byte of each code point | yes |
| Schemes that a client accepts in certificates (`signature_algorithms_cert`) | not logged | yes: `pqsee.client_signature_algorithms_cert` |
| Scheme that signs a TLS 1.2 ServerKeyExchange | not logged | yes: `pqsee.server_signature` |
| Scheme of a TLS 1.3 CertificateVerify | encrypted | encrypted |

In the table below, *offers only* means that Zeek shows the code point only in a client's offer, and only with `policy/protocols/ssl/ssl-log-ext`.

| Code point | Signature scheme | Family | Type | Origin | Status | Zeek | Rust parser |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [`0x0904`](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) | mldsa44 | ML-DSA | pure | NIST | draft | offers only | yes |
| [`0x0905`](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) | mldsa65 | ML-DSA | pure | NIST | draft | offers only | yes |
| [`0x0906`](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) | mldsa87 | ML-DSA | pure | NIST | draft | offers only | yes |
| [`0x0911`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_128s | SLH-DSA | pure | NIST | draft | offers only | yes |
| [`0x0912`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_128f | SLH-DSA | pure | NIST | draft | offers only | yes |
| [`0x0913`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_192s | SLH-DSA | pure | NIST | draft | offers only | yes |
| [`0x0914`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_192f | SLH-DSA | pure | NIST | draft | offers only | yes |
| [`0x0915`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_256s | SLH-DSA | pure | NIST | draft | offers only | yes |
| [`0x0916`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_256f | SLH-DSA | pure | NIST | draft | offers only | yes |
| [`0x0917`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_128s | SLH-DSA | pure | NIST | draft | offers only | yes |
| [`0x0918`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_128f | SLH-DSA | pure | NIST | draft | offers only | yes |
| [`0x0919`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_192s | SLH-DSA | pure | NIST | draft | offers only | yes |
| [`0x091A`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_192f | SLH-DSA | pure | NIST | draft | offers only | yes |
| [`0x091B`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_256s | SLH-DSA | pure | NIST | draft | offers only | yes |
| [`0x091C`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_256f | SLH-DSA | pure | NIST | draft | offers only | yes |
| [`0xFF06-0xFF09`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | ML-DSA hybrids (OQS) | ML-DSA | hybrid | OQS | experimental | offers only | yes |
| [`0xFED7-0xFEE0`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | Falcon and hybrids (OQS) | FN-DSA | pure | OQS | experimental | offers only | yes |
| [`0xFF7B-0xFF82`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MAYO and hybrids (OQS) | MAYO | pure | OQS | experimental | offers only | yes |
| [`0xFF83-0xFF94`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SNOVA and hybrids (OQS) | SNOVA | pure | OQS | experimental | offers only | yes |
| [`0xFE00-0xFE03`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | UOV (OQS) | UOV | pure | OQS | experimental | offers only | yes |
| [`0xFE04-0xFE09`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | FAEST (OQS) | FAEST | pure | OQS | experimental | offers only | yes |
| [`0xFE0A`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SDitH (OQS) | SDitH | pure | OQS | experimental | offers only | yes |
| [`0xFE10-0xFE14`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SDitH (OQS) | SDitH | pure | OQS | experimental | offers only | yes |
| [`0xFE15-0xFE1A`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SQIsign (OQS) | SQIsign | pure | OQS | experimental | offers only | yes |
| [`0xFE1B-0xFE20`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | QR-UOV (OQS) | QR-UOV | pure | Japan | experimental | offers only | yes |
| [`0xFF53`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | CROSS (OQS) | CROSS | pure | OQS | experimental | offers only | yes |
| [`0xFF99`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM (OQS) | MQOM | pure | OQS | experimental | offers only | yes |
| [`0xFF9A`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM (OQS) | MQOM | pure | OQS | experimental | offers only | yes |
| [`0xFFA5`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM (OQS) | MQOM | pure | OQS | experimental | offers only | yes |
| [`0xFFA6`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM (OQS) | MQOM | pure | OQS | experimental | offers only | yes |
| [`0xFFB1`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM (OQS) | MQOM | pure | OQS | experimental | offers only | yes |
| [`0xFFB2`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM (OQS) | MQOM | pure | OQS | experimental | offers only | yes |
| [`0xFF32-0xFF7A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | MAYO/SNOVA/UOV/CROSS/MQOM (OQS 0.12) | NIST on-ramp | pure | OQS | experimental | offers only | yes |

### X.509 certificates

Certificates are identified by the OIDs of their public key (`certificate.key_alg` in Zeek's `x509.log`) and of the issuer's signature (`certificate.sig_alg`). A trailing `.*` matches every OID below the arc. Certificates are visible in TLS 1.2 and earlier handshakes only, because TLS 1.3 encrypts them.

Zeek prints OpenSSL's name for an algorithm. When OpenSSL does not know the OID, Zeek logs the dotted OID as the key algorithm and an empty signature algorithm (checked with Zeek 8.0.6 and 9.0.2). A certificate that is signed with such an algorithm therefore cannot be recognized in `x509.log`. This is the case for 42 of the 73 identifiers below, which the table marks *key only*. The Rust parser always records both OIDs, as `pqsee.key_alg_oid` and `pqsee.sig_alg_oid`.

The Zeek column is for a Zeek built with OpenSSL 4.1. ML-DSA and SLH-DSA names need OpenSSL 3.5 or newer; with an older OpenSSL these rows are *key only* too.

| OID | Algorithm | Family | Type | Origin | Status | Zeek | Rust parser |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [`2.16.840.1.101.3.4.3.17`](https://www.rfc-editor.org/rfc/rfc9881) | ML-DSA-44 | ML-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.18`](https://www.rfc-editor.org/rfc/rfc9881) | ML-DSA-65 | ML-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.19`](https://www.rfc-editor.org/rfc/rfc9881) | ML-DSA-87 | ML-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.20`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-128s | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.21`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-128f | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.22`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-192s | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.23`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-192f | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.24`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-256s | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.25`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-256f | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.26`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-128s | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.27`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-128f | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.28`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-192s | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.29`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-192f | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.30`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-256s | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.31`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-256f | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.32`](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) | HASH-ML-DSA-44-WITH-SHA512 | ML-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.33`](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) | HASH-ML-DSA-65-WITH-SHA512 | ML-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.34`](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) | HASH-ML-DSA-87-WITH-SHA512 | ML-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.35`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-128s-WITH-SHA256 | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.36`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-128f-WITH-SHA256 | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.37`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-192s-WITH-SHA512 | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.38`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-192f-WITH-SHA512 | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.39`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-256s-WITH-SHA512 | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.40`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-256f-WITH-SHA512 | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.41`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-128s-WITH-SHAKE128 | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.42`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-128f-WITH-SHAKE128 | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.43`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-192s-WITH-SHAKE256 | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.44`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-192f-WITH-SHAKE256 | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.45`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-256s-WITH-SHAKE256 | SLH-DSA | pure | NIST | standard | yes | yes |
| [`2.16.840.1.101.3.4.3.46`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-256f-WITH-SHAKE256 | SLH-DSA | pure | NIST | standard | yes | yes |
| [`1.3.6.1.5.5.7.6.37`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA44-RSA2048-PSS-SHA256 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.38`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA44-RSA2048-PKCS15-SHA256 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.39`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA44-Ed25519-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.40`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA44-ECDSA-P256-SHA256 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.41`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-RSA3072-PSS-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.42`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-RSA3072-PKCS15-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.43`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-RSA4096-PSS-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.44`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-RSA4096-PKCS15-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.45`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-ECDSA-P256-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.46`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-ECDSA-P384-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.47`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-ECDSA-brainpoolP256r1-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.48`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-Ed25519-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.49`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-ECDSA-P384-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.50`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-ECDSA-brainpoolP384r1-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.51`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-Ed448-SHAKE256 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.52`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-RSA3072-PSS-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.53`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-RSA4096-PSS-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.54`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-ECDSA-P521-SHA512 | ML-DSA | composite | IETF | standard | key only | yes |
| [`2.16.840.1.114027.80.8.1.*`](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/) | Composite ML-DSA prototype | ML-DSA | composite | IETF | obsolete | key only | yes |
| [`2.16.840.1.114027.80.9.1.*`](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/) | Composite ML-DSA prototype | ML-DSA | composite | IETF | obsolete | key only | yes |
| [`1.3.6.1.5.5.7.6.34`](https://www.rfc-editor.org/rfc/rfc9802) | XMSS | XMSS | stateful hash-based | NIST | standard | key only | yes |
| [`1.3.6.1.5.5.7.6.35`](https://www.rfc-editor.org/rfc/rfc9802) | XMSS^MT | XMSS | stateful hash-based | NIST | standard | key only | yes |
| [`1.2.840.113549.1.9.16.3.17`](https://www.rfc-editor.org/rfc/rfc9708) | id-alg-hss-lms-hashsig | LMS | stateful hash-based | NIST | standard | yes | yes |
| [`1.2.840.113549.1.9.16.3.17.1`](https://github.com/guanzhi/GmSSL/blob/master/src/x509_alg.c) | LMS (GmSSL) | LMS | stateful hash-based | China | experimental | key only | yes |
| [`1.3.9999.3.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | Falcon and hybrids (OQS) | FN-DSA | pure | OQS | experimental | key only | yes |
| [`1.3.9999.7.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | ML-DSA hybrids (OQS) | ML-DSA | hybrid | OQS | experimental | key only | yes |
| [`1.3.9999.8.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MAYO and hybrids (OQS) | MAYO | pure | OQS | experimental | key only | yes |
| [`1.3.9999.10.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SNOVA and hybrids (OQS) | SNOVA | pure | OQS | experimental | key only | yes |
| [`1.3.9999.11.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM and hybrids (OQS) | MQOM | pure | OQS | experimental | key only | yes |
| [`1.3.9999.9.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | UOV hybrids (OQS) | UOV | hybrid | OQS | experimental | key only | yes |
| [`1.3.9999.12.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | FAEST hybrids (OQS) | FAEST | hybrid | OQS | experimental | key only | yes |
| [`1.3.9999.13.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SDitH hybrids (OQS) | SDitH | hybrid | OQS | experimental | key only | yes |
| [`1.3.9999.14.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SQIsign hybrids (OQS) | SQIsign | hybrid | OQS | experimental | key only | yes |
| [`1.3.9999.15.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | QR-UOV hybrids (OQS) | QR-UOV | hybrid | Japan | experimental | key only | yes |
| [`1.3.9999.6.*`](https://github.com/open-quantum-safe/oqs-provider/blob/0.5.3/oqs-template/generate.yml) | SPHINCS+ (OQS legacy) | SPHINCS+ | pure | OQS | obsolete | key only | yes |
| [`1.3.9999.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | Other OQS experimental | OQS | pure | OQS | experimental | key only | yes |
| [`1.3.6.1.4.1.22554.2.14.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | UOV (OQS) | UOV | pure | OQS | experimental | key only | yes |
| [`1.3.6.1.4.1.22554.2.12.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | FAEST (OQS) | FAEST | pure | OQS | experimental | key only | yes |
| [`1.3.6.1.4.1.22554.2.16.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SDitH (OQS) | SDitH | pure | OQS | experimental | key only | yes |
| [`1.3.6.1.4.1.22554.2.19.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SQIsign (OQS) | SQIsign | pure | OQS | experimental | key only | yes |
| [`1.3.6.1.4.1.22554.2.17.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | QR-UOV (OQS) | QR-UOV | pure | Japan | experimental | key only | yes |
| [`1.3.6.1.4.1.62245.2.1.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | CROSS (OQS) | CROSS | pure | OQS | experimental | key only | yes |
| [`1.3.6.1.4.1.2.267.*`](https://github.com/open-quantum-safe/oqs-provider/blob/0.5.3/oqs-template/generate.yml) | Dilithium/Kyber round 3 (legacy) | Dilithium | pure | OQS | obsolete | key only | yes |

### SSH

SSH signatures are the server host key algorithms. Zeek logs the negotiated algorithm by name, whatever the name is, so every identifier below can appear in `ssh.log`. The algorithms that each side offers and the host key that the server actually sends must be parsed from the capture. `*` matches any text.

| What the key exchange shows | Zeek | Rust parser |
| --- | --- | --- |
| Negotiated host key algorithm | yes: `host_key_alg` | yes: `host_key_alg` |
| Host key algorithms that the client and the server offer | not logged | yes: `pqsee.client_host_key_algorithms`, `pqsee.server_host_key_algorithms` |
| Type of the host key that the server sends, and the algorithm of its signature | not logged | yes: `pqsee.host_key_type`, `pqsee.host_key_signature` |

| Host key algorithm | Family | Type | Origin | Status | Zeek | Rust parser |
| --- | --- | --- | --- | --- | --- | --- |
| [`ssh-mldsa-44`](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes | yes |
| [`ssh-ml-dsa-44`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | obsolete | yes | yes |
| [`ssh-mldsa44`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | obsolete | yes | yes |
| [`mldsa-44`](https://datatracker.ietf.org/doc/draft-rpe-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes | yes |
| [`x509v3-mldsa-44`](https://datatracker.ietf.org/doc/draft-rpe-ssh-x509-mldsa/) | ML-DSA | pure | NIST | draft | yes | yes |
| [`ssh-mldsa-65`](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes | yes |
| [`ssh-ml-dsa-65`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | obsolete | yes | yes |
| [`ssh-mldsa65`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | obsolete | yes | yes |
| [`mldsa-65`](https://datatracker.ietf.org/doc/draft-rpe-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes | yes |
| [`x509v3-mldsa-65`](https://datatracker.ietf.org/doc/draft-rpe-ssh-x509-mldsa/) | ML-DSA | pure | NIST | draft | yes | yes |
| [`ssh-mldsa-87`](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes | yes |
| [`ssh-ml-dsa-87`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | obsolete | yes | yes |
| [`ssh-mldsa87`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | obsolete | yes | yes |
| [`mldsa-87`](https://datatracker.ietf.org/doc/draft-rpe-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes | yes |
| [`x509v3-mldsa-87`](https://datatracker.ietf.org/doc/draft-rpe-ssh-x509-mldsa/) | ML-DSA | pure | NIST | draft | yes | yes |
| [`ssh-mldsa44-ed25519`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ML-DSA | composite | IETF | draft | yes | yes |
| [`ssh-mldsa87-p384`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ML-DSA | composite | IETF | draft | yes | yes |
| [`ssh-mldsa44-ed25519-cert`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ML-DSA | composite | IETF | draft | yes | yes |
| [`ssh-mldsa87-p384-cert`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ML-DSA | composite | IETF | draft | yes | yes |
| [`ssh-mldsa44-ed25519@openssh.com`](https://github.com/openssh/openssh-portable/blob/V_10_4_P1/ssh-mldsa-eddsa.c) | ML-DSA | composite | OpenSSH | obsolete | yes | yes |
| [`ssh-mldsa44-ed25519-cert-v01@openssh.com`](https://github.com/openssh/openssh-portable/blob/V_10_4_P1/ssh-mldsa-eddsa.c) | ML-DSA | composite | OpenSSH | obsolete | yes | yes |
| [`ssh-mldsa65-ed25519@openssh.com`](https://datatracker.ietf.org/doc/draft-miller-sshm-mldsa65-ed25519-composite-sigs/) | ML-DSA | composite | OpenSSH | draft | yes | yes |
| [`ssh-mldsa44-es256`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft | yes | yes |
| [`ssh-mldsa65-es256`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft | yes | yes |
| [`ssh-mldsa65-ed25519`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft | yes | yes |
| [`ssh-mldsa87-es384`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft | yes | yes |
| [`ssh-mldsa87-ed448`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft | yes | yes |
| [`ssh-ed25519-ml-dsa-65`](https://datatracker.ietf.org/doc/draft-josefsson-ssh-ed25519mldsa65/) | ML-DSA | composite | IETF | draft | yes | yes |
| [`ssh-xmss@openssh.com`](https://github.com/openssh/openssh-portable/blob/V_10_0_P2/ssh-xmss.c) | XMSS | stateful hash-based | OpenSSH | obsolete | yes | yes |
| [`ssh-xmss-cert-v01@openssh.com`](https://github.com/openssh/openssh-portable/blob/V_10_0_P2/ssh-xmss.c) | XMSS | stateful hash-based | OpenSSH | obsolete | yes | yes |
| [`ssh-falcon512`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | FN-DSA | pure | OQS | experimental | yes | yes |
| [`ssh-falcon1024`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | FN-DSA | pure | OQS | experimental | yes | yes |
| [`ssh-mayo2`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | MAYO | pure | OQS | experimental | yes | yes |
| [`ssh-mayo3`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | MAYO | pure | OQS | experimental | yes | yes |
| [`ssh-mayo5`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | MAYO | pure | OQS | experimental | yes | yes |
| [`ssh-slhdsapuresha2128f`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | SLH-DSA | pure | OQS | experimental | yes | yes |
| [`ssh-slhdsapuresha2256f`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | SLH-DSA | pure | OQS | experimental | yes | yes |
| [`ssh-rsa3072-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes | yes |
| [`ssh-ecdsa-nistp256-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes | yes |
| [`ssh-ecdsa-nistp384-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes | yes |
| [`ssh-ecdsa-nistp521-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes | yes |
| [`ssh-p256-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes | yes |
| [`ssh-sphincssha2128fsimple`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | obsolete | yes | yes |
| [`ssh-sphincssha2256fsimple`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | obsolete | yes | yes |
| [`ssh-sphincssha256128frobust`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | obsolete | yes | yes |
| [`ssh-sphincsshake256128frobust`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | obsolete | yes | yes |
| [`ssh-sphincsharaka128frobust`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | obsolete | yes | yes |
| [`ssh-dilithium2`](https://github.com/open-quantum-safe/openssh/blob/OQS-v8/ssh-oqs.c) | Dilithium | pure | OQS | obsolete | yes | yes |
| [`ssh-dilithium3`](https://github.com/open-quantum-safe/openssh/blob/OQS-v8/ssh-oqs.c) | Dilithium | pure | OQS | obsolete | yes | yes |
| [`ssh-dilithium5`](https://github.com/open-quantum-safe/openssh/blob/OQS-v8/ssh-oqs.c) | Dilithium | pure | OQS | obsolete | yes | yes |
| [`ssh-picnic*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v7.9/ssh-oqs.c) | Picnic | pure | OQS | obsolete | yes | yes |

### DNSSEC

DNSSEC signatures are identified by the algorithm number of DNSKEY, DS and RRSIG records, from the [IANA DNSSEC algorithm registry](https://www.iana.org/assignments/dns-sec-alg-numbers/). Zeek writes the number of DNSKEY and DS records into the `answers` field of `dns.log`, as text such as `DNSKEY 13` and `DS 13 2`. It does not log the algorithm of an RRSIG record, which is the signature itself. The Rust parser does not parse DNS yet. The older [DNS scripts](src/separated_scripts) search `dns.log` for text patterns; validate their matches against DNSKEY or RRSIG fields before you use them in an adoption estimate.

| Algorithm number | Mnemonic | Family | Type | Origin | Status | Zeek | Rust parser |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [`18`](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml) | MLDSA44 | ML-DSA | pure | NIST | draft | DNSKEY and DS only | not yet |
| [`19`](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml) | MTLMLDSA44 | ML-DSA | pure | NIST | draft | DNSKEY and DS only | not yet |
<!-- pqc-signatures:end -->

## Get started

The [Getting Started guide](src/getting-started/README.md) walks you through:

1. Installing PQSee and the tools it needs
2. Running it on a synthetic sample and reading the results
3. Running it on your own Zeek logs or a packet capture
4. Creating an adoption report and comparing it with published rates

## Known Limitations
- **DNSSEC is not measured.** PQSee covers TLS and SSH. Older DNS scripts (see [Older shell scripts](#older-shell-scripts)) match text patterns, so check their results against the DNSKEY or RRSIG records before you use them in an adoption estimate. See the [IANA DNSSEC algorithm registry](https://www.iana.org/assignments/dns-sec-alg-numbers/).
- **TLS 1.3 hides certificates.** TLS 1.3 encrypts the server's certificate, so Zeek cannot log it. `x509.log` mostly reflects TLS 1.2 and earlier traffic.
- **Older Zeek versions log PQC incorrectly.** Versions before 8.2.0 label the ML-DSA TLS signature codes (`0x0904`, `0x0905` and `0x0906`) as RSA-PSS, and do not log the key type or length of PQC certificates. These issues were reported to Zeek and have since been fixed, so use Zeek 8.2.0 or newer. Write-ups and synthetic packet captures that reproduce them are in [`src/zeek-pqc-poc`](src/zeek-pqc-poc). The write-ups were drafted with help from Gemini.
- **Some names are experimental.** `ssh-falcon*`, `ssh-sphincs-*-robust` and the Falcon certificate OIDs `1.3.9999.3.1` and `1.3.9999.3.4` come from experimental implementations, not standards, so a match usually points to a test system. The `1.3.9999` OIDs are matched only by the older `count_tls_pqc_signatures.sh` script, not by `analyze.py`.


## Sample data

A sample of processed data and statistics can be found in [data](data)

A sample of synthetic pcap data (containing PQC signatures) to test Zeek can be found in [src/zeek-pqc-poc](src/zeek-pqc-poc)

## Older shell scripts

The scripts in [`src/separated_scripts`](src/separated_scripts) predate `analyze.py`. They search log text with `zgrep` instead of reading fields, so their output counts matching lines, not adoption rates. Use `analyze.py` for adoption figures.

### TLS / X.509
* [count_tls_pqc_signatures.sh](src/separated_scripts/count_tls_pqc_signatures.sh): Counts occurrences of TLS/X.509 PQC signatures.

### SSH
* [extract_ssh_pqc_signatures.sh](src/separated_scripts/extract_ssh_pqc_signatures.sh): Extracts SSH log entries containing PQC signature algorithms to `~/ssh-pqc-signatures.tsv`.
* [count_ssh_pqc_signatures.sh](src/separated_scripts/count_ssh_pqc_signatures.sh): Counts total SSH PQC signatures in the extracted TSV.
* [count_unique_host_key_alg.sh](src/separated_scripts/count_unique_host_key_alg.sh): Counts occurrences of each unique host key algorithm in the TSV.
* [count_unique_client_ip_prefix.sh](src/separated_scripts/count_unique_client_ip_prefix.sh): Summarizes client IP prefixes at the `/16` level.
* [print_host_key_alg.sh](src/separated_scripts/print_host_key_alg.sh): Prints host key algorithms for the SSH PQC connections.

### DNS
* [extract_dns_pqc_signatures.sh](src/separated_scripts/extract_dns_pqc_signatures.sh): Extracts DNS log entries containing DNSSEC PQC signatures or algorithm codes to `~/dns-pqc-signatures.tsv`.
* [count_dns_pqc_signatures.sh](src/separated_scripts/count_dns_pqc_signatures.sh): Counts total DNSSEC PQC signatures in the extracted TSV.

### Utility
* [count_non_comment.sh](src/separated_scripts/count_non_comment.sh): Counts the total number of non-comment records in any Zeek compressed logs.

## Project Background and Data Pipeline


![PQSee Pipeline](pipeline_v2.png)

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
under Grant No. 2402940

Any opinions, findings, and conclusions or recommendations expressed in this
material are those of the author(s) and do not necessarily reflect the views of
the National Science Foundation.

![NSF Logo](https://nsf-gov-resources.nsf.gov/unified-nav/logo-desktop.png "NSF Logo")
