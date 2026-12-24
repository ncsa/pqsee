# Real handshakes: what the software on one machine negotiates today

<!-- Written by the PQSee real-handshake script. Do not edit by hand. -->

Nothing in this capture is synthetic. A script ran the TLS, SSH and DNS software installed on one machine against servers on `127.0.0.1`, each client with its own defaults, and recorded the traffic with `tcpdump` on the loopback interface ([`real-handshakes.pcap`](real-handshakes.pcap), 1182 KB, 2294 packets). `pqsee` then read the capture. The tables compare what `pqsee` reports with what the client itself printed and with what Zeek logs for the same connection.

- TLS: 62 handshake attempts; 54 reached a key exchange, and 13 of those used a post-quantum hybrid.
- STARTTLS: 4 handshakes after an SMTP, IMAP, POP3 or FTP greeting; 4 used a post-quantum hybrid.
- SSH: 7 sessions; 4 used a post-quantum key exchange and 1 a post-quantum host key.
- DNSSEC: 8 signed answers from the public DNS; 0 used a post-quantum algorithm.

Privacy: the capture holds loopback traffic only. All 2294 packets go from `127.0.0.1` to `127.0.0.1`. The script checks this, and that the file does not contain the user name, the host name or the home directory, before it keeps the capture. The keys and certificates were made for the run and deleted after it; the names in them are `*.demo.test`.

Software: OpenSSH_10.5p1; unbound 1.26.3; zeek version 9.0.2; pqsee 0.2.0; tcpdump version 4.99.1. The clients are named in the tables.

## TLS

Servers:

- **pq**: OpenSSL 4.1.1, TLS 1.3 only, ML-DSA-65 certificate from an ML-DSA-87 CA
- **hybrid**: OpenSSL 4.1.1 with its defaults, ECDSA P-256 certificate (post-quantum key exchange, classical certificate)
- **tls12**: OpenSSL 4.1.1, TLS 1.2 only, RSA-2048 certificate
- **pqca**: OpenSSL 4.1.1, TLS 1.2 only, ECDSA P-256 certificate issued by the ML-DSA-87 CA, with a stapled OCSP response signed by that CA
- **mtls**: OpenSSL 4.1.1, TLS 1.2 only, RSA-2048 certificate issued by an SLH-DSA-SHA2-128s CA; requires a client certificate
- **legacy**: OpenSSL 1.1.1w, ECDSA P-256 certificate (no post-quantum support)

Each client connected with its defaults. *Client says* is the group that the client printed, where it prints one. *Offers* are the post-quantum groups for which the client sent a key share, and the families of the post-quantum signature schemes it listed, with the number of schemes; Zeek logs neither without an extra script.

| Client | Server | Client says | Zeek `curve` | `pqsee` group | Post-quantum | Offers: key shares | Offers: signature schemes | Client's error |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OpenSSL 4.1.1 s_client | pq | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| OpenSSL 4.1.1 s_client | hybrid | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| OpenSSL 4.1.1 s_client | tls12 | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| OpenSSL 4.1.1 s_client | pqca | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| OpenSSL 4.1.1 s_client | legacy | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| OpenSSL 4.1.1 s_client with a client certificate | mtls | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| OpenSSL 3.5.10 s_client | pq | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | ML-DSA (3) |  |
| OpenSSL 3.5.10 s_client | hybrid | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | ML-DSA (3) |  |
| OpenSSL 3.5.10 s_client | tls12 | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3) |  |
| OpenSSL 3.5.10 s_client | pqca | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3) |  |
| OpenSSL 3.5.10 s_client | legacy | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3) |  |
| OpenSSL 3.5.10 s_client with a client certificate | mtls | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3) |  |
| OpenSSL 1.1.1w s_client | pq | - | - | no handshake | - | none | none | alert handshake failure |
| OpenSSL 1.1.1w s_client | hybrid | X25519 | x25519 | x25519 (`0x001D`) | no | none | none |  |
| OpenSSL 1.1.1w s_client | tls12 | X25519 | x25519 | x25519 (`0x001D`) | no | none | none |  |
| OpenSSL 1.1.1w s_client | pqca | X25519 | x25519 | x25519 (`0x001D`) | no | none | none |  |
| OpenSSL 1.1.1w s_client | legacy | X25519 | x25519 | x25519 (`0x001D`) | no | none | none |  |
| LibreSSL 3.3.6 s_client | pq | - | - | no handshake | - | none | none | alert handshake failure |
| LibreSSL 3.3.6 s_client | hybrid | ECDH | x25519 | x25519 (`0x001D`) | no | none | none |  |
| LibreSSL 3.3.6 s_client | tls12 | ECDH | x25519 | x25519 (`0x001D`) | no | none | none |  |
| LibreSSL 3.3.6 s_client | pqca | ECDH | x25519 | x25519 (`0x001D`) | no | none | none |  |
| LibreSSL 3.3.6 s_client | legacy | ECDH | x25519 | x25519 (`0x001D`) | no | none | none |  |
| curl 8.7.1 ((SecureTransport) LibreSSL/3.3.6) | pq | - | - | no handshake | - | none | none |  |
| curl 8.7.1 ((SecureTransport) LibreSSL/3.3.6) | hybrid | - | x25519 | x25519 (`0x001D`) | no | none | none |  |
| curl 8.7.1 ((SecureTransport) LibreSSL/3.3.6) | tls12 | - | x25519 | x25519 (`0x001D`) | no | none | none |  |
| curl 8.7.1 ((SecureTransport) LibreSSL/3.3.6) | pqca | - | x25519 | x25519 (`0x001D`) | no | none | none |  |
| curl 8.7.1 ((SecureTransport) LibreSSL/3.3.6) | legacy | - | x25519 | x25519 (`0x001D`) | no | none | none |  |
| Python 3.15.3 (OpenSSL 4.1.1) | pq | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| Python 3.15.3 (OpenSSL 4.1.1) | hybrid | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| Python 3.15.3 (OpenSSL 4.1.1) | tls12 | x25519 | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| Python 3.15.3 (OpenSSL 4.1.1) | pqca | x25519 | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| Python 3.15.3 (OpenSSL 4.1.1) | legacy | x25519 | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| Python 3.13.18 (OpenSSL 3.5.10) | pq | - | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | ML-DSA (3) |  |
| Python 3.13.18 (OpenSSL 3.5.10) | hybrid | - | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | ML-DSA (3) |  |
| Python 3.13.18 (OpenSSL 3.5.10) | tls12 | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3) |  |
| Python 3.13.18 (OpenSSL 3.5.10) | pqca | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3) |  |
| Python 3.13.18 (OpenSSL 3.5.10) | legacy | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3) |  |
| Node.js 26.15.0 (OpenSSL 4.1.1) | pq | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| Node.js 26.15.0 (OpenSSL 4.1.1) | hybrid | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| Node.js 26.15.0 (OpenSSL 4.1.1) | tls12 | X25519 | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| Node.js 26.15.0 (OpenSSL 4.1.1) | pqca | X25519 | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| Node.js 26.15.0 (OpenSSL 4.1.1) | legacy | X25519 | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3), SLH-DSA (12) |  |
| Go 1.27.5 crypto/tls | pq | - | - | no handshake | - | none | ML-DSA (3) | tls: handshake failure |
| Go 1.27.5 crypto/tls | hybrid | X25519 | x25519 | x25519 (`0x001D`) | no | none | ML-DSA (3) |  |
| Go 1.27.5 crypto/tls | tls12 | CurveP384 | secp384r1 | secp384r1 (`0x0018`) | no | none | ML-DSA (3) |  |
| Go 1.27.5 crypto/tls | pqca | - | - | no handshake | - | none | ML-DSA (3) | tls: handshake failure |
| Go 1.27.5 crypto/tls | legacy | CurveP384 | secp384r1 | secp384r1 (`0x0018`) | no | none | ML-DSA (3) |  |
| Java 26 JSSE | pq | - | - | no handshake | - | none | none | javax.net.ssl.SSLHandshakeException: (handshake_failure) Received fatal alert: handshake_failure |
| Java 26 JSSE | hybrid | - | x25519 | x25519 (`0x001D`) | no | none | none |  |
| Java 26 JSSE | tls12 | - | x25519 | x25519 (`0x001D`) | no | none | none |  |
| Java 26 JSSE | pqca | - | - | no handshake | - | none | none | javax.net.ssl.SSLHandshakeException: (handshake_failure) Received fatal alert: handshake_failure |
| Java 26 JSSE | legacy | - | x25519 | x25519 (`0x001D`) | no | none | none |  |
| Chrome 159.0.8154.59 (headless) | pq | - | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | ML-DSA (3) |  |
| Chrome 159.0.8154.59 (headless) | hybrid | - | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | ML-DSA (3) |  |
| Chrome 159.0.8154.59 (headless) | tls12 | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3) |  |
| Chrome 159.0.8154.59 (headless) | pqca | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3) |  |
| Chrome 159.0.8154.59 (headless) | legacy | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | ML-DSA (3) |  |
| Firefox 162.0 (headless) | pq | - | - | no handshake | - | X25519MLKEM768 | none |  |
| Firefox 162.0 (headless) | hybrid | - | X25519MLKEM768 | X25519MLKEM768 (`0x11EC`) | **yes** | X25519MLKEM768 | none |  |
| Firefox 162.0 (headless) | tls12 | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | none |  |
| Firefox 162.0 (headless) | pqca | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | none |  |
| Firefox 162.0 (headless) | legacy | - | x25519 | x25519 (`0x001D`) | no | X25519MLKEM768 | none |  |

A row with *no handshake* is a client that could not agree with the server, most often because it has no signature scheme for an ML-DSA certificate; the offers still show what it sent.

## X.509 certificates and signatures

TLS 1.3 encrypts the server's certificate, so the ML-DSA-65 certificate of the **pq** server is not visible. In TLS 1.2 the certificates are in clear. The **pqca** and **mtls** servers model a migration that starts at the root: classical leaf keys, signed by post-quantum CAs. `pqsee` read these certificates from the capture. The last column is Zeek's `certificate.sig_alg` for the same certificate:

| Subject | Issuer | Key | Key bytes | Signature | Signature bytes | Zeek `sig_alg` |
| --- | --- | --- | --- | --- | --- | --- |
| CN=tls12.demo.test | CN=tls12.demo.test | rsaEncryption | 270 | sha256WithRSAEncryption | 256 | `sha256WithRSAEncryption` |
| CN=mixed.demo.test | CN=PQSee demo ML-DSA-87 CA | id-ecPublicKey | 65 | ML-DSA-87 | 4627 | `ML-DSA-87` |
| CN=PQSee demo ML-DSA-87 CA | CN=PQSee demo ML-DSA-87 CA | ML-DSA-87 | 2592 | ML-DSA-87 | 4627 | `ML-DSA-87` |
| CN=slh.demo.test | CN=PQSee demo SLH-DSA-SHA2-128s CA | rsaEncryption | 270 | SLH-DSA-SHA2-128s | 7856 | `SLH-DSA-SHA2-128s` |
| CN=PQSee demo SLH-DSA-SHA2-128s CA | CN=PQSee demo SLH-DSA-SHA2-128s CA | SLH-DSA-SHA2-128s | 32 | SLH-DSA-SHA2-128s | 7856 | `SLH-DSA-SHA2-128s` |
| CN=client.demo.test | CN=PQSee demo ML-DSA-87 CA | id-ecPublicKey | 65 | ML-DSA-87 | 4627 | `ML-DSA-87` |

Signatures in the TLS 1.2 handshakes, which Zeek does not log:

| Client | Server | Server's key exchange signature | Client's CertificateVerify | Stapled OCSP response signed with |
| --- | --- | --- | --- | --- |
| OpenSSL 4.1.1 s_client | pqca | ecdsa_secp256r1_sha256 | - | ML-DSA-87 |
| OpenSSL 4.1.1 s_client with a client certificate | mtls | rsa_pss_rsae_sha256 | ecdsa_secp256r1_sha256 | - |
| OpenSSL 3.5.10 s_client | pqca | ecdsa_secp256r1_sha256 | - | ML-DSA-87 |
| OpenSSL 3.5.10 s_client with a client certificate | mtls | rsa_pss_rsae_sha256 | ecdsa_secp256r1_sha256 | - |
| OpenSSL 1.1.1w s_client | pqca | ecdsa_secp256r1_sha256 | - | ML-DSA-87 |
| LibreSSL 3.3.6 s_client | pqca | ecdsa_secp521r1_sha512 | - | ML-DSA-87 |
| Chrome 159.0.8154.59 (headless) | pqca | ecdsa_secp256r1_sha256 | - | ML-DSA-87 |
| Firefox 162.0 (headless) | pqca | ecdsa_secp256r1_sha256 | - | ML-DSA-87 |

## STARTTLS

A server speaks a few lines of the mail or file protocol and then starts TLS (Python's `ssl` module, the same OpenSSL as above). The client is `openssl s_client -starttls`. The servers are on unprivileged ports, where Zeek does not look for these protocols.

| Protocol | Port | Client says | Zeek `curve` | `pqsee` protocol | `pqsee` group | Post-quantum |
| --- | --- | --- | --- | --- | --- | --- |
| SMTP | 2525 | X25519MLKEM768 | X25519MLKEM768 | smtp | X25519MLKEM768 (`0x11EC`) | **yes** |
| IMAP | 1143 | X25519MLKEM768 | no record | imap | X25519MLKEM768 (`0x11EC`) | **yes** |
| POP3 | 1110 | X25519MLKEM768 | X25519MLKEM768 | pop3 | X25519MLKEM768 (`0x11EC`) | **yes** |
| FTP | 2121 | X25519MLKEM768 | no record | ftp | X25519MLKEM768 (`0x11EC`) | **yes** |

## SSH

One `sshd` with Ed25519, RSA, ECDSA and composite ML-DSA-44 with Ed25519 host keys; the client is the same OpenSSH, with the options named in the first column.

| Session | Client says: key exchange | Zeek `kex_alg` | `pqsee` key exchange | Post-quantum | Client and server share (bytes) | `pqsee` host key | Post-quantum | Host key and signature (bytes) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| defaults | mlkem768x25519-sha256 | mlkem768x25519-sha256 | mlkem768x25519-sha256 | **yes** | 1216 / 1120 | ssh-ed25519 | no | 32 / 64 |
| composite ML-DSA-44 with Ed25519 host key | mlkem768x25519-sha256 | mlkem768x25519-sha256 | mlkem768x25519-sha256 | **yes** | 1216 / 1120 | ssh-mldsa44-ed25519@openssh.com | **yes** | 1344 / 2484 |
| ML-KEM-768 with P-256 | mlkem768nistp256-sha256 | mlkem768nistp256-sha256 | mlkem768nistp256-sha256 | **yes** | 1249 / 1153 | ssh-ed25519 | no | 32 / 64 |
| sntrup761 (default of OpenSSH 9.0 to 9.9) | sntrup761x25519-sha512 | sntrup761x25519-sha512 | sntrup761x25519-sha512 | **yes** | 1190 / 1071 | ssh-ed25519 | no | 32 / 64 |
| X25519 (default of OpenSSH 6.5 to 8.9) | curve25519-sha256 | curve25519-sha256 | curve25519-sha256 | no | 32 / 32 | ssh-ed25519 | no | 32 / 64 |
| ECDH P-256, RSA host key | ecdh-sha2-nistp256 | ecdh-sha2-nistp256 | ecdh-sha2-nistp256 | no | 65 / 65 | ssh-rsa | no | 385 / 384 |
| Diffie-Hellman group 14, ECDSA host key | diffie-hellman-group14-sha256 | diffie-hellman-group14-sha256 | diffie-hellman-group14-sha256 | no | - / - | ecdsa-sha2-nistp256 | no | 65 / 74 |

## DNSSEC

`unbound` on `127.0.0.1:5353` fetched signed answers from the public DNS, and `dig` asked it for them, so the capture has the real keys and signatures of these zones, on the loopback interface. Port 53 needs root; Zeek and `pqsee` read port 5353 as DNS too. The numbers are DNSSEC algorithm numbers (8 RSA/SHA-256, 13 ECDSA P-256, 15 Ed25519). No public zone is signed with a post-quantum algorithm today, and this is what the capture shows.

| Query | Transport | `dig` says: DNSKEY | `pqsee`: DNSKEY | `dig` says: DS | `pqsee`: DS | `dig` says: RRSIG | `pqsee`: RRSIG | Largest key or signature (bytes) | Post-quantum |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| . DNSKEY | UDP | 8 | 8 | - | - | 8 | 8 | 260 | no |
| org. DNSKEY | UDP | 8 | 8 | - | - | 8 | 8 | 260 | no |
| com. DNSKEY | UDP | 13 | 13 | - | - | 13 | 13 | 64 | no |
| nl. DNSKEY | UDP | 13 | 13 | - | - | 13 | 13 | 64 | no |
| cloudflare.com. DNSKEY | UDP | 13 | 13 | - | - | 13 | 13 | 64 | no |
| ietf.org. DNSKEY | UDP | 13 | 13 | - | - | 13 | 13 | 64 | no |
| org. DS | UDP | - | - | 8 | 8 | 8 | 8 | 256 | no |
| www.ietf.org. A | UDP | - | - | - | - | 13 | 13 | 64 | no |

## Report of `pqsee analyze --extended` on the capture

```text
Extended PQC report, 2026-12-11 (identifier catalog: 336 entries):
Signatures in use:
  TLS 1.2 server signature             0 of 29 handshakes             0.0%
  TLS 1.2 client signature             0 of 2 handshakes              0.0%
  Stapled OCSP response signature      9 of 9 handshakes            100.0%  ML-DSA-87 9
  X.509 certificate signature          6 of 7 certificates           85.7%  ML-DSA-87 4, SLH-DSA-SHA2-128s 2
  X.509 certificate key                3 of 7 certificates           42.9%  ML-DSA-87 2, SLH-DSA-SHA2-128s 1
  SSH negotiated host key              1 of 7 sessions               14.3%  ssh-mldsa44-ed25519@openssh.com 1
  SSH host key sent                    1 of 7 sessions               14.3%  ssh-mldsa44-ed25519@openssh.com 1
  SSH host key signature               1 of 7 sessions               14.3%  ssh-mldsa44-ed25519@openssh.com 1
  DNSSEC signature (RRSIG)             0 of 8 answers                 0.0%
  DNSSEC key (DNSKEY)                  0 of 12 answers                0.0%
  DNSSEC delegation (DS)               0 of 1 answers                 0.0%
Signatures offered:
  TLS client signature schemes         45 of 80 handshakes           56.2%  mldsa44 45, mldsa65 45, mldsa87 45, +12 more
  TLS client certificate schemes       0 of 10 handshakes             0.0%
  TLS delegated credential schemes     0 of 15 handshakes             0.0%
  TLS 1.2 certificate request schemes  0 of 2 handshakes              0.0%
  SSH client host key offers           1 of 7 sessions               14.3%  ssh-mldsa44-ed25519@openssh.com 1
  SSH server host key offers           7 of 7 sessions              100.0%  ssh-mldsa44-ed25519@openssh.com 7
Key exchange in use:
  TLS key exchange                     21 of 70 handshakes           30.0%  X25519MLKEM768 21
  SSH key exchange                     4 of 7 sessions               57.1%  mlkem768x25519-sha256 2, mlkem768nistp256-sha256 1, sntrup761x25519-sha512 1
Key exchange offered:
  TLS client groups                    55 of 80 handshakes           68.8%  X25519MLKEM768 55, SecP256r1MLKEM768 20, curveSM2MLKEM768 20
  TLS client key shares                55 of 80 handshakes           68.8%  X25519MLKEM768 55
  SSH client key exchange offers       4 of 7 sessions               57.1%  sntrup761x25519-sha512 3, mlkem768x25519-sha256 2, sntrup761x25519-sha512@openssh.com 2, +1 more
  SSH server key exchange offers       7 of 7 sessions              100.0%  mlkem768x25519-sha256 7, mlkem768nistp256-sha256 7, sntrup761x25519-sha512 7, +1 more
National algorithms that are not post-quantum:
  curveSM2 20 (TLS client groups), sm2sig_sm3 20 (TLS client signature schemes)
By origin (post-quantum records; a record counts once in each measure):
  NIST             in use 42           offered 165
  OpenSSH          in use 3            offered 17
  IETF             in use 1            offered 10
  China            in use 0            offered 20
By endorsement (post-quantum records; a record counts once in each measure):
  KCMVP            in use 45           offered 173
  NIST             in use 45           offered 173
  CRYPTREC         in use 24           offered 120
  CRYPTREC-draft   in use 18           offered 53
DNSSEC signature algorithms (RRSIG):
   13 ECDSAP256SHA256      5 answers, 4 zones, signatures up to 64 bytes
    8 RSASHA256            3 answers, 2 zones, signatures up to 256 bytes
None in this traffic: X.509 alternative signature, X.509 alternative key, X.509 delta certificate signature, X.509 delta certificate key.
In use: a peer selected or sent the algorithm. Offered: a peer listed it. Shares are of the records that carry the field.
Parsed 1 capture: 2294 packets (2278 TCP, 16 UDP, 0 tunneled, 0 other), 103 connections; wrote 80 ssl, 7 ssh, 21 dnssec and 7 x509 records to 4 hourly files
```

The tables are also in [`tls-handshakes.csv`](tls-handshakes.csv), [`starttls-handshakes.csv`](starttls-handshakes.csv), [`ssh-sessions.csv`](ssh-sessions.csv) and [`dnssec-answers.csv`](dnssec-answers.csv); the report tables are in [`results/`](results).

Not covered: QUIC (no QUIC server is installed on this machine), and a server's own post-quantum certificate in clear (no installed TLS library uses ML-DSA below TLS 1.3).
