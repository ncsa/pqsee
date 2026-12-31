# PQSee PQC capture dataset

<!-- Written by the PQSee dataset generator. Do not edit by hand. -->

391 packet captures (7.3 MB) that carry post-quantum cryptography in TLS, QUIC, X.509 certificates, SSH and DNSSEC. Use them to test a network monitor, a parser, an intrusion detection rule or a dashboard against algorithms that are still rare on real networks: the NIST standards (ML-KEM, ML-DSA, SLH-DSA), IETF hybrids and composites, pre-standard and experimental code points, and the algorithms of national programs (China, South Korea, Japan, Russia, and the FrodoKEM and Classic McEliece profiles of European agencies).

The captures cover 300 post-quantum identifiers (code points, OIDs and names) of 36 algorithm families. Every capture was read with `pqsee 0.2.0`: it found 1704 of 1704 planted items.

## What is in it

| Folder | Captures | What each capture holds |
| --- | --- | --- |
| [`profiles/`](profiles) | 4 | Several flows each: the NIST and IETF standards in TLS and QUIC, national algorithms in TLS, SSH, and DNSSEC |
| [`tls13-key-exchange/`](tls13-key-exchange) | 62 | One TLS 1.3 handshake for each TLS group: over TCP, in QUIC, or after SMTP STARTTLS |
| [`tls12-server-signature/`](tls12-server-signature) | 64 | One TLS 1.2 handshake for each signature scheme: the server signs its key exchange with it |
| [`x509-certificate/`](x509-certificate) | 128 | One TLS 1.2 handshake for each certificate OID: as the key, and as the signature where it is a signature algorithm |
| [`tls-cipher-suite/`](tls-cipher-suite) | 18 | One TLS 1.2 handshake for each cipher suite of the catalog |
| [`ssh-key-exchange/`](ssh-key-exchange) | 31 | One SSH session for each key exchange name |
| [`ssh-host-key/`](ssh-host-key) | 52 | One SSH session for each host key algorithm |
| [`dnssec/`](dnssec) | 11 | DNSKEY answers with their RRSIG over UDP and TCP, and simulated resolutions of zones signed with PQC |
| [`encapsulation/`](encapsulation) | 20 | The same TLS 1.3 handshake with X25519MLKEM768 inside each tunnel and link type |
| [`real/`](real) | 1 | Handshakes of real software, captured on the loopback interface |

- [`index.csv`](index.csv): one row for each capture: what it holds, transport, encapsulation, the post-quantum algorithms in it, where the sizes come from, packets, bytes and SHA-256.
- [`expected.csv`](expected.csv): one row for each identifier in each capture: where it is (key exchange in use, certificate signature, and so on), its catalog entry, algorithm, family, type, origin and status, and how many records carry it.

Post-quantum identifiers by origin:

| Origin | Identifiers |
| --- | --- |
| OQS | 90 |
| NIST | 85 |
| IETF | 50 |
| Korea | 36 |
| China | 21 |
| OpenSSH | 7 |
| Cloudflare | 3 |
| Japan | 3 |
| Google | 2 |
| Bouncy Castle | 2 |
| Amazon | 1 |

A file name starts with the identifier on the wire: `tls13-key-exchange/0x11EC-x25519mlkem768.pcap`, `x509-certificate/2.16.840.1.101.3.4.3.18-ml-dsa-65.pcap`, `ssh-key-exchange/mlkem768x25519-sha256.pcap`. Where the catalog has a range of code points, the dataset has its first and its last value.

## Synthetic and real captures

**[`real/`](real) is real.** OpenSSL, LibreSSL, curl, Python, Node.js, Go, Java, Chrome, Firefox, OpenSSH and a DNS resolver ran on one machine, and `tcpdump` recorded the loopback interface. [`real/README.md`](real/README.md) lists every session, what the client reported, and what Zeek and `pqsee` read from the capture.

**All other folders are synthetic.** A generator wrote the packets. The protocol messages are well formed, but the keys, signatures and key shares are random bytes, so no handshake verifies and nothing can be decrypted. Three things follow:

- The sizes are those of the algorithm where the PQSee size table has it (`sizes` in `index.csv` names the parameter set). Otherwise they are *nominal*: the sizes of ML-KEM-768 with X25519, or of ML-DSA-44.
- Certificates and signatures of algorithms that are defined for TLS 1.3 only (ML-DSA, SLH-DSA and others) are shown in TLS 1.2 handshakes, because TLS 1.3 encrypts the server's certificate and its signature. Real deployments of these algorithms use TLS 1.3, where a passive monitor sees only the client's offers and the key shares.
- Experimental code points are private-use values. Two projects can use the same value for different algorithms; the catalog entry in `expected.csv` says which reading PQSee takes.

## Simulated DNSSEC zones

The `zone-*` captures in [`dnssec/`](dnssec) simulate a validating resolver that looks up a name in a zone signed with PQC. Each zone has four exchanges: the DS records from the parent zone, the DNSKEY set, a signed address, and a signed denial of a missing name. The resolver sends EDNS0 with the DO bit and a 1232-byte UDP buffer. A larger response comes back truncated over UDP, and the resolver repeats the query over TCP, so the captures show what large signatures do to the transport.

| Capture | Zone | Sizes |
| --- | --- | --- |
| [`zone-mldsa44.pcap`](dnssec/zone-mldsa44.pcap) | Signed with ML-DSA-44 (algorithm 18) | ML-DSA-44 |
| [`zone-mtl-mldsa44.pcap`](dnssec/zone-mtl-mldsa44.pcap) | Signed with ML-DSA-44 in MTL mode (algorithm 19) | ML-DSA-44; the full signature is sized as a plain ML-DSA-44 signature |
| [`zone-rollover-ecdsa-to-mldsa44.pcap`](dnssec/zone-rollover-ecdsa-to-mldsa44.pcap) | In an algorithm rollover, signed with ECDSA P-256 (13) and ML-DSA-44 (18) | ECDSA P-256 and ML-DSA-44 |
| [`zone-private-oid-mldsa65.pcap`](dnssec/zone-private-oid-mldsa65.pcap) | Signed with ML-DSA-65 as a private algorithm (254, named by OID) | ML-DSA-65 |
| [`zone-private-oid-mldsa87.pcap`](dnssec/zone-private-oid-mldsa87.pcap) | Signed with ML-DSA-87 as a private algorithm (254, named by OID) | ML-DSA-87 |
| [`zone-private-oid-slhdsa-sha2-128s.pcap`](dnssec/zone-private-oid-slhdsa-sha2-128s.pcap) | Signed with SLH-DSA-SHA2-128s as a private algorithm (254, named by OID) | SLH-DSA-128s |
| [`zone-testbed-code-points.pcap`](dnssec/zone-testbed-code-points.pcap) | From test deployments: Falcon-512 under the number of SM2SM3 (17) and under a private name (253), next to a real SM2SM3 zone and an ML-DSA-44 zone | Falcon-512 (padded signature), SM2, ML-DSA-44 |

- Algorithms 18 (ML-DSA-44) and 19 (ML-DSA-44 in MTL mode) are in the [IANA registry](https://www.iana.org/assignments/dns-sec-alg-numbers/).
- Private algorithm 254 puts the OID of the algorithm before the key and before the signature, and private algorithm 253 puts a domain name there (RFC 4034, appendix A.1.1). `pqsee` names an OID that its catalog lists.
- `zone-testbed-code-points.pcap` shows what test deployments do before a number exists. It has Falcon-512 under number 17, as in the [deSEC proof of concept](https://github.com/desec-io/pqc-dnssec); the registry assigns 17 to SM2SM3. It also has Falcon-512 under private algorithm 253. `pqsee analyze --extended` reports both as unlisted identifiers whose sizes match Falcon-512. The real-sized SM2SM3 zone in the same capture counts as classical.

## Privacy

The dataset has no traffic of real users and no real addresses. Every flow goes from `127.0.0.1` to `127.0.0.1`. The outer headers of the tunnels in `encapsulation/` use `198.18.0.0/15` and `2001:db8::/32`, which are reserved for benchmarks and documentation. Host names end in `.dataset.test`, `.demo.test`, `.zone.test` or `.example.*`. The real capture was checked before it was kept: every packet is loopback, and the file does not contain the user name, the host name or the home directory of the machine. Its DNSSEC answers are public zone data.

## Use it

```sh
# Wireshark's tshark: the selected TLS 1.3 group (4588 is 0x11EC, X25519MLKEM768)
tshark -r tls13-key-exchange/0x11EC-x25519mlkem768.pcap -Y 'tls.handshake.type==2' -T fields -e tls.handshake.extensions_key_share_group
# OIDs of a certificate
tshark -r x509-certificate/2.16.840.1.101.3.4.3.18-ml-dsa-65.pcap -Y 'tls.handshake.type==11' -T fields -e x509af.algorithm.id
# Zeek: ssl.log, x509.log and ssh.log for a capture
zeek -C -r ssh-key-exchange/mlkem768x25519-sha256.pcap LogAscii::use_json=T
# every capture of a folder
for f in tls13-key-exchange/*.pcap; do tshark -r "$f" -Y 'tls.handshake.type==2' -T fields -e tls.handshake.extensions_key_share_group; done
```

Compare what your tool reports with `expected.csv`. A stock Zeek names the standard groups and OIDs it knows, prints unknown TLS groups as `unknown-<number>`, and leaves `certificate.sig_alg` empty for a signature OID that its OpenSSL does not know. Zeek does not look for TLS inside a tunnel type it does not decapsulate.

`pqsee` reads these captures itself, without Zeek. From the repository root, `pqsee analyze data/pqc-pcaps/real/real-handshakes.pcap results` counts the post-quantum algorithms in a capture; [PQSee in detail](../../src/getting-started/DETAILS.md#1-pqc-in-a-raw-packet-capture) shows the output. The logs that Zeek 9 writes for two of the captures are in [`data/zeek-logs`](../zeek-logs/README.md).

## Not in the dataset

- IKEv2, which has its own captures in [`data/ikev2-pcaps`](../ikev2-pcaps/README.md).
- WireGuard, Tailscale and NetBird, in [`data/wireguard-pcaps`](../wireguard-pcaps/README.md).
- Protocols that PQSee does not parse yet: DTLS, TLCP, and HPKE in Encrypted Client Hello.
- Catalog entries with no capture: 960 of 1,334. Most were added to the catalog after this dataset was made, such as the code points of old OQS releases.
- Algorithms with no identifier at all (HuFu, LAC, Hypericum, Shipovnik and others). `profiles/02-tls-sovereign.pcap` has one certificate with a made-up OID below Russia's arc and Hypericum's sizes, to show detection by size.

## Rebuild

The generator writes the same bytes on every run; `index.csv` has the SHA-256 of each file. The generator is part of the PQSee Rust parser, which is not in this repository yet.
