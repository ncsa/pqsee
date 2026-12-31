# IKEv2 captures

Nine captures of [strongSwan](https://strongswan.org/) 6.1.0 setting up an IPsec tunnel between two containers on one machine, recorded with `tcpdump` on December 31, 2026. The keys are real and the handshakes complete. The addresses (10.89.77.2 asks, 10.89.77.3 answers) belong to a private test network, and the preshared secrets were made for this test. The traffic of real users is not in them.

| Capture | strongSwan selected | Initiator also offered |
| --- | --- | --- |
| [`hybrid-768.pcap`](hybrid-768.pcap) | ECP-384 with ML-KEM-768 as additional key exchange | |
| [`hybrid-1024.pcap`](hybrid-1024.pcap) | Curve25519 with ML-KEM-1024 as additional key exchange | |
| [`mlkem-only.pcap`](mlkem-only.pcap) | ML-KEM-768 alone | |
| [`fallback.pcap`](fallback.pcap) | MODP-2048, after a first answer that asked for this group | ECP-384 with ML-KEM-768 |
| [`classical.pcap`](classical.pcap) | MODP-2048 | |
| [`other-group.pcap`](other-group.pcap) | ECP-384, after a first answer that asked for this group | ECP-256 |
| [`ppk.pcap`](ppk.pcap) | ECP-256; both sides support a post-quantum preshared key (RFC 8784) and used one | |
| [`ppk-one-side.pcap`](ppk-one-side.pcap) | ECP-256; only the initiator supports a post-quantum preshared key | |
| [`refused.pcap`](refused.pcap) | Nothing: the responder accepted no proposal | ECP-256 |

`pqsee analyze --extended hybrid-768.pcap results` reads a capture. The test `src/pqsee-rs/tests/ikev2_captures.rs` compares the `ike` log of PQSee with what strongSwan printed.
