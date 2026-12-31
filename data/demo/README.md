# The 30-second demonstration

[`demo-30s.pcap`](demo-30s.pcap) is the capture behind the [recording of the live view](../../src/getting-started/demo/live-en0.svg). Replay it without `sudo`:

```sh
pqsee analyze data/demo/demo-30s.pcap --live --tui --extended demo-results
```

Press `d` four times to walk through the lists of algorithms, with the sovereign PQC algorithms third, `h` for the header bytes and `t` for the upgrade targets.

| Traffic | Connections with a key exchange | With PQC key exchange | Source |
| --- | --- | --- | --- |
| TLS, without QUIC | 80 | 26 | [`real-handshakes.pcap`](../pqc-pcaps/real/README.md), the sovereign profile and one SMAUG-T5 handshake of the [samples](../pqc-pcaps/README.md) |
| QUIC | 16 | 8 | Handshakes of [quic-go](https://github.com/quic-go/quic-go) with itself on one computer. Eight servers accept only X25519 |
| SSH | 7 | 4 | `real-handshakes.pcap` |
| IKEv2 | 5 | 3 | [`ikev2-pcaps`](../ikev2-pcaps/README.md), strongSwan |
| WireGuard | 4 | 1 | [`wireguard-pcaps`](../wireguard-pcaps/README.md): the Linux kernel, NetBird, and Tailscale with and without ML-KEM |

TLS without QUIC has 91 connections with a record; 80 of them name a key exchange. The demo also holds DNSSEC answers, some signed with ML-DSA-44. The sovereign PQC algorithms come from South Korea, China and Japan.

A script joined the sources. It moved the start of each connection, cut the pauses inside a connection to 0.25 seconds, and gave the QUIC servers port 443. The bytes of the handshakes did not change. We chose the mix, so the percentages do not describe a real network. No traffic of real users is in the file.
