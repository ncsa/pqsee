# WireGuard, Tailscale and NetBird captures

Five captures of WireGuard tunnels between two containers on one machine, recorded with `tcpdump` on December 31, 2026. The keys are real and the handshakes complete. The addresses belong to private test networks, and the keys were made for this test. The traffic of real users is not in them.

| Capture | Software | Handshakes | Key exchange |
| --- | --- | --- | --- |
| [`wireguard.pcap`](wireguard.pcap) | WireGuard of the Linux kernel | 1 | X25519 |
| [`wireguard-psk.pcap`](wireguard-psk.pcap) | The same, with a preshared key on both sides, which no message shows | 1 | X25519 |
| [`tailscale-hybrid.pcap`](tailscale-hybrid.pcap) | Tailscale 1.106.6 on both sides | 2 | X25519 with ML-KEM-768 |
| [`tailscale-classic.pcap`](tailscale-classic.pcap) | Tailscale 1.106.6 with 1.104.7, which has no ML-KEM | 2 | X25519 |
| [`netbird.pcap`](netbird.pcap) | NetBird 0.85.0 on both sides, without its ML-KEM exchange | 1 | X25519 |

Both Tailscale captures begin with an initiation whose answer went through Tailscale's relay, so it is not in the capture and the handshake has no record. The first handshake of NetBird also went through a relay. The Tailscale clients used a Headscale 0.29.9 server, and the NetBird clients used NetBird's own server.

`pqsee analyze --extended tailscale-hybrid.pcap results` reads a capture. The test `src/pqsee-rs/tests/wireguard_captures.rs` compares the `wireguard` log of PQSee with this table.
