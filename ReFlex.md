# Why Formal Verification in PQSee?

PQSee processes untrusted network traffic; therefore, it is critical to make it
resilient, e.g., DoS-resistant, to malicious packets.

[Verus](https://github.com/verus-lang/verus) checks the Rust functions PQSee
uses to decode bytes. [ReFlex](https://github.com/reflex-prover/reflex) uses
Verus to check how a separate port of PQSee handles a sequence of fragments.
For example, when a TLS handshake message arrives in two pieces, the parser
determines the message length. The buffering logic waits for the second
piece before dispatching the message.

## What the proofs cover

| Area | What the proof guarantees | Code checked |
|---|---|---|
| TCP reassembly | Delivers bytes in order, at most once per offset, without crossing gaps. Stops permanently after buffer loss. | ReFlex port of `Endpoint::accept` and `advance` |
| TLS handshake buffering | Dispatches complete messages in order on each side. A normal return keeps only the incomplete suffix. | ReFlex port of `Tls::handshake_data` |
| TLS errors and stops | A stop clears the active side. Reporting a malformed message successfully clears both sides. An I/O failure leaves both buffers undrained and ends processing. | ReFlex port of `Tls::handshake_data` |
| QUIC CRYPTO reassembly | Earlier bytes win overlaps. Forwards only the first handshake message, in order. Rejects oversized messages across writes. | ReFlex port of `CryptoSink::write` and `deliver` |
| Connections on the same ports | Opens and ends each connection once. A parser gets bytes of its own connection only, at their own place, and none after the end. | ReFlex port of `Table::packet`, with `connection` as it ships |
| DNS over TCP without a SYN | The parser gets a side from its first captured byte without a gap, or nothing. How packets split the bytes makes no difference. | ReFlex port of `deliver_dns`, with `dnsside` as it ships |
| IPsec VPNs (IKEv2) | Finds the payloads, proposals and transforms of a message, and tells a complete message from a cut-off one. | Verus on `ikewire` |
| IKEv2 negotiations | Writes at most one record, with the first response that accepted, or a more complete copy of it, and the request that this response answers, out of the last eight different ones. Loses no accepted negotiation. | ReFlex port of `Request` in `ike.rs`, with `negotiation` as it ships, and Verus on `negotiation` |
| Records without a date | Each written record has a time in the years 1 to 9999, and the counts equal the admitted records. | Verus on `dated` |
| TLS records and handshakes | Decodes types and lengths, finds complete messages, and locates fields in Hello messages, extensions and certificate entries. | Verus on `record`, `handshake`, `tlsbody` |
| QUIC encodings | Decodes variable-length integers and checks packet-number unmasking, nonce construction, version-specific salts and HKDF label encoding. | Verus on `varint`, `quicpn`, `quicsalt`, `expandlabel` |
| SSH packets | Checks packet and padding lengths and locates the ten KEXINIT name lists and individual names. | Verus on `sshpacket`, `kexinit` |
| DNS messages | Decodes header fields, finds complete TCP-framed messages and checks compressed name boundaries and record headers. | Verus on `dnsheader`, `dnsname` |
| IP fragments | Releases a datagram exactly when its fragments cover it, and the first fragment to arrive wins each byte. | Verus on `fragments` |
| Limits | Keeps the number of connections, their out-of-order bytes, and the waiting fragments within their limits, and ends the entry with the earliest deadline first. | Verus on `bounded` |
| X.509 encoding | Finds element boundaries for supported tags and definite lengths, including non-minimal lengths accepted by PQSee. | Verus on `der` |

## How the checks work

**Production parsers.** Verus checks the same function bodies that Cargo
compiles. It proves that returned ranges match the input bytes, that the
decoders handle truncated inputs as specified, and that indexing stays in
bounds. The [parser guide](src/pqsee-rs/VERUS.md) lists the protocol
references and production callers for all 19 modules.

**Stream processing.** ReFlex records inputs, state changes and outputs in
a proof-only history. Its [top theorem][theorem] shows that the history
follows the stream specification. The [ReFlex case][report] uses PQSee
0.3.5 with a [QUIC correction][fix]. The corresponding TCP, TLS, QUIC and
handshake source files in PQSee 0.3.6 match those corrected sources.
The [port review][port] and comparison tests document how the port relates
to the application.

PQSee 0.3.13 changes `Endpoint::accept`. It keeps the extra bytes of a longer
copy of a segment it already holds, and counts a fixed cost per held segment.
The [updated port][port13] proves this version: bytes already held are never
replaced, and a stream is given up exactly when it would go over its 4 MiB
limit. The guarantee on delivered bytes is weaker than for 0.3.5. It says that
every byte was observed at its own offset, no longer that each chunk comes from
a single segment, because a chunk can now join two copies.

For PQSee 1.1.0, [two components][flow] cover what happens around the streams. The flow
component takes all packets between one pair of ports, in any order and with any
flags, and gives each connection its own number in the proof. The DNS component
takes the bytes of both sides, split in any way. It needs one fact from the flow component:
whether a side is read from its start never changes after its first packet.
Both use the files that PQSee ships, `connection.rs` and `dnsside.rs`.

[A third component][ike] takes the messages of one IKEv2 negotiation, repeated, cut off, missing or in
another order, and proves what its record holds. It uses `negotiation.rs` as PQSee ships it.

The correction addressed a [two-fragment failure][finding]. After rejecting
a handshake of 16,641 bytes, one byte over the limit, the original QUIC
sink could forward a later body fragment without a TLS record header.
The corrected sink checks the stored length on every delivery.

## Results and limits

| Check | Result |
|---|---|
| Verus on PQSee's 12 parser modules | 46 obligations verified, 0 errors |
| Verus on the connection limits and fragment reassembly | 43 obligations verified, 0 errors |
| Verus on the decisions about dates, connections and DNS streams, 1.1.0 | 38 obligations verified, 0 errors |
| Verus on the IKEv2 modules, 1.1.0 | 22 obligations verified, 0 errors |
| ReFlex on the PQSee case, 0.3.5 | 81 proof obligations verified, 0 errors |
| ReFlex on the updated case, 0.3.13 | 84 proof obligations verified, 0 errors |
| The same on the 0.3.15 source | 84 proof obligations verified, 0 errors |
| ReFlex with the flow, DNS and IKE components, 1.1.0, for 64-bit and for 32-bit processors | 181 proof obligations verified, 0 errors, both times |
| Port compared with the Rust code | All 3,059 (0.3.5) and 3,063 (0.3.13, 0.3.15, 1.1.0) input sequences matched |
| Flow and DNS components compared with PQSee's own `tcp.rs` | All 4,541 flows with 123,763 packets matched |
| IKE component compared with PQSee's own `ike.rs` | All 200,000 negotiations with 1,188,622 messages matched |
| Deliberately broken variants of the port | Verus rejected all 13 (0.3.5), all 19 (0.3.13, 0.3.15) and all 43 (1.1.0) |
| Deliberately broken variants of `bounded` and `fragments` | Verus rejected all 19 |
| Deliberately broken variants of `dated`, `dnsside` and `connection` | Verus rejected all 19 |
| Deliberately broken variants of `ikewire` and `negotiation` | Verus rejected all 23 |

The stream proofs assume [bounded, serialized calls][host] for one TCP
direction, both sides of one TLS interpreter, one QUIC direction between
Retries, both sides of one DNS stream, the packets of one pair of ports, or the messages of one IKEv2 negotiation. They hold for 64-bit and
32-bit processors, such as ARMv7 and MIPS routers. Earlier versions of this page
said so for 0.3.15, but that check had left the 64-bit assumption in place. The
proof for 32 bits needed two more steps, and no change to PQSee. The comparison with the Rust code ran on 64-bit Linux only; on 32-bit
x86 and on FreeBSD we ran PQSee's own tests. Each component is checked separately. In the flow and IKE components,
timers and the choice of parsers are inputs that can take any value. The proofs leave packet
capture, cryptographic primitives, certificate validity, algorithm
classification and the accuracy of adoption reports outside their scope.

### Trusted without proof

A proof holds only if these are right. Nothing here is proved.

- The Verus verifier, its Z3 solver and its standard library, and the Rust compiler.
- One-line wrappers of Rust's `HashMap`, `BTreeSet` and `sort_unstable` in
  `bounded.rs` and `fragments.rs`, and keys with lawful equality, hashing and
  order. A test compares the two collections with a plain model, and another
  compares reassembly with the code it replaced.
- In ReFlex, four standard-library operations on ordered maps and vectors, and
  the assumptions about the caller in the host contract.
- That the ReFlex port behaves as the Rust code does. The comparison tests
  support this on the sequences they run; they do not prove it.

### Not proved

- **The callers.** `tcp.rs`, `udp.rs` and `decode.rs` report the bytes that a
  connection or datagram holds, and must empty a connection that is over the
  budget. Tests check this. The ReFlex port of `Table::packet` covers one pair of
  ports, without the timers and the lookup by address.
- **Real memory use.** The proofs bound the bytes PQSee counts. The 96 bytes
  per TCP segment and 64 per fragment are estimates of the overhead. TLS, SSH
  and QUIC parser state is not counted. [LIMITS.md](docs/LIMITS.md#memory) has measurements.
- **Other code.** Capture, link-layer and IP decoding, most of the TLS, SSH and QUIC
  state machines, X.509 field reading, algorithm names, logs, reports, the
  upload, the Kubernetes agent and the intake service.
- **Cryptography**, and that a report reflects the adoption on a network.
- **Progress and speed.** The loops in `bounded` and `fragments` are proved to
  end. Nothing is proved about how fast PQSee reads packets.

## Reproduce the checks

With Verus `0.2026.12.13.c2ee748` and Rust `1.100.1`, run the parser checks
from the PQSee repository root.

```sh
./src/pqsee-rs/verify-verus.sh "$(command -v verus)"
```

See [ReFlex PR #38](https://github.com/reflex-prover/reflex/pull/38) (0.3.5),
[ReFlex PR #51](https://github.com/reflex-prover/reflex/pull/51) (0.3.13),
the [branch for 1.1.0][flow], whose comparisons need `PQSEE_SOURCE` set to a PQSee 1.1.0 folder, and
the [reproduction instructions][reproduce] for the separate stream proofs,
comparison tests and negative controls.

[port13]: https://github.com/pmcao/reflex/tree/228f35ead5d128d1d5aeaa3db3191c82e9c905c3/src/ports/pqsee
[flow]: https://github.com/pmcao/reflex/blob/56bb795fae579b3921c30d4331778084d563df42/docs/ghost-log/pqsee/flow.md
[ike]: https://github.com/pmcao/reflex/blob/56bb795fae579b3921c30d4331778084d563df42/docs/ghost-log/pqsee/ike.md
[theorem]: https://github.com/pmcao/reflex/blob/b267c67369aeff839265c0c16518e7829fbd745c/src/ports/pqsee/exec_bridge.rs#L244
[report]: https://github.com/pmcao/reflex/blob/b267c67369aeff839265c0c16518e7829fbd745c/docs/ghost-log/pqsee/verification-summary.md
[fix]: https://github.com/ncsa/pqsee/commit/ec14612609627f61c620c52703b5f79db0a1e700
[port]: https://github.com/pmcao/reflex/blob/b267c67369aeff839265c0c16518e7829fbd745c/docs/ghost-log/pqsee/port-audit.md
[finding]: https://github.com/pmcao/reflex/blob/b267c67369aeff839265c0c16518e7829fbd745c/docs/ghost-log/pqsee/findings.md
[host]: https://github.com/pmcao/reflex/blob/b267c67369aeff839265c0c16518e7829fbd745c/docs/ghost-log/pqsee/host-contract.md
[reproduce]: https://github.com/pmcao/reflex/blob/b267c67369aeff839265c0c16518e7829fbd745c/docs/ghost-log/pqsee/verification-summary.md#reproduction
