# Verus-verified parsers

Nineteen modules in `src/capture/` carry Verus specifications. Thirteen are
parsers, two keep [state within limits](#state-within-limits), and four take
[decisions about connections and records](#decisions-about-connections-and-records). Each parser is a pure
function over a byte slice, extracted from the production parser it now
serves, so the code Cargo compiles and the code Verus checks are the same
functions. No module keeps a second, proof-only copy: specifications and
loop invariants sit in `#[cfg_attr(verus_keep_ghost, verus_spec(...))]`
attributes and proof steps in `#[cfg(verus_keep_ghost)] proof! { ... }`
blocks, all behind `verus_keep_ghost`, so a plain `cargo build` drops them
and compiles the verified body as written.

| Module | Public specification | Decoders | Production caller |
|---|---|---|---|
| `handshake.rs` | TLS Handshake framing, RFC 9846 §4 | message type and 24-bit length; whole-message drain scan | `tls.rs`, `udp.rs` (QUIC crypto stream) |
| `record.rs` | TLS record layer, RFC 9846 §5.1 | content type, legacy version, 16-bit length | `tls.rs`, for the length; it reads type and version itself |
| `tlsbody.rs` | Hello and certificate bodies, RFC 9846 §4.2.2, §4.2.3, §4.3, §4.5.1 | ClientHello/ServerHello field layout, one extension step, one certificate entry | `tls.rs` |
| `varint.rs` | QUIC variable-length integers, RFC 9000 §16 | value and encoded size (1, 2, 4, or 8 bytes) | `udp.rs` |
| `sshpacket.rs` | SSH binary packet protocol, RFC 4253 §6 | `packet_length` framing and `padding_length` accounting | `ssh.rs` |
| `kexinit.rs` | SSH KEXINIT and name-lists, RFC 4253 §7.1, §4.2 | string ranges of the first eight lists, with a check that the two language lists follow; one comma-split step | `ssh.rs`, which splits the names itself when it picks the key exchange |
| `dnsheader.rs` | DNS header and TCP framing, RFC 1035 §4.1.1, §4.2.2 | flags and four section counts; TCP length prefix; RCODE; whole-message drain scan | `dns.rs` |
| `dnsname.rs` | DNS names and records, RFC 1035 §3.1, §4.1.3, §4.1.4 | name end offset under compression; record header fields | `dns.rs` |
| `der.rs` | DER element framing with BER definite lengths, ITU-T X.690 §8.1.3 (non-minimal lengths accepted) | tag byte, header size, total element size; consecutive-element walk | `x509.rs` |
| `expandlabel.rs` | HKDF-Expand-Label info, RFC 9846 §7.1 | the `uint16 ‖ uint8 ‖ prefix ‖ label ‖ 0x00` encoding | `quic.rs` |
| `quicpn.rs` | QUIC packet numbers, RFC 9000 §17.3, RFC 9001 §5.3, §5.4 | length nibble, header-protection unmasking, nonce XOR | `quic.rs` |
| `quicsalt.rs` | QUIC Initial salts, RFC 9001 §5.2, RFC 9369 §3.3 | version to salt and label generation | `quic.rs` |
| `ikewire.rs` | IKEv2 messages, RFC 7296 §3.1, §3.2, §3.3, RFC 3948 §2.2 | which datagrams start a negotiation, by port, marker and header; the chain of payloads and whether it is complete; the proposals of a Security Association and the transforms of a proposal | `ike.rs`, which reads what the numbers mean |

### State within limits

| Module | What is proved | Production caller |
|---|---|---|
| `bounded.rs` | A table never has more entries than its limit, or more counted bytes than its budget. The total is the sum over the entries. Each entry has exactly one place in the deadline queue, so a full table always finds one to end, and it ends one with the earliest deadline. All loops end. | `tcp.rs` and `udp.rs` (connections), `decode.rs` (datagrams waiting for fragments) |
| `fragments.rs` | A datagram is released exactly when its fragments cover it without a gap (RFC 791 §3.2, RFC 8200 §4.5). Each byte is the one that the first fragment to arrive with that offset carried. The limits on fragments and bytes per datagram hold. | `decode.rs` |

These proofs trust one-line wrappers of `HashMap`, `BTreeSet` and
`sort_unstable`, and keys with lawful equality, hashing and order. A test runs
the wrappers against a plain model. Three things stay with the callers. They
report the bytes that a connection holds, and they empty a connection that the
table reports as over the budget. The bytes counted for a segment or fragment
include a fixed estimate of its overhead, not the memory the allocator uses.

### Decisions about connections and records

| Module | What is proved | Production caller |
|---|---|---|
| `dated.rs` | A `DatedTime` always lies in the years 1 to 9999, and its hour is the right one. The count of each log grows by one for each admitted record. A record without a date is counted as left out. The writer and the live view accept only an admitted record. | `mod.rs`, `writer.rs`, `livestats.rs` |
| `dnsside.rs` | For DNS over TCP without a captured SYN: the parser gets a side from its first captured byte without a gap, or nothing. The decision depends on the bytes, not on how packets split them. A skipped side stays skipped. A step on one side leaves the other unchanged. At most seven bytes wait. | `tcp.rs` |
| `negotiation.rs` | For an IKEv2 negotiation, whatever the order of its messages: at most one record; one if a response accepted, at the latest when the wait ends, and none otherwise; the record has the first response that accepted, or a better copy of it; only a better copy replaces a response that waits. What counts as a better copy is an input here; `ike.rs` decides it. | `ike.rs` |
| `connection.rs` | When a SYN opens a new connection on the same ports: always after the end of the old one, and never for a repeated SYN. It joins an existing connection only if its side is new and nobody has sent data. The first packet of a side fixes its first sequence number and whether it is read from the start. | `tcp.rs` |

The proofs of `negotiation.rs` cover all events of one entry in the table of `ike.rs`. PQSee
forgets an entry a minute after its last message, and a repeated response then counts again.

The others cover one step. That `tcp.rs` calls the steps in the right order
and that a new connection starts with new parsers is outside them.

NIST publications enter through the protocols they adopt. NIST SP 800-52r2
prescribes TLS 1.3 as specified by RFC 8446, which RFC 9846 replaced in July 2026.
The certificates parsed through
`der.rs` are RFC 5280 X.509 certificates, and the PQSee catalogs identify
the NIST-standardized algorithms they carry (FIPS 203 ML-KEM, FIPS 204
ML-DSA, FIPS 205 SLH-DSA) by OID and key or signature size.

## What is proved

For each decoder, the specification states the exact relationship between
the input bytes and the result: every returned length or range is the
value the specification assigns to those bytes, `None` (or the drain
stopping point) is returned exactly when the input is truncated or carries
a form the production parser has always rejected (indefinite DER lengths,
multi-byte DER tags, four-byte SSH lengths that overrun the packet,
forward DNS compression pointers), and no indexing can panic. `der.rs`
states BER's definite-length rules, not DER's minimal-length subset
(X.690 §10.1): a length such as `82 00 05` is accepted, as the tolerant
Native reader intends, so the proofs establish where an element ends,
not that a certificate is valid DER. The two
buffering scans prove the drain points the stream parsers use: `consumed`
in `handshake.rs` counts exactly the whole handshake messages at the front
of the buffer, and `scan_tcp` in `dnsheader.rs` counts exactly the whole
length-prefixed DNS messages, reporting the too-short-message stop. The
crypto glue proves the encodings around the primitives: the
HKDF-Expand-Label `info` bytes, the packet-number length and unmasking,
the nonce XOR, and the version-to-salt selection. The salt specification
repeats the bytes as printed in RFC 9001, RFC 9369, and the drafts, apart
from the constants Cargo builds, so the proof checks the version ranges and
that the two transcriptions agree; whether those salts derive the right
keys is checked by the Appendix A vectors, not by Verus. The packet number
is proved as sent (1 to 4 bytes); reconstructing the full number (RFC 9000
Appendix A.3) is left out, as in Zeek, because Initial packet numbers fit
their encoding.

Behavior preservation was checked beyond the unit tests: production
callers route through the new decoders with semantics intact (including
Zeek 9's SSH length clamp, the odd cipher-length byte reuse in
ClientHello, and the DNS renderer's 1024-byte name cap, which stays
unverified in `dns.rs`), and differential probes compared each new
decoder against the pre-change inline logic it replaced on randomized and
structured inputs — 300,000 inputs for the framing wave and 200,000
iterations for the body, buffering, and crypto waves, all equal. Seven
functions once kept a proof-only copy beside the one Cargo built
(`handshake::consumed`, `dnsheader::scan_tcp`, `der::walk_children`,
`kexinit::next_name`, `expandlabel::info`, `dnsname::name_after`, and the
`quicsalt` table); each now exists once. The two whose shipped form changed,
the iterative `dnsname::name_after` (formerly proved in a recursive form)
and the inline `der::walk_children` (formerly built on `der::header`), agree
with the code they replaced on 3,000,000 randomized inputs. Seeded faults in
each merged loop and a one-byte change to a shipped salt all fail
verification. The full test suite (`cargo test`, including the RFC 9001,
RFC 9369, and draft-29 Appendix A QUIC vectors) passes.

## What is not proved

The cryptographic operations themselves — HKDF over SHA-256, AES-128
header protection, AES-GCM decryption, MD5 and SHA-256 digests — run in
the `hkdf`, `sha2`, `aes`, `aes-gcm`, and `md5` crates. Only the encodings
that feed them are verified here; the Appendix A vectors check the
composition end to end. Body semantics above the layout also stay with
callers: per-extension dispatch and logging, certificate storage and the
Zeek 9 cap of 100 certificates, SSH algorithm negotiation and name-list
policy (empty-name dropping, the 100-name cap), DNS name rendering and
record grouping, and X.509 field extraction over the verified element
steps. Two buffering loops remain caller glue: the SSH delivery loop,
whose per-packet steps (`declared_total`, `layout`) are verified but whose
version-exchange state machine is not, and the QUIC CRYPTO reassembler in
`udp.rs`, whose header accumulation uses the verified `declared_size`.
The [ReFlex stream proofs](../../ReFlex.md) cover a separate port of the
QUIC reassembler, TCP delivery and TLS handshake buffering. The SSLv2
record header that `tls.rs` accepts remains outside these checks.

## Comparison with Zeek's PQC handling

PQSee's capture parser ports Zeek's analyzers — same log fields, same
tables, same quirks — inside a standalone Rust binary that also reads
Zeek logs directly. The default output is PQSee's own (`Native`): the
fresh parser's best reading of the wire. `--zeek 9`
selects Zeek-compatible output instead, for deployments that ingest
Zeek logs. The parsers differ in scope and blind spots as follows.

| Aspect | Zeek 9 | PQSee (Native default) |
|---|---|---|
| TLS groups | `ec_curves` table in `consts.zeek` names MLKEM512/768/1024 (512–514) and the hybrids SecP256r1MLKEM768 (4587), X25519MLKEM768 (4588), SecP384r1MLKEM1024 (4589), curveSM2MLKEM768 (4590); logged as `ssl.curve` | same table ported to `zeek_names.rs` so `--zeek 9` output matches; catalog also names draft and vendor groups Zeek logs as `unknown-N` |
| TLS signature algorithms and certificates | `x509.log` fields come from OpenSSL: Zeek 9 on OpenSSL 3.5+ names ML-DSA/SLH-DSA keys and reports `EVP_PKEY_get_bits` (8 bits per public-key byte); Zeek 9 logs no key type or length for ML-KEM keys, and OpenSSL rejects certificates with non-minimal DER encodings | same OpenSSL-compatible naming ported (`oid_names.rs`, `x509.rs`), plus ML-KEM key naming, tolerant DER reading in Native mode, and size-based identification of unknown and composite signature OIDs in extended mode |
| SSH key exchange and host keys | `ssh.log` `kex_alg`/`host_key_alg` from the analyzer's capability negotiation; Zeek 9.0.2's binpac knows `mlkem*` exchanges but not FrodoKEM (`ssh_unknown_kex_algorithm`), so it logs no host key and infers no authentication outcome for FrodoKEM sessions | both behaviors reproduced by `--zeek`; Native mode and extended mode additionally parse the offers, host keys and authentication outcome of exchanges Zeek cannot, including ML-KEM and FrodoKEM |
| QUIC | the QUIC analyzer decrypts Initial packets (v1, v2, and drafts, each draft's salt) and feeds the TLS analyzer | same Initial decryption from pcap or live capture without running Zeek, through the verified `quicpn`/`quicsalt`/`expandlabel` glue |
| DNSSEC | `dns.log` carries RRSIG/DNSKEY/DS text inside answers; the signature algorithm is not logged | parses DNS wire format directly (UDP and TCP) and logs algorithm, private-algorithm names (RFC 4034 appendix A.1.1), and key/signature sizes |
| Unknown or private identifiers | logged as `unknown-N` or an OpenSSL name; older Zeek writes e.g. `X25519Kyber768Draft00` only where its table knows it | extended mode judges unlisted code points by protocol, code arc, and measured size — a 1,184-byte key share is ML-KEM-768 whether or not its code point is assigned yet |
| Offered vs negotiated | `ssl.log` curve is the server's choice; offered groups need the optional `ssl-log-ext` policy script | live view reports offered and observed algorithms per connection; the packet path logs negotiated fields as Zeek does |
| Verification | C++/Spicy analyzers, unverified | framing, body layout, drain scans, and crypto glue proved in Verus (this document); naming tables and log rendering remain unverified ports |

One consequence follows. PQSee deliberately reproduces Zeek's PQC
blind spots only with the compatibility flag `--zeek 9` — a FrodoKEM
session logging no authentication outcome under `--zeek 9` is Zeek-compatible output, not a PQSee bug. The
default Native output and extended mode remove those blind spots:
PQSee measures algorithm prevalence itself, across TLS, SSH, QUIC,
certificates, and DNSSEC, including identifiers no table names yet.

## Roadmap: extending the proof

Ordered by value per unit of proof effort. Every item follows the current
pattern: extract a pure `[u8]` step from the production parser, state the
RFC property, wire the caller through it, and differential-test against
the logic it replaces. Effort is S (days), M (one to two weeks of
iterations), or L (research-grade).

### Wave A — remaining input-facing steps

1. **Link and IP headers** (`decode.rs`, currently unverified and first
   in the pipeline): Ethernet/VLAN ethertype walk, IPv4 header fields
   (IHL, total length, fragmentation — RFC 791 §3.1), IPv6 fixed header
   (RFC 8200 §3), UDP/TCP header lengths. Pure offset steps; S–M.
2. **QUIC Initial header walker** (`udp.rs` long-header path): version,
   connection-ID lengths, token length skip, and the Length varint to the
   packet-number offset, composed from `varint` steps (RFC 9000 §17.2),
   plus a CRYPTO-frame header step for `frames_of` (RFC 9000 §19.6). M.
3. **pcap/pcapng framing** (`pcap.rs`): magic classification already sits
   behind `u32_at`; add record-header steps (timestamps, captured-length
   bound) and a block-length walk scan like `scan_tcp`. M.
4. **TLS extension bodies** (`tls.rs` `extension()` arms): SNI server-name
   list walk, supported-groups and signature-algorithms u16 lists, and
   the ServerKeyExchange field steps, each as tlsbody-style steps. M.
5. **Certificate-list scan**: the `certificate()` loop as a verified scan
   returning (count under the Zeek 9 cap of 100, bytes consumed), so the
   cap-and-break behavior is proved rather than transcribed. S–M.
6. **`record_layer()` decision**: the version-selection predicate as a
   pure function of the 5-byte head, prior layer, and direction,
   including the SSLv2 branches (legacy compatibility, not an IETF
   format — to be documented as such). S–M.

### Wave B — state machines and reassembly

7. **SSH delivery steps**: the version-exchange line scan (CR/LF search
   plus the LF-after-CR skip) as a pure step, and the KEXDH/GEX message
   body steps per RFC 4253 §7. The `deliver_inner` loop itself stays
   caller glue because it interleaves logging events. M.
8. **TCP segment acceptance** (`tcp.rs` `Endpoint::accept`). The ReFlex
   port proves contiguous delivery and permanent loss. A next step is to
   verify overlap trimming directly in the production parser.
9. **QUIC CRYPTO reassembly** (`udp.rs` `CryptoSink`). The ReFlex port
   models pending blocks as disjoint ranges and proves that earlier bytes
   win overlaps. Bringing those proofs into the production code remains
   open.

### Wave C — X.509 and DNS semantics

10. **OID arc decoding** (`oid_text`): base-128 arcs with u128 overflow
    rejection, as a dual-definition loop; the spec states arc values by
    fold over the body, and text formatting stays with the caller. M.
11. **Certificate times** (`asn1_time`): UTCTime/GeneralizedTime digit
    parsing to epoch seconds (RFC 5280 §4.1.2.5), with the
    days-from-civil arithmetic in spec form. M.
12. **Hostname verification** (`check_hostname`): the wildcard byte
    matcher (RFC 6125 §6.4) as a dual-definition loop. S–M.
13. **DNS name rendering**: the escaping rules of `name()` as a per-byte
    spec, which would also let the 1024-byte rendered cap be proved
    against `dnsname` offsets instead of trusted. M–L.

### Wave D — the cryptographic primitives, honestly bounded

14. **HKDF/AES-GCM remain crate code.** Writing `assume_specification`
    axioms for the `hkdf`/`aes-gcm` crates would move their correctness
    into the trusted base, not prove it; that trade should only be taken
    explicitly, labeled as assumption, never reported as verification.
    The realistic ceiling is the current one: every encoding and length
    rule around the calls proved (RFC 5869 §2.3 output-length bound,
    RFC 9001 §5.1 label tree), primitives in the TCB, Appendix A vectors
    as regression tests. Optional small win: prove the HMAC ipad/opad
    padding construction (RFC 2104 §2) around the `sha2` Digest calls. S.

### Wave E — process

15. **CI gate**: a workflow that downloads the pinned Verus release and
    runs `verify-verus.sh` on `dev/verus-tls` pull requests, so proofs
    cannot rot silently.
16. **Single copies** (done): the dual-definition modules now carry one
    function each, with loop invariants as `verus_spec` attributes, so the
    proof loop and the production loop cannot drift apart. New modules
    should follow the same pattern rather than add a `cfg(not(...))` copy.
17. **JSON string escaping** (`capture/json.rs`): the byte-classification
    table behind `push_string` as a spec step. S. (Float formatting in
    `dtoa.rs` is deliberately last: high cost, low parser risk.)

Items 1–6 close the remaining unaudited *input* surface; 10–13 close the
semantic gaps in the two richest body parsers; 7–9 are the stateful core
and should be attempted only with the step-wise pattern already
established, never by modeling whole connection state at once.

## Running the verification

Download the Verus release for your platform (the results below used
Verus 0.2026.12.13.c2ee748 with Rust 1.100.1; the module headers name the version
that first verified each), then from this directory:

```
./verify-verus.sh /path/to/verus
```

or run one module by hand:

```
verus --crate-type lib src/capture/tlsbody.rs
```

The script checks all nineteen modules. At the time of writing the total is
149 verified proof obligations (functions, lemmas, loops and constants) with 0 errors: `handshake` 5, `record` 2, `varint` 1,
`sshpacket` 2, `dnsheader` 6, `der` 4, `tlsbody` 4, `kexinit` 4,
`expandlabel` 2, `quicpn` 3, `quicsalt` 6, `dnsname` 7, `bounded` 19, `fragments` 24,
`dated` 23, `dnsside` 5, `connection` 10, `ikewire` 12, `negotiation` 10.

Modules with a verified loop start with
`#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]`: Verus checks
each file as its own crate, and an attribute on a loop needs that feature
there. Cargo never sets `verus_keep_ghost`, so the line has no effect in the
crate build.
