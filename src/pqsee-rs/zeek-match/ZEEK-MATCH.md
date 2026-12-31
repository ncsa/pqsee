# 1:1 matching test against Zeek 9

Design for a field-for-field equivalence test: for the same capture file,
PQSee in capture mode with `--zeek 9` must emit the same `ssl`, `ssh`, and
`x509` records as Zeek 9.0.x, modulo an explicit, minimal register of
known differences. This test pins only the compatibility personality:
PQSee's default output (no `--zeek` flag) is its own fresh reading of
the wire, which deliberately sees more than Zeek 9 in a few places —
ML-KEM certificate key names, certificates OpenSSL rejects, SSH
authentication outcomes for key exchanges Zeek's binpac does not know.
`--zeek 9` reproduces those blind spots; this harness always passes
`--zeek 9` explicitly. The test pins the Zeek-compatibility port the
same way `data/zeek-logs/zeek-9.0.2/` pins two captures by hand today,
and it is the acceptance test for the parser side of the Verus work in
`../VERUS.md`: the verified decoders feed naming and logging code that
only this test checks against the reference implementation.

Status: implemented as `run.sh` + `known-differences.json` in this
directory, with the comparator in `src/pqsee-tools` (`pqsee-tools
zeek-compare`). As of 2026-12-13, against Zeek 9.0.2 (OpenSSL 4.1.1):
smoke tier 12/12 in both profiles, full tier 391/391 in both profiles,
and the custom tier over the TLS/SSH/QUIC subset of the Zeek 9
repo's own test traces (`testing/btest/traces`, 130 captures) 130/130 —
each with zero unregistered diffs and zero stale entries. The custom
tier is where DTLS, SOCKS-tunnelled TLS and nonstandard-port STARTTLS
divergences are registered with evidence.

## Scope

In scope, compared exactly:

- `ssl.log` — version, cipher, curve, server name, history, established,
  resumed, certificate fingerprint lists, ALPN, SNI/issuer/subject fields
  Zeek 9 emits without policy scripts.
- `ssh.log` — version, client/server banners, cipher/MAC/compression/
  kex/host-key algorithms, host-key fingerprint, auth outcome and count.
- `x509.log` — subject, issuer, serial, version, key/sig algorithms and
  lengths, validity window, SANs, fingerprint.

Out of scope:

- `conn.log` and Zeek's other logs (`dns.log`, `files.log`, …): PQSee's
  capture mode does not claim them. Matching is over its three log kinds.
- Extended mode is a separate profile (`--profile extended`): Zeek runs
  with its `ssl-log-ext` policy script loaded so the legacy extension
  fields both sides emit are compared by value, and only `pqsee.*`
  fields are suppressed by register rule. Base fields must still match
  1:1 there too.
- Generating the corpus: inputs are the existing synthetic captures plus
  the real captures, whose cryptographic material is random per the
  dataset README. Both parsers are passive, so validity of the key
  exchanges does not matter; handshake fields, lengths, and certificates
  are what get compared.

## Reference environment

| Component | Pin | Why |
|---|---|---|
| Zeek | 9.0.x (`zeek --version` recorded; harness warns off the 9.x line) | the `--zeek 9` personality PQSee ports; 9.0.2 is the locally installed reference |
| OpenSSL (Zeek's) | ≥ 3.5 | X.509 algorithm naming and key sizes come from OpenSSL; ML-DSA/SLH-DSA names appear only from 3.5 (`EVP_PKEY_get_bits`), so an older Zeek build produces different `x509.log` strings legitimately |
| PQSee | built from this branch (`pqsee --version` recorded) | the parser under test |
| pqsee-tools | built from this branch (`src/pqsee-tools`) | the comparator (`zeek-compare`) and the stale-entry check (`zeek-stale`) |

The harness writes the versions of Zeek, PQSee and pqsee-tools into every report
directory, and the version of the `openssl` command, which can differ from the
OpenSSL that Zeek was built with.
A Zeek or OpenSSL upgrade that changes a string is a register/triage
event (below), never a silent test edit.

## Corpus tiers

Inputs live in `data/pqc-pcaps/` (391 captures, `index.csv` /
`expected.csv` describe each). Tiers reuse them unchanged:

- **smoke** (`smoke.txt`, 12 files): one representative per category —
  real mixed traffic, TLS 1.3 hybrid and pure ML-KEM groups over TCP and
  QUIC, a draft Kyber group, TLS 1.2 ML-DSA signature, ML-DSA-65 and
  unknown-OID certificates, ML-KEM SSH exchange and ML-DSA host key,
  a GRE-encapsulated exchange, and the standards profile. Runs in about
  a minute; the pre-push gate.
- **full**: every `.pcap`/`.pcapng` under `data/pqc-pcaps/`, including
  encapsulation variants (GRE, ERSPAN, Geneve, VXLAN, VLAN) and the
  cipher-suite sweep. Tens of minutes; the release gate.
- **custom**: explicit file list for triage (`run.sh <pcap>...`).

A stress tier of truncated captures is a documented extension, not part
of v1: generating head-truncated copies and expecting both parsers to
drop the same partial records exercises the buffering proofs at their
boundary. Add it when the basic tiers are green.

## Runner protocol

For each capture, in a fresh scratch directory:

```
zeek -C -r <pcap> LogAscii::use_json=T            # -> ssl/ssh/x509.log (JSON lines)
pqsee capture --zeek 9 -o <outdir> <pcap>         # default profile

# extended profile adds both sides:
zeek -C -r <pcap> LogAscii::use_json=T <path>/ssl-log-ext.zeek
pqsee capture --zeek 9 --extended -o <outdir> <pcap>
```

`run.sh` performs both runs, snapshots versions, and invokes
`pqsee-tools zeek-compare` per capture, keeping one JSON report per capture under
`zeek-match/results/<profile>-<tier>-<timestamp>/`. Zeek writes JSON with
the same field names and flattening (`id.orig_h` etc.) PQSee emits, so no
schema translation layer is needed; both sides omit unset fields.

## Matching and normalization

Records are matched within each log kind by connection 5-tuple
(`id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`), in `ts` order when a
tuple repeats; `x509.log` records match by `fingerprint`. Normalization
is deliberately near zero — that is the point of 1:1:

- `uid` is excluded (each side generates its own; observed different on
  every capture while all other fields matched).
- File-analyzer IDs (`*_fuids`) would be excluded by pattern if either
  side emitted them; Zeek 9.0.2's JSON `ssl`/`x509` logs emit none
  (checked on the smoke corpus), so today they are compared like any
  other field and would fail loudly until registered with evidence.
- `ts` is compared exactly as parsed floats. On the captures checked so
  far both sides emit the identical value (connection-start time); if a
  future capture shows sub-microsecond disagreement it enters the
  register as a tolerance rule with evidence, not as a silent rounding.
- Unset fields are absent on both sides and compare equal; a field
  present on one side only is a diff like any other.

## Field policy and the register

Every non-excluded field must be deep-equal. Deviations are allowed only
through `known-differences.json`, whose entries are typed:

- `field` / `field_pattern` / `field_prefix` — suppress named fields
  (uid, `*_fuids`, `pqsee.*` in the extended profile only).
- `missing_record` — a whole record may be absent on one side under a
  stated condition (currently: STARTTLS `ssl` records in the default
  profile, keyed by the destination-port table `tcp.rs` uses for
  upgrades, since PQSee parses STARTTLS only under `--extended` while
  Zeek logs it by default; DTLS and SOCKS-tunnelled TLS in the custom
  tier). Conditions are `resp_p_in`, `field_in`, `field_prefix`,
  `field_absent`, and `any_of` combinations of those. When an `ssl`
  record is suppressed this way, the `x509` records in its certificate
  chain inherit the same entry (the cert cascade): `x509.log` carries
  no connection fields to key a condition on, but the `ssl` record
  names the chain fingerprints. Entries may also be scoped by
  `tiers`, so custom-tier-only divergences (Zeek repo traces) do not
  go stale in the smoke/full tiers.

Seeded register (each entry carries its evidence; see the JSON):

| ID | Scope | Evidence |
|---|---|---|
| KD-uid | all logs | uid differs on every capture checked; everything else equal |
| KD-starttls-default | ssl, dst port in STARTTLS table, default profile | `real-handshakes.pcap`: Zeek logs 2 STARTTLS records (2525, 1110) PQSee default omits, `--extended` logs identically |
| KD-starttls-extended-greeting | ssl records only PQSee logs, `pqsee.starttls` set, extended profile | greeting-detected upgrades on nonstandard ports (IMAP 1143, FTP 2121 in `real-handshakes.pcap`) fire in PQSee extended mode but not in Zeek's STARTTLS analyzers |
| KD-pqsee-fields | `pqsee.*`, extended profile | by design; appearance in default profile fails |
| KD-dtls | ssl records with `version` prefix `DTLS`, plus version-less DTLS 1.3 records on port 11111; custom tier | Zeek logs DTLS ssl/x509 records; PQSee's fresh parser scope is TLS over TCP plus QUIC — DTLS over UDP not yet parsed (Zeek traces `tls/dtls*.pcap`, `tls/webrtc-stun.pcap`) |
| KD-socks-tunnel | ssl records to port 1080 with `TLS*` version; custom tier, default profile | Zeek logs TLS inside SOCKS5 CONNECT because its SOCKS analyzer forwards the stream; PQSee does not unwrap SOCKS (`socks-with-ssl.pcap`) |
| KD-starttls-nonstandard-port | ssl records to port 15432; custom tier, default profile | PostgreSQL SSLRequest on 15432: Zeek upgrades on any port, PQSee's default STARTTLS table lists 5432 only (`postgresql/psql-aws-ssl-require-15432.pcap`) |

Register hygiene is part of the tier verdict: an entry applicable to
the profile that suppressed nothing anywhere in the tier is **stale**
and fails the tier (per-capture verdicts ignore staleness, since most
entries legitimately apply to only a few captures), so the register
cannot silently accumulate dead excuses, and every suppression is
printed with its ID.

## Pass criteria and report

A capture passes iff the comparator reports zero unregistered diffs.
The tier passes iff every capture passes and no register entry is
stale. The per-capture report (`results/.../<capture>.json`) records
counts per log kind, every diff with its register ID or `UNREGISTERED`,
the register entries it used, and the verdict; `versions.txt` pins Zeek, OpenSSL, and PQSee. Exit code
is non-zero on any failure. The run summary prints one line per capture
so CI logs stay readable.

## Triage workflow for a new diff

1. Reproduce on the single capture (`run.sh <pcap>`), read the JSON diff.
2. Tie-break with `tshark` field extraction on the same bytes: it decides
   whether Zeek or PQSee read the packet correctly.
3. Classify: PQSee bug (fix parser, keep test), Zeek-version drift
   (record versions, update register with evidence), or intended
   divergence (add register entry with the code reference that causes it,
   e.g. a `--zeek 9` table quirk). Never edit expected output to match.
4. Re-run smoke, then full before merging the fix.

## Limitations

- Synthetic captures use random keys and signatures; equivalence is about
  parsing and naming, not cryptographic validity — both sides are
  passive and neither verifies these handshakes.
- Zeek's analyzer selection is DPD plus ports; PQSee mirrors the port and
  greeting logic. A capture on an unusual port could legitimately arm
  different analyzers on the two sides; such a case is triaged as a
  register entry with the port evidence, which is why the STARTTLS entry
  is port-keyed.
- QUIC in the default profile matches on the captures checked (Initial
  decryption, `established:false`); the extended profile additionally
  logs PQSee's QUIC records where Zeek's analyzer stays silent on
  incomplete handshakes — watch for that in full-tier QUIC categories.
- The harness compares PQSee's *capture* personality. `analyze` reports
  and the community export are PQSee-only surfaces with their own tests.

## IKEv2

Zeek 9 has no parser for IKE, so `--zeek 9` writes no `ike` log and the test above does
not cover it. The folder `ike` has a separate test of the `ike` log that `--extended`
writes. It has two references:

- Zeek 9 with the package [zeek-spicy-ipsec](https://github.com/corelight/zeek-spicy-ipsec)
  from Corelight, a parser written in Spicy. `ike.zeek` prints what it reads in each message.
- tshark, with its own IKE dissector.

Both give messages. `compare.py` pairs them into negotiations by the rules of RFC 7296,
without code from PQSee: a response belongs to the last request that has a key for the
method it takes, in any order of the packets. As PQSee does, it waits one second for the rest
of an exchange, and takes the same exchange a minute after its last message as a new one. The script compares the time, the addresses and ports, the key exchanges, the cipher and its
key length, the PRF, the integrity algorithm, the sizes of both keys, and the support for
preshared keys and for additional key exchanges.

```sh
git clone https://github.com/corelight/zeek-spicy-ipsec
cd zeek-spicy-ipsec/analyzer
spicyz -o ../ipsec.hlto analyzer.spicy zeek_analyzer.spicy analyzer.evt
cd ../..
python3 ike/generate.py random.pcap 2000 1
python3 ike/generate.py cut.pcap 2000 1 cut
python3 ike/compare.py "$(command -v pqsee)" zeek-spicy-ipsec zeek-spicy-ipsec/ipsec.hlto ../../../data/ikev2-pcaps/*.pcap random.pcap cut.pcap
```

As of 2026-12-31, with Zeek 9.0.2, revision `b659153` of the package and tshark 5.0.1, the
records were the same in all of these:

| Captures | Records |
|---|---:|
| 9 of strongSwan 6.1.0, in `data/ikev2-pcaps` | 8 |
| 27 public ones, from the tests of Wireshark, tcpdump and the package | 11 |
| 3 random ones, 6,000 negotiations with refusals, repeated, missing and reordered messages, NAT and IPv6 | 5,723 |
| 3 random ones like these, with half of the packets cut off (seeds 1 to 3) | 4,672 |

Of the public captures, 16 give no record: they have IKEv1, IKE over TCP, only a part of
an exchange, or damaged messages. In two captures with damaged messages, the package gives
no event for messages that it cannot read to the end (5 of 6, and 1 of 1). There, only
tshark is the reference. The public captures are not in the repository.

In the captures with cut-off packets, tshark is the reference too, and the script uses only
the messages that are whole. Where an exchange has no whole response, it checks the time and
the addresses of the record. Where the request could be one that was cut off, it leaves out
the fields of the request.

To check that the comparison can fail, we broke the parser in four ways: transform type 12
left out, another number for USE_PPK_INT, another attribute for the key length, and four
bytes more in the size of the key. It reported each one, with both references.

How PQSee handles the order of the messages is also proved and tested separately, see [ReFlex.md](../../../ReFlex.md).
