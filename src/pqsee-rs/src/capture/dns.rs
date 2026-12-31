//! DNSSEC signature algorithms in DNS responses, for extended mode.
//!
//! Zeek's dns.log gives the algorithm number of DNSKEY and DS records only as
//! text inside `answers` ("DNSKEY 13", "DS 13 2") and does not log the
//! algorithm of an RRSIG record, which is the signature itself. This parser
//! reads DNS responses on UDP and TCP ports 53 and 5353 and writes a `dnssec`
//! log: one record per message, record type, zone and algorithm, with the largest key
//! or signature seen. The size tells a post-quantum signature from a
//! classical one even when its algorithm number is private or unassigned.
//!
//! * RRSIG (46): the algorithm, the signer's zone and the signature size.
//! * DNSKEY (48) and CDNSKEY (60): the algorithm, the flags and the key size.
//! * DS (43) and CDS (59): the algorithm and the digest type.
//! * Algorithms 253 (PRIVATEDNS) and 254 (PRIVATEOID) name the real algorithm
//!   at the start of the key and the signature, as a domain name or an OID
//!   (RFC 4034, appendix A.1.1); it is logged as `private_algorithm`.
//!
//! Only responses are read. A truncated or damaged message yields the
//! records before the damage.

use std::collections::BTreeMap;
use std::io;

use super::decode::Segment;
use super::json::JsonLine;
use super::tcp::{key, uid, Analyzer};
use super::x509::oid_text;
use super::livestats::{Source, Wire};
use super::{ConnInfo, Ctx, Kind, Sink};
use crate::extended::Named;

pub(crate) const DNS_PORT: u16 = 53;

/// Ports whose traffic is read as DNS: 53, and 5353 (multicast DNS, the same
/// wire format), as Zeek's DNS analyzer does. A resolver that runs without
/// root often listens on 5353.
pub(crate) fn is_dns_port(port: u16) -> bool {
    matches!(port, DNS_PORT | 5353)
}
/// Whether a TCP stream from one side starts with a DNS message: `None` while `h` is too short to
/// tell. A message has a length, an ID, flags that show a query or a response, and a question count.
pub(crate) fn dns_start(h: &[u8], from_client: bool) -> Option<bool> {
    let header = h.iter().enumerate().take(8).all(|(i, &b)| match i {
        1 => u16::from_be_bytes([h[0], b]) >= 12,
        4 => (b & 0x80 == 0) == from_client && (b >> 3) & 0x0F <= 6,
        5 => b & 0x40 == 0,
        6 => b == 0,
        7 => b <= 1,
        _ => true,
    });
    if header && h.len() < 8 { None } else { Some(header) }
}
const TYPE_DS: u16 = 43;
const TYPE_RRSIG: u16 = 46;
const TYPE_DNSKEY: u16 = 48;
const TYPE_CDS: u16 = 59;
const TYPE_CDNSKEY: u16 = 60;
const PRIVATEDNS: u8 = 253;
const PRIVATEOID: u8 = 254;
/// More resource records than one 64 KiB message can hold.
const MAX_RECORDS: usize = 8192;
const MAX_POINTERS: usize = 64;

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// A domain name at `at`, following compression pointers. Returns the name
/// in lower case without the trailing dot ("." for the root) and the offset
/// after the name where it was written.
fn name(message: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut text = String::new();
    let mut after = None;
    let mut pointers = 0;
    loop {
        let length = usize::from(*message.get(at)?);
        match length >> 6 {
            0 if length == 0 => {
                at += 1;
                break;
            }
            0 => {
                let label = message.get(at + 1..at + 1 + length)?;
                if !text.is_empty() {
                    text.push('.');
                }
                for &b in label {
                    match b {
                        b'.' | b'\\' => {
                            text.push('\\');
                            text.push(char::from(b));
                        }
                        0x21..=0x7E => text.push(char::from(b.to_ascii_lowercase())),
                        _ => text.push_str(&format!("\\{b:03}")),
                    }
                }
                if text.len() > 1024 {
                    return None;
                }
                at += 1 + length;
            }
            3 => {
                let target = usize::from(be16(message, at)? & 0x3FFF);
                after.get_or_insert(at + 2);
                pointers += 1;
                // A pointer must go backwards; this also ends loops.
                if pointers > MAX_POINTERS || target >= at {
                    return None;
                }
                at = target;
            }
            _ => return None,
        }
    }
    if text.is_empty() {
        text.push('.');
    }
    Some((text, after.unwrap_or(at)))
}

/// The algorithm a PRIVATEDNS or PRIVATEOID key or signature names, and the
/// length of that name: the key or the signature itself follows it.
fn private_algorithm(algorithm: u8, data: &[u8]) -> Option<(String, usize)> {
    match algorithm {
        PRIVATEDNS => name(data, 0).filter(|(text, _)| text != "."),
        PRIVATEOID => {
            let length = usize::from(*data.first()?);
            Some((oid_text(data.get(1..1 + length)?)?, 1 + length))
        }
        _ => None,
    }
}

/// Splits a private algorithm's name from the key or signature that follows it.
fn without_name(algorithm: u8, data: &[u8]) -> (Option<String>, usize) {
    match private_algorithm(algorithm, data) {
        Some((text, used)) => (Some(text), data.len().saturating_sub(used)),
        None => (None, data.len()),
    }
}

pub(crate) fn rrtype_name(rrtype: u16) -> Option<&'static str> {
    Some(match rrtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        TYPE_DS => "DS",
        TYPE_RRSIG => "RRSIG",
        47 => "NSEC",
        TYPE_DNSKEY => "DNSKEY",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        TYPE_CDS => "CDS",
        TYPE_CDNSKEY => "CDNSKEY",
        64 => "SVCB",
        65 => "HTTPS",
        252 => "AXFR",
        255 => "ANY",
        257 => "CAA",
        _ => return None,
    })
}

/// What one log record merges: (record type, zone, algorithm, DNSKEY flags
/// or DS digest type, private algorithm).
type Group = (u16, String, u8, Option<u16>, Option<String>);

#[derive(Default)]
struct Seen {
    records: u64,
    /// The largest key (DNSKEY) or signature (RRSIG), in bytes.
    bytes: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Parsed {
    pub query: Option<(String, u16)>,
    pub rcode: u8,
    /// (group, records, largest key or signature in bytes), sorted.
    pub groups: Vec<(Group, u64, usize)>,
    /// The start of the first RRSIG: type covered, algorithm, labels and original TTL.
    pub rrsig: Option<[u8; 8]>,
}

/// Parses a DNS response. `None` when the bytes are not a DNS response.
pub(crate) fn parse(message: &[u8]) -> Option<Parsed> {
    let (flags, qd, an, ns, ar) = super::dnsheader::header(message)?;
    // A response to a standard query.
    if flags & 0x8000 == 0 || (flags >> 11) & 0x0F != 0 {
        return None;
    }
    let counts = [usize::from(qd), usize::from(an), usize::from(ns), usize::from(ar)];
    if counts[0] > 4 {
        return None;
    }
    let mut at = 12;
    let mut query = None;
    for _ in 0..counts[0] {
        let next = super::dnsname::name_after(message, at)?;
        let (text, _) = name(message, at)?;
        let qtype = be16(message, next)?;
        be16(message, next + 2)?;
        query.get_or_insert((text, qtype));
        at = next + 4;
    }
    let mut seen: BTreeMap<Group, Seen> = BTreeMap::new();
    let mut rrsig = None;
    let total = (counts[1] + counts[2] + counts[3]).min(MAX_RECORDS);
    for _ in 0..total {
        // A cut-off message keeps the records before the cut.
        let Some((owner, _)) = name(message, at) else { break };
        let Some(next) = super::dnsname::name_after(message, at) else { break };
        let Some((rrtype, _, start, after)) = super::dnsname::rr_at(message, next) else { break };
        let rdata = &message[start..after];
        at = after;
        let (group, bytes): (Group, usize) = match rrtype {
            TYPE_DNSKEY | TYPE_CDNSKEY if rdata.len() >= 4 => {
                let (private, bytes) = without_name(rdata[3], &rdata[4..]);
                ((rrtype, owner, rdata[3], be16(rdata, 0), private), bytes)
            }
            TYPE_DS | TYPE_CDS if rdata.len() >= 4 => ((rrtype, owner, rdata[2], Some(u16::from(rdata[3])), None), 0),
            TYPE_RRSIG if rdata.len() >= 18 => {
                // The signer's name is not compressed, but resolve pointers anyway.
                let Some((signer, end)) = name(message, start + 18) else { continue };
                let Some(signature) = message.get(end..at) else { continue };
                let (private, bytes) = without_name(rdata[2], signature);
                rrsig.get_or_insert([rdata[0], rdata[1], rdata[2], rdata[3], rdata[4], rdata[5], rdata[6], rdata[7]]);
                ((rrtype, signer, rdata[2], None, private), bytes)
            }
            _ => continue,
        };
        let entry = seen.entry(group).or_default();
        entry.records += 1;
        entry.bytes = entry.bytes.max(bytes);
    }
    Some(Parsed {
        query,
        rcode: super::dnsheader::rcode(flags),
        groups: seen.into_iter().map(|(group, seen)| (group, seen.records, seen.bytes)).collect(),
        rrsig,
    })
}

/// Parses one DNS message and logs its DNSSEC records. Returns false when
/// the bytes are not a DNS response.
pub(crate) fn message(ctx: &mut Ctx, transport: &'static str, data: &[u8]) -> io::Result<bool> {
    let Some(parsed) = parse(data) else { return Ok(false) };
    for ((rrtype, zone, algorithm, detail, private), records, bytes) in &parsed.groups {
        let mut line = JsonLine::new();
        ctx.conn.header(&mut line, ctx.now);
        line.str("proto", transport);
        if let Some((query, qtype)) = &parsed.query {
            line.str("query", query);
            line.int("qtype", i128::from(*qtype));
            if let Some(text) = rrtype_name(*qtype) {
                line.str("qtype_name", text);
            }
        }
        line.int("rcode", i128::from(parsed.rcode));
        line.str("rrtype", rrtype_name(*rrtype).unwrap_or("?"));
        line.str("zone", zone);
        line.int("algorithm", i128::from(*algorithm));
        if let Some(private) = private {
            line.str("private_algorithm", private);
        }
        line.int("records", i128::from(*records));
        match (*rrtype, detail) {
            (TYPE_DNSKEY | TYPE_CDNSKEY, Some(flags)) => {
                line.int("flags", i128::from(*flags));
                line.int("key_bytes", *bytes as i128);
            }
            (TYPE_DS | TYPE_CDS, Some(digest)) => line.int("digest_type", i128::from(*digest)),
            (TYPE_RRSIG, _) => line.int("signature_bytes", *bytes as i128),
            _ => {}
        }
        ctx.sink.write(Kind::Dnssec, ctx.now, &line)?;
    }
    if let Some(bytes) = &parsed.rrsig {
        ctx.sink.wire(Wire { source: Source::DnsSignature, client: false, algorithm: Named::Dnssec(u32::from(bytes[2])), name: "", bytes });
    }
    Ok(true)
}

/// DNS over UDP: every datagram from port 53 is one response.
#[derive(Default)]
pub(crate) struct DnsUdp {
    seen: u64,
}

impl DnsUdp {
    pub fn datagram(&mut self, ts: f64, seg: &Segment, sink: &mut Sink) -> io::Result<()> {
        if !is_dns_port(seg.sport) {
            return Ok(());
        }
        let info = ConnInfo {
            uid: uid(self.seen, &key(seg.src, seg.sport, seg.dst, seg.dport), ts),
            orig_h: seg.dst,
            orig_p: seg.dport,
            resp_h: seg.src,
            resp_p: seg.sport,
        };
        self.seen += 1;
        let mut ctx = Ctx { now: ts, conn: &info, sink, size: 0 };
        message(&mut ctx, "udp", seg.payload).map(|_| ())
    }
}

/// DNS over TCP: each message follows a two-byte length (RFC 1035, 4.2.2).
#[derive(Default)]
pub(crate) struct DnsTcp {
    buffers: [Vec<u8>; 2],
    stopped: bool,
}

impl Analyzer for DnsTcp {
    fn deliver(&mut self, ctx: &mut Ctx, is_orig: bool, data: &[u8]) -> io::Result<()> {
        if self.stopped {
            return Ok(());
        }
        let buffer = &mut self.buffers[usize::from(is_orig)];
        buffer.extend_from_slice(data);
        // Verified drain point: the whole messages this call will process.
        let consumed = super::dnsheader::scan_tcp(buffer).0;
        let mut at = 0;
        while let Some(length) = super::dnsheader::tcp_length(&buffer[at..]) {
            // Shorter than a header: this stream is not DNS.
            if length < 12 {
                self.stopped = true;
                break;
            }
            let Some(body) = buffer.get(at + 2..at + 2 + length) else { break };
            // Queries from the client are skipped; responses are parsed.
            if !is_orig && !message(ctx, "tcp", body)? {
                self.stopped = true;
                break;
            }
            at += 2 + length;
        }
        if self.stopped {
            self.buffers = [Vec::new(), Vec::new()];
        } else {
            self.buffers[usize::from(is_orig)].drain(..consumed);
        }
        Ok(())
    }

    fn finish(&mut self, _ctx: &mut Ctx) -> io::Result<()> {
        Ok(())
    }

    fn active(&self) -> bool {
        !self.stopped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in text.split('.').filter(|l| !l.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn record(owner: &[u8], rrtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut out = owner.to_vec();
        out.extend_from_slice(&rrtype.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 14, 16]);
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    fn response(question: (&str, u16), answers: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x84, 0x00, 0, 1];
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&wire(question.0));
        out.extend_from_slice(&question.1.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        for answer in answers {
            out.extend_from_slice(answer);
        }
        out
    }

    fn rrsig(covered: u16, algorithm: u8, signer: &str, signature: &[u8]) -> Vec<u8> {
        let mut rdata = covered.to_be_bytes().to_vec();
        rdata.extend_from_slice(&[algorithm, 2, 0, 0, 14, 16, 0, 0, 0, 2, 0, 0, 0, 1, 0x30, 0x39]);
        rdata.extend_from_slice(&wire(signer));
        rdata.extend_from_slice(signature);
        rdata
    }

    #[test]
    fn names_follow_pointers_and_reject_loops() {
        let mut message = vec![0u8; 12];
        message.extend_from_slice(&wire("Example.EDU"));
        let pointer_at = message.len();
        message.extend_from_slice(&[3, b'w', b'w', b'w', 0xC0, 12]);
        assert_eq!(name(&message, 12), Some(("example.edu".into(), 25)));
        assert_eq!(name(&message, pointer_at), Some(("www.example.edu".into(), pointer_at + 6)));
        assert_eq!(name(&[0], 0), Some((".".into(), 1)));
        // A pointer to itself, and a label that runs off the end.
        assert_eq!(name(&[0xC0, 0x00], 0), None);
        assert_eq!(name(&[5, b'a'], 0), None);
        assert_eq!(name(&[1, 0x07, 1, b'.', 0], 0), Some(("\\007.\\.".into(), 5)));
    }

    #[test]
    fn reads_dnskey_ds_and_rrsig() {
        // The answers' owner is a pointer to the question name.
        let owner = [0xC0, 12];
        let mut dnskey = vec![1, 1, 3, 18];
        dnskey.extend_from_slice(&[0xAB; 1312]);
        let mut zsk = vec![1, 0, 3, 18];
        zsk.extend_from_slice(&[0xCD; 1312]);
        let message = response(
            ("pq.example.edu", TYPE_DNSKEY),
            &[
                record(&owner, TYPE_DNSKEY, &dnskey),
                record(&owner, TYPE_DNSKEY, &zsk),
                record(&owner, TYPE_RRSIG, &rrsig(TYPE_DNSKEY, 18, "pq.example.edu", &[7; 2420])),
                record(&owner, TYPE_RRSIG, &rrsig(1, 18, "pq.example.edu", &[7; 2420])),
                record(&owner, TYPE_DS, &[0x30, 0x39, 13, 2, 1, 2, 3, 4]),
                record(&owner, 1, &[192, 0, 2, 1]),
            ],
        );
        let parsed = parse(&message).unwrap();
        assert_eq!(parsed.query, Some(("pq.example.edu".into(), TYPE_DNSKEY)));
        let zone = || "pq.example.edu".to_string();
        assert_eq!(
            parsed.groups,
            vec![
                ((TYPE_DS, zone(), 13, Some(2), None), 1, 0),
                ((TYPE_RRSIG, zone(), 18, None, None), 2, 2420),
                ((TYPE_DNSKEY, zone(), 18, Some(256), None), 1, 1312),
                ((TYPE_DNSKEY, zone(), 18, Some(257), None), 1, 1312),
            ]
        );
    }

    #[test]
    fn private_algorithms_are_named() {
        // PRIVATEOID: a length byte and the OID 1.3.9999.3.6 (Falcon-512 in OQS).
        let mut key = vec![1, 1, 3, PRIVATEOID, 5, 0x2B, 0xCE, 0x0F, 0x03, 0x06];
        key.extend_from_slice(&[0; 897]);
        let mut signature = wire("falcon512.example.org");
        signature.extend_from_slice(&[0; 666]);
        let message = response(
            ("example.org", TYPE_DNSKEY),
            &[
                record(&wire("example.org"), TYPE_DNSKEY, &key),
                record(&wire("example.org"), TYPE_RRSIG, &rrsig(TYPE_DNSKEY, PRIVATEDNS, "example.org", &signature)),
            ],
        );
        let parsed = parse(&message).unwrap();
        assert_eq!(parsed.groups[0].0 .4.as_deref(), Some("falcon512.example.org"));
        assert_eq!(parsed.groups[1].0 .4.as_deref(), Some("1.3.9999.3.6"));
        // The sizes are those of the signature and of the key, without the name before them.
        assert_eq!((parsed.groups[0].2, parsed.groups[1].2), (666, 897));
    }

    #[test]
    fn queries_and_cut_off_messages() {
        let owner = wire("example.edu");
        let mut message = response(("example.edu", 1), &[record(&owner, TYPE_DS, &[0, 1, 8, 2, 9]), record(&owner, TYPE_DS, &[0, 1, 15, 4, 9])]);
        let whole = parse(&message).unwrap();
        assert_eq!(whole.groups.len(), 2);
        // Cut inside the second record: the first one is kept.
        message.truncate(message.len() - 3);
        assert_eq!(parse(&message).unwrap().groups.len(), 1);
        // A query (QR clear) and a short datagram are not responses.
        message[2] = 0x01;
        assert_eq!(parse(&message), None);
        assert_eq!(parse(&[0; 11]), None);
    }
}
