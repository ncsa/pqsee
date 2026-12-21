//! UDP connections and Zeek's QUIC analyzer (`analyzer/protocol/quic`), which
//! hands the TLS ClientHello and ServerHello inside QUIC Initial packets to
//! the SSL analyzer. Zeek logs these handshakes in ssl.log, with
//! `established` false and an `ssl_history` such as "Cs".
//!
//! * Connections: the first datagram's sender is the originator, unless its
//!   source port is a likely UDP server port and the destination port is not.
//!   A connection ends after 60 s without datagrams.
//! * The analyzer starts when the responder port is 443, 784 or 853. Zeek 9
//!   (and extended mode) also starts it through `dpd_quic_initial` and
//!   `dpd_quic_v2_initial`. Unlike Zeek, a connection on another port is
//!   tracked only from its first matching datagram, so datagrams before it
//!   are not replayed.
//! * Each datagram is a sequence of packets, parsed as `QUIC.spicy` does.
//!   Client Initials are decrypted with keys from the DCID of the client's
//!   first decrypted Initial, server Initials once that DCID is known, and
//!   each direction only until its first handshake message is complete. A
//!   Retry resets the keys and restarts the SSL analyzer; the connection
//!   keeps its ssl.log record.
//! * CRYPTO frames are reassembled with old data winning overlaps. The first
//!   handshake message of each direction reaches the SSL analyzer wrapped in
//!   one TLS 1.2 handshake record.
//! * A parse error ends the datagram and disables the analyzer while the
//!   connection has carried at most 10 KiB (`DPD::ignore_violations_after`).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::io;

use super::decode::Segment;
use super::quic::{InitialKeys, VERSION_2};
use super::tcp::{key, uid, Analyzer, Key};
use super::tls::Tls;
use super::{ConnInfo, Ctx, Features, Sink, ZeekVersion};

const INACTIVITY_TIMEOUT: f64 = 60.0;
/// The most QUIC connections tracked at once; past this, the least recently
/// active one ends early, as if it had timed out.
const MAX_FLOWS: usize = 1_000_000;
const QUIC_PORTS: [u16; 3] = [443, 784, 853];
/// UDP `likely_server_ports` of Zeek 8.0 and 9.0 with their default scripts.
const LIKELY_SERVER_PORTS_V8: &[u16] =
    &[53, 67, 88, 123, 137, 161, 162, 389, 443, 514, 1812, 2123, 2152, 3389, 3544, 4789, 5060, 5072, 5353, 5355, 6081, 20000];
const LIKELY_SERVER_PORTS_V9: &[u16] = &[
    53, 67, 88, 123, 137, 161, 162, 389, 443, 514, 1812, 2123, 2152, 3389, 3544, 4011, 4754, 4789, 5060, 5072, 5353, 5355,
    6081, 20000,
];
const IGNORE_VIOLATIONS_AFTER: u64 = 10 * 1024;
/// RFC 8446's record limit: Zeek's bound on a handshake message and, in
/// Zeek 9, on the CRYPTO stream range.
const MAX_CRYPTO_DATA_SIZE: u64 = (1 << 14) + 256;
const MAX_INITIAL_PAYLOAD: u64 = 10_000;

/// Versions `QUIC.spicy` parses; any other version is a parse error.
fn spicy_version(version: u32) -> bool {
    matches!(
        version,
        0xff00_0016..=0xff00_0022 | 0xface_b001 | 0xface_b002 | 0xface_b00e | 0xface_b011..=0xface_b013 | 0x0000_0001 | VERSION_2
    )
}

/// `dpd_quic_initial` and `dpd_quic_v2_initial` (Zeek 9's `quic/dpd.sig`).
fn dpd_signature(payload: &[u8]) -> bool {
    match payload {
        [first, 0, 0, 0, 1, ..] => (0xc0..=0xcf).contains(first),
        [first, 0x6b, 0x33, 0x43, 0xcf, ..] => (0xd0..=0xdf).contains(first),
        _ => false,
    }
}

/// Why parsing a datagram stopped early.
enum Stop {
    /// Spicy threw, or decryption failed: an analyzer violation.
    Violation,
    Io(io::Error),
}

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Self {
        Stop::Io(e)
    }
}

type Parse<T> = Result<T, Stop>;

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader { data, at: 0 }
    }

    fn is_empty(&self) -> bool {
        self.at >= self.data.len()
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.at).copied()
    }

    fn take(&mut self, n: u64) -> Parse<&'a [u8]> {
        let end = usize::try_from(n).ok().and_then(|n| self.at.checked_add(n)).filter(|e| *e <= self.data.len());
        let end = end.ok_or(Stop::Violation)?;
        let out = &self.data[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Parse<u8> {
        Ok(self.take(1)?[0])
    }

    /// A `VariableLengthInteger` (RFC 9000 §16), decoded by the verified
    /// `varint` module.
    fn varint(&mut self) -> Parse<u64> {
        let (value, consumed) = super::varint::decode(&self.data[self.at..]).ok_or(Stop::Violation)?;
        self.at += consumed;
        Ok(value)
    }
}

/// A Spicy sink (`ReassemblerPolicy::First`, auto-trim) connected to a
/// `CryptoSinkUnit`, which forwards the first handshake message.
#[derive(Default)]
struct CryptoSink {
    /// Bytes delivered in order so far: `|sink|`.
    delivered: u64,
    /// Out-of-order data by offset, not overlapping.
    pending: BTreeMap<u64, Vec<u8>>,
    header: Vec<u8>,
    /// The handshake message length plus its 4-byte header, once known.
    length: u64,
    forwarded: u64,
    finished: bool,
}

impl CryptoSink {
    /// `crypto_sink.write(data, offset)`. Bytes for the SSL analyzer are
    /// appended to `out`, also when the unit then fails.
    fn write(&mut self, offset: u64, data: &[u8], out: &mut Vec<u8>) -> Result<(), ()> {
        let end = offset.saturating_add(data.len() as u64);
        if data.is_empty() || end <= self.delivered {
            return Ok(());
        }
        // Keep only bytes no earlier write covered.
        let mut at = offset.max(self.delivered);
        while at < end {
            if let Some((o, d)) = self.pending.range(..=at).next_back() {
                let upper = o + d.len() as u64;
                if upper > at {
                    at = upper;
                    continue;
                }
            }
            let stop = self.pending.range(at..).next().map_or(end, |(o, _)| (*o).min(end));
            self.pending.insert(at, data[(at - offset) as usize..(stop - offset) as usize].to_vec());
            at = stop;
        }
        while let Some(chunk) = self.pending.remove(&self.delivered) {
            self.delivered += chunk.len() as u64;
            self.deliver(&chunk, out)?;
        }
        Ok(())
    }

    /// The `CryptoSinkUnit` grammar.
    fn deliver(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<(), ()> {
        // A large flow can keep sending fragments after a violation. Never
        // forward body bytes if the record header was rejected.
        if self.finished || self.length > MAX_CRYPTO_DATA_SIZE {
            return Err(());
        }
        while self.header.len() < 4 {
            let Some((&b, rest)) = data.split_first() else { return Ok(()) };
            self.header.push(b);
            data = rest;
        }
        if self.length == 0 {
            self.length = super::handshake::declared_size(&self.header).ok_or(())? as u64;
            if self.length > MAX_CRYPTO_DATA_SIZE {
                return Err(());
            }
            out.extend_from_slice(&[0x16, 0x03, 0x03]);
            out.extend_from_slice(&(self.length as u16).to_be_bytes());
            out.extend_from_slice(&self.header);
        }
        let take = ((self.length - 4 - self.forwarded) as usize).min(data.len());
        out.extend_from_slice(&data[..take]);
        self.forwarded += take as u64;
        self.finished = self.forwarded == self.length - 4;
        if take < data.len() {
            return Err(());
        }
        Ok(())
    }
}

/// The QUIC analyzer's per-connection `Context`.
struct Quic {
    v9: bool,
    client_cid_len: u64,
    initial_dcid: Option<Vec<u8>>,
    keys: Option<InitialKeys>,
    /// Crypto state by `is_orig`.
    crypto: [Option<CryptoSink>; 2],
    disabled: bool,
}

impl Quic {
    fn new(zeek: ZeekVersion) -> Self {
        Quic { v9: zeek != ZeekVersion::V8, client_cid_len: 0, initial_dcid: None, keys: None, crypto: [None, None], disabled: false }
    }

    fn can_decrypt(&self, is_orig: bool) -> bool {
        (is_orig || self.initial_dcid.is_some()) && !self.crypto[usize::from(is_orig)].as_ref().is_some_and(|c| c.finished)
    }

    /// One datagram: `Packet[]`.
    fn datagram(&mut self, ctx: &mut Ctx, tls: &mut Tls, is_orig: bool, payload: &[u8]) -> Parse<()> {
        let mut r = Reader::new(payload);
        while !r.is_empty() {
            if !self.v9 {
                // Zeek 8 creates both directions' crypto state on every packet.
                for side in &mut self.crypto {
                    side.get_or_insert_with(CryptoSink::default);
                }
            }
            let start = r.at;
            let first = r.u8()?;
            if first & 0x40 == 0 {
                // Fixed bit clear: the rest of the datagram is discarded.
                return Ok(());
            }
            if first & 0x80 == 0 {
                // Short header: the DCID, then the rest of the datagram.
                r.take(self.client_cid_len)?;
                return Ok(());
            }
            let version = u32::from_be_bytes(r.take(4)?.try_into().expect("4 bytes"));
            let dcid_len = r.u8()?;
            let dcid = r.take(u64::from(dcid_len))?;
            let scid_len = r.u8()?;
            r.take(u64::from(scid_len))?;
            if !spicy_version(version) {
                return Err(Stop::Violation);
            }
            tls.set_quic_version(version);
            let bits = (first >> 4) & 0x03;
            // 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry; v2 rotates the bits.
            let (pn_offset, length) = match if version == VERSION_2 { (bits + 3) & 0x03 } else { bits } {
                0 => {
                    let token = r.varint()?;
                    r.take(token)?;
                    let length = r.varint()?;
                    if length < 20 {
                        return Err(Stop::Violation);
                    }
                    let pn_offset = r.at - start;
                    r.take(length)?;
                    (pn_offset, length)
                }
                1 | 2 => {
                    let length = r.varint()?;
                    r.take(length)?;
                    continue;
                }
                _ => {
                    // Retry: token and integrity tag fill the datagram.
                    tls.restart();
                    self.crypto = [None, None];
                    self.initial_dcid = None;
                    return Ok(());
                }
            };
            if !self.can_decrypt(is_orig) {
                continue;
            }
            if is_orig {
                self.client_cid_len = u64::from(scid_len);
                self.initial_dcid.get_or_insert_with(|| dcid.to_vec());
            } else {
                self.client_cid_len = u64::from(dcid_len);
            }
            if length > MAX_INITIAL_PAYLOAD {
                return Err(Stop::Violation);
            }
            let initial_dcid = self.initial_dcid.as_deref().expect("set by a client Initial");
            if !self.keys.as_ref().is_some_and(|k| k.version == version && k.dcid == initial_dcid) {
                self.keys = InitialKeys::derive(version, initial_dcid);
            }
            let keys = self.keys.as_ref().ok_or(Stop::Violation)?;
            let side = if is_orig { &keys.client } else { &keys.server };
            let frames = side.open(&payload[start..r.at], pn_offset).filter(|f| !f.is_empty()).ok_or(Stop::Violation)?;
            let sink = self.crypto[usize::from(is_orig)].get_or_insert_with(CryptoSink::default);
            frames_of(self.v9, &frames, sink, ctx, tls, is_orig)?;
        }
        Ok(())
    }
}

/// `Frame[]` of a decrypted Initial packet.
fn frames_of(v9: bool, frames: &[u8], sink: &mut CryptoSink, ctx: &mut Ctx, tls: &mut Tls, is_orig: bool) -> Parse<()> {
    let mut r = Reader::new(frames);
    while !r.is_empty() {
        match r.u8()? {
            ty @ (0x02 | 0x03) => {
                r.varint()?;
                r.varint()?;
                let ranges = r.varint()?;
                r.varint()?;
                for _ in 0..ranges {
                    r.varint()?;
                    r.varint()?;
                }
                if ty == 0x03 {
                    for _ in 0..3 {
                        r.varint()?;
                    }
                }
            }
            0x06 => {
                let offset = r.varint()?;
                let length = r.varint()?;
                if v9 && length > 0 && offset.saturating_add(length) > MAX_CRYPTO_DATA_SIZE {
                    return Err(Stop::Violation);
                }
                let data = r.take(length)?;
                let mut forward = Vec::new();
                let written = sink.write(offset, data, &mut forward);
                if !forward.is_empty() {
                    tls.deliver(ctx, is_orig, &forward)?;
                }
                if written.is_err() || (sink.length > 0 && sink.delivered > sink.length) {
                    return Err(Stop::Violation);
                }
            }
            0x1c => {
                r.varint()?;
                if r.peek() == Some(0) {
                    r.u8()?;
                } else {
                    r.varint()?;
                }
                let reason = r.varint()?;
                r.take(reason)?;
            }
            0x00 => {
                while r.peek() == Some(0) {
                    r.at += 1;
                }
            }
            0x01 => {}
            _ => return Err(Stop::Violation),
        }
    }
    Ok(())
}

struct Flow {
    info: ConnInfo,
    last: f64,
    /// UDP payload bytes in both directions.
    size: u64,
    quic: Quic,
    tls: Tls,
}

/// UDP connections that carry, or may carry, QUIC.
pub(crate) struct QuicTable {
    zeek: ZeekVersion,
    features: Features,
    flows: HashMap<Key, Flow>,
    deadlines: BinaryHeap<Reverse<(i64, Key)>>,
    created: u64,
    now: f64,
    max_flows: usize,
    /// Connections ended early to stay under `max_flows`.
    evicted: u64,
    /// Datagram bytes handed to the QUIC parser.
    parsed: u64,
}

fn micros(t: f64) -> i64 {
    (t * 1e6) as i64
}

impl QuicTable {
    pub fn new(zeek: ZeekVersion, features: Features) -> Self {
        QuicTable { zeek, features, flows: HashMap::new(), deadlines: BinaryHeap::new(), created: 0, now: f64::NEG_INFINITY, max_flows: MAX_FLOWS, evicted: 0, parsed: 0 }
    }

    pub fn connections(&self) -> u64 {
        self.created
    }

    /// Datagram bytes handed to the QUIC parser.
    pub fn parsed(&self) -> u64 {
        self.parsed
    }

    /// Connections ended early to stay under the limit.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Ends the least recently active connection, as its timeout would.
    fn evict(&mut self, sink: &mut Sink) -> io::Result<()> {
        while let Some(Reverse((at, key))) = self.deadlines.pop() {
            let Some(flow) = self.flows.get(&key) else { continue };
            let due = micros(flow.last + INACTIVITY_TIMEOUT);
            if due > at {
                self.deadlines.push(Reverse((due, key)));
                continue;
            }
            let flow = self.flows.remove(&key).expect("flow");
            self.evicted += 1;
            return end(flow, self.now, sink);
        }
        Ok(())
    }

    /// Advances network time, ending connections idle for 60 s.
    pub fn advance(&mut self, ts: f64, sink: &mut Sink) -> io::Result<()> {
        self.now = self.now.max(ts);
        let now = self.now;
        while let Some(Reverse((at, key))) = self.deadlines.peek().copied() {
            if at > micros(now) {
                break;
            }
            self.deadlines.pop();
            let Some(flow) = self.flows.get(&key) else { continue };
            let due = micros(flow.last + INACTIVITY_TIMEOUT);
            if due > at {
                self.deadlines.push(Reverse((due, key)));
                continue;
            }
            let flow = self.flows.remove(&key).expect("flow");
            end(flow, now, sink)?;
        }
        Ok(())
    }

    pub fn finish(&mut self, sink: &mut Sink) -> io::Result<()> {
        let now = self.now;
        let mut flows: Vec<Flow> = self.flows.drain().map(|(_, f)| f).collect();
        flows.sort_by(|a, b| a.last.total_cmp(&b.last));
        for flow in flows {
            end(flow, now, sink)?;
        }
        self.deadlines.clear();
        Ok(())
    }

    pub fn packet(&mut self, ts: f64, seg: &Segment, sink: &mut Sink) -> io::Result<()> {
        self.advance(ts, sink)?;
        let now = self.now;
        let k = key(seg.src, seg.sport, seg.dst, seg.dport);
        if !self.flows.contains_key(&k) {
            let likely = if self.zeek == ZeekVersion::V8 { LIKELY_SERVER_PORTS_V8 } else { LIKELY_SERVER_PORTS_V9 };
            let flip = likely.contains(&seg.sport) && !likely.contains(&seg.dport);
            let (orig_h, orig_p, resp_h, resp_p) =
                if flip { (seg.dst, seg.dport, seg.src, seg.sport) } else { (seg.src, seg.sport, seg.dst, seg.dport) };
            let signatures = self.zeek != ZeekVersion::V8 || self.features.extended;
            if !QUIC_PORTS.contains(&resp_p) && !(signatures && dpd_signature(seg.payload)) {
                return Ok(());
            }
            if self.flows.len() >= self.max_flows {
                self.evict(sink)?;
            }
            let info = ConnInfo { uid: uid(self.created, &k, ts), orig_h, orig_p, resp_h, resp_p };
            self.created += 1;
            let flow = Flow { info, last: now, size: 0, quic: Quic::new(self.zeek), tls: Tls::quic(self.zeek, self.features) };
            self.deadlines.push(Reverse((micros(now + INACTIVITY_TIMEOUT), k)));
            self.flows.insert(k, flow);
        }
        let flow = self.flows.get_mut(&k).expect("flow");
        flow.last = now;
        flow.size += seg.payload.len() as u64;
        if flow.quic.disabled {
            return Ok(());
        }
        self.parsed += seg.payload.len() as u64;
        let is_orig = (seg.src, seg.sport) == (flow.info.orig_h, flow.info.orig_p);
        let Flow { info, size, quic, tls, .. } = flow;
        let mut ctx = Ctx { now, conn: info, sink, size: *size };
        match quic.datagram(&mut ctx, tls, is_orig, seg.payload) {
            Ok(()) => Ok(()),
            Err(Stop::Io(e)) => Err(e),
            Err(Stop::Violation) => {
                if *size <= IGNORE_VIOLATIONS_AFTER {
                    quic.disabled = true;
                }
                Ok(())
            }
        }
    }
}

fn end(mut flow: Flow, now: f64, sink: &mut Sink) -> io::Result<()> {
    let mut ctx = Ctx { now, conn: &flow.info, sink, size: flow.size };
    flow.tls.finish(&mut ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_table_ends_its_least_recently_active_quic_connection() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = Sink {
            local: Vec::new(),
            writer: super::super::writer::HourlyWriter::new(dir.path()),
            known_certs: HashMap::new(),
            summary: Default::default(),
            live: None,
        };
        let datagram = |port: u16| Segment {
            src: [10, 0, 0, 1].into(),
            dst: [10, 0, 0, 2].into(),
            sport: port,
            dport: 443,
            seq: 0,
            flags: 0,
            payload: b"not quic",
            tunnel_depth: 0,
            udp: true,
        };
        let mut table = QuicTable::new(ZeekVersion::V9, Features::default());
        table.max_flows = 2;
        for (ts, port) in [(1.0, 1000), (2.0, 1001), (3.0, 1000), (4.0, 1002)] {
            table.packet(ts, &datagram(port), &mut sink).unwrap();
        }
        let mut ports: Vec<u16> = table.flows.values().map(|f| f.info.orig_p).collect();
        ports.sort();
        assert_eq!((ports, table.evicted()), (vec![1000, 1002], 1));
    }

    fn written(sink: &mut CryptoSink, offset: u64, data: &[u8]) -> (Result<(), ()>, Vec<u8>) {
        let mut out = Vec::new();
        let result = sink.write(offset, data, &mut out);
        (result, out)
    }

    #[test]
    fn crypto_sink_forwards_the_first_message_as_one_record() {
        let message = [1u8, 0, 0, 3, 0xaa, 0xbb, 0xcc];
        let mut sink = CryptoSink::default();
        // Out of order, with an overlapping duplicate whose old bytes win.
        assert_eq!(written(&mut sink, 5, &message[5..]), (Ok(()), vec![]));
        assert_eq!(written(&mut sink, 4, &[0xaa, 0x00]), (Ok(()), vec![]));
        let (result, out) = written(&mut sink, 0, &message[..4]);
        assert_eq!(result, Ok(()));
        assert_eq!(out, [0x16, 3, 3, 0, 7, 1, 0, 0, 3, 0xaa, 0xbb, 0xcc]);
        assert!(sink.finished);
        assert_eq!(sink.delivered, 7);
        // Old data is ignored; new data after the message is an error.
        assert_eq!(written(&mut sink, 0, &message), (Ok(()), vec![]));
        assert_eq!(written(&mut sink, 7, &[2]).0, Err(()));
    }

    #[test]
    fn crypto_sink_rejects_oversized_messages() {
        let mut sink = CryptoSink::default();
        assert_eq!(written(&mut sink, 0, &[1, 0, 0x41, 0x01]).0, Err(()));
    }

    #[test]
    fn oversized_handshake_stays_rejected_across_writes() {
        let mut sink = CryptoSink::default();
        // 16,637 body bytes plus the header exceed the limit by one.
        assert_eq!(written(&mut sink, 0, &[1, 0, 0x40, 0xfd]), (Err(()), vec![]));
        assert_eq!(written(&mut sink, 4, &[0x41]), (Err(()), vec![]));
        assert_eq!(written(&mut sink, 5, &[0x42]), (Err(()), vec![]));
        assert_eq!(sink.forwarded, 0);
    }

    #[test]
    fn maximum_handshake_still_forwards_across_writes() {
        let mut sink = CryptoSink::default();
        assert_eq!(written(&mut sink, 0, &[1, 0, 0x40, 0xfc]),
            (Ok(()), vec![0x16, 3, 3, 0x41, 0, 1, 0, 0x40, 0xfc]));
        let body = vec![0xab; MAX_CRYPTO_DATA_SIZE as usize - 4];
        assert_eq!(written(&mut sink, 4, &body), (Ok(()), body));
        assert!(sink.finished);
    }

    #[test]
    fn signatures_match_initial_packets() {
        assert!(dpd_signature(&[0xc3, 0, 0, 0, 1, 8]));
        assert!(dpd_signature(&[0xd1, 0x6b, 0x33, 0x43, 0xcf]));
        assert!(!dpd_signature(&[0xe3, 0, 0, 0, 1]));
        assert!(!dpd_signature(&[0xc3, 0x6b, 0x33, 0x43, 0xcf]));
        assert!(spicy_version(0xface_b00e) && !spicy_version(0xface_b003));
    }
}
