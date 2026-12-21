//! TCP connection tracking, stream reassembly and analyzer selection, after
//! Zeek's TCPSessionAdapter, TCP_Reassembler and PIA.
//!
//! * Orientation: the sender of a pure SYN is the originator. A connection
//!   first seen mid-stream is flipped when its source port is a likely
//!   server port, as Zeek's `WantConnection` does.
//! * Partial connections (no SYN from the originator, unless a SYN-ACK and
//!   then an ACK show the handshake) get no SSL or SSH analysis, like Zeek.
//! * Stream data reaches analyzers in sequence order, one chunk per segment.
//!   Nothing past a hole is delivered, which is how Zeek's analyzers behave
//!   after a content gap.
//! * The SSL analyzer starts on the well-known TLS ports and SSH on 22.
//!   Otherwise Zeek's `dpd_tls_*` and `dpd_ssh_*` signatures start them, and
//!   the buffered stream (up to 1024 bytes or 100 chunks) is replayed.
//! * A connection ends 5 s after a RST or after both FINs, after 5 minutes
//!   without packets, or at the end of the input.
//!
//! Extended mode goes beyond Zeek in three ways:
//! * A partial connection is analyzed when its first bytes match a TLS or
//!   SSH signature, so a capture that starts after the SYN still counts.
//! * A TLS ClientHello that follows a plaintext exchange (STARTTLS in SMTP,
//!   IMAP, POP3, FTP, XMPP, LDAP and NNTP, the PostgreSQL, MySQL and RDP
//!   upgrades, an HTTP CONNECT tunnel) starts the SSL analyzer; ssl.log
//!   names the plaintext protocol in `pqsee.starttls`.
//! * DNS over TCP port 53 is read for DNSSEC records (see [`super::dns`]).

use std::cmp::Reverse;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::hash::{Hash, Hasher};
use std::io;
use std::net::IpAddr;

use super::decode::{Segment, ACK, FIN, RST, SYN};
use super::dns::{is_dns_port, DnsTcp};
use super::ssh::Ssh;
use super::tls::Tls;
use super::{ConnInfo, Ctx, Features, Sink, ZeekVersion};

/// TCP `likely_server_ports` of Zeek 8.0 and 9.0 with their default scripts
/// (Spicy analyzers included, as in Zeek's binary packages).
const LIKELY_SERVER_PORTS_V8: &[u16] = &[
    21, 22, 25, 53, 79, 80, 81, 88, 135, 139, 143, 389, 443, 445, 502, 563, 585, 587, 614, 631, 636, 989, 990, 992, 993,
    995, 1080, 1883, 2811, 3128, 3268, 3389, 5222, 5223, 5269, 5432, 6379, 6666, 6667, 6668, 6669, 8000, 8080, 8888, 20000,
];
const LIKELY_SERVER_PORTS_V9: &[u16] = &[
    21, 22, 25, 53, 79, 80, 81, 88, 135, 139, 143, 389, 443, 445, 465, 502, 514, 563, 585, 587, 614, 631, 636, 989,
    990, 992, 993, 995, 1080, 1434, 1883, 2811, 3128, 3268, 3306, 3389, 5222, 5223, 5269, 5432, 6379, 6666, 6667,
    6668, 6669, 8000, 8080, 8888, 20000,
];
/// `SSL::ssl_ports`; Zeek 8 lacks 465.
const SSL_PORTS: &[u16] = &[443, 465, 563, 585, 614, 636, 989, 990, 992, 993, 995, 5223];
const SSH_PORT: u16 = 22;
const DPD_BUFFER_SIZE: usize = 1024;
const DPD_MAX_PACKETS: usize = 100;
const INACTIVITY_TIMEOUT: f64 = 300.0;
const CLOSE_DELAY: f64 = 5.0;
/// Out-of-order bytes held per direction before the stream counts as lost.
const MAX_PENDING: usize = 4 << 20;
/// The most connections tracked at once. A busy mirror port opens connections
/// faster than five idle minutes retire them; past this, the least recently
/// active connection ends early, as if it had timed out.
const MAX_CONNECTIONS: usize = 1_000_000;
/// Out-of-order bytes held across all connections. A capture that drops
/// packets leaves holes that hold back every later byte of a stream; past
/// this, the stream that adds more counts as lost, as one past MAX_PENDING does.
const MAX_PENDING_TOTAL: usize = 256 << 20;
/// Extended mode: how much of a connection is watched for an upgrade to TLS.
const UPGRADE_WINDOW: usize = 16 * 1024;
const UPGRADE_MAX_CHUNKS: usize = 200;
const PRELUDE: usize = 64;

/// A protocol analyzer fed with reassembled stream data.
pub(crate) trait Analyzer {
    fn deliver(&mut self, ctx: &mut Ctx, is_orig: bool, data: &[u8]) -> io::Result<()>;
    /// The connection is being removed: write whatever is still unlogged.
    fn finish(&mut self, ctx: &mut Ctx) -> io::Result<()>;
    /// False once Zeek would have disabled the analyzer.
    fn active(&self) -> bool;
}

pub(crate) type Key = (IpAddr, u16, IpAddr, u16);

pub(crate) fn key(a: IpAddr, ap: u16, b: IpAddr, bp: u16) -> Key {
    if (a, ap) <= (b, bp) { (a, ap, b, bp) } else { (b, bp, a, ap) }
}

#[derive(Default)]
struct Endpoint {
    seen: bool,
    /// Saw a SYN-ACK from this side as its first packet (Zeek: ESTABLISHED).
    established: bool,
    /// Sequence number of stream offset `next`.
    next_seq: Option<u32>,
    next: u64,
    pending: BTreeMap<u64, Vec<u8>>,
    pending_bytes: usize,
    /// A hole that will never be filled; nothing more is delivered.
    lost: bool,
    fin: bool,
    /// Highest stream offset seen, Zeek's endpoint size.
    size: u64,
}

impl Endpoint {
    /// Places a segment in the stream; returns the chunks now in order.
    fn accept(&mut self, seq: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Some(next_seq) = self.next_seq else {
            return Vec::new();
        };
        let offset = self.next as i64 + i64::from(seq.wrapping_sub(next_seq) as i32);
        let end = offset + data.len() as i64;
        if end > 0 {
            self.size = self.size.max(end as u64);
        }
        if self.lost || end <= self.next as i64 {
            return Vec::new();
        }
        let (offset, data) = if offset < self.next as i64 {
            (self.next, &data[(self.next as i64 - offset) as usize..])
        } else {
            (offset as u64, data)
        };
        if offset > self.next {
            if self.pending_bytes + data.len() > MAX_PENDING {
                self.lost = true;
                self.pending.clear();
                self.pending_bytes = 0;
            } else if !self.pending.contains_key(&offset) {
                self.pending_bytes += data.len();
                self.pending.insert(offset, data.to_vec());
            }
            return Vec::new();
        }
        let mut chunks = vec![data.to_vec()];
        self.advance(data.len());
        while let Some((&at, _)) = self.pending.first_key_value() {
            if at > self.next {
                break;
            }
            let block = self.pending.remove(&at).expect("pending block");
            self.pending_bytes -= block.len();
            let skip = (self.next - at) as usize;
            if skip < block.len() {
                self.advance(block.len() - skip);
                chunks.push(block[skip..].to_vec());
            }
        }
        chunks
    }

    fn advance(&mut self, len: usize) {
        self.next += len as u64;
        self.next_seq = self.next_seq.map(|s| s.wrapping_add(len as u32));
    }
}

/// Zeek's PIA in stream mode: buffers the first bytes and runs the DPD signatures.
#[derive(Default)]
struct Dpd {
    chunks: Vec<(bool, Vec<u8>)>,
    size: usize,
    /// First bytes of the responder and originator streams.
    heads: [Vec<u8>; 2],
    ssh: [bool; 2],
}

const HEAD: usize = 32;

/// `dpd_tls_client`: `^\x16\x03[\x00-\x03]..\x01...\x03[\x00-\x03]`.
fn tls_client_signature(h: &[u8]) -> bool {
    h.len() >= 11 && h[0] == 0x16 && h[1] == 3 && h[2] <= 3 && h[5] == 1 && h[9] == 3 && h[10] <= 3
}

/// `dpd_tls_server`, an optional alert record before the ServerHello.
fn tls_server_signature(h: &[u8]) -> bool {
    let hello = |h: &[u8]| {
        h.len() >= 11
            && h[0] == 0x16
            && h[1] == 3
            && h[2] <= 3
            && h[5] == 2
            && ((h[9] == 3 && h[10] <= 4) || (h[9] == 0x7f && h[10] <= 0x50))
    };
    hello(h) || (h.len() >= 7 && h[0] == 0x15 && h[1] == 3 && h[2] <= 3 && hello(&h[7..]))
}

/// `dpd_ssh_client` and `dpd_ssh_server`: `^[sS][sS][hH]-[12]\.`.
fn ssh_signature(h: &[u8]) -> bool {
    h.len() >= 6 && h[..3].eq_ignore_ascii_case(b"ssh") && h[3] == b'-' && matches!(h[4], b'1' | b'2') && h[5] == b'.'
}

/// Extended mode: the plaintext start of a connection that may upgrade to TLS.
#[derive(Default)]
struct Upgrade {
    size: usize,
    chunks: usize,
    /// First bytes of the responder and originator streams.
    prelude: [Vec<u8>; 2],
}

/// The plaintext protocol that came before a TLS ClientHello, from the first
/// bytes each side sent, then from the server port.
fn upgrade_protocol(prelude: &[Vec<u8>; 2], port: u16) -> &'static str {
    let (resp, orig) = (prelude[0].as_slice(), prelude[1].as_slice());
    let starts = |data: &[u8], prefix: &[u8]| data.len() >= prefix.len() && data[..prefix.len()].eq_ignore_ascii_case(prefix);
    let contains = |data: &[u8], needle: &[u8]| data.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle));
    if starts(orig, b"EHLO") || starts(orig, b"HELO") {
        "smtp"
    } else if starts(orig, b"LHLO") {
        "lmtp"
    } else if starts(orig, b"CONNECT ") {
        "http-connect"
    } else if starts(orig, b"AUTH TLS") || starts(orig, b"AUTH SSL") {
        "ftp"
    } else if starts(orig, b"<?xml") || starts(orig, b"<stream") {
        "xmpp"
    } else if orig.starts_with(&[0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F]) {
        "postgresql"
    } else if orig.starts_with(&[0x03, 0x00]) && port != 102 {
        "rdp"
    } else if orig.first() == Some(&0x30) && contains(orig, b"1.3.6.1.4.1.1466.20037") {
        "ldap"
    } else if starts(resp, b"* OK") || starts(resp, b"* PREAUTH") {
        "imap"
    } else if starts(resp, b"+OK") {
        "pop3"
    } else if resp.len() > 4 && resp[3] == 0 && resp[4] == 10 {
        "mysql"
    } else {
        match port {
            25 | 587 | 2525 => "smtp",
            21 => "ftp",
            110 => "pop3",
            119 => "nntp",
            143 => "imap",
            389 | 3268 => "ldap",
            3306 => "mysql",
            3389 => "rdp",
            4190 => "sieve",
            5222 | 5269 => "xmpp",
            5432 => "postgresql",
            6667 => "irc",
            _ => "unknown",
        }
    }
}

struct Conn {
    info: ConnInfo,
    last: f64,
    orig: Endpoint,
    resp: Endpoint,
    partial: bool,
    /// Extended mode: a partial connection whose port analyzers were dropped.
    midstream: bool,
    ssl: Option<Box<Tls>>,
    ssh: Option<Box<Ssh>>,
    dns: Option<Box<DnsTcp>>,
    dpd: Option<Dpd>,
    upgrade: Option<Upgrade>,
    closing: Option<f64>,
}

impl Conn {
    fn deadline(&self) -> f64 {
        let idle = self.last + INACTIVITY_TIMEOUT;
        self.closing.map_or(idle, |c| c.min(idle))
    }

    /// Out-of-order bytes held for both directions.
    fn held(&self) -> usize {
        self.orig.pending_bytes + self.resp.pending_bytes
    }

    fn wants_data(&self) -> bool {
        self.dpd.is_some()
            || self.upgrade.is_some()
            || self.ssl.as_ref().is_some_and(|a| a.active())
            || self.ssh.as_ref().is_some_and(|a| a.active())
            || self.dns.as_ref().is_some_and(|a| a.active())
    }
}

/// Microseconds, for ordering deadlines in the heap.
fn micros(t: f64) -> i64 {
    (t * 1e6) as i64
}

pub(crate) struct Table {
    zeek: ZeekVersion,
    features: Features,
    conns: HashMap<Key, Conn>,
    deadlines: BinaryHeap<Reverse<(i64, Key)>>,
    now: f64,
    created: u64,
    /// Out-of-order bytes held across all connections.
    pending: usize,
    max_connections: usize,
    max_pending: usize,
    /// Connections ended early to stay under `max_connections`.
    evicted: u64,
    /// Streams given up to stay under `max_pending`.
    cut: u64,
    /// Stream bytes handed to the TLS, SSH and DNS parsers and the protocol detection.
    parsed: u64,
}

impl Table {
    pub fn new(zeek: ZeekVersion, features: Features) -> Self {
        Table {
            zeek,
            features,
            conns: HashMap::new(),
            deadlines: BinaryHeap::new(),
            now: f64::NEG_INFINITY,
            created: 0,
            pending: 0,
            max_connections: MAX_CONNECTIONS,
            max_pending: MAX_PENDING_TOTAL,
            evicted: 0,
            cut: 0,
            parsed: 0,
        }
    }

    pub fn connections(&self) -> u64 {
        self.created
    }

    /// Stream bytes handed to the parsers.
    pub fn parsed(&self) -> u64 {
        self.parsed
    }

    /// Connections ended early to stay under the limit, and streams given up
    /// to stay under the memory budget.
    pub fn shed(&self) -> (u64, u64) {
        (self.evicted, self.cut)
    }

    /// Ends the connection with the earliest deadline, the least recently
    /// active one, as its timeout would.
    fn evict(&mut self, sink: &mut Sink) -> io::Result<()> {
        while let Some(Reverse((at, key))) = self.deadlines.pop() {
            let Some(conn) = self.conns.get(&key) else { continue };
            let due = micros(conn.deadline());
            if due > at {
                self.deadlines.push(Reverse((due, key)));
                continue;
            }
            let conn = self.conns.remove(&key).expect("connection");
            self.pending -= conn.held();
            self.evicted += 1;
            return remove(conn, self.now, sink);
        }
        Ok(())
    }

    /// Advances network time, removing connections whose timers expired.
    pub fn advance(&mut self, ts: f64, sink: &mut Sink) -> io::Result<()> {
        if ts > self.now {
            self.now = ts;
        }
        let now = self.now;
        while let Some(Reverse((at, key))) = self.deadlines.peek().copied() {
            if at > micros(now) {
                break;
            }
            self.deadlines.pop();
            let Some(conn) = self.conns.get(&key) else { continue };
            let due = micros(conn.deadline());
            if due > at {
                self.deadlines.push(Reverse((due, key)));
                continue;
            }
            let conn = self.conns.remove(&key).expect("connection");
            self.pending -= conn.held();
            remove(conn, now, sink)?;
        }
        Ok(())
    }

    /// Removes every remaining connection, as Zeek does when the input ends.
    pub fn finish(&mut self, sink: &mut Sink) -> io::Result<()> {
        let now = self.now;
        self.pending = 0;
        let mut conns: Vec<Conn> = self.conns.drain().map(|(_, c)| c).collect();
        conns.sort_by(|a, b| a.last.total_cmp(&b.last));
        for conn in conns {
            remove(conn, now, sink)?;
        }
        self.deadlines.clear();
        Ok(())
    }

    pub fn packet(&mut self, ts: f64, seg: &Segment, sink: &mut Sink) -> io::Result<()> {
        self.advance(ts, sink)?;
        let now = self.now;
        let k = key(seg.src, seg.sport, seg.dst, seg.dport);
        let pure_syn = seg.flags & SYN != 0 && seg.flags & ACK == 0;
        // A new SYN on a closing connection starts a new connection.
        if pure_syn && self.conns.get(&k).is_some_and(|c| c.closing.is_some() && (c.info.orig_h, c.info.orig_p) == (seg.src, seg.sport)) {
            let conn = self.conns.remove(&k).expect("connection");
            self.pending -= conn.held();
            remove(conn, now, sink)?;
        }
        if !self.conns.contains_key(&k) {
            if seg.payload.is_empty() && seg.flags & SYN == 0 {
                return Ok(());
            }
            if self.conns.len() >= self.max_connections {
                self.evict(sink)?;
            }
            let ports = if self.zeek == ZeekVersion::V8 { LIKELY_SERVER_PORTS_V8 } else { LIKELY_SERVER_PORTS_V9 };
            let likely = |p: u16| ports.contains(&p);
            let flip = !pure_syn
                && likely(seg.sport)
                && (!likely(seg.dport) || (seg.flags & SYN == 0 && seg.sport < seg.dport));
            let (orig_h, orig_p, resp_h, resp_p) =
                if flip { (seg.dst, seg.dport, seg.src, seg.sport) } else { (seg.src, seg.sport, seg.dst, seg.dport) };
            let uid = uid(self.created, &k, ts);
            self.created += 1;
            let ssl_port = SSL_PORTS.contains(&resp_p) && !(self.zeek == ZeekVersion::V8 && resp_p == 465);
            let conn = Conn {
                info: ConnInfo { uid, orig_h, orig_p, resp_h, resp_p },
                last: now,
                orig: Endpoint::default(),
                resp: Endpoint::default(),
                partial: false,
                midstream: false,
                ssl: ssl_port.then(|| Box::new(Tls::new(self.zeek, self.features))),
                ssh: (resp_p == SSH_PORT).then(|| Box::new(Ssh::new(self.zeek, self.features))),
                dns: (self.features.extended && is_dns_port(resp_p)).then(Box::default),
                dpd: Some(Dpd::default()),
                upgrade: (self.features.extended && !ssl_port && resp_p != SSH_PORT).then(Upgrade::default),
                closing: None,
            };
            self.deadlines.push(Reverse((micros(conn.deadline()), k)));
            self.conns.insert(k, conn);
        }
        let (zeek, features) = (self.zeek, self.features);
        let conn = self.conns.get_mut(&k).expect("connection");
        conn.last = now;
        let held = conn.held();
        let is_orig = (seg.src, seg.sport) == (conn.info.orig_h, conn.info.orig_p);
        let syn = seg.flags & SYN != 0;
        let ack = seg.flags & ACK != 0;
        let (endpoint, peer) = if is_orig { (&mut conn.orig, &conn.resp) } else { (&mut conn.resp, &conn.orig) };

        // TCPSessionAdapter::SetPartialStatus and the inactive-state updates.
        if !endpoint.seen {
            if is_orig {
                conn.partial = !syn || ack;
            } else if !conn.partial {
                conn.partial = !syn;
            }
            if syn {
                endpoint.established = !is_orig && ack;
            } else if seg.flags & (FIN | RST) == 0 && ack && peer.established {
                endpoint.established = true;
                conn.partial = false;
            }
            endpoint.seen = true;
        }
        if syn {
            if endpoint.next_seq.is_none() {
                endpoint.next_seq = Some(seg.seq.wrapping_add(1));
            }
        } else if endpoint.next_seq.is_none() {
            endpoint.next_seq = Some(seg.seq);
        }

        if !seg.payload.is_empty() && conn.wants_data() {
            let seq = if syn { seg.seq.wrapping_add(1) } else { seg.seq };
            let endpoint = if is_orig { &mut conn.orig } else { &mut conn.resp };
            let chunks = endpoint.accept(seq, seg.payload);
            for chunk in chunks {
                // Without extended mode, a partial connection is not parsed.
                if !conn.partial || features.extended {
                    self.parsed += chunk.len() as u64;
                }
                deliver(conn, zeek, features, now, sink, is_orig, chunk)?;
            }
        } else if !seg.payload.is_empty() {
            let endpoint = if is_orig { &mut conn.orig } else { &mut conn.resp };
            if let Some(next_seq) = endpoint.next_seq {
                let end = endpoint.next as i64 + i64::from(seg.seq.wrapping_sub(next_seq) as i32) + seg.payload.len() as i64;
                endpoint.size = endpoint.size.max(end.max(0) as u64);
            }
        }
        if !conn.wants_data() {
            for endpoint in [&mut conn.orig, &mut conn.resp] {
                endpoint.pending.clear();
                endpoint.pending_bytes = 0;
            }
        }
        self.pending = self.pending - held + conn.held();
        if self.pending > self.max_pending {
            // Over the budget: this connection gives up the streams it holds
            // back, as one past MAX_PENDING does.
            self.pending -= conn.held();
            for endpoint in [&mut conn.orig, &mut conn.resp].into_iter().filter(|e| e.pending_bytes > 0) {
                endpoint.lost = true;
                endpoint.pending.clear();
                endpoint.pending_bytes = 0;
                self.cut += 1;
            }
        }

        let had_closing = conn.closing.is_some();
        if seg.flags & FIN != 0 {
            if is_orig { conn.orig.fin = true } else { conn.resp.fin = true }
            if conn.orig.fin && conn.resp.fin && conn.closing.is_none() {
                conn.closing = Some(now + CLOSE_DELAY);
            }
        }
        if seg.flags & RST != 0 && conn.closing.is_none() {
            conn.closing = Some(now + CLOSE_DELAY);
        }
        if !had_closing && conn.closing.is_some() {
            self.deadlines.push(Reverse((micros(conn.deadline()), k)));
        }
        Ok(())
    }
}

/// A Zeek-style connection uid: "C" and 96 pseudo-random bits in base 62.
pub(crate) fn uid(created: u64, key: &Key, ts: f64) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut value: u128 = 0;
    for salt in 0..2u8 {
        let mut hasher = DefaultHasher::new();
        (salt, created, key, ts.to_bits()).hash(&mut hasher);
        value = (value << 64) | u128::from(hasher.finish());
    }
    value &= (1u128 << 96) - 1;
    let mut text = Vec::new();
    while value > 0 {
        text.push(ALPHABET[(value % 62) as usize]);
        value /= 62;
    }
    text.push(b'C');
    text.reverse();
    String::from_utf8(text).expect("ASCII uid")
}

fn deliver(conn: &mut Conn, zeek: ZeekVersion, features: Features, now: f64, sink: &mut Sink, is_orig: bool, chunk: Vec<u8>) -> io::Result<()> {
    if conn.partial {
        if !features.extended {
            return Ok(());
        }
        // The handshake was not captured, so the stream may start anywhere:
        // only a signature on its first bytes starts an analyzer.
        if !conn.midstream {
            conn.midstream = true;
            conn.ssl = None;
            conn.ssh = None;
            conn.dns = None;
        }
    }
    let size = conn.orig.size + conn.resp.size;
    let Conn { info, ssl, ssh, dns, dpd, upgrade, .. } = conn;
    let mut ctx = Ctx { now, conn: info, sink, size };
    if let Some(a) = ssl.as_mut().filter(|a| a.active()) {
        a.deliver(&mut ctx, is_orig, &chunk)?;
    }
    if let Some(a) = ssh.as_mut().filter(|a| a.active()) {
        a.deliver(&mut ctx, is_orig, &chunk)?;
    }
    if let Some(a) = dns.as_mut().filter(|a| a.active()) {
        a.deliver(&mut ctx, is_orig, &chunk)?;
    }
    // Extended mode: a ClientHello after a plaintext exchange.
    if let Some(state) = upgrade.as_mut() {
        let side = usize::from(is_orig);
        let first = state.prelude[side].is_empty();
        if state.prelude[side].len() < PRELUDE {
            let take = (PRELUDE - state.prelude[side].len()).min(chunk.len());
            state.prelude[side].extend_from_slice(&chunk[..take]);
        }
        state.size += chunk.len();
        state.chunks += 1;
        if ssl.is_some() || ssh.is_some() {
            *upgrade = None;
        } else if is_orig && !first && tls_client_signature(&chunk) {
            let protocol = upgrade_protocol(&state.prelude, ctx.conn.resp_p);
            let mut analyzer = Box::new(Tls::starttls(zeek, features, protocol));
            analyzer.deliver(&mut ctx, is_orig, &chunk)?;
            *ssl = Some(analyzer);
            *upgrade = None;
            *dpd = None;
            return Ok(());
        } else if state.size > UPGRADE_WINDOW || state.chunks > UPGRADE_MAX_CHUNKS {
            *upgrade = None;
        }
    }
    let Some(state) = dpd.as_mut() else { return Ok(()) };
    let side = usize::from(is_orig);
    if state.heads[side].len() < HEAD {
        let take = (HEAD - state.heads[side].len()).min(chunk.len());
        state.heads[side].extend_from_slice(&chunk[..take]);
    }
    state.size += chunk.len();
    state.chunks.push((is_orig, chunk));
    let overflow = state.size > DPD_BUFFER_SIZE || state.chunks.len() > DPD_MAX_PACKETS;

    // Zeek 8's TLS signatures require the client hello from the originator
    // and the server hello from the responder; Zeek 9 accepts either side.
    let head = &state.heads[side];
    let tls = if zeek == ZeekVersion::V8 {
        if is_orig { tls_client_signature(head) } else { tls_server_signature(head) }
    } else {
        tls_client_signature(head) || tls_server_signature(head)
    };
    if tls && ssl.is_none() {
        let mut analyzer = Box::new(Tls::new(zeek, features));
        for (orig, data) in &state.chunks {
            if analyzer.active() {
                analyzer.deliver(&mut ctx, *orig, data)?;
            }
        }
        *ssl = Some(analyzer);
    }
    state.ssh[side] = state.ssh[side] || ssh_signature(&state.heads[side]);
    if state.ssh[0] && state.ssh[1] && ssh.is_none() {
        let mut analyzer = Box::new(Ssh::new(zeek, features));
        for (orig, data) in &state.chunks {
            if analyzer.active() {
                analyzer.deliver(&mut ctx, *orig, data)?;
            }
        }
        *ssh = Some(analyzer);
    }
    if overflow || (ssl.is_some() && ssh.is_some()) {
        *dpd = None;
    }
    Ok(())
}

fn remove(mut conn: Conn, now: f64, sink: &mut Sink) -> io::Result<()> {
    let size = conn.orig.size + conn.resp.size;
    let mut ctx = Ctx { now, conn: &conn.info, sink, size };
    if let Some(a) = conn.ssl.as_mut() {
        a.finish(&mut ctx)?;
    }
    if let Some(a) = conn.ssh.as_mut() {
        a.finish(&mut ctx)?;
    }
    if let Some(a) = conn.dns.as_mut() {
        a.finish(&mut ctx)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sink(dir: &std::path::Path) -> Sink {
        Sink { local: Vec::new(), writer: super::super::writer::HourlyWriter::new(dir), known_certs: HashMap::new(), summary: Default::default(), live: None }
    }

    fn segment(port: u16, seq: u32, flags: u8, payload: &[u8]) -> Segment<'_> {
        Segment { src: [10, 0, 0, 1].into(), dst: [10, 0, 0, 2].into(), sport: port, dport: 443, seq, flags, payload, tunnel_depth: 0, udp: false }
    }

    #[test]
    fn a_full_table_ends_its_least_recently_active_connection() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = test_sink(dir.path());
        let mut table = Table::new(ZeekVersion::V9, Features::default());
        table.max_connections = 2;
        table.packet(1.0, &segment(1000, 0, SYN, b""), &mut sink).unwrap();
        table.packet(2.0, &segment(1001, 0, SYN, b""), &mut sink).unwrap();
        // The first connection is active again, so the second is the least recently active.
        table.packet(3.0, &segment(1000, 1, ACK, b""), &mut sink).unwrap();
        table.packet(4.0, &segment(1002, 0, SYN, b""), &mut sink).unwrap();
        let ports: Vec<u16> = table.conns.values().map(|c| c.info.orig_p).collect();
        assert_eq!(table.conns.len(), 2);
        assert!(ports.contains(&1000) && ports.contains(&1002), "{ports:?}");
        assert_eq!(table.shed(), (1, 0));
        assert_eq!(table.connections(), 3);
    }

    #[test]
    fn out_of_order_bytes_stay_within_the_budget() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = test_sink(dir.path());
        let mut table = Table::new(ZeekVersion::V9, Features::default());
        table.max_pending = 10;
        table.packet(1.0, &segment(1000, 0, SYN, b""), &mut sink).unwrap();
        // A hole before byte 100: the 5 bytes after it wait, within the budget.
        table.packet(1.1, &segment(1000, 100, ACK, b"later"), &mut sink).unwrap();
        assert_eq!((table.pending, table.shed()), (5, (0, 0)));
        // 12 more bytes behind a hole go over it, so the stream is given up.
        table.packet(1.2, &segment(1001, 0, SYN, b""), &mut sink).unwrap();
        table.packet(1.3, &segment(1001, 100, ACK, b"0123456789AB"), &mut sink).unwrap();
        assert_eq!((table.pending, table.shed()), (5, (0, 1)));
        let cut = table.conns.values().find(|c| c.info.orig_p == 1001).unwrap();
        assert!(cut.orig.lost && cut.orig.pending.is_empty());
        // Bytes behind a hole are not parsed; bytes in order are.
        assert_eq!(table.parsed(), 0);
        table.packet(1.4, &segment(1003, 0, SYN, b""), &mut sink).unwrap();
        table.packet(1.5, &segment(1003, 1, ACK, b"\x16\x03\x01"), &mut sink).unwrap();
        assert_eq!(table.parsed(), 3);
        // Ending connections returns what they held.
        table.finish(&mut sink).unwrap();
        assert_eq!(table.pending, 0);
        table.packet(2.0, &segment(1002, 0, SYN, b""), &mut sink).unwrap();
        table.packet(2.1, &segment(1002, 100, ACK, b"wait"), &mut sink).unwrap();
        table.advance(1000.0, &mut sink).unwrap();
        assert_eq!((table.pending, table.conns.len()), (0, 0));
    }

    #[test]
    fn reassembles_out_of_order_segments() {
        let mut e = Endpoint { next_seq: Some(1000), ..Default::default() };
        assert!(e.accept(1005, b"world").is_empty());
        assert_eq!(e.accept(1000, b"hello"), vec![b"hello".to_vec(), b"world".to_vec()]);
        assert!(e.accept(1003, b"lowor").is_empty());
        assert_eq!(e.accept(1008, b"ld!"), vec![b"!".to_vec()]);
        let mut w = Endpoint { next_seq: Some(u32::MAX - 1), ..Default::default() };
        assert_eq!(w.accept(u32::MAX - 1, b"ab"), vec![b"ab".to_vec()]);
        assert_eq!(w.accept(0, b"cd"), vec![b"cd".to_vec()]);
    }

    #[test]
    fn dpd_signatures() {
        assert!(tls_client_signature(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03"));
        assert!(!tls_client_signature(b"\x16\x03\x01\x02\x00\x02\x00\x01\xfc\x03\x03"));
        assert!(tls_server_signature(b"\x16\x03\x03\x00\x7a\x02\x00\x00\x76\x03\x03"));
        assert!(tls_server_signature(b"\x15\x03\x03\x00\x02\x02\x28\x16\x03\x03\x00\x7a\x02\x00\x00\x76\x03\x04"));
        assert!(ssh_signature(b"SSH-2.0-OpenSSH"));
        assert!(ssh_signature(b"ssh-1.99-x"));
        assert!(!ssh_signature(b"SSH-3.0"));
    }

    #[test]
    fn upgrade_protocols() {
        let name = |resp: &[u8], orig: &[u8], port| upgrade_protocol(&[resp.to_vec(), orig.to_vec()], port);
        assert_eq!(name(b"220 mx.example.edu ESMTP", b"EHLO client.example.edu", 2500), "smtp");
        assert_eq!(name(b"220 ready", b"auth tls\r\n", 2121), "ftp");
        assert_eq!(name(b"* OK IMAP4rev1", b"a1 CAPABILITY", 1143), "imap");
        assert_eq!(name(b"+OK POP3", b"CAPA", 1110), "pop3");
        assert_eq!(name(b"", &[0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F], 6432), "postgresql");
        assert_eq!(name(b"J\0\0\0\x0a8.0.36\0", b" \0\0\x01", 3307), "mysql");
        assert_eq!(name(b"HTTP/1.1 200", b"CONNECT example.edu:443 HTTP/1.1", 3128), "http-connect");
        assert_eq!(name(b"", b"\x03\0\0\x13", 3389), "rdp");
        assert_eq!(name(b"x", b"y", 389), "ldap");
        assert_eq!(name(b"x", b"y", 4444), "unknown");
    }
}
