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
//! * DNS over TCP ports 53 and 5353 is read for DNSSEC records (see [`super::dns`]).

use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::IpAddr;

use super::bounded::Bounded;
use super::decode::{micros, Segment, ACK, FIN, RST, SYN};
use super::dns::{dns_start, is_dns_port, DnsTcp};
use super::ssh::Ssh;
use super::tls::Tls;
use super::{ConnInfo, Ctx, Features, Sink, ZeekVersion};

/// TCP `likely_server_ports` of Zeek 9.0 with its default scripts
/// (Spicy analyzers included, as in Zeek's binary packages).
const LIKELY_SERVER_PORTS: &[u16] = &[
    21, 22, 25, 53, 79, 80, 81, 88, 135, 139, 143, 389, 443, 445, 465, 502, 514, 563, 585, 587, 614, 631, 636, 989,
    990, 992, 993, 995, 1080, 1434, 1883, 2811, 3128, 3268, 3306, 3389, 5222, 5223, 5269, 5432, 6379, 6666, 6667,
    6668, 6669, 8000, 8080, 8888, 20000,
];
/// `SSL::ssl_ports`.
const SSL_PORTS: &[u16] = &[443, 465, 563, 585, 614, 636, 989, 990, 992, 993, 995, 5223];
const SSH_PORT: u16 = 22;
const DPD_BUFFER_SIZE: usize = 1024;
const DPD_MAX_PACKETS: usize = 100;
const INACTIVITY_TIMEOUT: f64 = 300.0;
const CLOSE_DELAY: f64 = 5.0;
/// How far apart the SYNs of both sides can be when they open one connection together.
const SIMULTANEOUS_OPEN: f64 = 1.0;
/// Out-of-order bytes held per direction before the stream counts as lost,
/// with SEGMENT_OVERHEAD for each segment.
const MAX_PENDING: usize = 4 << 20;
/// What a held segment costs besides its data: its place in the map and the
/// allocation. Without it, one-byte segments would use far more than the budget.
const SEGMENT_OVERHEAD: usize = 96;
/// Out-of-order bytes held across all connections. A capture that drops
/// packets leaves holes that hold back every later byte of a stream; past
/// this, the stream that adds more counts as lost, as one past MAX_PENDING does.
const MAX_PENDING_TOTAL: usize = 256 << 20;
/// The same with `--lite`.
const LITE_PENDING_TOTAL: usize = 8 << 20;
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
    /// The first packet of this side was a SYN, so its stream is read from the start.
    from_syn: bool,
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
    /// Whether the stream started with a SYN numbered `seq`, so that another
    /// SYN with this number is a retransmission.
    fn starts_at(&self, seq: u32) -> bool {
        self.next_seq == Some(seq.wrapping_add(1).wrapping_add(self.next as u32))
    }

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
            // A longer copy of a held segment adds its tail; the held bytes win.
            let held = self.pending.get(&offset).map(Vec::len);
            let more = match held {
                Some(held) => data.len().saturating_sub(held),
                None => data.len() + SEGMENT_OVERHEAD,
            };
            if self.pending_bytes + more > MAX_PENDING {
                self.lost = true;
                self.pending.clear();
                self.pending_bytes = 0;
            } else if more > 0 {
                self.pending_bytes += more;
                self.pending.entry(offset).or_default().extend_from_slice(&data[held.unwrap_or(0)..]);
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
            self.pending_bytes -= block.len() + SEGMENT_OVERHEAD;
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
    detects_ssh: bool,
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
    /// The originator's last bytes, if they can be the start of a ClientHello.
    hello: Vec<u8>,
}

/// Whether `h` is too short for [`tls_client_signature`] or [`tls_server_signature`] but can
/// still become one: a record header can come in a segment of its own.
fn tls_start(h: &[u8], hello: u8) -> bool {
    h.len() < 11
        && h.iter().enumerate().all(|(i, &b)| match i {
            0 => b == 0x16,
            1 => b == 3,
            2 => b <= 3,
            5 => b == hello,
            9 => b == 3 || (hello == 2 && b == 0x7f),
            _ => true,
        })
}

/// Whether `h` starts with a whole TLS alert record, as from a server that refuses the ClientHello.
fn tls_alert(h: &[u8]) -> bool {
    matches!(h, [0x15, 3, 0..=3, 0, 2, 1 | 2, _, ..])
}

/// The same as [`tls_start`] for the first bytes of a stream of TLS or SSH.
fn may_start(h: &[u8]) -> bool {
    let alert = !h.is_empty() && h.iter().zip([0x15, 3]).all(|(a, b)| *a == b) && h.get(2).is_none_or(|b| *b <= 3);
    let ssh = h.len() < 6 && h.iter().zip(b"ssh-").all(|(a, b)| a.to_ascii_lowercase() == *b) && h.get(4).is_none_or(|b| matches!(b, b'1' | b'2'));
    tls_start(h, 1) || tls_start(h, 2) || (alert && (h.len() < 7 || tls_start(&h[7..], 2))) || ssh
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
    /// The responder port is a TLS port: the first data starts the analyzer.
    /// A connection without data, such as a port scan's, never needs one.
    ssl_port: bool,
    ssl: Option<Box<Tls>>,
    ssh: Option<Box<Ssh>>,
    dns: Option<Box<DnsTcp>>,
    /// The server's side, then the client's.
    dns_sides: [DnsSide; 2],
    dpd: Option<Dpd>,
    upgrade: Option<Upgrade>,
    /// The first bytes of a side whose SYN is missing, too few to tell the protocol.
    undecided: Vec<u8>,
    closing: Option<f64>,
}

impl Conn {
    /// Whether only the server's SYN-ACK has come, ahead of the client's SYN,
    /// as in a mirrored capture that swaps packets.
    fn awaits_syn(&self) -> bool {
        !self.orig.seen && self.resp.established && self.resp.size == 0
    }

    /// Whether `syn`, a SYN without an ACK, starts a new connection between the
    /// same ports, which the server can open as well as the client.
    fn replaced_by(&self, syn: &Segment, now: f64) -> bool {
        if self.closing.is_some() {
            return true;
        }
        let from_orig = (syn.src, syn.sport) == (self.info.orig_h, self.info.orig_p);
        let side = if from_orig { &self.orig } else { &self.resp };
        if side.seen {
            // Another sequence number: the capture missed the end of this one.
            !side.starts_at(syn.seq)
        } else if from_orig {
            !self.awaits_syn()
        } else {
            // Only a SYN that crosses the client's on the way opens the same connection.
            let crossing = self.orig.from_syn && self.orig.size == 0 && now - self.last <= SIMULTANEOUS_OPEN;
            !crossing
        }
    }

    fn deadline(&self) -> f64 {
        let idle = self.last + INACTIVITY_TIMEOUT;
        self.closing.map_or(idle, |c| c.min(idle))
    }

    /// Out-of-order bytes held for both directions, with their overhead.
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

pub(crate) struct Table {
    zeek: ZeekVersion,
    features: Features,
    /// The connections, within the limits on their number and on the
    /// out-of-order bytes they hold. Boxed: a busy table is mostly spare
    /// slots, and those stay small.
    conns: Bounded<Key, Box<Conn>>,
    now: f64,
    created: u64,
    /// Connections ended early to stay under the limit.
    evicted: u64,
    /// Streams given up to stay under MAX_PENDING_TOTAL.
    cut: u64,
    /// Stream bytes handed to the TLS, SSH and DNS parsers and the protocol detection.
    parsed: u64,
}

impl Table {
    pub fn new(zeek: ZeekVersion, features: Features, max_connections: usize, lite: bool) -> Self {
        Table {
            zeek,
            features,
            conns: Bounded::new(max_connections, if lite { LITE_PENDING_TOTAL } else { MAX_PENDING_TOTAL }),
            now: f64::NEG_INFINITY,
            created: 0,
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

    /// Advances network time, removing connections whose timers expired.
    pub fn advance(&mut self, ts: f64, sink: &mut Sink) -> io::Result<()> {
        if ts > self.now {
            self.now = ts;
        }
        while let Some(conn) = self.conns.expire(micros(self.now)) {
            remove(conn, self.now, sink)?;
        }
        Ok(())
    }

    /// Removes every remaining connection, as Zeek does when the input ends.
    pub fn finish(&mut self, sink: &mut Sink) -> io::Result<()> {
        let now = self.now;
        let mut conns = self.conns.drain();
        conns.sort_by(|a, b| a.last.total_cmp(&b.last));
        for conn in conns {
            remove(conn, now, sink)?;
        }
        Ok(())
    }

    pub fn packet(&mut self, ts: f64, seg: &Segment, sink: &mut Sink) -> io::Result<()> {
        self.advance(ts, sink)?;
        let now = self.now;
        let k = key(seg.src, seg.sport, seg.dst, seg.dport);
        let pure_syn = seg.flags & SYN != 0 && seg.flags & ACK == 0;
        // A new SYN can start a new connection on the same ports, in either direction.
        if pure_syn && self.conns.get(&k).is_some_and(|c| c.replaced_by(seg, now)) {
            let conn = self.conns.remove(&k).expect("connection");
            remove(conn, now, sink)?;
        }
        if !self.conns.contains(&k) {
            if seg.payload.is_empty() && seg.flags & SYN == 0 {
                return Ok(());
            }
            let likely = |p: u16| LIKELY_SERVER_PORTS.contains(&p);
            // Only a server sends a SYN-ACK, whatever its port.
            let syn_ack = seg.flags & SYN != 0 && !pure_syn;
            let flip = syn_ack || (!pure_syn && likely(seg.sport) && (!likely(seg.dport) || seg.sport < seg.dport));
            // Zeek then does not detect SSH on a port that it does not know as a server's.
            let detects_ssh = !(syn_ack && self.zeek.is_compat() && !likely(seg.sport));
            let (orig_h, orig_p, resp_h, resp_p) =
                if flip { (seg.dst, seg.dport, seg.src, seg.sport) } else { (seg.src, seg.sport, seg.dst, seg.dport) };
            let uid = uid(self.created, &k, ts);
            self.created += 1;
            let ssl_port = SSL_PORTS.contains(&resp_p);
            let conn = Box::new(Conn {
                info: ConnInfo { uid, orig_h, orig_p, resp_h, resp_p },
                last: now,
                orig: Endpoint::default(),
                resp: Endpoint::default(),
                partial: false,
                midstream: false,
                ssl_port,
                ssl: None,
                ssh: (resp_p == SSH_PORT).then(|| Box::new(Ssh::new(self.zeek, self.features))),
                dns: (self.features.extended && is_dns_port(resp_p)).then(Box::default),
                dns_sides: [DnsSide::Unknown(Vec::new()), DnsSide::Unknown(Vec::new())],
                dpd: Some(Dpd { detects_ssh, ..Dpd::default() }),
                upgrade: (self.features.extended && !ssl_port && resp_p != SSH_PORT).then(Upgrade::default),
                undecided: Vec::new(),
                closing: None,
            });
            let due = micros(conn.deadline());
            // In a full table, the least recently active connection ends as its timeout would end it.
            if let Some(ended) = self.conns.insert(k, conn, due) {
                self.evicted += 1;
                remove(ended, now, sink)?;
            }
        }
        let (zeek, features) = (self.zeek, self.features);
        let conn = self.conns.get_mut(&k).expect("connection");
        conn.last = now;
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
            endpoint.from_syn = syn;
        }
        if syn {
            if endpoint.next_seq.is_none() {
                endpoint.next_seq = Some(seg.seq.wrapping_add(1));
            }
        } else if endpoint.next_seq.is_none() {
            endpoint.next_seq = Some(seg.seq);
        }

        // Without extended mode, a partial connection is not parsed, so it holds nothing back.
        let ignored = conn.partial && !features.extended;
        if !seg.payload.is_empty() && conn.wants_data() && !ignored {
            let seq = if syn { seg.seq.wrapping_add(1) } else { seg.seq };
            let endpoint = if is_orig { &mut conn.orig } else { &mut conn.resp };
            let lost = endpoint.lost;
            let chunks = endpoint.accept(seq, seg.payload);
            self.cut += u64::from(endpoint.lost && !lost);
            for chunk in chunks {
                self.parsed += chunk.len() as u64;
                deliver(conn, zeek, features, now, sink, is_orig, chunk)?;
            }
        } else if !seg.payload.is_empty() {
            let endpoint = if is_orig { &mut conn.orig } else { &mut conn.resp };
            if let Some(next_seq) = endpoint.next_seq {
                let end = endpoint.next as i64 + i64::from(seg.seq.wrapping_sub(next_seq) as i32) + seg.payload.len() as i64;
                endpoint.size = endpoint.size.max(end.max(0) as u64);
            }
        }
        if ignored || !conn.wants_data() {
            for endpoint in [&mut conn.orig, &mut conn.resp] {
                endpoint.pending.clear();
                endpoint.pending_bytes = 0;
            }
        }
        if seg.flags & FIN != 0 {
            if is_orig { conn.orig.fin = true } else { conn.resp.fin = true }
            if conn.orig.fin && conn.resp.fin && conn.closing.is_none() {
                conn.closing = Some(now + CLOSE_DELAY);
            }
        }
        if seg.flags & RST != 0 && conn.closing.is_none() {
            conn.closing = Some(now + CLOSE_DELAY);
        }
        let (held, due) = (conn.held(), micros(conn.deadline()));
        if self.conns.settle(&k, held, due) {
            // Over the budget: this connection gives up the streams it holds
            // back, as one past MAX_PENDING does.
            let conn = self.conns.get_mut(&k).expect("connection");
            for endpoint in [&mut conn.orig, &mut conn.resp].into_iter().filter(|e| e.pending_bytes > 0) {
                endpoint.lost = true;
                endpoint.pending.clear();
                endpoint.pending_bytes = 0;
                self.cut += 1;
            }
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

/// How far one side of a DNS connection without a SYN is known to start at a message.
enum DnsSide {
    /// The first bytes, too few to tell.
    Unknown(Vec<u8>),
    /// It does, so it is read.
    Read,
    /// It starts inside a message.
    Skip,
}

/// Hands the DNS parser the bytes of one side, once that side is known to start at a message.
/// The two sides are independent: the parser needs the queries of the client for nothing.
fn deliver_dns(conn: &mut Conn, now: f64, sink: &mut Sink, is_orig: bool, chunk: &[u8]) -> io::Result<()> {
    let Some(dns) = conn.dns.as_mut().filter(|dns| dns.active()) else { return Ok(()) };
    let mut ctx = Ctx { now, conn: &conn.info, sink, size: conn.orig.size + conn.resp.size };
    let from_syn = if is_orig { conn.orig.from_syn } else { conn.resp.from_syn };
    let side = &mut conn.dns_sides[usize::from(is_orig)];
    match side {
        DnsSide::Unknown(head) if conn.partial && !from_syn => {
            head.extend_from_slice(chunk);
            match dns_start(head, is_orig) {
                None => Ok(()),
                Some(true) => {
                    let head = std::mem::take(head);
                    *side = DnsSide::Read;
                    dns.deliver(&mut ctx, is_orig, &head)
                }
                Some(false) => {
                    *side = DnsSide::Skip;
                    // Only the server's side has the records.
                    if !is_orig {
                        conn.dns = None;
                    }
                    Ok(())
                }
            }
        }
        DnsSide::Skip => Ok(()),
        _ => dns.deliver(&mut ctx, is_orig, chunk),
    }
}

fn deliver(conn: &mut Conn, zeek: ZeekVersion, features: Features, now: f64, sink: &mut Sink, is_orig: bool, mut chunk: Vec<u8>) -> io::Result<()> {
    if conn.partial && !features.extended {
        return Ok(());
    }
    deliver_dns(conn, now, sink, is_orig, &chunk)?;
    if conn.partial {
        // The handshake was not captured, so the stream may start anywhere:
        // only a signature on its first bytes starts an analyzer.
        // A side whose SYN was captured is read from its start, so its analyzers go on.
        let from_syn = if is_orig { conn.orig.from_syn } else { conn.resp.from_syn };
        if !conn.midstream && !from_syn {
            conn.ssl_port = false;
            // An analyzer that has read the other side from its SYN, where only the SYN-ACK is
            // missing, goes on if this side starts as its protocol does. Else it logs what it has.
            let started = conn.dpd.as_ref().is_none_or(|dpd| dpd.size > 0);
            conn.undecided.append(&mut chunk);
            if started && !tls_alert(&conn.undecided) && may_start(&conn.undecided) {
                return Ok(());
            }
            chunk = std::mem::take(&mut conn.undecided);
            conn.midstream = true;
            let keep_ssl = started && (tls_client_signature(&chunk) || tls_server_signature(&chunk) || tls_alert(&chunk));
            let keep_ssh = started && ssh_signature(&chunk);
            let mut ctx = Ctx { now, conn: &conn.info, sink, size: conn.orig.size + conn.resp.size };
            let mut ended = false;
            if !keep_ssl && let Some(mut ssl) = conn.ssl.take() {
                ssl.finish(&mut ctx)?;
                ended = started;
            }
            if !keep_ssh && let Some(mut ssh) = conn.ssh.take() {
                ssh.finish(&mut ctx)?;
                ended |= started;
            }
            // The connection has its record, so the bytes kept for detection do not start a second one.
            if ended {
                conn.dpd = None;
                conn.upgrade = None;
            }
        }
    }
    if std::mem::take(&mut conn.ssl_port) {
        conn.ssl = Some(Box::new(Tls::new(zeek, features)));
    }
    let size = conn.orig.size + conn.resp.size;
    let Conn { info, ssl, ssh, dpd, upgrade, .. } = conn;
    let mut ctx = Ctx { now, conn: info, sink, size };
    if let Some(a) = ssl.as_mut().filter(|a| a.active()) {
        a.deliver(&mut ctx, is_orig, &chunk)?;
    }
    if let Some(a) = ssh.as_mut().filter(|a| a.active()) {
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
        // The ClientHello can come in pieces, the first too short to tell.
        if is_orig && !first {
            state.hello.extend_from_slice(&chunk);
            if !tls_client_signature(&state.hello) && !tls_start(&state.hello, 1) {
                state.hello.clear();
            }
        }
        if ssl.is_some() || ssh.is_some() {
            *upgrade = None;
        } else if is_orig && tls_client_signature(&state.hello) {
            let protocol = upgrade_protocol(&state.prelude, ctx.conn.resp_p);
            let mut analyzer = Box::new(Tls::starttls(zeek, features, protocol));
            analyzer.deliver(&mut ctx, is_orig, &state.hello)?;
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

    // As Zeek's TLS signatures, a hello of either kind from either side.
    let head = &state.heads[side];
    if (tls_client_signature(head) || tls_server_signature(head)) && ssl.is_none() {
        let mut analyzer = Box::new(Tls::new(zeek, features));
        for (orig, data) in &state.chunks {
            if analyzer.active() {
                analyzer.deliver(&mut ctx, *orig, data)?;
            }
        }
        *ssl = Some(analyzer);
    }
    state.ssh[side] = state.ssh[side] || ssh_signature(&state.heads[side]);
    if state.ssh[0] && state.ssh[1] && ssh.is_none() && state.detects_ssh {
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

fn remove(mut conn: Box<Conn>, now: f64, sink: &mut Sink) -> io::Result<()> {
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
pub(crate) mod tests {
    use super::*;

    fn test_sink(dir: &std::path::Path) -> Sink {
        Sink { local: Vec::new(), writer: super::super::writer::HourlyWriter::new(dir), known_certs: Default::default(), summary: Default::default(), live: None }
    }

    fn segment(port: u16, seq: u32, flags: u8, payload: &[u8]) -> Segment<'_> {
        Segment { src: [10, 0, 0, 1].into(), dst: [10, 0, 0, 2].into(), sport: port, dport: 443, seq, flags, payload, tunnel_depth: 0, udp: false }
    }

    #[test]
    fn a_full_table_ends_its_least_recently_active_connection() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = test_sink(dir.path());
        let mut table = Table::new(ZeekVersion::V9, Features::default(), 2, false);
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
        let mut table = Table::new(ZeekVersion::V9, Features::default(), 100, false);
        table.conns = Bounded::new(100, SEGMENT_OVERHEAD + 10);
        table.packet(1.0, &segment(1000, 0, SYN, b""), &mut sink).unwrap();
        // A hole before byte 100: the 5 bytes after it wait, within the budget.
        table.packet(1.1, &segment(1000, 100, ACK, b"later"), &mut sink).unwrap();
        assert_eq!((table.conns.held(), table.shed()), (SEGMENT_OVERHEAD + 5, (0, 0)));
        // 12 more bytes behind a hole go over it, so the stream is given up.
        table.packet(1.2, &segment(1001, 0, SYN, b""), &mut sink).unwrap();
        table.packet(1.3, &segment(1001, 100, ACK, b"0123456789AB"), &mut sink).unwrap();
        assert_eq!((table.conns.held(), table.shed()), (SEGMENT_OVERHEAD + 5, (0, 1)));
        let cut = table.conns.values().find(|c| c.info.orig_p == 1001).unwrap();
        assert!(cut.orig.lost && cut.orig.pending.is_empty());
        // Bytes behind a hole are not parsed; bytes in order are.
        assert_eq!(table.parsed(), 0);
        table.packet(1.4, &segment(1003, 0, SYN, b""), &mut sink).unwrap();
        table.packet(1.5, &segment(1003, 1, ACK, b"\x16\x03\x01"), &mut sink).unwrap();
        assert_eq!(table.parsed(), 3);
        // Ending connections returns what they held.
        table.finish(&mut sink).unwrap();
        assert_eq!(table.conns.held(), 0);
        table.packet(2.0, &segment(1002, 0, SYN, b""), &mut sink).unwrap();
        table.packet(2.1, &segment(1002, 100, ACK, b"wait"), &mut sink).unwrap();
        table.advance(1000.0, &mut sink).unwrap();
        assert_eq!((table.conns.held(), table.conns.len()), (0, 0));
    }

    #[test]
    fn a_new_syn_replaces_a_connection_whose_end_was_missed() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = test_sink(dir.path());
        let mut table = Table::new(ZeekVersion::V9, Features::default(), 100, false);
        table.packet(1.0, &segment(1000, 7, SYN, b""), &mut sink).unwrap();
        table.packet(1.1, &segment(1000, 8, ACK, b"abc"), &mut sink).unwrap();
        // A late copy of the first SYN changes nothing.
        table.packet(20.0, &segment(1000, 7, SYN, b""), &mut sink).unwrap();
        assert_eq!(table.connections(), 1);
        table.packet(60.0, &segment(1000, 9000, SYN, b""), &mut sink).unwrap();
        table.packet(60.1, &segment(1000, 9001, ACK, b"defg"), &mut sink).unwrap();
        assert_eq!((table.connections(), table.conns.len(), table.parsed()), (2, 1, 7));
    }

    #[test]
    fn the_server_can_open_the_next_connection() {
        // The SYN of port 443 to port 1000, after `packets` from both sides.
        let opened = |packets: &[(f64, bool, u8)], ts: f64| {
            let dir = tempfile::tempdir().unwrap();
            let mut sink = test_sink(dir.path());
            let mut table = Table::new(ZeekVersion::V9, Features::default(), 10, false);
            for &(ts, client, flags) in packets {
                let packet = if client { segment(1000, 7, flags, b"") } else { reply(1000, 70, flags, b"") };
                table.packet(ts, &packet, &mut sink).unwrap();
            }
            table.packet(ts, &reply(1000, 9000, SYN, b""), &mut sink).unwrap();
            table.connections()
        };
        let (syn, syn_ack) = ((1.0, true, SYN), (1.1, false, SYN | ACK));
        assert_eq!(opened(&[syn, syn_ack, (1.2, true, FIN | ACK), (1.3, false, FIN | ACK)], 2.0), 2);
        assert_eq!(opened(&[syn, (1.1, false, RST | ACK)], 2.0), 2);
        // The capture missed the end, or the answer.
        assert_eq!(opened(&[syn, syn_ack], 60.0), 2);
        assert_eq!(opened(&[syn], 3.0), 2);
        // Both sides open the same connection.
        assert_eq!(opened(&[syn], 1.1), 1);
    }

    #[test]
    fn a_server_syn_follows_a_one_sided_connection() {
        for from_syn in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let mut sink = test_sink(dir.path());
            let mut table = Table::new(ZeekVersion::V9, Features::default(), 10, false);
            if from_syn {
                table.packet(1.0, &segment(1000, 7, SYN, b""), &mut sink).unwrap();
            }
            table.packet(1.1, &segment(1000, 8, ACK, b"abc"), &mut sink).unwrap();
            table.packet(1.2, &reply(1000, 9000, SYN, b""), &mut sink).unwrap();
            let conn = table.conns.values().next().unwrap();
            assert_eq!((table.connections(), conn.info.orig_p, conn.info.resp_p), (2, 443, 1000), "{from_syn}");
        }
    }

    #[test]
    fn an_alert_is_kept_without_the_syn_ack() {
        let hello = long_client_hello();
        let alert = b"\x15\x03\x03\x00\x02\x02\x28";
        // The alert alone, in two pieces, and before other bytes.
        for (pieces, more) in [(vec![7], &b""[..]), (vec![3, 7], b""), (vec![7], b"\x15\x03\x03\x00\x02\x01\x00")] {
            let dir = tempfile::tempdir().unwrap();
            let mut sink = test_sink(dir.path());
            let mut table = Table::new(ZeekVersion::Native, Features::extended(), 10, false);
            table.packet(1.0, &segment(1000, 5, SYN, b""), &mut sink).unwrap();
            table.packet(1.1, &segment(1000, 6, ACK, &hello), &mut sink).unwrap();
            let mut at = 0;
            for &end in &pieces {
                table.packet(1.2, &reply(1000, 71 + at as u32, ACK, &alert[at..end]), &mut sink).unwrap();
                at = end;
            }
            table.packet(1.3, &reply(1000, 78, ACK | FIN, more), &mut sink).unwrap();
            table.finish(&mut sink).unwrap();
            sink.writer.finish().unwrap();
            let day = std::fs::read_dir(dir.path()).unwrap().next().unwrap().unwrap().path();
            let log = std::fs::read_dir(day).unwrap().next().unwrap().unwrap().path();
            let mut found = false;
            crate::gz::for_each_line(&log, |line| {
                found |= String::from_utf8_lossy(line).contains("\"ssl_history\":\"Cl");
                Ok::<_, io::Error>(())
            })
            .unwrap();
            assert!(found, "{pieces:?}");
        }
    }

    #[test]
    fn streams_past_the_limit_count_and_partial_ones_hold_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = test_sink(dir.path());
        let mut table = Table::new(ZeekVersion::V9, Features::default(), 100, false);
        table.packet(1.0, &segment(1000, 0, SYN, b""), &mut sink).unwrap();
        let data = vec![0; 60_000];
        for i in 0..100 {
            table.packet(1.1, &segment(1000, 100 + i * 60_000, ACK, &data), &mut sink).unwrap();
        }
        assert_eq!(table.shed(), (0, 1));
        // Seen without its SYN: nothing will parse it.
        table.packet(1.2, &segment(1001, 1, ACK, b"abc"), &mut sink).unwrap();
        table.packet(1.3, &segment(1001, 100, ACK, b"later"), &mut sink).unwrap();
        assert_eq!((table.conns.held(), table.parsed()), (0, 0));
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
    fn a_longer_copy_of_a_held_segment_adds_its_tail() {
        let mut e = Endpoint { next_seq: Some(0), ..Default::default() };
        assert!(e.accept(5, b"wor").is_empty());
        assert!(e.accept(5, b"WORld!").is_empty());
        assert!(e.accept(5, b"w").is_empty());
        assert_eq!(e.pending_bytes, 6 + SEGMENT_OVERHEAD);
        assert_eq!(e.accept(0, b"hello").concat(), b"helloworld!");
        assert_eq!((e.pending_bytes, e.next), (0, 11));
    }

    #[test]
    fn tiny_segments_count_their_overhead() {
        let mut e = Endpoint { next_seq: Some(0), ..Default::default() };
        let mut most = 0;
        for i in 0..MAX_PENDING as u32 / 64 {
            e.accept(10 + 2 * i, b"x");
            most = most.max(e.pending.len());
        }
        assert!(e.lost && e.pending.is_empty());
        assert_eq!(most, MAX_PENDING / (SEGMENT_OVERHEAD + 1));
    }

    #[test]
    fn a_tls_port_gets_its_analyzer_with_the_first_data() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = test_sink(dir.path());
        let mut table = Table::new(ZeekVersion::Native, Features::extended(), 100, false);
        table.packet(1.0, &segment(1000, 0, SYN, b""), &mut sink).unwrap();
        assert!(table.conns.values().all(|c| c.ssl.is_none() && c.ssl_port && c.wants_data()));
        table.packet(1.1, &segment(1000, 1, ACK, b"\x16\x03\x01"), &mut sink).unwrap();
        assert!(table.conns.values().all(|c| c.ssl.is_some() && !c.ssl_port));
    }

    fn reply(port: u16, seq: u32, flags: u8, payload: &[u8]) -> Segment<'_> {
        Segment { src: [10, 0, 0, 2].into(), dst: [10, 0, 0, 1].into(), sport: 443, dport: port, seq, flags, payload, tunnel_depth: 0, udp: false }
    }

    #[test]
    fn a_syn_ack_can_come_before_its_syn() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = test_sink(dir.path());
        for zeek in [ZeekVersion::Native, ZeekVersion::V9] {
            let mut table = Table::new(zeek, Features::default(), 100, false);
            table.packet(1.0, &reply(1000, 70, SYN | ACK, b""), &mut sink).unwrap();
            table.packet(1.1, &segment(1000, 5, SYN, b""), &mut sink).unwrap();
            table.packet(1.2, &segment(1000, 6, ACK, b"\x16\x03\x01"), &mut sink).unwrap();
            table.packet(1.3, &reply(1000, 71, ACK, b"\x16\x03\x03"), &mut sink).unwrap();
            assert_eq!((table.connections(), table.parsed()), (1, 6), "{zeek}");
            assert!(table.conns.values().all(|c| !c.partial && c.resp.established));
            // After the server's data, a SYN is of a new connection.
            table.packet(2.0, &reply(1001, 70, SYN | ACK, b""), &mut sink).unwrap();
            table.packet(2.1, &reply(1001, 71, ACK, b"data"), &mut sink).unwrap();
            table.packet(2.2, &segment(1001, 5, SYN, b""), &mut sink).unwrap();
            assert_eq!(table.connections(), 3, "{zeek}");
        }
    }

    /// A TLS 1.2 ClientHello of over 1,024 bytes, for `a.example`, with the key share before the server name.
    pub(crate) fn long_client_hello() -> Vec<u8> {
        let sized = |head: &[u8], body: &[u8]| [head, &(body.len() as u16).to_be_bytes(), body].concat();
        let share = sized(b"\x00\x1d", &[7; 32]);
        let name = sized(b"\x00", b"a.example");
        let extensions = [sized(b"\x00\x33", &sized(b"", &share)), sized(b"\x00\x00", &sized(b"", &name)), sized(b"\x00\x15", &[0; 1200])].concat();
        let body = [&b"\x03\x03"[..], &[1; 32], b"\0", b"\x00\x02\x13\x01", b"\x01\0", &sized(b"", &extensions)].concat();
        sized(b"\x16\x03\x01", &[&b"\x01\0"[..], &(body.len() as u16).to_be_bytes(), &body].concat())
    }

    #[test]
    fn a_missing_syn_ack_keeps_what_the_client_sent() {
        let hello = long_client_hello();
        for server in [&b"\x16\x03\x03\x00\x7a\x02\x00\x00\x76\x03\x03"[..], b"in the middle"] {
            let dir = tempfile::tempdir().unwrap();
            let mut sink = test_sink(dir.path());
            let mut table = Table::new(ZeekVersion::Native, Features::extended(), 100, false);
            table.packet(1.0, &segment(1000, 5, SYN, b""), &mut sink).unwrap();
            table.packet(1.1, &segment(1000, 6, ACK, &hello), &mut sink).unwrap();
            table.packet(1.2, &reply(1000, 71, ACK, server), &mut sink).unwrap();
            // The analyzer goes on where the server's hello starts its stream.
            assert!(table.conns.values().all(|c| c.partial && c.ssl.is_some() == (server[0] == 0x16)));
            table.finish(&mut sink).unwrap();
            assert_eq!(sink.summary.ssl, 1);
        }
    }

    #[test]
    fn a_syn_ack_shows_the_server_on_any_port() {
        let swap = |s: Segment<'static>| Segment { sport: if s.sport == 443 { 2222 } else { s.sport }, dport: if s.dport == 443 { 2222 } else { s.dport }, ..s };
        for (zeek, ssh) in [(ZeekVersion::Native, true), (ZeekVersion::V9, false)] {
            for with_syn in [true, false] {
                let dir = tempfile::tempdir().unwrap();
                let mut sink = test_sink(dir.path());
                let mut table = Table::new(zeek, Features::default(), 100, false);
                table.packet(1.0, &swap(reply(40001, 70, SYN | ACK, b"")), &mut sink).unwrap();
                if with_syn {
                    table.packet(1.1, &swap(segment(40001, 5, SYN, b"")), &mut sink).unwrap();
                }
                table.packet(1.2, &swap(segment(40001, 6, ACK, b"SSH-2.0-a\r\n")), &mut sink).unwrap();
                table.packet(1.3, &swap(reply(40001, 71, ACK, b"SSH-2.0-b\r\n")), &mut sink).unwrap();
                assert_eq!(table.connections(), 1);
                let conn = table.conns.values().next().unwrap();
                assert_eq!((conn.info.resp_p, conn.partial, conn.ssh.is_some()), (2222, false, ssh), "{zeek} {with_syn}");
            }
        }
    }

    #[test]
    fn dnssec_over_tcp_needs_no_syn_ack() {
        // A response with one DNSKEY of ML-DSA-44's private number, after its length.
        let mut response = vec![0x12, 0x34, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 48, 0, 1];
        response.extend([0, 0, 48, 0, 1, 0, 0, 14, 16, 0, 8, 1, 1, 3, 13, 1, 2, 3, 4]);
        let message = [&(response.len() as u16).to_be_bytes()[..], &response].concat();
        let query = [&[0, 17, 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0][..], &[0, 48, 0, 1]].concat();
        // The SYN or not, and where the response is cut.
        for with_syn in [true, false] {
            for split in 1..message.len() {
                let dir = tempfile::tempdir().unwrap();
                let mut sink = test_sink(dir.path());
                let mut table = Table::new(ZeekVersion::Native, Features::extended(), 10, false);
                if with_syn {
                    table.packet(1.0, &segment_to(53, 5, SYN, b""), &mut sink).unwrap();
                }
                table.packet(1.1, &segment_to(53, 6, ACK, &query), &mut sink).unwrap();
                let from_dns = |seq, payload| Segment { sport: 53, ..reply(1000, seq, ACK, payload) };
                table.packet(1.2, &from_dns(71, &message[..split]), &mut sink).unwrap();
                table.packet(1.3, &from_dns(71 + split as u32, &message[split..]), &mut sink).unwrap();
                table.finish(&mut sink).unwrap();
                assert_eq!(sink.summary.dnssec, 1, "{with_syn} {split}");
            }
        }
        // Neither SYN was captured. Each packet is (from the client, bytes), in the order of arrival.
        let records = |packets: &[(bool, &[u8])]| {
            let dir = tempfile::tempdir().unwrap();
            let mut sink = test_sink(dir.path());
            let mut table = Table::new(ZeekVersion::Native, Features::extended(), 10, false);
            let mut at = [71, 6];
            for &(client, bytes) in packets {
                let seq = at[usize::from(client)];
                at[usize::from(client)] += bytes.len() as u32;
                let packet = if client { segment_to(53, seq, ACK, bytes) } else { Segment { sport: 53, ..reply(1000, seq, ACK, bytes) } };
                table.packet(1.0, &packet, &mut sink).unwrap();
            }
            table.finish(&mut sink).unwrap();
            sink.summary.dnssec
        };
        for cut in 1..query.len() {
            for split in 1..message.len() {
                // The pieces of the two sides alternate, as with a length in a segment of its own.
                let pieces = [(true, &query[..cut]), (false, &message[..split]), (true, &query[cut..]), (false, &message[split..])];
                assert_eq!(records(&pieces), 1, "{cut} {split}");
            }
            // The client's side starts inside a query.
            assert_eq!(records(&[(true, &query[cut..]), (false, &message)]), 1, "{cut}");
        }
        // The server's side starts inside a message, before or after a whole query.
        for cut in 1..message.len() {
            let rest = [&message[cut..], &message].concat();
            assert_eq!(records(&[(true, &query), (false, &rest)]), 0, "{cut}");
            assert_eq!(records(&[(false, &rest), (true, &query)]), 0, "{cut}");
        }
        // Not the start of a message: a capture that begins in the middle.
        assert_eq!(dns_start(&message[3..], false), Some(false));
        assert_eq!(dns_start(&message, true), Some(false));
        assert_eq!([0, 7, 8].map(|n| dns_start(&message[..n], false)), [None, None, Some(true)]);
    }

    #[test]
    fn a_hello_can_come_in_pieces() {
        let hello = long_client_hello();
        for split in 1..30 {
            let dir = tempfile::tempdir().unwrap();
            let mut sink = test_sink(dir.path());
            let mut table = Table::new(ZeekVersion::Native, Features::extended(), 100, false);
            // After STARTTLS.
            table.packet(1.0, &segment_to(2500, 0, SYN, b""), &mut sink).unwrap();
            table.packet(1.1, &segment_to(2500, 1, ACK, b"EHLO a\r\n"), &mut sink).unwrap();
            table.packet(1.2, &segment_to(2500, 9, ACK, &hello[..split]), &mut sink).unwrap();
            table.packet(1.3, &segment_to(2500, 9 + split as u32, ACK, &hello[split..]), &mut sink).unwrap();
            assert!(table.conns.values().all(|c| c.ssl.is_some()), "{split}");
            // From a server whose SYN-ACK is missing, also after an acknowledgment without data.
            table.packet(2.0, &segment(1000, 5, SYN, b""), &mut sink).unwrap();
            table.packet(2.1, &segment(1000, 6, ACK, &hello[..700]), &mut sink).unwrap();
            table.packet(2.2, &reply(1000, 71, ACK, b""), &mut sink).unwrap();
            table.packet(2.3, &segment(1000, 706, ACK, &hello[700..]), &mut sink).unwrap();
            let server = b"\x15\x03\x03\x00\x02\x01\x00\x16\x03\x03\x00\x7a\x02\x00\x00\x76\x03\x03and more of it";
            table.packet(2.4, &reply(1000, 71, ACK, &server[..split]), &mut sink).unwrap();
            table.packet(2.5, &reply(1000, 71 + split as u32, ACK, &server[split..]), &mut sink).unwrap();
            assert!(table.conns.values().all(|c| c.ssl.is_some() && c.undecided.is_empty()), "{split}");
            table.finish(&mut sink).unwrap();
            assert_eq!(sink.summary.ssl, 2, "{split}");
        }
    }

    fn segment_to(dport: u16, seq: u32, flags: u8, payload: &[u8]) -> Segment<'_> {
        Segment { dport, ..segment(1000, seq, flags, payload) }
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
