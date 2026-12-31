//! WireGuard, also as Tailscale and NetBird use it, for extended mode.
//!
//! WireGuard has no negotiation: its version fixes the algorithms, and no message names them. The type
//! and the exact size of the two handshake messages tell which handshake it is:
//!
//! | Handshake | Initiation | Response | Key exchange |
//! |---|---|---|---|
//! | WireGuard version 1 | 148 bytes | 92 bytes | X25519 |
//! | Tailscale 1.106 and later | 1,348 bytes | 1,196 bytes | X25519 with ML-KEM-768 |
//!
//! The larger messages carry an encrypted ML-KEM-768 key and ciphertext (Noise pattern IKhfs, as in
//! `device/noise-protocol.go` of github.com/tailscale/wireguard-go). All other algorithms are the same.
//! Both messages have to be there, and the response has to name the number that the initiation chose, as
//! WireGuard runs on any port. Each such pair gives one record in the `wireguard` log.
//!
//! No message shows whether a tunnel also has a preshared key. NetBird and Rosenpass put the result of
//! a post-quantum key exchange there, so X25519 in the log does not prove that a tunnel lacks one.
//!
//! What runs before the handshake on the same addresses and ports tells more: Tailscale has its own
//! discovery messages, and NetBird uses ICE, like some other products. Tunnels through a relay on TLS,
//! WireGuard inside Geneve (Tailscale peer relays) and WireGuard version 2 are not read.

use std::io;
use std::net::IpAddr;

use super::bounded::Bounded;
use super::decode::{micros, Segment};
use super::json::JsonLine;
use super::tcp::{key, uid, Key};
use super::{ConnInfo, Kind, Sink};

/// The names that the Noise framework gives the two handshakes.
pub(crate) const CLASSICAL: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub(crate) const HYBRID: &str = "Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s";

/// The initiator asks again after 5 seconds, with a new number.
const TIMEOUT: f64 = 30.0;
/// How long the discovery messages of two peers count. Both kinds repeat within seconds while a tunnel is in use.
const DISCOVERY: f64 = 300.0;
/// Tailscale marks a repeated handshake with the highest bit of the type.
const RETRY: u32 = 1 << 31;

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Message {
    response: bool,
    hybrid: bool,
    retry: bool,
    /// The number that the initiator chose for the handshake.
    index: u32,
}

/// A handshake message; `None` for anything else.
fn parse(data: &[u8]) -> Option<Message> {
    let kind = le32(data, 0)?;
    let (response, hybrid) = match (kind & !RETRY, data.len()) {
        (1, 148) => (false, false),
        (1, 1348) => (false, true),
        (2, 92) => (true, false),
        (2, 1196) => (true, true),
        _ => return None,
    };
    Some(Message { response, hybrid, retry: kind & RETRY != 0, index: le32(data, if response { 8 } else { 4 })? })
}

/// Whether `later` is so long after `earlier` that they do not belong together. The tables forget
/// an entry at the same microsecond, so the order of the packets in a capture does not matter.
fn apart(earlier: f64, later: f64, limit: f64) -> bool {
    micros(later) - micros(earlier) >= micros(limit)
}

/// The first and the last message of a series without a pause of [`DISCOVERY`].
#[derive(Clone, Copy)]
struct Series {
    first: f64,
    last: f64,
}

impl Series {
    fn add(series: &mut Option<Series>, ts: f64) {
        match series {
            Some(s) if !apart(s.last, ts, DISCOVERY) => {
                // A message from long before the series says nothing about it.
                if !apart(ts, s.first, DISCOVERY) {
                    s.first = s.first.min(ts);
                }
                s.last = s.last.max(ts);
            }
            _ => *series = Some(Series { first: ts, last: ts }),
        }
    }

    /// Whether one of the messages came at `ts` or shortly before. Later ones do not count, as a
    /// capture in order would not have shown them yet.
    fn before(&self, ts: f64) -> bool {
        self.first <= ts && !apart(self.last, ts, DISCOVERY)
    }
}

/// The messages of each kind with which two peers find a path.
#[derive(Clone, Copy, Default)]
struct Peers {
    disco: Option<Series>,
    ice: Option<Series>,
}

impl Peers {
    /// What tells most about a handshake that ended at `ts`. Tailscale peers can use STUN, too.
    fn before(&self, ts: f64) -> Option<Discovery> {
        if self.disco.is_some_and(|s| s.before(ts)) {
            Some(Discovery::Disco)
        } else {
            self.ice.is_some_and(|s| s.before(ts)).then_some(Discovery::Ice)
        }
    }
}

/// What two peers do to find a path to each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Discovery {
    /// Tailscale's own protocol: its mark, a key of 32 bytes and a nonce of 24 bytes come first.
    Disco,
    /// A STUN Binding request or its answer (RFC 8489) between the peers, as ICE (RFC 8445) sends them.
    Ice,
}

fn discovery(data: &[u8]) -> Option<Discovery> {
    if data.len() >= 62 && data.starts_with(b"TS\xf0\x9f\x92\xac") {
        Some(Discovery::Disco)
    } else if data.len() >= 20 && matches!(data[..2], [0, 1] | [1, 1]) && data[4..8] == [0x21, 0x12, 0xA4, 0x42] {
        Some(Discovery::Ice)
    } else {
        None
    }
}

/// One handshake message, as far as the record needs it.
#[derive(Clone, Copy)]
struct Seen {
    ts: f64,
    from: (IpAddr, u16),
    to: (IpAddr, u16),
    message: Message,
    bytes: usize,
}

/// The two messages of a handshake, in any order, as a capture can have the response first.
#[derive(Default)]
struct Handshake {
    initiation: Option<Seen>,
    response: Option<Seen>,
    logged: bool,
}

pub(crate) struct WireGuardTable {
    handshakes: Bounded<(Key, u32), Handshake>,
    peers: Bounded<Key, Peers>,
    logged: u64,
    /// As in [`super::tcp::Table`].
    salt: u64,
    now: f64,
}

impl WireGuardTable {
    /// Past `limit`, the oldest handshake without its other message is forgotten.
    pub fn new(limit: usize, salt: u64) -> Self {
        WireGuardTable { handshakes: Bounded::new(limit, 0), peers: Bounded::new(limit, 0), logged: 0, salt, now: f64::NEG_INFINITY }
    }

    /// Moves the clock.
    pub fn advance(&mut self, ts: f64) {
        self.now = self.now.max(ts);
        while self.handshakes.expire(micros(self.now)).is_some() {}
        while self.peers.expire(micros(self.now)).is_some() {}
    }

    /// Reads a datagram. False if it is no handshake message.
    pub fn datagram(&mut self, ts: f64, seg: &Segment, sink: &mut Sink) -> io::Result<bool> {
        self.advance(ts);
        let Some(message) = parse(seg.payload) else {
            if let Some(found) = discovery(seg.payload) {
                let k = key(seg.src, seg.sport, seg.dst, seg.dport);
                let due = micros(self.now) + micros(DISCOVERY);
                if !self.peers.contains(&k) {
                    self.peers.insert(k, Peers::default(), due);
                }
                let peers = self.peers.get_mut(&k).expect("peers");
                Series::add(if found == Discovery::Disco { &mut peers.disco } else { &mut peers.ice }, ts);
                self.peers.settle(&k, 0, due);
            }
            return Ok(false);
        };
        let k = key(seg.src, seg.sport, seg.dst, seg.dport);
        let id = (k, message.index);
        if !self.handshakes.contains(&id) {
            self.handshakes.insert(id, Handshake::default(), micros(self.now) + micros(TIMEOUT));
        }
        let handshake = self.handshakes.get_mut(&id).expect("handshake");
        let slot = if message.response { &mut handshake.response } else { &mut handshake.initiation };
        slot.get_or_insert(Seen { ts, from: (seg.src, seg.sport), to: (seg.dst, seg.dport), message, bytes: seg.payload.len() });
        let (Some(asked), Some(answer)) = (handshake.initiation, handshake.response) else { return Ok(true) };
        // A copy of either message adds nothing, and the two sides use the same handshake.
        // The clock does not go back, so the times decide where a capture has the packets in another order.
        let late = apart(asked.ts.min(answer.ts), asked.ts.max(answer.ts), TIMEOUT);
        if handshake.logged || late || asked.from != answer.to || asked.message.hybrid != answer.message.hybrid {
            return Ok(true);
        }
        handshake.logged = true;
        let found = self.peers.get(&k).and_then(|peers| peers.before(asked.ts.max(answer.ts)));
        let info = ConnInfo {
            uid: uid(self.salt + self.logged, &k, asked.ts),
            orig_h: asked.from.0,
            orig_p: asked.from.1,
            resp_h: asked.to.0,
            resp_p: asked.to.1,
        };
        self.logged += 1;
        log(&info, &asked, &answer, found, sink)?;
        Ok(true)
    }

    /// Handshakes with a record.
    pub fn handshakes(&self) -> u64 {
        self.logged
    }
}

fn log(info: &ConnInfo, asked: &Seen, answer: &Seen, found: Option<Discovery>, sink: &mut Sink) -> io::Result<()> {
    let hybrid = answer.message.hybrid;
    let retry = asked.message.retry || answer.message.retry;
    let mut line = JsonLine::new();
    info.header(&mut line, answer.ts);
    line.int("version", 1);
    line.str("cipher_suite", if hybrid { HYBRID } else { CLASSICAL });
    // As the ssl log writes them: WireGuard itself has no names for them.
    line.str("key_exchange", if hybrid { "X25519MLKEM768" } else { "x25519" });
    line.str("cipher", "ChaCha20-Poly1305");
    line.str("hash", "BLAKE2s");
    // Plain WireGuard has neither the larger messages nor the mark for a repeated one.
    if hybrid || retry || found == Some(Discovery::Disco) {
        line.str("product", "Tailscale");
    }
    if let Some(found) = found {
        line.str("peer_discovery", if found == Discovery::Disco { "disco" } else { "ICE" });
    }
    line.int("initiation_bytes", asked.bytes as i128);
    line.int("response_bytes", answer.bytes as i128);
    sink.write(Kind::WireGuard, answer.ts, &line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u32, size: usize, sender: u32, receiver: u32) -> Vec<u8> {
        let mut data = vec![7; size];
        data[..4].copy_from_slice(&kind.to_le_bytes());
        data[4..8].copy_from_slice(&sender.to_le_bytes());
        data[8..12].copy_from_slice(&receiver.to_le_bytes());
        data
    }

    /// (seconds, from the initiator, payload) → the records.
    fn records(packets: &[(f64, bool, Vec<u8>)], limit: usize) -> Vec<serde_json::Value> {
        let out = tempfile::tempdir().unwrap();
        let mut sink = Sink {
            local: Vec::new(),
            writer: super::super::writer::HourlyWriter::new(out.path()),
            known_certs: Default::default(),
            summary: Default::default(),
            live: None,
        };
        let mut table = WireGuardTable::new(limit, 0);
        let (a, b) = (("192.0.2.1".parse().unwrap(), 51820), ("198.51.100.2".parse().unwrap(), 41641));
        for (ts, first, payload) in packets {
            let ((src, sport), (dst, dport)) = if *first { (a, b) } else { (b, a) };
            let seg = Segment { src, dst, sport, dport, seq: 0, flags: 0, payload, tunnel_depth: 0, udp: true };
            table.datagram(1.8e9 + ts, &seg, &mut sink).unwrap();
        }
        assert_eq!(sink.summary.records.of(Kind::WireGuard), table.handshakes());
        sink.writer.finish().unwrap();
        let mut text = String::new();
        for day in std::fs::read_dir(out.path()).unwrap() {
            for log in std::fs::read_dir(day.unwrap().path()).unwrap() {
                let file = std::fs::File::open(log.unwrap().path()).unwrap();
                io::Read::read_to_string(&mut flate2::read::MultiGzDecoder::new(file), &mut text).unwrap();
            }
        }
        text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    #[test]
    fn a_pair_of_messages_is_one_record() {
        let asked = (0.0, true, message(1, 148, 11, 0));
        let answer = (0.1, false, message(2, 92, 22, 11));
        for packets in [
            vec![asked.clone(), answer.clone()],
            vec![answer.clone(), asked.clone()],
            vec![asked.clone(), asked.clone(), answer.clone(), asked.clone(), answer.clone()],
        ] {
            let found = records(&packets, 10);
            assert_eq!(found.len(), 1);
            let row = &found[0];
            assert_eq!((&row["id.orig_h"], &row["id.resp_p"]), (&"192.0.2.1".into(), &41641.into()));
            assert_eq!((&row["cipher_suite"], &row["key_exchange"]), (&CLASSICAL.into(), &"x25519".into()));
            assert!(row.get("product").is_none() && row.get("peer_discovery").is_none(), "{row}");
        }
        // A new handshake of the tunnel is a new record.
        let again = [(120.0, true, message(1, 148, 12, 0)), (120.1, false, message(2, 92, 23, 12))];
        assert_eq!(records(&[&[asked, answer][..], &again].concat(), 10).len(), 2);
    }

    #[test]
    fn the_size_shows_ml_kem() {
        let found = records(&[(0.0, true, message(RETRY | 1, 1348, 11, 0)), (0.1, false, message(2, 1196, 22, 11))], 10);
        assert_eq!(found.len(), 1);
        assert_eq!((&found[0]["cipher_suite"], &found[0]["product"]), (&HYBRID.into(), &"Tailscale".into()));
        assert_eq!((&found[0]["initiation_bytes"], &found[0]["response_bytes"]), (&1348.into(), &1196.into()));
    }

    #[test]
    fn what_only_looks_like_a_handshake_has_no_record() {
        let asked = || (0.0, true, message(1, 148, 11, 0));
        for (name, packets) in [
            ("no answer", vec![asked()]),
            ("another number", vec![asked(), (0.1, false, message(2, 92, 22, 12))]),
            ("from the same side", vec![asked(), (0.1, true, message(2, 92, 22, 11))]),
            ("another size", vec![asked(), (0.1, false, message(2, 93, 22, 11))]),
            ("a reserved byte", vec![asked(), (0.1, false, message(0x102, 92, 22, 11))]),
            ("two kinds of handshake", vec![asked(), (0.1, false, message(2, 1196, 22, 11))]),
            ("too late, read in reverse", vec![(TIMEOUT + 1.0, false, message(2, 92, 22, 11)), asked()]),
            ("too late", vec![asked(), (TIMEOUT + 1.0, false, message(2, 92, 22, 11))]),
            ("just too late, read in reverse", vec![(TIMEOUT, false, message(2, 92, 22, 11)), asked()]),
            ("just too late", vec![asked(), (TIMEOUT, false, message(2, 92, 22, 11))]),
        ] {
            assert!(records(&packets, 10).is_empty(), "{name}");
        }
        let answer = || (TIMEOUT - 0.001, false, message(2, 92, 22, 11));
        assert_eq!((records(&[asked(), answer()], 10).len(), records(&[answer(), asked()], 10).len()), (1, 1));
        // The oldest one makes room.
        let packets = [asked(), (0.1, true, message(1, 148, 12, 0)), (0.2, false, message(2, 92, 22, 11)), (0.3, false, message(2, 92, 23, 12))];
        assert_eq!((records(&packets, 1).len(), records(&packets, 2).len()), (0, 2));
    }

    #[test]
    fn the_messages_before_the_handshake_tell_the_product() {
        let disco = [b"TS\xf0\x9f\x92\xac".to_vec(), vec![1; 80]].concat();
        let stun = |kind: u8| [vec![kind, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42], vec![5; 12]].concat();
        let pair = |ts: f64| [(ts, true, message(1, 148, 11, 0)), (ts + 0.1, false, message(2, 92, 22, 11))];
        let with = |before: Vec<(f64, bool, Vec<u8>)>, ts: f64| {
            let row = records(&[before, pair(ts).to_vec()].concat(), 10).remove(0);
            (row.get("product").cloned(), row.get("peer_discovery").cloned())
        };
        let tailscale = (Some("Tailscale".into()), Some("disco".into()));
        assert_eq!(with(vec![(0.0, true, disco.clone())], 1.0), tailscale);
        assert_eq!(with(vec![(0.0, true, disco.clone()), (0.5, false, stun(1))], 1.0), tailscale);
        assert_eq!(with(vec![(0.0, true, stun(0)), (0.5, false, disco.clone())], 1.0), tailscale);
        assert_eq!(with(vec![(0.0, true, stun(0))], 1.0), (None, Some("ICE".into())));
        // STUN does not renew what Tailscale's messages showed.
        assert_eq!(with(vec![(0.0, true, disco.clone()), (200.0, true, stun(0))], DISCOVERY + 1.0), (None, Some("ICE".into())));
        // What came after the handshake does not count, also when a capture has it first.
        assert_eq!(with(vec![(200.0, true, disco.clone())], 1.0), (None, None));
        assert_eq!(with(vec![(200.0, true, disco.clone()), (0.0, true, stun(0))], 1.0), (None, Some("ICE".into())));
        assert_eq!(with(vec![(0.0, true, disco.clone()), (200.0, true, disco.clone())], 1.0), tailscale);
        assert_eq!(with(vec![(200.0, true, disco.clone()), (0.0, true, disco.clone())], 1.0), tailscale);
        // Long ago, and again since.
        assert_eq!(with(vec![(0.0, true, disco.clone())], DISCOVERY + 1.0), (None, None));
        assert_eq!(with(vec![(0.0, true, disco.clone()), (200.0, true, disco.clone())], DISCOVERY + 1.0), tailscale);
        assert_eq!(with(vec![(0.0, true, disco[..61].to_vec())], 1.0), (None, None));
    }
}
