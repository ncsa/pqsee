//! IKEv2, the key exchange of IPsec VPNs, for extended mode.
//!
//! Zeek has no IKE analyzer. This parser reads the first exchange of a tunnel, IKE_SA_INIT
//! (RFC 7296), on UDP ports 500 and 4500, and writes an `ike` log: one record for each
//! negotiation that a responder accepts. This exchange is not encrypted, and it settles the
//! algorithms of the whole IKE SA:
//!
//! * the key exchange method (transform type 4) and the additional ones of RFC 9370
//!   (types 6 to 12). A hybrid tunnel usually has ML-KEM there. The additional key exchanges
//!   themselves follow in IKE_INTERMEDIATE, which is encrypted;
//! * whether both sides support post-quantum preshared keys: USE_PPK (RFC 8784) and
//!   USE_PPK_INT (RFC 9867). Whether a key was used shows only in the encrypted part.
//!
//! Signatures, certificates and the keys of the tunnels that follow (child SAs) are encrypted.
//! IKEv1, IKE over TCP (RFC 9329) and tunnels set up before the capture are not read.
//!
//! A refusal (an error notification or a cookie) has no Security Association payload, so it
//! gives no record. The initiator then asks again under the same SPI.
//!
//! The layout of the messages is in `ikewire.rs`, and the decision when a record is written in
//! `negotiation.rs`. Both are verified with Verus.

use std::io;

use super::bounded::Bounded;
use super::decode::{micros, Segment};
use super::ikewire;
use super::json::JsonLine;
use super::negotiation::{Event, Progress};
use super::tcp::{key, uid, Key};
use super::{ConnInfo, Kind, Sink};

/// How long a request waits for its response. RFC 7296 leaves it to the sender when it gives up.
const TIMEOUT: f64 = 60.0;
const PAYLOAD_SA: u8 = 33;
const PAYLOAD_KE: u8 = 34;
const PAYLOAD_NOTIFY: u8 = 41;
const PROTOCOL_IKE: u8 = 1;
const ENCRYPTION: u8 = 1;
const PRF: u8 = 2;
const INTEGRITY: u8 = 3;
const KEY_EXCHANGE: u8 = 4;
const ADDITIONAL: std::ops::RangeInclusive<u8> = 6..=12;
/// The attribute with the key length of a cipher, in its short form.
const KEY_LENGTH: u16 = 0x800E;
const USE_PPK: u16 = 16435;
const INTERMEDIATE_EXCHANGE_SUPPORTED: u16 = 16438;
const USE_PPK_INT: u16 = 16445;
/// How long a response waits for its request, which a capture can have after it.
const REORDERED: f64 = 1.0;
/// More methods than a sensible message has.
const MAX_METHODS: usize = 64;
/// More different requests than a sensible negotiation has: the first, one with a cookie, one with another key.
const MAX_REQUESTS: usize = 8;

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// One IKE_SA_INIT message, as far as the capture has it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Message {
    response: bool,
    /// The SPI that the initiator chose.
    spi: u64,
    /// The key exchange methods and the additional ones of all proposals, in order.
    methods: Vec<u16>,
    additional: Vec<u16>,
    /// The first cipher with its key length, and the first PRF and integrity algorithm.
    encryption: Option<(u16, Option<u16>)>,
    prf: Option<u16>,
    integrity: Option<u16>,
    proposals: usize,
    /// The method and the size of the key in the Key Exchange payload.
    share: Option<(u16, usize)>,
    ppk: bool,
    intermediate: bool,
    /// The capture has all of the message, so what it lacks was not sent.
    complete: bool,
    /// The capture has all proposals, so the lists of methods are whole.
    offers: bool,
    /// The size of the message, and how much of it the capture has.
    length: u32,
    size: usize,
}

/// The IKE message in a UDP payload.
fn unmarked<'a>(seg: &Segment<'a>) -> Option<&'a [u8]> {
    ikewire::message_start(seg.payload, seg.sport, seg.dport).map(|start| &seg.payload[start..])
}

/// `None` for anything else than IKE_SA_INIT.
fn parse(data: &[u8]) -> Option<Message> {
    let header = ikewire::header(data)?;
    let spi = u64::from_be_bytes(data[..8].try_into().ok()?);
    let (payloads, complete) = ikewire::payloads(data, header.kind, header.end);
    let length = u32::from_be_bytes(data[24..28].try_into().ok()?);
    let mut message = Message { response: header.response, spi, complete, length, size: header.end, ..Message::default() };
    for payload in payloads {
        let body = &data[payload.start..payload.end];
        match payload.kind {
            PAYLOAD_SA => association(&mut message, body),
            PAYLOAD_KE if body.len() > 4 => message.share = be16(body, 0).map(|method| (method, body.len() - 4)),
            PAYLOAD_NOTIFY => match be16(body, 2) {
                Some(USE_PPK | USE_PPK_INT) => message.ppk = true,
                Some(INTERMEDIATE_EXCHANGE_SUPPORTED) => message.intermediate = true,
                _ => {}
            },
            _ => {}
        }
    }
    Some(message)
}

/// Adds a method once.
fn add(list: &mut Vec<u16>, method: u16) {
    if list.len() < MAX_METHODS && !list.contains(&method) {
        list.push(method);
    }
}

/// The proposals of a Security Association payload (RFC 7296, 3.3).
fn association(message: &mut Message, body: &[u8]) {
    let whole = |blocks: &[(usize, usize)], start: usize, end: usize| blocks.last().map_or(start, |last| last.1) == end;
    let proposals = ikewire::blocks(body, 0, body.len());
    message.offers = !proposals.is_empty() && whole(&proposals, 0, body.len());
    for (start, end) in proposals {
        let proposal = &body[start..end];
        if proposal[5] != PROTOCOL_IKE {
            continue;
        }
        message.proposals += 1;
        let first = 8 + usize::from(proposal[6]);
        let transforms = ikewire::blocks(proposal, first, proposal.len());
        message.offers &= whole(&transforms, first, proposal.len());
        for (start, end) in transforms {
            let transform = &proposal[start..end];
            let id = u16::from_be_bytes([transform[6], transform[7]]);
            match transform[4] {
                ENCRYPTION => {
                    let bits = (be16(transform, 8) == Some(KEY_LENGTH)).then(|| be16(transform, 10)).flatten();
                    message.encryption.get_or_insert((id, bits));
                }
                PRF => {
                    message.prf.get_or_insert(id);
                }
                INTEGRITY => {
                    message.integrity.get_or_insert(id);
                }
                KEY_EXCHANGE => add(&mut message.methods, id),
                // 0 is NONE: the additional exchange can be left out.
                kind if ADDITIONAL.contains(&kind) && id != 0 => add(&mut message.additional, id),
                _ => {}
            }
        }
    }
}

impl Message {
    /// Whether this can be the same message, of which the capture has more or less. It starts with the same
    /// bytes then, so that the longer one has all that the other has.
    fn copy_of(&self, other: &Message) -> bool {
        let algorithms = |m: &Message| (m.methods.clone(), m.additional.clone(), m.encryption, m.prf, m.integrity);
        self.length == other.length
            && (self.share.is_none() || other.share.is_none() || self.share == other.share)
            && (!self.offers || !other.offers || algorithms(self) == algorithms(other))
    }
}

/// A request, until its response has come and some time after, as either can be sent again.
struct Request {
    id: (Key, u64),
    info: ConnInfo,
    /// The different requests, in the order in which they came. After a refusal the initiator asks again.
    asked: Vec<Message>,
    /// A response, with its time, whose request has not come yet.
    answer: Option<(f64, Message)>,
    progress: Progress,
}

pub(crate) struct IkeTable {
    requests: Bounded<(Key, u64), Box<Request>>,
    created: u64,
    /// As in [`super::tcp::Table`].
    salt: u64,
    now: f64,
}

impl IkeTable {
    /// Past `max_requests`, the oldest one is forgotten, and its response is logged without it.
    pub fn new(max_requests: usize, salt: u64) -> Self {
        IkeTable { requests: Bounded::new(max_requests, 0), created: 0, salt, now: f64::NEG_INFINITY }
    }

    /// Moves the clock. A response that waited long enough is logged without its request.
    pub fn advance(&mut self, ts: f64, sink: &mut Sink) -> io::Result<()> {
        self.now = self.now.max(ts);
        while let Some(mut request) = self.requests.expire(micros(self.now)) {
            if request.progress.waits() {
                request.on(Event::End, None, sink)?;
                // Either message can still be sent again.
                self.requests.insert(request.id, request, micros(self.now + TIMEOUT));
            }
        }
        Ok(())
    }

    /// Logs the responses that still wait, at the end of the capture.
    pub fn finish(&mut self, sink: &mut Sink) -> io::Result<()> {
        // The table has no order, and the log is to be the same each time.
        let mut requests = self.requests.drain();
        requests.sort_by(|a, b| {
            let time = |r: &Request| r.answer.as_ref().map_or(0.0, |(ts, _)| *ts);
            time(a).total_cmp(&time(b)).then_with(|| a.id.cmp(&b.id))
        });
        for mut request in requests {
            request.on(Event::End, None, sink)?;
        }
        Ok(())
    }

    /// Reads a datagram. False if it is not the start of an IKEv2 negotiation.
    pub fn datagram(&mut self, ts: f64, seg: &Segment, sink: &mut Sink) -> io::Result<bool> {
        self.advance(ts, sink)?;
        let Some(message) = unmarked(seg).and_then(parse) else { return Ok(false) };
        let k = key(seg.src, seg.sport, seg.dst, seg.dport);
        let id = (k, message.spi);
        let due = micros(self.now + TIMEOUT);
        if !self.requests.contains(&id) {
            let (orig_h, orig_p, resp_h, resp_p) = if message.response {
                (seg.dst, seg.dport, seg.src, seg.sport)
            } else {
                (seg.src, seg.sport, seg.dst, seg.dport)
            };
            let info = ConnInfo { uid: uid(self.salt + self.created, &k, ts), orig_h, orig_p, resp_h, resp_p };
            self.created += 1;
            let request = Request { id, info, asked: Vec::new(), answer: None, progress: Progress::Open };
            if let Some(mut oldest) = self.requests.insert(id, Box::new(request), due) {
                oldest.on(Event::End, None, sink)?;
            }
        }
        let request = self.requests.get_mut(&id).expect("request");
        let waiting = request.progress.waits();
        if message.response {
            // The answer to a request accepts one proposal; without one it is a refusal.
            let accepts = message.proposals == 1 && message.methods.len() == 1;
            // A copy that was cut off less takes the place of the one that waits, and keeps its time.
            let better = accepts && request.answer.as_ref().is_some_and(|(_, held)| message.size > held.size && message.copy_of(held));
            let ts = request.answer.as_ref().filter(|_| better).map_or(ts, |(first, _)| *first);
            let fits = request.ready(&message);
            request.on(Event::Response { accepts, better, fits }, Some((ts, message)), sink)?;
        } else {
            request.ask(message);
            let fits = request.answer.as_ref().is_some_and(|(_, answer)| request.ready(answer));
            request.on(Event::Request { fits }, None, sink)?;
        }
        let waits = request.progress.waits();
        if !waits {
            self.requests.settle(&id, 0, due);
        } else if !waiting {
            self.requests.settle(&id, 0, micros(self.now + REORDERED));
        }
        Ok(true)
    }

    /// Negotiations seen, also those without an answer.
    pub fn negotiations(&self) -> u64 {
        self.created
    }
}

impl Request {
    /// Keeps a request. A copy of one that is there does not count as a later request, but it takes the
    /// place of one that was cut off more.
    fn ask(&mut self, message: Message) {
        match self.asked.iter().position(|held| message.copy_of(held)) {
            Some(at) if message.size > self.asked[at].size => self.asked[at] = message,
            Some(_) => {}
            None => {
                if self.asked.len() >= MAX_REQUESTS {
                    self.asked.remove(0);
                }
                self.asked.push(message);
            }
        }
    }

    /// The request that the response answers: the last one with a key for the method that it takes, else
    /// the last one whose key the capture does not have. The others were refused.
    fn answered(&self, answer: &Message) -> Option<&Message> {
        let takes = |asked: &&Message| asked.share.is_some_and(|(method, _)| Some(&method) == answer.methods.first());
        self.asked.iter().rfind(takes).or_else(|| self.asked.iter().rfind(|asked| asked.share.is_none()))
    }

    /// Whether the record can be written now. For a message that was cut off, a better copy can still come.
    fn ready(&self, answer: &Message) -> bool {
        answer.complete && self.answered(answer).is_some_and(|asked| asked.complete)
    }

    /// Moves on, and does what follows from it.
    fn on(&mut self, event: Event, response: Option<(f64, Message)>, sink: &mut Sink) -> io::Result<()> {
        let action = self.progress.step(event);
        if action.keep {
            self.answer = response;
        }
        if action.write {
            self.log(sink)?;
        }
        Ok(())
    }

    /// Writes the record of the response, if one waits. Its fields are only what the capture shows.
    fn log(&mut self, sink: &mut Sink) -> io::Result<()> {
        let Some((ts, message)) = self.answer.take() else { return Ok(()) };
        let mut line = JsonLine::new();
        self.info.header(&mut line, ts);
        line.int("version", 2);
        let named = |line: &mut JsonLine, field: &str, codes: &[u16]| {
            line.counts(field, &codes.iter().map(|code| u64::from(*code)).collect::<Vec<_>>());
            line.list(&format!("{field}_names"), &codes.iter().map(|code| method_name(u32::from(*code))).collect::<Vec<_>>());
        };
        line.int("key_exchange", i128::from(message.methods[0]));
        line.str("key_exchange_name", &method_name(u32::from(message.methods[0])));
        if message.offers || !message.additional.is_empty() {
            named(&mut line, "additional_key_exchanges", &message.additional);
        }
        if let Some((cipher, bits)) = message.encryption {
            line.int("encryption", i128::from(cipher));
            if let Some(bits) = bits {
                line.int("encryption_key_bits", i128::from(bits));
            }
        }
        if let Some(prf) = message.prf {
            line.int("prf", i128::from(prf));
        }
        if let Some(integrity) = message.integrity {
            line.int("integrity", i128::from(integrity));
        }
        if let Some((_, bytes)) = message.share {
            line.int("responder_key_bytes", bytes as i128);
        }
        // A message that the capture cut off can have had more.
        let supports = |line: &mut JsonLine, side: &str, message: &Message| {
            for (name, value) in [("ppk", message.ppk), ("intermediate", message.intermediate)] {
                if value || message.complete {
                    line.bool(&format!("{side}_{name}"), value);
                }
            }
        };
        supports(&mut line, "responder", &message);
        let asked = self.answered(&message);
        // After a refusal, the initiator has to offer the same again (RFC 7296, 1.2), so a refused request
        // shows the offers, too. Part of them would count as an offer without the rest.
        if let Some(offer) = asked.or(self.asked.last()).filter(|offer| offer.offers) {
            named(&mut line, "initiator_key_exchanges", &offer.methods);
            named(&mut line, "initiator_additional_key_exchanges", &offer.additional);
        }
        if let Some(asked) = asked {
            if let Some((_, bytes)) = asked.share {
                line.int("initiator_key_bytes", bytes as i128);
            }
            supports(&mut line, "initiator", asked);
        }
        sink.write(Kind::Ike, ts, &line)
    }
}

/// Whether [`method_name`] only gives the range.
pub(crate) fn is_unlisted(code: u32) -> bool {
    let name = method_name(code);
    name.starts_with("private-") || name.starts_with("unassigned-")
}

/// The name of a key exchange method (IANA, IKEv2 transform type 4), in the short form of
/// strongSwan and others. A number without a name shows what range it is from.
pub(crate) fn method_name(code: u32) -> String {
    let name = match code {
        0 => "none",
        1 => "modp768",
        2 => "modp1024",
        5 => "modp1536",
        14 => "modp2048",
        15 => "modp3072",
        16 => "modp4096",
        17 => "modp6144",
        18 => "modp8192",
        19 => "ecp256",
        20 => "ecp384",
        21 => "ecp521",
        22 => "modp1024s160",
        23 => "modp2048s224",
        24 => "modp2048s256",
        25 => "ecp192",
        26 => "ecp224",
        27 => "ecp224bp",
        28 => "ecp256bp",
        29 => "ecp384bp",
        30 => "ecp512bp",
        31 => "curve25519",
        32 => "curve448",
        33 => "gost3410-2012-256",
        34 => "gost3410-2012-512",
        35 => "mlkem512",
        36 => "mlkem768",
        37 => "mlkem1024",
        1024.. => return format!("private-{code}"),
        _ => return format!("unassigned-{code}"),
    };
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::ikewire::HEADER;
    use super::*;

    const VERSION_2: u8 = 0x20;
    const IKE_SA_INIT: u8 = 34;
    const FLAG_INITIATOR: u8 = 0x08;
    const FLAG_RESPONSE: u8 = 0x20;

    fn payload(next: u8, body: &[u8]) -> Vec<u8> {
        [&[next, 0][..], &(4 + body.len() as u16).to_be_bytes(), body].concat()
    }

    /// (type, id) pairs as one proposal.
    fn proposal(last: bool, number: u8, transforms: &[(u8, u16)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (at, (kind, id)) in transforms.iter().enumerate() {
            let attribute: &[u8] = if *kind == ENCRYPTION { &[0x80, 0x0E, 1, 0] } else { &[] };
            let more = if at + 1 == transforms.len() { 0 } else { 3 };
            body.extend([more, 0]);
            body.extend((8 + attribute.len() as u16).to_be_bytes());
            body.extend([*kind, 0]);
            body.extend(id.to_be_bytes());
            body.extend(attribute);
        }
        let mut out = vec![if last { 0 } else { 2 }, 0];
        out.extend((8 + body.len() as u16).to_be_bytes());
        out.extend([number, PROTOCOL_IKE, 0, transforms.len() as u8]);
        out.extend(body);
        out
    }

    fn message(response: bool, proposals: &[Vec<u8>], share: (u16, usize), notifies: &[u16]) -> Vec<u8> {
        let mut parts: Vec<(u8, Vec<u8>)> = Vec::new();
        if !proposals.is_empty() {
            parts.push((PAYLOAD_SA, proposals.concat()));
            parts.push((PAYLOAD_KE, [&share.0.to_be_bytes()[..], &[0, 0], &vec![7; share.1]].concat()));
        }
        parts.extend(notifies.iter().map(|kind| (PAYLOAD_NOTIFY, [&[0, 0][..], &kind.to_be_bytes()].concat())));
        let mut body = Vec::new();
        for (at, (_, part)) in parts.iter().enumerate() {
            body.extend(payload(parts.get(at + 1).map_or(0, |next| next.0), part));
        }
        let mut out = vec![1, 2, 3, 4, 5, 6, 7, 8];
        out.extend(if response { [9; 8] } else { [0; 8] });
        out.extend([parts.first().map_or(0, |first| first.0), VERSION_2, IKE_SA_INIT, if response { FLAG_RESPONSE } else { FLAG_INITIATOR }]);
        out.extend([0; 4]);
        out.extend((HEADER as u32 + body.len() as u32).to_be_bytes());
        out.extend(body);
        out
    }

    fn hybrid_offer() -> Vec<u8> {
        let hybrid = proposal(false, 1, &[(1, 20), (2, 7), (4, 20), (4, 19), (6, 36), (6, 37), (6, 0)]);
        let plain = proposal(true, 2, &[(1, 12), (2, 5), (3, 12), (4, 20), (4, 14)]);
        message(false, &[hybrid, plain], (20, 96), &[INTERMEDIATE_EXCHANGE_SUPPORTED, USE_PPK])
    }

    fn accepted(transforms: &[(u8, u16)], notifies: &[u16]) -> Vec<u8> {
        message(true, &[proposal(true, 1, transforms)], (20, 96), notifies)
    }

    #[test]
    fn a_request_lists_the_methods_of_all_proposals() {
        let found = parse(&hybrid_offer()).unwrap();
        assert_eq!((found.methods, found.additional), (vec![20, 19, 14], vec![36, 37]));
        assert_eq!((found.share, found.encryption), (Some((20, 96)), Some((20, Some(256)))));
        assert!(found.ppk && found.intermediate && !found.response);
    }

    #[test]
    fn other_messages_are_not_read() {
        let good = hybrid_offer();
        for (at, byte) in [(17, 0x10), (18, 35), (19, FLAG_INITIATOR | FLAG_RESPONSE), (19, 0), (23, 1)] {
            let mut bad = good.clone();
            bad[at] = byte;
            assert_eq!(parse(&bad), None, "byte {at}");
        }
        assert_eq!(parse(&[0; 28]), None);
        assert_eq!(parse(&good[..27]), None);
    }

    /// Damage and cut-off packets must not panic, and give at most what was there before.
    #[test]
    fn a_cut_off_message_keeps_what_came_before() {
        let good = hybrid_offer();
        for end in HEADER..good.len() {
            let found = parse(&good[..end]).unwrap();
            assert!(found.methods.len() <= 3);
        }
        for at in HEADER..good.len() {
            for byte in [0, 1, 0x7F, 0xFF] {
                let mut bad = good.clone();
                bad[at] = byte;
                let _ = parse(&bad);
            }
        }
    }

    /// The records of these datagrams: (from the initiator, port, time, bytes).
    fn records(datagrams: &[(bool, u16, f64, &[u8])]) -> Vec<serde_json::Value> {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = Sink {
            local: Vec::new(),
            writer: super::super::writer::HourlyWriter::new(dir.path()),
            known_certs: Default::default(),
            summary: Default::default(),
            live: None,
        };
        let mut table = IkeTable::new(10, 0);
        for (initiator, port, ts, payload) in datagrams {
            let (a, b) = ([10, 0, 0, 1].into(), [10, 0, 0, 2].into());
            let (src, dst) = if *initiator { (a, b) } else { (b, a) };
            let seg = Segment { src, dst, sport: *port, dport: *port, seq: 0, flags: 0, payload, tunnel_depth: 0, udp: true };
            assert!(table.datagram(*ts, &seg, &mut sink).unwrap());
        }
        table.finish(&mut sink).unwrap();
        sink.writer.finish().unwrap();
        let mut text = String::new();
        for file in std::fs::read_dir(dir.path()).unwrap().flat_map(|day| std::fs::read_dir(day.unwrap().path()).unwrap()) {
            let file = std::fs::File::open(file.unwrap().path()).unwrap();
            io::Read::read_to_string(&mut flate2::read::MultiGzDecoder::new(file), &mut text).unwrap();
        }
        text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    #[test]
    fn a_negotiation_is_logged_once() {
        let (ask, yes) = (hybrid_offer(), accepted(&[(1, 20), (2, 7), (4, 20), (6, 36)], &[INTERMEDIATE_EXCHANGE_SUPPORTED]));
        let found = records(&[(true, 500, 1.0, &ask), (true, 500, 2.0, &ask), (false, 500, 2.1, &yes), (false, 500, 2.2, &yes)]);
        assert_eq!(found.len(), 1);
        let row = &found[0];
        assert_eq!((&row["id.orig_h"], &row["key_exchange_name"]), (&"10.0.0.1".into(), &"ecp384".into()));
        assert_eq!(row["additional_key_exchanges"], serde_json::json!([36]));
        assert_eq!(row["initiator_additional_key_exchanges_names"], serde_json::json!(["mlkem768", "mlkem1024"]));
        // Both sides have to support a preshared key.
        assert_eq!((&row["initiator_ppk"], &row["responder_ppk"]), (&true.into(), &false.into()));
    }

    /// Two sensors or processors can put the packets in another order.
    #[test]
    fn a_request_after_its_response_counts() {
        let (ask, yes) = (hybrid_offer(), accepted(&[(1, 20), (2, 7), (4, 20), (6, 36)], &[USE_PPK]));
        let again = accepted(&[(1, 20), (2, 7), (4, 20), (6, 36)], &[USE_PPK]);
        let found = records(&[(false, 500, 1.001, &yes), (true, 500, 1.0, &ask), (false, 500, 1.002, &again), (true, 500, 1.1, &ask)]);
        assert_eq!((found.len(), &found[0]["ts"]), (1, &1.001.into()));
        assert_eq!((&found[0]["initiator_ppk"], &found[0]["initiator_key_bytes"]), (&true.into(), &96.into()));
        // The request that was refused is not the one that was accepted.
        let first = message(false, &[proposal(true, 1, &[(1, 20), (2, 7), (4, 19), (4, 20)])], (19, 64), &[]);
        let found = records(&[(true, 500, 1.0, &first), (false, 500, 1.3, &yes), (true, 500, 1.2, &ask)]);
        assert_eq!((found.len(), &found[0]["initiator_key_bytes"], &found[0]["initiator_ppk"]), (1, &96.into(), &true.into()));
        // After a second the record is written without it, and only once.
        let found = records(&[(false, 500, 1.0, &yes), (true, 500, 2.5, &ask), (false, 500, 2.6, &yes)]);
        assert_eq!((found.len(), found[0].get("initiator_ppk")), (1, None));
    }

    /// What a cut-off message lacks may have been sent.
    #[test]
    fn a_cut_off_message_gives_no_negative() {
        let (ask, yes) = (hybrid_offer(), accepted(&[(1, 20), (2, 7), (4, 20)], &[INTERMEDIATE_EXCHANGE_SUPPORTED, USE_PPK]));
        let found = records(&[(true, 500, 1.0, &ask), (false, 500, 1.1, &yes[..yes.len() - 8])]);
        assert_eq!((found[0].get("responder_ppk"), &found[0]["responder_intermediate"]), (None, &true.into()));
    }

    /// Two sensors or a retransmission can give one message twice, and one copy can be cut off.
    #[test]
    fn a_better_copy_counts() {
        let (ask, yes) = (hybrid_offer(), accepted(&[(1, 20), (2, 7), (4, 20), (6, 36)], &[USE_PPK]));
        let (cut_ask, cut_yes) = (&ask[..HEADER + 40], &yes[..yes.len() - 8]);
        let whole = records(&[(true, 500, 1.0, &ask), (false, 500, 1.1, &yes)]);
        for datagrams in [
            vec![(true, 500, 1.0, &ask[..]), (true, 500, 1.05, cut_ask), (false, 500, 1.1, &yes)],
            vec![(true, 500, 1.0, cut_ask), (false, 500, 1.1, &yes), (true, 500, 1.2, &ask)],
            vec![(true, 500, 1.0, &ask), (false, 500, 1.1, cut_yes), (false, 500, 1.2, &yes)],
            vec![(false, 500, 1.1, cut_yes), (false, 500, 1.2, &yes), (true, 500, 1.3, cut_ask), (true, 500, 1.4, &ask)],
            vec![(true, 500, 1.0, &ask), (false, 500, 1.1, &yes), (false, 500, 1.2, cut_yes), (true, 500, 1.3, cut_ask)],
        ] {
            let mut found = records(&datagrams);
            for row in &mut found {
                row["uid"] = whole[0]["uid"].clone();
            }
            assert_eq!(found, whole);
        }
        // Without a better copy, the record says what is known. The offers are not.
        let found = records(&[(true, 500, 1.0, cut_ask), (false, 500, 1.1, cut_yes)]);
        assert_eq!((found.len(), found[0].get("initiator_key_exchanges"), found[0].get("responder_ppk")), (1, None, None));
        // The request that was accepted is cut off: another one, with another key, does not show what it supports.
        let other = message(false, &[proposal(true, 1, &[(1, 20), (2, 7), (4, 14)])], (14, 256), &[USE_PPK]);
        let found = records(&[(true, 500, 1.0, &other), (true, 500, 1.1, &ask[..HEADER + 10]), (false, 500, 1.2, &yes)]);
        assert_eq!((found.len(), found[0].get("initiator_key_exchanges"), found[0].get("initiator_ppk")), (1, None, None));
    }

    /// A late copy of a refused request, or the two in another order, does not change what was accepted.
    #[test]
    fn a_refused_request_does_not_count_as_the_accepted_one() {
        let offer = || [proposal(true, 1, &[(1, 20), (2, 7), (4, 20), (4, 14), (6, 36)])];
        let first = message(false, &offer(), (20, 96), &[]);
        let retry = message(false, &offer(), (14, 256), &[USE_PPK]);
        let no = message(true, &[], (0, 0), &[17]);
        let yes = message(true, &[proposal(true, 1, &[(1, 20), (2, 7), (4, 14)])], (14, 256), &[USE_PPK]);
        for datagrams in [
            vec![(true, 500, 1.0, &first[..]), (false, 500, 1.1, &no), (true, 500, 1.2, &retry), (false, 500, 1.4, &yes)],
            vec![(true, 500, 1.0, &first), (false, 500, 1.1, &no), (true, 500, 1.2, &retry), (true, 500, 1.3, &first), (false, 500, 1.4, &yes)],
            vec![(true, 500, 1.2, &retry), (true, 500, 1.0, &first), (false, 500, 1.4, &yes)],
            vec![(false, 500, 1.4, &yes), (true, 500, 1.2, &retry), (true, 500, 1.0, &first)],
            vec![(false, 500, 1.4, &yes), (true, 500, 1.0, &first), (true, 500, 1.2, &retry)],
            vec![(true, 500, 1.0, &first), (true, 500, 1.2, &retry), (true, 500, 1.3, &first[..first.len() - 90]), (false, 500, 1.4, &yes)],
        ] {
            let found = records(&datagrams);
            assert_eq!((found.len(), &found[0]["initiator_key_bytes"], &found[0]["initiator_ppk"]), (1, &256.into(), &true.into()));
        }
        // With a cookie, the initiator asks with the same key. The last one counts, whatever is repeated.
        let cookie = message(false, &offer(), (14, 256), &[16390, USE_PPK]);
        let plain = message(false, &offer(), (14, 256), &[]);
        let found = records(&[(true, 500, 1.0, &plain), (true, 500, 1.2, &cookie), (true, 500, 1.3, &plain), (false, 500, 1.4, &yes)]);
        assert_eq!(found[0]["initiator_ppk"], true);
        // Without the retry, the offers are known, and nothing else.
        let found = records(&[(true, 500, 1.0, &first), (false, 500, 1.4, &yes)]);
        assert_eq!((&found[0]["initiator_key_exchanges"], found[0].get("initiator_key_bytes"), found[0].get("initiator_ppk")), (&serde_json::json!([20, 14]), None, None));
        // Many different requests do not fill the memory, and the last ones are there.
        let many: Vec<Vec<u8>> = (0..50).map(|n| message(false, &offer(), (20, 100 + n), &[])).collect();
        let mut datagrams: Vec<_> = many.iter().map(|ask| (true, 500, 1.0, &ask[..])).collect();
        datagrams.extend([(true, 500, 1.2, &retry[..]), (false, 500, 1.4, &yes)]);
        assert_eq!(records(&datagrams)[0]["initiator_key_bytes"], 256);
    }

    /// A length inside the proposals can be damaged while the message is whole.
    #[test]
    fn damaged_proposals_are_not_a_list_of_offers() {
        let (mut ask, yes) = (hybrid_offer(), accepted(&[(1, 20), (2, 7), (4, 20), (6, 36)], &[]));
        // The length of the first transform, after three headers.
        ask[HEADER + 4 + 8 + 3] = 0;
        assert!(!parse(&ask).unwrap().offers);
        assert_eq!(records(&[(true, 500, 1.0, &ask), (false, 500, 1.1, &yes)])[0].get("initiator_key_exchanges"), None);
    }

    #[test]
    fn a_refusal_is_not_a_negotiation() {
        // INVALID_KE_PAYLOAD, then the same SPI with another key, on the port for NAT.
        let marked = |bytes: Vec<u8>| [vec![0; 4], bytes].concat();
        let (ask, no) = (marked(hybrid_offer()), marked(message(true, &[], (0, 0), &[17])));
        let yes = marked(accepted(&[(1, 12), (2, 5), (3, 12), (4, 14)], &[]));
        assert!(records(&[(true, 4500, 1.0, &ask), (false, 4500, 1.1, &no)]).is_empty());
        let found = records(&[(true, 4500, 1.0, &ask), (false, 4500, 1.1, &no), (true, 4500, 1.2, &ask), (false, 4500, 1.3, &yes)]);
        assert_eq!((found.len(), &found[0]["key_exchange"], &found[0]["integrity"]), (1, &14.into(), &12.into()));
    }

    /// Port 500 has no marker, so the SPI can start with zeros. Port 4500 needs it: without it, the
    /// datagram is a packet of the tunnel, whatever it looks like.
    #[test]
    fn only_port_4500_has_the_marker() {
        let mut low = hybrid_offer();
        low[..8].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        let marked = [&[0; 4][..], &low].concat();
        let spi = |sport: u16, dport: u16, payload: &[u8]| {
            let (src, dst) = ([10, 0, 0, 1].into(), [10, 0, 0, 2].into());
            let seg = Segment { src, dst, sport, dport, seq: 0, flags: 0, payload, tunnel_depth: 0, udp: true };
            unmarked(&seg).and_then(parse).map(|message| message.spi)
        };
        assert_eq!((spi(500, 500, &low), spi(500, 500, &marked)), (Some(1), None));
        // Behind a NAT, one side has another port.
        assert_eq!((spi(61000, 4500, &marked), spi(4500, 61000, &marked)), (Some(1), Some(1)));
        assert_eq!((spi(4500, 4500, &low), spi(4500, 4500, &hybrid_offer())), (None, None));
        assert_eq!(spi(61000, 61001, &low), None);
    }

    /// Responses that still wait at the end of the capture come in the order of their times, then of their SPIs.
    #[test]
    fn waiting_responses_are_logged_in_order() {
        let datagrams: Vec<Vec<u8>> = (0..20u8).map(|spi| {
            let mut yes = accepted(&[(1, 20), (2, 100 + u16::from(spi)), (4, 31)], &[]);
            yes[7] = spi;
            yes
        }).collect();
        // Two at each time; the later SPI comes first.
        let all: Vec<_> = datagrams.iter().enumerate().rev().map(|(n, yes)| (false, 500, 1.0 + ((19 - n) / 2) as f64 * 0.01, &yes[..])).collect();
        let found: Vec<_> = records(&all).iter().map(|row| row["prf"].as_u64().unwrap() - 100).collect();
        let expected: Vec<u64> = (0..10).rev().flat_map(|pair| [2 * pair, 2 * pair + 1]).collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn a_response_alone_is_logged() {
        let found = records(&[(false, 500, 1.0, &accepted(&[(1, 20), (2, 7), (4, 31)], &[USE_PPK]))]);
        assert_eq!((&found[0]["id.orig_h"], &found[0]["key_exchange_name"]), (&"10.0.0.1".into(), &"curve25519".into()));
        assert!(found[0].get("initiator_ppk").is_none());
    }
}
