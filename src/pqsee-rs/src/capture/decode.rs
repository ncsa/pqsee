//! Link-layer, IP and tunnel decoding down to the innermost TCP segment.
//!
//! Handled encapsulations: Ethernet with 802.1Q/QinQ VLAN tags, MPLS label
//! stacks and PPPoE; Linux cooked capture (SLL, SLL2); BSD loopback; raw IP;
//! IPv4 and IPv6 (with extension headers); IP-in-IP and 6in4; GRE (including
//! transparent Ethernet bridging, ERSPAN types I–III and PPTP's enhanced GRE);
//! VXLAN, Geneve, GTP-U, Teredo and MikroTik's TZSP over UDP. Zeek logs the inner connection of
//! a tunnel, and so does this decoder. Fragmented IPv4 and IPv6 datagrams are
//! reassembled, as Zeek does, at any tunnel depth. Other UDP datagrams are
//! returned only when asked for (QUIC and DNS).

use super::bounded::Bounded;
use super::fragments::{MAX_DATAGRAM, PIECE_OVERHEAD, Partial};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The deepest encapsulation followed before a packet is dropped.
const MAX_DEPTH: usize = 12;
/// Datagrams waiting for fragments, and how long they wait.
const MAX_PARTIAL_DATAGRAMS: usize = 4096;
const FRAGMENT_TIMEOUT: f64 = 60.0;
/// Bytes kept across all waiting datagrams; past this, the oldest are given up.
const MAX_FRAGMENT_BYTES: usize = 64 << 20;
/// The same with `--lite`.
const LITE_FRAGMENT_BYTES: usize = 2 << 20;

#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    pub packets: u64,
    /// Captured bytes of all packets.
    pub bytes: u64,
    /// Packets whose outermost network header is IPv4, and IPv6.
    pub ipv4: u64,
    pub ipv6: u64,
    pub tcp: u64,
    pub udp: u64,
    pub tunneled: u64,
    /// Packets that were IP fragments.
    pub fragments: u64,
    /// Datagrams completed from fragments.
    pub reassembled: u64,
    pub undecoded: u64,
    /// Packets skipped because neither address is in the `--cidr` networks.
    pub outside: u64,
}

pub struct Segment<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub flags: u8,
    pub payload: &'a [u8],
    /// Number of tunnel layers removed to reach this segment.
    pub tunnel_depth: usize,
    /// A UDP datagram (`seq` and `flags` are 0), not a TCP segment.
    pub udp: bool,
}

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?]))
}

/// One IP fragment, copied out of its packet.
struct Fragment {
    key: FragmentKey,
    offset: usize,
    more: bool,
    data: Vec<u8>,
    depth: usize,
    tunnels: usize,
}

/// (source, destination, protocol, identification); IPv6 fragments carry
/// their upper-layer protocol in the fragment header.
type FragmentKey = (IpAddr, IpAddr, u8, u32);

/// Fragment reassembly state, bounded in datagrams, bytes and age. The parts
/// are verified: `Partial` puts one datagram together and `Bounded` keeps the
/// limits across them.
struct Reassembler {
    waiting: Bounded<FragmentKey, Partial>,
}

impl Reassembler {
    fn new(max_bytes: usize) -> Self {
        Reassembler { waiting: Bounded::new(MAX_PARTIAL_DATAGRAMS, max_bytes) }
    }

    fn add(&mut self, now: f64, fragment: Fragment) -> Option<Vec<u8>> {
        let Fragment { key, offset, more, data, .. } = fragment;
        while self.waiting.expire(micros(now)).is_some() {}
        if offset + data.len() > MAX_DATAGRAM || self.waiting.get(&key).is_some_and(|partial| !partial.takes(data.len())) {
            return None;
        }
        self.waiting.make_room(data.len() + PIECE_OVERHEAD);
        let due = micros(now + FRAGMENT_TIMEOUT);
        if !self.waiting.contains(&key) {
            self.waiting.insert(key, Partial::new(), due);
        }
        let partial = self.waiting.get_mut(&key)?;
        let payload = partial.add(offset, more, data);
        if payload.is_some() {
            self.waiting.remove(&key);
        } else {
            let held = partial.held();
            self.waiting.charge(&key, held);
        }
        payload
    }
}

/// Microseconds, for deadlines.
pub(super) fn micros(t: f64) -> i64 {
    (t * 1e6) as i64
}

struct Decoder<'c> {
    counters: &'c mut Counters,
    tunnels: usize,
    udp: bool,
    /// Set when the packet turned out to be an IP fragment.
    fragment: Option<Fragment>,
}

/// Turns captured frames into TCP segments (and UDP datagrams when asked),
/// reassembling IP fragments on the way.
pub struct PacketDecoder {
    pub counters: Counters,
    udp: bool,
    reassembler: Reassembler,
    datagram: Vec<u8>,
}

impl PacketDecoder {
    /// `udp`: also return UDP datagrams that are not tunnels.
    pub fn new(udp: bool) -> Self {
        Self::with_memory(udp, false)
    }

    /// `lite`: hold back at most LITE_FRAGMENT_BYTES of fragments.
    pub fn with_memory(udp: bool, lite: bool) -> Self {
        let max_bytes = if lite { LITE_FRAGMENT_BYTES } else { MAX_FRAGMENT_BYTES };
        PacketDecoder { counters: Counters::default(), udp, reassembler: Reassembler::new(max_bytes), datagram: Vec::new() }
    }

    /// Decodes one captured frame. Returns `None` for anything that is not a
    /// complete TCP segment (or UDP datagram), including a fragment that
    /// does not yet complete its datagram.
    pub fn decode<'a>(&'a mut self, now: f64, linktype: u32, frame: &'a [u8]) -> Option<Segment<'a>> {
        self.counters.packets += 1;
        self.counters.bytes += frame.len() as u64;
        let mut decoder = Decoder { counters: &mut self.counters, tunnels: 0, udp: self.udp, fragment: None };
        let segment = decoder.link(linktype, frame, 0);
        let fragment = decoder.fragment.take();
        if let Some(segment) = segment {
            Self::count(&mut self.counters, &segment);
            return Some(segment);
        }
        let Some(mut fragment) = fragment else {
            self.counters.undecoded += 1;
            return None;
        };
        let mut rounds = 0;
        let (depth, tunnels, (src, dst, protocol, _)) = loop {
            let (depth, tunnels, key) = (fragment.depth, fragment.tunnels, fragment.key);
            self.datagram = self.reassembler.add(now, fragment)?;
            self.counters.reassembled += 1;
            // A tunnel's datagram may hold a fragment of an inner one.
            rounds += 1;
            if rounds > MAX_DEPTH + 1 {
                self.counters.undecoded += 1;
                return None;
            }
            let mut scratch = Counters::default();
            let mut probe = Decoder { counters: &mut scratch, tunnels, udp: self.udp, fragment: None };
            let whole = probe.reassembled(key.2, key.0, key.1, &self.datagram, depth).is_some();
            match probe.fragment.take() {
                Some(inner) if !whole => {
                    self.counters.fragments += scratch.fragments;
                    fragment = inner;
                }
                _ => break (depth, tunnels, key),
            }
        };
        let PacketDecoder { counters, udp, datagram, .. } = self;
        let datagram: &'a Vec<u8> = datagram;
        let mut decoder = Decoder { counters: &mut *counters, tunnels, udp: *udp, fragment: None };
        let segment = decoder.reassembled(protocol, src, dst, datagram, depth)?;
        Self::count(counters, &segment);
        Some(segment)
    }

    fn count(counters: &mut Counters, segment: &Segment) {
        if segment.udp {
            counters.udp += 1;
        } else {
            counters.tcp += 1;
        }
        if segment.tunnel_depth > 0 {
            counters.tunneled += 1;
        }
    }
}

impl Decoder<'_> {
    fn link<'a>(&mut self, linktype: u32, frame: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        match linktype {
            1 => self.ethernet(frame, depth),
            // BSD loopback: a 4-byte address family in host or network order.
            0 | 108 => self.ip(frame.get(4..)?, depth),
            // Raw IP.
            12 | 14 | 101 | 228 | 229 => self.ip(frame, depth),
            // Linux cooked capture v1 and v2.
            113 => self.ethertype(be16(frame, 14)?, frame.get(16..)?, depth),
            276 => self.ethertype(be16(frame, 0)?, frame.get(20..)?, depth),
            _ => None,
        }
    }

    fn ethernet<'a>(&mut self, frame: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        self.ethertype(be16(frame, 12)?, frame.get(14..)?, depth)
    }

    fn ethertype<'a>(&mut self, mut kind: u16, mut rest: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        if depth > MAX_DEPTH {
            return None;
        }
        // VLAN tags (802.1Q, 802.1ad and the pre-standard 0x9100).
        while matches!(kind, 0x8100 | 0x88a8 | 0x9100) {
            kind = be16(rest, 2)?;
            rest = rest.get(4..)?;
        }
        match kind {
            0x0800 | 0x86dd => self.ip(rest, depth),
            // MPLS unicast/multicast: skip labels to the bottom of the stack.
            0x8847 | 0x8848 => {
                let mut at = 0;
                loop {
                    let label = be32(rest, at)?;
                    at += 4;
                    if label & 0x100 != 0 {
                        break;
                    }
                }
                self.ip(rest.get(at..)?, depth)
            }
            // PPPoE session stage.
            0x8864 => self.ppp(rest.get(6..)?, depth),
            _ => None,
        }
    }

    fn ppp<'a>(&mut self, rest: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        // Optional HDLC address/control bytes, then a 1- or 2-byte protocol field.
        let rest = if rest.starts_with(&[0xff, 0x03]) { &rest[2..] } else { rest };
        let (protocol, body) = if rest.first()? & 1 == 1 {
            (u16::from(rest[0]), &rest[1..])
        } else {
            (be16(rest, 0)?, rest.get(2..)?)
        };
        match protocol {
            0x0021 | 0x0057 => self.ip(body, depth),
            _ => None,
        }
    }

    fn ip<'a>(&mut self, packet: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        if depth > MAX_DEPTH {
            return None;
        }
        let version = packet.first()? >> 4;
        // Count the outermost header only: the packets inside a tunnel are not on the wire.
        if depth == 0 {
            match version {
                4 => self.counters.ipv4 += 1,
                6 => self.counters.ipv6 += 1,
                _ => {}
            }
        }
        match version {
            4 => self.ipv4(packet, depth),
            6 => self.ipv6(packet, depth),
            _ => None,
        }
    }

    fn ipv4<'a>(&mut self, packet: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        let header_len = usize::from(packet.first()? & 0x0f) * 4;
        // A zero total length (TCP segmentation offload, BIG TCP) means the
        // captured length, as Zeek reads it with -C.
        let total = match usize::from(be16(packet, 2)?) {
            0 => packet.len(),
            total => total,
        };
        if header_len < 20 || total < header_len {
            return None;
        }
        // Trailing link-layer padding is not part of the datagram.
        let packet = packet.get(..total.min(packet.len()))?;
        if packet.len() < header_len {
            return None;
        }
        let fragment = be16(packet, 6)?;
        let src = IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
        let dst = IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]));
        let body = packet.get(header_len..)?;
        if fragment & 0x3fff != 0 {
            let key = (src, dst, packet[9], u32::from(be16(packet, 4)?));
            return self.fragment(key, usize::from(fragment & 0x1fff) * 8, fragment & 0x2000 != 0, body, depth);
        }
        self.transport(packet[9], src, dst, body, depth)
    }

    fn ipv6<'a>(&mut self, packet: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        // A zero payload length (a jumbogram, or BIG TCP) means the captured
        // length, as for IPv4 above. Zeek reads it as an empty packet.
        let payload_len = match usize::from(be16(packet, 4)?) {
            0 => packet.len(),
            length => length,
        };
        let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(packet.get(8..24)?).ok()?));
        let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(packet.get(24..40)?).ok()?));
        let mut body = packet.get(40..)?;
        body = &body[..payload_len.min(body.len())];
        self.ipv6_payload(packet[6], src, dst, body, depth)
    }

    /// What a complete IPv6 packet carries after its header, starting with any extension headers.
    fn ipv6_payload<'a>(&mut self, mut next: u8, src: IpAddr, dst: IpAddr, mut body: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        loop {
            match next {
                // Hop-by-hop, routing, destination options.
                0 | 43 | 60 => {
                    let len = (usize::from(*body.get(1)?) + 1) * 8;
                    next = body[0];
                    body = body.get(len..)?;
                }
                // Fragment header; an "atomic" fragment is a whole datagram.
                44 => {
                    let field = be16(body, 2)?;
                    if field & 0xfff9 != 0 {
                        let key = (src, dst, body[0], be32(body, 4)?);
                        return self.fragment(key, usize::from(field & 0xfff8), field & 1 != 0, body.get(8..)?, depth);
                    }
                    next = body[0];
                    body = body.get(8..)?;
                }
                // Authentication header.
                51 => {
                    let len = (usize::from(*body.get(1)?) + 2) * 4;
                    next = body[0];
                    body = body.get(len..)?;
                }
                _ => break,
            }
        }
        self.transport(next, src, dst, body, depth)
    }

    /// The payload of a reassembled datagram. In IPv6 it can start with the extension headers that
    /// follow the fragment header, such as destination options.
    fn reassembled<'a>(&mut self, protocol: u8, src: IpAddr, dst: IpAddr, body: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        if src.is_ipv6() { self.ipv6_payload(protocol, src, dst, body, depth) } else { self.transport(protocol, src, dst, body, depth) }
    }

    /// Records a fragment for reassembly; the packet itself yields nothing.
    fn fragment<'a>(&mut self, key: FragmentKey, offset: usize, more: bool, data: &[u8], depth: usize) -> Option<Segment<'a>> {
        self.counters.fragments += 1;
        self.fragment = Some(Fragment { key, offset, more, data: data.to_vec(), depth, tunnels: self.tunnels });
        None
    }

    fn transport<'a>(&mut self, protocol: u8, src: IpAddr, dst: IpAddr, body: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        match protocol {
            6 => {
                let offset = usize::from(body.get(12)? >> 4) * 4;
                if offset < 20 {
                    return None;
                }
                Some(Segment {
                    src,
                    dst,
                    sport: be16(body, 0)?,
                    dport: be16(body, 2)?,
                    seq: be32(body, 4)?,
                    flags: *body.get(13)?,
                    payload: body.get(offset..)?,
                    tunnel_depth: self.tunnels,
                    udp: false,
                })
            }
            17 => self.udp(src, dst, body, depth),
            // IP-in-IP and 6in4.
            4 | 41 => self.tunnel(|d, depth| d.ip(body, depth), depth),
            47 => self.gre(body, depth),
            _ => None,
        }
    }

    fn tunnel<'a>(&mut self, inner: impl FnOnce(&mut Self, usize) -> Option<Segment<'a>>, depth: usize) -> Option<Segment<'a>> {
        self.tunnels += 1;
        inner(self, depth + 1)
    }

    fn udp<'a>(&mut self, src: IpAddr, dst: IpAddr, datagram: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        let sport = be16(datagram, 0)?;
        let dport = be16(datagram, 2)?;
        // A zero length (an IPv6 jumbogram, or segmentation offload) means the captured length.
        let length = match usize::from(be16(datagram, 4)?) {
            0 => datagram.len(),
            // The length includes the header of 8 bytes.
            1..8 => return None,
            length => length.min(datagram.len()),
        };
        let body = datagram.get(8..length)?;
        let port = |p: u16| sport == p || dport == p;
        if port(4789) {
            // VXLAN: 8-byte header with the I flag, then Ethernet.
            if body.first()? & 0x08 == 0 {
                return None;
            }
            self.tunnel(|d, depth| d.ethernet(body.get(8..)?, depth), depth)
        } else if port(6081) {
            // Geneve: variable-length options, then the protocol named in the header.
            let options = usize::from(body.first()? & 0x3f) * 4;
            let kind = be16(body, 2)?;
            let inner = body.get(8 + options..)?;
            self.tunnel(|d, depth| if kind == 0x6558 { d.ethernet(inner, depth) } else { d.ethertype(kind, inner, depth) }, depth)
        } else if port(2152) {
            self.gtp(body, depth)
        } else if port(3544) {
            self.teredo(body, depth)
        } else if dport == 37008 && body.starts_with(&[1, 0, 0, 1]) {
            // TZSP, version 1: a received packet, in Ethernet. Other traffic may use this port too.
            self.tzsp(body, depth)
        } else if self.udp {
            Some(Segment { src, dst, sport, dport, seq: 0, flags: 0, payload: body, tunnel_depth: self.tunnels, udp: true })
        } else {
            None
        }
    }

    fn gtp<'a>(&mut self, body: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        let flags = *body.first()?;
        // GTPv1-U G-PDU only.
        if flags >> 5 != 1 || flags & 0x10 == 0 || *body.get(1)? != 0xff {
            return None;
        }
        let mut at = 8;
        if flags & 0x07 != 0 {
            // The four optional bytes are there with any of the three flags, but the last one, the
            // type of the first extension header, counts only with the E flag.
            let mut next_extension = if flags & 0x04 != 0 { *body.get(11)? } else { 0 };
            at = 12;
            while next_extension != 0 {
                let len = usize::from(*body.get(at)?) * 4;
                if len == 0 {
                    return None;
                }
                next_extension = *body.get(at + len - 1)?;
                at += len;
            }
        }
        self.tunnel(|d, depth| d.ip(body.get(at..)?, depth), depth)
    }

    fn teredo<'a>(&mut self, mut body: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        // Optional authentication and origin indication headers precede IPv6.
        if be16(body, 0)? == 0x0001 {
            let id_len = usize::from(*body.get(2)?);
            let auth_len = usize::from(*body.get(3)?);
            body = body.get(4 + id_len + auth_len + 9..)?;
        }
        if be16(body, 0)? == 0x0000 {
            body = body.get(8..)?;
        }
        if body.first()? >> 4 != 6 {
            return None;
        }
        self.tunnel(|d, depth| d.ip(body, depth), depth)
    }

    fn tzsp<'a>(&mut self, body: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        // Tags of a type, a length and a value; padding (0) and the end (1) are one byte.
        let mut at = 4;
        loop {
            match *body.get(at)? {
                0 => at += 1,
                1 => break,
                _ => at += 2 + usize::from(*body.get(at + 1)?),
            }
        }
        self.tunnel(|d, depth| d.ethernet(body.get(at + 1..)?, depth), depth)
    }

    fn gre<'a>(&mut self, body: &'a [u8], depth: usize) -> Option<Segment<'a>> {
        let flags = be16(body, 0)?;
        let kind = be16(body, 2)?;
        let version = flags & 0x7;
        let mut at = 4;
        match version {
            0 => {
                if flags & 0x4000 != 0 {
                    return None; // Source routing (RFC 1701) is obsolete.
                }
                if flags & 0x8000 != 0 {
                    at += 4;
                }
                if flags & 0x2000 != 0 {
                    at += 4;
                }
                if flags & 0x1000 != 0 {
                    at += 4;
                }
            }
            // Enhanced GRE (PPTP): key always present, optional sequence and ack.
            1 => {
                at += 4;
                if flags & 0x1000 != 0 {
                    at += 4;
                }
                if flags & 0x0080 != 0 {
                    at += 4;
                }
            }
            _ => return None,
        }
        let inner = body.get(at..)?;
        let has_sequence = flags & 0x1000 != 0;
        self.tunnel(
            |d, depth| match kind {
                0x6558 => d.ethernet(inner, depth),
                // ERSPAN type II (8-byte header) or type I (no header, no sequence number).
                0x88be => d.ethernet(if has_sequence { inner.get(8..)? } else { inner }, depth),
                // ERSPAN type III: 12-byte header plus an optional 8-byte platform subheader.
                0x22eb => {
                    let optional = if inner.get(11)? & 0x01 != 0 { 8 } else { 0 };
                    d.ethernet(inner.get(12 + optional..)?, depth)
                }
                0x880b => d.ppp(inner, depth),
                other => d.ethertype(other, inner, depth),
            },
            depth,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_tcp(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&5555u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = ACK;
        tcp.extend_from_slice(payload);
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0];
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        let total = (ip.len() + tcp.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&tcp);
        ip
    }

    fn ethernet(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&kind.to_be_bytes());
        frame.extend_from_slice(body);
        frame
    }

    #[test]
    fn vxlan_inside_vlan() {
        let inner = ethernet(0x0800, &ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], b"hello"));
        let mut vxlan = vec![0x08, 0, 0, 0, 0, 0, 1, 0];
        vxlan.extend_from_slice(&inner);
        let mut udp = vec![0u8; 8];
        udp[2..4].copy_from_slice(&4789u16.to_be_bytes());
        udp[4..6].copy_from_slice(&((8 + vxlan.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&vxlan);
        let mut outer = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2];
        let total = (outer.len() + udp.len()) as u16;
        outer[2..4].copy_from_slice(&total.to_be_bytes());
        outer.extend_from_slice(&udp);
        let mut tagged = vec![0, 100, 0x08, 0x00];
        tagged.extend_from_slice(&outer);
        let frame = ethernet(0x8100, &tagged);

        let mut decoder = PacketDecoder::new(false);
        let segment = decoder.decode(0.0, 1, &frame).unwrap();
        assert_eq!(segment.src, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(segment.dport, 443);
        assert_eq!(segment.payload, b"hello");
        assert_eq!(segment.tunnel_depth, 1);
    }

    #[test]
    fn tzsp_from_a_mikrotik_router() {
        let datagram = |body: &[u8]| {
            let mut udp = vec![0u8; 8];
            udp[2..4].copy_from_slice(&37008u16.to_be_bytes());
            udp[4..6].copy_from_slice(&((8 + body.len()) as u16).to_be_bytes());
            udp.extend_from_slice(body);
            let mut outer = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2];
            let total = (outer.len() + udp.len()) as u16;
            outer[2..4].copy_from_slice(&total.to_be_bytes());
            outer.extend_from_slice(&udp);
            ethernet(0x0800, &outer)
        };
        let inner = ethernet(0x0800, &ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], b"hello"));
        // No tags, as RouterOS sends it, and then padding with a tag of two bytes.
        for tags in [&[1u8][..], &[0, 0, 0x29, 2, 7, 7, 1]] {
            let frame = datagram(&[&[1, 0, 0, 1], tags, &inner].concat());
            let mut decoder = PacketDecoder::new(false);
            let segment = decoder.decode(0.0, 1, &frame).unwrap();
            assert_eq!((segment.payload, segment.tunnel_depth), (&b"hello"[..], 1));
        }
        // A tag that runs past the end, no end tag, and other traffic on this port.
        let mut decoder = PacketDecoder::new(true);
        assert!(decoder.decode(0.0, 1, &datagram(&[1, 0, 0, 1, 0x29, 200, 1])).is_none());
        assert!(decoder.decode(0.0, 1, &datagram(&[1, 0, 0, 1, 0, 0])).is_none());
        let other = datagram(&[0xc0, 0, 0, 1]);
        assert!(decoder.decode(0.0, 1, &other).unwrap().udp);
    }

    #[test]
    fn gre_and_fragments() {
        let inner = ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], b"x");
        let mut gre = vec![0x20, 0x00, 0x08, 0x00, 0, 0, 0, 7];
        gre.extend_from_slice(&inner);
        let mut outer = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 47, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2];
        let total = (outer.len() + gre.len()) as u16;
        outer[2..4].copy_from_slice(&total.to_be_bytes());
        outer.extend_from_slice(&gre);
        let mut decoder = PacketDecoder::new(false);
        assert_eq!(decoder.decode(0.0, 101, &outer).unwrap().payload, b"x");

        let mut fragment = ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], b"x");
        fragment[6] = 0x20; // more fragments
        assert!(decoder.decode(0.0, 101, &fragment).is_none());
        assert_eq!(decoder.counters.fragments, 1);
        assert_eq!(decoder.counters.undecoded, 0);
    }

    #[test]
    fn truncated_headers_are_dropped_without_a_panic() {
        let mut decoder = PacketDecoder::new(false);
        // An IPv4 header cut off after 10 bytes.
        assert!(decoder.decode(0.0, 101, &[0x45, 0, 0, 0x28, 0, 0, 0, 0, 64, 6]).is_none());
        // A TCP header of 13 bytes: the flags byte is missing.
        let mut packet = ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], b"");
        packet.truncate(33);
        packet[2..4].copy_from_slice(&33u16.to_be_bytes());
        assert!(decoder.decode(0.0, 101, &packet).is_none());
    }

    #[test]
    fn zero_total_length_means_the_captured_length() {
        // TCP segmentation offload leaves the IPv4 total length at 0.
        let mut packet = ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], b"tso");
        packet[2..4].copy_from_slice(&[0, 0]);
        let mut decoder = PacketDecoder::new(false);
        assert_eq!(decoder.decode(0.0, 101, &packet).unwrap().payload, b"tso");
    }

    #[test]
    fn zero_ipv6_payload_length_means_the_captured_length() {
        let tcp = ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], b"big")[20..].to_vec();
        let mut packet = vec![0x60, 0, 0, 0, 0, 0, 6, 64];
        packet.extend_from_slice(&[7; 32]);
        packet.extend_from_slice(&tcp);
        let mut decoder = PacketDecoder::new(false);
        assert_eq!(decoder.decode(0.0, 101, &packet).unwrap().payload, b"big");
    }

    fn udp_datagram(dport: u16, length: Option<u16>, payload: &[u8]) -> Vec<u8> {
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        udp[2..4].copy_from_slice(&dport.to_be_bytes());
        udp[4..6].copy_from_slice(&length.unwrap_or(8 + payload.len() as u16).to_be_bytes());
        udp.extend_from_slice(payload);
        udp
    }

    fn ipv6_packet(next: u8, body: &[u8]) -> Vec<u8> {
        let mut packet = vec![0x60, 0, 0, 0, 0, 0, next, 64];
        packet[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
        packet.extend_from_slice(&[7; 32]);
        packet.extend_from_slice(body);
        packet
    }

    #[test]
    fn a_zero_udp_length_means_the_captured_length() {
        let decode = |length| {
            let packet = ipv6_packet(17, &udp_datagram(443, length, b"payload"));
            PacketDecoder::new(true).decode(0.0, 101, &packet).map(|segment| segment.payload.to_vec())
        };
        assert_eq!(decode(None).unwrap(), b"payload");
        assert_eq!(decode(Some(0)).unwrap(), b"payload");
        assert_eq!(decode(Some(8)).unwrap(), b"");
        assert_eq!(decode(Some(11)).unwrap(), b"pay");
        assert_eq!(decode(Some(1)), None);
        assert_eq!(decode(Some(7)), None);
    }

    #[test]
    fn gtp_extension_headers_need_the_e_flag() {
        let inner = ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], b"hello");
        let decode = |flags: u8, optional: &[u8]| {
            let mut gtp = vec![flags, 0xff, 0, 0, 0, 0, 0, 1];
            gtp.extend_from_slice(optional);
            gtp.extend_from_slice(&inner);
            let packet = ipv6_packet(17, &udp_datagram(2152, None, &gtp));
            PacketDecoder::new(false).decode(0.0, 101, &packet).map(|segment| segment.payload.to_vec())
        };
        assert_eq!(decode(0x30, &[]).unwrap(), b"hello");
        // A sequence number only: the last byte is undefined, here not zero.
        assert_eq!(decode(0x32, &[0, 9, 0, 0x85]).unwrap(), b"hello");
        // One extension header of four bytes.
        assert_eq!(decode(0x34, &[0, 0, 0, 0x85, 1, 0, 0, 0]).unwrap(), b"hello");
    }

    #[test]
    fn reassembled_ipv6_can_start_with_extension_headers() {
        // Destination options (8 bytes), an authentication header (12 bytes), then UDP.
        let mut whole = vec![51, 0, 1, 4, 0, 0, 0, 0, 17, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1];
        whole.extend(udp_datagram(443, None, &[5; 200]));
        let piece = |range: std::ops::Range<usize>, more: bool| {
            let mut body = vec![60, 0];
            body.extend_from_slice(&(range.start as u16 | u16::from(more)).to_be_bytes());
            body.extend_from_slice(&[0, 0, 0, 9]);
            body.extend_from_slice(&whole[range]);
            ipv6_packet(44, &body)
        };
        let mut decoder = PacketDecoder::new(true);
        assert!(decoder.decode(0.0, 101, &piece(0..104, true)).is_none());
        assert_eq!(decoder.decode(0.0, 101, &piece(104..whole.len(), false)).unwrap().payload, [5; 200]);
        assert_eq!((decoder.counters.reassembled, decoder.counters.undecoded), (1, 0));
    }

    #[test]
    fn reassembles_fragments_inside_a_fragmented_tunnel() {
        let payload: Vec<u8> = (0..200u8).collect();
        let inner = fragments_v4(&ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], &payload), 120);
        let mut decoder = PacketDecoder::new(false);
        let mut found = Vec::new();
        for (i, piece) in inner.iter().enumerate() {
            let mut outer = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 4, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2];
            outer.extend_from_slice(piece);
            for mut part in fragments_v4(&outer, 64) {
                part[5] = i as u8; // each outer datagram has its own number
                if let Some(segment) = decoder.decode(0.0, 101, &part) {
                    found.push((segment.payload.to_vec(), segment.tunnel_depth));
                }
            }
        }
        assert_eq!(found, vec![(payload, 1)]);
        assert_eq!((decoder.counters.tcp, decoder.counters.tunneled, decoder.counters.undecoded), (1, 1, 0));
    }

    /// Splits an IPv4 packet into fragments of `size` payload bytes.
    fn fragments_v4(packet: &[u8], size: usize) -> Vec<Vec<u8>> {
        let body = &packet[20..];
        body.chunks(size)
            .enumerate()
            .map(|(i, chunk)| {
                let mut ip = packet[..20].to_vec();
                let more = (i + 1) * size < body.len();
                let field = ((i * size / 8) as u16) | if more { 0x2000 } else { 0 };
                ip[2..4].copy_from_slice(&((20 + chunk.len()) as u16).to_be_bytes());
                ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
                ip[6..8].copy_from_slice(&field.to_be_bytes());
                ip.extend_from_slice(chunk);
                ip
            })
            .collect()
    }

    #[test]
    fn reassembles_ipv4_fragments_in_any_order() {
        let payload: Vec<u8> = (0..100u8).collect();
        let packet = ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], &payload);
        let mut pieces = fragments_v4(&packet, 48);
        assert_eq!(pieces.len(), 3);
        pieces.swap(0, 2);
        let mut decoder = PacketDecoder::new(false);
        assert!(decoder.decode(0.0, 101, &pieces[0]).is_none());
        assert!(decoder.decode(0.1, 101, &pieces[1]).is_none());
        let segment = decoder.decode(0.2, 101, &pieces[2]).unwrap();
        assert_eq!(segment.payload, &payload[..]);
        assert_eq!(segment.dport, 443);
        assert_eq!((decoder.counters.fragments, decoder.counters.reassembled, decoder.counters.tcp), (3, 1, 1));
        // A duplicate of an old fragment starts a new, incomplete datagram.
        assert!(decoder.decode(0.3, 101, &pieces[0]).is_none());
        // Stale partial datagrams expire.
        assert!(decoder.decode(100.0, 101, &pieces[1]).is_none());
        assert!(decoder.decode(100.0, 101, &pieces[2]).is_none());
    }

    #[test]
    fn fragments_that_never_complete_stay_within_the_limits() {
        use super::super::fragments::{MAX_PARTIAL_BYTES, MAX_PIECES};
        let key = |id: u32| ([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), 17, id);
        let piece = |id: u32, offset: usize, more: bool, size: usize| Fragment { key: key(id), offset, more, data: vec![7; size], depth: 0, tunnels: 0 };
        // The same fragment over and over.
        let mut reassembler = Reassembler::new(MAX_FRAGMENT_BYTES);
        for _ in 0..10_000 {
            assert!(reassembler.add(1.0, piece(1, 8, true, 1400)).is_none());
        }
        assert!(reassembler.waiting.held() <= MAX_PARTIAL_BYTES + MAX_PIECES * PIECE_OVERHEAD, "{}", reassembler.waiting.held());
        for _ in 0..10_000 {
            reassembler.add(1.0, piece(2, 8, true, 8));
        }
        assert_eq!(reassembler.waiting.get(&key(2)).unwrap().held(), MAX_PIECES * (8 + PIECE_OVERHEAD));
        // Many datagrams of large fragments: the oldest are given up.
        for id in 10..5000 {
            reassembler.add(1.0, piece(id, 8, true, 60_000));
            assert!(reassembler.waiting.held() <= MAX_FRAGMENT_BYTES && reassembler.waiting.len() <= MAX_PARTIAL_DATAGRAMS);
        }
        assert!(!reassembler.waiting.contains(&key(1)) && reassembler.waiting.contains(&key(4999)));
        // A datagram still completes, and everything held is given back.
        assert!(reassembler.add(1.0, piece(9000, 8, false, 8)).is_none());
        assert_eq!(reassembler.add(1.0, piece(9000, 0, true, 8)).unwrap().len(), 16);
        reassembler.add(100.0, piece(9001, 8, true, 8));
        assert_eq!((reassembler.waiting.len(), reassembler.waiting.held()), (1, 8 + PIECE_OVERHEAD));
    }

    #[test]
    fn reassembles_ipv6_fragments_and_returns_udp_when_asked() {
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        udp[2..4].copy_from_slice(&443u16.to_be_bytes());
        udp.extend(std::iter::repeat_n(7u8, 1500));
        let length = udp.len() as u16;
        udp[4..6].copy_from_slice(&length.to_be_bytes());
        let ipv6 = |fragment: &[u8], offset: usize, more: bool| {
            let mut packet = vec![0x60, 0, 0, 0, 0, 0, 44, 64];
            packet[4..6].copy_from_slice(&((8 + fragment.len()) as u16).to_be_bytes());
            packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8].repeat(4));
            packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb9].repeat(4));
            let field = (offset as u16) | u16::from(more);
            packet.extend_from_slice(&[17, 0]);
            packet.extend_from_slice(&field.to_be_bytes());
            packet.extend_from_slice(&77u32.to_be_bytes());
            packet.extend_from_slice(fragment);
            packet
        };
        let first = ipv6(&udp[..1000], 0, true);
        let second = ipv6(&udp[1000..], 1000, false);
        let mut decoder = PacketDecoder::new(false);
        assert!(decoder.decode(0.0, 101, &first).is_none());
        assert!(decoder.decode(0.0, 101, &second).is_none());
        let mut decoder = PacketDecoder::new(true);
        assert!(decoder.decode(0.0, 101, &second).is_none());
        let datagram = decoder.decode(0.0, 101, &first).unwrap();
        assert!(datagram.udp);
        assert_eq!((datagram.sport, datagram.dport, datagram.payload.len()), (50000, 443, 1500));
    }
}
