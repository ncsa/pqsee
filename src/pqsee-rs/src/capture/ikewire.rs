#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
//! The layout of IKEv2 messages (RFC 7296 §3.1, §3.2, §3.3; RFC 3948 §2.2).
//!
//! From the crate root, run `verus --crate-type lib src/capture/ikewire.rs`
//! with Verus 0.2026.12.13.c2ee748 and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover:
//!
//! - which UDP datagrams are IKE, by port and marker, and which of them are
//!   the first message of a negotiation;
//! - the payloads of a message are those of the chain of "next payload"
//!   bytes, up to the first one that does not fit. The chain counts as
//!   complete only if its last payload was read;
//! - the proposals of a Security Association, and the transforms of a
//!   proposal, follow each other without a gap, up to the first that does
//!   not fit;
//! - all ranges lie inside the message, so that no read can panic, and all
//!   loops end.
//!
//! What the numbers in them mean is in `ike.rs`.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const HEADER: usize = 28;
/// More payloads than a sensible message has.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_PAYLOADS: usize = 64;

/// The header of an IKE_SA_INIT message.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Header {
    pub response: bool,
    /// The type of the first payload.
    pub kind: u8,
    /// Where the message ends, or the capture of it.
    pub end: usize,
}

/// The body of a payload, without its own header.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy)]
pub struct Payload {
    pub kind: u8,
    pub start: usize,
    pub end: usize,
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn be16(d: Seq<u8>, at: int) -> int {
        d[at] * 256 + d[at + 1]
    }

    pub open spec fn be32(d: Seq<u8>, at: int) -> int {
        be16(d, at) * 65536 + be16(d, at + 2)
    }

    /// Port 4500 needs four zero bytes in front, and port 500 has none.
    pub open spec fn ike_from(d: Seq<u8>, sport: u16, dport: u16) -> Option<usize> {
        if sport == 4500 || dport == 4500 {
            if d.len() >= 4 && d[0] == 0 && d[1] == 0 && d[2] == 0 && d[3] == 0 { Some(4usize) } else { None }
        } else if sport == 500 || dport == 500 {
            Some(0usize)
        } else {
            None
        }
    }

    /// Major version 2, IKE_SA_INIT, message 0, an SPI, and one of the two sides.
    pub open spec fn first_message(d: Seq<u8>) -> bool {
        &&& d.len() >= HEADER
        &&& exists|i: int| 0 <= i < 8 && d[i] != 0
        &&& d[17] & 0xF0 == 0x20
        &&& d[18] == 34
        &&& forall|i: int| 20 <= i < 24 ==> d[i] == 0
        &&& (d[19] & 0x20 != 0) != (d[19] & 0x08 != 0)
        &&& be32(d, 24) >= HEADER
    }

    /// The size of the block at `at`: its third and fourth byte, if the block fits.
    pub open spec fn block_at(d: Seq<u8>, at: int, end: int, least: int) -> Option<int> {
        if at + 4 <= end && least <= be16(d, at + 2) && at + be16(d, at + 2) <= end {
            Some(be16(d, at + 2))
        } else {
            None
        }
    }

    /// The payloads from `at` on, and whether the chain came to its end.
    pub open spec fn chain(d: Seq<u8>, kind: u8, at: int, end: int, left: nat) -> (Seq<Payload>, bool)
        decreases left,
    {
        if kind == 0 {
            (Seq::empty(), true)
        } else if left == 0 {
            (Seq::empty(), false)
        } else {
            match block_at(d, at, end, 4) {
                None => (Seq::empty(), false),
                Some(size) => {
                    let rest = chain(d, d[at], at + size, end, (left - 1) as nat);
                    (seq![Payload { kind, start: (at + 4) as usize, end: (at + size) as usize }] + rest.0, rest.1)
                },
            }
        }
    }

    /// The proposals or transforms from `at` on, each with its header.
    pub open spec fn row(d: Seq<u8>, at: int, end: int) -> Seq<(usize, usize)>
        decreases end - at,
    {
        match block_at(d, at, end, 8) {
            Some(size) if size >= 8 => seq![(at as usize, (at + size) as usize)] + row(d, at + size, end),
            _ => Seq::empty(),
        }
    }
}

/// Where the IKE message starts in a UDP payload. On port 4500, four zero bytes tell IKE from the
/// packets of the tunnel. Port 500 has no such marker, and an SPI there can start with zeros.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == ike_from(payload@, sport, dport), r matches Some(at) ==> at <= payload@.len(),
))]
pub fn message_start(payload: &[u8], sport: u16, dport: u16) -> Option<usize> {
    if sport == 4500 || dport == 4500 {
        let marked = payload.len() >= 4 && payload[0] == 0 && payload[1] == 0 && payload[2] == 0 && payload[3] == 0;
        if marked { Some(4) } else { None }
    } else if sport == 500 || dport == 500 {
        Some(0)
    } else {
        None
    }
}

/// The header, or `None` for anything else than the first message of a side. A sender may set a higher
/// minor version. The side that asks for the first exchange is the initiator of the SA.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is Some == first_message(d@),
        r matches Some(h) ==> {
            &&& h.response == (d@[19] & 0x20 != 0)
            &&& h.kind == d@[16]
            &&& h.end == if d@.len() < be32(d@, 24) { d@.len() as int } else { be32(d@, 24) }
            &&& HEADER <= h.end <= d@.len()
        },
))]
pub fn header(d: &[u8]) -> Option<Header> {
    if d.len() < HEADER {
        return None;
    }
    let spi = d[0] != 0 || d[1] != 0 || d[2] != 0 || d[3] != 0 || d[4] != 0 || d[5] != 0 || d[6] != 0 || d[7] != 0;
    let first = d[17] & 0xF0 == 0x20 && d[18] == 34 && d[20] == 0 && d[21] == 0 && d[22] == 0 && d[23] == 0;
    let response = d[19] & 0x20 != 0;
    let initiator = d[19] & 0x08 != 0;
    let length = (d[24] as u64 * 256 + d[25] as u64) * 65536 + (d[26] as u64 * 256 + d[27] as u64);
    if !spi || !first || response == initiator || length < HEADER as u64 {
        return None;
    }
    // A capture can cut packets off; what came before counts.
    let end = if (d.len() as u64) < length { d.len() } else { length as usize };
    Some(Header { response, kind: d[16], end })
}

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires at <= end <= d@.len(),
    ensures
        r is Some == block_at(d@, at as int, end as int, least as int) is Some,
        r matches Some(size) ==> block_at(d@, at as int, end as int, least as int) == Some(size as int)
            && least <= size <= end - at,
))]
fn block(d: &[u8], at: usize, end: usize, least: usize) -> Option<usize> {
    if end - at < 4 {
        return None;
    }
    let size = d[at + 2] as usize * 256 + d[at + 3] as usize;
    if size < least || size > end - at { None } else { Some(size) }
}

/// The payloads of a message whose first one has the type `kind`, and whether all of them are there.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires HEADER <= end <= d@.len(),
    ensures
        r.0@ == chain(d@, kind, HEADER as int, end as int, MAX_PAYLOADS as nat).0,
        r.1 == chain(d@, kind, HEADER as int, end as int, MAX_PAYLOADS as nat).1,
        r.0@.len() <= MAX_PAYLOADS,
        forall|i: int| 0 <= i < r.0@.len() ==> (#[trigger] r.0@[i]).start <= r.0@[i].end <= end,
))]
pub fn payloads(d: &[u8], kind: u8, end: usize) -> (Vec<Payload>, bool) {
    let mut found: Vec<Payload> = Vec::new();
    let mut next = kind;
    let mut at = HEADER;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            HEADER <= at <= end <= d@.len(),
            found@.len() <= MAX_PAYLOADS,
            found@ + chain(d@, next, at as int, end as int, (MAX_PAYLOADS - found@.len()) as nat).0
                =~= chain(d@, kind, HEADER as int, end as int, MAX_PAYLOADS as nat).0,
            chain(d@, next, at as int, end as int, (MAX_PAYLOADS - found@.len()) as nat).1
                == chain(d@, kind, HEADER as int, end as int, MAX_PAYLOADS as nat).1,
            forall|i: int| 0 <= i < found@.len() ==> (#[trigger] found@[i]).start <= found@[i].end <= end,
        decreases MAX_PAYLOADS - found@.len(),
    ))]
    while next != 0 && found.len() < MAX_PAYLOADS {
        let Some(size) = block(d, at, end, 4) else { return (found, false) };
        found.push(Payload { kind: next, start: at + 4, end: at + size });
        next = d[at];
        at += size;
    }
    (found, next == 0)
}

/// The proposals in `start..end`, or the transforms, each as a range with its header of eight bytes.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires end <= d@.len(),
    ensures
        start <= end ==> r@ == row(d@, start as int, end as int),
        start > end ==> r@.len() == 0,
        forall|i: int| 0 <= i < r@.len() ==> start <= (#[trigger] r@[i]).0 && r@[i].0 + 8 <= r@[i].1 <= end,
))]
pub fn blocks(d: &[u8], start: usize, end: usize) -> Vec<(usize, usize)> {
    let mut found: Vec<(usize, usize)> = Vec::new();
    if start > end {
        return found;
    }
    let mut at = start;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            start <= at <= end <= d@.len(),
            found@ + row(d@, at as int, end as int) =~= row(d@, start as int, end as int),
            forall|i: int| 0 <= i < found@.len() ==> start <= (#[trigger] found@[i]).0 && found@[i].0 + 8 <= found@[i].1 <= end,
        decreases end - at,
    ))]
    while at < end {
        let Some(size) = block(d, at, end, 8) else { return found };
        found.push((at, at + size));
        at += size;
    }
    found
}
