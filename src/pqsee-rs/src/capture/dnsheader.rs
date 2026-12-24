#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
//! The fixed header of a DNS message (RFC 1035 §4.1.1) and the two-byte
//! length prefix of DNS over TCP (§4.2.2).
//!
//! From the crate root, run `verus --crate-type lib src/capture/dnsheader.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover the twelve-byte
//! header layout (identifier, flags, and the four section counts, each a
//! 16-bit big-endian word), the response code, and the TCP length prefix
//! with the scan for whole messages. `dnsname.rs` proves the offsets of
//! compressed names (§4.1.4). Callers decide whether a message is a response
//! worth logging, and parse the question and record sections; those loops,
//! with their string building, stay unverified.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Decode the header words of a DNS message: flags, QDCOUNT, ANCOUNT,
/// NSCOUNT, and ARCOUNT. `None` when fewer than twelve bytes are present.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => bytes.len() < 12,
            Some((flags, qd, an, ns, ar)) => bytes.len() >= 12
                && flags as int == bytes@[2] as int * 256 + bytes@[3] as int
                && qd as int == bytes@[4] as int * 256 + bytes@[5] as int
                && an as int == bytes@[6] as int * 256 + bytes@[7] as int
                && ns as int == bytes@[8] as int * 256 + bytes@[9] as int
                && ar as int == bytes@[10] as int * 256 + bytes@[11] as int,
        },
))]
pub fn header(bytes: &[u8]) -> Option<(u16, u16, u16, u16, u16)> {
    if bytes.len() < 12 {
        return None;
    }
    Some((
        bytes[2] as u16 * 256 + bytes[3] as u16,
        bytes[4] as u16 * 256 + bytes[5] as u16,
        bytes[6] as u16 * 256 + bytes[7] as u16,
        bytes[8] as u16 * 256 + bytes[9] as u16,
        bytes[10] as u16 * 256 + bytes[11] as u16,
    ))
}

/// The RCODE field: the low four bits of the flags word (§4.1.1).
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures result as int == flags as int % 16,
))]
pub fn rcode(flags: u16) -> u8 {
    (flags % 16) as u8
}

/// Decode the length prefix of one DNS-over-TCP message (§4.2.2): the
/// number of bytes that follow the prefix. `None` when fewer than two
/// bytes are present.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => bytes.len() < 2,
            Some(length) => bytes.len() >= 2
                && length as int == bytes@[0] as int * 256 + bytes@[1] as int,
        },
))]
pub fn tcp_length(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 2 {
        return None;
    }
    Some(bytes[0] as usize * 256 + bytes[1] as usize)
}

#[cfg(verus_keep_ghost)]
verus! {
    /// Drain scan of a DNS-over-TCP buffer (RFC 1035 §4.2.2) from `at`:
    /// whole length-prefixed messages are consumed; a message shorter
    /// than a header reports `stop`, an incomplete tail reports neither.
    pub open spec fn tcp_scan_from(bytes: Seq<u8>, at: int) -> (int, bool)
        recommends at >= 0 && at <= bytes.len()
        decreases bytes.len() - at,
    {
        if at + 2 > bytes.len() {
            (at, false)
        } else {
            let length: int = bytes[at] as int * 256 + bytes[at + 1] as int;
            if length < 12 {
                (at, true)
            } else if at + 2 + length > bytes.len() {
                (at, false)
            } else {
                tcp_scan_from(bytes, at + 2 + length)
            }
        }
    }
}

/// The leading whole messages of a DNS-over-TCP buffer and whether a
/// too-short message stops the stream: the drain point for `dns.rs`.
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures ret.0 as int == tcp_scan_from(bytes@, 0).0
        && ret.1 == tcp_scan_from(bytes@, 0).1
        && ret.0 <= bytes.len(),
))]
pub fn scan_tcp(bytes: &[u8]) -> (usize, bool) {
    let mut at = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant at <= bytes.len()
            && tcp_scan_from(bytes@, at as int) == tcp_scan_from(bytes@, 0),
        decreases bytes.len() - at,
    ))]
    loop {
        if bytes.len() - at < 2 {
            #[cfg(verus_keep_ghost)]
            proof! { assert(tcp_scan_from(bytes@, at as int) == (at as int, false)); }
            return (at, false);
        }
        let length = bytes[at] as usize * 256 + bytes[at + 1] as usize;
        if length < 12 {
            #[cfg(verus_keep_ghost)]
            proof! { assert(tcp_scan_from(bytes@, at as int) == (at as int, true)); }
            return (at, true);
        }
        if length > bytes.len() - at - 2 {
            #[cfg(verus_keep_ghost)]
            proof! { assert(tcp_scan_from(bytes@, at as int) == (at as int, false)); }
            return (at, false);
        }
        at += 2 + length;
    }
}

#[cfg(test)]
mod tests {
    use super::{header, rcode, scan_tcp, tcp_length};

    /// A response header: QR and RD set, RCODE 0; one question, two
    /// answers, no authority or additional records (RFC 1035 §4.1.1).
    const RESPONSE: [u8; 12] = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];

    #[test]
    fn header_words_are_big_endian() {
        assert_eq!(header(&RESPONSE), Some((0x8180, 1, 2, 0, 0)));
        assert_eq!(header(&RESPONSE[..11]), None);
        assert_eq!(header(&[]), None);
        // Trailing bytes are not part of the header.
        let mut longer = RESPONSE.to_vec();
        longer.extend_from_slice(&[9, 9, 9]);
        assert_eq!(header(&longer), Some((0x8180, 1, 2, 0, 0)));
    }

    #[test]
    fn rcode_is_the_low_nibble() {
        assert_eq!(rcode(0x8183), 3);
        assert_eq!(rcode(0xffff), 15);
        assert_eq!(rcode(0x8180), 0);
    }

    #[test]
    fn tcp_prefix_counts_what_follows() {
        assert_eq!(tcp_length(&[0x01, 0x00]), Some(256));
        assert_eq!(tcp_length(&[0x00, 0x0c]), Some(12));
        assert_eq!(tcp_length(&[0x01]), None);
        assert_eq!(tcp_length(&[]), None);
    }

    #[test]
    fn tcp_scan_drains_whole_messages() {
        let mut stream = vec![0u8, 12];
        stream.extend_from_slice(&RESPONSE);
        stream.extend_from_slice(&[0, 12]);
        stream.extend_from_slice(&RESPONSE);
        assert_eq!(scan_tcp(&stream), (28, false));
        assert_eq!(scan_tcp(&stream[..20]), (14, false));
        assert_eq!(scan_tcp(&stream[..15]), (14, false));
        assert_eq!(scan_tcp(&[]), (0, false));
        assert_eq!(scan_tcp(&[0]), (0, false));
        // Shorter than a header stops the stream at that message.
        assert_eq!(scan_tcp(&[0, 5, 1, 2, 3, 4, 5]), (0, true));
        let mut stopped = stream.clone();
        stopped[14] = 0;
        stopped[15] = 5;
        assert_eq!(scan_tcp(&stopped), (14, true));
    }
}
