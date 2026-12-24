#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
//! The header of one DER element (ITU-T X.690 §8.1.3, as used by the
//! certificates of RFC 5280).
//!
//! From the crate root, run `verus --crate-type lib src/capture/der.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover the tag byte and
//! the length encoding: the short form (one byte, below 0x80) and the long
//! form (one to four length bytes, big-endian). The indefinite form, more
//! than four length bytes, and the multi-byte tag form (tag number 0x1f)
//! are rejected, exactly as `x509.rs` rejected them before this module
//! existed. Callers parse the contents the header frames, recursively if
//! they wish; nothing here proves anything about X.509 semantics, only
//! that the element boundary is where the length octets put it.
//!
//! The length rules are BER's definite form (X.690 §8.1.3), not DER's
//! stricter subset (§10.1): a non-minimal length such as `81 05` or
//! `82 00 05` is accepted and frames the same five bytes as `05`. That
//! tolerance is deliberate, since Native mode reads certificates that
//! OpenSSL rejects, so the proofs do not establish DER conformance.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn body_length(bytes: Seq<u8>) -> int
        recommends bytes.len() >= 2
    {
        if bytes[1] < 0x80 {
            bytes[1] as int
        } else if bytes[1] & 0x7f == 1 {
            bytes[2] as int
        } else if bytes[1] & 0x7f == 2 {
            bytes[2] as int * 256 + bytes[3] as int
        } else if bytes[1] & 0x7f == 3 {
            bytes[2] as int * 65536 + bytes[3] as int * 256 + bytes[4] as int
        } else if bytes[1] & 0x7f == 4 {
            bytes[2] as int * 16777216 + bytes[3] as int * 65536
                + bytes[4] as int * 256 + bytes[5] as int
        } else {
            0
        }
    }

    pub open spec fn header_size(bytes: Seq<u8>) -> int
        recommends bytes.len() >= 2
    {
        if bytes[1] < 0x80 {
            2
        } else {
            2 + (bytes[1] & 0x7f) as int
        }
    }

    pub open spec fn valid_header(bytes: Seq<u8>) -> bool {
        if bytes.len() < 2 {
            false
        } else if bytes[1] < 0x80 {
            true
        } else {
            bytes[1] & 0x7f >= 1 && bytes[1] & 0x7f <= 4
                && bytes.len() >= 2 + (bytes[1] & 0x7f) as int
        }
    }

    /// A single-tag element is fully present: one-byte tag, a length
    /// encoding the input covers, and a body the input covers.
    pub open spec fn complete(bytes: Seq<u8>) -> bool {
        bytes.len() >= 2 && bytes[0] & 0x1f != 0x1f && valid_header(bytes)
            && bytes.len() >= header_size(bytes) + body_length(bytes)
    }
}

/// Decode the header of the element at the front of `bytes`. On success
/// returns the tag byte, the offset where the body starts, and the total
/// size including the header. `None` when the bytes at the front are not
/// one complete element under the rules above.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => !complete(bytes@),
            Some((tag, body_start, total)) => complete(bytes@)
                && tag == bytes@[0]
                && body_start == header_size(bytes@)
                && total as int == header_size(bytes@) + body_length(bytes@)
                && total as int <= bytes.len(),
        },
))]
pub fn header(bytes: &[u8]) -> Option<(u8, usize, u64)> {
    let tag = *bytes.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = *bytes.get(1)?;
    if first < 0x80 {
        let total = 2 + u64::from(first);
        if total > bytes.len() as u64 {
            return None;
        }
        return Some((tag, 2, total));
    }
    match first & 0x7f {
        1 => {
            let total = 3 + u64::from(*bytes.get(2)?);
            if total > bytes.len() as u64 {
                return None;
            }
            Some((tag, 3, total))
        }
        2 => {
            let length = u64::from(*bytes.get(2)?) * 256 + u64::from(*bytes.get(3)?);
            let total = 4 + length;
            if total > bytes.len() as u64 {
                return None;
            }
            Some((tag, 4, total))
        }
        3 => {
            let length = u64::from(*bytes.get(2)?) * 65536
                + u64::from(*bytes.get(3)?) * 256
                + u64::from(*bytes.get(4)?);
            let total = 5 + length;
            if total > bytes.len() as u64 {
                return None;
            }
            Some((tag, 5, total))
        }
        4 => {
            let length = u64::from(*bytes.get(2)?) * 16777216
                + u64::from(*bytes.get(3)?) * 65536
                + u64::from(*bytes.get(4)?) * 256
                + u64::from(*bytes.get(5)?);
            let total = 6 + length;
            if total > bytes.len() as u64 {
                return None;
            }
            Some((tag, 6, total))
        }
        _ => None,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    /// Total size of the element at `at`, or -1 when the header or body
    /// is not complete there, by the same rules as `complete`.
    pub open spec fn step_total(bytes: Seq<u8>, at: int) -> int
        recommends at >= 0
    {
        if at + 1 >= bytes.len() || bytes[at] & 0x1f == 0x1f {
            -1
        } else if bytes[at + 1] < 0x80 {
            let total: int = 2 + bytes[at + 1] as int;
            if at + total <= bytes.len() { total } else { -1 }
        } else if bytes[at + 1] & 0x7f == 1 {
            if at + 3 > bytes.len() { -1 }
            else {
                let total: int = 3 + bytes[at + 2] as int;
                if at + total <= bytes.len() { total } else { -1 }
            }
        } else if bytes[at + 1] & 0x7f == 2 {
            if at + 4 > bytes.len() { -1 }
            else {
                let total: int = 4 + bytes[at + 2] as int * 256 + bytes[at + 3] as int;
                if at + total <= bytes.len() { total } else { -1 }
            }
        } else if bytes[at + 1] & 0x7f == 3 {
            if at + 5 > bytes.len() { -1 }
            else {
                let total: int = 5 + bytes[at + 2] as int * 65536 + bytes[at + 3] as int * 256 + bytes[at + 4] as int;
                if at + total <= bytes.len() { total } else { -1 }
            }
        } else if bytes[at + 1] & 0x7f == 4 {
            if at + 6 > bytes.len() { -1 }
            else {
                let total: int = 6 + bytes[at + 2] as int * 16777216 + bytes[at + 3] as int * 65536
                    + bytes[at + 4] as int * 256 + bytes[at + 5] as int;
                if at + total <= bytes.len() { total } else { -1 }
            }
        } else {
            -1
        }
    }

    /// Consecutive complete elements from `at`: how many there are, and
    /// whether they end exactly at the end of `bytes`.
    pub open spec fn walk_from(bytes: Seq<u8>, at: int) -> (int, bool)
        recommends at >= 0 && at <= bytes.len()
        decreases bytes.len() - at,
    {
        if at >= bytes.len() {
            (0, at == bytes.len())
        } else {
            let total: int = step_total(bytes, at);
            if total < 0 {
                (0, false)
            } else {
                let (count, exact) = walk_from(bytes, at + total);
                (count + 1, exact)
            }
        }
    }
}

/// Count the consecutive complete DER elements at the front of
/// `bytes`, and whether they consume it exactly. A malformed or
/// truncated element ends the count before it, which is where
/// `children()` in `x509.rs` stops.
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures ret.0 as int == walk_from(bytes@, 0).0
        && ret.1 == walk_from(bytes@, 0).1
        && ret.0 <= bytes.len(),
))]
pub fn walk_children(bytes: &[u8]) -> (usize, bool) {
    let mut at = 0usize;
    let mut count = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant at <= bytes.len()
            && count <= at
            && count as int + walk_from(bytes@, at as int).0 == walk_from(bytes@, 0).0
            && walk_from(bytes@, at as int).1 == walk_from(bytes@, 0).1,
        decreases bytes.len() - at,
    ))]
    loop {
        if at >= bytes.len() {
            #[cfg(verus_keep_ghost)]
            proof! { assert(walk_from(bytes@, at as int) == (0, at as int == bytes.len() as int)); }
            return (count, at == bytes.len());
        }
        let tag = bytes[at];
        if tag & 0x1f == 0x1f || bytes.len() - at < 2 {
            #[cfg(verus_keep_ghost)]
            proof! { assert(walk_from(bytes@, at as int) == (0, false)); }
            return (count, false);
        }
        let first = bytes[at + 1];
        let total: u64 = if first < 0x80 {
            2 + u64::from(first)
        } else {
            match first & 0x7f {
                1 => {
                    if bytes.len() - at < 3 {
                        #[cfg(verus_keep_ghost)]
                        proof! { assert(walk_from(bytes@, at as int) == (0, false)); }
                        return (count, false);
                    }
                    3 + u64::from(bytes[at + 2])
                }
                2 => {
                    if bytes.len() - at < 4 {
                        #[cfg(verus_keep_ghost)]
                        proof! { assert(walk_from(bytes@, at as int) == (0, false)); }
                        return (count, false);
                    }
                    4 + u64::from(bytes[at + 2]) * 256 + u64::from(bytes[at + 3])
                }
                3 => {
                    if bytes.len() - at < 5 {
                        #[cfg(verus_keep_ghost)]
                        proof! { assert(walk_from(bytes@, at as int) == (0, false)); }
                        return (count, false);
                    }
                    5 + u64::from(bytes[at + 2]) * 65536
                        + u64::from(bytes[at + 3]) * 256 + u64::from(bytes[at + 4])
                }
                4 => {
                    if bytes.len() - at < 6 {
                        #[cfg(verus_keep_ghost)]
                        proof! { assert(walk_from(bytes@, at as int) == (0, false)); }
                        return (count, false);
                    }
                    6 + u64::from(bytes[at + 2]) * 16777216
                        + u64::from(bytes[at + 3]) * 65536
                        + u64::from(bytes[at + 4]) * 256 + u64::from(bytes[at + 5])
                }
                _ => {
                    #[cfg(verus_keep_ghost)]
                    proof! { assert(walk_from(bytes@, at as int) == (0, false)); }
                    return (count, false);
                }
            }
        };
        if total > (bytes.len() - at) as u64 {
            #[cfg(verus_keep_ghost)]
            proof! { assert(walk_from(bytes@, at as int) == (0, false)); }
            return (count, false);
        }
        #[cfg(verus_keep_ghost)]
        proof! { assert(walk_from(bytes@, at as int).0 == walk_from(bytes@, at as int + total as int).0 + 1
            && walk_from(bytes@, at as int).1 == walk_from(bytes@, at as int + total as int).1); }
        at += total as usize;
        count += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::{header, walk_children};

    #[test]
    fn short_form() {
        // SEQUENCE of length 3: an INTEGER inside, as in a certificate.
        assert_eq!(header(&[0x30, 0x03, 0x02, 0x01, 0x05]), Some((0x30, 2, 5)));
        assert_eq!(header(&[0x30, 0x03, 0x02, 0x01]), None);
        assert_eq!(header(&[0x02, 0x00]), Some((0x02, 2, 2)));
        assert_eq!(header(&[0x02]), None);
        assert_eq!(header(&[]), None);
    }

    #[test]
    fn long_form() {
        let mut bytes = vec![0x30, 0x81, 0x80];
        bytes.resize(3 + 0x80, 0);
        assert_eq!(header(&bytes), Some((0x30, 3, 3 + 0x80)));
        bytes.pop();
        assert_eq!(header(&bytes), None);

        let mut bytes = vec![0x30, 0x82, 0x01, 0x00];
        bytes.resize(4 + 0x100, 0);
        assert_eq!(header(&bytes), Some((0x30, 4, 4 + 0x100)));

        let mut bytes = vec![0x30, 0x83, 0x01, 0x00, 0x00];
        bytes.resize(5 + 0x10000, 0);
        assert_eq!(header(&bytes), Some((0x30, 5, 5 + 0x10000)));

        let mut bytes = vec![0x30, 0x84, 0x00, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5];
        assert_eq!(header(&bytes), Some((0x30, 6, 11)));
        bytes.pop();
        assert_eq!(header(&bytes), None);
    }

    #[test]
    fn rejected_forms() {
        // Indefinite length (0x80) and five length bytes.
        assert_eq!(header(&[0x30, 0x80, 0x02, 0x01, 0x05, 0, 0]), None);
        assert_eq!(header(&[0x30, 0x85, 0, 0, 0, 0, 1]), None);
        // Multi-byte tag form.
        assert_eq!(header(&[0x1f, 0x01, 0x00]), None);
        assert_eq!(header(&[0xbf, 0x01, 0x00]), None);
        // Length bytes themselves truncated.
        assert_eq!(header(&[0x30, 0x82, 0x01]), None);
        assert_eq!(header(&[0x30, 0x84, 0, 0, 0]), None);
    }

    #[test]
    fn maximal_declared_length_is_none_not_a_wrapped_total() {
        assert_eq!(header(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
    }

    #[test]
    fn walk_counts_elements_and_exactness() {
        // Two INTEGERs.
        let body = [0x02, 0x01, 0x05, 0x02, 0x02, 0x01, 0x00];
        assert_eq!(walk_children(&body), (2, true));
        // Trailing byte is not an element.
        let mut body = body.to_vec();
        body.push(0x02);
        assert_eq!(walk_children(&body), (2, false));
        // A truncated second element stops the count before it.
        assert_eq!(walk_children(&body[..5]), (1, false));
        assert_eq!(walk_children(&[]), (0, true));
        assert_eq!(walk_children(&[0x02]), (0, false));
        // Long-form lengths.
        let mut body = vec![0x30, 0x81, 0x03, 1, 2, 3];
        assert_eq!(walk_children(&body), (1, true));
        body.push(0x1f);
        assert_eq!(walk_children(&body), (1, false));
    }
}
