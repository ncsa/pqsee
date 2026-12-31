#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
//! Layout of an SSH KEXINIT message body (RFC 4253 §7.1) and of the
//! comma-separated name-lists inside it (§4.2).
//!
//! From the crate root, run `verus --crate-type lib src/capture/kexinit.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover the cookie, the
//! ten length-prefixed strings (uint32 length, then bytes), the trailing
//! boolean and reserved uint32, and one comma-splitting step: every
//! returned range is inside the input, every length is the big-endian
//! value the specification assigns, and a truncated body yields `None`.
//! Callers keep the algorithm negotiation itself: which offered name the
//! peer selected and the Zeek 9 cap of 100 names are policy applied to these ranges by `ssh.rs`.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn word32(bytes: Seq<u8>, at: int) -> int
        recommends at >= 0 && at + 3 < bytes.len()
    {
        bytes[at] as int * 16777216 + bytes[at + 1] as int * 65536
            + bytes[at + 2] as int * 256 + bytes[at + 3] as int
    }

    /// The eight name-list ranges chain: each starts four bytes (its
    /// length prefix) past the previous list's data, the first after the
    /// 16-byte cookie, and each length is the uint32 at its prefix.
    pub open spec fn ranges_chain(bytes: Seq<u8>, ranges: [(int, int); 8]) -> bool {
        ranges[0].0 == 20
            && ranges[0].1 == ranges[0].0 + word32(bytes, 16)
            && ranges[1].0 == ranges[0].1 + 4
            && ranges[1].1 == ranges[1].0 + word32(bytes, ranges[0].1)
            && ranges[2].0 == ranges[1].1 + 4
            && ranges[2].1 == ranges[2].0 + word32(bytes, ranges[1].1)
            && ranges[3].0 == ranges[2].1 + 4
            && ranges[3].1 == ranges[3].0 + word32(bytes, ranges[2].1)
            && ranges[4].0 == ranges[3].1 + 4
            && ranges[4].1 == ranges[4].0 + word32(bytes, ranges[3].1)
            && ranges[5].0 == ranges[4].1 + 4
            && ranges[5].1 == ranges[5].0 + word32(bytes, ranges[4].1)
            && ranges[6].0 == ranges[5].1 + 4
            && ranges[6].1 == ranges[6].0 + word32(bytes, ranges[5].1)
            && ranges[7].0 == ranges[6].1 + 4
            && ranges[7].1 == ranges[7].0 + word32(bytes, ranges[6].1)
    }

    /// The full KEXINIT body is present: cookie, ten strings, one boolean
    /// byte, and the reserved uint32, in that order.
    pub open spec fn kexinit_complete(bytes: Seq<u8>, ranges: [(int, int); 8]) -> bool {
        if !ranges_chain(bytes, ranges) {
            false
        } else {
            let lang1_end: int = ranges[7].1 + 4 + word32(bytes, ranges[7].1);
            lang1_end + 4 <= bytes.len()
                && lang1_end + 4 + word32(bytes, lang1_end) + 5 <= bytes.len()
        }
    }
}

/// Read the `string` (RFC 4253 §4.2) whose length prefix starts at `at`:
/// the (data start, data end) range of its bytes.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => at as int + 4 > bytes.len()
                || word32(bytes@, at as int) > bytes.len() as int - at as int - 4,
            Some((start, end)) => at as int + 4 <= bytes.len()
                && start as int == at as int + 4
                && end as int == start as int + word32(bytes@, at as int)
                && end <= bytes.len(),
        },
))]
pub fn string_at(bytes: &[u8], at: usize) -> Option<(usize, usize)> {
    if bytes.len().saturating_sub(at) < 4 {
        return None;
    }
    let length = bytes[at] as usize * 16777216
        + bytes[at + 1] as usize * 65536
        + bytes[at + 2] as usize * 256
        + bytes[at + 3] as usize;
    if length > bytes.len() - at - 4 {
        return None;
    }
    Some((at + 4, at + 4 + length))
}

/// Walk a KEXINIT payload (RFC 4253 §7.1). Returns the data ranges of the
/// first eight name-lists — key exchange, host key, encryption (client to
/// server, server to client), MAC, compression — after checking that the
/// remaining two lists, the boolean, and the reserved uint32 are present,
/// exactly as the caller required before this extraction.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => forall|r: [(int, int); 8]| !kexinit_complete(bytes@, r),
            Some((r0, r1, r2, r3, r4, r5, r6, r7)) => {
                let ranges: [(int, int); 8] = [
                    (r0.0 as int, r0.1 as int), (r1.0 as int, r1.1 as int),
                    (r2.0 as int, r2.1 as int), (r3.0 as int, r3.1 as int),
                    (r4.0 as int, r4.1 as int), (r5.0 as int, r5.1 as int),
                    (r6.0 as int, r6.1 as int), (r7.0 as int, r7.1 as int),
                ];
                kexinit_complete(bytes@, ranges)
            },
        },
))]
pub fn kexinit_ranges(
    bytes: &[u8],
) -> Option<(
    (usize, usize),
    (usize, usize),
    (usize, usize),
    (usize, usize),
    (usize, usize),
    (usize, usize),
    (usize, usize),
    (usize, usize),
)> {
    if bytes.len() < 20 {
        return None;
    }
    let r0 = string_at(bytes, 16)?;
    let r1 = string_at(bytes, r0.1)?;
    let r2 = string_at(bytes, r1.1)?;
    let r3 = string_at(bytes, r2.1)?;
    let r4 = string_at(bytes, r3.1)?;
    let r5 = string_at(bytes, r4.1)?;
    let r6 = string_at(bytes, r5.1)?;
    let r7 = string_at(bytes, r6.1)?;
    let lang1 = string_at(bytes, r7.1)?;
    let lang2 = string_at(bytes, lang1.1)?;
    // first_kex_packet_follows (1 byte) and reserved (uint32)
    if bytes.len() - lang2.1 < 5 {
        return None;
    }
    Some((r0, r1, r2, r3, r4, r5, r6, r7))
}

/// One step of a name-list split (§4.2): the first comma in `bytes`
/// ends a name. Returns the name's end offset and, when a comma was
/// found, the offset just past it where the next name starts.
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret.0 <= bytes.len(),
        forall|i: int| 0 <= i && i < ret.0 ==> bytes@[i] != b',',
        match ret.1 {
            None => ret.0 >= bytes.len(),
            Some(n) => ret.0 < bytes.len()
                && bytes@[ret.0 as int] == b','
                && n == ret.0 + 1usize,
        },
))]
pub fn next_name(bytes: &[u8]) -> (usize, Option<usize>) {
    let mut at = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant at <= bytes.len() && (forall|i: int| 0 <= i && i < at ==> bytes@[i] != b','),
        decreases bytes.len() - at,
    ))]
    while at < bytes.len() {
        if bytes[at] == b',' {
            return (at, Some(at + 1));
        }
        at += 1;
    }
    (bytes.len(), None)
}

#[cfg(test)]
mod tests {
    use super::{kexinit_ranges, next_name, string_at};

    fn string(bytes: &mut Vec<u8>, data: &[u8]) {
        bytes.extend_from_slice(&(data.len() as u32).to_be_bytes());
        bytes.extend_from_slice(data);
    }

    fn kexinit(lists: &[&[u8]]) -> Vec<u8> {
        let mut b = vec![7u8; 16];
        for list in lists {
            string(&mut b, list);
        }
        b.push(0);
        b.extend_from_slice(&[0, 0, 0, 0]);
        b
    }

    #[test]
    fn string_ranges() {
        assert_eq!(string_at(&[0, 0, 0, 3, 9, 9, 9], 0), Some((4, 7)));
        assert_eq!(string_at(&[0, 0, 0, 3, 9, 9], 0), None);
        assert_eq!(string_at(&[0, 0, 0], 0), None);
        assert_eq!(string_at(&[0, 0, 0, 3, 9, 9, 9], 4), None);
        assert_eq!(string_at(&[0xff, 0xff, 0xff, 0xff], 0), None);
    }

    #[test]
    fn kexinit_layout() {
        let lists: [&[u8]; 10] = [
            b"curve25519-sha256,mlkem768x25519-sha256",
            b"ssh-ed25519",
            b"aes128-gcm@openssh.com",
            b"aes256-gcm@openssh.com",
            b"hmac-sha2-256",
            b"hmac-sha2-512",
            b"none",
            b"none",
            b"",
            b"",
        ];
        let b = kexinit(&lists);
        let ranges = kexinit_ranges(&b).unwrap();
        let want: Vec<&[u8]> = lists[..8].to_vec();
        let got: Vec<&[u8]> = [
            ranges.0, ranges.1, ranges.2, ranges.3, ranges.4, ranges.5, ranges.6, ranges.7,
        ]
        .iter()
        .map(|(s, e)| &b[*s..*e])
        .collect();
        assert_eq!(got, want);
        // Truncation at any point inside the ten lists or the trailer fails.
        assert_eq!(kexinit_ranges(&b[..b.len() - 1]), None);
        assert_eq!(kexinit_ranges(&b[..16]), None);
        assert_eq!(kexinit_ranges(&[]), None);
    }

    #[test]
    fn name_splitting_steps() {
        assert_eq!(next_name(b""), (0, None));
        assert_eq!(next_name(b"abc"), (3, None));
        assert_eq!(next_name(b"a,b,c"), (1, Some(2)));
        assert_eq!(next_name(b",a"), (0, Some(1)));
        assert_eq!(next_name(b"a,"), (1, Some(2)));
    }
}
