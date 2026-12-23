#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
//! The `info` encoding of HKDF-Expand-Label (RFC 9846 §7.1) with an empty
//! context, as used for QUIC Initial keys (RFC 9001 §5.1).
//!
//! From the crate root, run `verus --crate-type lib src/capture/expandlabel.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. The proof covers the
//! encoding only: the output length as a uint16, the length of
//! `"tls13 " || label` as a uint8, the prefix, the label, and a zero
//! context byte. HKDF itself (extract and expand over SHA-256) stays in
//! the `hkdf` and `sha2` crates. A label longer than 255 - 6 bytes makes
//! the §7.1 length field overflow a uint8 and yields `None`, as the
//! caller did before.
//!
//! The label is appended byte by byte so the loop invariant can state the
//! prefix property. Cargo and Verus build this one function, and the RFC
//! 9001 Appendix A tests exercise it end to end through the QUIC key
//! derivation.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Build the HKDF-Expand-Label `info` for `label` and an output of
/// `out_len` bytes: `uint16(length) || uint8(len("tls13 " || label))
/// || "tls13 " || label || uint8(0)` (empty context).
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        match ret {
            None => label.len() > 249,
            Some(info) => info.len() == label.len() + 10
                && info@[0] as int == out_len as int / 256
                && info@[1] as int == out_len as int % 256
                && info@[2] as int == label.len() as int + 6
                && info@[3] == b't'
                && info@[4] == b'l'
                && info@[5] == b's'
                && info@[6] == b'1'
                && info@[7] == b'3'
                && info@[8] == b' '
                && (forall|i: int| 0 <= i && i < label.len() ==> info@[9 + i] == label@[i])
                && info@[9 + label.len() as int] == 0,
        },
))]
pub fn info(label: &[u8], out_len: u16) -> Option<Vec<u8>> {
    if label.len() > 249 {
        return None;
    }
    let mut info = Vec::with_capacity(10 + label.len());
    info.push((out_len / 256) as u8);
    info.push((out_len % 256) as u8);
    info.push((label.len() + 6) as u8);
    info.push(b't');
    info.push(b'l');
    info.push(b's');
    info.push(b'1');
    info.push(b'3');
    info.push(b' ');
    let mut i = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= label.len()
            && info.len() == 9 + i
            && info@[0] as int == out_len as int / 256
            && info@[1] as int == out_len as int % 256
            && info@[2] as int == label.len() as int + 6
            && info@[3] == b't'
            && info@[4] == b'l'
            && info@[5] == b's'
            && info@[6] == b'1'
            && info@[7] == b'3'
            && info@[8] == b' '
            && (forall|j: int| 0 <= j && j < i ==> info@[9 + j] == label@[j]),
        decreases label.len() - i,
    ))]
    while i < label.len() {
        info.push(label[i]);
        i += 1;
    }
    info.push(0);
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::info;

    #[test]
    fn encoding_layout() {
        let encoded = info(b"quic key", 16).unwrap();
        assert_eq!(encoded.len(), 18);
        assert_eq!(&encoded[0..2], [0, 16]);
        assert_eq!(encoded[2], 6 + 8);
        assert_eq!(&encoded[3..9], b"tls13 ");
        assert_eq!(&encoded[9..17], b"quic key");
        assert_eq!(encoded[17], 0);

        let encoded = info(b"client in", 32).unwrap();
        assert_eq!(&encoded[0..2], [0, 32]);
        assert_eq!(encoded[2], 15);
    }

    #[test]
    fn long_labels_are_none() {
        assert!(info(&vec![0u8; 249], 16).is_some());
        assert_eq!(info(&vec![0u8; 250], 16), None);
        assert_eq!(info(&[0u8; 1000], 16), None);
    }
}
