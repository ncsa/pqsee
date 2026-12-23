//! Framing of one TLS record (RFC 9846 §5.1).
//!
//! From the crate root, run `verus --crate-type lib src/capture/record.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover the five-byte
//! header (`TLSPlaintext`: content type, legacy record version, length)
//! and the record boundary only. Callers handle buffering, record-layer
//! version selection, decryption, and body parsing. This covers the modern
//! record format; the SSLv2 header that `tls.rs` also accepts is decoded
//! by the caller, as before.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn body_size(bytes: Seq<u8>) -> int
        recommends bytes.len() >= 5
    {
        bytes[3] as int * 256 + bytes[4] as int
    }
}

/// Decode the body length of the record at the front of `bytes`, without
/// requiring the body to be present.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => bytes.len() < 5,
            Some(size) => bytes.len() >= 5 && size <= 0xffff
                && size == body_size(bytes@),
        },
))]
pub fn body_length(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 5 {
        return None;
    }
    Some(bytes[3] as usize * 256 + bytes[4] as usize)
}

/// Return the content type, legacy version, and exclusive end of the first
/// complete record. A partial header or body needs more data. Leave any
/// trailing bytes for the next call.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => bytes.len() < 5 || 5 + body_size(bytes@) > bytes.len(),
            Some((content_type, version, end)) => bytes.len() >= 5
                && content_type == bytes@[0]
                && version as int == bytes@[1] as int * 256 + bytes@[2] as int
                && end == 5 + body_size(bytes@)
                && end <= bytes.len(),
        },
))]
pub fn first_record(bytes: &[u8]) -> Option<(u8, u16, usize)> {
    let size = body_length(bytes)?;
    let end = 5 + size;
    if end > bytes.len() {
        return None;
    }
    Some((bytes[0], bytes[1] as u16 * 256 + bytes[2] as u16, end))
}

#[cfg(test)]
mod tests {
    use super::{body_length, first_record};

    #[test]
    fn header_does_not_require_the_body() {
        assert_eq!(body_length(&[23, 3, 3, 1]), None);
        assert_eq!(body_length(&[23, 3, 3, 1, 0]), Some(256));
        assert_eq!(body_length(&[23, 3, 3, 255, 255]), Some(0xffff));
        assert_eq!(body_length(&[20, 3, 3, 0, 1, 1]), Some(1));
    }

    #[test]
    fn fragmented_and_coalesced_records() {
        // application_data (with a one-byte body), then alert with no body.
        let bytes = [23, 3, 3, 0, 1, 0xaa, 21, 3, 3, 0, 0];
        for split in 0..6 {
            assert_eq!(first_record(&bytes[..split]), None);
        }
        for split in 6..=bytes.len() {
            assert_eq!(first_record(&bytes[..split]), Some((23, 0x0303, 6)));
        }
        assert_eq!(first_record(&bytes[6..]), Some((21, 0x0303, 5)));
    }

    #[test]
    fn version_and_zero_length() {
        assert_eq!(first_record(&[22, 3, 1, 0, 0]), Some((22, 0x0301, 5)));
        assert_eq!(first_record(&[22, 3, 1, 0, 1]), None);
    }
}
