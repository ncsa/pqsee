//! Field layout of TLS handshake bodies (RFC 9846 §4.2.2, §4.2.3, §4.3,
//! §4.5.1), up to the extensions block of a Hello and per extension and
//! certificate entry.
//!
//! From the crate root, run `verus --crate-type lib src/capture/tlsbody.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover the
//! length-prefixed fields of ClientHello and ServerHello, one extension step, and
//! one certificate-list entry: every returned range is inside the input,
//! every length is the big-endian value the specification assigns, and a
//! truncated body yields `None` rather than a partial layout. Callers keep
//! ownership of event ordering, the per-extension dispatch, certificate
//! storage, and the Zeek 8 rule that extensions run to the end of the
//! message. Two production quirks are preserved: an odd cipher-suite
//! length contributes only its even floor to the suite list, leaving the
//! odd byte to be read as the compression-methods length, and a DTLS
//! ClientHello (legacy_version FEFF or FEFD) carries a cookie between the
//! session id and the cipher suites.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn word(bytes: Seq<u8>, at: int) -> int
        recommends at >= 0 && at + 1 < bytes.len()
    {
        bytes[at] as int * 256 + bytes[at + 1] as int
    }

    pub open spec fn is_dtls(bytes: Seq<u8>) -> bool
        recommends bytes.len() >= 2
    {
        word(bytes, 0) == 0xfefd || word(bytes, 0) == 0xfeff
    }

    /// Every length-prefixed field of the ClientHello prefix is present.
    pub open spec fn client_prefix_complete(bytes: Seq<u8>) -> bool {
        if bytes.len() < 35 {
            false
        } else if 35 + bytes[34] as int > bytes.len() {
            false
        } else if is_dtls(bytes)
            && (36 + bytes[34] as int > bytes.len()
                || 36 + bytes[34] as int + bytes[35 + bytes[34] as int] as int > bytes.len())
        {
            false
        } else if bytes.len()
            < (if is_dtls(bytes) {
                36 + bytes[34] as int + bytes[35 + bytes[34] as int] as int
            } else {
                35 + bytes[34] as int
            }) + 2
        {
            false
        } else {
            let cs: int = (if is_dtls(bytes) {
                36 + bytes[34] as int + bytes[35 + bytes[34] as int] as int
            } else {
                35 + bytes[34] as int
            }) + 2;
            let ce: int = cs + (word(bytes, cs - 2) / 2) * 2;
            ce < bytes.len() && ce + 1 + bytes[ce] as int <= bytes.len()
        }
    }

    /// Every length-prefixed field of the ServerHello prefix is present.
    pub open spec fn server_prefix_complete(bytes: Seq<u8>) -> bool {
        if bytes.len() < 36 {
            false
        } else if bytes[0] == 0x7f || word(bytes, 0) == 0x0304 {
            true
        } else {
            35 + bytes[34] as int + 3 <= bytes.len()
        }
    }
}

/// Decode one extension header (RFC 9846 §4.3): a 16-bit type and a 16-bit
/// length, then that many data bytes. Returns the type, the offset where
/// the data starts (always 4), and the offset just past the extension.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => bytes.len() < 4 || 4 + word(bytes@, 2) > bytes.len(),
            Some((code, data_start, after)) => bytes.len() >= 4
                && code as int == word(bytes@, 0)
                && data_start == 4
                && after as int == 4 + word(bytes@, 2)
                && after <= bytes.len(),
        },
))]
pub fn next_extension(bytes: &[u8]) -> Option<(u16, usize, usize)> {
    if bytes.len() < 4 {
        return None;
    }
    let length = bytes[2] as usize * 256 + bytes[3] as usize;
    if length + 4 > bytes.len() {
        return None;
    }
    Some((bytes[0] as u16 * 256 + bytes[1] as u16, 4, 4 + length))
}

/// Decode one certificate-list entry (RFC 9846 §4.5.1): a 24-bit length
/// (§3.4 uint24) then that many certificate bytes. Returns the certificate
/// length and the offset just past the entry.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => bytes.len() < 3
                || 3 + bytes@[0] as int * 65536 + bytes@[1] as int * 256 + bytes@[2] as int > bytes.len(),
            Some((length, after)) => bytes.len() >= 3
                && length as int == bytes@[0] as int * 65536 + bytes@[1] as int * 256 + bytes@[2] as int
                && after as int == length as int + 3
                && after <= bytes.len(),
        },
))]
pub fn next_certificate(bytes: &[u8]) -> Option<(usize, usize)> {
    if bytes.len() < 3 {
        return None;
    }
    let length = bytes[0] as usize * 65536 + bytes[1] as usize * 256 + bytes[2] as usize;
    if length + 3 > bytes.len() {
        return None;
    }
    Some((length, length + 3))
}

/// Walk a ClientHello body (RFC 9846 §4.2.2) up to the extensions block.
/// Returns the legacy version and the (start, end) ranges of the session
/// id, the cipher suites actually read (an odd declared length loses its
/// last byte to the next field, as in `tls.rs`), and the compression
/// methods, plus the offset where the extensions block begins.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => !client_prefix_complete(bytes@),
            Some((version, ss, se, cs, ce, ms, me, rest)) => client_prefix_complete(bytes@)
                && version as int == word(bytes@, 0)
                && ss == 35
                && se as int == 35 + bytes@[34] as int
                && cs as int == (if is_dtls(bytes@) {
                    36 + bytes@[34] as int + bytes@[35 + bytes@[34] as int] as int
                } else {
                    35 + bytes@[34] as int
                }) + 2
                && ce as int == cs as int + (word(bytes@, cs as int - 2) / 2) * 2
                && ms as int == ce as int + 1
                && me as int == ms as int + bytes@[ce as int] as int
                && rest == me
                && rest <= bytes.len(),
        },
))]
pub fn client_hello_prefix(
    bytes: &[u8],
) -> Option<(u16, usize, usize, usize, usize, usize, usize, usize)> {
    if bytes.len() < 35 {
        return None;
    }
    let version = bytes[0] as u16 * 256 + bytes[1] as u16;
    let session_len = bytes[34] as usize;
    if session_len > bytes.len() - 35 {
        return None;
    }
    let mut at = 35 + session_len;
    if version == 0xfefd || version == 0xfeff {
        if at >= bytes.len() {
            return None;
        }
        let cookie_len = bytes[at] as usize;
        if cookie_len > bytes.len() - at - 1 {
            return None;
        }
        at += 1 + cookie_len;
    }
    if bytes.len() - at < 2 {
        return None;
    }
    let cipher_len = bytes[at] as usize * 256 + bytes[at + 1] as usize;
    at += 2;
    let suites = cipher_len / 2 * 2;
    if suites > bytes.len() - at {
        return None;
    }
    let ciphers_start = at;
    at += suites;
    if at >= bytes.len() {
        return None;
    }
    let methods_len = bytes[at] as usize;
    if methods_len > bytes.len() - at - 1 {
        return None;
    }
    Some((
        version,
        35,
        35 + session_len,
        ciphers_start,
        ciphers_start + suites,
        at + 1,
        at + 1 + methods_len,
        at + 1 + methods_len,
    ))
}

/// Walk a ServerHello body (RFC 9846 §4.2.3) up to the extensions block.
/// RFC 9846 keeps `legacy_session_id_echo` and `legacy_compression_method`
/// in every ServerHello, and a final TLS 1.3 server sends `legacy_version`
/// 0x0303, so it takes the general path. Only a draft version (0x7fXX, drafts
/// up to 21) or a `legacy_version` of 0x0304, which Zeek's analyzer treats
/// the same way, omits both fields. Returns the legacy version, the session id range,
/// the selected cipher suite, and the offset where extensions begin.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => !server_prefix_complete(bytes@),
            Some((version, ss, se, cipher, rest)) => server_prefix_complete(bytes@)
                && version as int == word(bytes@, 0)
                && (if bytes@[0] == 0x7f || word(bytes@, 0) == 0x0304 {
                    ss == 34 && se == 34 && cipher as int == word(bytes@, 34) && rest == 36
                } else {
                    ss == 35
                        && se as int == 35 + bytes@[34] as int
                        && cipher as int == word(bytes@, se as int)
                        && rest as int == se as int + 3
                })
                && rest <= bytes.len(),
        },
))]
pub fn server_hello_prefix(bytes: &[u8]) -> Option<(u16, usize, usize, u16, usize)> {
    if bytes.len() < 34 {
        return None;
    }
    let version = bytes[0] as u16 * 256 + bytes[1] as u16;
    if bytes[0] == 0x7f || version == 0x0304 {
        if bytes.len() < 36 {
            return None;
        }
        let cipher = bytes[34] as u16 * 256 + bytes[35] as u16;
        return Some((version, 34, 34, cipher, 36));
    }
    if bytes.len() < 35 {
        return None;
    }
    let session_len = bytes[34] as usize;
    // session id, cipher suite (2), compression method (1)
    if session_len + 3 > bytes.len() - 35 {
        return None;
    }
    let se = 35 + session_len;
    let cipher = bytes[se] as u16 * 256 + bytes[se + 1] as u16;
    Some((version, 35, se, cipher, se + 3))
}

#[cfg(test)]
mod tests {
    use super::{client_hello_prefix, next_certificate, next_extension, server_hello_prefix};

    fn hello(version: u16, session: &[u8], ciphers: &[u8], methods: &[u8]) -> Vec<u8> {
        let mut b = version.to_be_bytes().to_vec();
        b.extend_from_slice(&[0xabu8; 32]);
        b.push(session.len() as u8);
        b.extend_from_slice(session);
        b.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
        b.extend_from_slice(ciphers);
        b.push(methods.len() as u8);
        b.extend_from_slice(methods);
        b
    }

    #[test]
    fn client_hello_layout() {
        let b = hello(0x0303, &[1, 2, 3, 4], &[0x13, 0x01, 0x13, 0x02], &[0]);
        let (version, ss, se, cs, ce, ms, me, rest) = client_hello_prefix(&b).unwrap();
        assert_eq!(version, 0x0303);
        assert_eq!(&b[ss..se], [1, 2, 3, 4]);
        assert_eq!(&b[cs..ce], [0x13, 0x01, 0x13, 0x02]);
        assert_eq!(&b[ms..me], [0]);
        assert_eq!(rest, b.len());
        for split in 0..b.len() {
            assert_eq!(client_hello_prefix(&b[..split]), None, "split {split}");
        }
    }

    #[test]
    fn client_hello_odd_cipher_length_loses_a_byte() {
        // Declared 5, read 4: the fifth byte becomes the methods length.
        let mut b = hello(0x0303, &[], &[0x13, 0x01, 0x13, 0x02, 0x01], &[0]);
        b.truncate(b.len() - 1);
        let (_, _, _, cs, ce, ms, me, rest) = client_hello_prefix(&b).unwrap();
        assert_eq!(&b[cs..ce], [0x13, 0x01, 0x13, 0x02]);
        // The fifth declared cipher byte is read as the methods length (1),
        // so exactly one methods byte follows it.
        assert_eq!(b[ce], 1);
        assert_eq!((ms, me, rest), (b.len() - 1, b.len(), b.len()));
    }

    #[test]
    fn client_hello_dtls_cookie() {
        let mut b = 0xfefd_u16.to_be_bytes().to_vec();
        b.extend_from_slice(&[0xabu8; 32]);
        b.push(2);
        b.extend_from_slice(&[7, 8]);
        b.push(3);
        b.extend_from_slice(&[9, 9, 9]);
        b.extend_from_slice(&[0, 2, 0x13, 0x01]);
        b.push(1);
        b.push(0);
        let (version, ss, se, cs, _, _, _, rest) = client_hello_prefix(&b).unwrap();
        assert_eq!(version, 0xfefd);
        assert_eq!(&b[ss..se], [7, 8]);
        assert_eq!(&b[cs..cs + 2], [0x13, 0x01]);
        assert_eq!(rest, b.len());
    }

    #[test]
    fn server_hello_tls12_and_tls13() {
        let mut b = 0x0303_u16.to_be_bytes().to_vec();
        b.extend_from_slice(&[0xabu8; 32]);
        b.push(4);
        b.extend_from_slice(&[1, 2, 3, 4]);
        b.extend_from_slice(&[0x13, 0x01, 0]);
        let (version, ss, se, cipher, rest) = server_hello_prefix(&b).unwrap();
        assert_eq!((version, cipher, rest), (0x0303, 0x1301, b.len()));
        assert_eq!(&b[ss..se], [1, 2, 3, 4]);

        let mut b = 0x0304_u16.to_be_bytes().to_vec();
        b.extend_from_slice(&[0xabu8; 32]);
        b.extend_from_slice(&[0x13, 0x02]);
        let (_, ss, se, cipher, rest) = server_hello_prefix(&b).unwrap();
        assert_eq!((ss, se, cipher, rest), (34, 34, 0x1302, 36));
        for split in 0..36 {
            assert_eq!(server_hello_prefix(&b[..split]), None, "split {split}");
        }
        // Draft versions sniffed by the 0x7f high byte behave like 1.3.
        b[0] = 0x7f;
        assert!(server_hello_prefix(&b).is_some());
    }

    #[test]
    fn extension_and_certificate_steps() {
        assert_eq!(next_extension(&[0, 43, 0, 2, 3, 4]), Some((43, 4, 6)));
        assert_eq!(next_extension(&[0, 43, 0, 2, 3]), None);
        assert_eq!(next_extension(&[0, 43, 0]), None);
        assert_eq!(next_certificate(&[0, 0, 3, 9, 9, 9]), Some((3, 6)));
        assert_eq!(next_certificate(&[0, 1, 0, 9]), None);
        assert_eq!(next_certificate(&[0, 0]), None);
        assert_eq!(next_certificate(&[0, 0, 0]), Some((0, 3)));
    }
}
