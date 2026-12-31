//! DER parsing of X.509 certificates into Zeek's x509.log fields.
//!
//! Zeek's X509.cc asks OpenSSL for each field. This reproduces what Zeek 9
//! with OpenSSL 3.5+ logs:
//! * key_alg and sig_alg: OpenSSL long names, or the dotted OID when OpenSSL
//!   does not know the key algorithm; an unknown signature OID logs "".
//! * subject and issuer: `X509_NAME_print_ex(..., XN_FLAG_RFC2253)`.
//! * key_type: "rsa", "dsa" or "ecdsa", else the OpenSSL key type name such
//!   as "ML-DSA-44"; key_length: modulus, prime or group order bits, else
//!   `EVP_PKEY_get_bits` (8 bits per public key byte for ML-DSA and SLH-DSA).
//! * validity: Zeek's own ASN.1 time parser, quirks included.
//!
//! Zeek 8 names only "rsa", "dsa" and "ecdsa" keys and measures only those;
//! every other key, ML-DSA included, logs no key_type and no key_length.
//! Zeek 9 also caps each SAN list at 500 entries and all of them at 1500,
//! but logs no key_type or key_length for ML-KEM keys. PQSee's Native
//! mode names ML-KEM keys too and accepts certificates whose serial
//! INTEGER is not minimally encoded, or whose names hold a value that
//! OpenSSL cannot decode (a GeneralString, invalid UTF-8): OpenSSL, and so
//! Zeek, rejects both.
//!
//! `tests/standards_vectors.rs` checks it against the vectors for RFC 9881, RFC 9909 and RFC 9935 in
//! note 000014 of crypto-notes (<https://github.com/anthropics/crypto-notes>).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sha2::{Digest, Sha256};

use super::json::JsonLine;
use super::oid_names::{CURVES, OID_NAMES};
use super::ZeekVersion;

struct Tlv<'a> {
    tag: u8,
    /// The full encoding, header included.
    raw: &'a [u8],
    body: &'a [u8],
}

/// Reads one DER element from the front of `input`, returning it and the rest.
/// The header is decoded by the verified `der` module.
fn tlv(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let (tag, body_start, total) = super::der::header(input)?;
    let total = usize::try_from(total).ok()?;
    let raw = input.get(..total)?;
    Some((Tlv { tag, raw, body: &raw[body_start..] }, &input[total..]))
}

/// The elements of a constructed value: the complete prefix elements,
/// counted by the verified `der` walker and decoded one by one.
fn children(body: &[u8]) -> impl Iterator<Item = Tlv<'_>> {
    let (count, _) = super::der::walk_children(body);
    let mut items = Vec::new();
    let mut rest = body;
    for _ in 0..count {
        let Some((item, next)) = tlv(rest) else { break };
        items.push(item);
        rest = next;
    }
    items.into_iter()
}

/// Dotted text of an OBJECT IDENTIFIER body.
pub(crate) fn oid_text(body: &[u8]) -> Option<String> {
    let mut arcs: Vec<u128> = Vec::new();
    let mut value: u128 = 0;
    for &byte in body {
        value = value.checked_mul(128)? | u128::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            arcs.push(value);
            value = 0;
        }
    }
    if arcs.is_empty() || body.last()? & 0x80 != 0 {
        return None;
    }
    let first = arcs[0];
    let (a, b) = if first < 40 { (0, first) } else if first < 80 { (1, first - 40) } else { (2, first - 80) };
    let mut text = format!("{a}.{b}");
    for arc in &arcs[1..] {
        text.push('.');
        text.push_str(&arc.to_string());
    }
    Some(text)
}

/// True when OpenSSL's object table names the OID, so Zeek prints a name.
pub fn openssl_knows(oid: &str) -> bool {
    names(oid).is_some()
}

fn names(oid: &str) -> Option<(&'static str, &'static str)> {
    OID_NAMES.binary_search_by(|(o, _, _)| (*o).cmp(oid)).ok().map(|i| (OID_NAMES[i].1, OID_NAMES[i].2))
}

fn curve(oid: &str) -> Option<(&'static str, u64)> {
    CURVES.binary_search_by(|(o, _, _)| (*o).cmp(oid)).ok().map(|i| (CURVES[i].1, u64::from(CURVES[i].2)))
}

/// `i2t_ASN1_OBJECT(buf, 255, obj)`: the long name, or the dotted OID, cut to 254 bytes.
pub(crate) fn object_text(oid: &str) -> String {
    let mut text = names(oid).map_or_else(|| oid.to_string(), |(_, long)| long.to_string());
    text.truncate(254);
    text
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Magnitude of an unsigned INTEGER body, without leading zero bytes.
/// The size of a named curve's order, which decides whether NIST still allows it.
pub(crate) fn curve_bits(name: &str) -> Option<u32> {
    CURVES.iter().find(|(_, curve, _)| *curve == name).map(|(_, _, bits)| *bits)
}

fn unsigned(body: &[u8]) -> &[u8] {
    let start = body.iter().position(|b| *b != 0).unwrap_or(body.len());
    &body[start..]
}

fn bits(body: &[u8]) -> u64 {
    let digits = unsigned(body);
    match digits.first() {
        Some(first) => (digits.len() as u64 - 1) * 8 + u64::from(8 - first.leading_zeros()),
        None => 0,
    }
}

/// Whether an INTEGER body has no redundant leading byte, as DER requires.
fn minimal(body: &[u8]) -> bool {
    !matches!(body, [0x00, b, ..] if *b < 0x80) && !matches!(body, [0xff, b, ..] if *b >= 0x80)
}

/// The longest RSA exponent written out, in bytes: 16384 bits, the longest
/// modulus OpenSSL uses. The time to convert one grows with its square.
const MAX_EXPONENT: usize = 2048;

/// `BN_bn2dec` of a non-negative INTEGER body.
fn decimal(body: &[u8]) -> String {
    // Limbs of nine decimal digits, the least significant first.
    const LIMB: u64 = 1_000_000_000;
    let mut limbs = vec![0u64];
    for &byte in unsigned(body) {
        let mut carry = u64::from(byte);
        for limb in limbs.iter_mut() {
            let v = *limb * 256 + carry;
            *limb = v % LIMB;
            carry = v / LIMB;
        }
        if carry > 0 {
            limbs.push(carry);
        }
    }
    let mut text = limbs.pop().unwrap_or(0).to_string();
    for limb in limbs.iter().rev() {
        text += &format!("{limb:09}");
    }
    text
}

/// `i2a_ASN1_INTEGER`: uppercase hex pairs, "-" for negatives, a `\` line
/// break every 35 bytes, "00" for zero.
fn serial_text(body: &[u8]) -> String {
    let negative = body.first().is_some_and(|b| b & 0x80 != 0);
    let magnitude: Vec<u8> = if negative {
        let mut value: Vec<u8> = body.iter().map(|b| !b).collect();
        for byte in value.iter_mut().rev() {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                break;
            }
        }
        unsigned(&value).to_vec()
    } else {
        unsigned(body).to_vec()
    };
    let mut text = String::new();
    if negative {
        text.push('-');
    }
    if magnitude.is_empty() || magnitude == [0] {
        text.push_str("00");
        return text;
    }
    for (i, byte) in magnitude.iter().enumerate() {
        if i != 0 && i % 35 == 0 {
            text.push_str("\\\n");
        }
        text.push_str(&format!("{byte:02X}"));
    }
    text
}

/// The contents of a string value as OpenSSL decodes it. A constructed (BER)
/// string is the concatenation of its parts, which must be of the universal
/// class (`asn1_collect`). `None` when OpenSSL cannot collect it.
fn string_content<'a>(value: &Tlv<'a>) -> Option<std::borrow::Cow<'a, [u8]>> {
    fn collect(body: &[u8], depth: u8, out: &mut Vec<u8>) -> Option<()> {
        let mut rest = body;
        while !rest.is_empty() {
            let (part, next) = tlv(rest)?;
            if part.tag & 0xc0 != 0 || depth > 5 {
                return None;
            }
            if part.tag & 0x20 != 0 {
                collect(part.body, depth + 1, out)?;
            } else {
                out.extend_from_slice(part.body);
            }
            rest = next;
        }
        Some(())
    }
    // A constructed SEQUENCE stays in its encoded form.
    if value.tag & 0x20 == 0 || value.tag == 0x30 {
        return Some(std::borrow::Cow::Borrowed(value.body));
    }
    let mut out = Vec::new();
    collect(value.body, 0, &mut out)?;
    Some(std::borrow::Cow::Owned(out))
}

/// Whether OpenSSL's `d2i_X509_NAME` accepts an attribute value. The value is
/// an `ASN1_PRINTABLE`: a universal type of `B_ASN1_PRINTABLE`, and the string
/// types that `X509_NAME` canonicalizes must convert to UTF-8. Checked against
/// Zeek 9.0.2 with OpenSSL 4.1.1, which drops a certificate that fails.
fn openssl_reads_value(value: &Tlv) -> bool {
    let number = value.tag & 0x1f;
    let constructed = value.tag & 0x20 != 0;
    // Universal class, low tag number, and SEQUENCE only constructed.
    if value.tag & 0xc0 != 0 || number == 0x1f || (number == 16 && !constructed) {
        return false;
    }
    if !matches!(number, 3 | 7 | 8 | 9 | 11 | 12 | 13 | 14 | 15 | 16 | 18 | 19 | 20 | 22 | 28 | 29 | 30) {
        return false;
    }
    let Some(body) = string_content(value) else { return false };
    match number {
        3 => body.first().is_some_and(|&unused| unused <= 7),
        12 => std::str::from_utf8(&body).is_ok(),
        28 => {
            body.len().is_multiple_of(4)
                && body.as_chunks::<4>().0.iter().all(|c| char::from_u32(u32::from_be_bytes(*c)).is_some())
        }
        30 => {
            body.len().is_multiple_of(2)
                && body.as_chunks::<2>().0.iter().all(|c| !(0xd800..=0xdfff).contains(&u16::from_be_bytes(*c)))
        }
        _ => true,
    }
}

/// Whether OpenSSL accepts every attribute of a Name: an OID and one value.
fn openssl_reads_name(name: &Tlv) -> bool {
    children(name.body).all(|rdn| {
        children(rdn.body).all(|attribute| {
            let mut fields = children(attribute.body);
            match (fields.next(), fields.next(), fields.next()) {
                (Some(kind), Some(value), None) => kind.tag == 0x06 && openssl_reads_value(&value),
                _ => false,
            }
        })
    })
}

/// Characters of an ASN.1 string as OpenSSL's `do_buf` reads them, or `None`
/// for types it dumps as hex.
fn string_chars(tag: u8, body: &[u8]) -> Option<Vec<u32>> {
    match tag {
        0x0c => std::str::from_utf8(body).ok().map(|s| s.chars().map(u32::from).collect()),
        0x12..=0x1b => Some(body.iter().map(|&b| u32::from(b)).collect()),
        0x1c if body.len().is_multiple_of(4) => Some(body.as_chunks::<4>().0.iter().map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])).collect()),
        0x1e if body.len().is_multiple_of(2) => Some(body.as_chunks::<2>().0.iter().map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).collect()),
        _ => None,
    }
}

/// RFC 2253 escaping with `ESC_2253 | ESC_CTRL | ESC_MSB | UTF8_CONVERT`.
fn escape_value(chars: &[u32]) -> String {
    let mut out = String::new();
    let last = chars.len().saturating_sub(1);
    for (i, &c) in chars.iter().enumerate() {
        let mut utf8 = [0u8; 4];
        let bytes: &[u8] = match char::from_u32(c) {
            Some(ch) => ch.encode_utf8(&mut utf8).as_bytes(),
            // A UTF-16 surrogate or a number above 10FFFF, which OpenSSL cannot print either.
            None => "\u{fffd}".as_bytes(),
        };
        if bytes.len() > 1 {
            for b in bytes {
                out.push_str(&format!("\\{b:02X}"));
            }
            continue;
        }
        let b = c as u8;
        if !(0x20..=0x7f).contains(&b) || b == 0x7f {
            out.push_str(&format!("\\{b:02X}"));
        } else if b",+\"\\<>;".contains(&b) || (i == 0 && (b == b'#' || b == b' ')) || (i == last && b == b' ') {
            out.push('\\');
            out.push(char::from(b));
        } else {
            out.push(char::from(b));
        }
    }
    out
}

/// `X509_NAME_print_ex(bio, name, 0, XN_FLAG_RFC2253)`, read back with
/// `BIO_gets` into Zeek's 2048-byte buffer. Also returns the last CN.
fn rfc2253(name: &Tlv) -> (String, Option<Vec<u8>>) {
    let mut rdns: Vec<String> = Vec::new();
    let mut last_cn = None;
    for rdn in children(name.body) {
        let mut parts = Vec::new();
        for attribute in children(rdn.body) {
            let mut fields = children(attribute.body);
            let (Some(kind), Some(value)) = (fields.next(), fields.next()) else { continue };
            let oid = oid_text(kind.body).unwrap_or_default();
            if oid == "2.5.4.3" {
                last_cn = Some(value.body.to_vec());
            }
            let known = names(&oid);
            let label = known.map_or_else(|| oid.clone(), |(short, _)| short.to_string());
            // A constructed string prints as its collected parts.
            let chars = string_content(&value).and_then(|body| string_chars(value.tag & !0x20, &body));
            let text = match (known, chars) {
                (Some(_), Some(chars)) => escape_value(&chars),
                _ => format!("#{}", hex_upper(value.raw)),
            };
            parts.push(format!("{label}={text}"));
        }
        // An empty RDN adds no entry to OpenSSL's flat list, so no separator either.
        if parts.is_empty() {
            continue;
        }
        // OpenSSL prints the flat entry list backwards, so components of a
        // multi-valued RDN come out in reverse DER order too.
        parts.reverse();
        rdns.push(parts.join("+"));
    }
    rdns.reverse();
    let mut text = rdns.join(",");
    if text.len() > 2047 {
        let mut cut = 2047;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    (text, last_cn)
}

/// Zeek's `X509::GetTimeFromAsn1`, including its handling of offsets.
fn asn1_time(value: &Tlv) -> f64 {
    let data = value.body;
    let digit = |b: u8| i64::from(b) - i64::from(b'0');
    let mut buffer: Vec<u8> = Vec::with_capacity(16);
    let mut rest: &[u8];
    match value.tag {
        0x17 => {
            if data.len() < 11 || data.len() > 17 {
                return 0.0;
            }
            buffer.extend_from_slice(if data[0] < b'5' { b"20" } else { b"19" });
            buffer.extend_from_slice(&data[..10]);
            rest = &data[10..];
        }
        0x18 => {
            if data.len() < 12 || data.len() > 23 {
                return 0.0;
            }
            buffer.extend_from_slice(&data[..12]);
            rest = &data[12..];
        }
        _ => return 0.0,
    }
    if rest.is_empty() || matches!(rest[0], b'Z' | b'-' | b'+') {
        buffer.extend_from_slice(b"00");
    } else if rest.len() >= 2 {
        buffer.extend_from_slice(&rest[..2]);
        rest = &rest[2..];
        if rest.first() == Some(&b'.') {
            rest = &rest[1..];
            while rest.first().is_some_and(u8::is_ascii_digit) {
                rest = &rest[1..];
            }
        }
    } else {
        return 0.0;
    }
    let offset = if rest.is_empty() || rest[0] == b'Z' {
        0
    } else {
        if rest.len() < 5 || !matches!(rest[0], b'+' | b'-') {
            return 0.0;
        }
        // Zeek computes minutes here and adds them as seconds.
        let minutes = (digit(rest[1]) * 10 + digit(rest[2])) * 60 + digit(rest[3]) * 10 + digit(rest[4]);
        if rest[0] == b'-' { -minutes } else { minutes }
    };
    let b = &buffer;
    let pair = |i: usize| digit(b[i]) * 10 + digit(b[i + 1]);
    let mut year = digit(b[0]) * 1000 + digit(b[1]) * 100 + pair(2);
    if year <= 1900 {
        year += 1900;
    }
    let month = pair(4) - 1;
    // timegm-style normalization, as mktime does.
    let (year, month) = (year + month.div_euclid(12), month.rem_euclid(12) + 1);
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468 + pair(6) - 1;
    let seconds = days * 86400 + pair(8) * 3600 + pair(10) * 60 + pair(12);
    if seconds == 0 {
        return 0.0;
    }
    (seconds + offset) as f64
}

pub struct Certificate {
    pub fingerprint: String,
    /// x509.log fields from `fingerprint` through `basic_constraints.path_len`.
    pub fields: JsonLine,
    san_dns: Option<Vec<Vec<u8>>>,
    last_cn: Option<Vec<u8>>,
    /// The certificate's `signatureAlgorithm` as it is encoded, its OID and
    /// OpenSSL's name for it (empty when OpenSSL has none), for the live view.
    pub signature_algorithm: Vec<u8>,
    pub signature_oid: String,
    pub signature_name: &'static str,
}

impl Certificate {
    /// Zeek's `x509_check_cert_hostname(...) != ""`: SAN DNS names when a
    /// SAN extension exists, else the last common name.
    pub fn matches_hostname(&self, host: &[u8]) -> bool {
        match &self.san_dns {
            Some(dns) => dns.iter().any(|name| check_hostname(host, name)),
            None => self.last_cn.as_deref().is_some_and(|cn| check_hostname(host, cn)),
        }
    }
}

/// Zeek's `x509_check_hostname`: exact, case-sensitive match, or a wildcard
/// at the end of the leftmost label of a name with at least three labels.
pub fn check_hostname(host: &[u8], name: &[u8]) -> bool {
    let Some(star) = name.iter().position(|b| *b == b'*') else { return host == name };
    let Some(dot) = name.iter().position(|b| *b == b'.') else { return false };
    if star + 1 != dot || !name[dot + 1..].contains(&b'.') {
        return false;
    }
    let Some(host_dot) = host.iter().position(|b| *b == b'.') else { return false };
    host[host_dot..] == name[dot..] && host[..host_dot].starts_with(&name[..star])
}

struct Key {
    kind: String,
    length: Option<u64>,
    exponent: Option<String>,
    curve: Option<&'static str>,
}

/// The bits of the modulus, and the exponent unless it is absurdly long.
fn rsa_numbers(key: &[u8]) -> Option<(u64, Option<String>)> {
    let (sequence, _) = tlv(key)?;
    let mut numbers = children(sequence.body);
    let (modulus, exponent) = (numbers.next()?, numbers.next()?);
    (modulus.tag == 0x02 && exponent.tag == 0x02).then(|| (bits(modulus.body), (exponent.body.len() <= MAX_EXPONENT).then(|| decimal(exponent.body))))
}

/// What `X509_extract_key` would give Zeek, if OpenSSL can decode the key.
fn public_key(oid: &str, parameters: Option<&Tlv>, key: &[u8]) -> Option<Key> {
    let raw = |kind: &str, size: usize, length: u64| (key.len() == size).then(|| Key { kind: kind.into(), length: Some(length), exponent: None, curve: None });
    let pq = |kind: &str, size: usize| (key.len() == size).then(|| Key { kind: kind.into(), length: Some(8 * size as u64), exponent: None, curve: None });
    match oid {
        // rsaEncryption, and md5WithRSAEncryption which Zeek rewrites for RDP certificates.
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.4" => {
            let (length, exponent) = rsa_numbers(key)?;
            Some(Key { kind: "rsa".into(), length: Some(length), exponent, curve: None })
        }
        "1.2.840.113549.1.1.10" => {
            let (length, _) = rsa_numbers(key)?;
            Some(Key { kind: "RSA-PSS".into(), length: Some(length), exponent: None, curve: None })
        }
        "1.2.840.10040.4.1" => {
            let p = parameters.filter(|p| p.tag == 0x30).and_then(|p| children(p.body).next());
            Some(Key { kind: "dsa".into(), length: p.map(|p| bits(p.body)), exponent: None, curve: None })
        }
        "1.2.840.10045.2.1" => {
            let parameters = parameters?;
            match parameters.tag {
                0x06 => {
                    let oid = oid_text(parameters.body)?;
                    let (short, order) = curve(&oid)?;
                    if short == "SM2" {
                        return Some(Key { kind: "SM2".into(), length: Some(order), exponent: None, curve: None });
                    }
                    Some(Key { kind: "ecdsa".into(), length: Some(order), exponent: None, curve: Some(short) })
                }
                0x30 => {
                    let order = children(parameters.body).nth(4).filter(|o| o.tag == 0x02)?;
                    Some(Key { kind: "ecdsa".into(), length: Some(bits(order.body)), exponent: None, curve: None })
                }
                _ => None,
            }
        }
        "1.2.840.10046.2.1" => {
            let p = parameters.filter(|p| p.tag == 0x30).and_then(|p| children(p.body).next())?;
            Some(Key { kind: "DHX".into(), length: Some(bits(p.body)), exponent: None, curve: None })
        }
        "1.3.101.110" => raw("X25519", 32, 253),
        "1.3.101.111" => raw("X448", 56, 448),
        "1.3.101.112" => raw("ED25519", 32, 256),
        "1.3.101.113" => raw("ED448", 57, 456),
        "2.16.840.1.101.3.4.3.17" => pq("ML-DSA-44", 1312),
        "2.16.840.1.101.3.4.3.18" => pq("ML-DSA-65", 1952),
        "2.16.840.1.101.3.4.3.19" => pq("ML-DSA-87", 2592),
        "2.16.840.1.101.3.4.4.1" => raw("ML-KEM-512", 800, 512),
        "2.16.840.1.101.3.4.4.2" => raw("ML-KEM-768", 1184, 768),
        "2.16.840.1.101.3.4.4.3" => raw("ML-KEM-1024", 1568, 1024),
        _ => {
            // SLH-DSA: 2.16.840.1.101.3.4.3.20 through .31.
            let arc: u32 = oid.strip_prefix("2.16.840.1.101.3.4.3.")?.parse().ok()?;
            if !(20..=31).contains(&arc) {
                return None;
            }
            let (_, long) = names(oid)?;
            let size = match (arc - 20) / 2 % 3 {
                0 => 32,
                1 => 48,
                _ => 64,
            };
            pq(long, size)
        }
    }
}

/// The OID of an AlgorithmIdentifier (`SEQUENCE { OID, parameters }`).
fn algorithm_oid(identifier: &Tlv) -> Option<String> {
    (identifier.tag == 0x30).then(|| children(identifier.body).next()).flatten().filter(|o| o.tag == 0x06).and_then(|o| oid_text(o.body))
}

/// A second key and signature carried in certificate extensions, which is
/// how a certificate can be post-quantum while its own algorithms, the only
/// ones Zeek logs, are classical:
/// * ITU-T X.509 (2019) alternative keys and signatures ("catalyst"
///   certificates): subjectAltPublicKeyInfo 2.5.29.72 and
///   altSignatureAlgorithm 2.5.29.73.
/// * The delta certificate descriptor 2.16.840.1.114027.80.6.1 of
///   draft-bonnell-lamps-chameleon-certs, which embeds a second certificate.
/// * RFC 9763 relatedCertificate 1.3.6.1.5.5.7.1.36, which binds the
///   certificate to another one, usually its post-quantum twin.
#[derive(Default)]
struct Hybrid {
    alt_key: Option<String>,
    alt_signature: Option<String>,
    /// The delta certificate's key and, when it differs, signature algorithm.
    delta: Option<(Option<String>, Option<String>)>,
    related: bool,
}

impl Hybrid {
    fn extension(&mut self, oid: &str, value: &[u8]) {
        let sequence = tlv(value).map(|(t, _)| t).filter(|t| t.tag == 0x30);
        match oid {
            "2.5.29.72" => {
                self.alt_key = sequence.and_then(|spki| children(spki.body).next()).and_then(|a| algorithm_oid(&a));
            }
            "2.5.29.73" => self.alt_signature = sequence.and_then(|a| algorithm_oid(&a)),
            "2.16.840.1.114027.80.6.1" => {
                let Some(descriptor) = sequence else { return };
                let fields: Vec<Tlv> = children(descriptor.body).collect();
                // signature [0] EXPLICIT AlgorithmIdentifier OPTIONAL
                let signature = fields
                    .iter()
                    .find(|f| f.tag == 0xa0)
                    .and_then(|f| tlv(f.body))
                    .and_then(|(a, _)| algorithm_oid(&a));
                // subjectPublicKeyInfo is the only untagged SEQUENCE.
                let key = fields.iter().find(|f| f.tag == 0x30).and_then(|spki| children(spki.body).next()).and_then(|a| algorithm_oid(&a));
                self.delta = Some((key, signature));
            }
            "1.3.6.1.5.5.7.1.36" => self.related = true,
            _ => {}
        }
    }

    /// `base_signature` is the certificate's own signature algorithm, which
    /// a delta certificate keeps unless the descriptor names another.
    fn write(&self, line: &mut JsonLine, base_signature: &str) {
        if let Some(oid) = &self.alt_key {
            line.str("pqsee.alt_key_alg_oid", oid);
        }
        if let Some(oid) = &self.alt_signature {
            line.str("pqsee.alt_sig_alg_oid", oid);
        }
        if let Some((key, signature)) = &self.delta {
            if let Some(oid) = key {
                line.str("pqsee.delta_key_alg_oid", oid);
            }
            line.str("pqsee.delta_sig_alg_oid", signature.as_deref().unwrap_or(base_signature));
        }
        if self.related {
            line.bool("pqsee.related_certificate", true);
        }
    }
}

/// The signature algorithm OID of a DER OCSPResponse (RFC 6960), as stapled
/// in a TLS CertificateStatus message. `None` when the response carries no
/// BasicOCSPResponse.
pub(crate) fn ocsp_signature_oid(der: &[u8]) -> Option<String> {
    let (response, _) = tlv(der).filter(|(r, _)| r.tag == 0x30)?;
    let bytes = children(response.body).find(|c| c.tag == 0xa0)?;
    let (response_bytes, _) = tlv(bytes.body).filter(|(r, _)| r.tag == 0x30)?;
    let basic = children(response_bytes.body).find(|c| c.tag == 0x04)?;
    let (basic, _) = tlv(basic.body).filter(|(b, _)| b.tag == 0x30)?;
    algorithm_oid(&children(basic.body).nth(1)?)
}

/// Parses a DER certificate. Returns `None` when OpenSSL would reject it.
/// `zeek` selects the personality: V8 logs only classical key types, V9
/// additionally omits ML-KEM key type and length and rejects
/// certificates OpenSSL's strict DER decoder refuses (such as a
/// non-minimal serial INTEGER); Native keeps the fresh parser's
/// tolerant reading. `extended` adds the dotted key, signature and key
/// parameter OIDs as `pqsee.*` fields, so the catalog can name
/// algorithms OpenSSL does not know.
pub fn parse(der: &[u8], zeek: ZeekVersion, extended: bool) -> Option<Certificate> {
    let zeek8 = zeek == ZeekVersion::V8;
    let (certificate, _) = tlv(der)?;
    if certificate.tag != 0x30 {
        return None;
    }
    let mut top = children(certificate.body);
    let tbs = top.next().filter(|t| t.tag == 0x30)?;
    let outer_signature = top.next().filter(|t| t.tag == 0x30)?;
    let mut fields = children(tbs.body).peekable();
    let version = match fields.peek() {
        Some(v) if v.tag == 0xa0 => {
            let v = fields.next()?;
            let (number, _) = tlv(v.body)?;
            if zeek.is_compat() && !minimal(number.body) {
                return None;
            }
            let mut value: i64 = 0;
            for b in number.body {
                value = value.checked_mul(256)? + i64::from(*b);
            }
            i128::from(value) + 1
        }
        _ => 1,
    };
    let serial = fields.next().filter(|s| s.tag == 0x02)?;
    // OpenSSL's DER decoder requires minimal INTEGER encodings; a serial
    // with a redundant leading zero byte makes it reject the whole
    // certificate, and Zeek drops the record. Native mode keeps PQSee's
    // tolerant reading. Evidence: x509-certificate/
    // 2.16.840.1.101.3.4.3.32-hash-ml-dsa-44-with-sha512.pcap, second
    // certificate (serial 00 19 A8 ...), which Zeek 9.0.2 omits from
    // both x509.log and cert_chain_fps while OpenSSL rejects it too.
    if zeek.is_compat() && !minimal(serial.body) {
        return None;
    }
    let _inner_signature = fields.next().filter(|s| s.tag == 0x30)?;
    let issuer = fields.next().filter(|s| s.tag == 0x30)?;
    let validity = fields.next().filter(|s| s.tag == 0x30)?;
    let subject = fields.next().filter(|s| s.tag == 0x30)?;
    // OpenSSL refuses a name with a value it cannot decode, such as a
    // GeneralString or invalid UTF-8, and Zeek then logs no certificate.
    if zeek.is_compat() && !(openssl_reads_name(&issuer) && openssl_reads_name(&subject)) {
        return None;
    }
    let spki = fields.next().filter(|s| s.tag == 0x30)?;
    let extensions = fields.find(|f| f.tag == 0xa3);

    let fingerprint = hex_lower(&Sha256::digest(der));
    let mut line = JsonLine::new();
    line.str("fingerprint", &fingerprint);
    line.int("certificate.version", version);
    line.str("certificate.serial", &serial_text(serial.body));
    let (subject_text, last_cn) = rfc2253(&subject);
    line.str("certificate.subject", &subject_text);
    line.str("certificate.issuer", &rfc2253(&issuer).0);
    let mut times = children(validity.body);
    line.time("certificate.not_valid_before", times.next().map_or(0.0, |t| asn1_time(&t)));
    line.time("certificate.not_valid_after", times.next().map_or(0.0, |t| asn1_time(&t)));

    let mut spki_parts = children(spki.body);
    let algorithm = spki_parts.next().filter(|a| a.tag == 0x30)?;
    let key_bits = spki_parts.next().filter(|k| k.tag == 0x03);
    // BIT STRING contents without the unused-bits byte.
    let key_bytes = key_bits.as_ref().map(|k| k.body.len().saturating_sub(1));
    let signature_bytes = children(certificate.body).nth(2).filter(|s| s.tag == 0x03).map(|s| s.body.len().saturating_sub(1));
    let mut algorithm_parts = children(algorithm.body);
    let key_oid = oid_text(algorithm_parts.next().filter(|o| o.tag == 0x06)?.body)?;
    let parameters = algorithm_parts.next();
    let parameters_oid = parameters.as_ref().filter(|p| p.tag == 0x06).and_then(|p| oid_text(p.body));
    line.str("certificate.key_alg", &object_text(&key_oid));
    // X509_get_signature_nid: unknown signature OIDs become NID_undef, printed as "".
    let sig_oid = oid_text(children(outer_signature.body).next()?.body)?;
    line.str("certificate.sig_alg", &names(&sig_oid).map_or_else(String::new, |(_, long)| long.to_string()));

    let key = key_bits.and_then(|k| k.body.get(1..)).and_then(|k| public_key(&key_oid, parameters.as_ref(), k));
    let key = key.filter(|k| !zeek8 || matches!(k.kind.as_str(), "rsa" | "dsa" | "ecdsa"));
    // Zeek 9.0.2 logs neither key_type nor key_length for ML-KEM keys
    // (its EVP_PKEY mapping has no ML-KEM entry); ML-DSA and SLH-DSA keys
    // do log. Native mode names ML-KEM keys like every other PQ key.
    let key = key.filter(|k| zeek != ZeekVersion::V9 || !k.kind.starts_with("ML-KEM"));
    if let Some(key) = key {
        line.str("certificate.key_type", &key.kind);
        if let Some(length) = key.length.filter(|l| *l > 0) {
            line.int("certificate.key_length", i128::from(length));
        }
        if let Some(exponent) = key.exponent {
            line.str("certificate.exponent", &exponent);
        }
        if let Some(curve) = key.curve {
            line.str("certificate.curve", curve);
        }
    }

    type San = (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<IpAddr>);
    let mut san: Option<San> = None;
    let mut constraints: Option<(bool, Option<i64>)> = None;
    let mut hybrid = Hybrid::default();
    if let Some(list) = extensions.and_then(|e| children(e.body).next()) {
        for extension in children(list.body) {
            let mut parts = children(extension.body);
            let Some(oid) = parts.next().and_then(|o| oid_text(o.body)) else { continue };
            let Some(value) = parts.find(|p| p.tag == 0x04) else { continue };
            match oid.as_str() {
                "2.5.29.17" => {
                    let Some((general_names, _)) = tlv(value.body).filter(|(g, _)| g.tag == 0x30) else { continue };
                    let (mut dns, mut uri, mut email, mut ip) = (vec![], vec![], vec![], vec![]);
                    for name in children(general_names.body) {
                        match name.tag {
                            0x81 => email.push(name.body.to_vec()),
                            0x82 => dns.push(name.body.to_vec()),
                            0x86 => uri.push(name.body.to_vec()),
                            0x87 => match name.body.len() {
                                4 => ip.push(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(name.body).unwrap()))),
                                16 => ip.push(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(name.body).unwrap()))),
                                _ => {}
                            },
                            _ => {}
                        }
                    }
                    san = Some((dns, uri, email, ip));
                }
                "2.5.29.19" => {
                    let Some((sequence, _)) = tlv(value.body).filter(|(s, _)| s.tag == 0x30) else { continue };
                    let mut ca = false;
                    let mut path_len = None;
                    for item in children(sequence.body) {
                        match item.tag {
                            0x01 => ca = item.body.first().is_some_and(|b| *b != 0),
                            0x02 => {
                                let mut v: i64 = if item.body.first().is_some_and(|b| b & 0x80 != 0) { -1 } else { 0 };
                                for b in item.body.iter().take(8) {
                                    v = (v << 8) | i64::from(*b);
                                }
                                path_len = Some(v);
                            }
                            _ => {}
                        }
                    }
                    constraints = Some((ca, path_len));
                }
                _ if extended => hybrid.extension(&oid, value.body),
                _ => {}
            }
        }
    }
    let mut san_dns = None;
    if let Some((mut dns, mut uri, mut email, mut ip)) = san {
        // The hostname check reads the certificate, not the capped log list.
        let san_dns_all = dns.clone();
        if !zeek8 {
            // X509::default_max_field_container_elements and
            // default_max_total_container_elements in Zeek 9.
            let mut budget = 1500usize;
            let mut cap = |len: usize| {
                let keep = len.min(500).min(budget);
                budget -= keep;
                keep
            };
            let keep = [cap(dns.len()), cap(uri.len()), cap(email.len()), cap(ip.len())];
            dns.truncate(keep[0]);
            uri.truncate(keep[1]);
            email.truncate(keep[2]);
            ip.truncate(keep[3]);
        }
        if !dns.is_empty() {
            line.list("san.dns", &dns);
        }
        if !uri.is_empty() {
            line.list("san.uri", &uri);
        }
        if !email.is_empty() {
            line.list("san.email", &email);
        }
        if !ip.is_empty() {
            line.addr_list("san.ip", &ip);
        }
        san_dns = Some(san_dns_all);
    }
    if let Some((ca, path_len)) = constraints {
        line.bool("basic_constraints.ca", ca);
        if let Some(path_len) = path_len {
            line.int("basic_constraints.path_len", i128::from(path_len));
        }
    }
    if extended {
        line.str("pqsee.key_alg_oid", &key_oid);
        if let Some(oid) = &parameters_oid {
            line.str("pqsee.key_parameters_oid", oid);
        }
        line.str("pqsee.sig_alg_oid", &sig_oid);
        // Sizes tell a post-quantum algorithm from a classical one even
        // when no catalog knows the OID.
        if let Some(n) = key_bytes {
            line.int("pqsee.key_bytes", n as i128);
        }
        if let Some(n) = signature_bytes {
            line.int("pqsee.sig_bytes", n as i128);
        }
        hybrid.write(&mut line, &sig_oid);
    }
    Some(Certificate {
        fingerprint,
        fields: line,
        san_dns,
        last_cn,
        signature_algorithm: outer_signature.raw.to_vec(),
        signature_name: names(&sig_oid).map_or("", |(_, long)| long),
        signature_oid: sig_oid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_decoding() {
        assert_eq!(oid_text(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]).unwrap(), "1.2.840.113549.1.1.11");
        assert_eq!(oid_text(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]).unwrap(), "2.16.840.1.101.3.4.3.17");
        assert_eq!(object_text("2.16.840.1.101.3.4.3.17"), "ML-DSA-44");
        assert_eq!(object_text("1.2.3.4"), "1.2.3.4");
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else if body.len() < 256 {
            out.extend([0x81, body.len() as u8]);
        } else {
            out.extend([0x82, (body.len() >> 8) as u8, body.len() as u8]);
        }
        out.extend(body);
        out
    }

    fn cert_with(serial: &[u8], key_oid: &[u8], key_len: usize) -> Vec<u8> {
        let oid = |body: &[u8]| tlv(0x06, body);
        let sig_alg = tlv(0x30, &oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]));
        let mut spki_body = tlv(0x30, &oid(key_oid));
        let mut bits = vec![0u8];
        bits.extend(std::iter::repeat_n(0u8, key_len));
        spki_body.extend(tlv(0x03, &bits));
        let spki = tlv(0x30, &spki_body);
        let validity = tlv(0x30, &[tlv(0x17, b"261201000000Z"), tlv(0x17, b"271201000000Z")].concat());
        let mut tbs_body = tlv(0xa0, &tlv(0x02, &[2]));
        tbs_body.extend(tlv(0x02, serial));
        tbs_body.extend(sig_alg.clone());
        tbs_body.extend(tlv(0x30, &[]));
        tbs_body.extend(validity);
        tbs_body.extend(tlv(0x30, &[]));
        tbs_body.extend(spki);
        let tbs = tlv(0x30, &tbs_body);
        let mut cert_body = tbs;
        cert_body.extend(sig_alg);
        cert_body.extend(tlv(0x03, &[0, 1, 2, 3]));
        tlv(0x30, &cert_body)
    }

    /// A Name with one CN of the given encoded value, after an optional empty RDN.
    fn name(value: &[u8], empty_rdn: bool) -> Vec<u8> {
        let attribute = tlv(0x30, &[tlv(0x06, &[0x55, 0x04, 0x03]), value.to_vec()].concat());
        let mut rdns = if empty_rdn { tlv(0x31, &[]) } else { Vec::new() };
        rdns.extend(tlv(0x31, &attribute));
        tlv(0x30, &rdns)
    }

    #[test]
    fn names_follow_openssl_decoding() {
        // Each case was checked against Zeek 9.0.2 with OpenSSL 4.1.1.
        let accepted: [&[u8]; 11] = [
            &tlv(0x0c, b"abc"), &tlv(0x13, b"a\x80"), &tlv(0x14, b"t61"), &tlv(0x16, b"ia5"), &tlv(0x12, b"1"),
            &tlv(0x1e, &[0, b'a']), &tlv(0x1c, &[0, 0, 0, b'a']), &tlv(0x03, &[0, 1]), &tlv(0x07, b"x"),
            &tlv(0x30, &tlv(0x0c, b"a")), &tlv(0x2c, &tlv(0x04, b"ab")),
        ];
        let refused: [&[u8]; 14] = [
            &tlv(0x1b, b"general"), &tlv(0x1a, b"visible"), &tlv(0x19, b"graphic"), &tlv(0x15, b"videotex"),
            &tlv(0x0c, b"a\xff"), &tlv(0x0c, b"\xed\xa0\x80"), &tlv(0x1e, &[0, b'a', 0]), &tlv(0x1e, &[0xd8, 0]),
            &tlv(0x1c, &[0, 0x11, 0, 0]), &tlv(0x03, &[9, 1]), &tlv(0x04, b"ab"), &tlv(0x31, &tlv(0x0c, b"a")),
            &tlv(0x80, b"ab"), &tlv(0x17, b"260101000000Z"),
        ];
        for (value, expected) in accepted.iter().map(|v| (v, true)).chain(refused.iter().map(|v| (v, false))) {
            let name = name(value, false);
            let (name, _) = tlv_parse(&name);
            assert_eq!(openssl_reads_name(&name), expected, "{value:02x?}");
        }
        // OpenSSL prints a constructed string as its parts and skips an empty RDN.
        let encoded = name(&tlv(0x2c, &tlv(0x04, b"ab")), true);
        assert_eq!(rfc2253(&tlv_parse(&encoded).0).0, "CN=ab");
    }

    fn tlv_parse(der: &[u8]) -> (Tlv<'_>, &[u8]) {
        super::tlv(der).unwrap()
    }

    #[test]
    fn compatibility_modes_match_zeek_blind_spots() {
        // ML-KEM-768 key OID 2.16.840.1.101.3.4.4.2, 1,184-byte public key.
        let mlkem768 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
        let cert = cert_with(&[0x19, 0xa8], &mlkem768, 1184);
        let native = parse(&cert, ZeekVersion::Native, false).expect("native parses ML-KEM cert");
        let fields = native.fields.finish();
        assert!(fields.contains("\"certificate.key_type\":\"ML-KEM-768\""), "{fields}");
        assert!(fields.contains("\"certificate.key_length\":768"), "{fields}");
        // Zeek 9.0.2 logs neither field for ML-KEM keys.
        let v9 = parse(&cert, ZeekVersion::V9, false).expect("zeek 9 parses ML-KEM cert");
        assert!(!v9.fields.finish().contains("certificate.key_type"));
        // Zeek 8 logs no key type for non-classical keys either.
        let v8 = parse(&cert, ZeekVersion::V8, false).expect("zeek 8 parses ML-KEM cert");
        assert!(!v8.fields.finish().contains("certificate.key_type"));
        // A redundant leading zero in the serial is non-minimal DER:
        // OpenSSL rejects the certificate and Zeek drops it; Native keeps it.
        let sloppy = cert_with(&[0x00, 0x19, 0xa8], &mlkem768, 1184);
        assert!(parse(&sloppy, ZeekVersion::Native, false).is_some());
        assert!(parse(&sloppy, ZeekVersion::V9, false).is_none());
        assert!(parse(&sloppy, ZeekVersion::V8, false).is_none());
    }

    #[test]
    fn integers_and_escapes() {
        assert_eq!(bits(&[0x00, 0xc0, 0x00]), 16);
        assert_eq!(decimal(&[0x01, 0x00, 0x01]), "65537");
        assert_eq!(decimal(&[]), "0");
        // 2^64, and 10^9, whose lower limb is all zeros.
        assert_eq!(decimal(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0]), "18446744073709551616");
        assert_eq!(decimal(&[0x3b, 0x9a, 0xca, 0x00]), "1000000000");
        assert!(minimal(&[0x00]) && minimal(&[0x00, 0x80]) && !minimal(&[0x00, 0x02]) && !minimal(&[0xff, 0x80]));
        assert_eq!(serial_text(&[0x00, 0x8f, 0x01]), "8F01");
        assert_eq!(serial_text(&[0x00]), "00");
        assert_eq!(serial_text(&[0xff]), "-01");
        // Longer than DER allows, but the same number.
        assert_eq!(serial_text(&[0x00, 0x00, 0x19]), "19");
        assert_eq!(serial_text(&[0x00, 0x00]), "00");
        assert_eq!(escape_value(&" a,b ".chars().map(u32::from).collect::<Vec<_>>()), "\\ a\\,b\\ ");
        assert_eq!(escape_value(&[0xe9]), "\\C3\\A9");
        // 0xD841 and 0x110041 are no characters; their last byte alone would read as "A".
        assert_eq!(escape_value(&[0xd841]), "\\EF\\BF\\BD");
        assert_eq!(escape_value(&[0x11_0041]), "\\EF\\BF\\BD");
    }

    #[test]
    fn hostname_rules_match_zeek() {
        let cases: [(&str, &str, bool); 14] = [
            ("www.example.edu", "www.example.edu", true),
            ("WWW.Example.EDU", "www.example.edu", false),
            ("a.cdn.example.edu", "*.cdn.example.edu", true),
            ("cdn.example.edu", "*.cdn.example.edu", false),
            ("a.b.cdn.example.edu", "*.cdn.example.edu", false),
            ("foo.example.com", "f*.example.com", true),
            ("foo.example.com", "*o.example.com", false),
            ("a.example", "*.example", false),
            ("x.example.com", "x*.example.com", true),
            ("", "", true),
            ("", "*", false),
            ("a.b.c", "*.*.c", false),
            (".a.b.c", "*.a.b.c", true),
            ("x..b.c", "*..b.c", true),
        ];
        for (host, name, expected) in cases {
            assert_eq!(check_hostname(host.as_bytes(), name.as_bytes()), expected, "{host} vs {name}");
        }
    }

    #[test]
    fn times() {
        let utc = |s: &str| asn1_time(&Tlv { tag: 0x17, raw: s.as_bytes(), body: s.as_bytes() });
        let generalized = |s: &str| asn1_time(&Tlv { tag: 0x18, raw: s.as_bytes(), body: s.as_bytes() });
        assert_eq!(generalized("20600101000000Z"), 2840140800.0);
        assert_eq!(utc("4912312359Z"), 2524607940.0);
        assert_eq!(utc("500101000000+0100"), -631152000.0 + 60.0);
    }
}
