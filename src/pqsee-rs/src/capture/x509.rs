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
//! Zeek 9 also caps each SAN list at 500 entries and all of them at 1500.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sha2::{Digest, Sha256};

use super::json::JsonLine;
use super::oid_names::{CURVES, OID_NAMES};

struct Tlv<'a> {
    tag: u8,
    /// The full encoding, header included.
    raw: &'a [u8],
    body: &'a [u8],
}

/// Reads one DER element from the front of `input`, returning it and the rest.
fn tlv(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let tag = *input.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = *input.get(1)?;
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | usize::from(*input.get(2 + i)?);
        }
        (len, 2 + count)
    };
    let end = header.checked_add(len)?;
    let raw = input.get(..end)?;
    Some((Tlv { tag, raw, body: &raw[header..] }, &input[end..]))
}

/// The elements of a constructed value.
fn children(mut body: &[u8]) -> impl Iterator<Item = Tlv<'_>> {
    std::iter::from_fn(move || {
        let (item, rest) = tlv(body)?;
        body = rest;
        Some(item)
    })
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
fn object_text(oid: &str) -> String {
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

/// `BN_bn2dec` of a non-negative INTEGER body.
fn decimal(body: &[u8]) -> String {
    let mut digits = vec![0u8];
    for &byte in unsigned(body) {
        let mut carry = u32::from(byte);
        for d in digits.iter_mut() {
            let v = u32::from(*d) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    while digits.len() > 1 && digits.last() == Some(&0) {
        digits.pop();
    }
    digits.iter().rev().map(|d| char::from(b'0' + d)).collect()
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
    } else if body.len() > 1 && body[0] == 0 {
        body[1..].to_vec()
    } else {
        body.to_vec()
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

/// Characters of an ASN.1 string as OpenSSL's `do_buf` reads them, or `None`
/// for types it dumps as hex.
fn string_chars(value: &Tlv) -> Option<Vec<u32>> {
    let body = value.body;
    match value.tag {
        0x0c => std::str::from_utf8(body).ok().map(|s| s.chars().map(u32::from).collect()),
        0x12..=0x1b => Some(body.iter().map(|&b| u32::from(b)).collect()),
        0x1c if body.len() % 4 == 0 => Some(body.chunks_exact(4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])).collect()),
        0x1e if body.len() % 2 == 0 => Some(body.chunks_exact(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).collect()),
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
            None => &[],
        };
        if bytes.len() > 1 {
            for b in bytes {
                out.push_str(&format!("\\{b:02X}"));
            }
            continue;
        }
        let b = c as u8;
        if b > 0x7f || b < 0x20 || b == 0x7f {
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
            let text = match (known, string_chars(&value)) {
                (Some(_), Some(chars)) => escape_value(&chars),
                _ => format!("#{}", hex_upper(value.raw)),
            };
            parts.push(format!("{label}={text}"));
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

fn rsa_numbers(key: &[u8]) -> Option<(u64, String)> {
    let (sequence, _) = tlv(key)?;
    let mut numbers = children(sequence.body);
    let (modulus, exponent) = (numbers.next()?, numbers.next()?);
    (modulus.tag == 0x02 && exponent.tag == 0x02).then(|| (bits(modulus.body), decimal(exponent.body)))
}

/// What `X509_extract_key` would give Zeek, if OpenSSL can decode the key.
fn public_key(oid: &str, parameters: Option<&Tlv>, key: &[u8]) -> Option<Key> {
    let raw = |kind: &str, size: usize, length: u64| (key.len() == size).then(|| Key { kind: kind.into(), length: Some(length), exponent: None, curve: None });
    let pq = |kind: &str, size: usize| (key.len() == size).then(|| Key { kind: kind.into(), length: Some(8 * size as u64), exponent: None, curve: None });
    match oid {
        // rsaEncryption, and md5WithRSAEncryption which Zeek rewrites for RDP certificates.
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.4" => {
            let (length, exponent) = rsa_numbers(key)?;
            Some(Key { kind: "rsa".into(), length: Some(length), exponent: Some(exponent), curve: None })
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
/// `zeek8` selects Zeek 8's key fields; otherwise the output matches Zeek 9.
/// `extended` adds the dotted key, signature and key parameter OIDs as
/// `pqsee.*` fields, so the catalog can name algorithms OpenSSL does not know.
pub fn parse(der: &[u8], zeek8: bool, extended: bool) -> Option<Certificate> {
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
            let mut value: i64 = 0;
            for b in number.body {
                value = value.checked_mul(256)? + i64::from(*b);
            }
            value + 1
        }
        _ => 1,
    };
    let serial = fields.next().filter(|s| s.tag == 0x02)?;
    let _inner_signature = fields.next().filter(|s| s.tag == 0x30)?;
    let issuer = fields.next().filter(|s| s.tag == 0x30)?;
    let validity = fields.next().filter(|s| s.tag == 0x30)?;
    let subject = fields.next().filter(|s| s.tag == 0x30)?;
    let spki = fields.next().filter(|s| s.tag == 0x30)?;
    let extensions = fields.find(|f| f.tag == 0xa3);

    let fingerprint = hex_lower(&Sha256::digest(der));
    let mut line = JsonLine::new();
    line.str("fingerprint", &fingerprint);
    line.int("certificate.version", i128::from(version));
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

    #[test]
    fn integers_and_escapes() {
        assert_eq!(bits(&[0x00, 0xc0, 0x00]), 16);
        assert_eq!(decimal(&[0x01, 0x00, 0x01]), "65537");
        assert_eq!(serial_text(&[0x00, 0x8f, 0x01]), "8F01");
        assert_eq!(serial_text(&[0x00]), "00");
        assert_eq!(serial_text(&[0xff]), "-01");
        assert_eq!(escape_value(&" a,b ".chars().map(u32::from).collect::<Vec<_>>()), "\\ a\\,b\\ ");
        assert_eq!(escape_value(&[0xe9]), "\\C3\\A9");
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
