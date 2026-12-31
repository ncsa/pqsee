//! Identifiers that no catalog row names.
//!
//! National post-quantum programs (China's NGCC and CACR candidates, Korea's
//! KpqC, Japan's QR-UOV) and vendor pilots often run on code points, OIDs and
//! SSH names that no registry lists. A catalog of names misses them. Their
//! sizes do not lie: a post-quantum key, signature or key share is larger
//! than any elliptic-curve one. So the extended analysis keeps every
//! identifier that is neither in the identifier catalog nor a well-known
//! classical algorithm, with the largest sizes seen, and gives a verdict:
//!
//! * a private-use code point, where test deployments live;
//! * an OID under a national arc (China, Korea, Japan, Russia);
//! * post-quantum sized: larger than any elliptic-curve value;
//! * candidates: the algorithms of `data/pqc-sizes.csv` whose key and
//!   signature (or ciphertext) sizes match, alone or with a classical share.
//!
//! Sizes come from the `pqsee.*_bytes` fields of `pqsee capture --extended`
//! and the DNSSEC log. Zeek logs carry no sizes, so on Zeek logs only the
//! first two verdicts apply.

use std::sync::LazyLock;

use crate::identifiers::Protocol;

/// The built-in size table.
pub const BUILTIN_SIZES: &str = include_str!("../data/pqc-sizes.csv");

/// GREASE values (RFC 8701): 0x0A0A, 0x1A1A, ... 0xFAFA.
pub fn grease(code: u32) -> bool {
    code <= 0xFFFF && code & 0x0F0F == 0x0A0A && code >> 8 == code & 0xFF
}

/// A TLS code point that names a classical algorithm, or carries none.
pub fn classical_code(protocol: Protocol, code: u32) -> bool {
    // IKE has no GREASE values: those numbers are for private use.
    if protocol == Protocol::IkeKe {
        return code <= 34 && !crate::capture::ike::is_unlisted(code);
    }
    if grease(code) {
        return true;
    }
    match protocol {
        // Elliptic curves of the IANA registry and the finite-field groups.
        // The last three named curves are Belarus's bign curves.
        Protocol::TlsGroup => matches!(code, 1..=44 | 256..=260 | 0xFF01 | 0xFF02),
        Protocol::TlsSigscheme => {
            let (hash, signature) = (code >> 8, code & 0xFF);
            // TLS 1.2 hash and signature pairs, RSA-PSS, EdDSA, brainpool,
            // the legacy RSA schemes, and the GOST, SM2 and bign schemes.
            (hash <= 6 && signature <= 3)
                || matches!(code, 0x0704..=0x0712 | 0x0804..=0x080B | 0x081A..=0x081C | 0x0420 | 0x0520 | 0x0620)
        }
        _ => true,
    }
}

/// A private-use code point: no registry will ever name it.
pub fn private_use(protocol: Protocol, code: u32) -> bool {
    match protocol {
        Protocol::TlsGroup => matches!(code, 0x01FC..=0x01FF | 0xFE00..=0xFEFF),
        Protocol::TlsSigscheme => matches!(code, 0xFE00..=0xFFFF),
        Protocol::DnssecAlg => matches!(code, 253 | 254),
        Protocol::IkeKe => code >= 1024,
        _ => false,
    }
}

/// An SSH name of a classical algorithm or of a protocol marker.
pub fn classical_ssh(protocol: Protocol, name: &str) -> bool {
    const KEX: [&str; 12] = [
        "diffie-hellman-",
        "ecdh-sha2-",
        "curve25519-sha256",
        "curve448-sha512",
        "gss-",
        "rsa1024-sha1",
        "rsa2048-sha256",
        "ext-info-",
        "kex-strict-",
        "ecmqv-sha2",
        "kexguess2@",
        "kexgex",
    ];
    const HOST_KEY: [&str; 14] = [
        "ssh-rsa",
        "rsa-sha2-",
        "ssh-dss",
        "ecdsa-sha2-",
        "ssh-ed25519",
        "ssh-ed448",
        "sk-ecdsa-",
        "sk-ssh-ed25519",
        "webauthn-sk-",
        "x509v3-",
        "pgp-sign-",
        "null",
        "spki-sign-",
        "ssh-gost2012-",
    ];
    let list: &[&str] = if protocol == Protocol::SshKex { &KEX } else { &HOST_KEY };
    // Zeek writes "Algorithm negotiation failed" where no name was agreed.
    name.is_empty() || name.contains(' ') || list.iter().any(|prefix| name.starts_with(prefix))
}

/// The nation whose OID arc holds `oid`: the ISO member-body arc `1.2.<n>`
/// or the country arc `2.16.<n>`, where `<n>` is the ISO 3166 number, and
/// the arc of Germany's BSI. The United States (840) is left out: its arcs
/// hold the NIST and IETF algorithms.
pub fn national_arc(oid: &str) -> Option<&'static str> {
    const NATIONS: [(&str, &str); 10] = [
        ("156", "China"),
        ("410", "Korea"),
        ("392", "Japan"),
        ("643", "Russia"),
        ("276", "Germany"),
        ("250", "France"),
        ("528", "Netherlands"),
        ("203", "Czechia"),
        ("356", "India"),
        ("784", "UAE"),
    ];
    if oid.starts_with("0.4.0.127.0.7.") {
        return Some("Germany");
    }
    let rest = oid.strip_prefix("1.2.").or_else(|| oid.strip_prefix("2.16."))?;
    let number = rest.split('.').next()?;
    NATIONS.iter().find(|(code, _)| *code == number).map(|(_, nation)| *nation)
}

/// What a size measures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sized {
    /// A signature public key.
    Key,
    Signature,
    /// A key exchange value: a KEM public key or ciphertext, or a classical share.
    Share,
}

/// Larger than any elliptic-curve value of its kind. Finite-field and RSA
/// values are larger too, but their identifiers are well known and never
/// reach this check.
pub fn post_quantum_sized(what: Sized, bytes: u64) -> bool {
    match what {
        // P-521 uncompressed point.
        Sized::Key | Sized::Share => bytes > 133,
        // DER ECDSA signature on P-521.
        Sized::Signature => bytes > 141,
    }
}

/// The size of an RSA value: a signature of a 1024 to 8192-bit key, or a
/// DER RSAPublicKey with the usual exponent. An unknown OID with such a
/// size is more likely an RSA variant than a post-quantum algorithm.
pub fn rsa_sized(what: Sized, bytes: u64) -> bool {
    match what {
        Sized::Key => matches!(bytes, 140 | 270 | 398 | 526 | 1038),
        Sized::Signature => matches!(bytes, 128 | 256 | 384 | 512 | 1024),
        Sized::Share => false,
    }
}

/// One parameter set of the size table.
#[derive(Debug)]
pub struct SizeRow {
    pub algorithm: String,
    pub parameter_set: String,
    pub origin: String,
    /// `signature` or `kem`.
    pub kind: String,
    pub public_key: u64,
    /// The signature, or the ciphertext of a KEM.
    pub other: u64,
    /// True when signatures vary in length and `other` is the maximum.
    pub variable: bool,
    pub source: String,
}

pub struct Sizes {
    rows: Vec<SizeRow>,
}

static BUILTIN: LazyLock<Sizes> = LazyLock::new(|| Sizes::parse(BUILTIN_SIZES).expect("built-in size table parses"));

/// Sizes of the classical share of a hybrid: none, X25519, X448, and the
/// uncompressed points of P-256, P-384 and P-521.
const CLASSICAL_SHARES: [(u64, &str); 6] = [(0, ""), (32, "X25519"), (56, "X448"), (65, "P-256"), (97, "P-384"), (133, "P-521")];

impl Sizes {
    pub fn builtin() -> &'static Sizes {
        &BUILTIN
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Parses the CSV. Lines starting with `#` are comments. Columns:
    /// algorithm, parameter_set, origin, kind, public_key_bytes,
    /// signature_or_ciphertext_bytes, size (`fixed` or `max`), source.
    pub fn parse(text: &str) -> Result<Sizes, String> {
        let mut rows = Vec::new();
        let mut lines = text.lines().enumerate().filter(|(_, l)| !l.starts_with('#') && !l.trim().is_empty());
        lines.next().ok_or("empty size table")?;
        for (number, line) in lines {
            let fields: Vec<&str> = line.trim_end_matches('\r').split(',').map(str::trim).collect();
            let [algorithm, parameter_set, origin, kind, public_key, other, size, source] = fields[..] else {
                return Err(format!("line {}: expected 8 columns", number + 1));
            };
            if !matches!(kind, "signature" | "kem") || !matches!(size, "fixed" | "max") {
                return Err(format!("line {}: kind is signature or kem, size is fixed or max", number + 1));
            }
            let parse = |text: &str| text.parse::<u64>().map_err(|_| format!("line {}: {text} is not a size", number + 1));
            rows.push(SizeRow {
                algorithm: algorithm.to_string(),
                parameter_set: parameter_set.to_string(),
                origin: origin.to_string(),
                kind: kind.to_string(),
                public_key: parse(public_key)?,
                other: parse(other)?,
                variable: size == "max",
                source: source.to_string(),
            });
        }
        Ok(Sizes { rows })
    }

    /// Parameter sets whose sizes match what was seen. `key` is a signature
    /// public key or the client's key exchange value, `other` a signature or
    /// the server's key exchange value; 0 means not seen. A key exchange also
    /// matches as a hybrid, with a classical share next to the KEM value.
    pub fn candidates(&self, signature: bool, key: u64, other: u64) -> Vec<String> {
        if key == 0 && other == 0 {
            return Vec::new();
        }
        // (exact, name): a signature under a variable-length maximum is a looser match.
        let mut found: Vec<(bool, String)> = Vec::new();
        for row in self.rows.iter().filter(|r| (r.kind == "signature") == signature) {
            if signature {
                let exact = other == 0 || other == row.other;
                // A variable-length signature is at most 20% under its maximum.
                let under = row.variable && other < row.other && other * 10 >= row.other * 8;
                if (key == 0 || key == row.public_key) && (exact || under) {
                    found.push((exact, row.parameter_set.clone()));
                }
                continue;
            }
            for (classical, partner) in CLASSICAL_SHARES {
                if (key == 0 || key == row.public_key + classical) && (other == 0 || other == row.other + classical) {
                    let name = if partner.is_empty() { row.parameter_set.clone() } else { format!("{} + {partner}", row.parameter_set) };
                    found.push((true, name));
                }
            }
        }
        // Exact matches, when there are any, push the looser ones out.
        let exact = found.iter().any(|(exact, _)| *exact);
        found.into_iter().filter(|(e, _)| *e || !exact).map(|(_, name)| name).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classical_and_private_code_points() {
        assert!(grease(0x0A0A) && grease(0xFAFA) && !grease(0x0A1A) && !grease(0x11EC));
        assert!(classical_code(Protocol::TlsGroup, 29) && classical_code(Protocol::TlsGroup, 257));
        assert!(!classical_code(Protocol::TlsGroup, 0x11EC) && !classical_code(Protocol::TlsGroup, 0xFE42));
        assert!(classical_code(Protocol::TlsSigscheme, 0x0403) && classical_code(Protocol::TlsSigscheme, 0x0807));
        assert!(!classical_code(Protocol::TlsSigscheme, 0x0905) && !classical_code(Protocol::TlsSigscheme, 0xFEA0));
        assert!(private_use(Protocol::TlsSigscheme, 0xFEA0) && private_use(Protocol::TlsGroup, 0xFE42));
        assert!(!private_use(Protocol::TlsGroup, 0x11EC) && private_use(Protocol::DnssecAlg, 254));
    }

    #[test]
    fn ssh_names_and_arcs() {
        assert!(classical_ssh(Protocol::SshKex, "curve25519-sha256@libssh.org"));
        assert!(classical_ssh(Protocol::SshKex, "kex-strict-c-v00@openssh.com"));
        assert!(!classical_ssh(Protocol::SshKex, "smaug-t1-x25519-sha256@example.kr"));
        assert!(classical_ssh(Protocol::SshKex, "Algorithm negotiation failed"));
        assert!(classical_ssh(Protocol::SshHostkey, "rsa-sha2-512-cert-v01@openssh.com"));
        assert!(!classical_ssh(Protocol::SshHostkey, "ssh-haetae2@example.kr"));
        assert_eq!(national_arc("1.2.410.200004.1.100"), Some("Korea"));
        assert_eq!(national_arc("1.2.156.10197.1.301"), Some("China"));
        assert_eq!(national_arc("1.2.840.10045.2.1"), None);
        assert_eq!(national_arc("2.16.840.1.101.3.4.3.17"), None);
        assert_eq!(national_arc("1.2.643.7.1.1.3.2"), Some("Russia"));
        assert_eq!(national_arc("0.4.0.127.0.7.1.1.4.1.3"), Some("Germany"));
        assert_eq!(national_arc("2.16.356.100.2"), Some("India"));
        assert_eq!(national_arc("1.2.1560.1"), None);
    }

    #[test]
    fn sizes_name_candidates() {
        let sizes = Sizes::parse(
            "algorithm,parameter_set,origin,kind,public_key_bytes,signature_or_ciphertext_bytes,size,source\n\
             ML-DSA,ML-DSA-65,NIST,signature,1952,3309,fixed,https://example.org\n\
             Falcon,Falcon-512,NIST,signature,897,752,max,https://example.org\n\
             ML-KEM,ML-KEM-768,NIST,kem,1184,1088,fixed,https://example.org\n",
        )
        .unwrap();
        assert_eq!(sizes.candidates(true, 1952, 3309), ["ML-DSA-65"]);
        assert_eq!(sizes.candidates(true, 0, 3309), ["ML-DSA-65"]);
        assert_eq!(sizes.candidates(true, 897, 690), ["Falcon-512"]);
        assert!(sizes.candidates(true, 897, 300).is_empty());
        assert_eq!(sizes.candidates(false, 1216, 1120), ["ML-KEM-768 + X25519"]);
        assert_eq!(sizes.candidates(false, 1184, 0), ["ML-KEM-768"]);
        assert!(sizes.candidates(false, 0, 0).is_empty());
        assert!(post_quantum_sized(Sized::Share, 1216) && !post_quantum_sized(Sized::Share, 65));
        assert!(post_quantum_sized(Sized::Signature, 666) && !post_quantum_sized(Sized::Signature, 139));
        assert!(rsa_sized(Sized::Signature, 256) && rsa_sized(Sized::Key, 270) && !rsa_sized(Sized::Signature, 2420));
    }

    #[test]
    fn the_built_in_table_parses() {
        assert!(!Sizes::builtin().is_empty());
    }
}
