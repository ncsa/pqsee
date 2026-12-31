//! The transition priority of an algorithm, from the U.S. guidance of December 30, 2026.
//!
//! The priority is separate from the PQC counts, which it never changes. The rules
//! for traditional algorithms are in `data/transition-rules.csv`; what is
//! post-quantum comes from the label catalog and `data/pqc-identifiers.csv`.

use std::sync::LazyLock;

use crate::catalog::{CATALOG, FAILED, MISSING, UNLISTED};
use crate::identifiers::{Catalog, Identifier, Protocol};
use crate::json::Val;

/// The date of the guidance behind the rules. NIST revises its dates.
pub const RULES_DATE: &str = "2026-12-30";

/// What PQSee does not read, for the printed summary.
pub const NOT_CHECKED: &str = "PQSee reads VPN key exchanges only for IKEv2 and WireGuard, with --extended. It does not read IKEv1 or detect pairing-based cryptography.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// Disallowed now, or named as most vulnerable.
    Immediate,
    /// Deprecated now and disallowed after 2027.
    Quick,
    /// Acceptable through 2028.
    After2028,
    /// The record lacks the key size or curve that decides, or no rule lists the algorithm.
    Undetermined,
    /// Post-quantum or hybrid, without an algorithm that NIST has standardized.
    PqcNotNist,
    Pqc,
}

impl Priority {
    pub const ALL: [Priority; 6] =
        [Priority::Immediate, Priority::Quick, Priority::After2028, Priority::Undetermined, Priority::PqcNotNist, Priority::Pqc];

    /// The value in CSVs.
    pub fn name(self) -> &'static str {
        match self {
            Priority::Immediate => "mitigate-immediately",
            Priority::Quick => "transition-quickly",
            Priority::After2028 => "deprecated-after-2028",
            Priority::Undetermined => "not-determined",
            Priority::PqcNotNist => "post-quantum-not-nist",
            Priority::Pqc => "post-quantum",
        }
    }

    /// The words in the printed summary.
    pub fn title(self) -> &'static str {
        match self {
            Priority::Immediate => "Mitigate immediately",
            Priority::Quick => "Transition quickly",
            Priority::After2028 => "Deprecated after 2028",
            Priority::Undetermined => "Not determined",
            Priority::PqcNotNist => "PQC, not a NIST standard",
            Priority::Pqc => "Post-quantum",
        }
    }

    /// At most 10 characters, for the columns of the live view.
    pub fn short(self) -> &'static str {
        match self {
            Priority::Immediate => "immediate",
            Priority::Quick => "quickly",
            Priority::After2028 => "after 2028",
            Priority::Undetermined => "?",
            Priority::PqcNotNist => "not NIST",
            Priority::Pqc => "-",
        }
    }

    pub fn is_post_quantum(self) -> bool {
        matches!(self, Priority::Pqc | Priority::PqcNotNist)
    }

    fn parse(text: &str) -> Option<Priority> {
        Priority::ALL.into_iter().find(|p| p.name() == text)
    }
}

struct Rule {
    field: &'static str,
    /// The name, with `*` for any text.
    name: &'static str,
    priority: Priority,
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let rows = include_str!("../data/transition-rules.csv").lines().filter(|line| !line.starts_with('#') && !line.is_empty());
    rows.skip(1)
        .map(|line| {
            let mut cells = line.split(',');
            let mut cell = || cells.next().expect("four columns");
            let (field, name) = (cell(), cell());
            Rule { field, name, priority: Priority::parse(cell()).expect("a known priority") }
        })
        .collect()
});

fn matches(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = text.strip_prefix(first) else { return false };
    if !pattern.contains('*') {
        return rest.is_empty();
    }
    let mut parts: Vec<&str> = parts.collect();
    let last = parts.pop().unwrap_or("");
    for part in parts {
        let Some(at) = rest.find(part) else { return false };
        rest = &rest[at + part.len()..];
    }
    rest.ends_with(last)
}

fn rule(field: &str, value: &str) -> Option<&'static Rule> {
    RULES.iter().find(|rule| rule.field == field && matches(rule.name, value))
}

/// An algorithm as reports may print it: a name of the rules or the catalogs, never the text of a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Verdict {
    pub priority: Priority,
    pub label: &'static str,
}

/// The priority of a post-quantum entry.
pub fn endorsed(id: &Identifier) -> Priority {
    if id.endorsed_by.iter().any(|program| program == "NIST") { Priority::Pqc } else { Priority::PqcNotNist }
}

/// The entry of the built-in identifier catalog for a logged value, post-quantum or classical.
pub fn identifier(field: &str, value: &str) -> Option<&'static Identifier> {
    identifier_in(Catalog::builtin(), field, value)
}

/// As [`identifier`], in the given catalog.
pub fn identifier_in<'a>(catalog: &'a Catalog, field: &str, value: &str) -> Option<&'a Identifier> {
    match field {
        "curve" => match value.strip_prefix("unknown-") {
            Some(code) => catalog.code(Protocol::TlsGroup, code.parse().ok()?),
            None => catalog.name(Protocol::TlsGroup, value),
        },
        "kex_alg" => catalog.name(Protocol::SshKex, value),
        "host_key_alg" => catalog.name(Protocol::SshHostkey, value),
        "ike" => catalog.name(Protocol::IkeKe, value),
        "certificate.key_alg" | "certificate.sig_alg" => {
            catalog.oid(value).or_else(|| catalog.name(Protocol::X509Oid, value))
        }
        _ => None,
    }
}

/// The TLS group behind Zeek's `unknown-N`, which its versions write for different numbers.
pub(crate) fn group_code(name: &str) -> Option<u16> {
    let digits = name.strip_prefix("unknown-")?;
    if digits.bytes().all(|b| b.is_ascii_digit()) { digits.parse().ok() } else { None }
}

/// Whether the built-in catalog knows a value as post-quantum.
pub fn known_post_quantum(field: &str, value: &str) -> bool {
    catalogued(field, value).is_some()
}

fn catalogued(field: &str, value: &str) -> Option<&'static Identifier> {
    identifier(field, value).filter(|id| id.is_post_quantum())
}

/// The verdict on a logged algorithm name, or `None` where the record names none.
pub fn classify(field: &str, value: &str) -> Option<Verdict> {
    classify_entry(identifier(field, value), field, value)
}

/// As [`classify`], with the entry that the catalog of the run has for the record: by the number or the
/// OID if the log has one, else by the name. Post-quantum is what that catalog or the fixed labels of
/// the default counts say, as in the summary.
pub fn classify_entry(entry: Option<&'static Identifier>, field: &str, value: &str) -> Option<Verdict> {
    if value.is_empty() || value == "-" || value == MISSING || value == FAILED {
        return None;
    }
    let verdict = |id: &'static Identifier| Some(Verdict { priority: endorsed(id), label: &id.name });
    if let Some(id) = entry.filter(|id| id.is_post_quantum()) {
        return verdict(id);
    }
    let listed = CATALOG.field(field).and_then(|labels| labels.get_key_value(value));
    // The given catalog lacks what the built-in one has.
    if let Some(id) = catalogued(field, value) {
        let counted = listed.is_some_and(|(_, pqc)| *pqc);
        return if counted { verdict(id) } else { Some(Verdict { priority: Priority::Undetermined, label: UNLISTED }) };
    }
    if let Some((label, true)) = listed {
        // The labels that the identifier catalog lacks: aliases of the NIST signatures, and others.
        let low = label.to_lowercase();
        let nist = ["mldsa", "ml-dsa", "slh-dsa", "ml-kem", "mlkem"].iter().any(|name| low.contains(name));
        return Some(Verdict { priority: if nist { Priority::Pqc } else { Priority::PqcNotNist }, label });
    }
    Some(match rule(field, value) {
        Some(rule) => Verdict { priority: rule.priority, label: listed.map_or(rule.name, |(label, _)| *label) },
        None => Verdict { priority: Priority::Undetermined, label: UNLISTED },
    })
}

/// The verdict on a certificate's public key. The curve or the key size decides,
/// and `certificate.key_alg` alone shows neither. `entry`: as in [`classify_entry`].
pub fn certificate_key(entry: Option<&'static Identifier>, key_alg: &str, key_type: &str, curve: &str, bits: Option<i128>) -> Option<Verdict> {
    let verdict = |priority, label| Some(Verdict { priority, label });
    // Zeek writes "-" for a field that is not set. A named curve has a known size.
    let curve = if curve == "-" { "" } else { curve };
    let bits = bits.or_else(|| crate::capture::x509::curve_bits(curve).map(i128::from));
    match key_alg {
        "id-ecPublicKey" => match (curve, bits) {
            _ if key_type == "SM2" => verdict(Priority::Quick, "EC SM2"),
            ("prime256v1" | "secp256r1", _) => verdict(Priority::Quick, "EC P-256"),
            ("secp384r1", _) => verdict(Priority::After2028, "EC P-384"),
            ("secp521r1", _) => verdict(Priority::After2028, "EC P-521"),
            // NIST disallows curves with an order under 224 bits.
            (_, Some(bits)) if bits > 0 && bits < 224 => verdict(Priority::Immediate, "EC under 224 bits"),
            ("", _) => verdict(Priority::Undetermined, "EC, curve not logged"),
            _ => verdict(Priority::Quick, "EC, other curve"),
        },
        "rsaEncryption" | "rsassaPss" => match bits {
            Some(bits) if bits >= 2048 => verdict(Priority::After2028, "RSA 2048 bits or more"),
            Some(bits) if bits > 0 => verdict(Priority::Immediate, "RSA under 2048 bits"),
            _ => verdict(Priority::Undetermined, "RSA, size not logged"),
        },
        "ED25519" => verdict(Priority::Quick, "Ed25519"),
        "ED448" => verdict(Priority::Quick, "Ed448"),
        _ if key_type == "dsa" || key_alg.starts_with("dsaEncryption") => verdict(Priority::Immediate, "DSA"),
        _ => classify_entry(entry, "certificate.key_alg", key_alg),
    }
}

/// As [`certificate_key`], from the fields of an x509 log record.
pub fn certificate_key_fields(entry: Option<&'static Identifier>, fields: &[Option<Val>; 4]) -> Option<Verdict> {
    let text = |i: usize| fields[i].as_ref().and_then(Val::as_str).unwrap_or("");
    certificate_key(entry, text(0), text(1), text(2), fields[3].as_ref().and_then(Val::as_int))
}

/// The traditional algorithm behind a logged name, one for all protocols: `curve25519-sha256` in SSH
/// and `x25519` in TLS are both X25519. A record that hides the size or the curve says so.
fn primitive(priority: Priority, name: &str) -> &'static str {
    let name = name.to_ascii_lowercase();
    // IKEv2 writes "ecp256", which is also a part of "secp256k1".
    let has = |parts: &[&str]| parts.iter().any(|part| if part.starts_with("ecp") { name.starts_with(part) } else { name.contains(part) });
    let sized = |small, large, unknown| match priority {
        Priority::Immediate => small,
        Priority::After2028 => large,
        _ => unknown,
    };
    if has(&["ed25519"]) {
        "Ed25519"
    } else if has(&["25519"]) {
        "X25519"
    } else if has(&["ed448"]) {
        "Ed448"
    } else if has(&["x448", "curve448"]) {
        "X448"
    } else if has(&["brainpool"]) || name.starts_with("ecp") && name.ends_with("bp") {
        "Brainpool curves"
    } else if has(&["sm2"]) {
        "SM2"
    } else if name.starts_with("gc256") || name.starts_with("gc512") || has(&["gost"]) {
        "GOST curves"
    } else if has(&["nistp256", "secp256r1", "prime256v1", "p-256", "ecdsap256", "ecp256"]) {
        "P-256"
    } else if has(&["nistp384", "secp384r1", "p-384", "ecdsap384", "ecp384"]) {
        "P-384"
    } else if has(&["nistp521", "secp521r1", "p-521", "ecp521"]) {
        "P-521"
    } else if has(&["rsa"]) {
        sized("RSA under 2048", "RSA 2048+", "RSA")
    } else if has(&["diffie-hellman", "ffdhe", "gss-group", "gss-gex", "modp"]) {
        // RFC 5114 groups of 2,048 bits, weak for their subgroup.
        let small = if name.starts_with("modp2048s") { "DH small subgroup" } else { "DH under 2048" };
        sized(small, "DH 2048+", "DH")
    } else if name.starts_with("dsa") {
        // Before the curves: DNSSEC has "DSA-NSEC3-SHA1".
        "DSA"
    } else if has(&["ecdsa", "ec"]) {
        // "sect" and "secp" are the other named curves.
        sized("Curves under 224", "Other curves", if priority == Priority::Quick { "Other curves" } else { "ECDSA" })
    } else if has(&["dsa", "dss"]) {
        "DSA"
    } else {
        "Other"
    }
}

/// The priority and the algorithm of a traditional name in a log field, for the groups of the live
/// view. `None` for a post-quantum algorithm and for a name that no rule lists.
pub fn traditional(field: &str, value: &str) -> Option<(Priority, &'static str)> {
    // The rules cover the log fields. TLS 1.2 signature schemes name a hash with RSA or ECDSA, but not the size or curve.
    let priority = match field {
        "signature_scheme" => match value {
            "ed25519" | "ed448" => Priority::Quick,
            _ if value.contains("brainpool") || value.starts_with("sm2") => Priority::Quick,
            _ if value.starts_with("dsa_") => Priority::Immediate,
            _ if value.starts_with("rsa_") => Priority::Undetermined,
            _ if value.starts_with("ecdsa_") => return Some((Priority::Undetermined, "ECDSA")),
            _ => return None,
        },
        _ if catalogued(field, value).is_some() => return None,
        _ => rule(field, value)?.priority,
    };
    Some((priority, primitive(priority, value)))
}

/// As [`traditional`], for a certificate's public key, which its curve or size decides.
pub fn traditional_key(key_alg: &str, key_type: &str, curve: &str, bits: Option<i128>) -> Option<(Priority, &'static str)> {
    let verdict = certificate_key(identifier("certificate.key_alg", key_alg), key_alg, key_type, curve, bits)?;
    let listed = !matches!(verdict.priority, Priority::Pqc | Priority::PqcNotNist) && verdict.label != UNLISTED;
    listed.then(|| (verdict.priority, primitive(verdict.priority, verdict.label)))
}

/// The priority of a name that the live view shows, whichever protocol it is from, by the catalog of
/// the run. What only the built-in catalog has is unlisted, so it has none.
pub fn of_name(catalog: &'static Catalog, name: &str) -> Option<Priority> {
    const FIELDS: [&str; 6] = ["curve", "kex_alg", "host_key_alg", "certificate.sig_alg", "dnssec", "ike"];
    let known = |catalog: &'static Catalog| {
        let named = FIELDS.iter().find_map(|field| identifier_in(catalog, field, name).filter(|id| id.is_post_quantum()));
        named.or_else(|| catalog.entries().find(|id| id.is_post_quantum() && id.name == name))
    };
    if let Some(id) = known(catalog) {
        return Some(endorsed(id));
    }
    // A rule for its traditional part can fit the name, as ssh-ed25519* does ssh-ed25519-ml-dsa-65.
    if known(Catalog::builtin()).is_some() {
        return None;
    }
    if let Some(curve) = name.strip_prefix("id-ecPublicKey ") {
        return certificate_key(None, "id-ecPublicKey", "", curve, None).map(|v| v.priority);
    }
    // The rules have no TLS 1.2 signature schemes.
    let scheme = || traditional("signature_scheme", name).map(|(priority, _)| priority);
    FIELDS.iter().find_map(|field| rule(field, name)).map(|rule| rule.priority).or_else(scheme)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(field: &str, value: &str) -> &'static str {
        classify(field, value).map_or("none", |v| v.priority.name())
    }

    #[test]
    fn what_the_catalog_of_the_run_lacks_has_no_priority() {
        let other: &'static Catalog = Box::leak(Box::new(Catalog::parse("protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n\
            tls-group,0xfeff,ExampleKEM,,Example,kem,Example,experimental,,local\n").unwrap()));
        for id in Catalog::builtin().entries().filter(|id| id.is_post_quantum()) {
            assert!(of_name(Catalog::builtin(), &id.name).is_some_and(Priority::is_post_quantum), "{}", id.name);
            assert_eq!(of_name(other, &id.name), None, "{}", id.name);
        }
        assert_eq!(of_name(other, "ExampleKEM"), Some(Priority::PqcNotNist));
    }

    #[test]
    fn traditional_algorithms_follow_the_guidance() {
        for (field, value, priority) in [
            ("curve", "x25519", "transition-quickly"),
            ("curve", "secp256r1", "transition-quickly"),
            ("curve", "secp384r1", "deprecated-after-2028"),
            ("curve", "ffdhe2048", "deprecated-after-2028"),
            ("curve", "secp192r1", "mitigate-immediately"),
            ("curve", "sect163k1", "mitigate-immediately"),
            ("curve", "sect571r1", "transition-quickly"),
            ("kex_alg", "curve25519-sha256@libssh.org", "transition-quickly"),
            ("kex_alg", "diffie-hellman-group1-sha1", "mitigate-immediately"),
            ("kex_alg", "diffie-hellman-group14-sha256", "deprecated-after-2028"),
            ("kex_alg", "diffie-hellman-group-exchange-sha256", "not-determined"),
            ("host_key_alg", "ssh-dss", "mitigate-immediately"),
            ("host_key_alg", "ssh-ed25519-cert-v01@openssh.com", "transition-quickly"),
            ("host_key_alg", "ecdsa-sha2-nistp521", "deprecated-after-2028"),
            ("host_key_alg", "rsa-sha2-512", "not-determined"),
            ("certificate.sig_alg", "dsa_with_SHA256", "mitigate-immediately"),
            ("certificate.sig_alg", "sha256WithRSAEncryption", "not-determined"),
        ] {
            assert_eq!(of(field, value), priority, "{field} {value}");
        }
        assert_eq!(of("curve", "-"), "none");
        assert_eq!(of("kex_alg", FAILED), "none");
    }

    #[test]
    fn a_curve_name_alone_shows_a_small_curve() {
        for (curve, priority) in [
            ("prime192v1", Priority::Immediate),
            ("secp160r1", Priority::Immediate),
            ("sect163k1", Priority::Immediate),
            ("wap-wsg-idm-ecid-wtls1", Priority::Immediate),
            ("secp224r1", Priority::Quick),
            ("prime256v1", Priority::Quick),
            ("secp384r1", Priority::After2028),
            ("-", Priority::Undetermined),
            ("", Priority::Undetermined),
        ] {
            assert_eq!(certificate_key(None, "id-ecPublicKey", "ecdsa", curve, None).unwrap().priority, priority, "{curve}");
        }
        assert_eq!(of_name(Catalog::builtin(), "id-ecPublicKey prime192v1"), Some(Priority::Immediate));
    }

    #[test]
    fn hybrids_need_a_nist_component() {
        for (field, value) in [
            ("curve", "X25519MLKEM768"),
            ("curve", "unknown-4588"),
            ("kex_alg", "mlkem768x25519-sha256"),
            ("host_key_alg", "ssh-mldsa44-ed25519@openssh.com"),
            ("certificate.sig_alg", "ML-DSA-65"),
        ] {
            assert_eq!(of(field, value), "post-quantum", "{value}");
        }
        for (field, value) in [
            ("kex_alg", "sntrup761x25519-sha512@openssh.com"),
            ("kex_alg", "sntrup761x25519-sha512"),
            ("curve", "X25519Kyber768Draft00"),
            ("curve", "CECPQ2"),
            ("host_key_alg", "ssh-falcon512"),
        ] {
            assert_eq!(of(field, value), "post-quantum-not-nist", "{value}");
        }
    }

    /// The priority never contradicts the PQC counts.
    #[test]
    fn labels_agree_with_the_pqc_catalog() {
        for field in crate::catalog::FIELDS.into_iter().filter(|f| !["version", "cipher", "cipher_alg", "certificate.key_alg"].contains(f)) {
            for (label, pqc) in CATALOG.field(field).unwrap() {
                let verdict = classify(field, label).unwrap();
                assert_eq!(*pqc, matches!(verdict.priority, Priority::Pqc | Priority::PqcNotNist), "{field} {label}");
                assert_ne!(verdict.label, UNLISTED, "{field} {label} has no rule");
            }
        }
    }

    #[test]
    fn certificate_keys_split_by_curve_and_size() {
        let of = |alg, kind, curve, bits| certificate_key(None, alg, kind, curve, bits).map(|v| (v.priority, v.label));
        assert_eq!(of("id-ecPublicKey", "ecdsa", "prime256v1", Some(256)), Some((Priority::Quick, "EC P-256")));
        assert_eq!(of("id-ecPublicKey", "ecdsa", "secp384r1", Some(384)), Some((Priority::After2028, "EC P-384")));
        assert_eq!(of("id-ecPublicKey", "ecdsa", "prime192v1", Some(192)), Some((Priority::Immediate, "EC under 224 bits")));
        assert_eq!(of("id-ecPublicKey", "ecdsa", "brainpoolP384r1", Some(384)), Some((Priority::Quick, "EC, other curve")));
        assert_eq!(of("id-ecPublicKey", "", "", None), Some((Priority::Undetermined, "EC, curve not logged")));
        assert_eq!(of("rsaEncryption", "rsa", "", Some(2048)), Some((Priority::After2028, "RSA 2048 bits or more")));
        assert_eq!(of("rsaEncryption", "rsa", "", Some(1024)), Some((Priority::Immediate, "RSA under 2048 bits")));
        assert_eq!(of("dsaEncryption", "dsa", "", Some(2048)), Some((Priority::Immediate, "DSA")));
        assert_eq!(of("ML-DSA-65", "", "", None).map(|v| v.0), Some(Priority::Pqc));
        assert_eq!(of("", "", "", None), None);
    }

    #[test]
    fn the_live_view_counts_one_algorithm_across_protocols() {
        use Priority::*;
        for (field, value, expected) in [
            ("curve", "x25519", Some((Quick, "X25519"))),
            ("kex_alg", "curve25519-sha256@libssh.org", Some((Quick, "X25519"))),
            ("host_key_alg", "ssh-ed25519", Some((Quick, "Ed25519"))),
            ("dnssec", "ECDSAP256SHA256", Some((Quick, "P-256"))),
            ("host_key_alg", "ecdsa-sha2-nistp256", Some((Quick, "P-256"))),
            ("curve", "brainpoolP256r1", Some((Quick, "Brainpool curves"))),
            ("curve", "curveSM2", Some((Quick, "SM2"))),
            ("curve", "secp256k1", Some((Quick, "Other curves"))),
            ("curve", "sect163k1", Some((Immediate, "Curves under 224"))),
            ("curve", "secp384r1", Some((After2028, "P-384"))),
            ("curve", "ffdhe2048", Some((After2028, "DH 2048+"))),
            ("kex_alg", "diffie-hellman-group1-sha1", Some((Immediate, "DH under 2048"))),
            ("ike", "modp1024s160", Some((Immediate, "DH under 2048"))),
            ("ike", "modp2048s224", Some((Immediate, "DH small subgroup"))),
            ("ike", "modp2048s256", Some((Immediate, "DH small subgroup"))),
            ("ike", "modp2048", Some((After2028, "DH 2048+"))),
            ("kex_alg", "diffie-hellman-group-exchange-sha256", Some((Undetermined, "DH"))),
            ("host_key_alg", "ssh-dss", Some((Immediate, "DSA"))),
            ("host_key_alg", "rsa-sha2-512", Some((Undetermined, "RSA"))),
            ("certificate.sig_alg", "sha256WithRSAEncryption", Some((Undetermined, "RSA"))),
            ("certificate.sig_alg", "ecdsa-with-SHA256", Some((Undetermined, "ECDSA"))),
            ("signature_scheme", "ecdsa_secp256r1_sha256", Some((Undetermined, "ECDSA"))),
            ("signature_scheme", "rsa_pss_rsae_sha256", Some((Undetermined, "RSA"))),
            ("dnssec", "ED25519", Some((Quick, "Ed25519"))),
            ("dnssec", "ED448", Some((Quick, "Ed448"))),
            ("dnssec", "SM2SM3", Some((Quick, "SM2"))),
            ("dnssec", "ECC-GOST12", Some((Quick, "GOST curves"))),
            ("dnssec", "ECDSAP256SHA256", Some((Quick, "P-256"))),
            ("dnssec", "DSA-NSEC3-SHA1", Some((Immediate, "DSA"))),
            ("dnssec", "PRIVATEOID", None),
            ("curve", "X25519MLKEM768", None),
            ("curve", "curveSM2MLKEM768", None),
            ("kex_alg", "sntrup761x25519-sha512", None),
            ("curve", "secret-name", None),
        ] {
            assert_eq!(traditional(field, value), expected, "{field} {value}");
        }
        let key = |alg, kind, curve, bits| traditional_key(alg, kind, curve, bits);
        assert_eq!(key("rsaEncryption", "rsa", "", Some(1024)), Some((Immediate, "RSA under 2048")));
        assert_eq!(key("rsaEncryption", "rsa", "", Some(4096)), Some((After2028, "RSA 2048+")));
        assert_eq!(key("rsaEncryption", "", "", None), Some((Undetermined, "RSA")));
        assert_eq!(key("id-ecPublicKey", "ecdsa", "prime256v1", Some(256)), Some((Quick, "P-256")));
        assert_eq!(key("id-ecPublicKey", "ecdsa", "prime192v1", Some(192)), Some((Immediate, "Curves under 224")));
        assert_eq!(key("id-ecPublicKey", "", "", None), Some((Undetermined, "ECDSA")));
        assert_eq!(key("dsaEncryption", "dsa", "", Some(2048)), Some((Immediate, "DSA")));
        assert_eq!(key("ML-DSA-65", "", "", None), None);
        // Each rule has a group and a name of its own.
        for r in RULES.iter() {
            assert_ne!(primitive(r.priority, r.name), "Other", "{}", r.name);
        }
    }

    /// Text from a log never becomes a label.
    #[test]
    fn labels_come_from_the_tables() {
        assert_eq!(classify("kex_alg", "secret-name@example.org").unwrap().label, UNLISTED);
        assert_eq!(classify("host_key_alg", "ssh-dss-cert-v01@example.org").unwrap().label, "ssh-dss*");
        assert_eq!(certificate_key(None, "id-ecPublicKey", "ecdsa", "private-curve", Some(256)).unwrap().label, "EC, other curve");
    }

    #[test]
    fn rules_are_well_formed() {
        assert!(RULES.iter().all(|r| !matches!(r.priority, Priority::Pqc | Priority::PqcNotNist)));
        assert!(Priority::ALL.iter().all(|p| p.short().len() <= 10));
        let text = include_str!("../data/transition-rules.csv");
        assert!(text.lines().filter(|l| !l.starts_with('#')).skip(1).all(|l| l.split(',').count() == 4 && l.split(',').all(|c| !c.is_empty())));
        assert!(matches("sha*WithRSA*", "sha256WithRSAEncryption") && !matches("dsa", "dsaX") && !matches("ssh-dss*", "ssh-rsa"));
    }
}
