//! Short display names for the two parts of a catalog identifier.
//! Only split entries classified as hybrid or composite in the catalog of the run.
use crate::identifiers::{Catalog, Identifier};
use std::collections::HashMap;

type Parts = (&'static str, &'static str);

pub(super) const TYPES: [(&str, &str); 6] = [
    ("kem", "KEM"),
    ("hybrid-kem", "Hybrid KEM"),
    ("signature", "Signature"),
    ("hybrid-signature", "Hybrid sig."),
    ("composite-signature", "Composite"),
    ("stateful-signature", "Stateful sig"),
];

/// The type and the parts of each post-quantum algorithm of a catalog, by its name there.
pub(super) struct Names(HashMap<&'static str, (&'static str, Parts)>);

impl Names {
    pub(super) fn new(catalog: &'static Catalog) -> Self {
        let entries = catalog.entries().filter(|id| id.is_post_quantum());
        Names(entries.map(|id| {
            let label = TYPES
                .iter()
                .find(|(kind, _)| *kind == id.kind)
                .map_or("?", |(_, label)| *label);
            (id.name.as_str(), (label, components(id)))
        }).collect())
    }

    pub(super) fn lookup(&self, name: &'static str) -> (&'static str, Parts) {
        self.0.get(name).copied().unwrap_or(("?", ("?", name)))
    }
}

fn components(id: &'static Identifier) -> Parts {
    if !matches!(
        id.kind.as_str(),
        "hybrid-kem" | "hybrid-signature" | "composite-signature"
    ) {
        return ("-", &id.name);
    }
    // A custom catalog can leave the family empty.
    if id.family.is_empty() {
        return ("-", &id.name);
    }
    // Some experimental code points have conflicting assignments.
    if id.name.contains(" / ") {
        return ("?", "?");
    }
    match id.name.as_str() {
        "X-Wing" => return ("X25519", "ML-KEM-768"),
        "CECPQ2" | "TLS_CECPQ1_*" => return ("X25519", &id.family),
        _ => {}
    }
    let name = id.name.to_ascii_lowercase().replace(['-', '_'], "");
    let lookup = |tokens: &[(&str, &'static str)]| {
        tokens
            .iter()
            .find_map(|&(key, label)| name.contains(key).then_some(label))
    };
    let classical = lookup(&[
        ("x25519", "X25519"),
        ("x448", "X448"),
        ("ed25519", "Ed25519"),
        ("ed448", "Ed448"),
        ("rsa2048", "RSA-2048"),
        ("rsa3072", "RSA-3072"),
        ("rsa4096", "RSA-4096"),
        ("brainpoolp256", "BP-256"),
        ("brainpoolp384", "BP-384"),
        ("brainpoolp512", "BP-512"),
        ("bp256", "BP-256"),
        ("bp384", "BP-384"),
        ("bp512", "BP-512"),
        // Before the short names: the "p256" in scloudp256aesnistp521 is a part of SCloud+.
        ("nistp256", "P-256"),
        ("nistp384", "P-384"),
        ("nistp521", "P-521"),
        ("p256", "P-256"),
        ("p384", "P-384"),
        ("p521", "P-521"),
        // Before the JOSE names: "es256" is also in aes256. These suites do not fix the curve.
        ("ecdhe", "ECDHE"),
        ("es256", "ES256"),
        ("es384", "ES384"),
        ("sm2", "SM2"),
    ])
    .unwrap_or("?");
    let pqc = lookup(&[
        ("mlkem512", "ML-KEM-512"),
        ("mlkem768", "ML-KEM-768"),
        ("mlkem1024", "ML-KEM-1024"),
        ("mldsa44", "ML-DSA-44"),
        ("mldsa65", "ML-DSA-65"),
        ("mldsa87", "ML-DSA-87"),
        ("kyber512", "Kyber512"),
        ("kyber768", "Kyber768"),
        ("sntrup761", "sntrup761"),
        ("sntrup4591761", "sntrup4591761"),
        ("frodokem976", "FrodoKEM976"),
        ("mceliece6688128", "McEliece6688128"),
    ])
    .unwrap_or(if id.family == "OQS hybrid" { "?" } else { &id.family });
    (classical, pqc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_types_match_the_catalog_for_every_identifier() {
        let names = Names::new(Catalog::builtin());
        for id in Catalog::builtin().entries().filter(|id| id.is_post_quantum()) {
            let label = names.lookup(&id.name).0;
            assert!(label.len() <= 12);
            assert!(TYPES.contains(&(id.kind.as_str(), label)), "{}", id.name);
        }
    }

    #[test]
    fn catalog_components_preserve_pure_names_and_split_known_pairs() {
        let names = Names::new(Catalog::builtin());
        for (name, parts) in [
            ("X25519MLKEM768", ("X25519", "ML-KEM-768")),
            ("SecP384r1MLKEM1024", ("P-384", "ML-KEM-1024")),
            ("mlkem768x25519-sha256", ("X25519", "ML-KEM-768")),
            ("sntrup761x25519-sha512@openssh.com", ("X25519", "sntrup761")),
            ("ssh-mldsa44-ed25519", ("Ed25519", "ML-DSA-44")),
            ("id-MLDSA65-RSA3072-PSS-SHA512", ("RSA-3072", "ML-DSA-65")),
            ("ML-DSA-65", ("-", "ML-DSA-65")),
            ("scloudp256aesnistp521-sha512", ("P-521", "SCloud+")),
            ("scloudp256shakenistp521-sha512", ("P-521", "SCloud+")),
            ("bp256_mlkem512 (OQS)", ("BP-256", "ML-KEM-512")),
            ("bp384_mlkem768 (OQS)", ("BP-384", "ML-KEM-768")),
            ("bp512_mlkem1024 (OQS)", ("BP-512", "ML-KEM-1024")),
            ("mldsa65_bp256 (OQS 0.9)", ("BP-256", "ML-DSA-65")),
            ("TLS_ECDHE_BIKE_RSA_WITH_AES_256_GCM_SHA384 (s2n-tls)", ("ECDHE", "BIKE")),
            ("Composite ML-KEM prototype", ("?", "ML-KEM")),
        ] {
            assert_eq!(names.lookup(name).1, parts, "{name}");
        }
    }
}
