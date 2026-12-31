//! Public protocol identifiers accepted in aggregate reports.
//!
//! These labels decide the Zeek-compatible counts, and published reports depend
//! on them. `pqsee catalog` prints the table as JSON.

use std::collections::HashMap;
use std::sync::LazyLock;

use crate::identifiers::Identifier;
use crate::transition;

/// Maps each accepted label to `true` when it counts toward PQC adoption.
pub type Labels = HashMap<&'static str, bool>;

pub const MISSING: &str = "(missing)";
pub const UNLISTED: &str = "(unlisted)";
pub const FAILED: &str = "Algorithm negotiation failed";

// The NIST CSOR assigns signature OIDs 17–19 to ML-DSA, 20–31 to SLH-DSA, 32–34 to
// HashML-DSA and 35–46 to HashSLH-DSA. Zeek logs OpenSSL's long name for an OID it
// knows (OpenSSL 3.5+), otherwise the dotted OID. Short names are listed as well.
const PQ_CERTIFICATES: &str = "
ML-DSA-44 ML-DSA-65 ML-DSA-87 falcon1024 falcon512 mldsa44 mldsa65 mldsa87
id-ml-dsa-44 id-ml-dsa-65 id-ml-dsa-87
SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f SLH-DSA-SHA2-192s SLH-DSA-SHA2-192f
SLH-DSA-SHA2-256s SLH-DSA-SHA2-256f SLH-DSA-SHAKE-128s SLH-DSA-SHAKE-128f
SLH-DSA-SHAKE-192s SLH-DSA-SHAKE-192f SLH-DSA-SHAKE-256s SLH-DSA-SHAKE-256f
id-slh-dsa-sha2-128s id-slh-dsa-sha2-128f id-slh-dsa-sha2-192s id-slh-dsa-sha2-192f
id-slh-dsa-sha2-256s id-slh-dsa-sha2-256f id-slh-dsa-shake-128s id-slh-dsa-shake-128f
id-slh-dsa-shake-192s id-slh-dsa-shake-192f id-slh-dsa-shake-256s id-slh-dsa-shake-256f
HASH-ML-DSA-44-WITH-SHA512 HASH-ML-DSA-65-WITH-SHA512 HASH-ML-DSA-87-WITH-SHA512
id-hash-ml-dsa-44-with-sha512 id-hash-ml-dsa-65-with-sha512 id-hash-ml-dsa-87-with-sha512
SLH-DSA-SHA2-128s-WITH-SHA256 SLH-DSA-SHA2-128f-WITH-SHA256 SLH-DSA-SHA2-192s-WITH-SHA512
SLH-DSA-SHA2-192f-WITH-SHA512 SLH-DSA-SHA2-256s-WITH-SHA512 SLH-DSA-SHA2-256f-WITH-SHA512
SLH-DSA-SHAKE-128s-WITH-SHAKE128 SLH-DSA-SHAKE-128f-WITH-SHAKE128
SLH-DSA-SHAKE-192s-WITH-SHAKE256 SLH-DSA-SHAKE-192f-WITH-SHAKE256
SLH-DSA-SHAKE-256s-WITH-SHAKE256 SLH-DSA-SHAKE-256f-WITH-SHAKE256
2.16.840.1.101.3.4.3.17 2.16.840.1.101.3.4.3.18 2.16.840.1.101.3.4.3.19
2.16.840.1.101.3.4.3.20 2.16.840.1.101.3.4.3.21 2.16.840.1.101.3.4.3.22
2.16.840.1.101.3.4.3.23 2.16.840.1.101.3.4.3.24 2.16.840.1.101.3.4.3.25
2.16.840.1.101.3.4.3.26 2.16.840.1.101.3.4.3.27 2.16.840.1.101.3.4.3.28
2.16.840.1.101.3.4.3.29 2.16.840.1.101.3.4.3.30 2.16.840.1.101.3.4.3.31
2.16.840.1.101.3.4.3.32 2.16.840.1.101.3.4.3.33 2.16.840.1.101.3.4.3.34
2.16.840.1.101.3.4.3.35 2.16.840.1.101.3.4.3.36 2.16.840.1.101.3.4.3.37
2.16.840.1.101.3.4.3.38 2.16.840.1.101.3.4.3.39 2.16.840.1.101.3.4.3.40
2.16.840.1.101.3.4.3.41 2.16.840.1.101.3.4.3.42 2.16.840.1.101.3.4.3.43
2.16.840.1.101.3.4.3.44 2.16.840.1.101.3.4.3.45 2.16.840.1.101.3.4.3.46
";

// ML-KEM (FIPS 203) subject public keys, CSOR OIDs 2.16.840.1.101.3.4.4.1–3.
const PQ_CERTIFICATE_KEYS: &str = "
ML-KEM-512 ML-KEM-768 ML-KEM-1024 id-alg-ml-kem-512 id-alg-ml-kem-768 id-alg-ml-kem-1024
2.16.840.1.101.3.4.4.1 2.16.840.1.101.3.4.4.2 2.16.840.1.101.3.4.4.3
";

const TLS_VERSIONS: &str = "DTLSv10 DTLSv12 DTLSv13 SSLv2 SSLv3 TLSv10 TLSv11 TLSv12 TLSv13";

const TLS_SUITES: &str = "
SSLv20_CK_RC2_128_CBC_WITH_MD5 TLS_AES_128_CCM_8_SHA256 TLS_AES_128_CCM_SHA256
TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256
TLS_DHE_PSK_WITH_AES_128_GCM_SHA256 TLS_DHE_PSK_WITH_AES_256_GCM_SHA384
TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA TLS_DHE_RSA_WITH_AES_128_CBC_SHA
TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 TLS_DHE_RSA_WITH_AES_128_CCM
TLS_DHE_RSA_WITH_AES_128_CCM_8 TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
TLS_DHE_RSA_WITH_AES_256_CBC_SHA TLS_DHE_RSA_WITH_AES_256_CBC_SHA256
TLS_DHE_RSA_WITH_AES_256_CCM TLS_DHE_RSA_WITH_AES_256_CCM_8
TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256
TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384 TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA
TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA
TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256 TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
TLS_DHE_RSA_WITH_SEED_CBC_SHA TLS_DH_ANON_WITH_AES_256_CBC_SHA
TLS_DH_ANON_WITH_AES_256_GCM_SHA384 TLS_DH_ANON_WITH_RC4_128_MD5
TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
TLS_ECDHE_ECDSA_WITH_AES_128_CCM TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256 TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384
TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256 TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384
TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA
TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384 TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384
TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384
TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_RSA_WITH_NULL_SHA
TLS_ECDHE_RSA_WITH_RC4_128_SHA TLS_ECDH_ANON_WITH_AES_128_CBC_SHA
TLS_ECDH_ANON_WITH_AES_256_CBC_SHA TLS_ECDH_ANON_WITH_NULL_SHA TLS_NULL_WITH_NULL_NULL
TLS_PSK_WITH_AES_128_CBC_SHA TLS_PSK_WITH_AES_128_CBC_SHA256 TLS_PSK_WITH_AES_128_CCM_8
TLS_PSK_WITH_AES_128_GCM_SHA256 TLS_PSK_WITH_AES_256_CBC_SHA TLS_RSA_WITH_3DES_EDE_CBC_SHA
TLS_RSA_WITH_AES_128_CBC_SHA TLS_RSA_WITH_AES_128_CBC_SHA256 TLS_RSA_WITH_AES_128_CCM
TLS_RSA_WITH_AES_128_CCM_8 TLS_RSA_WITH_AES_128_GCM_SHA256 TLS_RSA_WITH_AES_256_CBC_SHA
TLS_RSA_WITH_AES_256_CBC_SHA256 TLS_RSA_WITH_AES_256_CCM TLS_RSA_WITH_AES_256_CCM_8
TLS_RSA_WITH_AES_256_GCM_SHA384 TLS_RSA_WITH_ARIA_128_GCM_SHA256
TLS_RSA_WITH_ARIA_256_GCM_SHA384 TLS_RSA_WITH_CAMELLIA_128_CBC_SHA
TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256 TLS_RSA_WITH_CAMELLIA_256_CBC_SHA
TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256 TLS_RSA_WITH_IDEA_CBC_SHA TLS_RSA_WITH_RC4_128_MD5
TLS_RSA_WITH_RC4_128_SHA TLS_RSA_WITH_SEED_CBC_SHA
";

// Numeric group aliases follow the IANA TLS Supported Groups registry.
const TLS_GROUPS: &str = "
curveSM2 ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192 secp256r1 secp384r1 secp521r1
x25519 x448
";

// Zeek 9 names pure ML-KEM code points 512–514 MLKEM512/768/1024; older Zeek logs
// unknown-512..514. 65072–65074 are Cloudflare's pre-standard Kyber code points
// (X25519Kyber512Draft00, X25519Kyber768Draft00Old, P256Kyber768Draft00). 16696 is
// CECPQ2, Google's 2019 HRSS+X25519 experiment. 4592 is SecP384r1MLKEM768, which
// neither Zeek release names; earlier PQSee releases did not count it here.
const PQ_TLS_GROUPS: &str = "
MLKEM1024X448 MLKEM512X25519 SecP256r1Kyber768Draft00 SecP256r1MLKEM512 SecP256r1MLKEM768
SecP384r1MLKEM768 SecP384r1MLKEM1024 X25519Kyber768Draft00 X25519MLKEM768 curveSM2MLKEM768
unknown-25497
unknown-25498 unknown-4585 unknown-4586 unknown-4587 unknown-4588 unknown-4589
unknown-4590 unknown-4591 unknown-4592
MLKEM512 MLKEM768 MLKEM1024 unknown-512 unknown-513 unknown-514
unknown-65072 unknown-65073 unknown-65074 CECPQ2 unknown-16696
";

const SSH_CIPHERS: &str = "
3des-cbc aes128-cbc aes192-cbc aes256-cbc aes128-ctr aes192-ctr aes256-ctr
aes128-gcm@openssh.com aes256-gcm@openssh.com chacha20-poly1305@openssh.com
blowfish-cbc cast128-cbc arcfour arcfour128 arcfour256 none
";

const SSH_EXCHANGES: &str = "
curve25519-sha256 curve25519-sha256@libssh.org curve448-sha512
diffie-hellman-group-exchange-sha1 diffie-hellman-group-exchange-sha256
diffie-hellman-group1-sha1 diffie-hellman-group14-sha1 diffie-hellman-group14-sha256
diffie-hellman-group16-sha512 ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521
";

// draft-ietf-sshm-mlkem-hybrid-kex, OpenSSH 8.0–8.4's experimental sntrup4591761, and the
// pre-standard Kyber round 3 hybrids of draft-kampanakis-curdle-ssh-pq-ke (OQS-OpenSSH).
const PQ_SSH_EXCHANGES: &str = "
mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com
mlkem768nistp256-sha256 mlkem1024nistp384-sha384 sntrup4591761x25519-sha512@tinyssh.org
x25519-kyber-512r3-sha256-d00@amazon.com ecdh-nistp256-kyber-512r3-sha256-d00@openquantumsafe.org
ecdh-nistp384-kyber-768r3-sha384-d00@openquantumsafe.org
ecdh-nistp521-kyber-1024r3-sha512-d00@openquantumsafe.org
";

const SSH_HOST_KEYS: &str = "
ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 rsa-sha2-256 rsa-sha2-512
ssh-ed25519 ssh-ed25519-cert-v01@openssh.com ssh-rsa
";

const PQ_SSH_HOST_KEYS: &str = "
mldsa-44-ecdsa-p256-sha256 mldsa-65-ecdsa-p256-sha256 mldsa-87-ecdsa-p384-sha384
ssh-falcon1024 ssh-falcon512 ssh-mldsa44 ssh-mldsa44-ed25519
ssh-mldsa44-ed25519-cert-v01@openssh.com ssh-mldsa44-ed25519@openssh.com ssh-mldsa65
ssh-mldsa87 ssh-mldsa87-p384 ssh-sphincs-sha256-128f-robust
ssh-sphincs-shake256-128f-robust ssh-sphincssha256128frobust ssh-sphincsshake256128frobust
ssh-mldsa-44 ssh-mldsa-65 ssh-mldsa-87 ssh-sphincssha2128fsimple ssh-sphincssha2256fsimple
";

const CERT_KEY_ALGS: &str = "id-ecPublicKey rsaEncryption";

const CERT_SIG_ALGS: &str = "
ecdsa-with-SHA1 ecdsa-with-SHA256 ecdsa-with-SHA384 md5WithRSAEncryption sha1WithRSA
sha1WithRSAEncryption sha256WithRSAEncryption sha384WithRSAEncryption
sha512WithRSAEncryption shaWithRSAEncryption
";

/// Full-line screens of the first analyzer, counted in `pqsee_full_log_matches`. The first
/// lines are the original shell workflow's patterns; the later lines (added
/// December 2026) cover pure and hybrid ML-KEM groups, ML-DSA TLS signature code
/// points, SLH-DSA, HashML-DSA and ML-KEM certificate identifiers, and newer SSH
/// hybrids. Adoption is calculated from the JSON fields.
pub const TLS_SCREEN: &str = concat!(
    r"mldsa44|mldsa65|mldsa87|falcon512|falcon1024|0x0807|0x0808|0x0809|0x080a|0x080b|",
    r"2\.16\.840\.1\.101\.3\.4\.3\.1[7-9]|1\.3\.9999\.3\.[14]|",
    r"X25519MLKEM768|X25519Kyber768Draft00|unknown-65074|unknown-12109|",
    r"MLKEM512|MLKEM768|MLKEM1024|SecP256r1Kyber768Draft00|CECPQ2|unknown-16696|",
    r#""unknown-(51[2-4]|458[5-9]|459[0-2]|2549[78]|6507[23])"|0x0904|0x0905|0x0906|"#,
    r"2\.16\.840\.1\.101\.3\.4\.3\.(2[0-9]|3[0-9]|4[0-6])|2\.16\.840\.1\.101\.3\.4\.4\.[1-3]|",
    r"ML-DSA-(44|65|87)|SLH-DSA-|ML-KEM-(512|768|1024)|",
    r"id-ml-dsa-|id-slh-dsa-|id-hash-ml-dsa-|id-hash-slh-dsa-|id-alg-ml-kem-",
);
pub const SSH_SCREEN: &str = concat!(
    r"mldsa-44-ecdsa-p256-sha256|mldsa-65-ecdsa-p256-sha256|mldsa-87-ecdsa-p384-sha384|",
    r"ssh-mldsa44|ssh-mldsa65|ssh-mldsa87|ssh-falcon512|ssh-falcon1024|",
    r"ssh-sphincs-shake256-128f-robust|ssh-sphincs-sha256-128f-robust|",
    r"sntrup761x25519-sha512|mlkem768x25519-sha256|",
    r"mlkem768nistp256-sha256|mlkem1024nistp384-sha384|sntrup4591761x25519-sha512|",
    r"kyber-(512|768|1024)r3|ssh-mldsa-(44|65|87)|ssh-sphincssha2|ssh-sphincsshake256",
);

fn classify(public: &'static str, pq: &[&'static str]) -> Labels {
    let mut labels: Labels = public.split_whitespace().map(|label| (label, false)).collect();
    labels.extend(pq.iter().flat_map(|block| block.split_whitespace()).map(|label| (label, true)));
    labels
}

/// Field names in the order of the first analyzer.
pub const FIELDS: [&str; 8] = [
    "version",
    "cipher",
    "curve",
    "cipher_alg",
    "kex_alg",
    "host_key_alg",
    "certificate.key_alg",
    "certificate.sig_alg",
];

pub struct Catalog {
    pub version: Labels,
    pub cipher: Labels,
    pub curve: Labels,
    pub cipher_alg: Labels,
    pub kex_alg: Labels,
    pub host_key_alg: Labels,
    pub cert_key_alg: Labels,
    pub cert_sig_alg: Labels,
}

impl Catalog {
    pub fn field(&self, name: &str) -> Option<&Labels> {
        Some(match name {
            "version" => &self.version,
            "cipher" => &self.cipher,
            "curve" => &self.curve,
            "cipher_alg" => &self.cipher_alg,
            "kex_alg" => &self.kex_alg,
            "host_key_alg" => &self.host_key_alg,
            "certificate.key_alg" => &self.cert_key_alg,
            "certificate.sig_alg" => &self.cert_sig_alg,
            _ => return None,
        })
    }

    /// True when `value` is a PQC or hybrid label for `field`.
    pub fn is_pq(&self, field: &str, value: &str) -> bool {
        self.field(field).and_then(|labels| labels.get(value)).copied().unwrap_or(false)
    }
}

pub static CATALOG: LazyLock<Catalog> = LazyLock::new(|| Catalog {
    version: classify(TLS_VERSIONS, &[]),
    cipher: classify(TLS_SUITES, &[]),
    curve: classify(TLS_GROUPS, &[PQ_TLS_GROUPS]),
    cipher_alg: classify(SSH_CIPHERS, &[]),
    kex_alg: classify(SSH_EXCHANGES, &[PQ_SSH_EXCHANGES]),
    host_key_alg: classify(SSH_HOST_KEYS, &[PQ_SSH_HOST_KEYS]),
    cert_key_alg: classify(CERT_KEY_ALGS, &[PQ_CERTIFICATES, PQ_CERTIFICATE_KEYS]),
    cert_sig_alg: classify(CERT_SIG_ALGS, &[PQ_CERTIFICATES]),
});

const LEGACY_KEYWORDS: [&str; 9] = [
    "sha1WithRSAEncryption",
    "sha1WithRSA",
    "md5WithRSAEncryption",
    "shaWithRSAEncryption",
    "ecdsa-with-SHA1",
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "ssh-rsa",
];

pub const PQC_POSTURE: &str = "PQC / Hybrid";

/// The posture of an algorithm name. Only the catalogs decide what is PQC: a part of the name, such as
/// the vendor's domain after `@`, does not. `entry`: as in [`transition::classify_entry`].
pub fn classify_posture(entry: Option<&'static Identifier>, field: &str, value: &str) -> &'static str {
    // The same catalogs as the transition column of these tables, so the two agree. Zeek logs a
    // code point that it cannot name as unknown-N, which the catalog finds too.
    let verdict = transition::classify_entry(entry, field, value);
    if verdict.is_some_and(|v| v.priority.is_post_quantum()) {
        return PQC_POSTURE;
    }
    if value.is_empty() || value == "-" || value == MISSING || value == FAILED || value == UNLISTED || value.starts_with("unknown-") {
        return "Other";
    }
    // Post-quantum, but in neither the fixed labels nor the catalog of the run.
    if transition::known_post_quantum(field, value) {
        return "Other";
    }
    // An OID that no catalog has: the algorithm behind it can be anything.
    let dotted = value.contains('.') && value.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if dotted && entry.is_none() && transition::identifier(field, value).is_none() {
        return "Other";
    }
    let algorithm = value.split('@').next().unwrap_or(value);
    if verdict.is_some_and(|v| v.priority == transition::Priority::Immediate)
        || LEGACY_KEYWORDS.contains(&value)
        || ["SHA1", "MD5", "RC4", "3DES", "NULL", "ANON"].iter().any(|token| algorithm.contains(token))
    {
        return "Legacy / Weak";
    }
    // A name that only looks post-quantum is not counted anywhere, but it is not classical either.
    let low = algorithm.to_lowercase();
    let looks_pqc = ["mlkem", "kyber", "sntrup", "mldsa", "slh", "falcon", "sphincs", "ml-kem", "ml-dsa", "mceliece", "frodo"];
    if verdict.is_some_and(|v| v.label == UNLISTED) && looks_pqc.iter().any(|token| low.contains(token)) {
        return "Other";
    }
    "Modern Classical"
}

/// The catalog as `{field: {label: is_pq}}` plus the screen patterns, for parity checks.
pub fn to_json() -> serde_json::Value {
    let mut labels = serde_json::Map::new();
    for field in FIELDS {
        let table = CATALOG.field(field).expect("known field");
        let entries = table.iter().map(|(k, v)| (k.to_string(), serde_json::Value::Bool(*v)));
        labels.insert(field.to_string(), serde_json::Value::Object(entries.collect()));
    }
    serde_json::json!({
        "labels": labels,
        "tls_screen": TLS_SCREEN,
        "ssh_screen": SSH_SCREEN,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classify_posture(field: &str, value: &str) -> &'static str {
        super::classify_posture(transition::identifier(field, value), field, value)
    }

    #[test]
    fn pq_labels_override_public_ones() {
        assert_eq!(CATALOG.curve.get("X25519MLKEM768"), Some(&true));
        assert_eq!(CATALOG.curve.get("x25519"), Some(&false));
        assert_eq!(CATALOG.cert_key_alg.get("2.16.840.1.101.3.4.3.31"), Some(&true));
        assert_eq!(CATALOG.cert_key_alg.get("2.16.840.1.101.3.4.3.46"), Some(&true));
        assert_eq!(CATALOG.cert_key_alg.get("2.16.840.1.101.3.4.3.47"), None);
        assert_eq!(CATALOG.cert_key_alg.len(), 94);
        assert_eq!(CATALOG.cert_sig_alg.get("ML-KEM-768"), None);
        assert_eq!(CATALOG.curve.get("MLKEM768"), Some(&true));
        assert_eq!(CATALOG.curve.get("SecP384r1MLKEM768"), Some(&true));
    }

    /// What the default counts have as PQC, the identifier catalog has too, so `--extended` never shows less.
    #[test]
    fn the_identifier_catalog_has_each_pqc_label() {
        for field in FIELDS {
            for (label, _) in CATALOG.field(field).unwrap().iter().filter(|(_, pqc)| **pqc) {
                assert!(transition::identifier(field, label).is_some_and(|id| id.is_post_quantum()), "{field} {label}");
            }
        }
    }

    /// The posture and the transition column of the enriched tables never disagree on what is post-quantum.
    #[test]
    fn posture_agrees_with_the_identifier_catalog() {
        use crate::identifiers::{Catalog, Protocol};
        let mut checked = 0;
        for id in Catalog::builtin().entries() {
            let fields: &[&str] = match id.protocol {
                Protocol::SshKex => &["kex_alg"],
                Protocol::SshHostkey => &["host_key_alg"],
                Protocol::X509Oid => &["certificate.key_alg", "certificate.sig_alg"],
                _ => continue,
            };
            for field in fields.iter().filter(|_| !id.value.contains('*')) {
                assert_eq!(classify_posture(field, &id.value) == PQC_POSTURE, id.is_post_quantum(), "{field} {}", id.value);
                checked += 1;
            }
        }
        assert!(checked > 1000, "{checked}");
        for name in ["bike-l1-sha512", "scloudp192aesnistp384-sha384", "ecdh-nistp256-bike-l1r3-sha512-d00@openquantumsafe.org"] {
            assert_eq!(classify_posture("kex_alg", name), PQC_POSTURE, "{name}");
        }
        assert_eq!(classify_posture("kex_alg", "curve25519-sha256"), "Modern Classical");
        assert_eq!(classify_posture("kex_alg", "sm2-sm3"), "Modern Classical");
        assert_eq!(classify_posture("curve", UNLISTED), "Other");
    }

    #[test]
    fn posture_order_matches_python() {
        assert_eq!(classify_posture("curve", "unknown-4588"), PQC_POSTURE);
        assert_eq!(classify_posture("curve", "unknown-4590"), classify_posture("curve", "curveSM2MLKEM768"));
        assert_eq!(classify_posture("curve", "unknown-4592"), PQC_POSTURE);
        assert_eq!(classify_posture("curve", "unknown-4593"), "Other");
        assert_eq!(classify_posture("kex_alg", "diffie-hellman-group1-sha1"), "Legacy / Weak");
        assert_eq!(classify_posture("kex_alg", "mlkem768x25519-sha256"), PQC_POSTURE);
        // Unlike the first analyzer, which went by parts of a name.
        assert_eq!(classify_posture("curve", "X25519MLKEM1024"), "Other");
        for (field, name) in [
            ("kex_alg", "curve25519-sha256@falcon.example"),
            ("host_key_alg", "ssh-ed25519@mldsa.example"),
            ("kex_alg", "private@kyber.example"),
            ("kex_alg", "private@SHA1.example"),
        ] {
            assert_eq!(classify_posture(field, name), "Modern Classical", "{name}");
        }
        // Unlike the first analyzer, which had no other class for them.
        let unknown = [("certificate.sig_alg", "1.2.643.99.1"), ("certificate.key_alg", "1.2.643.99.1")];
        for (field, name) in [("curve", "-"), ("kex_alg", "-"), ("host_key_alg", "")].into_iter().chain(unknown) {
            assert_eq!(classify_posture(field, name), "Other", "{name}");
        }
        for (field, name) in [("kex_alg", "rsa1024-sha1"), ("curve", "secp160r1"), ("curve", "secp192r1"), ("curve", "sect163k1"), ("host_key_alg", "ssh-dss")] {
            assert_eq!(classify_posture(field, name), "Legacy / Weak", "{name}");
        }
    }
}
