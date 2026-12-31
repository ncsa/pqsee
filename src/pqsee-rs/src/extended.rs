//! `pqsee analyze --extended`: what the identifier catalog finds in the logs.
//!
//! The default analysis counts the algorithm a server selected, by the labels
//! of `catalog.rs`. This pass reads every field that names an algorithm, also
//! the ones only `pqsee capture --extended` and Zeek's ssl-log-ext write, and
//! names each value with the identifier catalog (`identifiers.rs`):
//!
//! * TLS: the selected group, cipher suite and TLS 1.2 signatures, and what
//!   the client offers (groups, key shares, signature schemes).
//! * SSH: the negotiated key exchange and host key algorithms, the offers of
//!   both sides, and the host key and signature the server actually sent.
//! * X.509: key and signature OIDs, also of alternative and delta keys.
//! * DNSSEC: DNSKEY, DS and RRSIG algorithm numbers (the `dnssec` log).
//! * IKEv2: the key exchange methods of a VPN tunnel (the `ike` log).
//! * WireGuard: the key exchange of a handshake (the `wireguard` log).
//!
//! An algorithm counts as *in use* only where a peer selected or sent it;
//! what a client merely offers is reported separately. So group 4590
//! (curveSM2MLKEM768), which some clients offer everywhere, counts toward
//! use only in connections whose server selected it.
//!
//! Every measure reports how many records carried the field at all, so the
//! same report works on Zeek logs without ssl-log-ext: the measures such
//! logs cannot feed show no data instead of 0%.
//!
//! Identifiers that neither the catalog nor the list of classical algorithms
//! names are kept with the sizes seen, and judged by them (see
//! [`crate::unlisted`]): this is how algorithms of national programs that
//! have no registered identifier still show up.
//!
//! Output: `extended-adoption.csv`, `extended-algorithms.csv`,
//! `extended-origins.csv`, `extended-dnssec.csv`, `extended-ike.csv`,
//! `extended-wireguard.csv`, `extended-unlisted.csv`,
//! and a printed summary.
//! They hold dates, catalog entries and counts, and in the last two also the
//! names, code points and OIDs that peers sent, with control characters left out.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};

use crate::analyze::{Archive, Failure, Proto, SummaryVerdict};
use crate::identifiers::{Catalog, Protocol};
use crate::capture::x509::{is_dotted, openssl_knows};
use crate::pyfmt::write_table;
use crate::transition::{classify, endorsed, Priority};
use crate::unlisted::{self, Sized, Sizes};
use crate::{gz, pool, row};

/// Whether a peer used the algorithm or only listed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Role {
    InUse,
    Offered,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Role::InUse => "in_use",
            Role::Offered => "offered",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Signature,
    KeyExchange,
    Cipher,
}

/// One field, or group of fields, that names algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Measure {
    TlsServerSignature,
    TlsClientSignature,
    TlsOcspSignature,
    CertSignature,
    CertKey,
    CertAltSignature,
    CertAltKey,
    CertDeltaSignature,
    CertDeltaKey,
    SshHostKey,
    SshHostKeyType,
    SshHostKeySignature,
    DnsSignature,
    DnsKey,
    DnsDelegation,
    TlsSignatureOffer,
    TlsSignatureCertOffer,
    TlsDelegatedCredentialOffer,
    TlsCertificateRequest,
    SshHostKeyClientOffer,
    SshHostKeyServerOffer,
    TlsGroup,
    SshKex,
    TlsGroupOffer,
    TlsKeyShare,
    SshKexClientOffer,
    SshKexServerOffer,
    IkeKex,
    IkeKexOffer,
    WireGuardKex,
    TlsCipher,
    TlsCipherOffer,
}

struct Spec {
    protocol: &'static str,
    name: &'static str,
    label: &'static str,
    unit: &'static str,
    role: Role,
    class: Class,
    /// Fields that only `pqsee capture --extended` writes.
    pqsee_only: bool,
}

impl Measure {
    pub const ALL: [Measure; 32] = [
        Measure::TlsServerSignature,
        Measure::TlsClientSignature,
        Measure::TlsOcspSignature,
        Measure::CertSignature,
        Measure::CertKey,
        Measure::CertAltSignature,
        Measure::CertAltKey,
        Measure::CertDeltaSignature,
        Measure::CertDeltaKey,
        Measure::SshHostKey,
        Measure::SshHostKeyType,
        Measure::SshHostKeySignature,
        Measure::DnsSignature,
        Measure::DnsKey,
        Measure::DnsDelegation,
        Measure::TlsSignatureOffer,
        Measure::TlsSignatureCertOffer,
        Measure::TlsDelegatedCredentialOffer,
        Measure::TlsCertificateRequest,
        Measure::SshHostKeyClientOffer,
        Measure::SshHostKeyServerOffer,
        Measure::TlsGroup,
        Measure::SshKex,
        Measure::TlsGroupOffer,
        Measure::TlsKeyShare,
        Measure::SshKexClientOffer,
        Measure::SshKexServerOffer,
        Measure::IkeKex,
        Measure::IkeKexOffer,
        Measure::WireGuardKex,
        Measure::TlsCipher,
        Measure::TlsCipherOffer,
    ];

    /// The measure's name in the reports.
    pub fn label(self) -> &'static str {
        self.spec().label
    }

    /// The protocol of the measure: TLS, SSH, X.509, DNSSEC, IKEv2 or WireGuard.
    pub fn protocol(self) -> &'static str {
        self.spec().protocol
    }

    /// Whether Zeek logs it only with its policy/protocols/ssl/ssl-log-ext.
    fn needs_policy(self) -> bool {
        matches!(self, Measure::TlsSignatureOffer | Measure::TlsGroupOffer | Measure::TlsKeyShare | Measure::TlsCipherOffer)
    }

    fn spec(self) -> Spec {
        use Class::{Cipher, KeyExchange, Signature};
        use Role::{InUse, Offered};
        let spec = |protocol, name, label, unit, role, class, pqsee_only| Spec { protocol, name, label, unit, role, class, pqsee_only };
        match self {
            Measure::TlsServerSignature => spec("TLS", "server_signature", "TLS 1.2 server signature", "handshakes", InUse, Signature, true),
            Measure::TlsClientSignature => spec("TLS", "client_signature", "TLS 1.2 client signature", "handshakes", InUse, Signature, true),
            Measure::TlsOcspSignature => spec("TLS", "ocsp_signature", "Stapled OCSP response signature", "handshakes", InUse, Signature, true),
            Measure::CertSignature => spec("X.509", "certificate_signature", "X.509 certificate signature", "certificates", InUse, Signature, false),
            Measure::CertKey => spec("X.509", "certificate_public_key", "X.509 certificate key", "certificates", InUse, Signature, false),
            Measure::CertAltSignature => spec("X.509", "alternative_signature", "X.509 alternative signature", "certificates", InUse, Signature, true),
            Measure::CertAltKey => spec("X.509", "alternative_public_key", "X.509 alternative key", "certificates", InUse, Signature, true),
            Measure::CertDeltaSignature => spec("X.509", "delta_certificate_signature", "X.509 delta certificate signature", "certificates", InUse, Signature, true),
            Measure::CertDeltaKey => spec("X.509", "delta_certificate_public_key", "X.509 delta certificate key", "certificates", InUse, Signature, true),
            Measure::SshHostKey => spec("SSH", "host_key", "SSH negotiated host key", "sessions", InUse, Signature, false),
            Measure::SshHostKeyType => spec("SSH", "host_key_type", "SSH host key sent", "sessions", InUse, Signature, true),
            Measure::SshHostKeySignature => spec("SSH", "host_key_signature", "SSH host key signature", "sessions", InUse, Signature, true),
            Measure::DnsSignature => spec("DNSSEC", "rrsig", "DNSSEC signature (RRSIG)", "answers", InUse, Signature, true),
            Measure::DnsKey => spec("DNSSEC", "dnskey", "DNSSEC key (DNSKEY)", "answers", InUse, Signature, true),
            Measure::DnsDelegation => spec("DNSSEC", "ds", "DNSSEC delegation (DS)", "answers", InUse, Signature, true),
            Measure::TlsSignatureOffer => spec("TLS", "client_signature_algorithms", "TLS client signature schemes", "handshakes", Offered, Signature, false),
            Measure::TlsSignatureCertOffer => {
                spec("TLS", "client_signature_algorithms_cert", "TLS client certificate schemes", "handshakes", Offered, Signature, true)
            }
            Measure::TlsDelegatedCredentialOffer => {
                spec("TLS", "client_delegated_credential_algorithms", "TLS delegated credential schemes", "handshakes", Offered, Signature, true)
            }
            Measure::TlsCertificateRequest => {
                spec("TLS", "certificate_request_signature_algorithms", "TLS 1.2 certificate request schemes", "handshakes", Offered, Signature, true)
            }
            Measure::SshHostKeyClientOffer => spec("SSH", "client_host_key_algorithms", "SSH client host key offers", "sessions", Offered, Signature, true),
            Measure::SshHostKeyServerOffer => spec("SSH", "server_host_key_algorithms", "SSH server host key offers", "sessions", Offered, Signature, true),
            Measure::TlsGroup => spec("TLS", "key_exchange", "TLS key exchange", "handshakes", InUse, KeyExchange, false),
            Measure::SshKex => spec("SSH", "key_exchange", "SSH key exchange", "sessions", InUse, KeyExchange, false),
            Measure::TlsGroupOffer => spec("TLS", "client_groups", "TLS client groups", "handshakes", Offered, KeyExchange, false),
            Measure::TlsKeyShare => spec("TLS", "client_key_shares", "TLS client key shares", "handshakes", Offered, KeyExchange, false),
            Measure::SshKexClientOffer => spec("SSH", "client_kex_algorithms", "SSH client key exchange offers", "sessions", Offered, KeyExchange, true),
            Measure::SshKexServerOffer => spec("SSH", "server_kex_algorithms", "SSH server key exchange offers", "sessions", Offered, KeyExchange, true),
            Measure::IkeKex => spec("IKEv2", "key_exchange", "IKEv2 key exchange", "negotiations", InUse, KeyExchange, true),
            Measure::IkeKexOffer => spec("IKEv2", "initiator_key_exchanges", "IKEv2 initiator key exchanges", "negotiations", Offered, KeyExchange, true),
            Measure::WireGuardKex => spec("WireGuard", "key_exchange", "WireGuard key exchange", "handshakes", InUse, KeyExchange, true),
            Measure::TlsCipher => spec("TLS", "cipher_suite", "TLS cipher suite", "handshakes", InUse, Cipher, false),
            Measure::TlsCipherOffer => spec("TLS", "client_cipher_suites", "TLS client cipher suites", "handshakes", Offered, Cipher, false),
        }
    }
}

/// How many records a measure saw.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    /// Records of the measure's log.
    pub records: u64,
    /// Records in which the field was present.
    pub with_value: u64,
    /// Records naming at least one post-quantum or hybrid identifier.
    pub pqc: u64,
    /// Records naming at least one catalog identifier, national classical ones included.
    pub listed: u64,
}

impl Coverage {
    fn merge(&mut self, other: &Coverage) {
        self.records += other.records;
        self.with_value += other.with_value;
        self.pqc += other.pqc;
        self.listed += other.listed;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Grouping {
    Origin,
    EndorsedBy,
    Status,
    Kind,
}

impl Grouping {
    fn name(self) -> &'static str {
        match self {
            Grouping::Origin => "origin",
            Grouping::EndorsedBy => "endorsed_by",
            Grouping::Status => "status",
            Grouping::Kind => "kind",
        }
    }
}

/// One DNSSEC algorithm number as the `dnssec` log shows it.
#[derive(Debug, Default)]
struct DnsAlgorithm {
    answers: u64,
    records: u64,
    /// The largest key or signature, in bytes.
    largest: u64,
    zones: HashSet<String>,
}

/// An identifier that no catalog row and no classical list names.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Ident {
    Code(Protocol, u32),
    Oid(String),
    Name(Protocol, String),
    /// A DNSSEC algorithm number and, for 253 and 254, its private name.
    Dns(u32, Option<String>),
}

impl std::fmt::Display for Ident {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Ident::Code(_, code) => write!(f, "0x{code:04X}"),
            Ident::Oid(text) | Ident::Name(_, text) => f.write_str(text),
            Ident::Dns(number, None) => write!(f, "{number}"),
            Ident::Dns(number, Some(private)) => write!(f, "{number} [{private}]"),
        }
    }
}

/// Sightings of an unlisted identifier.
#[derive(Clone, Copy, Debug, Default)]
struct Unlisted {
    records: u64,
    /// The largest sizes seen, 0 when the logs had none. For a signature
    /// measure: public key, signature. For key exchange: the client's value
    /// (a KEM public key), the server's value (a KEM ciphertext).
    sizes: [u64; 2],
}

/// The verdict on an unlisted identifier whose sizes are those of RSA.
const RSA_SIZED: &str = "RSA sized";

/// Peers choose SSH names freely; keep the table of unlisted ones bounded.
const MAX_UNLISTED: usize = 20_000;

/// What an IKEv2 negotiation settled: the key exchange method, the additional ones, and whether
/// both sides support a post-quantum preshared key.
type IkeKey = (u32, Vec<u32>, Option<bool>);

/// What a WireGuard handshake shows: the product if known, how the peers find each other, the
/// cipher suite and the key exchange.
type WireGuardKey = [String; 4];

/// A DNSSEC algorithm key: (measure, algorithm number, private-algorithm name).
type DnssecKey = (Measure, u32, Option<String>);

/// Counts for one archive, one day or the whole run.
#[derive(Default)]
pub struct Tally<'a> {
    /// True when a record carried a `pqsee.*` field: the logs come from
    /// `pqsee capture --extended`, so a field that is absent was not in the traffic.
    pqsee_logs: bool,
    unlisted: HashMap<(Measure, Ident), Unlisted>,
    coverage: HashMap<Measure, Coverage>,
    /// (measure, catalog entry) → records.
    identifiers: HashMap<(Measure, usize), u64>,
    /// (measure, grouping, value, post-quantum) → records.
    groups: HashMap<(Measure, Grouping, &'a str, bool), u64>,
    /// (measure, algorithm number, private algorithm) → sightings.
    dnssec: HashMap<DnssecKey, DnsAlgorithm>,
    /// The key exchanges of IKEv2 → negotiations.
    ike: HashMap<IkeKey, u64>,
    /// WireGuard → handshakes.
    wireguard: HashMap<WireGuardKey, u64>,
    /// Keep the post-quantum algorithms in use of the records just counted (`recent`).
    track: bool,
    recent: Vec<(Measure, usize)>,
    /// The measures for which the last record has an identifier that nothing names (with `track`).
    recent_unlisted: Vec<Measure>,
    // None if the current record has no client offer, otherwise whether any offered algorithm is PQC.
    client_offer: Option<bool>,
    // None if the current record has no client key exchange list, otherwise
    // the first post-quantum key exchange the client offered, preferring a key share.
    kex_offer: Option<Option<usize>>,
}

impl<'a> Tally<'a> {
    fn merge(&mut self, other: Tally<'a>) {
        for (measure, coverage) in &other.coverage {
            self.coverage.entry(*measure).or_default().merge(coverage);
        }
        for (key, n) in other.identifiers {
            *self.identifiers.entry(key).or_default() += n;
        }
        for (key, n) in other.groups {
            *self.groups.entry(key).or_default() += n;
        }
        self.pqsee_logs |= other.pqsee_logs;
        for ((measure, ident), seen) in other.unlisted {
            self.note_many(ident, measure, seen);
        }
        for (key, seen) in other.dnssec {
            let entry = self.dnssec.entry(key).or_default();
            entry.answers += seen.answers;
            entry.records += seen.records;
            entry.largest = entry.largest.max(seen.largest);
            entry.zones.extend(seen.zones);
        }
        for (key, n) in other.ike {
            *self.ike.entry(key).or_default() += n;
        }
        for (key, n) in other.wireguard {
            *self.wireguard.entry(key).or_default() += n;
        }
    }

    /// Records an identifier that nothing names, with the sizes seen.
    fn note(&mut self, ident: Ident, measure: Measure, sizes: [u64; 2]) {
        if self.track {
            self.recent_unlisted.push(measure);
        }
        self.note_many(ident, measure, Unlisted { records: 1, sizes });
    }

    fn note_many(&mut self, ident: Ident, measure: Measure, seen: Unlisted) {
        let key = (measure, ident);
        if self.unlisted.len() >= MAX_UNLISTED && !self.unlisted.contains_key(&key) {
            return;
        }
        let entry = self.unlisted.entry(key).or_default();
        entry.records += seen.records;
        entry.sizes = [entry.sizes[0].max(seen.sizes[0]), entry.sizes[1].max(seen.sizes[1])];
    }

    /// Counts one record for `measure`. `present` says whether the record
    /// carried the field; `ids` are the catalog entries its values matched.
    fn count(&mut self, catalog: &'a Catalog, measure: Measure, present: bool, ids: &mut Vec<usize>) {
        let coverage = self.coverage.entry(measure).or_default();
        coverage.records += 1;
        if !present {
            ids.clear();
            return;
        }
        coverage.with_value += 1;
        let client_offer = self.track && matches!(measure,
            Measure::TlsGroupOffer | Measure::TlsKeyShare | Measure::TlsSignatureOffer | Measure::TlsSignatureCertOffer
            | Measure::TlsDelegatedCredentialOffer | Measure::TlsCipherOffer | Measure::SshKexClientOffer | Measure::SshHostKeyClientOffer
        );
        if client_offer {
            self.client_offer.get_or_insert(false);
        }
        let kex_offer = self.track && matches!(measure, Measure::TlsGroupOffer | Measure::TlsKeyShare | Measure::SshKexClientOffer);
        if kex_offer {
            self.kex_offer.get_or_insert(None);
        }
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() {
            return;
        }
        coverage.listed += 1;
        // A record counts once per group value, however many identifiers match.
        let mut groups: Vec<(Grouping, &'a str, bool)> = Vec::new();
        let mut pqc = false;
        for &id in ids.iter() {
            *self.identifiers.entry((measure, id)).or_default() += 1;
            let entry = catalog.get(id);
            let post_quantum = entry.is_post_quantum();
            pqc |= post_quantum;
            if self.track && post_quantum && measure.spec().role == Role::InUse {
                self.recent.push((measure, id));
            }
            if kex_offer && post_quantum && (measure == Measure::TlsKeyShare || self.kex_offer == Some(None)) {
                self.kex_offer = Some(Some(id));
            }
            groups.push((Grouping::Origin, entry.origin.as_str(), post_quantum));
            groups.push((Grouping::Status, entry.status.as_str(), post_quantum));
            groups.push((Grouping::Kind, entry.kind.as_str(), post_quantum));
            groups.extend(entry.endorsed_by.iter().map(|e| (Grouping::EndorsedBy, e.as_str(), post_quantum)));
        }
        if client_offer && pqc {
            self.client_offer = Some(true);
        }
        coverage.pqc += u64::from(pqc);
        groups.sort_unstable();
        groups.dedup();
        for (grouping, value, post_quantum) in groups {
            *self.groups.entry((measure, grouping, value, post_quantum)).or_default() += 1;
        }
        ids.clear();
    }
}

/// Catalog lookups with a cache, since a log repeats few distinct values.
struct Resolver<'a> {
    catalog: &'a Catalog,
    codes: HashMap<(Protocol, u32), Option<usize>>,
    names: HashMap<Protocol, HashMap<String, Option<usize>>>,
    oids: HashMap<String, Option<usize>>,
}

/// Peers choose SSH names freely; do not let them grow the cache without bound.
const MAX_CACHED_NAMES: usize = 50_000;

impl<'a> Resolver<'a> {
    fn new(catalog: &'a Catalog) -> Self {
        Resolver { catalog, codes: HashMap::new(), names: HashMap::new(), oids: HashMap::new() }
    }

    fn code(&mut self, protocol: Protocol, code: u32) -> Option<usize> {
        let catalog = self.catalog;
        *self.codes.entry((protocol, code)).or_insert_with(|| catalog.code_index(protocol, code))
    }

    fn name(&mut self, protocol: Protocol, text: &str) -> Option<usize> {
        let cache = self.names.entry(protocol).or_default();
        if let Some(hit) = cache.get(text) {
            return *hit;
        }
        let found = self.catalog.name_index(protocol, text);
        if cache.len() < MAX_CACHED_NAMES {
            cache.insert(text.to_string(), found);
        }
        found
    }

    fn oid(&mut self, oid: &str) -> Option<usize> {
        if let Some(hit) = self.oids.get(oid) {
            return *hit;
        }
        let found = self.catalog.oid_index(oid);
        if self.oids.len() < MAX_CACHED_NAMES {
            self.oids.insert(oid.to_string(), found);
        }
        found
    }

    /// Zeek's text for a code point: a name, or `unknown-<code>`.
    fn zeek_code(&mut self, protocol: Protocol, text: &str) -> Option<usize> {
        match text.strip_prefix("unknown-").and_then(|digits| digits.parse::<u32>().ok()) {
            Some(code) => self.code(protocol, code),
            None => self.name(protocol, text),
        }
    }

}

/// Reads a field that may hold another type than expected as absent, so a
/// log from a site with its own Zeek scripts does not stop the run.
fn lenient<'de, D: Deserializer<'de>, T: DeserializeOwned>(deserializer: D) -> Result<Option<T>, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(T::deserialize(value).ok())
}

#[derive(Deserialize)]
struct SslRow {
    #[serde(default, deserialize_with = "lenient")]
    curve: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    cipher: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    client_curves: Option<Vec<u32>>,
    #[serde(default, deserialize_with = "lenient")]
    client_key_share_groups: Option<Vec<u32>>,
    #[serde(default, deserialize_with = "lenient")]
    server_key_share_group: Option<u32>,
    #[serde(default, deserialize_with = "lenient")]
    client_ciphers: Option<Vec<u32>>,
    #[serde(default, deserialize_with = "lenient")]
    sigalgs: Option<Vec<u32>>,
    #[serde(default, deserialize_with = "lenient")]
    hashalgs: Option<Vec<u32>>,
    #[serde(default, rename = "pqsee.transport", deserialize_with = "lenient")]
    transport: Option<String>,
    #[serde(default, rename = "pqsee.group", deserialize_with = "lenient")]
    group: Option<u32>,
    #[serde(default, rename = "pqsee.server_signature", deserialize_with = "lenient")]
    server_signature: Option<u32>,
    #[serde(default, rename = "pqsee.client_signature", deserialize_with = "lenient")]
    client_signature: Option<u32>,
    #[serde(default, rename = "pqsee.ocsp_sig_alg_oid", deserialize_with = "lenient")]
    ocsp_signature: Option<String>,
    #[serde(default, rename = "pqsee.client_signature_algorithms_cert", deserialize_with = "lenient")]
    signature_algorithms_cert: Option<Vec<u32>>,
    #[serde(default, rename = "pqsee.client_delegated_credential_algorithms", deserialize_with = "lenient")]
    delegated_credential_algorithms: Option<Vec<u32>>,
    #[serde(default, rename = "pqsee.certificate_request_signature_algorithms", deserialize_with = "lenient")]
    certificate_request_algorithms: Option<Vec<u32>>,
    #[serde(default, rename = "pqsee.client_key_share_bytes", deserialize_with = "lenient")]
    client_key_share_bytes: Option<Vec<u64>>,
    #[serde(default, rename = "pqsee.server_key_share_bytes", deserialize_with = "lenient")]
    server_key_share_bytes: Option<u64>,
    #[serde(default, rename = "pqsee.server_signature_bytes", deserialize_with = "lenient")]
    server_signature_bytes: Option<u64>,
    #[serde(default, rename = "pqsee.client_signature_bytes", deserialize_with = "lenient")]
    client_signature_bytes: Option<u64>,
}

#[derive(Deserialize)]
struct SshRow {
    #[serde(default, deserialize_with = "lenient")]
    kex_alg: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    host_key_alg: Option<String>,
    #[serde(default, rename = "pqsee.client_kex_algorithms", deserialize_with = "lenient")]
    client_kex: Option<Vec<String>>,
    #[serde(default, rename = "pqsee.server_kex_algorithms", deserialize_with = "lenient")]
    server_kex: Option<Vec<String>>,
    #[serde(default, rename = "pqsee.client_host_key_algorithms", deserialize_with = "lenient")]
    client_host_key: Option<Vec<String>>,
    #[serde(default, rename = "pqsee.server_host_key_algorithms", deserialize_with = "lenient")]
    server_host_key: Option<Vec<String>>,
    #[serde(default, rename = "pqsee.host_key_type", deserialize_with = "lenient")]
    host_key_type: Option<String>,
    #[serde(default, rename = "pqsee.host_key_signature", deserialize_with = "lenient")]
    host_key_signature: Option<String>,
    #[serde(default, rename = "pqsee.host_key_bytes", deserialize_with = "lenient")]
    host_key_bytes: Option<u64>,
    #[serde(default, rename = "pqsee.host_key_signature_bytes", deserialize_with = "lenient")]
    host_key_signature_bytes: Option<u64>,
    #[serde(default, rename = "pqsee.kex_client_bytes", deserialize_with = "lenient")]
    kex_client_bytes: Option<u64>,
    #[serde(default, rename = "pqsee.kex_server_bytes", deserialize_with = "lenient")]
    kex_server_bytes: Option<u64>,
}

#[derive(Deserialize)]
struct CertRow {
    #[serde(default, rename = "certificate.key_alg", deserialize_with = "lenient")]
    key_alg: Option<String>,
    #[serde(default, rename = "certificate.sig_alg", deserialize_with = "lenient")]
    sig_alg: Option<String>,
    #[serde(default, rename = "pqsee.key_alg_oid", deserialize_with = "lenient")]
    key_oid: Option<String>,
    #[serde(default, rename = "pqsee.sig_alg_oid", deserialize_with = "lenient")]
    sig_oid: Option<String>,
    #[serde(default, rename = "pqsee.alt_key_alg_oid", deserialize_with = "lenient")]
    alt_key_oid: Option<String>,
    #[serde(default, rename = "pqsee.alt_sig_alg_oid", deserialize_with = "lenient")]
    alt_sig_oid: Option<String>,
    #[serde(default, rename = "pqsee.delta_key_alg_oid", deserialize_with = "lenient")]
    delta_key_oid: Option<String>,
    #[serde(default, rename = "pqsee.delta_sig_alg_oid", deserialize_with = "lenient")]
    delta_sig_oid: Option<String>,
    #[serde(default, rename = "pqsee.key_bytes", deserialize_with = "lenient")]
    key_bytes: Option<u64>,
    #[serde(default, rename = "pqsee.sig_bytes", deserialize_with = "lenient")]
    sig_bytes: Option<u64>,
}

#[derive(Deserialize)]
struct DnssecRow {
    #[serde(default, deserialize_with = "lenient")]
    rrtype: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    zone: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    algorithm: Option<u32>,
    #[serde(default, deserialize_with = "lenient")]
    private_algorithm: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    records: Option<u64>,
    #[serde(default, deserialize_with = "lenient")]
    key_bytes: Option<u64>,
    #[serde(default, deserialize_with = "lenient")]
    signature_bytes: Option<u64>,
}

#[derive(Deserialize)]
struct IkeRow {
    #[serde(default, deserialize_with = "lenient")]
    key_exchange: Option<u32>,
    #[serde(default, deserialize_with = "lenient")]
    additional_key_exchanges: Option<Vec<u32>>,
    #[serde(default, deserialize_with = "lenient")]
    initiator_key_exchanges: Option<Vec<u32>>,
    #[serde(default, deserialize_with = "lenient")]
    initiator_additional_key_exchanges: Option<Vec<u32>>,
    #[serde(default, deserialize_with = "lenient")]
    initiator_key_bytes: Option<u64>,
    #[serde(default, deserialize_with = "lenient")]
    responder_key_bytes: Option<u64>,
    #[serde(default, deserialize_with = "lenient")]
    initiator_ppk: Option<bool>,
    #[serde(default, deserialize_with = "lenient")]
    responder_ppk: Option<bool>,
}

#[derive(Deserialize)]
struct WireGuardRow {
    #[serde(default, deserialize_with = "lenient")]
    cipher_suite: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    key_exchange: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    product: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    peer_discovery: Option<String>,
}

/// A value Zeek writes for "not set".
fn set(text: &Option<String>) -> Option<&str> {
    text.as_deref().filter(|t| !t.is_empty() && *t != "-")
}

/// A negotiated SSH algorithm; a failed negotiation chose none.
fn agreed(text: &Option<String>) -> Option<&str> {
    set(text).filter(|t| *t != crate::catalog::FAILED)
}

/// A name that a peer chose, safe to print and to open in a spreadsheet:
/// without control characters, and never starting a formula.
fn shown(text: &str) -> String {
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    if clean.starts_with(['=', '+', '-', '@']) { format!("'{clean}") } else { clean }
}

struct Bad;

impl From<io::Error> for Bad {
    fn from(_: io::Error) -> Self {
        Bad
    }
}

fn scan<'a>(archive: &Archive, catalog: &'a Catalog) -> Result<Tally<'a>, Failure> {
    scan_archive(archive, catalog).map_err(|_| Failure::Archive { day: archive.day.clone(), proto: archive.proto })
}

fn scan_archive<'a>(archive: &Archive, catalog: &'a Catalog) -> Result<Tally<'a>, Bad> {
    let mut tally = Tally::default();
    let mut resolve = Resolver::new(catalog);
    let mut ids: Vec<usize> = Vec::new();
    gz::for_each_line(&archive.path, |line| scan_line(&mut tally, &mut resolve, &mut ids, catalog, archive.proto, line))?;
    Ok(tally)
}

/// Counts one log record. `ids` is scratch space that is empty between records.
fn scan_line<'a>(
    tally: &mut Tally<'a>,
    resolve: &mut Resolver<'a>,
    ids: &mut Vec<usize>,
    catalog: &'a Catalog,
    proto: Proto,
    line: &[u8],
) -> Result<(), Bad> {
    match proto {
        Proto::Ssl => {
            let row: SslRow = serde_json::from_slice(line).map_err(|_| Bad)?;
            tally.pqsee_logs |= row.transport.is_some();
            // The server's choice: the code point when a log has it, else Zeek's name.
            let group = row.group.or(row.server_key_share_group);
            let curve = set(&row.curve);
            ids.extend(match (group, curve) {
                (Some(code), _) => resolve.code(Protocol::TlsGroup, code),
                (None, Some(text)) => resolve.zeek_code(Protocol::TlsGroup, text),
                (None, None) => None,
            });
            tally.count(catalog, Measure::TlsGroup, group.is_some() || curve.is_some(), ids);
            let selected = group.or_else(|| curve.and_then(|t| t.strip_prefix("unknown-")).and_then(|d| d.parse().ok()));
            if let Some(code) = selected
                && resolve.code(Protocol::TlsGroup, code).is_none() && !unlisted::classical_code(Protocol::TlsGroup, code) {
                    let sizes = [0, row.server_key_share_bytes.unwrap_or(0)];
                    tally.note(Ident::Code(Protocol::TlsGroup, code), Measure::TlsGroup, sizes);
                }

            let cipher = set(&row.cipher);
            ids.extend(cipher.and_then(|text| resolve.zeek_code(Protocol::TlsCipher, text)));
            tally.count(catalog, Measure::TlsCipher, cipher.is_some(), ids);

            // `sizes` runs parallel to `list` and fills size slot `slot`.
            let mut sized_codes =
                |measure: Measure, protocol: Protocol, list: &Option<Vec<u32>>, sizes: Option<&Vec<u64>>, slot: usize| {
                    let offered = measure.spec().role == Role::Offered;
                    // A list can repeat an identifier; the record counts once.
                    let mut unknown: BTreeMap<u32, u64> = BTreeMap::new();
                    for (i, code) in list.iter().flatten().enumerate() {
                        // Clients mix random GREASE values into their lists. One of them,
                        // 0x0A0A, is also the number a draft asks for mldsa65_ed25519_sha512.
                        if offered && unlisted::grease(*code) {
                            continue;
                        }
                        match resolve.code(protocol, *code) {
                            Some(id) => ids.push(id),
                            None if !unlisted::classical_code(protocol, *code) => {
                                let size = sizes.and_then(|s| s.get(i)).copied().unwrap_or(0);
                                let largest = unknown.entry(*code).or_default();
                                *largest = size.max(*largest);
                            }
                            None => {}
                        }
                    }
                    for (code, size) in unknown {
                        let mut seen = [0u64; 2];
                        seen[slot] = size;
                        tally.note(Ident::Code(protocol, code), measure, seen);
                    }
                    tally.count(catalog, measure, list.is_some(), ids);
                };
            sized_codes(Measure::TlsKeyShare, Protocol::TlsGroup, &row.client_key_share_groups, row.client_key_share_bytes.as_ref(), 0);
            let one = |value: Option<u64>| value.map(|v| vec![v]);
            let signature = |scheme: Option<u32>| scheme.map(|s| vec![s]);
            let (server, client) = (one(row.server_signature_bytes), one(row.client_signature_bytes));
            sized_codes(Measure::TlsServerSignature, Protocol::TlsSigscheme, &signature(row.server_signature), server.as_ref(), 1);
            sized_codes(Measure::TlsClientSignature, Protocol::TlsSigscheme, &signature(row.client_signature), client.as_ref(), 1);
            let mut codes = |measure: Measure, protocol: Protocol, list: &Option<Vec<u32>>| sized_codes(measure, protocol, list, None, 0);
            codes(Measure::TlsGroupOffer, Protocol::TlsGroup, &row.client_curves);
            codes(Measure::TlsCipherOffer, Protocol::TlsCipher, &row.client_ciphers);
            // ssl-log-ext splits each scheme into its hash (high) and signature (low) byte.
            let schemes: Option<Vec<u32>> = match (&row.sigalgs, &row.hashalgs) {
                (Some(low), Some(high)) => Some(low.iter().zip(high).map(|(l, h)| (h & 0xFF) << 8 | (l & 0xFF)).collect()),
                _ => None,
            };
            codes(Measure::TlsSignatureOffer, Protocol::TlsSigscheme, &schemes);
            codes(Measure::TlsSignatureCertOffer, Protocol::TlsSigscheme, &row.signature_algorithms_cert);
            codes(Measure::TlsDelegatedCredentialOffer, Protocol::TlsSigscheme, &row.delegated_credential_algorithms);
            codes(Measure::TlsCertificateRequest, Protocol::TlsSigscheme, &row.certificate_request_algorithms);

            let ocsp = set(&row.ocsp_signature);
            match ocsp.map(|oid| (oid, resolve.oid(oid))) {
                Some((_, Some(id))) => ids.push(id),
                Some((oid, None)) if !openssl_knows(oid) => tally.note(Ident::Oid(oid.to_string()), Measure::TlsOcspSignature, [0, 0]),
                _ => {}
            }
            tally.count(catalog, Measure::TlsOcspSignature, ocsp.is_some(), ids);
        }
        Proto::Ssh => {
            let row: SshRow = serde_json::from_slice(line).map_err(|_| Bad)?;
            tally.pqsee_logs |= row.client_kex.is_some() || row.server_kex.is_some();
            let size = |bytes: Option<u64>| bytes.unwrap_or(0);
            let (key, signature) = (size(row.host_key_bytes), size(row.host_key_signature_bytes));
            let mut name = |measure: Measure, protocol: Protocol, text: Option<&str>, sizes: [u64; 2]| {
                match text.map(|t| (t, resolve.name(protocol, t))) {
                    Some((_, Some(id))) => ids.push(id),
                    Some((t, None)) if !unlisted::classical_ssh(protocol, t) => {
                        tally.note(Ident::Name(protocol, t.to_string()), measure, sizes);
                    }
                    _ => {}
                }
                tally.count(catalog, measure, text.is_some(), ids);
            };
            name(Measure::SshKex, Protocol::SshKex, agreed(&row.kex_alg), [size(row.kex_client_bytes), size(row.kex_server_bytes)]);
            name(Measure::SshHostKey, Protocol::SshHostkey, agreed(&row.host_key_alg), [key, signature]);
            name(Measure::SshHostKeyType, Protocol::SshHostkey, set(&row.host_key_type), [key, 0]);
            name(Measure::SshHostKeySignature, Protocol::SshHostkey, set(&row.host_key_signature), [0, signature]);
            let mut names = |measure: Measure, protocol: Protocol, list: &Option<Vec<String>>| {
                let mut unknown: BTreeSet<&str> = BTreeSet::new();
                for text in list.iter().flatten() {
                    match resolve.name(protocol, text) {
                        Some(id) => ids.push(id),
                        None if !unlisted::classical_ssh(protocol, text) => {
                            unknown.insert(text);
                        }
                        None => {}
                    }
                }
                for text in unknown {
                    tally.note(Ident::Name(protocol, text.to_string()), measure, [0, 0]);
                }
                tally.count(catalog, measure, list.is_some(), ids);
            };
            names(Measure::SshKexClientOffer, Protocol::SshKex, &row.client_kex);
            names(Measure::SshKexServerOffer, Protocol::SshKex, &row.server_kex);
            names(Measure::SshHostKeyClientOffer, Protocol::SshHostkey, &row.client_host_key);
            names(Measure::SshHostKeyServerOffer, Protocol::SshHostkey, &row.server_host_key);
        }
        Proto::X509 => {
            let row: CertRow = serde_json::from_slice(line).map_err(|_| Bad)?;
            tally.pqsee_logs |= row.key_oid.is_some();
            // The OID when pqsee logged it, else what Zeek printed.
            // Unlisted: an OID that OpenSSL cannot name either. Zeek prints an OID that it cannot name in dotted form.
            let mut algorithm = |measure: Measure, oid: Option<&str>, text: Option<&str>, sizes: [u64; 2]| {
                let (found, unknown) = match (oid.or(text.filter(|text| is_dotted(text))), text) {
                    (Some(oid), _) => (resolve.oid(oid), (!openssl_knows(oid)).then_some(oid)),
                    (None, Some(text)) => (resolve.name(Protocol::X509Oid, text), None),
                    (None, None) => (None, None),
                };
                match (found, unknown) {
                    (Some(id), _) => ids.push(id),
                    (None, Some(oid)) => tally.note(Ident::Oid(oid.to_string()), measure, sizes),
                    (None, None) => {}
                }
                tally.count(catalog, measure, oid.is_some() || text.is_some(), ids);
            };
            algorithm(Measure::CertKey, set(&row.key_oid), set(&row.key_alg), [row.key_bytes.unwrap_or(0), 0]);
            algorithm(Measure::CertSignature, set(&row.sig_oid), set(&row.sig_alg), [0, row.sig_bytes.unwrap_or(0)]);
            algorithm(Measure::CertAltKey, set(&row.alt_key_oid), None, [0, 0]);
            algorithm(Measure::CertAltSignature, set(&row.alt_sig_oid), None, [0, 0]);
            algorithm(Measure::CertDeltaKey, set(&row.delta_key_oid), None, [0, 0]);
            algorithm(Measure::CertDeltaSignature, set(&row.delta_sig_oid), None, [0, 0]);
        }
        Proto::Dnssec => {
            // The other logs are checked before this scan. Serde does not look into the fields that it skips.
            std::str::from_utf8(line).map_err(|_| Bad)?;
            let row: DnssecRow = serde_json::from_slice(line).map_err(|_| Bad)?;
            tally.pqsee_logs = true;
            let (Some(rrtype), Some(number)) = (set(&row.rrtype), row.algorithm) else { return Ok(()) };
            let (measure, size) = match rrtype {
                "RRSIG" => (Measure::DnsSignature, row.signature_bytes),
                "DNSKEY" | "CDNSKEY" => (Measure::DnsKey, row.key_bytes),
                "DS" | "CDS" => (Measure::DnsDelegation, None),
                _ => return Ok(()),
            };
            // PRIVATEOID names its algorithm by OID; everything else by number.
            let private = set(&row.private_algorithm);
            ids.extend(match private_oid(number, private) {
                Some(oid) => resolve.oid(oid),
                None => resolve.code(Protocol::DnssecAlg, number),
            });
            // A test deployment can reuse the number of a classical algorithm: its keys
            // and signatures are then larger than any classical algorithm makes them.
            let sizes = [row.key_bytes.unwrap_or(0), row.signature_bytes.unwrap_or(0)];
            let reused = measure != Measure::DnsDelegation && sizes.iter().any(|bytes| *bytes > LARGE_DNSSEC_BYTES);
            if ids.is_empty() && (dnssec_mnemonic(number).is_empty() || unlisted::private_use(Protocol::DnssecAlg, number) || reused) {
                tally.note(Ident::Dns(number, private.map(str::to_string)), measure, sizes);
            }
            tally.count(catalog, measure, true, ids);
            let seen = tally.dnssec.entry((measure, number, private.map(str::to_string))).or_default();
            seen.answers += 1;
            seen.records += row.records.unwrap_or(1);
            seen.largest = seen.largest.max(size.unwrap_or(0));
            if let Some(zone) = set(&row.zone)
                && !seen.zones.contains(zone) {
                    seen.zones.insert(zone.to_string());
                }
        }
        Proto::Ike => {
            std::str::from_utf8(line).map_err(|_| Bad)?;
            let row: IkeRow = serde_json::from_slice(line).map_err(|_| Bad)?;
            tally.pqsee_logs = true;
            // The keys that the log measures are of the main key exchange. The additional ones run encrypted.
            let main = [row.initiator_key_bytes.unwrap_or(0), row.responder_key_bytes.unwrap_or(0)];
            // One additional key exchange is enough for a hybrid tunnel, so the lists count together.
            let mut methods = |measure: Measure, first: &[u32], more: &Option<Vec<u32>>, present: bool| {
                let unknown: BTreeSet<u32> = first.iter().chain(more.iter().flatten()).copied().collect();
                for code in unknown {
                    match resolve.code(Protocol::IkeKe, code) {
                        Some(id) => ids.push(id),
                        None if !unlisted::classical_code(Protocol::IkeKe, code) => {
                            let sizes = if measure == Measure::IkeKex && row.key_exchange == Some(code) { main } else { [0, 0] };
                            tally.note(Ident::Code(Protocol::IkeKe, code), measure, sizes);
                        }
                        None => {}
                    }
                }
                tally.count(catalog, measure, present, ids);
            };
            methods(Measure::IkeKex, row.key_exchange.as_slice(), &row.additional_key_exchanges, row.key_exchange.is_some());
            let offer = row.initiator_key_exchanges.as_deref();
            methods(Measure::IkeKexOffer, offer.unwrap_or_default(), &row.initiator_additional_key_exchanges, offer.is_some());
            if let Some(method) = row.key_exchange {
                // One side without support is enough for a no; a yes needs both sides.
                let ppk = match (row.initiator_ppk, row.responder_ppk) {
                    (Some(true), Some(true)) => Some(true),
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    _ => None,
                };
                *tally.ike.entry((method, row.additional_key_exchanges.unwrap_or_default(), ppk)).or_default() += 1;
            }
        }
        Proto::WireGuard => {
            std::str::from_utf8(line).map_err(|_| Bad)?;
            let row: WireGuardRow = serde_json::from_slice(line).map_err(|_| Bad)?;
            tally.pqsee_logs = true;
            // WireGuard sends no identifier. The log has the names of the same key exchanges in TLS.
            let method = set(&row.key_exchange);
            match method.map(|name| (name, resolve.name(Protocol::TlsGroup, name))) {
                Some((_, Some(id))) => ids.push(id),
                Some((name, None)) if name != "x25519" => {
                    tally.note(Ident::Name(Protocol::TlsGroup, name.to_string()), Measure::WireGuardKex, [0, 0]);
                }
                _ => {}
            }
            tally.count(catalog, Measure::WireGuardKex, method.is_some(), ids);
            if let Some(method) = method {
                let text = |field: &Option<String>| set(field).unwrap_or("").to_string();
                let key = [text(&row.product), text(&row.peer_discovery), text(&row.cipher_suite), method.to_string()];
                // A log of another program can have any text here.
                if tally.wireguard.len() < MAX_UNLISTED || tally.wireguard.contains_key(&key) {
                    *tally.wireguard.entry(key).or_default() += 1;
                }
            }
        }
    }
    Ok(())
}

/// The OID that names a private DNSSEC algorithm. Only 254, PRIVATEOID, has one: the text of 253,
/// PRIVATEDNS, is a domain name, which can look like an OID.
fn private_oid(number: u32, private: Option<&str>) -> Option<&str> {
    private.filter(|_| number == 254)
}

/// An algorithm as a protocol writes it, to look it up in the catalog.
pub enum Named<'a> {
    /// A TLS named group's code point.
    TlsGroup(u32),
    /// An SSH key exchange method's name.
    SshKex(&'a str),
    /// The OID of a certificate algorithm, dotted.
    Oid(&'a str),
    /// A DNSSEC algorithm number.
    Dnssec(u32),
}

/// The short name of an IKEv2 key exchange method.
pub fn ike_name(code: u32) -> String {
    crate::capture::ike::method_name(code)
}

/// The IANA mnemonic of a classical DNSSEC algorithm, or its number.
pub fn dnssec_name(number: u32) -> String {
    match dnssec_mnemonic(number) {
        "" => format!("algorithm {number}"),
        mnemonic => mnemonic.to_string(),
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct CatalogCounts {
    pub total: usize,
    pub used: usize,
}

/// A sovereign post-quantum algorithm seen in the traffic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SovereignPqc {
    pub name: &'static str,
    pub origin: &'static str,
    pub kind: &'static str,
    /// Records that use it; 0 while only a server key share has shown it.
    pub records: u64,
}

/// The measures of the printed PQC adoption summary, with their log field.
const SUMMARY_MEASURES: [(Measure, &str); 5] = [
    (Measure::TlsGroup, "curve"),
    (Measure::SshKex, "kex_alg"),
    (Measure::SshHostKey, "host_key_alg"),
    (Measure::CertKey, "certificate.key_alg"),
    (Measure::CertSignature, "certificate.sig_alg"),
];

/// The extended tally of a capture in progress, fed one record at a time (`--live`).
/// It counts with the code of the report, so both give the same numbers.
///
/// A run without `--extended` prints only the PQC adoption summary, whose
/// labels (`catalog.rs`) differ from the identifier catalog. In that mode the
/// tally counts the summary's measures with the summary's labels, and reports a
/// post-quantum algorithm only when the summary counts it as one too.
pub struct LiveTally {
    catalog: &'static Catalog,
    tally: Tally<'static>,
    resolve: Resolver<'static>,
    ids: Vec<usize>,
    pqc_catalog_size: usize,
    pqc_ids: HashSet<usize>,
    client_offers: (u64, u64),
    pqc_by_kind: BTreeMap<&'static str, CatalogCounts>,
    pqc_records: u64,
    kex_offer: Option<Option<&'static str>>,
    /// The summary's counts of its measures, without `--extended`.
    summary: Option<HashMap<Measure, Coverage>>,
    /// The summary's verdicts on the fields of the last record.
    verdicts: Vec<(Measure, SummaryVerdict)>,
}

impl Default for LiveTally {
    fn default() -> Self {
        LiveTally::new(Catalog::builtin(), false)
    }
}

impl LiveTally {
    /// A tally that names algorithms with `catalog`. With `summary`, the
    /// measures of the printed summary count as the summary counts them.
    pub fn new(catalog: &'static Catalog, summary: bool) -> Self {
        let mut pqc_by_kind = BTreeMap::new();
        for entry in catalog.entries().filter(|entry| entry.is_post_quantum()) {
            pqc_by_kind.entry(entry.kind.as_str()).or_insert_with(CatalogCounts::default).total += 1;
        }
        LiveTally {
            catalog,
            tally: Tally { track: true, ..Tally::default() },
            resolve: Resolver::new(catalog),
            ids: Vec::new(),
            pqc_catalog_size: pqc_by_kind.values().map(|counts| counts.total).sum(),
            pqc_ids: HashSet::new(),
            client_offers: (0, 0),
            pqc_by_kind,
            pqc_records: 0,
            kex_offer: None,
            summary: summary.then(HashMap::new),
            verdicts: Vec::new(),
        }
    }

    /// Counts one record and returns the post-quantum algorithms it has in use.
    /// A record that does not parse is skipped.
    pub fn record(&mut self, proto: Proto, line: &[u8]) -> Vec<(Measure, &'static str)> {
        self.ids.clear();
        self.tally.recent_unlisted.clear();
        let _ = scan_line(&mut self.tally, &mut self.resolve, &mut self.ids, self.catalog, proto, line);
        if let Some(summary) = &mut self.summary {
            self.verdicts.clear();
            for (field, verdict) in crate::analyze::summary_fields(proto, line).unwrap_or_default() {
                let Some(&(measure, _)) = SUMMARY_MEASURES.iter().find(|(_, f)| *f == field) else { continue };
                let counts = summary.entry(measure).or_default();
                counts.records += 1;
                counts.with_value += u64::from(verdict != SummaryVerdict::Unnamed);
                counts.pqc += u64::from(verdict == SummaryVerdict::Pqc);
                counts.listed += u64::from(matches!(verdict, SummaryVerdict::Pqc | SummaryVerdict::Classical));
                self.verdicts.push((measure, verdict));
            }
            // Keep only the algorithms that the summary counts as post-quantum.
            let verdicts = &self.verdicts;
            let summary_measure = |measure: Measure| SUMMARY_MEASURES.iter().any(|(m, _)| *m == measure);
            self.tally.recent.retain(|&(measure, _)| {
                !summary_measure(measure) || verdicts.iter().any(|&(m, v)| m == measure && v == SummaryVerdict::Pqc)
            });
        }
        // Count the handshake once even when several client lists contain PQC.
        if let Some(pqc) = self.tally.client_offer.take() {
            self.client_offers.0 += u64::from(pqc);
            self.client_offers.1 += 1;
        }
        let catalog = self.catalog;
        self.kex_offer = self.tally.kex_offer.take().map(|id| id.map(|id| catalog.get(id).name.as_str()));
        if !self.tally.recent.is_empty() {
            self.pqc_records += 1;
            self.pqc_ids.extend(self.tally.recent.iter().map(|&(_, id)| id));
        }
        self.tally.recent.drain(..).map(|(measure, id)| (measure, catalog.get(id).name.as_str())).collect()
    }

    /// Whether the last record has an identifier of `measure` that nothing names.
    pub(crate) fn last_unlisted(&self, measure: Measure) -> bool {
        self.tally.recent_unlisted.contains(&measure)
    }

    /// The client key exchange offer of the last record: None without a
    /// client list, otherwise the post-quantum key exchange it offered, if any.
    pub(crate) fn last_kex_offer(&self) -> Option<Option<&'static str>> {
        self.kex_offer
    }

    /// Records offering PQC and all records with a client offer, including TLS over QUIC.
    pub(crate) fn client_offers(&self) -> (u64, u64) {
        self.client_offers
    }

    /// The counts of a measure. Without `--extended` the summary's measures
    /// count as the printed summary counts them.
    pub fn coverage(&self, measure: Measure) -> Coverage {
        let counts = match &self.summary {
            Some(summary) if SUMMARY_MEASURES.iter().any(|(m, _)| *m == measure) => summary,
            _ => &self.tally.coverage,
        };
        counts.get(&measure).copied().unwrap_or_default()
    }

    /// Without `--extended`: the summary's verdict on a field of the last record.
    pub(crate) fn summary_verdict(&self, measure: Measure) -> Option<SummaryVerdict> {
        self.summary.as_ref()?;
        self.verdicts.iter().find(|(m, _)| *m == measure).map(|&(_, verdict)| verdict)
    }

    /// Without `--extended`: the summary's verdict on an algorithm that a
    /// handshake field names, by the text that its log record would carry.
    pub(crate) fn summary_verdict_of(&self, named: &Named, text: &str) -> Option<SummaryVerdict> {
        self.summary.as_ref()?;
        let field = match named {
            Named::TlsGroup(_) => "curve",
            Named::SshKex(_) => "kex_alg",
            Named::Oid(_) => "certificate.sig_alg",
            Named::Dnssec(_) => return None,
        };
        Some(crate::analyze::summary_verdict(field, Some(text)))
    }

    /// The catalog's name for the algorithm when it is post-quantum or hybrid.
    pub fn post_quantum(&mut self, named: &Named) -> Option<&'static str> {
        let id = self.pqc_id(named)?;
        Some(self.catalog.get(id).name.as_str())
    }

    /// TLS and QUIC server shares can precede their log records. Only record()
    /// increments the record count, using the same set of catalog IDs.
    pub(crate) fn observe_server_group(&mut self, code: u32) -> Option<&'static str> {
        let id = self.pqc_id(&Named::TlsGroup(code))?;
        self.pqc_ids.insert(id);
        Some(self.catalog.get(id).name.as_str())
    }

    fn pqc_id(&mut self, named: &Named) -> Option<usize> {
        let id = match named {
            Named::TlsGroup(code) => self.resolve.code(Protocol::TlsGroup, *code),
            Named::SshKex(name) => self.resolve.name(Protocol::SshKex, name),
            Named::Oid(oid) => self.resolve.oid(oid),
            Named::Dnssec(number) => self.resolve.code(Protocol::DnssecAlg, *number),
        }?;
        self.catalog.get(id).is_post_quantum().then_some(id)
    }

    /// The post-quantum algorithms of a measure with their records, most frequent first.
    pub fn algorithms(&self, measure: Measure) -> Vec<(&'static str, u64)> {
        let mut found: Vec<(&'static str, u64)> = self
            .tally
            .identifiers
            .iter()
            .filter(|((m, id), _)| *m == measure && self.catalog.get(*id).is_post_quantum())
            .map(|((_, id), records)| (self.catalog.get(*id).name.as_str(), *records))
            .collect();
        found.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        found
    }

    /// Identifiers in no catalog that may be post-quantum.
    pub fn unlisted(&self) -> usize {
        self.tally.unlisted.len()
    }

    /// Distinct catalog entries in use and records using at least one of them.
    pub(crate) fn pqc_totals(&self) -> (usize, u64) {
        (self.pqc_ids.len(), self.pqc_records)
    }

    /// Count each catalog identifier once, even when both TLS and QUIC use it.
    pub(crate) fn pqc_distribution(&self) -> BTreeMap<&'static str, CatalogCounts> {
        let mut kinds = self.pqc_by_kind.clone();
        for &id in &self.pqc_ids {
            kinds.get_mut(self.catalog.get(id).kind.as_str()).expect("PQC catalog kind").used += 1;
        }
        kinds
    }

    /// Sovereign post-quantum catalog entries in use of all of them, and those
    /// in use, most frequent first.
    pub(crate) fn pqc_sovereign(&self) -> (CatalogCounts, Vec<SovereignPqc>) {
        let total = self.catalog.entries().filter(|entry| entry.is_sovereign_pqc()).count();
        let mut seen: Vec<SovereignPqc> = self
            .pqc_ids
            .iter()
            .map(|&id| (id, self.catalog.get(id)))
            .filter(|(_, entry)| entry.is_sovereign_pqc())
            .map(|(id, entry)| SovereignPqc {
                name: entry.name.as_str(),
                origin: entry.origin.as_str(),
                kind: entry.kind.as_str(),
                records: self.tally.identifiers.iter().filter(|((measure, i), _)| *i == id && measure.spec().role == Role::InUse).map(|(_, n)| n).sum(),
            })
            .collect();
        seen.sort_by(|a, b| b.records.cmp(&a.records).then(a.name.cmp(b.name)));
        (CatalogCounts { total, used: seen.len() }, seen)
    }

    pub(crate) fn pqc_catalog_entries(&self) -> usize {
        self.pqc_catalog_size
    }

    pub fn catalog_entries(&self) -> usize {
        self.catalog.len()
    }
}

/// The result of an extended run.
pub struct Report<'a> {
    catalog: &'a Catalog,
    days: BTreeMap<String, HashMap<Measure, Coverage>>,
    total: Tally<'a>,
}

/// Scans the archives with up to `jobs` workers.
pub fn run<'a>(archives: &[&Archive], catalog: &'a Catalog, jobs: usize) -> Result<Report<'a>, Failure> {
    let mut days: BTreeMap<String, HashMap<Measure, Coverage>> = BTreeMap::new();
    let mut total = Tally::default();
    pool::run(archives, jobs, |a| scan(a, catalog).map(|t| (a.day.clone(), t)), |(day, tally)| {
        let daily = days.entry(day).or_default();
        for (measure, coverage) in &tally.coverage {
            daily.entry(*measure).or_default().merge(coverage);
        }
        total.merge(tally);
    })?;
    Ok(Report { catalog, days, total })
}

/// IANA mnemonics of the classical DNSSEC algorithms, to label the numbers.
fn dnssec_mnemonic(number: u32) -> &'static str {
    match number {
        1 => "RSAMD5",
        3 => "DSA",
        5 => "RSASHA1",
        6 => "DSA-NSEC3-SHA1",
        7 => "RSASHA1-NSEC3-SHA1",
        8 => "RSASHA256",
        10 => "RSASHA512",
        12 => "ECC-GOST",
        13 => "ECDSAP256SHA256",
        14 => "ECDSAP384SHA384",
        15 => "ED25519",
        16 => "ED448",
        17 => "SM2SM3",
        23 => "ECC-GOST12",
        252 => "INDIRECT",
        253 => "PRIVATEDNS",
        254 => "PRIVATEOID",
        _ => "",
    }
}

/// A classical DNSSEC signature is at most 512 bytes (RSA-4096) and a key at
/// most about 520; the smallest post-quantum ones (Falcon-512) are 666 and 897.
const LARGE_DNSSEC_BYTES: u64 = 600;

fn percent(part: u64, whole: u64) -> String {
    if whole > 0 { format!("{:.6}", (100 * part) as f64 / whole as f64) } else { String::new() }
}

impl Report<'_> {
    fn coverage(&self, measure: Measure) -> Coverage {
        self.total.coverage.get(&measure).copied().unwrap_or_default()
    }

    /// Catalog entries seen for a measure, most frequent first.
    fn seen(&self, measure: Measure) -> Vec<(usize, u64)> {
        let mut seen: Vec<(usize, u64)> =
            self.total.identifiers.iter().filter(|((m, _), _)| *m == measure).map(|((_, id), n)| (*id, *n)).collect();
        seen.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        seen
    }

    /// The DNSSEC algorithm label: the catalog name, else the IANA mnemonic.
    fn dnssec_label(&self, number: u32, private: Option<&str>) -> String {
        let entry = match private_oid(number, private) {
            Some(oid) => self.catalog.oid(oid),
            None => self.catalog.code(Protocol::DnssecAlg, number),
        };
        match entry {
            Some(entry) => entry.name.clone(),
            None => dnssec_mnemonic(number).to_string(),
        }
    }

    /// Writes the six extended CSVs into `directory`.
    pub fn publish(&self, directory: &Path) -> io::Result<()> {
        let scopes = self
            .days
            .iter()
            .map(|(day, coverage)| (day.as_str(), coverage))
            .chain(std::iter::once(("TOTAL", &self.total.coverage)));
        let mut rows = Vec::new();
        for (day, coverage) in scopes {
            for measure in Measure::ALL {
                let Some(c) = coverage.get(&measure) else { continue };
                let spec = measure.spec();
                rows.push(row![
                    day,
                    spec.protocol,
                    spec.name,
                    spec.role.name(),
                    c.records,
                    c.with_value,
                    c.pqc,
                    percent(c.pqc, c.with_value),
                    c.listed,
                ]);
            }
        }
        write_table(
            &directory.join("extended-adoption.csv"),
            &[
                "archive_date",
                "protocol",
                "measure",
                "role",
                "log_records",
                "records_with_value",
                "pqc_records",
                "pqc_pct_of_records_with_value",
                "catalog_records",
            ],
            rows,
        )?;

        let mut rows = Vec::new();
        for measure in Measure::ALL {
            let spec = measure.spec();
            for (id, records) in self.seen(measure) {
                let entry = self.catalog.get(id);
                rows.push(row![
                    spec.protocol,
                    spec.name,
                    spec.role.name(),
                    entry.protocol.name(),
                    entry.value.as_str(),
                    entry.name.as_str(),
                    entry.family.as_str(),
                    entry.kind.as_str(),
                    entry.origin.as_str(),
                    entry.status.as_str(),
                    entry.endorsed_by.join(";"),
                    records,
                ]);
            }
        }
        write_table(
            &directory.join("extended-algorithms.csv"),
            &[
                "protocol",
                "measure",
                "role",
                "identifier_type",
                "identifier",
                "name",
                "family",
                "kind",
                "origin",
                "status",
                "endorsed_by",
                "records",
            ],
            rows,
        )?;

        // (grouping, value, measure) → [classical, post-quantum] records.
        let mut groups: BTreeMap<(Grouping, &str, Measure), [u64; 2]> = BTreeMap::new();
        for ((measure, grouping, value, post_quantum), n) in &self.total.groups {
            groups.entry((*grouping, value, *measure)).or_default()[usize::from(*post_quantum)] += n;
        }
        write_table(
            &directory.join("extended-origins.csv"),
            &["grouping", "value", "protocol", "measure", "role", "pqc_records", "classical_records"],
            groups.iter().map(|((grouping, value, measure), [classical, pqc])| {
                let spec = measure.spec();
                row![grouping.name(), *value, spec.protocol, spec.name, spec.role.name(), *pqc, *classical]
            }),
        )?;

        write_table(
            &directory.join("extended-unlisted.csv"),
            &[
                "protocol",
                "measure",
                "role",
                "identifier",
                "records",
                "largest_key_or_client_share_bytes",
                "largest_signature_or_server_share_bytes",
                "verdict",
                "size_candidates",
            ],
            self.unlisted().into_iter().map(|(measure, ident, seen, verdict, candidates)| {
                let spec = measure.spec();
                row![
                    spec.protocol,
                    spec.name,
                    spec.role.name(),
                    shown(&ident.to_string()),
                    seen.records,
                    seen.sizes[0],
                    seen.sizes[1],
                    verdict,
                    candidates.join(";"),
                ]
            }),
        )?;

        let mut dnssec: Vec<(&DnssecKey, &DnsAlgorithm)> = self.total.dnssec.iter().collect();
        dnssec.sort_by(|a, b| a.0.cmp(b.0));
        write_table(
            &directory.join("extended-dnssec.csv"),
            &["measure", "algorithm", "private_algorithm", "name", "answers", "records", "zones", "largest_key_or_signature_bytes", "note"],
            dnssec.into_iter().map(|((measure, number, private), seen)| {
                row![
                    measure.spec().name,
                    u64::from(*number),
                    shown(private.as_deref().unwrap_or("")),
                    self.dnssec_label(*number, private.as_deref()),
                    seen.answers,
                    seen.records,
                    seen.zones.len(),
                    seen.largest,
                    self.dnssec_note(*measure, *number, private.as_deref(), seen),
                ]
            }),
        )?;

        write_table(
            &directory.join("extended-ike.csv"),
            &["key_exchange", "additional_key_exchanges", "negotiations", "both_support_ppk", "transition"],
            self.ike().into_iter().map(|((method, more, ppk), n)| {
                let names: Vec<String> = more.iter().map(|code| self.ike_label(*code)).collect();
                let ppk = ppk.map_or("unknown", |both| if both { "yes" } else { "no" });
                row![self.ike_label(*method), names.join(";"), n, ppk, self.ike_transition(*method, more)]
            }),
        )?;

        write_table(
            &directory.join("extended-wireguard.csv"),
            &["product", "peer_discovery", "cipher_suite", "key_exchange", "handshakes", "transition"],
            self.wireguard().into_iter().map(|([product, discovery, suite, method], n)| {
                row![shown(product), shown(discovery), shown(suite), shown(method), n, self.wireguard_transition(method)]
            }),
        )
    }

    /// The handshakes of WireGuard, most frequent first.
    fn wireguard(&self) -> Vec<(&WireGuardKey, u64)> {
        let mut rows: Vec<(&WireGuardKey, u64)> = self.total.wireguard.iter().map(|(key, n)| (key, *n)).collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        rows
    }

    /// The transition priority of a WireGuard key exchange, by the catalog of the report.
    fn wireguard_transition(&self, method: &str) -> &'static str {
        match self.catalog.name(Protocol::TlsGroup, method) {
            Some(id) if id.is_post_quantum() => endorsed(id).name(),
            _ => classify("curve", method).map_or("", |v| if v.priority.is_post_quantum() { Priority::Undetermined } else { v.priority }.name()),
        }
    }

    /// The key exchanges of IKEv2, most frequent first.
    fn ike(&self) -> Vec<(&IkeKey, u64)> {
        let mut rows: Vec<(&IkeKey, u64)> = self.total.ike.iter().map(|(key, n)| (key, *n)).collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        rows
    }

    /// The catalog name of an IKEv2 key exchange method, else its short name.
    fn ike_label(&self, code: u32) -> String {
        self.catalog.code(Protocol::IkeKe, code).map_or_else(|| ike_name(code), |entry| entry.name.clone())
    }

    /// The transition priority of a tunnel: a post-quantum method makes it post-quantum.
    /// The catalog of the report decides what is post-quantum, as in its counts.
    fn ike_transition(&self, method: u32, more: &[u32]) -> &'static str {
        let priority = |code: u32| match self.catalog.code(Protocol::IkeKe, code) {
            Some(id) if id.is_post_quantum() => Some(endorsed(id)),
            _ => classify("ike", &ike_name(code)).map(|v| if v.priority.is_post_quantum() { Priority::Undetermined } else { v.priority }),
        };
        let all = || std::iter::once(&method).chain(more).filter_map(|code| priority(*code));
        all().filter(|priority| priority.is_post_quantum()).max().or_else(|| all().next()).map_or("", |priority| priority.name())
    }

    /// Unlisted identifiers with their verdict and size-matched candidates.
    fn unlisted(&self) -> Vec<(Measure, &Ident, Unlisted, String, Vec<String>)> {
        let mut rows: Vec<_> = self
            .total
            .unlisted
            .iter()
            .map(|((measure, ident), seen)| {
                let signature = measure.spec().class == Class::Signature;
                let mut verdict: Vec<String> = Vec::new();
                match ident {
                    Ident::Code(protocol, code) if unlisted::private_use(*protocol, *code) => verdict.push("private-use code point".into()),
                    Ident::Dns(number, _) if unlisted::private_use(Protocol::DnssecAlg, *number) => {
                        verdict.push("private-use algorithm number".into());
                    }
                    Ident::Dns(number, _) if !dnssec_mnemonic(*number).is_empty() => {
                        verdict.push(format!("number of {}, but larger than it allows", dnssec_mnemonic(*number)));
                    }
                    _ => {}
                }
                let oid = match ident {
                    Ident::Oid(oid) => Some(oid.as_str()),
                    Ident::Dns(_, Some(private)) => Some(private.as_str()),
                    _ => None,
                };
                if let Some(nation) = oid.and_then(unlisted::national_arc) {
                    verdict.push(format!("OID under the {nation} arc"));
                }
                let kinds = if signature { [Sized::Key, Sized::Signature] } else { [Sized::Share, Sized::Share] };
                let sized: Vec<(Sized, u64)> =
                    kinds.into_iter().zip(seen.sizes).filter(|(kind, bytes)| unlisted::post_quantum_sized(*kind, *bytes)).collect();
                if !sized.is_empty() && sized.iter().all(|(kind, bytes)| unlisted::rsa_sized(*kind, *bytes)) {
                    verdict.push(RSA_SIZED.into());
                } else if !sized.is_empty() {
                    verdict.push("post-quantum sized".into());
                }
                // Small sizes match classical algorithms as well (an Ed25519 key is as long as
                // an SLH-DSA-128 one), so only a post-quantum size makes a match evidence.
                let candidates =
                    if sized.is_empty() { Vec::new() } else { Sizes::builtin().candidates(signature, seen.sizes[0], seen.sizes[1]) };
                (*measure, ident, *seen, verdict.join("; "), candidates)
            })
            .collect();
        // Strongest evidence first: a size match, then a post-quantum size, then a code or arc.
        let rank = |row: &(Measure, &Ident, Unlisted, String, Vec<String>)| {
            let evidence = if !row.4.is_empty() {
                0
            } else if row.3.contains("post-quantum sized") {
                1
            } else if !row.3.is_empty() && row.3 != RSA_SIZED {
                2
            } else {
                3
            };
            (evidence, std::cmp::Reverse(row.2.records), row.0, row.1.to_string())
        };
        rows.sort_by_cached_key(rank);
        rows
    }

    fn dnssec_note(&self, measure: Measure, number: u32, private: Option<&str>, seen: &DnsAlgorithm) -> &'static str {
        let entry = match private_oid(number, private) {
            Some(oid) => self.catalog.oid(oid),
            None => self.catalog.code(Protocol::DnssecAlg, number),
        };
        if entry.is_some_and(|e| e.is_post_quantum()) {
            "post-quantum"
        } else if measure != Measure::DnsDelegation && seen.largest > LARGE_DNSSEC_BYTES {
            "larger than any classical algorithm: possibly post-quantum"
        } else {
            ""
        }
    }

    /// A plain-text summary: signatures first, then key exchange, origins
    /// and endorsements, and what the logs could not show.
    pub fn summary(&self) -> String {
        let span = match (self.days.keys().next(), self.days.keys().next_back()) {
            (Some(first), Some(last)) if first == last => format!(", {first}"),
            (Some(first), Some(last)) => format!(", {first} to {last}"),
            _ => String::new(),
        };
        let mut text = format!("Extended PQC report{span} (identifier catalog: {}):\n", count(self.catalog.len() as u64, "entry", "entries"));
        let sections = [
            ("Signatures in use", Class::Signature, Role::InUse),
            ("Signatures offered", Class::Signature, Role::Offered),
            ("Key exchange in use", Class::KeyExchange, Role::InUse),
            ("Key exchange offered", Class::KeyExchange, Role::Offered),
        ];
        let mut missing: Vec<Measure> = Vec::new();
        for (title, class, role) in sections {
            let mut lines = String::new();
            for measure in Measure::ALL {
                let spec = measure.spec();
                if spec.class != class || spec.role != role {
                    continue;
                }
                let c = self.coverage(measure);
                if c.with_value == 0 {
                    if c.records > 0 || spec.protocol == "DNSSEC" {
                        missing.push(measure);
                    }
                    continue;
                }
                let post_quantum: Vec<(usize, u64)> =
                    self.seen(measure).into_iter().filter(|(id, _)| self.catalog.get(*id).is_post_quantum()).collect();
                let mut names: Vec<String> =
                    post_quantum.iter().take(3).map(|(id, n)| format!("{} {n}", self.catalog.get(*id).name)).collect();
                if post_quantum.len() > 3 {
                    names.push(format!("+{} more", post_quantum.len() - 3));
                }
                let counts = format!("{} of {} {}", c.pqc, c.with_value, spec.unit);
                let share = format!("{:5.1}%", 100.0 * c.pqc as f64 / c.with_value as f64);
                lines += format!("  {:<36} {counts:<28} {share}  {}", spec.label, names.join(", ")).trim_end();
                lines.push('\n');
            }
            if !lines.is_empty() {
                text += &format!("{title}:\n{lines}");
            }
        }

        // National algorithms that are not post-quantum, such as SM2.
        let mut national: Vec<(u64, String)> = Vec::new();
        for measure in Measure::ALL {
            for (id, n) in self.seen(measure) {
                let entry = self.catalog.get(id);
                if !entry.is_post_quantum() {
                    national.push((n, format!("{} {n} ({})", entry.name, measure.spec().label)));
                }
            }
        }
        if !national.is_empty() {
            national.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            let shown: Vec<&str> = national.iter().take(6).map(|(_, line)| line.as_str()).collect();
            let more = if national.len() > 6 { format!(", +{} more", national.len() - 6) } else { String::new() };
            text += &format!("National algorithms that are not post-quantum:\n  {}{more}\n", shown.join(", "));
        }

        for (title, grouping) in [("By origin", Grouping::Origin), ("By endorsement", Grouping::EndorsedBy)] {
            // value → [records in use, records offered], post-quantum only.
            let mut totals: BTreeMap<&str, [u64; 2]> = BTreeMap::new();
            for ((measure, g, value, post_quantum), n) in &self.total.groups {
                if *g == grouping && *post_quantum && measure.spec().class != Class::Cipher {
                    totals.entry(value).or_default()[usize::from(measure.spec().role == Role::Offered)] += n;
                }
            }
            if totals.is_empty() {
                continue;
            }
            let mut order: Vec<(&str, [u64; 2])> = totals.into_iter().collect();
            order.sort_by(|a, b| (b.1[0], b.1[1]).cmp(&(a.1[0], a.1[1])).then(a.0.cmp(b.0)));
            text += &format!("{title} (post-quantum records; a record counts once in each measure):\n");
            for (value, [in_use, offered]) in order {
                text += &format!("  {value:<16} in use {in_use:<12} offered {offered}\n");
            }
        }

        let mut dnssec: Vec<(&DnssecKey, &DnsAlgorithm)> =
            self.total.dnssec.iter().filter(|((m, ..), _)| *m == Measure::DnsSignature).collect();
        if !dnssec.is_empty() {
            dnssec.sort_by(|a, b| b.1.answers.cmp(&a.1.answers).then(a.0.cmp(b.0)));
            text += "DNSSEC signature algorithms (RRSIG):\n";
            for ((measure, number, private), seen) in dnssec.iter().take(8) {
                let label = self.dnssec_label(*number, private.as_deref());
                let note = self.dnssec_note(*measure, *number, private.as_deref(), seen);
                let private = private.as_deref().map(|p| format!(" [{}]", shown(p))).unwrap_or_default();
                let note = if note.is_empty() { String::new() } else { format!("  <- {note}") };
                text += &format!(
                    "  {number:>3} {:<20} {}, {}, signatures up to {} bytes{note}\n",
                    format!("{label}{private}"),
                    count(seen.answers, "answer", "answers"),
                    count(seen.zones.len() as u64, "zone", "zones"),
                    seen.largest
                );
            }
            if dnssec.len() > 8 {
                text += &format!("  +{} more in extended-dnssec.csv\n", dnssec.len() - 8);
            }
        }

        let ike = self.ike();
        if !ike.is_empty() {
            text += "IKEv2 key exchanges of VPN tunnels (the additional ones run encrypted):\n";
            // The file tells "no" from "unknown" for the preshared key. Here they are one line.
            let mut lines: Vec<(String, bool, u64)> = Vec::new();
            for ((method, more, ppk), n) in ike {
                let names: Vec<String> = std::iter::once(method).chain(more).map(|code| self.ike_label(*code)).collect();
                let (names, both) = (names.join(" + "), *ppk == Some(true));
                match lines.iter_mut().find(|line| line.0 == names && line.1 == both) {
                    Some(line) => line.2 += n,
                    None => lines.push((names, both, n)),
                }
            }
            lines.sort_by_key(|line| std::cmp::Reverse(line.2));
            for (names, both, n) in lines.iter().take(8) {
                let note = if *both { ", both sides support a post-quantum preshared key" } else { "" };
                text += &format!("  {names:<36} {}{note}\n", count(*n, "negotiation", "negotiations"));
            }
            if lines.len() > 8 {
                text += &format!("  +{} more in extended-ike.csv\n", lines.len() - 8);
            }
        }

        let wireguard = self.wireguard();
        if !wireguard.is_empty() {
            text += "WireGuard key exchanges (a preshared key, which can add post-quantum protection, is not visible):\n";
            for ([product, discovery, _, method], n) in wireguard.iter().take(8) {
                let by = match (product.as_str(), discovery.as_str()) {
                    ("", "ICE") => ", peers found with ICE (NetBird and other products)".to_string(),
                    ("", _) => String::new(),
                    (product, _) => format!(", {}", shown(product)),
                };
                text += &format!("  {:<36} {}{by}\n", shown(method), count(*n, "handshake", "handshakes"));
            }
            if wireguard.len() > 8 {
                text += &format!("  +{} more in extended-wireguard.csv\n", wireguard.len() - 8);
            }
        }

        // Identifiers nothing names: where unregistered national and test algorithms show.
        let unlisted = self.unlisted();
        let suspects: Vec<_> = unlisted.iter().filter(|row| (!row.3.is_empty() && row.3 != RSA_SIZED) || !row.4.is_empty()).collect();
        if !suspects.is_empty() {
            text += "Unlisted identifiers that may be post-quantum (in no catalog, not a known classical algorithm):\n";
            for (measure, ident, seen, verdict, candidates) in suspects.iter().take(8) {
                let mut notes: Vec<String> = Vec::new();
                if !verdict.is_empty() {
                    notes.push(verdict.clone());
                }
                let sizes: Vec<String> = seen.sizes.iter().filter(|bytes| **bytes > 0).map(u64::to_string).collect();
                if !sizes.is_empty() {
                    notes.push(format!("sizes up to {} bytes", sizes.join(" and ")));
                }
                if !candidates.is_empty() {
                    let shown: Vec<&str> = candidates.iter().take(3).map(String::as_str).collect();
                    notes.push(format!("sizes match {}", shown.join(", ")));
                }
                text += &format!("  {:<36} {:<24} {}  {}\n", measure.spec().label, shown(&ident.to_string()), count(seen.records, "record", "records"), notes.join("; "));
            }
            if suspects.len() > 8 {
                text += &format!("  +{} more in extended-unlisted.csv\n", suspects.len() - 8);
            }
        }
        if unlisted.len() > suspects.len() {
            text += &format!(
                "{} other unlisted identifiers show no sign of being post-quantum: see extended-unlisted.csv.\n",
                unlisted.len() - suspects.len()
            );
        }

        // Certificates whose signature algorithm the log does not name.
        let signatures = self.coverage(Measure::CertSignature);
        if signatures.records > signatures.with_value {
            text += &format!(
                "{} of {} certificates name no signature algorithm: Zeek leaves it empty when OpenSSL does not know the OID. \
                 `pqsee capture --extended` logs the OID.\n",
                signatures.records - signatures.with_value,
                signatures.records
            );
        }
        if !missing.is_empty() {
            let labels = |of: &dyn Fn(Measure) -> bool| -> Vec<&str> {
                missing.iter().filter(|m| of(**m)).map(|m| m.spec().label).collect()
            };
            let unlogged = |m: Measure| !self.total.pqsee_logs && (m.needs_policy() || m.spec().pqsee_only);
            let notes = [
                ("Not in these logs (Zeek needs policy/protocols/ssl/ssl-log-ext)", labels(&|m| unlogged(m) && m.needs_policy())),
                ("Not in these logs (only `pqsee capture --extended` records them)", labels(&|m| unlogged(m) && !m.needs_policy())),
                // The line above explains certificates without a signature algorithm.
                ("None in this traffic", labels(&|m| !unlogged(m) && m != Measure::CertSignature)),
            ];
            for (note, labels) in notes.iter().filter(|(_, labels)| !labels.is_empty()) {
                text += &format!("{note}: {}.\n", labels.join(", "));
            }
        }
        text += "In use: a peer selected or sent the algorithm. Offered: a peer listed it. Shares are of the records that carry the field.\n";
        text
    }

    /// Distinct catalog entries seen, for tests and callers that want totals.
    pub fn identifiers_seen(&self) -> BTreeSet<usize> {
        self.total.identifiers.keys().map(|(_, id)| *id).collect()
    }
}

/// "1 answer", "2 answers".
fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tally<'a>(catalog: &'a Catalog, proto: Proto, lines: &[&str]) -> Tally<'a> {
        let dir = tempfile::tempdir().unwrap();
        let day = dir.path().join("2025-12-11");
        std::fs::create_dir(&day).unwrap();
        let hour = if cfg!(windows) { "10_00_00-11_00_00" } else { "10:00:00-11:00:00" };
        let path = day.join(format!("{}.{hour}.log.gz", proto.name()));
        let mut encoder = flate2::write::GzEncoder::new(std::fs::File::create(&path).unwrap(), flate2::Compression::default());
        for line in lines {
            io::Write::write_all(&mut encoder, format!("{line}\n").as_bytes()).unwrap();
        }
        encoder.finish().unwrap();
        let archives = crate::analyze::discover_logs(dir.path(), None, None, true).unwrap_or_else(|_| panic!("archive"));
        scan_archive(&archives[0], catalog).unwrap_or_else(|_| panic!("scan"))
    }

    #[test]
    fn a_dnssec_line_with_broken_text_is_an_error() {
        let catalog = Catalog::builtin();
        let scan = |line: &[u8]| {
            scan_line(&mut Tally::default(), &mut Resolver::new(catalog), &mut Vec::new(), catalog, Proto::Dnssec, line).is_ok()
        };
        assert!(scan(b"{\"rrtype\":\"RRSIG\",\"algorithm\":18,\"other\":\"x\"}"));
        assert!(!scan(b"{\"rrtype\":\"RRSIG\",\"algorithm\":18,\"other\":\"\xff\"}"));
    }

    #[test]
    fn an_additional_key_exchange_makes_a_tunnel_post_quantum() {
        let catalog = Catalog::builtin();
        let lines = [
            r#"{"key_exchange":20,"additional_key_exchanges":[36],"initiator_key_exchanges":[20,14],"initiator_additional_key_exchanges":[36,37],"initiator_ppk":true,"responder_ppk":true}"#,
            r#"{"key_exchange":14,"additional_key_exchanges":[],"initiator_key_exchanges":[14],"initiator_additional_key_exchanges":[36],"initiator_ppk":true,"responder_ppk":false}"#,
            // Without its request, and with a number that a vendor chose.
            r#"{"key_exchange":24,"additional_key_exchanges":[1080]}"#,
        ];
        let t = tally(catalog, Proto::Ike, &lines);
        let counts = |measure: Measure| (t.coverage[&measure].records, t.coverage[&measure].with_value, t.coverage[&measure].pqc);
        assert_eq!((counts(Measure::IkeKex), counts(Measure::IkeKexOffer)), ((3, 3, 1), (3, 2, 2)));
        assert_eq!(t.unlisted.keys().collect::<Vec<_>>(), [&(Measure::IkeKex, Ident::Code(Protocol::IkeKe, 1080))]);
        // Numbers that IANA has not assigned, also those between the classical ones.
        let gaps = tally(catalog, Proto::Ike, &[r#"{"key_exchange":3,"initiator_key_exchanges":[3,13,14,38,0]}"#]);
        let numbers = |wanted: Measure| gaps.unlisted.keys().filter(|(m, _)| *m == wanted).count();
        assert_eq!((numbers(Measure::IkeKex), numbers(Measure::IkeKexOffer)), (1, 3));
        // The measured keys are of the main key exchange, and of no other number.
        let sized = tally(catalog, Proto::Ike, &[r#"{"key_exchange":1024,"additional_key_exchanges":[1080],"initiator_key_exchanges":[1024,1081],"initiator_key_bytes":1184,"responder_key_bytes":1088}"#]);
        let sizes = |measure: Measure, code: u32| sized.unlisted[&(measure, Ident::Code(Protocol::IkeKe, code))].sizes;
        assert_eq!((sizes(Measure::IkeKex, 1024), sizes(Measure::IkeKex, 1080)), ([1184, 1088], [0, 0]));
        assert_eq!((sizes(Measure::IkeKexOffer, 1024), sizes(Measure::IkeKexOffer, 1081)), ([0, 0], [0, 0]));
        let sized = Report { catalog, total: sized, days: BTreeMap::new() };
        assert_eq!(sized.unlisted()[0].4, ["ML-KEM-768"]);
        // The printed lines do not tell "no" from "unknown", so these are one line.
        let states = [r#"{"key_exchange":19,"responder_ppk":true}"#, r#"{"key_exchange":20}"#, r#"{"key_exchange":20}"#,
            r#"{"key_exchange":19,"initiator_ppk":false,"responder_ppk":true}"#, r#"{"key_exchange":19,"initiator_ppk":true,"responder_ppk":true}"#, r#"{"key_exchange":19}"#];
        let states = Report { catalog, total: tally(catalog, Proto::Ike, &states), days: BTreeMap::new() };
        assert_eq!(states.ike().len(), 4);
        let text = states.summary();
        let lines: Vec<String> = text.lines().filter(|line| line.contains("negotiation") && line.starts_with("  ecp")).map(|line| line.split_whitespace().collect::<Vec<_>>().join(" ")).collect();
        assert_eq!(lines, ["ecp256 3 negotiations", "ecp384 2 negotiations", "ecp256 1 negotiation, both sides support a post-quantum preshared key"]);
        let report = Report { catalog, total: t, days: BTreeMap::new() };
        let rows: Vec<(String, &str)> = report.ike().iter().map(|((method, more, _), _)| {
            let names: Vec<String> = more.iter().map(|code| report.ike_label(*code)).collect();
            (format!("{} {}", report.ike_label(*method), names.join(";")), report.ike_transition(*method, more))
        }).collect();
        assert_eq!(rows, [
            ("modp2048 ".to_string(), "deprecated-after-2028"),
            ("ecp384 ML-KEM-768".to_string(), "post-quantum"),
            ("modp2048s256 private-1080".to_string(), "mitigate-immediately"),
        ]);
        assert_eq!(report.ike().iter().map(|((_, _, ppk), _)| *ppk).collect::<Vec<_>>(), [Some(false), Some(true), None]);
        // Another catalog decides for the priority as it does for the counts.
        let own = Catalog::parse("protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n\
            ikev2-ke,0x438,ML-KEM of a vendor,,ML-KEM,kem,NIST,experimental,,https://example.org\n").unwrap();
        let own = Report { catalog: &own, total: Tally::default(), days: BTreeMap::new() };
        assert_eq!([&[1080][..], &[36], &[]].map(|more| own.ike_transition(20, more)), ["post-quantum-not-nist", "deprecated-after-2028", "deprecated-after-2028"]);
        assert_eq!(own.ike_transition(36, &[]), "not-determined");
        let text = report.summary();
        assert!(text.contains("ecp384 + ML-KEM-768                  1 negotiation, both sides support a post-quantum preshared key"), "{text}");
    }

    #[test]
    fn wireguard_counts_by_the_catalog_of_the_run() {
        let lines = [
            r#"{"cipher_suite":"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s","key_exchange":"x25519","peer_discovery":"ICE"}"#,
            r#"{"cipher_suite":"Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s","key_exchange":"X25519MLKEM768","product":"Tailscale","peer_discovery":"disco"}"#,
            r#"{"key_exchange":"x25519"}"#,
            r#"{"other":1}"#,
        ];
        let report = |catalog| Report { catalog, total: tally(catalog, Proto::WireGuard, &lines), days: BTreeMap::new() };
        let built_in = report(Catalog::builtin());
        let seen = built_in.total.coverage[&Measure::WireGuardKex];
        assert_eq!((seen.records, seen.with_value, seen.pqc), (4, 3, 1));
        assert!(built_in.total.unlisted.is_empty());
        let text = built_in.summary();
        assert!(text.contains("x25519                               1 handshake, peers found with ICE (NetBird and other products)\n"), "{text}");
        // This catalog lacks the hybrid, so it is unlisted and not called classical.
        let own = Catalog::parse("protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n\
            ikev2-ke,0x438,ML-KEM of a vendor,,ML-KEM,kem,NIST,experimental,,https://example.org\n").unwrap();
        let own = report(&own);
        assert_eq!((own.total.coverage[&Measure::WireGuardKex].pqc, own.total.unlisted.len()), (0, 1));
        assert_eq!((own.wireguard_transition("X25519MLKEM768"), own.wireguard_transition("x25519")), ("not-determined", "transition-quickly"));
    }

    #[test]
    fn group_4590_counts_as_in_use_only_when_selected() {
        let catalog = Catalog::builtin();
        // One client offers 4590 and the server picks x25519; one server picks 4590.
        let t = tally(
            catalog,
            Proto::Ssl,
            &[
                r#"{"curve":"x25519","client_curves":[4590,29],"client_key_share_groups":[29]}"#,
                r#"{"curve":"unknown-4590","client_curves":[4590,29],"client_key_share_groups":[4590]}"#,
                r#"{"curve":"curveSM2MLKEM768"}"#,
                r#"{"established":false}"#,
            ],
        );
        let used = t.coverage[&Measure::TlsGroup];
        assert_eq!((used.records, used.with_value, used.pqc), (4, 3, 2));
        let offered = t.coverage[&Measure::TlsGroupOffer];
        assert_eq!((offered.records, offered.with_value, offered.pqc), (4, 2, 2));
        assert_eq!(t.coverage[&Measure::TlsKeyShare].pqc, 1);
        let id = catalog.code_index(Protocol::TlsGroup, 4590).unwrap();
        assert_eq!(t.identifiers[&(Measure::TlsGroup, id)], 2);
        assert_eq!(t.groups[&(Measure::TlsGroup, Grouping::Origin, "China", true)], 2);
    }

    #[test]
    fn a_repeated_unlisted_identifier_counts_once_per_record() {
        let catalog = Catalog::builtin();
        let t = tally(catalog, Proto::Ssl, &[r#"{"client_key_share_groups":[65000,65000,65000],"pqsee.client_key_share_bytes":[10,30,20]}"#]);
        let seen = t.unlisted[&(Measure::TlsKeyShare, Ident::Code(Protocol::TlsGroup, 65000))];
        assert_eq!((seen.records, seen.sizes), (1, [30, 0]));
        let line = r#"{"pqsee.client_kex_algorithms":["new@example.com","new@example.com"]}"#;
        let t = tally(catalog, Proto::Ssh, &[line, line]);
        let seen = t.unlisted[&(Measure::SshKexClientOffer, Ident::Name(Protocol::SshKex, "new@example.com".into()))];
        assert_eq!(seen.records, 2);
    }

    #[test]
    fn a_private_dns_name_is_not_an_oid() {
        let catalog = Catalog::builtin();
        let line = |number| format!(r#"{{"rrtype":"RRSIG","algorithm":{number},"private_algorithm":"2.16.840.1.101.3.4.3.18","signature_bytes":64}}"#);
        let t = tally(catalog, Proto::Dnssec, &[&line(253), &line(254)]);
        let coverage = t.coverage[&Measure::DnsSignature];
        assert_eq!((coverage.records, coverage.pqc), (2, 1));
        assert!(t.unlisted.contains_key(&(Measure::DnsSignature, Ident::Dns(253, Some("2.16.840.1.101.3.4.3.18".into())))));
    }

    #[test]
    fn signature_schemes_join_the_ssl_log_ext_bytes() {
        let catalog = Catalog::builtin();
        // 0x0905 mldsa65 and 0x0403: sigalgs holds the low bytes, hashalgs the high ones.
        let t = tally(
            catalog,
            Proto::Ssl,
            &[
                r#"{"sigalgs":[5,3],"hashalgs":[9,4],"pqsee.server_signature":2052}"#,
                r#"{"sigalgs":[3],"hashalgs":[4],"pqsee.server_signature":2309,"pqsee.client_signature_algorithms_cert":[2308,2309]}"#,
                r#"{"sigalgs":"-","pqsee.ocsp_sig_alg_oid":"2.16.840.1.101.3.4.3.17"}"#,
            ],
        );
        let offers = t.coverage[&Measure::TlsSignatureOffer];
        assert_eq!((offers.with_value, offers.pqc), (2, 1));
        let server = t.coverage[&Measure::TlsServerSignature];
        assert_eq!((server.with_value, server.pqc), (2, 1));
        assert_eq!(t.coverage[&Measure::TlsSignatureCertOffer].pqc, 1);
        assert_eq!(t.coverage[&Measure::TlsOcspSignature].pqc, 1);
        // Both ML-DSA schemes in one record count the family's origin once.
        assert_eq!(t.groups[&(Measure::TlsSignatureCertOffer, Grouping::Origin, "NIST", true)], 1);
    }

    #[test]
    fn certificates_ssh_and_dnssec() {
        let catalog = Catalog::builtin();
        let certs = tally(
            catalog,
            Proto::X509,
            &[
                // Zeek alone: a name, a dotted key OID with an empty signature.
                r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#,
                r#"{"certificate.key_alg":"1.3.6.1.5.5.7.6.37","certificate.sig_alg":""}"#,
                // pqsee: the OIDs win, and an alternative signature is found.
                r#"{"certificate.key_alg":"id-ecPublicKey","certificate.sig_alg":"","pqsee.key_alg_oid":"1.2.840.10045.2.1","pqsee.sig_alg_oid":"1.3.6.1.5.5.7.6.45","pqsee.alt_sig_alg_oid":"2.16.840.1.101.3.4.3.18"}"#,
            ],
        );
        let key = certs.coverage[&Measure::CertKey];
        assert_eq!((key.with_value, key.pqc), (3, 2));
        let signature = certs.coverage[&Measure::CertSignature];
        assert_eq!((signature.records, signature.with_value, signature.pqc), (3, 2, 2));
        assert_eq!(certs.coverage[&Measure::CertAltSignature].pqc, 1);

        let ssh = tally(
            catalog,
            Proto::Ssh,
            &[r#"{"kex_alg":"mlkem768x25519-sha256","host_key_alg":"ssh-ed25519","pqsee.server_host_key_algorithms":["ssh-ed25519","ssh-mldsa-65"],"pqsee.host_key_type":"ssh-ed25519"}"#],
        );
        assert_eq!(ssh.coverage[&Measure::SshKex].pqc, 1);
        assert_eq!(ssh.coverage[&Measure::SshHostKey].pqc, 0);
        assert_eq!(ssh.coverage[&Measure::SshHostKeyServerOffer].pqc, 1);
        assert_eq!(ssh.coverage[&Measure::SshHostKeyClientOffer].with_value, 0);

        let dns = tally(
            catalog,
            Proto::Dnssec,
            &[
                r#"{"rrtype":"RRSIG","zone":"example.edu","algorithm":13,"records":2,"signature_bytes":64}"#,
                r#"{"rrtype":"RRSIG","zone":"pq.example.edu","algorithm":18,"records":1,"signature_bytes":2420}"#,
                r#"{"rrtype":"RRSIG","zone":"test.example.org","algorithm":254,"private_algorithm":"1.3.9999.3.6","records":1,"signature_bytes":666}"#,
                r#"{"rrtype":"DNSKEY","zone":"lab.example.org","algorithm":200,"records":1,"key_bytes":897}"#,
                // A test deployment that reuses number 17 (SM2SM3) for Falcon-512, and a real SM2 key.
                r#"{"rrtype":"DNSKEY","zone":"falcon.example.org","algorithm":17,"records":1,"key_bytes":897}"#,
                r#"{"rrtype":"DNSKEY","zone":"sm2.example.org","algorithm":17,"records":1,"key_bytes":64}"#,
            ],
        );
        assert_eq!(dns.unlisted[&(Measure::DnsKey, Ident::Dns(17, None))].records, 1);
        let signatures = dns.coverage[&Measure::DnsSignature];
        assert_eq!((signatures.with_value, signatures.pqc), (3, 2));
        assert_eq!(dns.dnssec[&(Measure::DnsSignature, 13, None)].records, 2);
        let report = Report { catalog, days: BTreeMap::new(), total: dns };
        let unknown = &report.total.dnssec[&(Measure::DnsKey, 200, None)];
        assert!(report.dnssec_note(Measure::DnsKey, 200, None, unknown).contains("possibly post-quantum"));
        assert!(report.summary().contains("MLDSA44"));
        let reused = report.unlisted().into_iter().find(|row| *row.1 == Ident::Dns(17, None)).expect("number 17 is reported");
        assert!(reused.3.contains("number of SM2SM3") && reused.4.iter().any(|name| name.contains("Falcon-512")));
    }

    #[test]
    fn unlisted_identifiers_are_judged_by_code_arc_and_size() {
        let catalog = Catalog::builtin();
        let mut total = tally(
            catalog,
            Proto::Ssl,
            &[
                // An unregistered group with ML-KEM-768 + X25519 sized shares, a GREASE value, and x25519.
                r#"{"curve":"unknown-65180","pqsee.group":65180,"client_curves":[2570,65180,29],"client_key_share_groups":[65180,29],"pqsee.client_key_share_bytes":[1216,32],"pqsee.server_key_share_bytes":1120}"#,
                // A private-use signature scheme in a TLS 1.2 ServerKeyExchange.
                r#"{"curve":"x25519","sigalgs":[159,3],"hashalgs":[254,4],"pqsee.server_signature":65183,"pqsee.server_signature_bytes":2420}"#,
            ],
        );
        total.merge(tally(
            catalog,
            Proto::X509,
            &[
                r#"{"certificate.key_alg":"1.2.410.200004.99.1","certificate.sig_alg":"","pqsee.key_alg_oid":"1.2.410.200004.99.1","pqsee.sig_alg_oid":"1.2.410.200004.99.1","pqsee.key_bytes":1312,"pqsee.sig_bytes":2420}"#,
                r#"{"certificate.key_alg":"rsaEncryption","certificate.sig_alg":"sha256WithRSAEncryption","pqsee.key_alg_oid":"1.2.840.113549.1.1.1","pqsee.sig_alg_oid":"1.2.840.113549.1.1.11","pqsee.key_bytes":270,"pqsee.sig_bytes":256}"#,
                // The same key and Ed25519, from a log that has only their OIDs.
                r#"{"certificate.key_alg":"1.2.840.113549.1.1.1","certificate.sig_alg":"1.3.101.112"}"#,
            ],
        ));
        total.merge(tally(
            catalog,
            Proto::Ssh,
            &[r#"{"kex_alg":"newkem768x25519-sha256@example.kr","host_key_alg":"ssh-ed25519","pqsee.kex_client_bytes":1216,"pqsee.kex_server_bytes":1120,"pqsee.client_kex_algorithms":["newkem768x25519-sha256@example.kr","curve25519-sha256","ext-info-c"]}"#],
        ));
        let report = Report { catalog, days: BTreeMap::new(), total };
        let rows = report.unlisted();
        let find = |measure: Measure, id: &str| {
            rows.iter().find(|r| r.0 == measure && r.1.to_string() == id).unwrap_or_else(|| panic!("{measure:?} {id} in {rows:?}"))
        };
        let group = find(Measure::TlsGroup, "0xFE9C");
        assert_eq!((group.2.sizes, group.3.as_str()), ([0, 1120], "private-use code point; post-quantum sized"));
        assert_eq!(group.4, ["ML-KEM-768 + X25519"]);
        assert_eq!(find(Measure::TlsKeyShare, "0xFE9C").4, ["ML-KEM-768 + X25519"]);
        let scheme = find(Measure::TlsServerSignature, "0xFE9F");
        assert_eq!((scheme.3.as_str(), scheme.4.as_slice()), ("private-use code point; post-quantum sized", &["ML-DSA-44".to_string()][..]));
        assert_eq!(find(Measure::TlsSignatureOffer, "0xFE9F").2.records, 1);
        assert!(!report.unlisted().iter().any(|row| [Ident::Oid("1.2.840.113549.1.1.1".into()), Ident::Oid("1.3.101.112".into())].contains(row.1)));
        let key = find(Measure::CertKey, "1.2.410.200004.99.1");
        assert_eq!(key.3, "OID under the Korea arc; post-quantum sized");
        assert_eq!(find(Measure::CertSignature, "1.2.410.200004.99.1").4, ["ML-DSA-44"]);
        let kex = find(Measure::SshKex, "newkem768x25519-sha256@example.kr");
        assert_eq!((kex.3.as_str(), kex.4.as_slice()), ("post-quantum sized", &["ML-KEM-768 + X25519".to_string()][..]));
        // Nine rows: each unlisted identifier once per measure that saw it. GREASE, x25519, RSA and the
        // classical SSH names are not unlisted.
        assert_eq!(rows.len(), 9, "{rows:?}");
        let summary = report.summary();
        assert!(summary.contains("Unlisted identifiers that may be post-quantum"), "{summary}");
        assert!(summary.contains("OID under the Korea arc"), "{summary}");
        let dir = tempfile::tempdir().unwrap();
        report.publish(dir.path()).unwrap();
        let csv = std::fs::read_to_string(dir.path().join("extended-unlisted.csv")).unwrap();
        assert!(csv.contains("TLS,key_exchange,in_use,0xFE9C,1,0,1120,private-use code point; post-quantum sized,ML-KEM-768 + X25519\r\n"), "{csv}");
    }

    #[test]
    fn publishes_tables_and_a_summary() {
        let catalog = Catalog::builtin();
        let total = tally(
            catalog,
            Proto::Ssl,
            &[r#"{"curve":"X25519MLKEM768","cipher":"TLS_AES_128_GCM_SHA256","client_curves":[4588,29],"sigalgs":[5],"hashalgs":[9]}"#],
        );
        let mut days = BTreeMap::new();
        days.insert("2025-12-11".to_string(), total.coverage.clone());
        let report = Report { catalog, days, total };
        let dir = tempfile::tempdir().unwrap();
        report.publish(dir.path()).unwrap();
        let adoption = std::fs::read_to_string(dir.path().join("extended-adoption.csv")).unwrap();
        assert!(adoption.contains("TOTAL,TLS,key_exchange,in_use,1,1,1,100.000000,1\r\n"), "{adoption}");
        assert!(adoption.contains("2025-12-11,TLS,server_signature,in_use,1,0,0,,0\r\n"), "{adoption}");
        let algorithms = std::fs::read_to_string(dir.path().join("extended-algorithms.csv")).unwrap();
        assert!(algorithms.contains("TLS,client_signature_algorithms,offered,tls-sigscheme,0x0905,mldsa65,ML-DSA,signature,NIST,draft,"), "{algorithms}");
        let origins = std::fs::read_to_string(dir.path().join("extended-origins.csv")).unwrap();
        assert!(origins.contains("origin,NIST,TLS,key_exchange,in_use,1,0\r\n"), "{origins}");
        let summary = report.summary();
        assert!(summary.starts_with("Extended PQC report, 2025-12-11 (identifier catalog:"), "{summary}");
        assert!(summary.contains("TLS client signature schemes"), "{summary}");
        assert!(summary.contains("mldsa65 1"), "{summary}");
        assert!(summary.contains("only `pqsee capture --extended` records them"), "{summary}");
    }

    #[test]
    fn live_tally_names_algorithms_with_the_loaded_catalog() {
        let header = "protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n";
        let custom = Catalog::parse(&format!("{header}ssh-kex,curve25519-sha256,Test PQC,,Test,kem,NIST,draft,,https://example.org/\n")).unwrap();
        let custom: &'static Catalog = Box::leak(Box::new(custom));
        let line = br#"{"kex_alg":"curve25519-sha256","host_key_alg":"ssh-ed25519"}"#;
        let mut live = LiveTally::new(custom, false);
        assert_eq!(live.record(Proto::Ssh, line), vec![(Measure::SshKex, "Test PQC")]);
        assert_eq!((live.coverage(Measure::SshKex).pqc, live.pqc_catalog_entries()), (1, 1));
        let mut builtin = LiveTally::new(Catalog::builtin(), false);
        assert!(builtin.record(Proto::Ssh, line).is_empty());
        assert_eq!(builtin.coverage(Measure::SshKex).pqc, 0);
    }

    #[test]
    fn sovereign_records_count_use_and_not_offers() {
        let mut live = LiveTally::new(Catalog::builtin(), false);
        let line = br#"{"version":"TLSv13","curve":"curveSM2MLKEM768","established":true,"client_curves":[4590,29],"client_key_share_groups":[4590,29],"server_key_share_group":4590,"pqsee.group":4590}"#;
        live.record(Proto::Ssl, line);
        assert!(live.client_offers().1 > 0, "the record has offers");
        let (counts, seen) = live.pqc_sovereign();
        assert_eq!((counts.used, seen.len(), seen[0].name, seen[0].records), (1, 1, "curveSM2MLKEM768", 1));
    }

    #[test]
    fn a_missing_field_gets_the_advice_that_helps() {
        let failed = r#"{"kex_alg":"Algorithm negotiation failed","host_key_alg":"Algorithm negotiation failed"}"#;
        let catalog = Catalog::builtin();
        let mut total = tally(catalog, Proto::Ssl, &[r#"{"curve":"x25519"}"#]);
        total.merge(tally(catalog, Proto::Ssh, &[failed]));
        total.merge(tally(catalog, Proto::X509, &[r#"{"certificate.key_alg":"rsaEncryption"}"#]));
        let text = Report { catalog, days: BTreeMap::new(), total }.summary();
        let line = |start: &str| text.lines().find(|line| line.starts_with(start)).unwrap_or_default().to_string();
        let policy = line("Not in these logs (Zeek needs policy/protocols/ssl/ssl-log-ext)");
        assert!(policy.contains("TLS client groups") && !policy.contains("SSH") && !policy.contains("X.509"), "{text}");
        let none = line("None in this traffic");
        assert!(none.contains("SSH negotiated host key, SSH key exchange") && !none.contains("certificate signature"), "{text}");
    }

    #[test]
    fn live_tally_without_extended_counts_like_the_printed_summary() {
        // The identifier catalog lists FrodoKEM; the summary's labels do not.
        let frodo = br#"{"kex_alg":"frodokem976x25519-sha512","host_key_alg":"ssh-ed25519"}"#;
        let mlkem = br#"{"kex_alg":"mlkem768x25519-sha256","host_key_alg":"ssh-mldsa-65"}"#;
        let failed = br#"{"kex_alg":"Algorithm negotiation failed"}"#;
        let mut extended = LiveTally::new(Catalog::builtin(), true);
        let mut summary = LiveTally::new(Catalog::builtin(), true);
        extended.summary = None;
        for live in [&mut extended, &mut summary] {
            for line in [&frodo[..], &mlkem[..], &failed[..]] {
                live.record(Proto::Ssh, line);
            }
        }
        let shares = |live: &LiveTally, measure| (live.coverage(measure).pqc, live.coverage(measure).with_value);
        assert_eq!(shares(&extended, Measure::SshKex).0, 2);
        assert_eq!(shares(&summary, Measure::SshKex), (1, 2));
        assert_eq!(shares(&summary, Measure::SshHostKey), (1, 2));
        assert_eq!(summary.summary_verdict(Measure::SshKex), Some(SummaryVerdict::Unnamed));
        // Only the algorithms the summary counts are post-quantum events.
        let mut live = LiveTally::new(Catalog::builtin(), true);
        assert!(live.record(Proto::Ssh, frodo).is_empty());
        assert_eq!(live.summary_verdict(Measure::SshKex), Some(SummaryVerdict::Unlisted));
        assert_eq!(live.record(Proto::Ssh, mlkem).len(), 2);
        assert_eq!(live.summary_verdict_of(&Named::SshKex("frodokem976x25519-sha512"), "frodokem976x25519-sha512"), Some(SummaryVerdict::Unlisted));
        assert_eq!(live.summary_verdict_of(&Named::TlsGroup(0x11ec), "X25519MLKEM768"), Some(SummaryVerdict::Pqc));
        assert_eq!(live.summary_verdict_of(&Named::Dnssec(18), ""), None);
        assert_eq!(extended.summary_verdict(Measure::SshKex), None);
    }
}
