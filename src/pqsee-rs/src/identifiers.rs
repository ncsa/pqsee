//! The extended identifier catalog, `data/pqc-identifiers.csv`.
//!
//! The base catalog (`catalog.rs`) holds the labels of the published reports and
//! decides the Zeek-compatible counts. This one names every post-quantum or
//! national algorithm identifier pqsee knows on the wire, with its origin,
//! standardization status and the programs that endorse it, for
//! `pqsee analyze --extended`. A site can replace it with `--catalog FILE`.
//!
//! Lookups prefer an exact value or alias, then the narrowest code range, the
//! longest OID arc, or the SSH name pattern with the longest literal text.

use std::fmt;
use std::path::Path;
use std::sync::LazyLock;

use crate::report::csv_fields;

pub const BUILTIN: &str = include_str!("../data/pqc-identifiers.csv");

const COLUMNS: [&str; 10] =
    ["protocol", "value", "name", "aliases", "family", "kind", "origin", "status", "endorsed_by", "source"];
const KINDS: [&str; 7] =
    ["kem", "hybrid-kem", "signature", "composite-signature", "hybrid-signature", "stateful-signature", "classical"];
const STATUSES: [&str; 5] = ["standard", "draft", "vendor", "experimental", "obsolete"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Protocol {
    TlsGroup,
    TlsSigscheme,
    TlsCipher,
    TlsVersion,
    SshKex,
    SshHostkey,
    X509Oid,
    HpkeKem,
    DnssecAlg,
    IkeKe,
}

impl Protocol {
    const ALL: [(Protocol, &'static str); 10] = [
        (Protocol::TlsGroup, "tls-group"),
        (Protocol::TlsSigscheme, "tls-sigscheme"),
        (Protocol::TlsCipher, "tls-cipher"),
        (Protocol::TlsVersion, "tls-version"),
        (Protocol::SshKex, "ssh-kex"),
        (Protocol::SshHostkey, "ssh-hostkey"),
        (Protocol::X509Oid, "x509-oid"),
        (Protocol::HpkeKem, "hpke-kem"),
        (Protocol::DnssecAlg, "dnssec-alg"),
        (Protocol::IkeKe, "ikev2-ke"),
    ];

    pub fn name(self) -> &'static str {
        Self::ALL.iter().find(|(p, _)| *p == self).map(|(_, n)| *n).expect("listed")
    }

    fn parse(text: &str) -> Option<Protocol> {
        Self::ALL.iter().find(|(_, n)| *n == text).map(|(p, _)| *p)
    }

    fn numeric(self) -> bool {
        !matches!(self, Protocol::SshKex | Protocol::SshHostkey | Protocol::X509Oid)
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identifier {
    pub protocol: Protocol,
    pub value: String,
    pub name: String,
    pub aliases: Vec<String>,
    pub family: String,
    pub kind: String,
    pub origin: String,
    pub status: String,
    pub endorsed_by: Vec<String>,
    pub source: String,
}

impl Identifier {
    /// Post-quantum on its own or as part of a hybrid; `classical` rows are
    /// national algorithms such as SM2 that are named but not counted.
    pub fn is_post_quantum(&self) -> bool {
        self.kind != "classical"
    }

    /// Post-quantum and from a national program outside the NIST and IETF
    /// track, such as China's, Korea's KpqC or Japan's.
    pub fn is_sovereign_pqc(&self) -> bool {
        self.is_post_quantum() && SOVEREIGN_ORIGINS.contains(&self.origin.as_str())
    }
}

/// The origins of national post-quantum programs.
pub const SOVEREIGN_ORIGINS: [&str; 4] = ["China", "Japan", "Korea", "Russia"];

#[derive(Clone, Debug)]
enum Pattern {
    /// An inclusive code range; a single code point is a range of one.
    Codes(u32, u32),
    Name(String),
    /// An SSH name with `*` wildcards, split at them.
    Glob(Vec<String>),
    Oid(String),
    /// `arc.*`: any OID below the arc, stored with its trailing dot.
    Arc(String),
}

fn glob_matches(parts: &[String], text: &str) -> bool {
    let (first, rest) = parts.split_first().expect("a glob has parts");
    let Some(mut tail) = text.strip_prefix(first.as_str()) else { return false };
    let Some((last, middle)) = rest.split_last() else { return tail.is_empty() };
    for part in middle {
        match tail.find(part.as_str()) {
            Some(i) => tail = &tail[i + part.len()..],
            None => return false,
        }
    }
    tail.len() >= last.len() && tail.ends_with(last.as_str())
}

fn parse_code(protocol: Protocol, text: &str) -> Option<u32> {
    if protocol == Protocol::DnssecAlg {
        return text.parse().ok();
    }
    let digits = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))?;
    u32::from_str_radix(digits, 16).ok().filter(|_| !digits.is_empty() && digits.len() <= 6)
}

fn valid_oid(text: &str) -> bool {
    text.split('.').count() >= 2 && text.split('.').all(|arc| !arc.is_empty() && arc.bytes().all(|b| b.is_ascii_digit()))
}

fn pattern(protocol: Protocol, value: &str) -> Result<Pattern, String> {
    let bad = || format!("bad {protocol} value {value:?}");
    if protocol.numeric() {
        let (low, high) = value.split_once('-').unwrap_or((value, value));
        let low = parse_code(protocol, low).ok_or_else(bad)?;
        let high = parse_code(protocol, high).ok_or_else(bad)?;
        return if low <= high { Ok(Pattern::Codes(low, high)) } else { Err(bad()) };
    }
    if protocol == Protocol::X509Oid {
        if let Some(arc) = value.strip_suffix(".*") {
            return if valid_oid(arc) { Ok(Pattern::Arc(format!("{arc}."))) } else { Err(bad()) };
        }
        return if valid_oid(value) { Ok(Pattern::Oid(value.to_string())) } else { Err(bad()) };
    }
    if value.is_empty() || value.bytes().any(|b| b.is_ascii_whitespace() || b == b',') {
        return Err(bad());
    }
    if value.contains('*') {
        return Ok(Pattern::Glob(value.split('*').map(str::to_string).collect()));
    }
    Ok(Pattern::Name(value.to_string()))
}

#[derive(Clone, Debug)]
pub struct Catalog {
    entries: Vec<(Pattern, Identifier)>,
}

pub static BUILTIN_CATALOG: LazyLock<Catalog> =
    LazyLock::new(|| Catalog::parse(BUILTIN).expect("data/pqc-identifiers.csv is valid"));

impl Catalog {
    pub fn builtin() -> &'static Catalog {
        &BUILTIN_CATALOG
    }

    pub fn load(path: &Path) -> Result<Catalog, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Catalog::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Parses the CSV. Lines starting with `#` are comments; the first other
    /// line is the header, whose column order is free.
    pub fn parse(text: &str) -> Result<Catalog, String> {
        let mut lines = text.lines().enumerate().filter(|(_, l)| !l.starts_with('#') && !l.trim().is_empty());
        let (_, header) = lines.next().ok_or("empty catalog")?;
        let header = csv_fields(header.trim_end_matches('\r'));
        let mut index = [0usize; COLUMNS.len()];
        for (slot, column) in index.iter_mut().zip(COLUMNS) {
            *slot = header.iter().position(|h| h.trim() == column).ok_or(format!("missing column {column}"))?;
        }
        let mut entries = Vec::new();
        for (number, line) in lines {
            let fields = csv_fields(line.trim_end_matches('\r'));
            let at = |column: usize| fields.get(index[column]).map_or("", |f| f.trim());
            let fail = |message: String| format!("line {}: {message}", number + 1);
            let protocol = Protocol::parse(at(0)).ok_or_else(|| fail(format!("unknown protocol {:?}", at(0))))?;
            let pattern = pattern(protocol, at(1)).map_err(fail)?;
            let kind = at(5);
            if !KINDS.contains(&kind) {
                return Err(fail(format!("unknown kind {kind:?}")));
            }
            let status = at(7);
            if !STATUSES.contains(&status) {
                return Err(fail(format!("unknown status {status:?}")));
            }
            let list = |text: &str| text.split(';').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect();
            let name = if at(2).is_empty() { at(1) } else { at(2) };
            entries.push((
                pattern,
                Identifier {
                    protocol,
                    value: at(1).to_string(),
                    name: name.to_string(),
                    aliases: list(at(3)),
                    family: at(4).to_string(),
                    kind: kind.to_string(),
                    origin: at(6).to_string(),
                    status: status.to_string(),
                    endorsed_by: list(at(8)),
                    source: at(9).to_string(),
                },
            ));
        }
        Ok(Catalog { entries })
    }

    pub fn entries(&self) -> impl Iterator<Item = &Identifier> {
        self.entries.iter().map(|(_, id)| id)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry at a position that a `*_index` lookup returned.
    pub fn get(&self, index: usize) -> &Identifier {
        &self.entries[index].1
    }

    /// A numeric code point: an exact entry, else the narrowest range.
    pub fn code(&self, protocol: Protocol, code: u32) -> Option<&Identifier> {
        self.code_index(protocol, code).map(|i| self.get(i))
    }

    pub fn code_index(&self, protocol: Protocol, code: u32) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, (_, id))| id.protocol == protocol)
            .filter_map(|(i, (p, _))| match p {
                Pattern::Codes(low, high) if (*low..=*high).contains(&code) => Some((high - low, i)),
                _ => None,
            })
            .min_by_key(|(width, _)| *width)
            .map(|(_, i)| i)
    }

    /// A dotted OID: an exact entry, else the longest matching arc.
    pub fn oid(&self, oid: &str) -> Option<&Identifier> {
        self.oid_index(oid).map(|i| self.get(i))
    }

    pub fn oid_index(&self, oid: &str) -> Option<usize> {
        let mut best: Option<(usize, usize)> = None;
        for (i, (pattern, _)) in self.entries.iter().enumerate() {
            let rank = match pattern {
                Pattern::Oid(o) if o == oid => usize::MAX,
                Pattern::Arc(arc) if oid.starts_with(arc.as_str()) && valid_oid(oid) => arc.len(),
                _ => continue,
            };
            if best.is_none_or(|(r, _)| rank > r) {
                best = Some((rank, i));
            }
        }
        best.map(|(_, i)| i)
    }

    /// A name: an exact value, name or alias, else the wildcard pattern with
    /// the most literal text. Code-point and OID protocols match by name and
    /// alias only.
    pub fn name(&self, protocol: Protocol, text: &str) -> Option<&Identifier> {
        self.name_index(protocol, text).map(|i| self.get(i))
    }

    pub fn name_index(&self, protocol: Protocol, text: &str) -> Option<usize> {
        if text.is_empty() {
            return None;
        }
        let mut best: Option<(usize, usize)> = None;
        for (i, (pattern, id)) in self.entries.iter().enumerate().filter(|(_, (_, id))| id.protocol == protocol) {
            let rank = match pattern {
                Pattern::Name(n) if n == text => usize::MAX,
                _ if id.name == text || id.aliases.iter().any(|a| a == text) => usize::MAX - 1,
                Pattern::Glob(parts) if glob_matches(parts, text) => parts.iter().map(String::len).sum(),
                _ => continue,
            };
            if best.is_none_or(|(r, _)| rank > r) {
                best = Some((rank, i));
            }
        }
        best.map(|(_, i)| i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_catalog_parses_and_has_sources() {
        let catalog = Catalog::builtin();
        assert!(catalog.entries().count() > 250);
        for id in catalog.entries() {
            assert!(id.source.starts_with("http"), "{} {} has no source", id.protocol, id.value);
        }
    }

    #[test]
    fn code_lookups_prefer_exact_then_narrowest() {
        let catalog = Catalog::builtin();
        assert_eq!(catalog.code(Protocol::TlsGroup, 0x11EC).unwrap().name, "X25519MLKEM768");
        assert_eq!(catalog.code(Protocol::TlsGroup, 0x11EE).unwrap().origin, "China");
        assert_eq!(catalog.code(Protocol::TlsGroup, 0xFE47).unwrap().name, "x25519_smaug_t1 (KpqC oqs-provider fork)");
        assert_eq!(catalog.code(Protocol::TlsGroup, 0x001D), None);
        assert_eq!(catalog.code(Protocol::TlsSigscheme, 0xFF53).unwrap().family, "CROSS");
        assert_eq!(catalog.code(Protocol::TlsCipher, 0xFF0C).unwrap().family, "Kyber");
        assert_eq!(catalog.code(Protocol::TlsGroup, 0x2F27).unwrap().name, "x25519_sikep434 (s2n-tls)");
        assert!(catalog.code(Protocol::TlsGroup, 0xFE32).unwrap().name.contains("CECPQ2b"));
        assert_eq!(catalog.code(Protocol::TlsSigscheme, 0xFF40).unwrap().name, "snova2454shakeesk (OQS 0.12)");
        assert_eq!(catalog.code(Protocol::TlsSigscheme, 0xFF50).unwrap().name, "MAYO/SNOVA/UOV/CROSS/MQOM (OQS 0.12)");
        assert_eq!(catalog.code(Protocol::TlsSigscheme, 0xFE1C).unwrap().origin, "Japan");
        assert_eq!(catalog.code(Protocol::TlsVersion, 0x0101).unwrap().name, "TLCP");
        assert_eq!(catalog.code(Protocol::DnssecAlg, 18).unwrap().name, "MLDSA44");
    }

    #[test]
    fn oid_lookups_prefer_exact_then_longest_arc() {
        let catalog = Catalog::builtin();
        assert_eq!(catalog.oid("2.16.840.1.101.3.4.3.18").unwrap().name, "ML-DSA-65");
        assert_eq!(catalog.oid("1.3.9999.15.3.4").unwrap().origin, "Japan");
        assert_eq!(catalog.oid("1.3.9999.3.999").unwrap().name, "Falcon and hybrids (OQS)");
        assert_eq!(catalog.oid("1.3.9999.99.1").unwrap().name, "Other OQS experimental");
        assert_eq!(catalog.oid("1.3.99990.1"), None);
        assert_eq!(catalog.oid("1.3.9999.invalid"), None);
        assert_eq!(catalog.oid("1.3.9999."), None);
        assert_eq!(catalog.oid("1.2.840.113549.1.1.11"), None);
    }

    #[test]
    fn name_lookups_cover_aliases_and_globs() {
        let catalog = Catalog::builtin();
        assert_eq!(catalog.name(Protocol::SshKex, "mlkem768x25519-sha256").unwrap().status, "standard");
        assert_eq!(catalog.name(Protocol::SshKex, "ecdh-nistp384-kyber-768r3-sha384-d00@openquantumsafe.org").unwrap().origin, "OQS");
        assert_eq!(catalog.name(Protocol::SshHostkey, "ssh-ecdsa-nistp384-mldsa65").unwrap().kind, "hybrid-signature");
        assert_eq!(catalog.name(Protocol::SshHostkey, "ssh-ed25519"), None);
        assert_eq!(catalog.name(Protocol::X509Oid, "id-ml-dsa-44").unwrap().value, "2.16.840.1.101.3.4.3.17");
        assert_eq!(catalog.name(Protocol::X509Oid, "SM2-with-SM3").unwrap().origin, "China");
    }

    #[test]
    fn an_exact_alias_of_a_glob_entry_beats_a_longer_glob() {
        let header = "protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n";
        let row = |value: &str, name: &str, alias: &str| format!("ssh-kex,{value},{name},{alias},Test,kem,NIST,draft,,https://example.org/\n");
        let catalog = Catalog::parse(&format!("{header}{}{}", row("ab*", "First", "abcdef"), row("abcd*", "Second", ""))).unwrap();
        assert_eq!(catalog.name(Protocol::SshKex, "abcdef").unwrap().name, "First");
        assert_eq!(catalog.name(Protocol::SshKex, "abcdeg").unwrap().name, "Second");
    }

    #[test]
    fn globs() {
        let parts = |p: &str| p.split('*').map(str::to_string).collect::<Vec<_>>();
        assert!(glob_matches(&parts("ssh-p256-*"), "ssh-p256-mldsa44"));
        assert!(!glob_matches(&parts("ssh-p256-*"), "ssh-p384-mldsa44"));
        assert!(glob_matches(&parts("*@openquantumsafe.org"), "x@openquantumsafe.org"));
        assert!(!glob_matches(&parts("a*b*a"), "aba-"));
        assert!(glob_matches(&parts("a*b*a"), "abba"));
        assert!(!glob_matches(&parts("ab*ba"), "aba"));
    }

    #[test]
    fn bad_rows_are_reported_with_line_numbers() {
        let header = "protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n";
        let error = Catalog::parse(&format!("# note\n{header}tls-group,0x11ZZ,X,,F,kem,NIST,draft,,https://x\n")).unwrap_err();
        assert!(error.starts_with("line 3:"), "{error}");
        assert!(Catalog::parse(&format!("{header}tls-group,0x11EC,X,,F,quantum,NIST,draft,,https://x\n")).is_err());
        assert!(Catalog::parse(&format!("{header}x509-oid,1.2.x,X,,F,kem,NIST,draft,,https://x\n")).is_err());
        let custom = Catalog::parse(&format!("{header}tls-group,0x1234,Mine,,F,kem,Korea,experimental,KCMVP,https://x\n")).unwrap();
        assert_eq!(custom.code(Protocol::TlsGroup, 0x1234).unwrap().endorsed_by, vec!["KCMVP"]);
    }
}
