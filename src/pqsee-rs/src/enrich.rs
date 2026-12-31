//! Privacy-preserving aggregate enricher for PQSee Zeek JSON logs.
//!
//! This module reproduces the tables of the first PQSee enricher. It exports coarse,
//! k-anonymized CSV tables without writing full IP addresses or user identities:
//!
//! - network-prefixes.csv (/16 IPv4 or /32 IPv6 prefixes, client and server roles)
//! - domains.csv (eTLD+1 registered domains from TLS SNI or X.509 SAN)
//! - asn-adoption.csv (offline prefix → ASN mapping, no live lookups)
//! - ports-services.csv (destination port and service)
//! - ssh-versions.csv (OpenSSH software generation buckets)
//! - tls-readiness.csv (session resumption by domain)
//!
//! TLS logs follow the rules of the C++ loader, which the first enricher used for TLS.
//! SSH and X.509 logs follow the rules of `_scan_one_py`. The two differ in
//! places (IPv6 handling, the private-address table, which domains count);
//! both are kept so published numbers do not move.
//!
//! Rows with equal counts are ordered by key. Python left that order to hash
//! iteration in the C++ helper, so it was not reproducible.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv6Addr};
use std::ops::Range;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use flate2::read::MultiGzDecoder;
use regex::Regex;

use crate::analyze::{certificate_value, group_without_name, Proto};
use crate::asn::{classify_org, is_edu_asn_org, CppTable, PyLookup, PyTable};
use crate::identifiers::Catalog;
use crate::transition;
use crate::catalog::{classify_posture, MISSING, PQC_POSTURE, UNLISTED};
use crate::json::{field_str, parse_row, Val};
use crate::pyfmt::{decode_ignore, py_float_repr, py_round, py_strip, write_table, Cell};
use crate::{gz, net, pool, row};

/// The rules of the Public Suffix List with more than one label, such as `co.uk`, by
/// top-level domain. Only those of registries: the names that a hosting service gives
/// its customers, as below `github.io`, stay one domain.
static SUFFIXES: LazyLock<HashMap<&str, HashSet<&str>>> = LazyLock::new(|| {
    let mut suffixes: HashMap<&str, HashSet<&str>> = HashMap::new();
    for rule in include_str!("../data/domain-suffixes.txt").lines().filter(|line| !line.starts_with("//")) {
        if let Some((_, top)) = rule.rsplit_once('.') {
            suffixes.entry(top).or_default().insert(rule);
        }
    }
    suffixes
});

const CDN_DOMAINS: [&str; 13] = [
    "cloudflare.com", "cloudflare.net", "cloudflare-dns.com", "workers.dev", "akamai.net", "akamaized.net",
    "akamaiedge.net", "akamaihd.net", "fastly.net", "fastlylb.net", "cloudfront.net", "edgecastcdn.net",
    "azureedge.net",
];

const CLOUD_DOMAINS: [&str; 20] = [
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com", "microsoft.com",
    "windows.net", "office.com", "office365.com", "azure.com", "live.com", "amazonaws.com", "amazon.com", "apple.com",
    "icloud.com", "github.com", "githubusercontent.com", "meta.com", "facebook.com", "fbcdn.net",
];

const SCIENCE_DOMAINS: [&str; 23] = [
    "globus.org", "globuscs.info", "es.net", "internet2.edu", "fabric-testbed.net", "scitokens.org", "cilogon.org",
    "incommon.org", "lab.example.edu", "example.edu", "anl.gov", "ornl.gov", "lbl.gov", "nersc.gov", "fnal.gov",
    "bnl.gov", "slac.stanford.edu", "sdsc.edu", "tacc.utexas.edu", "psc.edu", "ucar.edu", "cern.ch", "arxiv.org",
];

fn port_service(port: i128) -> String {
    match port {
        22 => "SSH (22)".into(),
        25 => "SMTP / STARTTLS (25)".into(),
        53 => "DNS (53)".into(),
        80 => "HTTP (80)".into(),
        443 => "HTTPS (443)".into(),
        465 => "SMTPS (465)".into(),
        587 => "SMTP Submission (587)".into(),
        636 => "LDAPS (636)".into(),
        853 => "DoT / DoQ (853)".into(),
        993 => "IMAPS (993)".into(),
        995 => "POP3S (995)".into(),
        2222 => "Alt SSH (2222)".into(),
        2811 => "GridFTP / Globus (2811)".into(),
        8443 => "Alt HTTPS (8443)".into(),
        _ => format!("Port {port}"),
    }
}

fn ecosystem(domain: &str) -> &'static str {
    if SCIENCE_DOMAINS.contains(&domain) || domain.ends_with(".edu") || domain.ends_with(".gov") {
        "Science / R&E"
    } else if CDN_DOMAINS.contains(&domain) {
        "CDN"
    } else if CLOUD_DOMAINS.contains(&domain) {
        "Cloud / Big Tech"
    } else {
        "Other"
    }
}

/// The public suffix and the label before it; a name that is itself a suffix stays as it is.
fn registered_domain(parts: &[&str]) -> Option<String> {
    let n = parts.len();
    if n < 2 {
        return None;
    }
    let mut suffix = 1;
    if let Some(rules) = SUFFIXES.get(parts[n - 1]) {
        // The longest rule applies, unless an exception (`!`) names the domain. No rule has over four labels.
        for labels in 2..=n.min(4) {
            let name = parts[n - labels..].join(".");
            if rules.contains(format!("!{name}").as_str()) {
                suffix = labels - 1;
                break;
            }
            let any = format!("*.{}", parts[n - labels + 1..].join("."));
            if rules.contains(name.as_str()) || rules.contains(any.as_str()) {
                suffix = labels;
            }
        }
    }
    Some(parts[n - (suffix + 1).min(n)..].join("."))
}

/// `enrich.extract_etld1`: registered domain (eTLD+1) and ecosystem label.
pub fn py_extract_etld1(host: &str) -> (String, &'static str) {
    if host.is_empty() || host == "-" {
        return (MISSING.into(), "Unknown");
    }
    let lowered = py_strip(host).to_lowercase();
    let h = lowered.trim_end_matches('.');
    if net::py_ip_address(h).is_some() {
        return ("(ip-literal)".into(), "Other");
    }
    let parts: Vec<&str> = h.split('.').filter(|p| !p.is_empty()).collect();
    match registered_domain(&parts) {
        Some(domain) => {
            let eco = ecosystem(&domain);
            (domain, eco)
        }
        None => ("(other)".into(), "Other"),
    }
}

/// The registered-domain rule of the C++ loader. Returns `None` for missing names and IP literals.
fn cpp_extract_etld1(raw: &str) -> Option<String> {
    if raw.is_empty() || raw == "-" {
        return None;
    }
    let bytes: Vec<u8> = raw.bytes().filter(|b| !crate::pyfmt::c_isspace(*b)).map(|b| b.to_ascii_lowercase()).collect();
    let host = String::from_utf8(bytes).ok()?;
    let host = host.trim_end_matches('.');
    if host.is_empty() || net::inet_pton_any(host) {
        return None;
    }
    let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
    registered_domain(&parts)
}

/// `enrich.bucket_ssh_version`.
fn bucket_ssh_version(banner: &str) -> &'static str {
    static OPENSSH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)OpenSSH[_\-]([0-9]+)\.([0-9]+)").unwrap());
    if banner.is_empty() || banner == "-" {
        return MISSING;
    }
    if let Some(c) = OPENSSH.captures(banner) {
        let number = |i: usize| c[i].parse::<u64>().unwrap_or(u64::MAX);
        let version = (number(1), number(2));
        return if version.0 >= 10 {
            "OpenSSH 10+ (ML-KEM default)"
        } else if version >= (9, 9) {
            "OpenSSH 9.9 (ML-KEM ready)"
        } else if version >= (8, 5) {
            "OpenSSH 8.5–9.8 (sntrup761)"
        } else {
            "OpenSSH <8.5 (Legacy)"
        };
    }
    let low = banner.to_lowercase();
    if low.contains("dropbear") {
        "Dropbear"
    } else if low.contains("libssh") {
        "libssh"
    } else if low.contains("paramiko") || low.contains("go") {
        "Library / Bot Client"
    } else {
        "Other SSH Software"
    }
}

/// `str(row.get(key) or "(missing)")`. Arrays and objects, which Zeek does not
/// write in these fields, are reported as `(unlisted)`.
fn py_str_or_missing<'v>(value: &'v Option<Val>) -> Cow<'v, str> {
    match value {
        Some(v) if v.truthy() => match v {
            Val::Str(text) => Cow::Borrowed(text.as_ref()),
            Val::Bool(_) => Cow::Borrowed("True"),
            Val::Int(n) => Cow::Owned(n.to_string()),
            Val::UInt(n) => Cow::Owned(n.to_string()),
            Val::Float(x) => Cow::Owned(py_float_repr(*x)),
            _ => Cow::Borrowed(UNLISTED),
        },
        _ => Cow::Borrowed(MISSING),
    }
}

/// One component of an aggregate key: a string or an integer port.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Part {
    S(String),
    I(i128),
}

impl Part {
    fn text(&self) -> &str {
        match self {
            Part::S(text) => text,
            Part::I(_) => "",
        }
    }
}

impl From<&Part> for Cell {
    fn from(part: &Part) -> Cell {
        match part {
            Part::S(text) => Cell::Str(text.clone()),
            Part::I(n) => Cell::Int(*n),
        }
    }
}

fn s(text: impl Into<String>) -> Part {
    Part::S(text.into())
}

type Key = Vec<Part>;
type Counter = HashMap<Key, u64>;

/// Aggregates from one archive or from the whole run.
#[derive(Default)]
struct Tables {
    prefixes: Counter,
    domains: Counter,
    asns: Counter,
    ports: Counter,
    /// (role, software bucket) → [records, PQC records]
    ssh_versions: HashMap<(&'static str, &'static str), [u64; 2]>,
    /// (domain, ecosystem, certificate-size bucket) → [resumed, not resumed]
    readiness: HashMap<(String, &'static str, &'static str), [u64; 2]>,
}

fn add(into: &mut Counter, from: Counter) {
    for (key, n) in from {
        *into.entry(key).or_default() += n;
    }
}

impl Tables {
    fn merge(&mut self, other: Tables) {
        add(&mut self.prefixes, other.prefixes);
        add(&mut self.domains, other.domains);
        add(&mut self.asns, other.asns);
        add(&mut self.ports, other.ports);
        for (key, [a, b]) in other.ssh_versions {
            let slot = self.ssh_versions.entry(key).or_default();
            slot[0] += a;
            slot[1] += b;
        }
        for (key, [a, b]) in other.readiness {
            let slot = self.readiness.entry(key).or_default();
            slot[0] += a;
            slot[1] += b;
        }
    }
}

/// Assigns small ids to repeated strings within one archive.
#[derive(Default)]
struct Interner {
    ids: HashMap<String, u32>,
    names: Vec<String>,
}

impl Interner {
    fn id(&mut self, text: &str) -> u32 {
        if let Some(&id) = self.ids.get(text) {
            return id;
        }
        let id = self.names.len() as u32;
        self.names.push(text.to_owned());
        self.ids.insert(text.to_owned(), id);
        id
    }
}

struct Context {
    edu_only: bool,
    us_only: bool,
    cpp_asn: CppTable,
    py_asn: PyTable,
}

#[derive(Debug)]
pub struct EnrichError(String);

impl fmt::Display for EnrichError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<io::Error> for EnrichError {
    fn from(error: io::Error) -> Self {
        EnrichError(error.to_string())
    }
}

const ROLES: [&str; 2] = ["client", "server"];

/// TLS rules of the C++ loader, then the Python code that read its output.
fn scan_tls(path: &Path, ctx: &Context) -> io::Result<Tables> {
    let edu = ctx.edu_only;
    let (mut curves, mut domains) = (Interner::default(), Interner::default());
    let mut prefixes: HashMap<(usize, u32, bool, u32), u64> = HashMap::new();
    let mut domain_counts: HashMap<(u32, u32), u64> = HashMap::new();
    let mut asns: HashMap<(usize, u32), u64> = HashMap::new();
    let mut ports: HashMap<(i32, u32), u64> = HashMap::new();
    let mut resumed_counts: HashMap<u32, [u64; 2]> = HashMap::new();

    gz::for_each_line(path, |line| {
        if line.is_empty() || line[0] == b'#' {
            return Ok::<_, io::Error>(());
        }
        let Ok([curve, server_name, resumed, port, orig_h, resp_h, group, key_share]) =
            parse_row(line, &["curve", "server_name", "resumed", "id.resp_p", "id.orig_h", "id.resp_h", "pqsee.group", "server_key_share_group"])
        else {
            return Ok(());
        };
        // As in the analysis, the number names the group of a record without a name.
        let numbered = group_without_name(&curve, &group, &key_share);
        let curve = curves.id(match (&numbered, field_str(&curve)) {
            (Some(name), _) => name,
            (None, Some(text)) if !text.is_empty() && text != "-" => text,
            _ => MISSING,
        });
        if let Some(domain) = cpp_extract_etld1(field_str(&server_name).unwrap_or(""))
            && (!edu || (domain.len() > 4 && domain.ends_with(".edu"))) {
                let domain = domains.id(&domain);
                *domain_counts.entry((domain, curve)).or_default() += 1;
                let resumed = matches!(resumed, Some(Val::Bool(true)));
                resumed_counts.entry(domain).or_default()[usize::from(!resumed)] += 1;
            }
        if !edu
            && let Some(port) = port.as_ref().and_then(Val::as_int) {
                // json_object_get_int clamps to the int32 range.
                let port = port.clamp(i32::MIN.into(), i32::MAX.into()) as i32;
                *ports.entry((port, curve)).or_default() += 1;
            }
        for (role, address) in [&orig_h, &resp_h].into_iter().enumerate() {
            if let Some(ip) = field_str(address).and_then(net::inet_pton4) {
                if !edu {
                    *prefixes.entry((role, ip >> 16, net::is_internal_v4(ip.into()), curve)).or_default() += 1;
                }
                if let Some(range) = ctx.cpp_asn.lookup(ip) {
                    *asns.entry((range, curve)).or_default() += 1;
                }
            }
        }
        Ok(())
    })?;

    let posture: Vec<&str> = curves.names.iter().map(|c| classify_posture("curve", c)).collect();
    let curve = |id: u32| s(&curves.names[id as usize]);
    let mut tables = Tables::default();
    for ((role, high, internal, c), n) in prefixes {
        let prefix = net::prefix16(high << 16);
        let scope = if internal { "Internal" } else { "External" };
        let key = vec![s("TLS"), s(ROLES[role]), s(prefix), s(scope), curve(c), s(posture[c as usize])];
        *tables.prefixes.entry(key).or_default() += n;
    }
    for ((d, c), n) in domain_counts {
        let domain = &domains.names[d as usize];
        let key = vec![s("TLS"), s(domain), s(py_extract_etld1(domain).1), curve(c), s(posture[c as usize])];
        *tables.domains.entry(key).or_default() += n;
    }
    for ((range, c), n) in asns {
        let range = ctx.cpp_asn.range(range);
        let key = vec![
            s("TLS"),
            s(format!("AS{}", range.asn)),
            s(&range.org),
            s(classify_org(&range.org)),
            curve(c),
            s(posture[c as usize]),
        ];
        *tables.asns.entry(key).or_default() += n;
    }
    for ((port, c), n) in ports {
        let key = vec![s("TLS"), Part::I(port.into()), s(port_service(port.into())), curve(c), s(posture[c as usize])];
        *tables.ports.entry(key).or_default() += n;
    }
    for (d, [yes, no]) in resumed_counts {
        let domain = domains.names[d as usize].clone();
        let eco = py_extract_etld1(&domain).1;
        let slot = tables.readiness.entry((domain, eco, "(unknown)")).or_default();
        slot[0] += yes;
        slot[1] += no;
    }
    Ok(tables)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum NetPrefix {
    V4(u32),
    V6(u32),
}

impl NetPrefix {
    fn render(self) -> String {
        match self {
            NetPrefix::V4(high) => net::prefix16(high << 16),
            NetPrefix::V6(high) => format!("{}/32", Ipv6Addr::from(u128::from(high) << 96)),
        }
    }
}

/// `ip_to_prefix`: the coarse prefix and whether it counts as internal.
fn py_prefix(ip: IpAddr) -> (NetPrefix, bool) {
    match ip {
        IpAddr::V4(v4) => (NetPrefix::V4(u32::from(v4) >> 16), net::is_internal_v4(v4)),
        IpAddr::V6(v6) => (NetPrefix::V6((u128::from(v6) >> 96) as u32), net::py_is_private_v6(v6)),
    }
}

/// SSH and X.509 rules from `_scan_one_py`.
fn scan_py(path: &Path, proto: Proto, ctx: &Context) -> io::Result<Tables> {
    let edu = ctx.edu_only;
    let (label, field) = match proto {
        Proto::Ssh => ("SSH", "kex_alg"),
        _ => ("X.509", "certificate.sig_alg"),
    };
    let mut keywords = Interner::default();
    let mut posture: Vec<&'static str> = Vec::new();
    let mut prefixes: HashMap<(usize, NetPrefix, bool, u32), u64> = HashMap::new();
    let mut asns: HashMap<(PyLookup, u32), u64> = HashMap::new();
    let mut ports: HashMap<(i128, u32), u64> = HashMap::new();
    let mut versions: HashMap<(usize, &'static str, bool), u64> = HashMap::new();
    let mut domains: HashMap<(String, &'static str, u32), u64> = HashMap::new();
    let mut banners: HashMap<String, &'static str> = HashMap::new();
    let mut signatures: HashMap<(String, String), u32> = HashMap::new();

    let mut keyword_id = |text: &str, keywords: &mut Interner| {
        let id = keywords.id(text);
        if id as usize == posture.len() {
            posture.push(classify_posture(field, text));
        }
        (id, posture[id as usize] == PQC_POSTURE)
    };

    gz::for_each_line(path, |raw| {
        // Python reads text with universal newlines, so a bare \r also ends a line.
        for piece in raw.split(|b| *b == b'\r') {
            let decoded = decode_ignore(piece);
            let text = py_strip(&decoded);
            if text.is_empty() || text.starts_with('#') {
                continue;
            }
            if proto == Proto::Ssh {
                let Ok([kex, orig_h, resp_h, port, client, server]) =
                    parse_row(text.as_bytes(), &["kex_alg", "id.orig_h", "id.resp_h", "id.resp_p", "client", "server"])
                else {
                    continue;
                };
                let (kw, is_pqc) = keyword_id(&py_str_or_missing(&kex), &mut keywords);
                for (role, address) in [&orig_h, &resp_h].into_iter().enumerate() {
                    let ip = match address {
                        Some(Val::Str(text)) if !text.is_empty() && text != "-" => net::py_ip_address(text),
                        _ => None,
                    };
                    let Some(ip) = ip else { continue };
                    if !edu {
                        let (prefix, internal) = py_prefix(ip);
                        *prefixes.entry((role, prefix, internal, kw)).or_default() += 1;
                    }
                    let hit = ctx.py_asn.lookup(ip);
                    let counted = match hit {
                        PyLookup::Range(i) => !edu || ctx.py_asn.range(i).edu,
                        // The table has IPv4 ranges only, so the country of an IPv6 address is not known.
                        PyLookup::V6 => !edu && !ctx.us_only,
                        PyLookup::Private | PyLookup::Unmapped => false,
                    };
                    if counted {
                        *asns.entry((hit, kw)).or_default() += 1;
                    }
                }
                if let Some(port) = port.as_ref().and_then(Val::as_int) {
                    *ports.entry((port, kw)).or_default() += 1;
                }
                for (role, banner) in [&client, &server].into_iter().enumerate() {
                    let banner = field_str(banner).unwrap_or("");
                    let bucket = match banners.get(banner) {
                        Some(bucket) => *bucket,
                        None => {
                            let bucket = bucket_ssh_version(banner);
                            banners.insert(banner.to_owned(), bucket);
                            bucket
                        }
                    };
                    *versions.entry((role, bucket, is_pqc)).or_default() += 1;
                }
            } else {
                let Ok([sig_alg, sans, oid]) = parse_row(text.as_bytes(), &["certificate.sig_alg", "san.dns", "pqsee.sig_alg_oid"]) else {
                    continue;
                };
                // As in the analysis, the OID names an algorithm that OpenSSL does not.
                let (name, oid) = (py_str_or_missing(&sig_alg), field_str(&oid).unwrap_or(""));
                let kw = match signatures.get(&(name.to_string(), oid.to_string())) {
                    Some(kw) => *kw,
                    None => {
                        let text = if name == MISSING { "" } else { &*name };
                        let value = certificate_value(field, Catalog::builtin(), text, oid);
                        let kw = keyword_id(if value.is_empty() { MISSING } else { &value }, &mut keywords).0;
                        signatures.insert((name.to_string(), oid.to_string()), kw);
                        kw
                    }
                };
                if let Some(Val::Seq { first: Some(first), .. }) = &sans
                    && let Val::Str(host) = first.as_ref() {
                        let (domain, eco) = py_extract_etld1(host);
                        if domain != MISSING && (!edu || domain.ends_with(".edu")) {
                            *domains.entry((domain, eco, kw)).or_default() += 1;
                        }
                    }
            }
        }
        Ok::<_, io::Error>(())
    })?;

    let keyword = |id: u32| s(&keywords.names[id as usize]);
    let mut tables = Tables::default();
    for ((role, prefix, internal, kw), n) in prefixes {
        let scope = if internal { "Internal" } else { "External" };
        let key = vec![s(label), s(ROLES[role]), s(prefix.render()), s(scope), keyword(kw), s(posture[kw as usize])];
        *tables.prefixes.entry(key).or_default() += n;
    }
    for ((hit, kw), n) in asns {
        let (asn, org, eco) = match hit {
            PyLookup::Range(i) => {
                let range = ctx.py_asn.range(i);
                (range.asn.as_str(), range.org.as_str(), range.eco)
            }
            _ => ("IPv6", "IPv6 Network", "Other"),
        };
        let eco = if edu { "R&E" } else { eco };
        let key = vec![s(label), s(asn), s(org), s(eco), keyword(kw), s(posture[kw as usize])];
        *tables.asns.entry(key).or_default() += n;
    }
    for ((port, kw), n) in ports {
        let key = vec![s(label), Part::I(port), s(port_service(port)), keyword(kw), s(posture[kw as usize])];
        *tables.ports.entry(key).or_default() += n;
    }
    for ((role, bucket, is_pqc), n) in versions {
        let slot = tables.ssh_versions.entry((ROLES[role], bucket)).or_default();
        slot[0] += n;
        if is_pqc {
            slot[1] += n;
        }
    }
    for ((domain, eco, kw), n) in domains {
        let key = vec![s(label), s(domain), s(eco), keyword(kw), s(posture[kw as usize])];
        *tables.domains.entry(key).or_default() += n;
    }
    Ok(tables)
}

/// Reads a text file as Python does with `encoding="utf-8", errors="ignore"`
/// and universal newlines.
fn read_text_lines(path: &Path) -> io::Result<Vec<String>> {
    let mut bytes = Vec::new();
    if path.extension().is_some_and(|e| e == "gz") {
        MultiGzDecoder::new(fs::File::open(path)?).read_to_end(&mut bytes)?;
    } else {
        bytes = fs::read(path)?;
    }
    let text = decode_ignore(&bytes);
    let mut lines = Vec::new();
    let mut rest = text.as_ref();
    while !rest.is_empty() {
        let end = rest.find(['\r', '\n']).unwrap_or(rest.len());
        lines.push(rest[..end].to_string());
        rest = &rest[end..];
        rest = rest.strip_prefix("\r\n").or_else(|| rest.strip_prefix('\r')).or_else(|| rest.strip_prefix('\n')).unwrap_or(rest);
    }
    Ok(lines)
}

/// The rows of the ASN table that the enricher keeps for this run.
fn filter_asn_lines(lines: Vec<String>, us_only: bool, edu_only: bool) -> Vec<String> {
    lines
        .into_iter()
        .filter(|line| {
            let parts: Vec<&str> = line.split('\t').collect();
            parts.len() >= 5
                && parts[2] != "0"
                && parts[2] != "AS0"
                && (!us_only || py_strip(parts[3]).to_uppercase() == "US")
                && (!edu_only || is_edu_asn_org(parts[4]))
        })
        .collect()
}

/// What tells one directory from another when links point to the same one:
/// the device and inode on Unix, the resolved path elsewhere.
#[cfg(unix)]
fn directory_id(path: &Path) -> Option<(u64, u64)> {
    fs::metadata(path).ok().map(|meta| (meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn directory_id(path: &Path) -> Option<PathBuf> {
    fs::canonicalize(path).ok()
}

/// Recursively lists `ssl.*`, `ssh.*` and `x509.*` `.log.gz` files, following
/// directory symlinks once each.
fn walk(root: &Path) -> Vec<(PathBuf, Proto)> {
    static ARCHIVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(ssl|ssh|x509)\..*\.log\.gz$").unwrap());
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    if let Some(id) = directory_id(root) {
        seen.insert(id);
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            match fs::metadata(&path) {
                Ok(meta) if meta.is_dir() => {
                    if directory_id(&path).is_some_and(|id| seen.insert(id)) {
                        stack.push(path);
                    }
                }
                _ => {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    if let Some(c) = ARCHIVE.captures(&name) {
                        let proto = match &c[1] {
                            "ssl" => Proto::Ssl,
                            "ssh" => Proto::Ssh,
                            _ => Proto::X509,
                        };
                        files.push((path, proto));
                    }
                }
            }
        }
    }
    files.sort();
    files
}

/// Replaces entities whose total is below `min_count` with an "Other" bucket,
/// then orders rows by descending count.
fn apply_k_anon(counter: &Counter, entity: Range<usize>, min_count: i64) -> Vec<(Key, u64)> {
    let mut totals: HashMap<&[Part], u64> = HashMap::new();
    for (key, n) in counter {
        *totals.entry(&key[entity.clone()]).or_default() += n;
    }
    let mut merged: Counter = HashMap::new();
    for (key, n) in counter {
        let mut key = key.clone();
        if i128::from(totals[&key[entity.clone()]]) < i128::from(min_count) {
            for (j, index) in entity.clone().enumerate() {
                key[index] = s(if j == 0 { format!("Other (<{min_count})") } else { "Other".into() });
            }
        }
        *merged.entry(key).or_default() += n;
    }
    sorted_by_count(merged)
}

fn sorted_by_count(counter: Counter) -> Vec<(Key, u64)> {
    let mut rows: Vec<(Key, u64)> = counter.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    rows
}

/// `Counter.most_common(n)` over totals accumulated in row order.
fn most_common<'a>(entities: impl Iterator<Item = (&'a str, u64)>, n: i64) -> HashSet<&'a str> {
    let mut index: HashMap<&str, usize> = HashMap::new();
    let mut totals: Vec<(&str, u64)> = Vec::new();
    for (name, count) in entities {
        match index.get(name) {
            Some(&i) => totals[i].1 += count,
            None => {
                index.insert(name, totals.len());
                totals.push((name, count));
            }
        }
    }
    totals.sort_by_key(|&(_, count)| std::cmp::Reverse(count));
    totals.into_iter().take(n.max(0) as usize).map(|(name, _)| name).collect()
}

fn count_row(key: &Key, n: u64, posture_index: usize) -> Vec<Cell> {
    let mut cells: Vec<Cell> = key.iter().map(Cell::from).collect();
    cells.push(n.into());
    cells.push(if key[posture_index].text() == PQC_POSTURE { n } else { 0 }.into());
    let field = match key[0].text() {
        "TLS" => "curve",
        "SSH" => "kex_alg",
        _ => "certificate.sig_alg",
    };
    cells.push(transition::classify(field, key[posture_index - 1].text()).map_or("", |v| v.priority.name()).into());
    cells
}

pub struct Options {
    pub min_count: i64,
    pub asn_tsv: Option<PathBuf>,
    pub top_asns: i64,
    pub top_domains: i64,
    pub jobs: usize,
    pub edu_only: bool,
    pub us_only: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { min_count: 50, asn_tsv: None, top_asns: 50, top_domains: 50, jobs: 1, edu_only: false, us_only: false }
    }
}

pub struct Stats {
    files_scanned: usize,
    network_prefixes: usize,
    domains: usize,
    asns: usize,
    ports: usize,
    ssh_versions: usize,
    tls_readiness: usize,
}

impl fmt::Display for Stats {
    /// Formats like the Python dict that the first enricher printed.
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{{'files_scanned': {}, 'network_prefixes': {}, 'domains': {}, 'asns': {}, 'ports': {}, 'ssh_versions': {}, 'tls_readiness': {}}}",
            self.files_scanned, self.network_prefixes, self.domains, self.asns, self.ports, self.ssh_versions, self.tls_readiness
        )
    }
}

/// The ASN table shipped in the checkout, if present.
fn default_asn_tsv() -> Option<PathBuf> {
    let path = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../data/ip2asn-v4.tsv.gz"));
    path.exists().then(|| path.to_path_buf())
}

/// Scans rotated Zeek JSON `.log.gz` archives and writes privacy-preserving enriched CSVs.
pub fn enrich_archives(input: &Path, output: &Path, options: &Options) -> Result<Stats, EnrichError> {
    enrich_files(&walk(input), output, options)
}

/// Like [`enrich_archives`] for a given list of archives, such as the ones
/// that the date range of `pqsee analyze` selected.
pub fn enrich_files(files: &[(PathBuf, Proto)], output: &Path, options: &Options) -> Result<Stats, EnrichError> {
    let default_tsv = default_asn_tsv();
    let asn_tsv = options.asn_tsv.clone().or_else(|| default_tsv.clone());
    let has_tls = files.iter().any(|(_, p)| *p == Proto::Ssl);
    let has_other = files.iter().any(|(_, p)| *p != Proto::Ssl);

    let filtered = match &asn_tsv {
        Some(path) if path.exists() => {
            Some(filter_asn_lines(read_text_lines(path)?, options.us_only, options.edu_only))
        }
        _ => None,
    };
    // The built-in ranges have no country, so without a table the option would do nothing.
    if options.us_only && filtered.is_none() {
        return Err(EnrichError("--us-only needs a table of networks with their countries. Give one with --asn-tsv.".into()));
    }
    let cpp_asn = match (&filtered, has_tls) {
        (Some(lines), true) => CppTable::from_lines(lines.iter().map(String::as_str)),
        _ => CppTable::empty(),
    };
    // The first enricher's SSH/X.509 workers fell back to the unfiltered checkout table,
    // then to the built-in ranges, when no usable --asn-tsv was given. A table that --us-only or
    // --edu-only empties has no fallback: the built-in ranges would name networks outside it.
    let py_asn = match (&filtered, &default_tsv, has_other) {
        (_, _, false) => PyTable::empty(),
        (Some(lines), _, true) => PyTable::from_lines(lines.iter().map(String::as_str), options.edu_only),
        (None, Some(default), true) => {
            PyTable::from_lines(read_text_lines(default)?.iter().map(String::as_str), options.edu_only)
        }
        (None, None, true) => PyTable::builtin(options.edu_only),
    };
    let ctx = Context { edu_only: options.edu_only, us_only: options.us_only, cpp_asn, py_asn };

    let mut tables = Tables::default();
    pool::run(
        files,
        options.jobs.max(1),
        |(path, proto)| {
            let scanned = match proto {
                Proto::Ssl => scan_tls(path, &ctx),
                _ => scan_py(path, *proto, &ctx),
            };
            scanned.map_err(|e| EnrichError(format!("Could not read a {} archive: {e}", proto.name())))
        },
        |part| tables.merge(part),
    )?;

    fs::create_dir_all(output)?;
    let (edu, min_count) = (options.edu_only, options.min_count);

    let prefix_rows: Vec<Vec<Cell>> =
        apply_k_anon(&tables.prefixes, 2..4, min_count).iter().map(|(k, n)| count_row(k, *n, 5)).collect();
    write_table(
        &output.join("network-prefixes.csv"),
        &["protocol", "role", "prefix_16", "scope", "keyword", "posture", "records", "pqc_records", "transition"],
        prefix_rows.iter().cloned(),
    )?;

    let domain_filtered = apply_k_anon(&tables.domains, 1..3, min_count);
    let allowed = most_common(
        domain_filtered.iter().filter(|(k, _)| !edu || k[1].text().ends_with(".edu")).map(|(k, n)| (k[1].text(), *n)),
        options.top_domains,
    );
    let domain_rows: Vec<Vec<Cell>> = domain_filtered
        .iter()
        .filter(|(k, _)| allowed.contains(k[1].text()))
        .map(|(k, n)| count_row(k, *n, 4))
        .collect();
    write_table(
        &output.join("domains.csv"),
        &["protocol", "domain", "ecosystem", "keyword", "posture", "records", "pqc_records", "transition"],
        domain_rows.iter().cloned(),
    )?;

    let asn_filtered = apply_k_anon(&tables.asns, 1..4, min_count);
    let allowed = most_common(
        asn_filtered.iter().filter(|(k, _)| !(edu && k[1].text().starts_with("Other"))).map(|(k, n)| (k[1].text(), *n)),
        options.top_asns,
    );
    let asn_rows: Vec<Vec<Cell>> =
        asn_filtered.iter().filter(|(k, _)| allowed.contains(k[1].text())).map(|(k, n)| count_row(k, *n, 5)).collect();
    write_table(
        &output.join("asn-adoption.csv"),
        &["protocol", "asn", "as_org", "ecosystem", "keyword", "posture", "records", "pqc_records", "transition"],
        asn_rows.iter().cloned(),
    )?;

    let port_rows: Vec<Vec<Cell>> =
        sorted_by_count(std::mem::take(&mut tables.ports)).iter().map(|(k, n)| count_row(k, *n, 4)).collect();
    write_table(
        &output.join("ports-services.csv"),
        &["protocol", "port", "service", "keyword", "posture", "records", "pqc_records", "transition"],
        port_rows.iter().cloned(),
    )?;

    let mut versions: Vec<_> = tables.ssh_versions.into_iter().collect();
    versions.sort_by(|a, b| b.1[0].cmp(&a.1[0]).then_with(|| a.0.cmp(&b.0)));
    let version_rows: Vec<Vec<Cell>> = versions
        .into_iter()
        .map(|((role, bucket), [total, pqc])| {
            let pct = if total > 0 { py_round(pqc as f64 / total as f64 * 100.0, 4) } else { 0.0 };
            row![role, bucket, total, pqc, pct]
        })
        .collect();
    write_table(
        &output.join("ssh-versions.csv"),
        &["role", "software_bucket", "records", "pqc_records", "pqc_pct"],
        version_rows.iter().cloned(),
    )?;

    let mut readiness: Vec<_> = tables.readiness.into_iter().collect();
    readiness.sort_by(|a, b| (b.1[0] + b.1[1]).cmp(&(a.1[0] + a.1[1])).then_with(|| a.0.cmp(&b.0)));
    let readiness_rows: Vec<Vec<Cell>> = readiness
        .into_iter()
        .filter(|((domain, _, _), [yes, no])| i128::from(yes + no) >= i128::from(min_count) || domain == MISSING)
        .map(|((domain, eco, bucket), [yes, no])| {
            let total = yes + no;
            let pct = if total > 0 { py_round(yes as f64 / total as f64 * 100.0, 2) } else { 0.0 };
            row![domain, eco, bucket, total, yes, no, pct]
        })
        .collect();
    write_table(
        &output.join("tls-readiness.csv"),
        &["domain", "ecosystem", "cert_size_bucket", "records", "resumed_true", "resumed_false", "resumed_pct"],
        readiness_rows.iter().cloned(),
    )?;

    Ok(Stats {
        files_scanned: files.len(),
        network_prefixes: prefix_rows.len(),
        domains: domain_rows.len(),
        asns: asn_rows.len(),
        ports: port_rows.len(),
        ssh_versions: version_rows.len(),
        tls_readiness: readiness_rows.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_domain_rules() {
        assert_eq!(py_extract_etld1("WWW.Example.CO.UK."), ("example.co.uk".into(), "Other"));
        assert_eq!(py_extract_etld1("cs.example.edu"), ("example.edu".into(), "Science / R&E"));
        assert_eq!(py_extract_etld1("10.0.0.1"), ("(ip-literal)".into(), "Other"));
        assert_eq!(py_extract_etld1("localhost"), ("(other)".into(), "Other"));
        assert_eq!(py_extract_etld1("-"), (MISSING.into(), "Unknown"));
        assert_eq!(py_extract_etld1(" a. b .com "), (" b .com".into(), "Other"));
    }

    #[test]
    fn public_suffixes() {
        for (host, domain) in [
            ("www.one.co.nz", "one.co.nz"),
            ("co.nz", "co.nz"),
            ("x.site.kyoto.jp", "site.kyoto.jp"),
            ("x.site.uji.kyoto.jp", "site.uji.kyoto.jp"),
            ("x.one.any.ck", "one.any.ck"),
            ("x.www.ck", "www.ck"),
            ("x.school.k12.il.us", "school.k12.il.us"),
            ("user.github.io", "github.io"),
            ("a.b.example.nosuchtld", "example.nosuchtld"),
        ] {
            assert_eq!(cpp_extract_etld1(host).as_deref(), Some(domain), "{host}");
        }
    }

    #[test]
    fn cpp_domain_rules() {
        assert_eq!(cpp_extract_etld1("WWW.Example.CO.UK."), Some("example.co.uk".into()));
        assert_eq!(cpp_extract_etld1(" a. b .com "), Some("b.com".into()));
        assert_eq!(cpp_extract_etld1("10.0.0.1"), None);
        assert_eq!(cpp_extract_etld1("localhost"), None);
    }

    #[test]
    fn ssh_buckets() {
        assert_eq!(bucket_ssh_version("SSH-2.0-OpenSSH_9.9p1"), "OpenSSH 9.9 (ML-KEM ready)");
        assert_eq!(bucket_ssh_version("SSH-2.0-openssh-10.0"), "OpenSSH 10+ (ML-KEM default)");
        assert_eq!(bucket_ssh_version("SSH-2.0-OpenSSH_8.4"), "OpenSSH <8.5 (Legacy)");
        assert_eq!(bucket_ssh_version("SSH-2.0-OpenSSH_9.8"), "OpenSSH 8.5–9.8 (sntrup761)");
        assert_eq!(bucket_ssh_version("SSH-2.0-Go"), "Library / Bot Client");
        assert_eq!(bucket_ssh_version("SSH-2.0-dropbear_2022"), "Dropbear");
        assert_eq!(bucket_ssh_version(""), MISSING);
    }

    #[test]
    fn k_anonymity_buckets_small_entities() {
        let mut counter = Counter::new();
        counter.insert(vec![s("TLS"), s("a.com"), s("Other"), s("x25519")], 60);
        counter.insert(vec![s("TLS"), s("b.com"), s("Other"), s("x25519")], 3);
        counter.insert(vec![s("TLS"), s("c.com"), s("Other"), s("x25519")], 4);
        let rows = apply_k_anon(&counter, 1..3, 50);
        assert_eq!(rows[0], (vec![s("TLS"), s("a.com"), s("Other"), s("x25519")], 60));
        assert_eq!(rows[1], (vec![s("TLS"), s("Other (<50)"), s("Other"), s("x25519")], 7));
    }

    #[test]
    fn us_only_needs_a_table_with_countries() {
        let dir = tempfile::tempdir().unwrap();
        let run = |table: &Path, out: &str| {
            let options = Options { us_only: true, asn_tsv: Some(table.to_path_buf()), ..Options::default() };
            enrich_files(&[], &dir.path().join(out), &options).map(|_| ())
        };
        let table = dir.path().join("asn.tsv");
        assert!(run(&table, "a").unwrap_err().to_string().contains("--asn-tsv"));
        assert!(!dir.path().join("a").exists());
        fs::write(&table, "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n").unwrap();
        assert!(run(&table, "b").is_ok());
        // A certificate signature that only an OID names: HAETAE. Then one that the text names too.
        let log = dir.path().join("x509.a.log.gz");
        let mut gz = flate2::write::GzEncoder::new(fs::File::create(&log).unwrap(), flate2::Compression::fast());
        for (text, oid) in [("", "1.3.6.1.4.1.22554.2.18.1"), ("sha256WithRSAEncryption", "1.2.840.113549.1.1.11"), ("", "1.2.643.99.1"), ("", "")] {
            let line = format!("{{\"certificate.sig_alg\":\"{text}\",\"san.dns\":[\"www.example.com\"],\"pqsee.sig_alg_oid\":\"{oid}\"}}\n");
            std::io::Write::write_all(&mut gz, line.as_bytes()).unwrap();
        }
        gz.finish().unwrap();
        let out = dir.path().join("signatures");
        enrich_files(&[(log, Proto::X509)], &out, &Options { min_count: 1, asn_tsv: Some(table.clone()), ..Options::default() }).unwrap();
        let text = fs::read_to_string(out.join("domains.csv")).unwrap();
        for (name, class) in [("1.3.6.1.4.1.22554.2.18.1", PQC_POSTURE), ("sha256WithRSAEncryption", "Modern Classical"), ("1.2.643.99.1", "Other"), (MISSING, "Other")] {
            assert!(text.lines().any(|line| line.contains(name) && line.contains(class)), "{name}: {text}");
        }
        // An IPv6 address has no country in the table.
        let log = dir.path().join("ssh.a.log.gz");
        let mut gz = flate2::write::GzEncoder::new(fs::File::create(&log).unwrap(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, b"{\"kex_alg\":\"curve25519-sha256\",\"id.orig_h\":\"2001:db8::1\",\"id.resp_h\":\"8.8.8.8\",\"id.resp_p\":22}\n").unwrap();
        gz.finish().unwrap();
        for (us_only, networks) in [(false, 2), (true, 1)] {
            let out = dir.path().join(format!("us-{us_only}"));
            let options = Options { us_only, min_count: 1, asn_tsv: Some(table.clone()), ..Options::default() };
            enrich_files(&[(log.clone(), Proto::Ssh)], &out, &options).unwrap();
            let text = fs::read_to_string(out.join("asn-adoption.csv")).unwrap();
            assert_eq!((text.lines().count() - 1, text.contains("IPv6 Network")), (networks, !us_only), "{text}");
        }
    }

    #[test]
    fn only_the_three_logs_are_archives() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["ssl.10_00_00-11_00_00.log.gz", "ssh.a.log.gz", "x509.a.log.gz", "openssl.a.log.gz", "known_ssh.a.log.gz", "ssl.log"] {
            fs::write(dir.path().join(name), b"").unwrap();
        }
        let found: Vec<String> = walk(dir.path()).iter().map(|(path, _)| path.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(found, ["ssh.a.log.gz", "ssl.10_00_00-11_00_00.log.gz", "x509.a.log.gz"]);
    }

    #[test]
    fn universal_newlines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.tsv");
        fs::write(&path, b"a\r\nb\rc\n\nd\xff").unwrap();
        assert_eq!(read_text_lines(&path).unwrap(), ["a", "b", "c", "", "d"]);
    }
}
