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
//! places (IPv6 handling, which domains count); both are kept so published
//! numbers do not move. Networks have the same names and ecosystems in both.
//!
//! Rows with equal counts are ordered by key. Python left that order to hash
//! iteration in the C++ helper, so it was not reproducible.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use flate2::read::MultiGzDecoder;
use regex::Regex;

use crate::analyze::{certificate_entry, certificate_oid, certificate_value, group_number, iso_day, Proto};
use crate::asn::{PyLookup, PyTable};
use crate::capture::tls::group_name;
use crate::identifiers::{Catalog, Identifier, Protocol};
use crate::transition;
use crate::capture::file_id;
use crate::catalog::{classify_posture, MISSING, PQC_POSTURE, UNLISTED};
use crate::json::{field_str, parse_row, Val};
use crate::pyfmt::{py_float_repr, py_round, py_strip, write_table, Cell};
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

/// The dots that separate the labels of a name; the others stand for `.` in an international one (RFC 3490, 3.1).
const DOTS: [char; 4] = ['.', '\u{3002}', '\u{FF0E}', '\u{FF61}'];

/// A label with other letters than ASCII in Punycode (RFC 3492), as the suffix table has it.
fn punycode(label: &str) -> Option<String> {
    let input: Vec<u32> = label.chars().map(u32::from).collect();
    let mut out: String = label.chars().filter(char::is_ascii).collect();
    let basic = out.len() as u32;
    if basic > 0 {
        out.push('-');
    }
    let digit = |value: u32| char::from(if value < 26 { b'a' + value as u8 } else { b'0' + (value - 26) as u8 });
    let (mut code, mut delta, mut bias, mut done) = (128u32, 0u32, 72u32, basic);
    while (done as usize) < input.len() {
        let next = *input.iter().filter(|c| **c >= code).min()?;
        delta = delta.checked_add((next - code).checked_mul(done + 1)?)?;
        code = next;
        for &c in &input {
            if c < code {
                delta = delta.checked_add(1)?;
            }
            if c != code {
                continue;
            }
            let (mut rest, mut k) = (delta, 36);
            loop {
                let least = if k <= bias { 1 } else { (k - bias).min(26) };
                if rest < least {
                    break;
                }
                out.push(digit(least + (rest - least) % (36 - least)));
                rest = (rest - least) / (36 - least);
                k += 36;
            }
            out.push(digit(rest));
            // The bias for the next one.
            let mut share = if done == basic { delta / 700 } else { delta / 2 };
            share += share / (done + 1);
            let mut steps = 0;
            while share > 455 {
                share /= 35;
                steps += 36;
            }
            bias = steps + 36 * share / (share + 38);
            delta = 0;
            done += 1;
        }
        delta = delta.checked_add(1)?;
        code += 1;
    }
    Some(format!("xn--{out}"))
}

/// The labels of a host name in lower case, with international ones in Punycode. `None` for a label
/// that can be written in several ways, with separate accents, Hangul parts or wide letters, and for
/// one with over 63 letters, which no name has.
fn labels(host: &str) -> Vec<Option<String>> {
    let several = |c: char| matches!(u32::from(c), 0x300..=0x36F | 0x1100..=0x11FF | 0x3099 | 0x309A | 0xF900..=0xFAFF | 0xFB00..=0xFB4F | 0xFF01..=0xFFEF);
    let parts = host.split(DOTS).filter(|part| !part.is_empty());
    parts.map(|part| {
        if part.is_ascii() {
            return Some(part.to_ascii_lowercase());
        }
        let part = part.to_lowercase();
        if part.contains(several) || part.chars().nth(63).is_some() { None } else { punycode(&part) }
    }).collect()
}

/// The public suffix and the label before it; a name that is itself a suffix stays as it is. A label of
/// unclear spelling does not matter before them. In them, or where a suffix could have it, the result is
/// `None`: unrelated domains below a suffix that is not found would count as one.
fn registered_domain(host: &str) -> Option<String> {
    let parts = labels(host);
    let n = parts.len();
    if n < 2 {
        return None;
    }
    let mut suffix = 1;
    if let Some(rules) = SUFFIXES.get(parts[n - 1].as_deref()?) {
        let mut known = parts[n - 1].clone()?;
        // The longest rule applies, unless an exception (`!`) names the domain. No rule has over four labels.
        for labels in 2..=n.min(4) {
            let any = rules.contains(format!("*.{known}").as_str());
            let Some(label) = &parts[n - labels] else {
                let end = format!(".{known}");
                if rules.iter().any(|rule| rule.strip_suffix(&end).is_some_and(|rest| rest != "*")) {
                    return None;
                }
                if any {
                    suffix = labels;
                }
                break;
            };
            known = format!("{label}.{known}");
            if rules.contains(format!("!{known}").as_str()) {
                suffix = labels - 1;
                break;
            }
            if any || rules.contains(known.as_str()) {
                suffix = labels;
            }
        }
    }
    let parts: Option<Vec<&str>> = parts[n - (suffix + 1).min(n)..].iter().map(Option::as_deref).collect();
    Some(parts?.join("."))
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
    match registered_domain(h) {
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
    registered_domain(host)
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
    /// (prefix, scope) → records with both addresses there, which `prefixes` has in both roles.
    prefixes_twice: Counter,
    domains: Counter,
    asns: Counter,
    ports: Counter,
    /// (role, software bucket) → [records, PQC records]
    ssh_versions: HashMap<(&'static str, &'static str), [u64; 2]>,
    /// (domain, ecosystem, certificate-size bucket) → [resumed, not resumed, not logged]
    readiness: HashMap<(String, &'static str, &'static str), [u64; 3]>,
}

fn add(into: &mut Counter, from: Counter) {
    for (key, n) in from {
        *into.entry(key).or_default() += n;
    }
}

impl Tables {
    fn merge(&mut self, other: Tables) {
        add(&mut self.prefixes, other.prefixes);
        add(&mut self.prefixes_twice, other.prefixes_twice);
        add(&mut self.domains, other.domains);
        add(&mut self.asns, other.asns);
        add(&mut self.ports, other.ports);
        for (key, [a, b]) in other.ssh_versions {
            let slot = self.ssh_versions.entry(key).or_default();
            slot[0] += a;
            slot[1] += b;
        }
        for (key, counts) in other.readiness {
            let slot = self.readiness.entry(key).or_default();
            slot.iter_mut().zip(counts).for_each(|(sum, n)| *sum += n);
        }
    }
}

/// Assigns small ids to the algorithms of one archive, each a name with its posture and its transition
/// priority. Two records with one name can differ in them, if only one has the number of the algorithm.
#[derive(Default)]
struct Algorithms {
    ids: HashMap<[String; 3], u32>,
    rows: Vec<[String; 3]>,
}

impl Algorithms {
    /// `entry`: as in [`transition::classify_entry`].
    fn id(&mut self, entry: Option<&'static Identifier>, field: &str, name: &str) -> u32 {
        self.id_as(entry, field, name, name)
    }

    /// As [`Self::id`], with another name in the tables than the one that decides.
    fn id_as(&mut self, entry: Option<&'static Identifier>, field: &str, name: &str, shown: &str) -> u32 {
        let priority = transition::classify_entry(entry, field, name).map_or("", |v| v.priority.name());
        let row = [shown, classify_posture(entry, field, name), priority].map(str::to_string);
        *self.ids.entry(row.clone()).or_insert_with(|| {
            self.rows.push(row);
            self.rows.len() as u32 - 1
        })
    }

    fn is_pqc(&self, id: u32) -> bool {
        self.rows[id as usize][1] == PQC_POSTURE
    }

    /// `key` with the columns of the algorithm, which [`count_row`] writes.
    fn key(&self, key: impl IntoIterator<Item = Part>, id: u32) -> Key {
        key.into_iter().chain(self.rows[id as usize].iter().map(s)).collect()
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
    asn: PyTable,
    /// False without a table: the built-in ranges are for SSH only.
    tls_asn: bool,
    catalog: &'static Catalog,
}

impl Context {
    /// The networks of a record's addresses that `asn-adoption.csv` counts, each of them once.
    fn networks(&self, addresses: [Option<IpAddr>; 2]) -> impl Iterator<Item = PyLookup> {
        let counted = |ip: IpAddr| {
            let hit = self.asn.lookup(ip);
            let counted = match hit {
                PyLookup::Range(i) => !self.edu_only || self.asn.range(i).edu,
                // The table has IPv4 ranges only, so the country of an IPv6 address is not known.
                PyLookup::V6 => !self.edu_only && !self.us_only,
                PyLookup::Private | PyLookup::Unmapped => false,
            };
            counted.then_some(hit)
        };
        let [from, to] = addresses.map(|ip| ip.and_then(counted));
        let same = match (from, to) {
            (Some(a), Some(b)) => self.network(a) == self.network(b),
            _ => false,
        };
        from.into_iter().chain(to.filter(|_| !same))
    }

    /// The number, name and ecosystem of a network.
    fn network(&self, hit: PyLookup) -> (&str, &str, &'static str) {
        match hit {
            PyLookup::Range(i) => {
                let range = self.asn.range(i);
                (&range.asn, &range.org, if self.edu_only { "R&E" } else { range.eco })
            }
            _ => ("IPv6", "IPv6 Network", "Other"),
        }
    }
}

/// An error if a log line is not text. Without its broken bytes, a name could become another one.
fn check_text(line: usize, bytes: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| io::Error::other(format!("line {line} is not valid UTF-8")))
}

/// The error for a log line that is not a JSON object.
fn not_json(line: usize) -> io::Error {
    io::Error::other(format!(
        "line {line} is not a JSON record. PQSee reads the logs that Zeek writes with LogAscii::use_json=T"
    ))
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

fn scope(internal: bool) -> &'static str {
    if internal { "Internal" } else { "External" }
}

/// The name of a TLS group in the tables: for a post-quantum one that of the catalog of the run, or else
/// of the built-in one, whether the log has a name or a number.
fn group_shown<'a>(entry: Option<&'static Identifier>, builtin: Option<&'static Identifier>, name: &'a str) -> &'a str {
    let known = |id: Option<&'static Identifier>| id.filter(|id| id.is_post_quantum());
    known(entry).or(known(builtin)).map_or(name, |id| &id.name)
}

/// TLS rules of the C++ loader, then the Python code that read its output.
fn scan_tls(path: &Path, ctx: &Context) -> io::Result<Tables> {
    let edu = ctx.edu_only;
    let (mut algorithms, mut domains) = (Algorithms::default(), Interner::default());
    let (mut numbers, mut names) = (HashMap::<u16, u32>::new(), HashMap::<String, u32>::new());
    let mut prefixes: HashMap<(usize, u32, bool, u32), u64> = HashMap::new();
    let mut domain_counts: HashMap<(u32, u32), u64> = HashMap::new();
    let mut twice: HashMap<(u32, bool), u64> = HashMap::new();
    let mut asns: HashMap<(PyLookup, u32), u64> = HashMap::new();
    let mut ports: HashMap<(i32, u32), u64> = HashMap::new();
    let mut resumed_counts: HashMap<u32, [u64; 3]> = HashMap::new();

    let mut number = 0;
    gz::for_each_line(path, |line| {
        number += 1;
        check_text(number, line)?;
        if line.trim_ascii().is_empty() || line[0] == b'#' {
            return Ok::<_, io::Error>(());
        }
        let Ok([curve, server_name, resumed, port, orig_h, resp_h, group, key_share]) =
            parse_row(line, &["curve", "server_name", "resumed", "id.resp_p", "id.orig_h", "id.resp_h", "pqsee.group", "server_key_share_group"])
        else {
            return Err(not_json(number));
        };
        // As in the analysis, the number decides.
        let mut number = |code: u16, algorithms: &mut Algorithms| {
            *numbers.entry(code).or_insert_with(|| {
                let find = |catalog: &'static Catalog| catalog.code(Protocol::TlsGroup, code.into());
                let (entry, name) = (find(ctx.catalog), group_name(code.into()));
                algorithms.id_as(entry, "curve", &name, group_shown(entry, find(Catalog::builtin()), &name))
            })
        };
        let text = field_str(&curve).filter(|text| !text.is_empty() && *text != "-").unwrap_or(MISSING);
        let curve = match (group_number(&group, &key_share), names.get(text)) {
            (Some(code), _) => number(code, &mut algorithms),
            (None, Some(id)) => *id,
            (None, None) => {
                let id = match transition::group_code(text) {
                    Some(code) => number(code, &mut algorithms),
                    None => {
                        let entry = transition::identifier_in(ctx.catalog, "curve", text);
                        algorithms.id_as(entry, "curve", text, group_shown(entry, transition::identifier("curve", text), text))
                    }
                };
                names.insert(text.to_string(), id);
                id
            }
        };
        if let Some(domain) = cpp_extract_etld1(field_str(&server_name).unwrap_or(""))
            && (!edu || (domain.len() > 4 && domain.ends_with(".edu"))) {
                let domain = domains.id(&domain);
                *domain_counts.entry((domain, curve)).or_default() += 1;
                let answer = match resumed {
                    Some(Val::Bool(true)) => 0,
                    Some(Val::Bool(false)) => 1,
                    _ => 2,
                };
                resumed_counts.entry(domain).or_default()[answer] += 1;
            }
        if !edu
            && let Some(port) = port.as_ref().and_then(Val::as_int) {
                // json_object_get_int clamps to the int32 range.
                let port = port.clamp(i32::MIN.into(), i32::MAX.into()) as i32;
                *ports.entry((port, curve)).or_default() += 1;
            }
        let addresses = [&orig_h, &resp_h].map(|address| field_str(address).and_then(net::inet_pton4));
        if !edu {
            let places = addresses.map(|ip| ip.map(|ip| (ip >> 16, net::is_internal_v4(ip.into()))));
            for (role, place) in places.into_iter().enumerate() {
                let Some((prefix, internal)) = place else { continue };
                *prefixes.entry((role, prefix, internal, curve)).or_default() += 1;
            }
            if let [Some(from), Some(to)] = places && from == to {
                *twice.entry(from).or_default() += 1;
            }
        }
        if ctx.tls_asn {
            for hit in ctx.networks(addresses.map(|ip| ip.map(|ip| Ipv4Addr::from(ip).into()))) {
                *asns.entry((hit, curve)).or_default() += 1;
            }
        }
        Ok(())
    })?;

    let mut tables = Tables::default();
    for ((role, high, internal, c), n) in prefixes {
        let prefix = net::prefix16(high << 16);
        let key = algorithms.key([s("TLS"), s(ROLES[role]), s(prefix), s(scope(internal))], c);
        *tables.prefixes.entry(key).or_default() += n;
    }
    for ((high, internal), n) in twice {
        *tables.prefixes_twice.entry(vec![s(net::prefix16(high << 16)), s(scope(internal))]).or_default() += n;
    }
    for ((d, c), n) in domain_counts {
        let domain = &domains.names[d as usize];
        let key = algorithms.key([s("TLS"), s(domain), s(py_extract_etld1(domain).1)], c);
        *tables.domains.entry(key).or_default() += n;
    }
    for ((hit, c), n) in asns {
        let (asn, org, eco) = ctx.network(hit);
        let key = algorithms.key([s("TLS"), s(asn), s(org), s(eco)], c);
        *tables.asns.entry(key).or_default() += n;
    }
    for ((port, c), n) in ports {
        let key = algorithms.key([s("TLS"), Part::I(port.into()), s(port_service(port.into()))], c);
        *tables.ports.entry(key).or_default() += n;
    }
    for (d, counts) in resumed_counts {
        let domain = domains.names[d as usize].clone();
        let eco = py_extract_etld1(&domain).1;
        tables.readiness.insert((domain, eco, "(unknown)"), counts);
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
    let mut algorithms = Algorithms::default();
    let mut exchanges: HashMap<String, u32> = HashMap::new();
    let mut prefixes: HashMap<(usize, NetPrefix, bool, u32), u64> = HashMap::new();
    let mut twice: HashMap<(NetPrefix, bool), u64> = HashMap::new();
    let mut asns: HashMap<(PyLookup, u32), u64> = HashMap::new();
    let mut ports: HashMap<(i128, u32), u64> = HashMap::new();
    let mut versions: HashMap<(usize, &'static str, bool), u64> = HashMap::new();
    let mut domains: HashMap<(String, &'static str, u32), u64> = HashMap::new();
    let mut banners: HashMap<String, &'static str> = HashMap::new();
    let mut signatures: HashMap<(String, String), u32> = HashMap::new();

    let mut number = 0;
    gz::for_each_line(path, |raw| {
        number += 1;
        let raw = check_text(number, raw)?;
        // Python reads text with universal newlines, so a bare \r also ends a line.
        for piece in raw.split('\r') {
            let text = py_strip(piece);
            if text.is_empty() || text.starts_with('#') {
                continue;
            }
            if proto == Proto::Ssh {
                let Ok([kex, orig_h, resp_h, port, client, server]) =
                    parse_row(text.as_bytes(), &["kex_alg", "id.orig_h", "id.resp_h", "id.resp_p", "client", "server"])
                else {
                    return Err(not_json(number));
                };
                let name = py_str_or_missing(&kex);
                let kw = match exchanges.get(&*name) {
                    Some(kw) => *kw,
                    None => {
                        let kw = algorithms.id(transition::identifier_in(ctx.catalog, field, &name), field, &name);
                        exchanges.insert(name.to_string(), kw);
                        kw
                    }
                };
                let is_pqc = algorithms.is_pqc(kw);
                let addresses = [&orig_h, &resp_h].map(|address| match address {
                    Some(Val::Str(text)) if !text.is_empty() && text != "-" => net::py_ip_address(text),
                    _ => None,
                });
                for hit in ctx.networks(addresses) {
                    *asns.entry((hit, kw)).or_default() += 1;
                }
                if !edu {
                    let places = addresses.map(|ip| ip.map(py_prefix));
                    for (role, place) in places.into_iter().enumerate() {
                        let Some((prefix, internal)) = place else { continue };
                        *prefixes.entry((role, prefix, internal, kw)).or_default() += 1;
                    }
                    if let [Some(from), Some(to)] = places && from == to {
                        *twice.entry(from).or_default() += 1;
                    }
                    if let Some(port) = port.as_ref().and_then(Val::as_int) {
                        *ports.entry((port, kw)).or_default() += 1;
                    }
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
                    return Err(not_json(number));
                };
                // As in the analysis, the OID names an algorithm that OpenSSL does not.
                let (name, oid) = (py_str_or_missing(&sig_alg), field_str(&oid).unwrap_or(""));
                let kw = match signatures.get(&(name.to_string(), oid.to_string())) {
                    Some(kw) => *kw,
                    None => {
                        let text = if name == MISSING { "" } else { &*name };
                        let known = certificate_oid(text, oid);
                        let value = certificate_value(field, ctx.catalog, text, known);
                        let entry = certificate_entry(field, ctx.catalog, text, known);
                        let value = if value.is_empty() { MISSING } else { &*value };
                        // The name of the catalog, as in transition-status.csv, joins records with the
                        // name of an algorithm and those with only its OID.
                        let shown = entry.filter(|id| id.is_post_quantum()).map_or(value, |id| &id.name);
                        let kw = algorithms.id_as(entry, field, value, shown);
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

    let mut tables = Tables::default();
    for ((role, prefix, internal, kw), n) in prefixes {
        let key = algorithms.key([s(label), s(ROLES[role]), s(prefix.render()), s(scope(internal))], kw);
        *tables.prefixes.entry(key).or_default() += n;
    }
    for ((prefix, internal), n) in twice {
        *tables.prefixes_twice.entry(vec![s(prefix.render()), s(scope(internal))]).or_default() += n;
    }
    for ((hit, kw), n) in asns {
        let (asn, org, eco) = ctx.network(hit);
        let key = algorithms.key([s(label), s(asn), s(org), s(eco)], kw);
        *tables.asns.entry(key).or_default() += n;
    }
    for ((port, kw), n) in ports {
        let key = algorithms.key([s(label), Part::I(port), s(port_service(port))], kw);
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
        let key = algorithms.key([s(label), s(domain), s(eco)], kw);
        *tables.domains.entry(key).or_default() += n;
    }
    Ok(tables)
}

/// Reads the lines of an ASN table, with any newline. A name can be in another encoding, but a line
/// with a broken address, number or country is left out: without the bytes it would say something else.
fn read_table_lines(path: &Path) -> io::Result<Vec<String>> {
    let mut bytes = Vec::new();
    if gz::is_named(path) {
        MultiGzDecoder::new(fs::File::open(path)?).read_to_end(&mut bytes)?;
    } else {
        bytes = fs::read(path)?;
    }
    let mut lines = Vec::new();
    let mut damaged = 0;
    for line in bytes.split(|b| matches!(b, b'\r' | b'\n')).filter(|line| !line.is_empty()) {
        // The name is what follows the fourth tab.
        let name = line.iter().enumerate().filter(|(_, b)| **b == b'\t').nth(3).map_or(line.len(), |(at, _)| at);
        if std::str::from_utf8(&line[..name]).is_ok() {
            lines.push(String::from_utf8_lossy(line).into_owned());
        } else {
            damaged += 1;
        }
    }
    if damaged > 0 {
        eprintln!("Warning: left out {damaged} damaged lines of the ASN table {}. Addresses in them count for no network.", path.display());
    }
    Ok(lines)
}

/// Recursively lists `ssl.*`, `ssh.*` and `x509.*` `.log.gz` files, following
/// directory symlinks once each.
fn walk(root: &Path) -> Result<Vec<(PathBuf, Proto)>, EnrichError> {
    static ARCHIVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(ssl|ssh|x509)\..*\.log\.gz$").unwrap());
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    if let Some(id) = file_id(root) {
        seen.insert(id);
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                let message = format!("Could not read the folder {}: {error}", dir.display());
                // Other folders, such as `lost+found`, need not belong to the archive.
                if dir == root || dir.file_name().is_some_and(|name| iso_day(&name.to_string_lossy()).is_some()) {
                    return Err(EnrichError(message));
                }
                eprintln!("Warning: {message}");
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match fs::metadata(&path) {
                Ok(meta) if meta.is_dir() => {
                    if file_id(&path).is_some_and(|id| seen.insert(id)) {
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
    // The time in a name has two forms, so a folder can hold an hour two times.
    Ok(gz::without_copies(files, |(path, _)| path, |(path, _)| Some(vec![path.to_string_lossy().replace(':', "_")])))
}

/// Replaces entities with fewer than `min_count` records by an "Other" bucket, then orders rows
/// by descending count. `twice` has the records that `counter` holds two times for an entity.
fn apply_k_anon(counter: &Counter, twice: &Counter, entity: Range<usize>, min_count: i64) -> Vec<(Key, u64)> {
    let mut totals: HashMap<&[Part], u64> = HashMap::new();
    for (key, n) in counter {
        *totals.entry(&key[entity.clone()]).or_default() += n;
    }
    for (key, n) in twice {
        if let Some(total) = totals.get_mut(key.as_slice()) {
            *total -= n;
        }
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

/// The columns of a key, whose last three are of the algorithm, with the counts before its priority.
fn count_row(key: &Key, n: u64, posture_index: usize) -> Vec<Cell> {
    let mut cells: Vec<Cell> = key[..=posture_index].iter().map(Cell::from).collect();
    cells.push(n.into());
    cells.push(if key[posture_index].text() == PQC_POSTURE { n } else { 0 }.into());
    cells.push(key[posture_index + 1].text().into());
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
    /// What is post-quantum, next to the fixed labels.
    pub catalog: &'static Catalog,
}

impl Default for Options {
    fn default() -> Self {
        Options { min_count: 50, asn_tsv: None, top_asns: 50, top_domains: 50, jobs: 1, edu_only: false, us_only: false, catalog: Catalog::builtin() }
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

/// Scans rotated Zeek JSON `.log.gz` archives and writes privacy-preserving enriched CSVs.
pub fn enrich_archives(input: &Path, output: &Path, options: &Options) -> Result<Stats, EnrichError> {
    enrich_files(&walk(input)?, output, options)
}

/// Like [`enrich_archives`] for a given list of archives, such as the ones
/// that the date range of `pqsee analyze` selected.
pub fn enrich_files(files: &[(PathBuf, Proto)], output: &Path, options: &Options) -> Result<Stats, EnrichError> {
    let filtered = match &options.asn_tsv {
        Some(path) => Some(read_table_lines(path).map_err(|error| EnrichError(format!("{}: {error}", path.display())))?),
        None => None,
    };
    // The built-in ranges have no country, so without a table the option would do nothing.
    if options.us_only && filtered.is_none() {
        return Err(EnrichError("--us-only needs a table of networks with their countries. Give one with --asn-tsv.".into()));
    }
    // A table that --us-only or --edu-only empties has no fallback: the built-in ranges would name
    // networks outside it.
    let asn = match &filtered {
        Some(lines) => {
            let table = PyTable::from_lines(lines.iter().map(String::as_str), options.edu_only, options.us_only);
            if table.damaged > 0 {
                eprintln!("Warning: left out {} rows of the ASN table. A row needs five columns, separated by tabs, with a valid range and network number.", table.damaged);
            }
            table
        }
        None => PyTable::builtin(options.edu_only),
    };
    let ctx = Context { edu_only: options.edu_only, us_only: options.us_only, asn, tls_asn: filtered.is_some(), catalog: options.catalog };

    let mut tables = Tables::default();
    pool::run(
        files,
        options.jobs.max(1),
        |(path, proto)| {
            let scanned = match proto {
                Proto::Ssl => scan_tls(path, &ctx),
                _ => scan_py(path, *proto, &ctx),
            };
            scanned.map_err(|e| EnrichError(format!("Could not read {}: {e}", path.display())))
        },
        |part| tables.merge(part),
    )?;

    fs::create_dir_all(output)?;
    let (edu, min_count) = (options.edu_only, options.min_count);
    // A record adds one to a domain or an ASN.
    let once = Counter::new();
    // The row of the entities below the minimum takes no place among the top ones.
    let other = format!("Other (<{min_count})");
    let rest = |key: &Key| key[1].text() == other;

    let prefix_rows: Vec<Vec<Cell>> =
        apply_k_anon(&tables.prefixes, &tables.prefixes_twice, 2..4, min_count).iter().map(|(k, n)| count_row(k, *n, 5)).collect();
    write_table(
        &output.join("network-prefixes.csv"),
        &["protocol", "role", "prefix_16", "scope", "keyword", "posture", "records", "pqc_records", "transition"],
        prefix_rows.iter().cloned(),
    )?;

    let domain_filtered = apply_k_anon(&tables.domains, &once, 1..3, min_count);
    let allowed = most_common(
        domain_filtered.iter().filter(|(k, _)| !rest(k) && (!edu || k[1].text().ends_with(".edu"))).map(|(k, n)| (k[1].text(), *n)),
        options.top_domains,
    );
    let domain_rows: Vec<Vec<Cell>> = domain_filtered
        .iter()
        .filter(|(k, _)| allowed.contains(k[1].text()) || (!edu && rest(k)))
        .map(|(k, n)| count_row(k, *n, 4))
        .collect();
    write_table(
        &output.join("domains.csv"),
        &["protocol", "domain", "ecosystem", "keyword", "posture", "records", "pqc_records", "transition"],
        domain_rows.iter().cloned(),
    )?;

    let asn_filtered = apply_k_anon(&tables.asns, &once, 1..4, min_count);
    let allowed = most_common(
        asn_filtered.iter().filter(|(k, _)| !rest(k)).map(|(k, n)| (k[1].text(), *n)),
        options.top_asns,
    );
    let asn_rows: Vec<Vec<Cell>> =
        asn_filtered.iter().filter(|(k, _)| allowed.contains(k[1].text()) || (!edu && rest(k))).map(|(k, n)| count_row(k, *n, 5)).collect();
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
    readiness.sort_by(|a, b| b.1.iter().sum::<u64>().cmp(&a.1.iter().sum()).then_with(|| a.0.cmp(&b.0)));
    let readiness_rows: Vec<Vec<Cell>> = readiness
        .into_iter()
        .filter(|((domain, _, _), counts)| i128::from(counts.iter().sum::<u64>()) >= i128::from(min_count) || domain == MISSING)
        .map(|((domain, eco, bucket), [yes, no, unknown])| {
            // The share is of the records that say it, and empty without any.
            let known = yes + no;
            let pct = if known > 0 { py_round(yes as f64 / known as f64 * 100.0, 2).into() } else { Cell::from("") };
            row![domain, eco, bucket, known + unknown, yes, no, pct]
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

    /// The table has international suffixes in Punycode, and so do most logs.
    #[test]
    fn international_names() {
        // Samples of RFC 3492, 7.1, and names of the list.
        for (text, code) in [
            ("他们为什么不说中文", "xn--ihqwcrb4cv8a8dqg056pqjye"),
            ("почемужеонинеговорятпорусски", "xn--b1abfaaepdrnnbgefbadotcwatmq2g4l"),
            ("3年b組金八先生", "xn--3b-ww4c5e180e575a65lsy2b"),
            ("bücher", "xn--bcher-kva"),
            ("公司", "xn--55qx5d"),
            ("møre-og-romsdal", "xn--mre-og-romsdal-qqb"),
        ] {
            assert_eq!(punycode(text).as_deref(), Some(code), "{text}");
        }
        for (host, domain) in [
            ("www.a.公司.cn", "a.xn--55qx5d.cn"),
            ("www.a.xn--55qx5d.cn", "a.xn--55qx5d.cn"),
            ("WWW.A.XN--55QX5D.CN", "a.xn--55qx5d.cn"),
            ("x。b．公司｡cn", "b.xn--55qx5d.cn"),
            ("shop.BÜCHER.example", "xn--bcher-kva.example"),
        ] {
            assert_eq!(cpp_extract_etld1(host).as_deref(), Some(domain), "{host}");
            assert_eq!(py_extract_etld1(host).0, domain, "{host}");
        }
        // The same name with a separate accent. Its suffix may be in the table in another form.
        assert_eq!((cpp_extract_etld1("a.b\u{e5}tsfjord.no").as_deref(), cpp_extract_etld1("a.ba\u{30a}tsfjord.no")), (Some("a.xn--btsfjord-9za.no"), None));
        assert_eq!(py_extract_etld1("a.ba\u{30a}tsfjord.no").0, "(other)");
        // Before the registered domain, the spelling does not matter.
        for (host, domain) in [
            ("cafe\u{301}.example.org", Some("example.org")),
            ("ba\u{30a}tsfjord.a.example.co.uk", Some("example.co.uk")),
            ("ba\u{30a}t.example.no", Some("example.no")),
            // `*.ck` is a rule and `!www.ck` an exception.
            ("a.cafe\u{301}.b.ck", None),
            ("cafe\u{301}.a.b.ck", Some("a.b.ck")),
            ("a.\u{FF57}ww.ck", None),
            // In the domain, before a suffix, and where a longer suffix could be.
            // `*.sch.uk` and `våler.hedmark.no` are suffixes, without one for `sch.uk` or `hedmark.no`.
            ("a.cafe\u{301}.sch.uk", None),
            ("a.va\u{30a}ler.hedmark.no", None),
            ("cafe\u{301}.org", None),
            ("a.cafe\u{301}.co.uk", None),
            ("a.\u{FF43}o.uk", None),
            ("example.cafe\u{301}", None),
        ] {
            assert_eq!(cpp_extract_etld1(host).as_deref(), domain, "{host}");
            assert_eq!(py_extract_etld1(host).0, domain.unwrap_or("(other)"), "{host}");
        }
        assert_eq!(cpp_extract_etld1(&format!("{}.example.com", "\u{4e00}".repeat(100))).as_deref(), Some("example.com"));
        // No overflow, and no long search in a field that is no name.
        assert!(punycode(&"\u{10FFFF}a".repeat(31)).is_some());
        assert_eq!(cpp_extract_etld1(&format!("{}.com", "\u{4e00}".repeat(100_000))), None);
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
        let rows = apply_k_anon(&counter, &Counter::new(), 1..3, 50);
        assert_eq!(rows[0], (vec![s("TLS"), s("a.com"), s("Other"), s("x25519")], 60));
        assert_eq!(rows[1], (vec![s("TLS"), s("Other (<50)"), s("Other"), s("x25519")], 7));
    }

    /// A table with other separators or too few columns must not pass as an empty one.
    #[test]
    fn rows_without_all_columns_count_as_damaged() {
        let good = "8.8.0.0\t8.8.255.255\t64512\tUS\tExample";
        let bad = ["8.8.0.0,8.8.255.255,64512,US,Example", "8.8.0.0 8.8.255.255 64512 US Example", "8.8.0.0\t8.8.255.255\t64512"];
        let fine = [good, "9.0.0.0\t9.0.0.255\t0\tNone\tNot routed", "# a comment", ""];
        for us_only in [false, true] {
            assert_eq!(PyTable::from_lines(fine.into_iter().chain(bad), false, us_only).damaged, bad.len());
        }
    }

    #[test]
    fn us_only_needs_a_table_with_countries() {
        let dir = tempfile::tempdir().unwrap();
        let run = |table: &Path, out: &str| {
            let options = Options { us_only: true, asn_tsv: Some(table.to_path_buf()), ..Options::default() };
            enrich_files(&[], &dir.path().join(out), &options).map(|_| ())
        };
        let table = dir.path().join("asn.tsv");
        // No table, and a table that does not exist.
        let without = enrich_files(&[], &dir.path().join("a"), &Options { us_only: true, ..Options::default() }).map(|_| ());
        assert!(without.unwrap_err().to_string().contains("--asn-tsv"));
        assert!(run(&table, "a").unwrap_err().to_string().contains("asn.tsv"));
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
        for (name, class) in [("haetae2", PQC_POSTURE), ("sha256WithRSAEncryption", "Modern Classical"), ("1.2.643.99.1", "Other"), (MISSING, "Other")] {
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

    /// Runs the enricher on one log and returns the output folder.
    fn enriched(dir: &Path, logs: &[(Proto, String)], options: Options) -> Result<PathBuf, EnrichError> {
        let table = dir.join("asn.tsv");
        fs::write(&table, "8.8.0.0\t8.8.255.255\t64512\tUS\t  Example University  \n9.9.0.0\t9.9.255.255\t64513\tUS\tExample Store\n").unwrap();
        let mut files = Vec::new();
        for (proto, text) in logs {
            let path = dir.join(format!("{}.a.log.gz", proto.name()));
            let mut gz = flate2::write::GzEncoder::new(fs::File::create(&path).unwrap(), flate2::Compression::fast());
            io::Write::write_all(&mut gz, text.as_bytes()).unwrap();
            gz.finish().unwrap();
            files.push((path, *proto));
        }
        let out = tempfile::tempdir_in(dir).unwrap().keep();
        enrich_files(&files, &out, &Options { asn_tsv: Some(table), ..options }).map(|_| out)
    }

    #[test]
    fn a_record_counts_once_toward_the_minimum() {
        let dir = tempfile::tempdir().unwrap();
        for (proto, field, name) in [(Proto::Ssl, "curve", "x25519"), (Proto::Ssh, "kex_alg", "curve25519-sha256")] {
            for (records, named) in [(49, false), (50, true)] {
                let line = format!("{{\"{field}\":\"{name}\",\"id.orig_h\":\"8.8.1.1\",\"id.resp_h\":\"8.8.2.2\"}}\n");
                let out = enriched(dir.path(), &[(proto, line.repeat(records))], Options::default()).unwrap();
                let read = |file: &str| fs::read_to_string(out.join(file)).unwrap();
                let (asns, prefixes) = (read("asn-adoption.csv"), read("network-prefixes.csv"));
                assert_eq!((asns.contains("AS64512"), prefixes.contains("8.8.0.0/16")), (named, named), "{asns}{prefixes}");
                assert!(asns.contains(&format!(",{records},0,")), "{asns}");
                // Both roles stay in the table.
                assert_eq!(prefixes.matches(&format!(",{records},0,")).count(), 2, "{prefixes}");
            }
        }
    }

    #[test]
    fn a_line_that_is_not_json_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        for proto in [Proto::Ssl, Proto::Ssh, Proto::X509] {
            let error = |text: &str| enriched(dir.path(), &[(proto, text.into())], Options::default()).err().map(|e| e.to_string());
            assert_eq!(error("#comment\n\n{}\n \n"), None);
            for text in ["{}\n{}\n{\"broken\":\n", "#separator \\x09\n#fields\tts\n1767139200.0\tx\n"] {
                let message = error(text).unwrap();
                assert!(message.contains(&format!("{}.a.log.gz: line 3 ", proto.name())) && message.contains("use_json"), "{message}");
            }
        }
    }

    #[test]
    fn edu_only_names_a_network_alike_in_tls_and_ssh() {
        let dir = tempfile::tempdir().unwrap();
        let addresses = "\"id.orig_h\":\"8.8.1.1\",\"id.resp_h\":\"9.9.2.2\",\"id.resp_p\":443}";
        let logs = [
            (Proto::Ssl, format!("{{\"curve\":\"x25519\",{addresses}\n")),
            (Proto::Ssh, format!("{{\"kex_alg\":\"curve25519-sha256\",{addresses}\n")),
        ];
        // Together they reach the minimum of two, because they are one network.
        let out = enriched(dir.path(), &logs, Options { min_count: 2, edu_only: true, ..Options::default() }).unwrap();
        let read = |file: &str| fs::read_to_string(out.join(file)).unwrap();
        let asns = read("asn-adoption.csv");
        assert_eq!(asns.matches(",AS64512,Example University,R&E,").count(), 2, "{asns}");
        assert_eq!(asns.lines().count(), 3, "{asns}");
        for file in ["network-prefixes.csv", "ports-services.csv"] {
            assert_eq!(read(file).lines().count(), 1, "{file}");
        }
    }

    #[test]
    fn a_broken_byte_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        for (name, line) in [("ssl", &b"{\"curve\":\"x25519\",\"other\":\"\xff\"}"[..]), ("ssh", b"{\"kex_alg\":\"mlkem768x\xff25519-sha256\"}"), ("x509", b"\xff")] {
            let path = dir.path().join(format!("{name}.a.log.gz"));
            let mut gz = flate2::write::GzEncoder::new(fs::File::create(&path).unwrap(), flate2::Compression::fast());
            io::Write::write_all(&mut gz, line).unwrap();
            gz.finish().unwrap();
            let proto = match name { "ssl" => Proto::Ssl, "ssh" => Proto::Ssh, _ => Proto::X509 };
            let table = dir.path().join("asn.tsv");
            fs::write(&table, "").unwrap();
            let options = Options { asn_tsv: Some(table), ..Options::default() };
            let error = enrich_files(&[(path, proto)], &dir.path().join("out"), &options).err().unwrap().to_string();
            assert!(error.ends_with("line 1 is not valid UTF-8"), "{error}");
        }
    }

    #[test]
    fn the_row_of_small_domains_takes_no_top_place() {
        let dir = tempfile::tempdir().unwrap();
        let line = |domain: &str| format!("{{\"curve\":\"x25519\",\"server_name\":\"{domain}\"}}\n");
        let log = line("big.com").repeat(3) + &line("mid.com").repeat(2) + &["a", "b", "c", "d"].map(|d| line(&format!("{d}.com"))).concat();
        let out = enriched(dir.path(), &[(Proto::Ssl, log)], Options { min_count: 2, top_domains: 1, ..Options::default() }).unwrap();
        let text = fs::read_to_string(out.join("domains.csv")).unwrap();
        let domains: Vec<_> = text.lines().skip(1).map(|row| row.split(',').nth(1).unwrap()).collect();
        assert_eq!(domains, ["Other (<2)", "big.com"]);
    }

    /// A custom catalog adds to the fixed labels, by name and by number, and replaces the built-in one.
    #[test]
    fn a_custom_catalog_decides_what_is_post_quantum() {
        let dir = tempfile::tempdir().unwrap();
        let catalog: &'static Catalog = Box::leak(Box::new(Catalog::parse("protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n\
            tls-group,0xfeff,ExampleKEM,,Example,kem,Example,experimental,,local\ntls-group,0x11EE,MySM2,,Example,hybrid-kem,Example,experimental,,local\n\
            ssh-kex,example-kem@example.org,ExampleSSH,,Example,kem,Example,experimental,,local\n\
            x509-oid,1.2.3.4,ExampleSign,,Example,signature,Example,experimental,,local\n").unwrap()));
        let named = |name: &str| format!("{{\"curve\":\"{name}\",\"id.resp_p\":443,\"server_name\":\"a.example.org\"}}\n");
        let tls = |group: u16| format!("{{\"pqsee.group\":{group},\"id.resp_p\":443,\"server_name\":\"a.example.org\"}}\n");
        let logs = [
            // Custom, custom under another name, a fixed label that it lacks, and one that only the built-in catalog has.
            (Proto::Ssl, [0xfeff, 0x11EE, 0x11EC, 0xFE47].map(tls).concat() + &named("curveSM2MLKEM768") + &named("x25519_efrodo640aes")),
            (Proto::Ssh, "{\"kex_alg\":\"example-kem@example.org\",\"id.resp_p\":22}\n{\"kex_alg\":\"bike-l1-sha512\",\"id.resp_p\":22}\n".into()),
            (Proto::X509, "{\"certificate.sig_alg\":\"\",\"pqsee.sig_alg_oid\":\"1.2.3.4\",\"san.dns\":[\"b.example.net\"]}\n\
                {\"certificate.sig_alg\":\"1.2.3.4\",\"san.dns\":[\"b.example.net\"]}\n".into()),
        ];
        let out = enriched(dir.path(), &logs, Options { min_count: 1, catalog, ..Options::default() }).unwrap();
        let ports = fs::read_to_string(out.join("ports-services.csv")).unwrap();
        let domains = fs::read_to_string(out.join("domains.csv")).unwrap();
        let ends = |table: &str, protocol: &str, end: &str| table.lines().filter(|line| line.starts_with(protocol) && line.ends_with(end)).count();
        assert_eq!(ends(&ports, "TLS", &format!("{PQC_POSTURE},1,1,post-quantum-not-nist")), 2, "{ports}");
        assert_eq!(ends(&ports, "TLS", &format!("X25519MLKEM768,{PQC_POSTURE},1,1,post-quantum")), 1, "{ports}");
        assert_eq!(ends(&ports, "TLS", ",Other,1,0,not-determined"), 2, "{ports}");
        // A fixed label counts by its name too.
        assert_eq!(ends(&ports, "TLS", &format!("curveSM2MLKEM768,{PQC_POSTURE},1,1,post-quantum")), 1, "{ports}");
        assert_eq!(ends(&ports, "TLS", &format!("MySM2,{PQC_POSTURE},1,1,post-quantum-not-nist")), 1, "{ports}");
        assert_eq!(ends(&ports, "SSH", &format!("example.org,{PQC_POSTURE},1,1,post-quantum-not-nist")), 1, "{ports}");
        assert_eq!(ends(&ports, "SSH", ",Other,1,0,not-determined"), 1, "{ports}");
        assert_eq!(ends(&domains, "X.509", &format!("ExampleSign,{PQC_POSTURE},2,2,post-quantum-not-nist")), 1, "{domains}");
    }

    /// One algorithm has one row, whether the log has its name, its OID or both.
    #[test]
    fn a_certificate_algorithm_has_one_row() {
        let dir = tempfile::tempdir().unwrap();
        let record = |name: &str, oid: &str| format!("{{\"certificate.sig_alg\":\"{name}\",\"pqsee.sig_alg_oid\":\"{oid}\",\"san.dns\":[\"a.example.org\"]}}\n");
        let logs = [("ML-DSA-65", ""), ("2.16.840.1.101.3.4.3.18", ""), ("", "2.16.840.1.101.3.4.3.18"), ("ML-DSA-65", "2.16.840.1.101.3.4.3.18"),
            ("ecdsa-with-SHA256", ""), ("1.2.840.10045.4.3.2", "")].map(|(name, oid)| record(name, oid)).concat();
        let out = enriched(dir.path(), &[(Proto::X509, logs)], Options { min_count: 1, ..Options::default() }).unwrap();
        let domains = fs::read_to_string(out.join("domains.csv")).unwrap();
        let rows: Vec<&str> = domains.lines().skip(1).map(|line| line.split_once("Other,").unwrap().1).collect();
        assert_eq!(rows, ["ML-DSA-65,PQC / Hybrid,4,4,post-quantum", "ecdsa-with-SHA256,Modern Classical,2,0,not-determined"]);
    }

    /// A record that does not say whether it resumed a session is in no share.
    #[test]
    fn resumption_is_a_share_of_the_records_that_have_it() {
        let dir = tempfile::tempdir().unwrap();
        let record = |domain: &str, resumed: &str| format!("{{\"curve\":\"x25519\",\"server_name\":\"{domain}\"{resumed}}}\n");
        let logs = ["", ",\"resumed\":null", ",\"resumed\":true", ",\"resumed\":false"].map(|resumed| record("a.org", resumed)).concat() + &record("b.org", "");
        let out = enriched(dir.path(), &[(Proto::Ssl, logs)], Options { min_count: 1, ..Options::default() }).unwrap();
        let table = fs::read_to_string(out.join("tls-readiness.csv")).unwrap();
        assert_eq!(table.lines().skip(1).collect::<Vec<_>>(), ["a.org,Other,(unknown),4,1,1,50.0", "b.org,Other,(unknown),1,0,0,"]);
    }

    /// Zeek writes `unknown-N` for a group and a dotted OID where it has no name. PQSee can have one.
    #[test]
    fn a_number_in_place_of_a_name_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let logs = [
            (Proto::Ssl, "{\"curve\":\"unknown-29\",\"id.resp_p\":443}\n{\"server_key_share_group\":29,\"id.resp_p\":443}\n{\"curve\":\"x25519\",\"id.resp_p\":443}\n".into()),
            (Proto::X509, "{\"certificate.sig_alg\":\"1.3.101.112\",\"san.dns\":[\"a.example.org\"]}\n{\"certificate.sig_alg\":\"ED25519\",\"san.dns\":[\"a.example.org\"]}\n".into()),
        ];
        let out = enriched(dir.path(), &logs, Options { min_count: 1, ..Options::default() }).unwrap();
        let ports = fs::read_to_string(out.join("ports-services.csv")).unwrap();
        let domains = fs::read_to_string(out.join("domains.csv")).unwrap();
        assert!(ports.contains(",x25519,Modern Classical,3,0,transition-quickly"), "{ports}");
        assert!(domains.contains(",ED25519,Modern Classical,2,0,transition-quickly"), "{domains}");
    }

    #[test]
    fn a_group_has_one_name() {
        let custom: &'static Catalog = Box::leak(Box::new(Catalog::parse("protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n\
            tls-group,0xfeff,ExampleKEM,other-example,Example,kem,Example,experimental,,local\n").unwrap()));
        let built_in = Catalog::builtin().code(Protocol::TlsGroup, 0xFE47).unwrap().name.as_str();
        for (catalog, code, names, end) in [
            (Catalog::builtin(), 0xFE47, [built_in, built_in], format!("{built_in},{PQC_POSTURE},4,4,post-quantum-not-nist")),
            (custom, 0xfeff, ["ExampleKEM", "other-example"], format!("ExampleKEM,{PQC_POSTURE},4,4,post-quantum-not-nist")),
            (custom, 0xFE47, [built_in, built_in], format!("{built_in},Other,4,0,not-determined")),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let [a, b] = names;
            let log = format!("{{\"curve\":\"{a}\",\"id.resp_p\":443}}\n{{\"curve\":\"{b}\",\"id.resp_p\":443}}\n\
                {{\"curve\":\"unknown-{code}\",\"id.resp_p\":443}}\n{{\"pqsee.group\":{code},\"id.resp_p\":443}}\n");
            let out = enriched(dir.path(), &[(Proto::Ssl, log)], Options { min_count: 1, catalog, ..Options::default() }).unwrap();
            let ports = fs::read_to_string(out.join("ports-services.csv")).unwrap();
            assert!(ports.lines().count() == 2 && ports.trim_end().ends_with(&end), "{end}: {ports}");
        }
    }

    #[test]
    fn the_number_of_a_group_decides() {
        let dir = tempfile::tempdir().unwrap();
        let log = "{\"curve\":\"x25519mlkem768\",\"server_key_share_group\":4588,\"id.resp_p\":443}\n";
        let out = enriched(dir.path(), &[(Proto::Ssl, log.into())], Options::default()).unwrap();
        let ports = fs::read_to_string(out.join("ports-services.csv")).unwrap();
        assert!(ports.contains(&format!(",X25519MLKEM768,{PQC_POSTURE},1,1,")), "{ports}");
    }

    #[test]
    fn only_the_three_logs_are_archives() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["ssl.10_00_00-11_00_00.log.gz", "ssh.a.log.gz", "x509.a.log.gz", "openssl.a.log.gz", "known_ssh.a.log.gz", "ssl.log"] {
            fs::write(dir.path().join(name), b"").unwrap();
        }
        let found: Vec<String> = walk(dir.path()).unwrap().iter().map(|(path, _)| path.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(found, ["ssh.a.log.gz", "ssl.10_00_00-11_00_00.log.gz", "x509.a.log.gz"]);
    }

    #[test]
    fn universal_newlines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.tsv");
        fs::write(&path, b"a\r\nb\rc\n\nd\xff\n1\t2\t3\tU\xffS\tName\n1\t2\t3\tUS\tUniversit\xe9\n").unwrap();
        assert_eq!(read_table_lines(&path).unwrap(), ["a", "b", "c", "1\t2\t3\tUS\tUniversit\u{fffd}"]);
    }
}
