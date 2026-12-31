//! Analyze rotated Zeek JSON logs and publish aggregate CSVs.
//!
//! This module reproduces the reports of the first PQSee analyzer. Every archive is
//! decompressed once; the full-line screen and the JSON fields are read in the
//! same pass.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use regex::bytes::Regex as BytesRegex;
use regex::Regex;

use crate::catalog::{Labels, CATALOG, FAILED, MISSING, SSH_SCREEN, TLS_SCREEN, UNLISTED};
use crate::json::{parse_row, Val};
use crate::capture::tls::group_name;
use crate::capture::{file_id, FileId};
use crate::identifiers::{Catalog, Identifier, Protocol};
use crate::transition::{self, Verdict};
use crate::{enrich, extended, gz, net, pool, report};

/// An archive hour on the archive clock: (year, month, day, hour).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp(pub i32, pub u32, pub u32, pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Ssh,
    Ssl,
    X509,
    /// The `dnssec` log of `pqsee capture --extended`. Only the extended
    /// analysis reads it.
    Dnssec,
    /// The `ike` log, likewise.
    Ike,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Ssh => "ssh",
            Proto::Ssl => "ssl",
            Proto::X509 => "x509",
            Proto::Dnssec => "dnssec",
            Proto::Ike => "ike",
        }
    }
}

/// Why a run stopped. Only the archive date and protocol are ever printed,
/// never paths or record values.
#[derive(Debug)]
pub enum Failure {
    Archive { day: String, proto: Proto },
    /// The folder of a day cannot be read.
    Day { day: String, error: io::ErrorKind },
    General,
}

impl From<io::Error> for Failure {
    fn from(_: io::Error) -> Self {
        Failure::General
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Failure::Archive { day, proto } => write!(f, "Could not analyze {day} {} archive", proto.name()),
            Failure::Day { day, error } => write!(f, "Could not read the folder {day}: {error}"),
            Failure::General => f.write_str(
                "Analysis failed. Check the archive layout, time range and output permissions.",
            ),
        }
    }
}

pub struct Archive {
    pub path: PathBuf,
    pub day: String,
    pub proto: Proto,
    size: u64,
    mtime_ns: i128,
    hour: u32,
    /// Another archive has the same hour, which counts once.
    same_hour: bool,
}

#[cfg(unix)]
fn file_state(path: &Path) -> io::Result<(u64, i128)> {
    let meta = fs::metadata(path)?;
    Ok((meta.len(), i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec())))
}

/// The size and the modification time in nanoseconds since 1970, as on Unix.
#[cfg(not(unix))]
fn file_state(path: &Path) -> io::Result<(u64, i128)> {
    let meta = fs::metadata(path)?;
    let modified = meta.modified()?;
    let nanos = match modified.duration_since(std::time::UNIX_EPOCH) {
        Ok(after) => after.as_nanos() as i128,
        Err(before) => -(before.duration().as_nanos() as i128),
    };
    Ok((meta.len(), nanos))
}

impl Archive {
    fn check(&self) -> Result<(), ScanError> {
        match file_state(&self.path) {
            Ok(state) if state == (self.size, self.mtime_ns) => Ok(()),
            _ => Err(ScanError),
        }
    }
}

/// True when the proleptic Gregorian date exists in years 1..=9999.
fn valid_date(year: i32, month: u32, day: u32) -> bool {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=9999).contains(&year) && (1..=days).contains(&day)
}

/// `datetime.date.fromisoformat` for a `YYYY-MM-DD` directory name.
pub(crate) fn iso_day(name: &str) -> Option<(i32, u32, u32)> {
    let b = name.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r.clone()].iter().all(u8::is_ascii_digit).then(|| name[r].parse::<u32>().ok()).flatten();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (year, month, day) = (digits(0..4)? as i32, digits(5..7)?, digits(8..10)?);
    valid_date(year, month, day).then_some((year, month, day))
}

/// Parses `--start`/`--end` as `strptime` does with `%Y-%m-%dT%H`, then `%Y-%m-%d`.
pub fn parse_boundary(text: &str) -> Result<Stamp, String> {
    static WITH_HOUR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^([0-9]{4})-(1[0-2]|0[1-9]|[1-9])-(3[01]|[12][0-9]|0[1-9]|[1-9]| [1-9])T(2[0-3]|[01][0-9]|[0-9])$").unwrap()
    });
    static DAY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^([0-9]{4})-(1[0-2]|0[1-9]|[1-9])-(3[01]|[12][0-9]|0[1-9]|[1-9]| [1-9])$").unwrap()
    });
    for format in [&*WITH_HOUR, &*DAY] {
        if let Some(c) = format.captures(text) {
            let field = |i: usize| c.get(i).map_or(0, |m| m.as_str().trim().parse::<u32>().unwrap_or(0));
            let (year, month, day, hour) = (field(1) as i32, field(2), field(3), field(4));
            if valid_date(year, month, day) {
                return Ok(Stamp(year, month, day, hour));
            }
        }
    }
    Err("Use YYYY-MM-DD or YYYY-MM-DDTHH in archive time".into())
}

static ARCHIVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(ssl|ssh|x509|dnssec|ike)\.([0-9]{2})[:_]00[:_]00-([0-9]{2})[:_]00[:_]00\.log\.gz$").unwrap());

/// Whether a folder `root/YYYY-MM-DD/` holds an hourly archive; `extended` as in [`discover_logs`].
pub fn has_archives(root: &Path, extended: bool) -> bool {
    let kinds = ["ssl.", "ssh.", "x509.", "dnssec.", "ike."];
    has_archives_of(root, if extended { &kinds } else { &kinds[..3] })
}

/// The protocols of the hourly archives that only `--extended` reads, for a message.
pub fn extended_archives(root: &Path) -> String {
    let found = [("DNSSEC", "dnssec."), ("IKEv2", "ike.")].into_iter().filter(|(_, kind)| has_archives_of(root, &[kind]));
    found.map(|(name, _)| name).collect::<Vec<_>>().join(" and ")
}

fn has_archives_of(root: &Path, kinds: &[&str]) -> bool {
    let counted = |name: &str| ARCHIVE.is_match(name) && kinds.iter().any(|kind| name.starts_with(kind));
    let days = fs::read_dir(root).into_iter().flatten().flatten();
    days.filter(|day| iso_day(&day.file_name().to_string_lossy()).is_some() && day.path().is_dir()).any(|day| {
        match fs::read_dir(day.path()) {
            Ok(files) => files.flatten().any(|file| counted(&file.file_name().to_string_lossy())),
            // The analysis then says that it cannot read the folder.
            Err(_) => true,
        }
    })
}

/// Finds hourly ssl, ssh and x509 archives under `root/YYYY-MM-DD/`, sorted by path.
pub fn discover(root: &Path, start: Option<Stamp>, end: Option<Stamp>) -> Result<Vec<Archive>, Failure> {
    discover_logs(root, start, end, false)
}

/// As [`discover`]; `extended` adds the dnssec and ike archives of `pqsee capture --extended`.
pub fn discover_logs(root: &Path, start: Option<Stamp>, end: Option<Stamp>, extended: bool) -> Result<Vec<Archive>, Failure> {
    let mut candidates = Vec::new();
    for day_dir in fs::read_dir(root)? {
        let day_dir = day_dir?;
        let day_name = day_dir.file_name().to_string_lossy().into_owned();
        let chars: Vec<char> = day_name.chars().collect();
        if chars.len() != 10 || chars[4] != '-' || chars[7] != '-' {
            continue;
        }
        // A day outside the range is not read, so its files cannot stop the analysis.
        let date = iso_day(&day_name);
        if date.is_some_and(|(year, month, day)| {
            start.is_some_and(|s| s > Stamp(year, month, day, 23)) || end.is_some_and(|e| e <= Stamp(year, month, day, 0))
        }) {
            continue;
        }
        let unreadable = |error: io::Error| Failure::Day { day: day_name.clone(), error: error.kind() };
        let files = match fs::read_dir(day_dir.path()) {
            Ok(files) => files,
            Err(error) => {
                // A file is not a day.
                if date.is_some() && day_dir.path().is_dir() {
                    return Err(unreadable(error));
                }
                continue;
            }
        };
        for file in files {
            let file = file.map_err(unreadable)?;
            let name = file.file_name().to_string_lossy().into_owned();
            if name.ends_with(".log.gz") {
                candidates.push((day_name.clone(), name, file.path()));
            }
        }
    }
    candidates.sort();

    let mut archives = Vec::new();
    for (day_name, name, path) in candidates {
        let Some(c) = ARCHIVE.captures(&name) else { continue };
        if matches!(&c[1], "dnssec" | "ike") && !extended {
            continue;
        }
        let (year, month, day) = iso_day(&day_name).ok_or(Failure::General)?;
        let hour: u32 = c[2].parse().map_err(|_| Failure::General)?;
        let finish: u32 = c[3].parse().map_err(|_| Failure::General)?;
        let stamp = Stamp(year, month, day, hour);
        // An hour outside the range is not read, so its name cannot stop the analysis.
        if start.is_some_and(|s| stamp < s) || end.is_some_and(|e| stamp >= e) {
            continue;
        }
        if hour > 23 || finish != (hour + 1) % 24 {
            return Err(Failure::General);
        }
        let proto = match &c[1] {
            "ssl" => Proto::Ssl,
            "ssh" => Proto::Ssh,
            "dnssec" => Proto::Dnssec,
            "ike" => Proto::Ike,
            _ => Proto::X509,
        };
        let (size, mtime_ns) = file_state(&path)?;
        archives.push(Archive { path, day: format!("{year:04}-{month:02}-{day:02}"), proto, size, mtime_ns, hour, same_hour: false });
    }
    // A link belongs to the day of its file, also when that day is outside the range. So the days of
    // an archive add up to the whole. Only a run with links has to look at the other days.
    let own = root.canonicalize()?;
    let linked = |archive: &Archive| {
        let place = archive.path.strip_prefix(root).map(|name| own.join(name));
        links(&archive.path) > 1 || archive.path.canonicalize().ok() != place.ok()
    };
    if archives.iter().any(linked) {
        let files = files_of(root);
        archives.retain(|archive| {
            let Some(file) = file_id(&archive.path).and_then(|id| files.get(&id)).filter(|file| **file != archive.path) else { return true };
            eprintln!("Warning: {} is the same file as {}, so only the latter is read, for its day and hour.", archive.path.display(), file.display());
            false
        });
    }
    if archives.is_empty() {
        return Err(Failure::General);
    }
    // An hour can have two files, as the time in the name has two forms.
    let hour = |archive: &Archive| (archive.day.clone(), archive.proto.name(), archive.hour);
    let mut archives = gz::without_copies(archives, |archive| &archive.path, |archive| Some(vec![hour(archive)]));
    let mut seen = HashSet::new();
    for archive in &mut archives {
        archive.same_hour = !seen.insert(hour(archive));
    }
    Ok(archives)
}

/// The number of names that a file has.
#[cfg(unix)]
fn links(path: &Path) -> u64 {
    path.metadata().map_or(1, |file| file.nlink())
}

/// Rust does not show it on Windows.
#[cfg(not(unix))]
fn links(_: &Path) -> u64 {
    1
}

/// The path of each file among the hourly logs of all days: its own one before links to it, and of
/// several the first by day and hour. What cannot be read is left out.
fn files_of(root: &Path) -> HashMap<FileId, PathBuf> {
    let mut paths = Vec::new();
    for day in fs::read_dir(root).into_iter().flatten().flatten() {
        if iso_day(&day.file_name().to_string_lossy()).is_none() {
            continue;
        }
        let linked = day.path().is_symlink();
        let files = fs::read_dir(day.path()).into_iter().flatten().flatten();
        let logs = files.filter(|file| ARCHIVE.is_match(&file.file_name().to_string_lossy()));
        paths.extend(logs.map(|file| (linked || file.path().is_symlink(), file.path())));
    }
    paths.sort();
    let mut files = HashMap::new();
    for (_, path) in paths {
        if let Some(id) = file_id(&path) {
            files.entry(id).or_insert(path);
        }
    }
    files
}

/// Aggregate counts for one archive, one day, or the whole run.
#[derive(Default)]
pub struct Counts {
    pub hours: u64,
    pub screen: u64,
    /// TLS keys are (version, cipher, group, "false"|"true"); SSH and X.509 keys are field pairs.
    pub algorithms: HashMap<Vec<String>, u64>,
    pub responders: HashSet<IpAddr>,
    pub pq_host_with_hybrid: u64,
    pub pq_host_with_address: u64,
    /// Records by field and transition priority.
    pub transition: HashMap<(&'static str, Verdict), u64>,
    /// Post-quantum algorithms of the identifier catalog in use that the fixed labels do not count:
    /// records by field and name.
    pub other_pqc: OtherPqc,
    /// Only for a run that counts with the catalog.
    pub labels: MeasureLabels,
}

/// The records of the TLS and X.509 measures of a community report, by measure and label. Unlike
/// the tables, they take the TLS group number or the OID where the log has no name.
pub type MeasureLabels = BTreeMap<&'static str, BTreeMap<String, u64>>;

/// Records by log field and algorithm name.
pub type OtherPqc = HashMap<(&'static str, String), u64>;

impl Counts {
    pub fn merge(&mut self, other: &Counts) {
        self.hours += other.hours;
        self.screen += other.screen;
        for (key, n) in &other.algorithms {
            *self.algorithms.entry(key.clone()).or_default() += n;
        }
        self.responders.extend(other.responders.iter().copied());
        self.pq_host_with_hybrid += other.pq_host_with_hybrid;
        self.pq_host_with_address += other.pq_host_with_address;
        for (key, n) in &other.transition {
            *self.transition.entry(*key).or_default() += n;
        }
        for (key, n) in &other.other_pqc {
            *self.other_pqc.entry(key.clone()).or_default() += n;
        }
        for (measure, labels) in &other.labels {
            for (label, n) in labels {
                *self.labels.entry(measure).or_default().entry(label.clone()).or_default() += n;
            }
        }
    }
}

/// Counts the names of one field, to classify each name once.
#[derive(Default)]
struct Names(HashMap<String, u64>);

impl Names {
    fn add(&mut self, value: &Option<Val>) {
        let Some(name) = value.as_ref().and_then(Val::as_str) else { return };
        match self.0.get_mut(name) {
            Some(n) => *n += 1,
            None => {
                self.0.insert(name.to_string(), 1);
            }
        }
    }

    /// The transition priorities, and what only `catalog` counts as post-quantum.
    fn classify(self, field: &'static str, catalog: &'static Catalog, into: &mut Counts) {
        for (name, n) in self.0 {
            let entry = transition::identifier_in(catalog, field, &name);
            if let Some(verdict) = transition::classify_entry(entry, field, &name) {
                *into.transition.entry((field, verdict)).or_default() += n;
            }
            into.other(field, &name, &name, entry, n);
        }
    }
}

impl Counts {
    /// Notes `n` records with `text` in `field`, if their entry `id` of the run's catalog is
    /// post-quantum and the summary does not count the text. `value` is the built-in name, which
    /// differs from the text where the log has only a number or an OID.
    fn other(&mut self, field: &'static str, text: &str, value: &str, id: Option<&Identifier>, n: u64) {
        if summary_verdict(field, Some(text)) == SummaryVerdict::Pqc {
            return;
        }
        let Some(id) = id.filter(|id| id.is_post_quantum()) else { return };
        // A code point keeps its number, which is what the log shows.
        let name = if value.starts_with("unknown-") { format!("{value} = {}", id.name) } else { id.name.clone() };
        *self.other_pqc.entry((field, name)).or_default() += n;
    }
}

/// Whether a log has a value for a text field.
fn set(value: &str) -> bool {
    !value.is_empty() && value != "-"
}

/// The number of a record's TLS group, from PQSee's `pqsee.group` or Zeek's ssl-log-ext policy.
/// It decides, as in the extended report: a log can lack the name or write it in another way.
pub(crate) fn group_number(group: &Option<Val>, key_share: &Option<Val>) -> Option<u16> {
    let code = |value: &Option<Val>| value.as_ref().and_then(Val::as_int).and_then(|code| u16::try_from(code).ok());
    code(group).or_else(|| code(key_share))
}

/// What names a certificate's algorithm: the logged text, or the OID that `--extended` logs next to
/// it where the text is missing or only the OID is known to be post-quantum.
pub(crate) fn certificate_value<'a>(field: &'static str, catalog: &'static Catalog, text: &'a str, oid: &'a str) -> Cow<'a, str> {
    let known = CATALOG.field(field).is_some_and(|labels| labels.contains_key(text));
    if !set(oid) || known {
        return Cow::Borrowed(text);
    }
    if !set(text) {
        return Cow::Owned(crate::capture::x509::object_text(oid));
    }
    let pqc = |catalog| transition::identifier_in(catalog, field, oid).is_some_and(|id| id.is_post_quantum());
    if pqc(catalog) || pqc(Catalog::builtin()) {
        return Cow::Borrowed(oid);
    }
    // A name that the rules do not know, as from another program, gives way to that of the OID.
    match transition::classify_entry(transition::identifier_in(catalog, field, text), field, text) {
        Some(verdict) if verdict.label == UNLISTED => Cow::Owned(crate::capture::x509::object_text(oid)),
        _ => Cow::Borrowed(text),
    }
}

/// The OID of a certificate's algorithm: its own field, or the text where Zeek had no name to print.
pub(crate) fn certificate_oid<'a>(text: &'a str, oid: &'a str) -> &'a str {
    if !set(oid) && crate::capture::x509::is_dotted(text) { text } else { oid }
}

/// The entry of `catalog` for a certificate's algorithm, as in the extended report: an OID finds it
/// whatever its name there, and only without an OID does the logged text.
pub(crate) fn certificate_entry(field: &str, catalog: &'static Catalog, text: &str, oid: &str) -> Option<&'static Identifier> {
    if set(oid) { catalog.oid(oid) } else { transition::identifier_in(catalog, field, text) }
}

#[derive(Debug)]
struct ScanError;

impl From<io::Error> for ScanError {
    fn from(_: io::Error) -> Self {
        ScanError
    }
}

/// The label rule of the C++ counter in the first analyzer.
fn tls_label(value: &Option<Val>, allowed: &Labels) -> Result<Cow<'static, str>, ScanError> {
    let text = match value {
        None | Some(Val::Null) => return Ok(Cow::Borrowed(MISSING)),
        Some(Val::Str(text)) => text,
        Some(_) => return Err(ScanError),
    };
    if text.is_empty() || text == "-" {
        return Ok(Cow::Borrowed(MISSING));
    }
    if let Some((label, _)) = allowed.get_key_value(text.as_ref()) {
        return Ok(Cow::Borrowed(label));
    }
    // Zeek represents unrecognized TLS code points as unknown-<uint16>.
    if let Some(digits) = text.strip_prefix("unknown-")
        && (9..=13).contains(&text.len()) && digits.bytes().all(|b| b.is_ascii_digit()) {
            let code: u32 = digits.parse().map_err(|_| ScanError)?;
            if code <= 65535 {
                return Ok(Cow::Owned(format!("unknown-{code}")));
            }
        }
    Ok(Cow::Borrowed(UNLISTED))
}

/// The label rule of the Python code in the first analyzer, used for SSH and X.509 fields.
fn public_label(value: &Option<Val>, allowed: &Labels) -> Result<Cow<'static, str>, ScanError> {
    let text = match value {
        None | Some(Val::Null) => return Ok(Cow::Borrowed(MISSING)),
        Some(Val::Str(text)) => text,
        Some(_) => return Err(ScanError),
    };
    if text.is_empty() || text == "-" {
        return Ok(Cow::Borrowed(MISSING));
    }
    if text == FAILED {
        return Ok(Cow::Borrowed(FAILED));
    }
    match allowed.get_key_value(text.as_ref()) {
        Some((label, _)) => Ok(Cow::Borrowed(label)),
        None => Ok(Cow::Borrowed(UNLISTED)),
    }
}

/// The names that only the built-in identifier catalog has, for a run that counts with it.
///
/// The PQC counts stay those of the fixed labels; the community report, which counts with the
/// catalog, needs the name in place of `(unlisted)`. Each value is looked up once.
#[derive(Default)]
struct CatalogNames(HashMap<(&'static str, String), Option<&'static str>>);

impl CatalogNames {
    fn name(&mut self, field: &'static str, label: Cow<'static, str>, value: &Option<Val>) -> Cow<'static, str> {
        let (UNLISTED, Some(text)) = (label.as_ref(), value.as_ref().and_then(Val::as_str)) else { return label };
        let name = self.0.entry((field, text.to_string())).or_insert_with(|| {
            let id = transition::identifier(field, text)?;
            // A name that the fixed labels hold would change their counts, and the report has to
            // find the algorithm again by the name: it does not by the code point of a TLS group.
            // Two OID arcs can have one name, and then either entry will do.
            let fixed = CATALOG.field(field)?;
            let found = |name: &str| transition::identifier(field, name).is_some_and(|found| {
                (&found.name, &found.family, &found.kind, &found.origin, &found.status) == (&id.name, &id.family, &id.kind, &id.origin, &id.status)
            });
            [&id.name, &id.value].into_iter().chain(&id.aliases).map(String::as_str).find(|name| !fixed.contains_key(name) && found(name))
        });
        name.map_or(label, Cow::Borrowed)
    }
}

/// The label of a value in the tables of a community report.
#[cfg(test)]
pub(crate) fn community_label(field: &'static str, value: &str) -> Cow<'static, str> {
    let value = Some(Val::Str(Cow::Borrowed(value)));
    let labels = CATALOG.field(field).unwrap();
    let label = if field == "curve" { tls_label(&value, labels) } else { public_label(&value, labels) };
    CatalogNames::default().name(field, label.unwrap(), &value)
}

/// How the printed PQC adoption summary counts one algorithm field of a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SummaryVerdict {
    /// Missing, empty or a failed negotiation: left out of the share.
    Unnamed,
    /// A post-quantum or hybrid label.
    Pqc,
    /// A listed label that is not post-quantum.
    Classical,
    /// A value that the labels do not list: counted, but not as PQC.
    Unlisted,
}

/// The verdict of the summary on the value of `field`, with the label rules of
/// the archive scan and the counting of `report::daily_row`.
pub fn summary_verdict(field: &str, value: Option<&str>) -> SummaryVerdict {
    let Some(labels) = CATALOG.field(field) else { return SummaryVerdict::Unnamed };
    let value = value.map(|text| Val::Str(Cow::Borrowed(text)));
    let label = if field == "curve" { tls_label(&value, labels) } else { public_label(&value, labels) };
    match label.as_deref() {
        Err(_) | Ok(MISSING | FAILED) => SummaryVerdict::Unnamed,
        Ok(label) if labels.get(label) == Some(&true) => SummaryVerdict::Pqc,
        Ok(label) if label == UNLISTED || label.starts_with("unknown-") => SummaryVerdict::Unlisted,
        Ok(_) => SummaryVerdict::Classical,
    }
}

/// The summary's fields of one log record with their verdicts, or `None` for a
/// record whose fields are not JSON text.
pub fn summary_fields(proto: Proto, line: &[u8]) -> Option<Vec<(&'static str, SummaryVerdict)>> {
    fn text<'a>(value: &'a Option<Val>) -> Result<Option<&'a str>, ()> {
        match value {
            None | Some(Val::Null) => Ok(None),
            Some(Val::Str(text)) => Ok(Some(text)),
            Some(_) => Err(()),
        }
    }
    let fields: &[&'static str] = match proto {
        Proto::Ssl => {
            let [curve] = parse_row(line, &["curve"]).ok()?;
            return Some(vec![("curve", summary_verdict("curve", text(&curve).ok()?))]);
        }
        Proto::Ssh => &["kex_alg", "host_key_alg"],
        Proto::X509 => &["certificate.key_alg", "certificate.sig_alg"],
        Proto::Dnssec | Proto::Ike => return Some(Vec::new()),
    };
    let values = parse_row(line, &[fields[0], fields[1]]).ok()?;
    let mut verdicts = Vec::with_capacity(2);
    for (field, value) in fields.iter().zip(&values) {
        verdicts.push((*field, summary_verdict(field, text(value).ok()?)));
    }
    Some(verdicts)
}

static TLS_SCREEN_RE: LazyLock<BytesRegex> = LazyLock::new(|| BytesRegex::new(TLS_SCREEN).unwrap());
static SSH_SCREEN_RE: LazyLock<BytesRegex> = LazyLock::new(|| BytesRegex::new(SSH_SCREEN).unwrap());

/// `identifiers`: the catalog of `--extended`, and `catalog_names` whether the run counts with it.
fn scan(archive: &Archive, identifiers: &'static Catalog, catalog_names: bool) -> Result<Counts, Failure> {
    scan_archive(archive, identifiers, catalog_names).map_err(|_| Failure::Archive { day: archive.day.clone(), proto: archive.proto })
}

fn scan_archive(archive: &Archive, identifiers: &'static Catalog, catalog_names: bool) -> Result<Counts, ScanError> {
    archive.check()?;
    let mut n = Counts { hours: u64::from(!archive.same_hour), ..Counts::default() };
    let screen = if archive.proto == Proto::Ssh { &*SSH_SCREEN_RE } else { &*TLS_SCREEN_RE };
    let catalog = &*CATALOG;
    let mut names = catalog_names.then(CatalogNames::default);
    let mut named = |field, label, value: &Option<Val>| match &mut names {
        Some(names) => names.name(field, label, value),
        None => label,
    };
    let mut hist: HashMap<Vec<Cow<'static, str>>, u64> = HashMap::new();
    let (mut exchanges, mut host_keys) = (Names::default(), Names::default());
    // The TLS groups of the handshakes that did not complete, and of those that did: by name, and
    // by number and name where the log has the number.
    let (mut curves, mut numbered) = (<[Names; 2]>::default(), <[HashMap<(u16, String), u64>; 2]>::default());
    // Certificates by the text and the OID of the key and the signature algorithm; for a key also
    // with what names it.
    let (mut keys, mut signatures) = (HashMap::<(String, String), (u64, String, Option<&'static Identifier>)>::new(), HashMap::<(String, String), u64>::new());

    gz::for_each_line(&archive.path, |line| {
        if screen.is_match(line) {
            n.screen += 1;
        }
        std::str::from_utf8(line).map_err(|_| ScanError)?;
        match archive.proto {
            Proto::Ssl => {
                let [version, cipher, curve, established, group, key_share] =
                    parse_row(line, &["version", "cipher", "curve", "established", "pqsee.group", "server_key_share_group"]).map_err(|_| ScanError)?;
                let Some(Val::Bool(established)) = established else { return Err(ScanError) };
                match group_number(&group, &key_share) {
                    Some(code) => {
                        let text = curve.as_ref().and_then(Val::as_str).unwrap_or("").to_string();
                        *numbered[usize::from(established)].entry((code, text)).or_default() += 1;
                    }
                    None => curves[usize::from(established)].add(&curve),
                }
                let key = vec![
                    tls_label(&version, &catalog.version)?,
                    tls_label(&cipher, &catalog.cipher)?,
                    named("curve", tls_label(&curve, &catalog.curve)?, &curve),
                    Cow::Borrowed(if established { "true" } else { "false" }),
                ];
                *hist.entry(key).or_default() += 1;
            }
            Proto::Ssh => {
                let [kex, host_key, responder] =
                    parse_row(line, &["kex_alg", "host_key_alg", "id.resp_h"]).map_err(|_| ScanError)?;
                exchanges.add(&kex);
                host_keys.add(&host_key);
                let kex = named("kex_alg", public_label(&kex, &catalog.kex_alg)?, &kex);
                let host_key = named("host_key_alg", public_label(&host_key, &catalog.host_key_alg)?, &host_key);
                if catalog.host_key_alg.get(host_key.as_ref()) == Some(&true) {
                    n.pq_host_with_hybrid += u64::from(catalog.kex_alg.get(kex.as_ref()) == Some(&true));
                    match responder {
                        None | Some(Val::Null) => {}
                        Some(Val::Str(text)) if text.is_empty() || text == "-" => {}
                        Some(Val::Str(text)) => {
                            n.responders.insert(net::py_ip_address(&text).ok_or(ScanError)?);
                            n.pq_host_with_address += 1;
                        }
                        Some(_) => return Err(ScanError),
                    }
                }
                *hist.entry(vec![kex, host_key]).or_default() += 1;
            }
            Proto::Dnssec | Proto::Ike => {}
            Proto::X509 => {
                let [key_alg, sig_alg, key_type, curve, key_length, key_oid, sig_oid] = parse_row(
                    line,
                    &[
                        "certificate.key_alg",
                        "certificate.sig_alg",
                        "certificate.key_type",
                        "certificate.curve",
                        "certificate.key_length",
                        "pqsee.key_alg_oid",
                        "pqsee.sig_alg_oid",
                    ],
                )
                .map_err(|_| ScanError)?;
                let names = |text: &Option<Val>, oid: &Option<Val>| {
                    let [text, oid] = [text, oid].map(|value| value.as_ref().and_then(Val::as_str).unwrap_or(""));
                    (text.to_string(), certificate_oid(text, oid).to_string())
                };
                let (key_names, signature_names) = (names(&key_alg, &key_oid), names(&sig_alg, &sig_oid));
                let (count, name, entry) = keys.entry(key_names).or_insert_with_key(|(text, oid)| {
                    let field = "certificate.key_alg";
                    (0, certificate_value(field, identifiers, text, oid).into_owned(), certificate_entry(field, identifiers, text, oid))
                });
                *count += 1;
                *signatures.entry(signature_names).or_default() += 1;
                let key = vec![
                    named("certificate.key_alg", public_label(&key_alg, &catalog.cert_key_alg)?, &key_alg),
                    named("certificate.sig_alg", public_label(&sig_alg, &catalog.cert_sig_alg)?, &sig_alg),
                ];
                let key_alg = Some(Val::Str(Cow::Borrowed(name.as_str())));
                if let Some(verdict) = transition::certificate_key_fields(*entry, &[key_alg, key_type, curve, key_length]) {
                    *n.transition.entry(("certificate.key_alg", verdict)).or_default() += 1;
                }
                *hist.entry(key).or_default() += 1;
            }
        }
        Ok(())
    })?;

    archive.check()?;
    // The labels of the community report.
    let mut label = |labels: &mut MeasureLabels, measure, field: &'static str, value: &str, count| -> Result<(), ScanError> {
        let Some(names) = &mut names else { return Ok(()) };
        let allowed = catalog.field(field).ok_or(ScanError)?;
        let value = Some(Val::Str(Cow::Borrowed(value)));
        let label = if field == "curve" { tls_label(&value, allowed) } else { public_label(&value, allowed) }?;
        *labels.entry(measure).or_default().entry(names.name(field, label, &value).into_owned()).or_default() += count;
        Ok(())
    };
    for (established, (named, numbered)) in curves.into_iter().zip(numbered).enumerate() {
        // Zeek's name for a group that it does not know has the number.
        let named = named.0.into_iter().map(|(text, count)| ((transition::group_code(&text), text), count));
        let numbered = numbered.into_iter().map(|((code, text), count)| ((Some(code), text), count));
        for ((code, text), count) in named.chain(numbered) {
            let name = code.map_or_else(|| text.clone(), |code| group_name(code.into()));
            // The number finds the entry also in a catalog that has another name for it.
            let id = match code {
                Some(code) => identifiers.code(Protocol::TlsGroup, code.into()),
                None => transition::identifier_in(identifiers, "curve", &name),
            };
            n.other("curve", &text, if text.starts_with("unknown-") { &text } else { &name }, id, count);
            if let Some(verdict) = transition::classify_entry(id, "curve", &name) {
                *n.transition.entry(("curve", verdict)).or_default() += count;
            }
            label(&mut n.labels, "hybrid_key_exchange", "curve", &name, count)?;
            if established == 1 {
                label(&mut n.labels, "hybrid_key_exchange_established_only", "curve", &name, count)?;
            }
        }
    }
    exchanges.classify("kex_alg", identifiers, &mut n);
    host_keys.classify("host_key_alg", identifiers, &mut n);
    // The curve and the size decide the priority of a key, so the loop above has noted it.
    for ((text, _), (count, value, entry)) in keys {
        let field = "certificate.key_alg";
        n.other(field, &text, &value, entry, count);
        label(&mut n.labels, "certificate_public_key", field, &value, count)?;
    }
    for ((text, oid), count) in signatures {
        let field = "certificate.sig_alg";
        let value = certificate_value(field, identifiers, &text, &oid);
        let entry = certificate_entry(field, identifiers, &text, &oid);
        n.other(field, &text, &value, entry, count);
        if let Some(verdict) = transition::classify_entry(entry, field, &value) {
            *n.transition.entry((field, verdict)).or_default() += count;
        }
        label(&mut n.labels, "certificate_signature", field, &value, count)?;
    }
    n.algorithms = hist
        .into_iter()
        .map(|(key, count)| (key.into_iter().map(Cow::into_owned).collect(), count))
        .collect();
    Ok(n)
}

pub struct Options {
    pub input: PathBuf,
    pub output: Option<PathBuf>,
    pub start: Option<Stamp>,
    pub end: Option<Stamp>,
    pub jobs: usize,
    pub enrich: bool,
    pub min_count: i64,
    pub asn_tsv: Option<PathBuf>,
    /// The identifier catalog of the extended analysis; `None` skips it.
    pub extended: Option<&'static Catalog>,
}

/// What a run published.
pub struct Published {
    /// The directory of the CSVs.
    pub directory: PathBuf,
    /// The extended report, when `Options::extended` asked for it.
    pub extended_summary: Option<String>,
    /// For the summary: what only `--extended` counts. See [`Counts::other_pqc`].
    pub other_pqc: OtherPqc,
    /// For the community report.
    pub labels: MeasureLabels,
}

/// `str(pathlib.Path(p))`: drops `.` components and trailing slashes.
fn py_path_str(path: &Path) -> String {
    let path: PathBuf = path.components().filter(|part| *part != Component::CurDir).collect();
    if path.as_os_str().is_empty() { ".".into() } else { path.display().to_string() }
}

/// `pqsee-results`, `pqsee-results-2`, `pqsee-results-3`, ...
fn results_names() -> impl Iterator<Item = PathBuf> {
    (1u64..).map(|number| PathBuf::from(if number == 1 { "pqsee-results".to_string() } else { format!("pqsee-results-{number}") }))
}

/// The directory that a run without an output path will publish to, for the
/// live view to name in advance. A concurrent run can still take it first.
pub fn default_output() -> PathBuf {
    results_names().find(|candidate| candidate.symlink_metadata().is_err()).unwrap_or_default()
}

fn publish_directory(tables: &Path, output: Option<&Path>) -> io::Result<PathBuf> {
    if let Some(output) = output {
        fs::rename(tables, output)?;
        return Ok(output.to_path_buf());
    }
    for candidate in results_names() {
        if candidate.symlink_metadata().is_ok() {
            continue;
        }
        match fs::rename(tables, &candidate) {
            Ok(()) => return Ok(candidate),
            // Two runs can finish between the existence check and the rename.
            Err(e) if matches!(e.kind(), io::ErrorKind::AlreadyExists | io::ErrorKind::DirectoryNotEmpty) => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!("candidate numbers are unbounded")
}

/// Publishes the aggregate CSVs in a new directory.
pub fn run(options: &Options) -> Result<Published, Failure> {
    let parent = match &options.output {
        Some(output) => {
            let parent = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
            std::path::absolute(parent)?
        }
        None => std::env::current_dir()?,
    };
    let (more, archives): (Vec<Archive>, Vec<Archive>) =
        discover_logs(&options.input, options.start, options.end, options.extended.is_some())?
            .into_iter()
            .partition(|a| matches!(a.proto, Proto::Dnssec | Proto::Ike));
    fs::create_dir_all(&parent)?;
    let scratch = tempfile::Builder::new().prefix("tmp").tempdir_in(&parent)?;

    let mut daily: BTreeMap<(String, String), Counts> = BTreeMap::new();
    let mut totals: BTreeMap<String, Counts> = BTreeMap::new();
    pool::run(&archives, options.jobs, |a| scan(a, options.extended.unwrap_or(Catalog::builtin()), options.extended.is_some()).map(|n| (a.day.clone(), a.proto, n)), |(day, proto, n)| {
        daily.entry((day, proto.name().to_string())).or_default().merge(&n);
        totals.entry(proto.name().to_string()).or_default().merge(&n);
    })?;

    let product = scratch.path().join("tables");
    fs::create_dir(&product)?;
    report::publish(&product, &daily, &totals)?;
    if options.enrich {
        let enrich_options = enrich::Options {
            min_count: options.min_count,
            asn_tsv: options.asn_tsv.clone(),
            jobs: options.jobs,
            // The tables agree on what is post-quantum.
            catalog: options.extended.unwrap_or(Catalog::builtin()),
            ..enrich::Options::default()
        };
        // The same archives as the other tables: the ones in --start/--end.
        let files: Vec<(PathBuf, Proto)> = archives.iter().map(|archive| (archive.path.clone(), archive.proto)).collect();
        enrich::enrich_files(&files, &product, &enrich_options).map_err(|_| Failure::General)?;
    }
    let mut extended_summary = None;
    if let Some(catalog) = options.extended {
        let mut all: Vec<&Archive> = archives.iter().chain(&more).collect();
        all.sort_by(|a, b| a.path.cmp(&b.path));
        let report = extended::run(&all, catalog, options.jobs)?;
        report.publish(&product)?;
        extended_summary = Some(report.summary());
    }
    let output = publish_directory(&product, options.output.as_deref())?;
    println!(
        "Published aggregate CSVs in {}. Hourly archives analyzed: {}.",
        py_path_str(&output),
        archives.len() + more.len()
    );
    let mut found = Counts::default();
    totals.values().for_each(|counts| found.merge(counts));
    Ok(Published { directory: output, extended_summary, other_pqc: found.other_pqc, labels: found.labels })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundaries_follow_strptime() {
        assert_eq!(parse_boundary("2025-01-02T03"), Ok(Stamp(2025, 1, 2, 3)));
        assert_eq!(parse_boundary("2025-1-2t3"), Ok(Stamp(2025, 1, 2, 3)));
        assert_eq!(parse_boundary("2025-01-02"), Ok(Stamp(2025, 1, 2, 0)));
        assert!(parse_boundary("2025-02-30").is_err());
        assert!(parse_boundary("2025-01-02T24").is_err());
        assert!(parse_boundary("0000-01-02").is_err());
    }

    #[test]
    fn a_custom_catalog_finds_algorithms_by_number_and_oid() {
        let columns = "protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source";
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("catalog.csv");
        fs::write(&file, format!("{columns}\ntls-group,0x11EC,MyLabel,,ML-KEM,hybrid-kem,NIST,standard,NIST,local\nx509-oid,2.16.840.1.101.3.4.3.18,OtherLabel,,ML-DSA,signature,NIST,standard,NIST,local\n")).unwrap();
        let custom: &'static Catalog = Box::leak(Box::new(Catalog::load(&file).unwrap()));
        let day = dir.path().join("2026-12-31");
        fs::create_dir(&day).unwrap();
        for (name, line) in [
            ("ssl", r#"{"server_key_share_group":4588,"established":true}"#),
            ("x509", r#"{"pqsee.key_alg_oid":"2.16.840.1.101.3.4.3.18","pqsee.sig_alg_oid":"2.16.840.1.101.3.4.3.18"}"#),
        ] {
            let file = fs::File::create(day.join(format!("{name}.10_00_00-11_00_00.log.gz"))).unwrap();
            let mut gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            io::Write::write_all(&mut gz, line.as_bytes()).unwrap();
            gz.finish().unwrap();
        }
        let names = |catalog: &'static Catalog| {
            let mut all = Counts::default();
            for archive in discover(dir.path(), None, None).unwrap_or_else(|_| panic!()) {
                all.merge(&scan_archive(&archive, catalog, false).unwrap());
            }
            let mut names: Vec<_> = all.other_pqc.into_iter().collect();
            names.sort();
            names
        };
        let expected = |group: &str, signature: &str| {
            [("certificate.key_alg", signature), ("certificate.sig_alg", signature), ("curve", group)]
                .map(|(field, name)| ((field, name.to_string()), 1)).to_vec()
        };
        let priorities = |catalog: &'static Catalog| {
            let mut all = Counts::default();
            for archive in discover(dir.path(), None, None).unwrap_or_else(|_| panic!()) {
                all.merge(&scan_archive(&archive, catalog, false).unwrap());
            }
            let mut found: Vec<_> = all.transition.into_keys().map(|(field, verdict)| (field, verdict.label, verdict.priority.name())).collect();
            found.sort();
            found
        };
        let signature = |name| [("certificate.key_alg", name, "post-quantum"), ("certificate.sig_alg", name, "post-quantum")];
        assert_eq!(priorities(custom)[..2], signature("OtherLabel"));
        assert_eq!(priorities(custom)[2], ("curve", "MyLabel", "post-quantum"));
        assert_eq!(priorities(Catalog::builtin())[..2], signature("ML-DSA-65"));
        assert_eq!(names(custom), expected("MyLabel", "OtherLabel"));
        assert_eq!(names(Catalog::builtin()), expected("X25519MLKEM768", "ML-DSA-65"));
    }

    /// The priorities of a log that has numbers in place of names, and of a name that the catalog lacks.
    #[test]
    fn numbers_in_place_of_names_have_a_priority() {
        let priorities = |proto: &str, line: &str, catalog: &'static Catalog| {
            let dir = tempfile::tempdir().unwrap();
            let day = dir.path().join("2026-12-31");
            fs::create_dir(&day).unwrap();
            let file = fs::File::create(day.join(format!("{proto}.10_00_00-11_00_00.log.gz"))).unwrap();
            let mut gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            io::Write::write_all(&mut gz, line.as_bytes()).unwrap();
            gz.finish().unwrap();
            let archives = discover(dir.path(), None, None).unwrap_or_else(|_| panic!());
            let counts = scan_archive(&archives[0], catalog, false).unwrap();
            let mut found: Vec<_> = counts.transition.into_keys().map(|(_, verdict)| (verdict.label, verdict.priority.name())).collect();
            found.sort();
            found
        };
        let builtin = Catalog::builtin();
        assert_eq!(priorities("ssl", r#"{"curve":"unknown-29","established":true}"#, builtin), [("x25519", "transition-quickly")]);
        let dotted = r#"{"certificate.key_alg":"1.2.840.113549.1.1.1","certificate.key_type":"rsa","certificate.key_length":2048,"certificate.sig_alg":"1.3.101.112"}"#;
        assert_eq!(priorities("x509", dotted, builtin), [("ED25519", "transition-quickly"), ("RSA 2048 bits or more", "deprecated-after-2028")]);
        let custom: &'static Catalog = Box::leak(Box::new(Catalog::parse("protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n\
            tls-group,0xFE02,LocalFrodo,,FrodoKEM,hybrid-kem,OQS,experimental,,local\nx509-oid,1.3.9999.3.12,LocalFalcon,,FN-DSA,hybrid-signature,OQS,experimental,,local\n").unwrap()));
        for (proto, name, number, label) in [
            ("ssl", r#"{"curve":"x25519_efrodo640aes","established":true}"#, r#"{"curve":"x25519_efrodo640aes","pqsee.group":65026,"established":true}"#, "LocalFrodo"),
            ("x509", r#"{"certificate.sig_alg":"p256_falcon512"}"#, r#"{"certificate.sig_alg":"p256_falcon512","pqsee.sig_alg_oid":"1.3.9999.3.12"}"#, "LocalFalcon"),
        ] {
            assert_eq!(priorities(proto, name, custom), [(UNLISTED, "not-determined")], "{name}");
            assert_eq!(priorities(proto, number, custom), [(label, "post-quantum-not-nist")], "{number}");
        }
    }

    /// All tables of a run use the catalog that it was given.
    #[test]
    fn a_run_uses_one_catalog() {
        let catalog: &'static Catalog = Box::leak(Box::new(Catalog::parse("protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n\
            ssh-kex,example-kem@example.org,ExampleSSH,,Example,kem,Example,experimental,,local\n").unwrap()));
        let dir = tempfile::tempdir().unwrap();
        let day = dir.path().join("logs/2026-12-31");
        fs::create_dir_all(&day).unwrap();
        let file = fs::File::create(day.join("ssh.10_00_00-11_00_00.log.gz")).unwrap();
        let mut gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        io::Write::write_all(&mut gz, br#"{"kex_alg":"example-kem@example.org","id.resp_p":22}"#).unwrap();
        gz.finish().unwrap();
        let output = dir.path().join("results");
        let options = Options {
            input: dir.path().join("logs"),
            output: Some(output.clone()),
            start: None,
            end: None,
            jobs: 1,
            enrich: true,
            min_count: 1,
            asn_tsv: None,
            extended: Some(catalog),
        };
        run(&options).unwrap_or_else(|_| panic!());
        for table in ["ports-services", "transition-status"] {
            let text = fs::read_to_string(output.join(format!("{table}.csv"))).unwrap();
            assert!(text.contains("post-quantum-not-nist"), "{table}: {text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_day_that_cannot_be_read_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        for day in ["2026-12-30", "2026-12-31"] {
            fs::create_dir(dir.path().join(day)).unwrap();
            fs::write(dir.path().join(day).join("ssl.10_00_00-11_00_00.log.gz"), "").unwrap();
        }
        fs::write(dir.path().join("2026-12-29"), "a file").unwrap();
        let closed = dir.path().join("2026-12-30");
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
        let readable = fs::read_dir(&closed).is_ok();
        let found = |start, end| discover(dir.path(), start, end).map(|archives| archives.len()).map_err(|error| error.to_string());
        let (all, later, before) =
            (found(None, None), found(Some(Stamp(2026, 12, 31, 0)), None), found(Some(Stamp(2026, 12, 30, 23)), Some(Stamp(2026, 12, 31, 0))));
        let archived = has_archives(dir.path(), false);
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
        // The administrator reads everything.
        if !readable {
            let message = "Could not read the folder 2026-12-30: permission denied".to_string();
            assert_eq!((all, later, before), (Err(message.clone()), Ok(1), Err(message)));
        }
        assert!(archived);
    }

    #[test]
    fn an_oid_names_a_key_whose_text_is_not_known() {
        let value = |text, oid| certificate_value("certificate.key_alg", Catalog::builtin(), text, oid).into_owned();
        assert_eq!(value("ml-dsa-65", "2.16.840.1.101.3.4.3.18"), "2.16.840.1.101.3.4.3.18");
        assert_eq!(value("rsaencryption", "1.2.840.113549.1.1.1"), "rsaEncryption");
        assert_eq!(value("rsaEncryption", "1.2.840.113549.1.1.1"), "rsaEncryption");
        assert_eq!((value("", "1.2.840.113549.1.1.1"), value("other", "")), ("rsaEncryption".into(), "other".into()));
        let dir = tempfile::tempdir().unwrap();
        let day = dir.path().join("2026-12-31");
        fs::create_dir(&day).unwrap();
        let file = fs::File::create(day.join("x509.10_00_00-11_00_00.log.gz")).unwrap();
        let mut gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        io::Write::write_all(&mut gz, br#"{"certificate.key_alg":"ml-dsa-65","pqsee.key_alg_oid":"2.16.840.1.101.3.4.3.18"}"#).unwrap();
        gz.finish().unwrap();
        let archives = discover(dir.path(), None, None).unwrap_or_else(|_| panic!());
        let counts = scan_archive(&archives[0], Catalog::builtin(), false).unwrap();
        let verdicts: Vec<_> = counts.transition.keys().map(|(field, verdict)| (*field, verdict.label, verdict.priority.name())).collect();
        assert_eq!(verdicts, [("certificate.key_alg", "ML-DSA-65", "post-quantum")]);
    }

    #[test]
    fn an_hour_counts_once_and_a_copy_not_at_all() {
        let dir = tempfile::tempdir().unwrap();
        let day = dir.path().join("2026-12-31");
        fs::create_dir(&day).unwrap();
        let write = |name: &str, groups: &[&str]| {
            let file = fs::File::create(day.join(name)).unwrap();
            let mut gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            for group in groups {
                io::Write::write_all(&mut gz, format!("{{\"curve\":\"{group}\",\"established\":true}}\n").as_bytes()).unwrap();
            }
            gz.finish().unwrap();
        };
        let counted = || {
            let mut all = Counts::default();
            for archive in discover(dir.path(), None, None).unwrap_or_else(|_| panic!()) {
                all.merge(&scan_archive(&archive, Catalog::builtin(), false).unwrap());
            }
            (all.hours, all.algorithms.values().sum::<u64>())
        };
        // Windows allows no colons in names, so an hour has one file there.
        write("ssl.10_00_00-11_00_00.log.gz", &["x25519"]);
        let other = if cfg!(windows) { return } else { "ssl.10:00:00-11:00:00.log.gz" };
        write(other, &["x25519"]);
        assert_eq!(counted(), (1, 1));
        write(other, &["x25519", "secp256r1"]);
        assert_eq!(counted(), (1, 3));
        write("ssl.11_00_00-12_00_00.log.gz", &["x25519"]);
        assert_eq!(counted(), (2, 4));
        // A link to the log of another hour or day adds nothing.
        #[cfg(unix)]
        {
            let log = day.join("ssl.11_00_00-12_00_00.log.gz");
            let next = dir.path().join("2027-01-01");
            fs::create_dir(&next).unwrap();
            fs::hard_link(&log, day.join("ssl.12_00_00-13_00_00.log.gz")).unwrap();
            std::os::unix::fs::symlink(&log, next.join("ssl.11_00_00-12_00_00.log.gz")).unwrap();
            assert_eq!(counted(), (2, 4));
        }
    }

    /// The records of a linked log count for the day and hour of the file, also in a run on one day.
    #[test]
    #[cfg(unix)]
    fn the_days_of_an_archive_with_links_add_up() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("logs");
        let pool = dir.path().join("pool.log.gz");
        let days = ["2026-12-28", "2026-12-29", "2026-12-30"];
        days.iter().for_each(|day| fs::create_dir_all(root.join(day)).unwrap());
        fs::write(&pool, "").unwrap();
        let log = |day: usize, hour: u32| root.join(days[day]).join(format!("ssl.{hour}_00_00-{}_00_00.log.gz", hour + 1));
        fs::write(log(1, 10), "").unwrap();
        fs::write(log(2, 10), "").unwrap();
        // Before and after its file, and in another hour of its day.
        for link in [log(0, 11), log(2, 11), log(1, 12)] {
            std::os::unix::fs::symlink(log(1, 10), link).unwrap();
        }
        // Two names for one file, and two links to a file outside the archive: the first day has it.
        fs::hard_link(log(2, 10), log(1, 20)).unwrap();
        for day in [0, 2] {
            std::os::unix::fs::symlink(&pool, log(day, 21)).unwrap();
        }
        std::os::unix::fs::symlink(root.join(days[1]), root.join("2026-12-27")).unwrap();
        let found = |start: Option<&str>, end: Option<&str>| {
            let edge = |text: Option<&str>| text.map(|text| parse_boundary(text).unwrap());
            discover(&root, edge(start), edge(end)).map_or(Vec::new(), |found| found.into_iter().map(|archive| archive.path).collect())
        };
        let all = vec![log(0, 21), log(1, 10), log(1, 20)];
        assert_eq!(found(None, None), all);
        let ends = ["2026-12-27", "2026-12-28", "2026-12-29", "2026-12-30", "2026-12-31", "2027-01-01"];
        let daily: Vec<PathBuf> = ends.windows(2).flat_map(|day| found(Some(day[0]), Some(day[1]))).collect();
        assert_eq!(daily, all);
        // Hard links alone.
        for link in [log(0, 11), log(2, 11), log(1, 12), log(0, 21), log(2, 21), root.join("2026-12-27")] {
            fs::remove_file(link).unwrap();
        }
        assert_eq!(found(None, None), all[1..]);
        assert_eq!(found(Some(ends[3]), None), Vec::<PathBuf>::new());
    }

    #[test]
    fn a_folder_of_days_holds_archives_only_with_hourly_files() {
        let dir = tempfile::tempdir().unwrap();
        let day = dir.path().join("2026-12-31");
        fs::create_dir(&day).unwrap();
        fs::write(day.join("capture.pcap"), "").unwrap();
        assert!(!has_archives(dir.path(), true));
        fs::write(day.join("dnssec.10_00_00-11_00_00.log.gz"), "").unwrap();
        assert_eq!([false, true].map(|dnssec| has_archives(dir.path(), dnssec)), [false, true]);
        fs::write(day.join("ssl.10_00_00-11_00_00.log.gz"), "").unwrap();
        assert!(has_archives(dir.path(), false));
    }

    #[test]
    fn paths_print_as_the_system_writes_them() {
        assert_eq!(py_path_str(Path::new("./a/./b/")), Path::new("a").join("b").display().to_string());
        assert_eq!(py_path_str(Path::new("./")), ".");
        assert_eq!(py_path_str(Path::new("./out/")), "out");
        assert_eq!(py_path_str(Path::new("pqsee-results-2")), "pqsee-results-2");
        #[cfg(unix)]
        assert_eq!(py_path_str(Path::new("/tmp//out/")), "/tmp/out");
        #[cfg(windows)]
        assert_eq!(py_path_str(Path::new(r"C:\out\a")), r"C:\out\a");
    }

    #[test]
    fn tls_labels_normalize_code_points() {
        let allowed = &CATALOG.curve;
        let label = |s: &str| tls_label(&Some(Val::Str(s.to_string().into())), allowed).unwrap().into_owned();
        assert_eq!(label("x25519"), "x25519");
        assert_eq!(label("unknown-04588"), "unknown-4588");
        assert_eq!(label("unknown-65536"), UNLISTED);
        assert_eq!(label("unknown-025497"), UNLISTED);
        assert_eq!(label("-"), MISSING);
        assert_eq!(label("Algorithm negotiation failed"), UNLISTED);
        assert!(tls_label(&Some(Val::Int(5)), allowed).is_err());
    }
}
