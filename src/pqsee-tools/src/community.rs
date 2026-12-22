//! Community PQC adoption reports: validation of one submitted report and its
//! metadata, and the summary of every accepted report.
//!
//! A report is data, never code: the checks read Git objects or issue text and
//! accept only the exact layouts that `pqsee` writes.

use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::LazyLock;

pub const DIRECTORY: &str = "community-pqc-adoption/submissions";
pub const HEADER: &str = "pqsee_version,os,duration_seconds,city,state,country,protocol,measure,log_records_in_scope,\
                          records_with_algorithm,pqc_records,pqc_pct_of_records_with_algorithm";
pub const KINDS: [&str; 9] = [
    "kem",
    "hybrid_kem",
    "signature",
    "hybrid_signature",
    "composite_signature",
    "stateful_signature",
    "other_pqc",
    "classical",
    "unclassified",
];
pub static DETAIL_HEADER: LazyLock<String> = LazyLock::new(|| format!("{HEADER},{}", KINDS.join(",")));
pub static ALGORITHM_HEADER: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{},algorithm_name,algorithm_family,algorithm_type,algorithm_origin,standardization_status,\
         algorithm_records,algorithm_percentage",
        *DETAIL_HEADER
    )
});
/// The 31-column format adds the OS version after the OS family, and the network's
/// autonomous system and the capture interface's link speed after the country.
pub static NETWORK_HEADER: LazyLock<String> = LazyLock::new(|| {
    ALGORITHM_HEADER.replacen(",os,", ",os,os_version,", 1).replacen(",country,", ",country,asn,link_speed_mbps,", 1)
});
pub const MAX_BYTES: usize = 256 * 1024;
const METADATA_BYTES: usize = 64 * 1024;

const PROTOCOL: &str = r"(TLS|SSH|X\.509|DNSSEC|QUIC)\.[a-z][a-z0-9_]{0,59}\.(in_use|offered)";
const CAPTURE_FIELDS: [(&str, &str); 9] = [
    ("pqsee_version", r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}"),
    ("os", r"windows|linux|macos|freebsd|openbsd|netbsd"),
    ("os_version", r"([A-Za-z][A-Za-z0-9 ._()/+-]{0,59})?"),
    ("kernel", r"([A-Za-z0-9][A-Za-z0-9 ._()/;:+@-]{0,119})?"),
    ("cpu", r"([A-Za-z0-9][A-Za-z0-9 ._()/;:+@-]{0,119})?"),
    ("link_speed_mbps", r"([1-9][0-9]{0,7})?"),
    ("asn", r"(AS[1-9][0-9]{0,9})?"),
    ("duration_seconds", r"0|[1-9][0-9]{0,19}"),
    ("capture_date", r"20[0-9]{2}-[01][0-9]-[0-3][0-9]"),
];
pub const TRAFFIC_FIELDS: [&str; 10] = [
    "packets",
    "tcp_segments",
    "udp_datagrams",
    "tunneled",
    "other_packets",
    "connections",
    "ssl_records",
    "ssh_records",
    "x509_records",
    "dnssec_records",
];
/// Byte counts that newer reports add: every captured byte, and the bytes
/// that reached a TLS, SSH, QUIC or DNS parser. A report without them is
/// still complete.
pub const TRAFFIC_BYTES: [&str; 2] = ["bytes", "parsed_bytes"];
const NOTE: &str = r"([A-Za-z0-9][A-Za-z0-9 ._()/;:'?!+@-]{0,199})?";

pub type Check<T> = Result<T, String>;
/// (protocol, measure)
pub type Key = (String, String);
/// (name, family, type, origin, status) of one algorithm row.
pub type Info = [String; 5];
/// The summary row of each measure: records in scope, records with an
/// algorithm, PQC records, then the nine type counts of detailed reports.
pub type Rows = BTreeMap<Key, Vec<u64>>;
/// Records of each named algorithm.
pub type Details = BTreeMap<(Key, Info), u64>;
pub type Metadata = HashMap<(String, String), String>;

pub fn require(condition: bool, message: &str) -> Check<()> {
    if condition { Ok(()) } else { Err(message.to_string()) }
}

/// A whole-string match, as Python's `re.fullmatch`.
fn full(pattern: &str) -> Regex {
    Regex::new(&format!("^(?:{pattern})$")).expect("valid pattern")
}

fn matches(pattern: &str, text: &str) -> bool {
    static CACHE: LazyLock<std::sync::Mutex<HashMap<String, Regex>>> = LazyLock::new(Default::default);
    let mut cache = CACHE.lock().expect("regex cache");
    cache.entry(pattern.to_string()).or_insert_with(|| full(pattern)).is_match(text)
}

/// Splits on newlines after normalizing CRLF and dropping one final newline.
fn lines(text: &str) -> Vec<&str> {
    text.strip_suffix('\n').unwrap_or(text).split('\n').collect()
}

fn utf8(raw: &[u8], what: &str) -> Check<String> {
    std::str::from_utf8(raw).map(|text| text.replace("\r\n", "\n")).map_err(|_| format!("{what} is not UTF-8"))
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

pub fn metadata_path(report: &str) -> String {
    let name = file_name(report);
    let directory = &report[..report.len() - name.len()];
    format!("{directory}{}-metadata.csv", name.strip_suffix(".csv").unwrap_or(name))
}

pub fn report_path(raw: &[u8]) -> String {
    let digest = Sha256::digest(raw);
    let hex: String = digest.iter().take(8).map(|byte| format!("{byte:02x}")).collect();
    format!("{DIRECTORY}/community-pqc-adoption-{hex}.csv")
}

/// One CSV line with optional double quotes, as the identifier catalog uses.
fn csv_fields(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                fields.last_mut().expect("field").push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => fields.push(String::new()),
            _ => fields.last_mut().expect("field").push(c),
        }
    }
    fields
}

/// Rows of a CSV file as maps from the header's column names.
fn csv_records(text: &str) -> Vec<HashMap<String, String>> {
    let mut rows = text.lines().filter(|line| !line.starts_with('#') && !line.is_empty());
    let Some(header) = rows.next() else { return Vec::new() };
    let names = csv_fields(header);
    rows.map(|line| names.iter().cloned().zip(csv_fields(line)).collect()).collect()
}

/// The algorithms a named row may report, by catalog protocol or Zeek field.
fn approved_algorithms() -> &'static HashMap<String, HashSet<Info>> {
    static APPROVED: LazyLock<HashMap<String, HashSet<Info>>> = LazyLock::new(|| {
        let mut approved: HashMap<String, HashSet<Info>> = HashMap::new();
        let column = |row: &HashMap<String, String>, name: &str| row.get(name).cloned().unwrap_or_default();
        for row in csv_records(include_str!("../../pqsee-rs/data/pqc-identifiers.csv")) {
            let name = Some(column(&row, "name")).filter(|name| !name.is_empty()).unwrap_or_else(|| column(&row, "value"));
            let info = [name, column(&row, "family"), column(&row, "kind"), column(&row, "origin"), column(&row, "status")];
            approved.entry(column(&row, "protocol")).or_default().insert(info);
        }
        for row in csv_records(include_str!("../../pqsee-rs/data/community-classical.csv")) {
            let info = [column(&row, "name"), column(&row, "family"), "classical".into(), String::new(), String::new()];
            approved.entry(column(&row, "field")).or_default().insert(info);
        }
        approved
    });
    &APPROVED
}

fn validate_algorithm(key: &Key, info: &Info) -> Check<()> {
    let bucket = |kind: &str| info[0].is_empty() && info[1].is_empty() && info[2] == kind && info[3].is_empty() && info[4].is_empty();
    if bucket("unclassified") || bucket("other-pqc") {
        return Ok(());
    }
    let (protocol, measure) = (key.0.as_str(), key.1.as_str());
    let (catalog, field) = match protocol {
        "TLS" => ("tls-group", "curve"),
        "SSH" if measure == "host_key" => ("ssh-hostkey", "host_key_alg"),
        "SSH" => ("ssh-kex", "kex_alg"),
        _ if measure == "certificate_public_key" => ("x509-oid", "certificate.key_alg"),
        _ => ("x509-oid", "certificate.sig_alg"),
    };
    let approved = approved_algorithms();
    let listed = |name: &str| approved.get(name).is_some_and(|set| set.contains(info));
    require(listed(catalog) || listed(field), "Unapproved algorithm or metadata")
}

fn measures(protocol: &str) -> &'static [&'static str] {
    match protocol {
        "TLS" => &["hybrid_key_exchange", "hybrid_key_exchange_established_only"],
        "SSH" => &["hybrid_key_exchange", "host_key"],
        "X.509" => &["certificate_public_key", "certificate_signature"],
        _ => &[],
    }
}

/// A count of at most 20 digits below 2^64.
fn count(field: &str) -> Check<u64> {
    require(matches(r"0|[1-9][0-9]{0,19}", field), "Invalid count")?;
    field.parse::<u64>().map_err(|_| "Invalid count".to_string())
}

/// Python's `f"{value:.6f}"`: Rust's fixed precision rounds the exact binary value the same way.
fn percent(part: u64, whole: u64) -> String {
    format!("{:.6}", 100.0 * part as f64 / whole as f64)
}

/// Letters, marks, digits and a few punctuation marks: place names, not formulas or addresses.
/// The first character is a letter.
fn place_name(name: &str) -> bool {
    use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};
    let letter = |c: char| c.general_category_group() == GeneralCategoryGroup::Letter;
    let mark = |c: char| c.general_category_group() == GeneralCategoryGroup::Mark;
    name.chars().count() <= 80
        && name.chars().next().is_some_and(letter)
        && name.chars().all(|c| letter(c) || mark(c) || "0123456789 .'’()-".contains(c))
}

/// Check a metadata file against its allowlist and the report it describes.
///
/// `report` is the report's (path, raw); the metadata must carry its ID and
/// repeat its version, OS, OS version, duration, ASN and link speed.
pub fn validate_metadata(path: &str, raw: &[u8], report: Option<(&str, &[u8])>) -> Check<Metadata> {
    require(raw.len() <= METADATA_BYTES, "Metadata is too large")?;
    let text = utf8(raw, "Metadata")?;
    require(matches(r"community-pqc-adoption-[0-9a-f]{16}-metadata\.csv", file_name(path)), "Invalid metadata filename")?;
    require(text.ends_with('\n'), "Invalid metadata")?;
    let lines = lines(&text);
    require(lines[0] == "section,field,value", "Invalid metadata header")?;
    let mut seen = Metadata::new();
    for line in &lines[1..] {
        let fields: Vec<&str> = line.split(',').collect();
        require(fields.len() == 3, "Unexpected metadata column count")?;
        let (section, field, value) = (fields[0], fields[1], fields[2]);
        let key = (section.to_string(), field.to_string());
        require(!seen.contains_key(&key), "Repeated metadata field")?;
        seen.insert(key, value.to_string());
        match section {
            "capture" => {
                let pattern = CAPTURE_FIELDS.iter().find(|(name, _)| *name == field).map(|(_, pattern)| *pattern);
                require(pattern.is_some_and(|pattern| matches(pattern, value)), "Invalid capture metadata")?;
            }
            "traffic" => {
                let known = TRAFFIC_FIELDS.contains(&field) || TRAFFIC_BYTES.contains(&field);
                require(known && matches(r"0|[1-9][0-9]{0,19}", value), "Invalid traffic metadata")?;
            }
            "extended" => {
                let ratio = value
                    .split_once('/')
                    .filter(|_| matches(r"(0|[1-9][0-9]{0,19})/([1-9][0-9]{0,19})", value))
                    .and_then(|(part, whole)| Some((part.parse::<u128>().ok()?, whole.parse::<u128>().ok()?)));
                require(matches(PROTOCOL, field) && ratio.is_some_and(|(part, whole)| part <= whole), "Invalid extended metadata")?;
            }
            "origin" | "endorsed_by" => {
                require(
                    matches(&format!(r"[A-Za-z][A-Za-z0-9 _-]{{0,39}}\.{PROTOCOL}"), field) && matches(r"[1-9][0-9]{0,19}", value),
                    "Invalid origin metadata",
                )?;
            }
            _ => require(section == "note" && field == "note" && matches(NOTE, value), "Invalid metadata section")?,
        }
    }
    let has = |section: &str, field: &str| seen.contains_key(&(section.to_string(), field.to_string()));
    require(CAPTURE_FIELDS.iter().all(|(field, _)| has("capture", field)), "Missing capture metadata")?;
    let traffic = TRAFFIC_FIELDS.iter().filter(|field| has("traffic", field)).count();
    require(traffic == 0 || traffic == TRAFFIC_FIELDS.len(), "Incomplete traffic metadata")?;
    require(has("note", "note"), "Missing note")?;
    if let Some((report_path, report_raw)) = report {
        require(path == metadata_path(report_path), "Metadata must carry its report's ID")?;
        let report_text = utf8(report_raw, "Report")?;
        let mut report_lines = report_text.split('\n');
        let (Some(header), Some(first)) = (report_lines.next(), report_lines.next()) else {
            return Err("Invalid header or empty report".into());
        };
        if header == NETWORK_HEADER.as_str() {
            let values: HashMap<&str, &str> = header.split(',').zip(first.split(',')).collect();
            for field in ["pqsee_version", "os", "os_version", "duration_seconds", "asn", "link_speed_mbps"] {
                let recorded = seen.get(&("capture".to_string(), field.to_string()));
                require(recorded.map(String::as_str) == values.get(field).copied(), "Metadata does not match the report")?;
            }
        }
    }
    Ok(seen)
}

/// Check the OS version, ASN and link speed, then drop them for the older checks.
fn without_network_fields(lines: &[&str]) -> Check<Vec<String>> {
    let width = NETWORK_HEADER.split(',').count();
    let mut network: Option<(String, String, String)> = None;
    let mut stripped = vec![ALGORITHM_HEADER.clone()];
    for line in &lines[1..] {
        let fields: Vec<&str> = line.split(',').collect();
        require(fields.len() == width, "Unexpected column count")?;
        let (os_version, asn, speed) = (fields[2], fields[7], fields[8]);
        require(os_version.is_empty() || matches(r"[A-Za-z][A-Za-z0-9 ._()/+-]{0,59}", os_version), "Invalid OS version")?;
        let asn_ok = matches(r"AS[1-9][0-9]{0,9}", asn) && asn[2..].parse::<u64>().is_ok_and(|n| n < 1 << 32);
        require(asn.is_empty() || asn_ok, "Invalid ASN")?;
        require(speed.is_empty() || matches(r"[1-9][0-9]{0,7}", speed), "Invalid link speed")?;
        let current = (os_version.to_string(), asn.to_string(), speed.to_string());
        require(network.as_ref().is_none_or(|previous| *previous == current), "Inconsistent capture metadata")?;
        network = Some(current);
        let kept: Vec<&str> = fields[..2].iter().chain(&fields[3..7]).chain(&fields[9..]).copied().collect();
        stripped.push(kept.join(","));
    }
    Ok(stripped)
}

/// Validates one report. `algorithms` receives the counts of its named algorithms.
pub fn validate(path: &str, raw: &[u8], algorithms: Option<&mut Details>) -> Check<Rows> {
    require(raw.len() <= MAX_BYTES, "Report is too large")?;
    let text = utf8(raw, "Report")?;
    require(path == report_path(text.as_bytes()), "Use the original generated filename and contents")?;
    let mut lines: Vec<String> = lines(&text).into_iter().map(str::to_string).collect();
    if lines[0] == *NETWORK_HEADER {
        let borrowed: Vec<&str> = lines.iter().map(String::as_str).collect();
        lines = without_network_fields(&borrowed)?;
    }
    let header = lines[0].as_str();
    require(
        text.ends_with('\n') && [HEADER, DETAIL_HEADER.as_str(), ALGORITHM_HEADER.as_str()].contains(&header) && lines.len() >= 2,
        "Invalid header or empty report",
    )?;
    let detailed = header != HEADER;
    let named = header == ALGORITHM_HEADER.as_str();
    let width = header.split(',').count();
    let mut rows = Rows::new();
    let mut details = Details::new();
    let mut metadata: Option<Vec<String>> = None;
    for line in &lines[1..] {
        let fields: Vec<&str> = line.split(',').collect();
        require(fields.len() == width, "Unexpected column count")?;
        let (version, os, seconds, city, state, country) = (fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]);
        let (protocol, measure, total, known, pqc, pct) = (fields[6], fields[7], fields[8], fields[9], fields[10], fields[11]);
        let counts = &fields[12..fields.len().min(21)];
        require(matches(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", version), "Invalid version")?;
        require(["windows", "linux", "macos", "freebsd", "openbsd", "netbsd"].contains(&os), "Invalid OS family")?;
        let capture: Vec<String> = fields[..6].iter().map(|field| field.to_string()).collect();
        require(metadata.as_ref().is_none_or(|previous| *previous == capture), "Inconsistent capture metadata")?;
        metadata = Some(capture);
        let located = !(city.is_empty() && state.is_empty() && country.is_empty());
        require(matches("[A-Z]{2}", country) || !located, "Invalid country")?;
        for name in [city, state] {
            require(name.is_empty() || place_name(name), "Invalid city or region")?;
        }
        let key: Key = (protocol.to_string(), measure.to_string());
        require(measures(protocol).contains(&measure), "Invalid measure")?;
        if named && !fields[23].is_empty() {
            let Some(row) = rows.get(&key) else { return Err("Unexpected totals on algorithm row".into()) };
            require(fields[8..21].iter().all(|field| field.is_empty()), "Unexpected totals on algorithm row")?;
            let info: Info = std::array::from_fn(|i| fields[21 + i].to_string());
            validate_algorithm(&key, &info)?;
            let entry = (key, info);
            require(!details.contains_key(&entry), "Duplicate algorithm")?;
            let denominator = row[1];
            let (records, percentage) = (fields[26], fields[27]);
            let records = Some(records)
                .filter(|records| matches(r"[1-9][0-9]{0,19}", records))
                .and_then(|records| records.parse::<u64>().ok())
                .filter(|records| *records <= denominator);
            let Some(records) = records else { return Err("Invalid algorithm count".into()) };
            require(percentage == percent(records, denominator), "Invalid algorithm percentage")?;
            details.insert(entry, records);
            continue;
        }
        require(!rows.contains_key(&key) && fields[21.min(fields.len())..].iter().all(|field| field.is_empty()), "Repeated or invalid summary row")?;
        count(seconds)?;
        let (n, k, p) = (count(total)?, count(known)?, count(pqc)?);
        let kinds = counts.iter().map(|field| count(field)).collect::<Check<Vec<u64>>>()?;
        require(n > 0 && p <= k && k <= n, "Inconsistent counts")?;
        require(pct == if k > 0 { percent(p, k) } else { String::new() }, "Inconsistent percentage")?;
        if detailed {
            let sum = |values: &[u64]| values.iter().map(|&n| u128::from(n)).sum::<u128>();
            require(sum(&kinds[..7]) == u128::from(p) && sum(&kinds) == u128::from(k), "Inconsistent algorithm type counts")?;
            if measure.starts_with("hybrid_key_exchange") {
                require(kinds[2..6].iter().all(|&n| n == 0), "Signature in key exchange")?;
            }
            if ["host_key", "certificate_signature"].contains(&measure) {
                require(kinds[..2].iter().all(|&n| n == 0), "KEM in signature measure")?;
            }
        }
        rows.insert(key, [n, k, p].into_iter().chain(kinds).collect());
    }
    if named {
        let mut by_kind: HashMap<&Key, [u128; 9]> = HashMap::new();
        for ((key, info), records) in &details {
            let kind = info[2].replace('-', "_");
            let Some(index) = KINDS.iter().position(|name| *name == kind) else {
                return Err("Unknown algorithm type".into());
            };
            by_kind.entry(key).or_default()[index] += u128::from(*records);
        }
        for (key, values) in &rows {
            let types = by_kind.get(key).copied().unwrap_or_default();
            require(types.iter().zip(&values[3..]).all(|(a, &b)| *a == u128::from(b)), "Algorithm rows do not match type counts")?;
        }
        if let Some(algorithms) = algorithms {
            algorithms.extend(details);
        }
    }
    Ok(rows)
}

/// Runs git with these arguments and returns its standard output.
pub type Git<'a> = dyn FnMut(&[&str]) -> Check<Vec<u8>> + 'a;

pub fn git(args: &[&str]) -> Check<Vec<u8>> {
    let output = std::process::Command::new("git").args(args).output().map_err(|error| format!("git: {error}"))?;
    require(output.status.success(), &format!("git {} failed: {}", args.join(" "), String::from_utf8_lossy(&output.stderr).trim()))?;
    Ok(output.stdout)
}

fn trim(bytes: &[u8]) -> &[u8] {
    bytes.trim_ascii()
}

/// Validates the merge of a pull request: one new report, optionally with its
/// metadata, at exactly the base and head that the workflow expects.
pub fn check_change(base: &str, merge: &str, expected_head: &str, git: &mut Git) -> Check<()> {
    // Shallow fetches retain the parent IDs in the commit object.
    let commit = git(&["cat-file", "commit", merge])?;
    let headers = commit.split(|&b| b == b'\n').take_while(|line| !line.is_empty());
    let parents: Vec<Vec<u8>> = headers.filter_map(|line| line.strip_prefix(b"parent ")).map(<[u8]>::to_vec).collect();
    let base_id = trim(&git(&["rev-parse", base])?).to_vec();
    require(parents == [base_id, expected_head.as_bytes().to_vec()], "The base or PR changed. Revalidate the latest revision.")?;
    // Inspect Git objects without checking out or executing contributor files.
    let diff = git(&["diff", "--raw", "--no-abbrev", "--no-renames", "-z", base, merge])?;
    let parts: Vec<&[u8]> = diff.split(|&b| b == 0).collect();
    require(parts.len() == 3 || parts.len() == 5, "Submit one new report CSV, optionally with its metadata CSV")?;
    let mut entries: Vec<(String, String)> = Vec::new();
    for pair in parts[..parts.len() - 1].chunks(2) {
        let (info, name) = (pair[0], pair[1]);
        let info: Vec<&[u8]> = info.split(u8::is_ascii_whitespace).filter(|part| !part.is_empty()).collect();
        require(info.len() == 5, "Only new regular files are allowed")?;
        require(info[4] == b"A" && info[1] == b"100644", "Only new regular files are allowed")?;
        let name = std::str::from_utf8(name).ok().filter(|name| name.is_ascii()).ok_or("Invalid filename")?;
        let blob = std::str::from_utf8(info[3]).map_err(|_| "Invalid blob")?;
        if !entries.iter().any(|(path, _)| path == name) {
            entries.push((name.to_string(), blob.to_string()));
        }
    }
    let reports: Vec<&String> = entries.iter().map(|(path, _)| path).filter(|path| !path.ends_with("-metadata.csv")).collect();
    require(reports.len() == 1 && entries.len() == parts.len() / 2, "Submit exactly one new report CSV")?;
    let report = reports[0].clone();
    let metadata = metadata_path(&report);
    require(entries.len() == 1 || entries.iter().any(|(path, _)| *path == metadata), "The second file must be the report's metadata")?;
    let mut files: HashMap<String, Vec<u8>> = HashMap::new();
    for (path, blob) in &entries {
        let size = git(&["cat-file", "-s", blob])?;
        let size = std::str::from_utf8(trim(&size)).ok().and_then(|size| size.parse::<usize>().ok());
        require(size.is_some_and(|size| size <= MAX_BYTES), "Report is too large")?;
        files.insert(path.clone(), git(&["cat-file", "blob", blob])?);
    }
    validate(&report, &files[&report], None)?;
    if files.len() == 2 {
        validate_metadata(&metadata, &files[&metadata], Some((&report, &files[&report])))?;
    }
    Ok(())
}

/// One accepted report for the summary.
pub struct Accepted {
    pub rows: Rows,
    pub details: Details,
    pub described: bool,
}

/// Validates every accepted report in the submissions directory.
pub fn accepted() -> Check<Vec<Accepted>> {
    let mut paths: Vec<String> = std::fs::read_dir(DIRECTORY)
        .map_err(|error| format!("{DIRECTORY}: {error}"))?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(".csv") && !name.ends_with("-metadata.csv"))
        .map(|name| format!("{DIRECTORY}/{name}"))
        .collect();
    paths.sort();
    let read = |path: &str| std::fs::read(path).map_err(|error| format!("{path}: {error}"));
    let mut reports = Vec::new();
    for path in paths {
        let raw = read(&path)?;
        let metadata = metadata_path(&path);
        let described = std::path::Path::new(&metadata).exists();
        if described {
            validate_metadata(&metadata, &read(&metadata)?, Some((&path, &raw))).map_err(|error| format!("{metadata}: {error}"))?;
        }
        let mut details = Details::new();
        let rows = validate(&path, &raw, Some(&mut details)).map_err(|error| format!("{path}: {error}"))?;
        reports.push(Accepted { rows, details, described });
    }
    Ok(reports)
}

fn share(part: u64, whole: u64) -> String {
    if whole == 0 { "—".into() } else { format!("{:.2}%", 100.0 * part as f64 / whole as f64) }
}

/// The Markdown summary of the accepted reports.
pub fn summary(reports: &[Accepted]) -> String {
    let mut totals: BTreeMap<&Key, [u64; 2]> = BTreeMap::new();
    let mut breakdown: BTreeMap<&Key, [u64; 9]> = BTreeMap::new();
    let mut named_totals: BTreeMap<&(Key, Info), u64> = BTreeMap::new();
    let mut denominators: HashMap<&Key, u64> = HashMap::new();
    for report in reports {
        for (entry, records) in &report.details {
            *named_totals.entry(entry).or_default() += records;
            *denominators.entry(&entry.0).or_default() += records;
        }
        for (key, values) in &report.rows {
            let total = totals.entry(key).or_default();
            total[0] += values[1];
            total[1] += values[2];
            if values.len() > 3 {
                let counts = breakdown.entry(key).or_default();
                for (sum, count) in counts.iter_mut().zip(&values[3..]) {
                    *sum += count;
                }
            }
        }
    }
    let described = reports.iter().filter(|report| report.described).count();
    let plural = if reports.len() == 1 { "" } else { "s" };
    let mut out = String::new();
    let _ = writeln!(out, "# Community PQC adoption\n");
    let _ = writeln!(
        out,
        "{} voluntary report{plural}, {described} with capture metadata. These observations do not estimate global adoption.\n",
        reports.len()
    );
    if !totals.is_empty() {
        out += "| Protocol | Measure | PQC records | Records with an algorithm | PQC share |\n";
        out += "|---|---|---:|---:|---:|\n";
        for ((protocol, measure), [known, pqc]) in &totals {
            let _ = writeln!(out, "| {protocol} | {measure} | {pqc} | {known} | {} |", share(*pqc, *known));
        }
    }
    if !breakdown.is_empty() {
        out += "\n## PQC and classical by protocol\n\n";
        out += "Only reports with type counts contribute here. Shares exclude unclassified values.\n\n";
        out += "| Protocol | Measure | PQC | Classical | Unclassified | PQC share | Classical share | PQC / classical |\n";
        out += &format!("|---|---|{}\n", "---:|".repeat(6));
        for ((protocol, measure), counts) in &breakdown {
            let pqc: u64 = counts[..7].iter().sum();
            let (classical, unknown) = (counts[7], counts[8]);
            let classified = pqc + classical;
            let ratio = if classical == 0 { "—".into() } else { format!("{:.2}", pqc as f64 / classical as f64) };
            let _ = writeln!(
                out,
                "| {protocol} | {measure} | {pqc} | {classical} | {unknown} | {} | {} | {ratio} |",
                share(pqc, classified),
                share(classical, classified)
            );
        }
        out += "\n### PQC types by protocol\n\n";
        out += "| Protocol | Measure | KEM | Hybrid KEM | Signature | Hybrid signature | Composite | Stateful | Other PQC |\n";
        out += &format!("|---|---|{}\n", "---:|".repeat(7));
        for ((protocol, measure), counts) in &breakdown {
            let cells: Vec<String> = counts[..7].iter().map(u64::to_string).collect();
            let _ = writeln!(out, "| {protocol} | {measure} | {} |", cells.join(" | "));
        }
    }
    if !named_totals.is_empty() {
        out += "\n## Algorithms by protocol and measure\n\n";
        out += "Shares use observed algorithms in reports with individual algorithm counts.\n\n";
        out += "| Protocol | Measure | Name | Family | Type | Origin | Status | Records | Share |\n";
        out += "|---|---|---|---|---|---|---|---:|---:|\n";
        for (((protocol, measure), info), records) in &named_totals {
            let key = (protocol.clone(), measure.clone());
            let cells: Vec<&str> = info.iter().map(|value| if value.is_empty() { "—" } else { value.as_str() }).collect();
            let _ = writeln!(
                out,
                "| {protocol} | {measure} | {} | {records} | {:.2}% |",
                cells.join(" | "),
                100.0 * *records as f64 / denominators[&key] as f64
            );
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const ROW: &str = "0.2.4,linux,30,Montréal,Quebec,CA,TLS,hybrid_key_exchange,4,3,2,66.666667";

    pub fn report(text: &str) -> (String, Vec<u8>) {
        (report_path(text.as_bytes()), text.as_bytes().to_vec())
    }

    fn check(rows: &str) -> Check<Rows> {
        let (path, raw) = report(&format!("{HEADER}\n{rows}\n"));
        validate(&path, &raw, None)
    }

    fn key() -> Key {
        ("TLS".into(), "hybrid_key_exchange".into())
    }

    fn prefix() -> String {
        ROW.split(',').take(8).collect::<Vec<_>>().join(",") + &",".repeat(14)
    }

    fn total(kinds: &str) -> String {
        format!("{ROW},{kinds}{}", ",".repeat(7))
    }

    fn hybrid() -> String {
        prefix() + "X25519MLKEM768,ML-KEM,hybrid-kem,NIST,standard,2,66.666667"
    }

    fn classical() -> String {
        prefix() + "x25519,ECDH,classical,,,1,33.333333"
    }

    fn named(lines: &[&str]) -> Check<(Rows, Details)> {
        let text = format!("{}\n{}\n", *ALGORITHM_HEADER, lines.join("\n"));
        let (path, raw) = report(&text);
        let mut details = Details::new();
        let rows = validate(&path, &raw, Some(&mut details))?;
        Ok((rows, details))
    }

    /// Inserts the OS version after the OS, and the ASN and link speed after the country.
    fn network(row: &str, os_version: &str, asn: &str, speed: &str) -> String {
        let fields: Vec<&str> = row.split(',').collect();
        let mut out: Vec<&str> = fields[..2].to_vec();
        out.push(os_version);
        out.extend(&fields[2..6]);
        out.extend([asn, speed]);
        out.extend(&fields[6..]);
        out.join(",")
    }

    #[test]
    fn accepts_locations_and_missing_data() {
        assert_eq!(check(ROW).unwrap()[&key()], vec![4, 3, 2]);
        check(&ROW.replace("Montréal,Quebec,CA", ",,").replace("3,2,66.666667", "0,0,")).unwrap();
    }

    #[test]
    fn algorithm_types_and_classical_counts() {
        let detailed = |counts: &str| {
            let (path, raw) = report(&format!("{}\n{ROW},{counts}\n", *DETAIL_HEADER));
            validate(&path, &raw, None).map(|rows| rows[&key()].clone())
        };
        assert_eq!(detailed("1,1,0,0,0,0,0,0,1").unwrap(), vec![4, 3, 2, 1, 1, 0, 0, 0, 0, 0, 0, 1]);
        for counts in ["0,2,0,0,0,0,0,2,0", "0,1,0,0,0,0,0,2,0", "0,0,2,0,0,0,0,1,0", "0,2,0,0,0,0,0,-1,2", "0,2"] {
            assert!(detailed(counts).is_err(), "{counts}");
        }
    }

    #[test]
    fn named_algorithms_are_allowlisted_and_reconciled() {
        let total = total("0,2,0,0,0,0,0,1,0");
        let (rows, details) = named(&[&total, &hybrid(), &classical()]).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(details.values().sum::<u64>(), 3);
        for bad in [
            hybrid().replace("X25519MLKEM768", "private-label"),
            hybrid().replace("NIST", "private"),
            hybrid().replace("standard", "draft"),
            hybrid().replace("66.666667", "50.000000"),
            hybrid().replace("2,66.666667", "1,33.333333"),
            hybrid().replace("ML-KEM", "RSA"),
        ] {
            assert!(named(&[&total, &bad, &classical()]).is_err(), "{bad}");
        }
        assert!(named(&[&total, &hybrid(), &classical(), &classical()]).is_err());
        assert!(named(&[&total, &hybrid()]).is_err());
    }

    #[test]
    fn network_fields_are_checked_and_kept_consistent() {
        let parse = |lines: &[String]| {
            let text = format!("{}\n{}\n", *NETWORK_HEADER, lines.join("\n"));
            let (path, raw) = report(&text);
            let mut details = Details::new();
            validate(&path, &raw, Some(&mut details)).map(|rows| (rows, details))
        };
        assert_eq!(NETWORK_HEADER.split(',').count(), 31);
        let plain = [total("0,2,0,0,0,0,0,1,0"), hybrid(), classical()];
        let with = |os_version: &str, asn: &str, speed: &str| -> Vec<String> {
            plain.iter().map(|line| network(line, os_version, asn, speed)).collect()
        };
        let (rows, details) = parse(&with("macOS 26.7.3", "AS38", "1000")).unwrap();
        assert_eq!((rows.len(), details.values().sum::<u64>()), (1, 3));
        // Unavailable fields stay blank.
        assert_eq!(parse(&with("", "", "")).unwrap().0.len(), 1);
        for (os_version, asn, speed) in [
            ("=cmd", "AS38", "1000"),
            ("macOS 26.7.3", "38", "1000"),
            ("macOS 26.7.3", "AS0", "1000"),
            ("macOS 26.7.3", "AS4294967296", "1000"),
            ("macOS 26.7.3", "AS38", "0"),
            ("macOS 26.7.3", "AS38", "fast"),
            ("macOS 26.7.3", "AS38", "123456789"),
        ] {
            assert!(parse(&with(os_version, asn, speed)).is_err(), "{os_version} {asn} {speed}");
        }
        let mut mixed = with("macOS 26.7.3", "AS38", "1000");
        mixed[1] = network(&hybrid(), "macOS 26.7.3", "AS39", "1000");
        assert!(parse(&mixed).is_err());
    }

    /// A 31-column report and its metadata, with `changes` applied to the metadata
    /// as (section, field, value); `None` removes the field.
    pub fn metadata_pair(changes: &[(&str, &str, Option<&str>)]) -> ((String, Vec<u8>), (String, Vec<u8>)) {
        let fields: Vec<&str> = ROW.split(',').collect();
        let lines = [total("0,2,0,0,0,0,0,1,0"), hybrid(), classical()];
        let body: Vec<String> = lines.iter().map(|line| network(line, "macOS 26.7.3", "AS38", "1000")).collect();
        let report_text = format!("{}\n{}\n", *NETWORK_HEADER, body.join("\n"));
        let mut rows: Vec<(String, String, String)> = vec![
            ("capture".into(), "pqsee_version".into(), fields[0].into()),
            ("capture".into(), "os".into(), fields[1].into()),
            ("capture".into(), "os_version".into(), "macOS 26.7.3".into()),
            ("capture".into(), "kernel".into(), "Darwin 25.6.0".into()),
            ("capture".into(), "cpu".into(), "aarch64; 12 logical CPUs; Apple M4 Pro".into()),
            ("capture".into(), "link_speed_mbps".into(), "1000".into()),
            ("capture".into(), "asn".into(), "AS38".into()),
            ("capture".into(), "duration_seconds".into(), fields[2].into()),
            ("capture".into(), "capture_date".into(), "2026-12-15".into()),
        ];
        rows.extend(TRAFFIC_FIELDS.iter().map(|name| ("traffic".into(), name.to_string(), "5".into())));
        rows.extend([
            ("extended".into(), "TLS.key_exchange.in_use".into(), "43/52".into()),
            ("extended".into(), "TLS.client_groups.offered".into(), "49/52".into()),
            ("origin".into(), "NIST.TLS.key_exchange.in_use".into(), "43".into()),
            ("endorsed_by".into(), "CRYPTREC-draft.TLS.client_groups.offered".into(), "49".into()),
            ("note".into(), "note".into(), "campus Wi-Fi; building 2".into()),
        ]);
        for (section, field, value) in changes {
            let position = rows.iter().position(|(s, f, _)| s == section && f == field);
            match (position, value) {
                (Some(i), None) => {
                    rows.remove(i);
                }
                (Some(i), Some(value)) => rows[i].2 = value.to_string(),
                (None, Some(value)) => rows.push((section.to_string(), field.to_string(), value.to_string())),
                (None, None) => {}
            }
        }
        let metadata: String = std::iter::once("section,field,value\n".to_string())
            .chain(rows.iter().map(|(s, f, v)| format!("{s},{f},{v}\n")))
            .collect();
        let (path, raw) = report(&report_text);
        let meta_path = metadata_path(&path);
        ((path, raw), (meta_path, metadata.into_bytes()))
    }

    #[test]
    fn metadata_is_allowlisted_and_matches_its_report() {
        let ((report_path, report_raw), (path, raw)) = metadata_pair(&[]);
        validate(&report_path, &report_raw, None).unwrap();
        let seen = validate_metadata(&path, &raw, Some((&report_path, &report_raw))).unwrap();
        assert_eq!(seen[&("capture".to_string(), "asn".to_string())], "AS38");
        // The byte counts of newer reports are optional, and numbers like the rest.
        let ((report_path, report_raw), (path, raw)) = metadata_pair(&[("traffic", "bytes", Some("2119000")), ("traffic", "parsed_bytes", Some("51200"))]);
        validate_metadata(&path, &raw, Some((&report_path, &report_raw))).unwrap();
        let cases: [&[(&str, &str, Option<&str>)]; 16] = [
            &[("capture", "asn", Some("AS39"))],
            &[("capture", "os_version", Some("Linux"))],
            &[("capture", "link_speed_mbps", Some("10"))],
            &[("capture", "kernel", Some("=cmd"))],
            &[("capture", "capture_date", Some("yesterday"))],
            &[("capture", "cpu", None)],
            &[("traffic", "packets", None)],
            &[("traffic", "packets", Some("-1"))],
            &[("traffic", "parsed_bytes", Some("many"))],
            &[("traffic", "frames", Some("5"))],
            &[("extended", "TLS.key_exchange.in_use", Some("53/52"))],
            &[("extended", "HTTP.get.in_use", Some("1/2"))],
            &[("origin", "NIST.TLS.key_exchange.in_use", Some("0"))],
            &[("secret", "ip", Some("192.0.2.1"))],
            &[("note", "note", Some("=HYPERLINK(x)"))],
            &[("note", "note", None)],
        ];
        for bad in cases {
            let ((report_path, report_raw), (path, raw)) = metadata_pair(bad);
            assert!(validate_metadata(&path, &raw, Some((&report_path, &report_raw))).is_err(), "{bad:?}");
        }
        let other = format!("{DIRECTORY}/community-pqc-adoption-0123456789abcdef-metadata.csv");
        assert!(validate_metadata(&other, &raw, Some((&report_path, &report_raw))).is_err());
        // An empty note and absent traffic counts are fine.
        let mut changes: Vec<(&str, &str, Option<&str>)> = vec![("note", "note", Some(""))];
        changes.extend(TRAFFIC_FIELDS.iter().map(|field| ("traffic", *field, None)));
        let ((report_path, report_raw), (path, raw)) = metadata_pair(&changes);
        validate_metadata(&path, &raw, Some((&report_path, &report_raw))).unwrap();
    }

    /// A fake git that answers with these outputs in turn.
    fn scripted(outputs: Vec<Vec<u8>>) -> impl FnMut(&[&str]) -> Check<Vec<u8>> {
        let mut outputs = outputs.into_iter();
        move |_| outputs.next().ok_or_else(|| "unexpected git call".to_string())
    }

    fn raw_diff(files: &[(&str, &str)]) -> Vec<u8> {
        files.iter().flat_map(|(blob, path)| format!(":000000 100644 000 {blob} A\0{path}\0").into_bytes()).collect()
    }

    const PARENTS: &[u8] = b"tree xyz\nparent base\nparent head\n\nmessage";

    #[test]
    fn pull_request_accepts_a_report_with_its_metadata() {
        let ((path, report), (meta_path, metadata)) = metadata_pair(&[]);
        let diff = raw_diff(&[("m", &meta_path), ("r", &path)]);
        let outputs = vec![PARENTS.to_vec(), b"base".to_vec(), diff.clone(), b"9".to_vec(), metadata, b"9".to_vec(), report];
        check_change("HEAD", "FETCH_HEAD", "head", &mut scripted(outputs)).unwrap();
        let other = raw_diff(&[("m", &meta_path.replace("-metadata", "-other")), ("r", &path)]);
        let outputs = vec![PARENTS.to_vec(), b"base".to_vec(), other];
        assert!(check_change("HEAD", "FETCH_HEAD", "head", &mut scripted(outputs)).is_err());
    }

    #[test]
    fn unnamed_bucket_preserves_counts_only() {
        let total = total("0,2,0,0,0,0,0,0,1");
        let unknown = prefix() + ",,unclassified,,,1,33.333333";
        named(&[&total, &hybrid(), &unknown]).unwrap();
        assert!(named(&[&total, &hybrid(), &unknown.replace(",,unclassified", ",secret,unclassified")]).is_err());
    }

    #[test]
    fn ratio_excludes_unknown_and_legacy_reports() {
        let report = |values: Vec<u64>| Accepted { rows: Rows::from([(key(), values)]), details: Details::new(), described: false };
        let text = summary(&[report(vec![100, 100, 50]), report(vec![6, 6, 4, 0, 4, 0, 0, 0, 0, 0, 1, 1])]);
        assert!(text.contains("| 4 | 1 | 1 | 80.00% | 20.00% | 4.00 |"), "{text}");
        assert!(text.contains("| 54 | 106 |"), "{text}");
        assert!(text.contains("2 voluntary reports, 0 with capture metadata."), "{text}");
    }

    #[test]
    fn rejects_invalid_data() {
        for row in [
            format!("{ROW},extra"),
            format!("{ROW}\n{ROW}"),
            ROW.replace("4,3,2", "4,3,5"),
            ROW.replace("66.666667", "66.7"),
            ROW.replace("Montréal", "192.0.2.1"),
            ROW.replace("Quebec", "=formula"),
            ROW.replace("TLS", "Unknown"),
        ] {
            assert!(check(&row).is_err(), "{row}");
        }
    }

    #[test]
    fn only_single_new_regular_file_at_exact_revision() {
        let raw = format!("{HEADER}\n{ROW}\n").into_bytes();
        let name = report_path(&raw);
        let diff = raw_diff(&[("abc", &name)]);
        let run = |change: Vec<u8>, head: &str, base: &[u8]| {
            let outputs = vec![PARENTS.to_vec(), base.to_vec(), change, b"512".to_vec(), raw.clone()];
            check_change("HEAD", "FETCH_HEAD", head, &mut scripted(outputs))
        };
        run(diff.clone(), "head", b"base").unwrap();
        let replace = |from: &str, to: &str| String::from_utf8(diff.clone()).unwrap().replace(from, to).into_bytes();
        for change in [[diff.clone(), diff.clone()].concat(), replace("100644", "120000"), replace(" A", " M"), replace(&name, "README.md")] {
            assert!(run(change, "head", b"base").is_err());
        }
        assert!(run(diff.clone(), "changed", b"base").is_err());
        assert!(run(diff.clone(), "head", b"changed").is_err());
    }

    #[test]
    fn rejects_renamed_file() {
        let raw = format!("{HEADER}\n{ROW}\n").into_bytes();
        assert!(validate(&format!("{DIRECTORY}/renamed.csv"), &raw, None).is_err());
    }

    #[test]
    fn committed_submissions_are_valid() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        for entry in std::fs::read_dir(format!("{root}/{DIRECTORY}")).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name.ends_with(".csv") && !name.ends_with("-metadata.csv") {
                let raw = std::fs::read(format!("{root}/{DIRECTORY}/{name}")).unwrap();
                validate(&format!("{DIRECTORY}/{name}"), &raw, None).unwrap();
            }
        }
    }
}
