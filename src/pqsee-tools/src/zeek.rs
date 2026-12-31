//! Compares Zeek 9 JSON logs with PQSee capture archives, record by record.
//!
//! Zeek side: a directory holding ssl.log / ssh.log / x509.log written with
//! `LogAscii::use_json=T`. PQSee side: an archive root of
//! `YYYY-MM-DD/<kind>.HH:00:00-HH:00:00.log.gz` hourly files.
//!
//! Records are matched by connection 5-tuple (x509 by fingerprint), in ts
//! order within each key. Every field must be equal except uid, `*_fuids`
//! patterns, `pqsee.*` fields in the extended profile, and diffs an entry of
//! the known-difference register explains. An unregistered diff fails the
//! comparison. `stale` then checks the register across a whole tier.

use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader};
use std::path::Path;

const KINDS: [&str; 3] = ["ssl", "ssh", "x509"];

type Record = Map<String, Value>;

fn parse_lines(text: impl BufRead, path: &Path, comments: bool) -> Result<Vec<Record>, String> {
    let mut records = Vec::new();
    for line in text.lines() {
        let line = line.map_err(|error| format!("{}: {error}", path.display()))?;
        let line = line.trim();
        if line.is_empty() || (comments && line.starts_with('#')) {
            continue;
        }
        match serde_json::from_str(line) {
            Ok(Value::Object(record)) => records.push(record),
            Ok(_) => return Err(format!("{}: a line is not a JSON object", path.display())),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        }
    }
    Ok(records)
}

fn load_zeek(dir: &Path, kind: &str) -> Result<Vec<Record>, String> {
    let path = dir.join(format!("{kind}.log"));
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = std::fs::File::open(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    parse_lines(BufReader::new(file), &path, true)
}

fn load_pqsee(dir: &Path, kind: &str) -> Result<Vec<Record>, String> {
    let mut paths = Vec::new();
    let days = std::fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    for day in days.flatten().filter(|day| day.path().is_dir()) {
        for file in std::fs::read_dir(day.path()).map_err(|error| format!("{}: {error}", day.path().display()))?.flatten() {
            let name = file.file_name().to_string_lossy().into_owned();
            if name.starts_with(&format!("{kind}.")) && name.ends_with(".log.gz") {
                paths.push(file.path());
            }
        }
    }
    paths.sort();
    let mut records = Vec::new();
    for path in paths {
        let file = std::fs::File::open(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        records.extend(parse_lines(BufReader::new(flate2::read::MultiGzDecoder::new(file)), &path, false)?);
    }
    Ok(records)
}

/// Python's `repr(float)`: shortest round-trip digits, `.0` on integral values,
/// and exponent notation outside 1e-4 <= |x| < 1e16.
fn float_repr(x: f64) -> String {
    if x != 0.0 && !(1e-4..1e16).contains(&x.abs()) {
        let text = format!("{x:e}");
        let (mantissa, exponent) = text.split_once('e').expect("exponent form");
        let exponent: i32 = exponent.parse().expect("integer exponent");
        let sign = if exponent < 0 { '-' } else { '+' };
        return format!("{mantissa}e{sign}{:02}", exponent.abs());
    }
    let text = format!("{x}");
    if text.contains('.') { text } else { text + ".0" }
}

fn number_repr(number: &serde_json::Number) -> String {
    match number.as_f64() {
        Some(x) if number.is_f64() => float_repr(x),
        _ => number.to_string(),
    }
}

/// Python's `json.dumps(value, sort_keys=True)`, the tie-break of the record order.
fn dumps(value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => number_repr(n),
        Value::String(s) => {
            let mut out = String::from('"');
            for c in s.chars() {
                match c {
                    '"' => out += "\\\"",
                    '\\' => out += "\\\\",
                    '\n' => out += "\\n",
                    '\r' => out += "\\r",
                    '\t' => out += "\\t",
                    '\u{8}' => out += "\\b",
                    '\u{c}' => out += "\\f",
                    ' '..='~' => out.push(c),
                    _ => {
                        let mut units = [0u16; 2];
                        for unit in c.encode_utf16(&mut units) {
                            out += &format!("\\u{unit:04x}");
                        }
                    }
                }
            }
            out + "\""
        }
        Value::Array(items) => format!("[{}]", items.iter().map(dumps).collect::<Vec<_>>().join(", ")),
        // serde_json's map is ordered by key, as sort_keys orders them.
        Value::Object(map) => {
            let items: Vec<String> = map.iter().map(|(k, v)| format!("{}: {}", dumps(&Value::String(k.clone())), dumps(v))).collect();
            format!("{{{}}}", items.join(", "))
        }
    }
}

/// Python's `repr()` of a parsed JSON value, for the keys and the printed diffs.
fn repr(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".into(),
        Some(Value::Bool(true)) => "True".into(),
        Some(Value::Bool(false)) => "False".into(),
        Some(Value::Number(n)) => number_repr(n),
        Some(Value::String(s)) => {
            let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
            let mut out = String::from(quote);
            for c in s.chars() {
                match c {
                    '\\' => out += "\\\\",
                    '\n' => out += "\\n",
                    '\r' => out += "\\r",
                    '\t' => out += "\\t",
                    c if c == quote => {
                        out.push('\\');
                        out.push(c);
                    }
                    c if (c as u32) < 0x20 || c == '\u{7f}' => out += &format!("\\x{:02x}", c as u32),
                    c => out.push(c),
                }
            }
            out.push(quote);
            out
        }
        Some(Value::Array(items)) => format!("[{}]", items.iter().map(|item| repr(Some(item))).collect::<Vec<_>>().join(", ")),
        Some(Value::Object(map)) => {
            let items: Vec<String> = map.iter().map(|(k, v)| format!("{}: {}", repr(Some(&Value::String(k.clone()))), repr(Some(v)))).collect();
            format!("{{{}}}", items.join(", "))
        }
    }
}

/// A Python tuple's `str()`.
fn tuple_repr(items: &[Option<&Value>]) -> String {
    format!("({})", items.iter().map(|item| repr(*item)).collect::<Vec<_>>().join(", "))
}

/// Python equality of parsed JSON: numbers by value (with `True == 1`), and a
/// missing field equals `null`.
fn same(a: Option<&Value>, b: Option<&Value>) -> bool {
    let a = a.filter(|value| !value.is_null());
    let b = b.filter(|value| !value.is_null());
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => equal(a, b),
        _ => false,
    }
}

fn equal(a: &Value, b: &Value) -> bool {
    let numeric = |value: &Value| match value {
        Value::Bool(b) => Some(serde_json::Number::from(u8::from(*b))),
        Value::Number(n) => Some(n.clone()),
        _ => None,
    };
    match (a, b) {
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::Number(_) | Value::Bool(_), Value::Number(_) | Value::Bool(_)) => {
            let (a, b) = (numeric(a).expect("number"), numeric(b).expect("number"));
            match (a.as_i128(), b.as_i128()) {
                (Some(a), Some(b)) => a == b,
                _ => a.as_f64() == b.as_f64(),
            }
        }
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Array(a), Value::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(a, b)| equal(a, b)),
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len() && a.iter().all(|(key, value)| b.get(key).is_some_and(|other| equal(value, other)))
        }
        (Value::Null, Value::Null) => true,
        _ => false,
    }
}

/// The key records are matched by, as the `str()` of Python's tuple.
fn record_key(kind: &str, record: &Record) -> String {
    if kind == "x509" {
        let tag = Value::String("x509".into());
        return tuple_repr(&[Some(&tag), record.get("fingerprint")]);
    }
    tuple_repr(&["id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"].map(|field| record.get(field)))
}

fn group_sorted(kind: &str, records: Vec<Record>) -> BTreeMap<String, Vec<Record>> {
    let mut groups: BTreeMap<String, Vec<Record>> = BTreeMap::new();
    for record in records {
        groups.entry(record_key(kind, &record)).or_default().push(record);
    }
    for records in groups.values_mut() {
        let order = |record: &Record| {
            let ts = record.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
            (ts, dumps(&Value::Object(record.clone())))
        };
        records.sort_by_cached_key(|record| {
            let (ts, text) = order(record);
            (OrderedF64(ts), text)
        });
    }
    groups
}

/// A time stamp ordered by `total_cmp`.
struct OrderedF64(f64);

impl PartialEq for OrderedF64 {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for OrderedF64 {}

impl PartialOrd for OrderedF64 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OrderedF64 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&other.0)
    }
}

/// `fnmatch` on POSIX: `*`, `?` and `[...]` (`[!...]` negates), case-sensitive.
fn fnmatch(name: &str, pattern: &str) -> bool {
    fn class(pattern: &[char], c: char) -> Option<(bool, usize)> {
        let mut i = 1;
        let negate = pattern.get(i) == Some(&'!');
        if negate {
            i += 1;
        }
        let mut found = false;
        let mut first = true;
        while i < pattern.len() && (first || pattern[i] != ']') {
            first = false;
            if pattern.get(i + 1) == Some(&'-') && pattern.get(i + 2).is_some_and(|&end| end != ']') {
                found |= pattern[i] <= c && c <= pattern[i + 2];
                i += 3;
            } else {
                found |= pattern[i] == c;
                i += 1;
            }
        }
        (i < pattern.len()).then_some((found != negate, i + 1))
    }
    fn matches(name: &[char], pattern: &[char]) -> bool {
        match pattern.first() {
            None => name.is_empty(),
            Some('*') => (0..=name.len()).any(|skip| matches(&name[skip..], &pattern[1..])),
            Some('?') => !name.is_empty() && matches(&name[1..], &pattern[1..]),
            Some('[') => match (name.first(), class(pattern, name.first().copied().unwrap_or('\0'))) {
                (Some(_), Some((hit, used))) => hit && matches(&name[1..], &pattern[used..]),
                // An unclosed bracket is a literal.
                (Some('['), None) => matches(&name[1..], &pattern[1..]),
                _ => false,
            },
            Some(&c) => name.first() == Some(&c) && matches(&name[1..], &pattern[1..]),
        }
    }
    let name: Vec<char> = name.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    matches(&name, &pattern)
}

fn strings(value: Option<&Value>) -> Vec<&str> {
    value.and_then(Value::as_array).map(|items| items.iter().filter_map(Value::as_str).collect()).unwrap_or_default()
}

fn in_list(value: Option<&Value>, list: Option<&Value>) -> bool {
    list.and_then(Value::as_array).is_some_and(|items| items.iter().any(|item| same(value, Some(item))))
}

fn when_matches(record: &Record, when: &Value) -> bool {
    if let Some(any) = when.get("any_of") {
        return any.as_array().is_some_and(|subs| subs.iter().any(|sub| when_matches(record, sub)));
    }
    if when.get("resp_p_in").is_some() && !in_list(record.get("id.resp_p"), when.get("resp_p_in")) {
        return false;
    }
    if let Some(condition) = when.get("field_in") {
        let field = condition["field"].as_str().unwrap_or_default();
        if !in_list(record.get(field), condition.get("values")) {
            return false;
        }
    }
    if let Some(condition) = when.get("field_prefix") {
        let field = condition["field"].as_str().unwrap_or_default();
        let prefix = condition["prefix"].as_str().unwrap_or_default();
        if !record.get(field).and_then(Value::as_str).is_some_and(|value| value.starts_with(prefix)) {
            return false;
        }
    }
    if let Some(fields) = when.get("field_absent")
        && strings(Some(fields)).iter().any(|field| record.get(*field).is_some_and(|value| !value.is_null()))
    {
        return false;
    }
    true
}

struct Register<'a> {
    entries: &'a [Value],
    profile: &'a str,
}

impl Register<'_> {
    fn profile_applies(&self, entry: &Value) -> bool {
        entry.get("profiles").is_none() || strings(entry.get("profiles")).contains(&self.profile)
    }

    fn field_suppressed(&self, log: &str, field: &str) -> Option<String> {
        for entry in self.entries {
            let id = || entry["id"].as_str().map(str::to_string);
            match entry["kind"].as_str() {
                Some("field") => {
                    let logs = strings(entry.get("logs"));
                    if self.profile_applies(entry) && (logs.is_empty() || logs.contains(&log)) && strings(entry.get("fields")).contains(&field) {
                        return id();
                    }
                }
                Some("field_pattern") if self.profile_applies(entry) && fnmatch(field, entry["pattern"].as_str().unwrap_or_default()) => {
                    return id();
                }
                Some("field_prefix") => {
                    let prefix = entry["prefix"].as_str().unwrap_or("\0");
                    if field.starts_with(prefix) && self.profile_applies(entry) {
                        return id();
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn missing_suppressed(&self, log: &str, side: &str, record: &Record) -> Option<String> {
        for entry in self.entries {
            if entry["kind"] != "missing_record" || entry["side"] != side || !self.profile_applies(entry) {
                continue;
            }
            if entry.get("log").is_some_and(|value| !value.is_null() && value != log) {
                continue;
            }
            let when = entry.get("when").cloned().unwrap_or_else(|| json!({}));
            if when_matches(record, &when) {
                return entry["id"].as_str().map(str::to_string);
            }
        }
        None
    }
}

pub struct Options<'a> {
    pub zeek_dir: &'a Path,
    pub pqsee_dir: &'a Path,
    pub register: Option<&'a Path>,
    pub profile: &'a str,
    pub report: Option<&'a Path>,
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
}

fn diff(log: &str, key: &str, field: &str, zeek: Value, pqsee: Value, register: Option<String>) -> Value {
    json!({"log": log, "key": key, "field": field, "zeek": zeek, "pqsee": pqsee, "register": register})
}

/// Compares one capture's logs. Returns whether every diff is registered.
pub fn compare(options: &Options) -> Result<bool, String> {
    let register = match options.register {
        Some(path) => read_json(path)?.get("entries").and_then(Value::as_array).cloned().unwrap_or_default(),
        None => Vec::new(),
    };
    let register = Register { entries: &register, profile: options.profile };
    let mut used = BTreeSet::new();
    let mut diffs = Vec::new();
    let mut counts = Map::new();
    // Fingerprints of certificates whose ssl record is missing on the pqsee
    // side under a register entry (STARTTLS in the default profile, DTLS, ...).
    // Their x509 records are missing for the same reason and inherit the entry:
    // x509.log has no connection fields to key a condition on, but the ssl
    // record names the chain.
    let mut cert_cascade: HashMap<String, String> = HashMap::new();
    for kind in KINDS {
        let zeek_records = load_zeek(options.zeek_dir, kind)?;
        let pqsee_records = load_pqsee(options.pqsee_dir, kind)?;
        counts.insert(kind.into(), json!({"zeek": zeek_records.len(), "pqsee": pqsee_records.len()}));
        let mut zeek_groups = group_sorted(kind, zeek_records);
        let mut pqsee_groups = group_sorted(kind, pqsee_records);
        let keys: BTreeSet<String> = zeek_groups.keys().chain(pqsee_groups.keys()).cloned().collect();
        for key in keys {
            let zlist = zeek_groups.remove(&key).unwrap_or_default();
            let plist = pqsee_groups.remove(&key).unwrap_or_default();
            let paired = zlist.len().min(plist.len());
            for (zr, pr) in zlist.iter().zip(&plist) {
                let fields: BTreeSet<&String> = zr.keys().chain(pr.keys()).collect();
                for field in fields {
                    if same(zr.get(field), pr.get(field)) {
                        continue;
                    }
                    if let Some(id) = register.field_suppressed(kind, field) {
                        used.insert(id);
                        continue;
                    }
                    let value = |record: &Record| record.get(field).cloned().unwrap_or(Value::Null);
                    diffs.push(diff(kind, &key, field, value(zr), value(pr), None));
                }
            }
            for zr in &zlist[paired..] {
                let mut id = register.missing_suppressed(kind, "pqsee", zr);
                if id.is_none() && kind == "x509" {
                    id = zr.get("fingerprint").and_then(Value::as_str).and_then(|fp| cert_cascade.get(fp)).cloned();
                }
                if let Some(id) = &id {
                    used.insert(id.clone());
                    if kind == "ssl" {
                        for field in ["cert_chain_fps", "client_cert_chain_fps"] {
                            for fp in strings(zr.get(field)) {
                                cert_cascade.insert(fp.to_string(), id.clone());
                            }
                        }
                    }
                }
                diffs.push(diff(kind, &key, "(record)", "present".into(), "missing".into(), id));
            }
            for pr in &plist[paired..] {
                let id = register.missing_suppressed(kind, "zeek", pr);
                if let Some(id) = &id {
                    used.insert(id.clone());
                }
                diffs.push(diff(kind, &key, "(record)", "missing".into(), "present".into(), id));
            }
        }
    }
    let unregistered = diffs.iter().filter(|d| d["register"].is_null()).count();
    let verdict = if unregistered == 0 { "PASS" } else { "FAIL" };
    let report = json!({
        "profile": options.profile,
        "counts": counts,
        "diffs": diffs,
        "unregistered": unregistered,
        "used_register_entries": used,
        "verdict": verdict,
    });
    if let Some(path) = options.report {
        let text = serde_json::to_string_pretty(&report).expect("serializable report") + "\n";
        std::fs::write(path, text).map_err(|error| format!("{}: {error}", path.display()))?;
    }
    for d in &diffs {
        let tag = d["register"].as_str().unwrap_or("UNREGISTERED");
        println!(
            "[{tag}] {} {} {}: zeek={} pqsee={}",
            d["log"].as_str().unwrap_or_default(),
            d["key"].as_str().unwrap_or_default(),
            d["field"].as_str().unwrap_or_default(),
            repr(Some(&d["zeek"])),
            repr(Some(&d["pqsee"]))
        );
    }
    let summary: Vec<String> = KINDS
        .iter()
        .map(|kind| format!("'{kind}': {{'zeek': {}, 'pqsee': {}}}", counts[*kind]["zeek"], counts[*kind]["pqsee"]))
        .collect();
    let used: Vec<String> = used.iter().map(|id| format!("'{id}'")).collect();
    println!("{verdict}: {{{}}} unregistered={unregistered} register_used=[{}]", summary.join(", "), used.join(", "));
    Ok(unregistered == 0)
}

/// The register entries that apply to the profile and tier and suppressed
/// nothing in any report of the tier.
pub fn stale(results: &Path, register: &Path, profile: &str, tier: &str) -> Result<Vec<String>, String> {
    let entries = read_json(register)?.get("entries").and_then(Value::as_array).cloned().unwrap_or_default();
    let scoped = |entry: &Value, name: &str, value: &str| entry.get(name).is_none() || strings(entry.get(name)).contains(&value);
    let applicable: BTreeSet<String> = entries
        .iter()
        .filter(|entry| scoped(entry, "profiles", profile) && scoped(entry, "tiers", tier))
        .filter_map(|entry| entry["id"].as_str().map(str::to_string))
        .collect();
    let mut used = BTreeSet::new();
    let reports = std::fs::read_dir(results).map_err(|error| format!("{}: {error}", results.display()))?;
    for path in reports.flatten().map(|entry| entry.path()).filter(|path| path.extension().is_some_and(|ext| ext == "json")) {
        used.extend(strings(read_json(&path)?.get("used_register_entries")).into_iter().map(str::to_string));
    }
    Ok(applicable.difference(&used).cloned().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_formats() {
        assert_eq!(float_repr(1765497541.00025), "1765497541.00025");
        assert_eq!(float_repr(1765497541.0), "1765497541.0");
        assert_eq!(float_repr(1e16), "1e+16");
        assert_eq!(float_repr(1e-5), "1e-05");
        let record = json!({"ts": 1.5, "b": [1, "é\n"], "a": null, "c": true});
        assert_eq!(dumps(&record), r#"{"a": null, "b": [1, "\u00e9\n"], "c": true, "ts": 1.5}"#);
        let (host, port) = (json!("10.0.0.1"), json!(443));
        assert_eq!(tuple_repr(&[Some(&host), Some(&port), None]), "('10.0.0.1', 443, None)");
        assert_eq!(repr(Some(&json!("it's"))), r#""it's""#);
    }

    #[test]
    fn python_equality() {
        assert!(same(Some(&json!(1)), Some(&json!(1.0))));
        assert!(same(Some(&json!(true)), Some(&json!(1))));
        assert!(same(None, Some(&Value::Null)));
        assert!(!same(Some(&json!("1")), Some(&json!(1))));
        assert!(same(Some(&json!({"a": [1, 2.0]})), Some(&json!({"a": [1.0, 2]}))));
        assert!(!same(Some(&json!([1, 2])), Some(&json!([2, 1]))));
    }

    #[test]
    fn glob_patterns() {
        assert!(fnmatch("orig_fuids", "*_fuids"));
        assert!(fnmatch("a1", "a[0-9]"));
        assert!(!fnmatch("ab", "a[!b]"));
        assert!(fnmatch("a?", "a[?]"));
        assert!(!fnmatch("uid", "*_fuids"));
    }

    #[test]
    fn each_kind_of_suppression_keeps_to_its_profiles() {
        let entries = [
            json!({"id": "a", "kind": "field", "fields": ["uid"], "profiles": ["default"]}),
            json!({"id": "b", "kind": "field_pattern", "pattern": "*_fuids", "profiles": ["default"]}),
            json!({"id": "c", "kind": "field_prefix", "prefix": "pqsee.", "profiles": ["default"]}),
            json!({"id": "d", "kind": "field", "fields": ["ts"]}),
        ];
        for (profile, found) in [("default", [Some("a"), Some("b"), Some("c"), Some("d")]), ("extended", [None, None, None, Some("d")])] {
            let register = Register { entries: &entries, profile };
            let ids = ["uid", "orig_fuids", "pqsee.x", "ts"].map(|field| register.field_suppressed("ssl", field));
            assert_eq!(ids.each_ref().map(|id| id.as_deref()), found, "{profile}");
        }
    }

    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("pqsee-zeek-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn gzip(path: &Path, text: &str) {
        use std::io::Write;
        let mut out = flate2::write::GzEncoder::new(std::fs::File::create(path).unwrap(), flate2::Compression::default());
        out.write_all(text.as_bytes()).unwrap();
        out.finish().unwrap();
    }

    #[test]
    fn registered_diffs_pass_and_cascade_to_certificates() {
        let dir = temp("compare");
        let (zeek, pqsee) = (dir.join("zeek"), dir.join("pqsee"));
        std::fs::create_dir_all(&zeek).unwrap();
        std::fs::create_dir_all(pqsee.join("2026-12-11")).unwrap();
        let conn = r#""id.orig_h":"10.0.0.1","id.orig_p":40000,"id.resp_h":"10.0.0.2""#;
        std::fs::write(
            zeek.join("ssl.log"),
            format!(
                "#fields\n{{\"ts\":1.0,\"uid\":\"Ca\",{conn},\"id.resp_p\":443,\"version\":\"TLSv13\"}}\n\
                 {{\"ts\":2.0,\"uid\":\"Cb\",{conn},\"id.resp_p\":25,\"cert_chain_fps\":[\"f1\"]}}\n"
            ),
        )
        .unwrap();
        std::fs::write(zeek.join("x509.log"), "{\"ts\":2.0,\"fingerprint\":\"f1\"}\n").unwrap();
        gzip(
            &pqsee.join("2026-12-11").join(if cfg!(windows) { "ssl.00_00_00-01_00_00.log.gz" } else { "ssl.00:00:00-01:00:00.log.gz" }),
            &format!("{{\"ts\":1.0,\"uid\":\"Cz\",{conn},\"id.resp_p\":443,\"version\":\"TLSv13\"}}\n"),
        );
        let register = dir.join("register.json");
        std::fs::write(
            &register,
            r#"{"entries": [
                {"id": "KD-uid", "kind": "field", "fields": ["uid"]},
                {"id": "KD-starttls", "kind": "missing_record", "log": "ssl", "side": "pqsee", "when": {"resp_p_in": [25]}, "profiles": ["default"]},
                {"id": "KD-unused", "kind": "field_prefix", "prefix": "pqsee.", "profiles": ["extended"]},
                {"id": "KD-custom", "kind": "field", "fields": ["x"], "tiers": ["custom"]}
            ]}"#,
        )
        .unwrap();
        let results = dir.join("results");
        std::fs::create_dir_all(&results).unwrap();
        let report = results.join("capture.json");
        let options = Options { zeek_dir: &zeek, pqsee_dir: &pqsee, register: Some(&register), profile: "default", report: Some(&report) };
        assert!(compare(&options).unwrap());
        let written = read_json(&report).unwrap();
        assert_eq!(written["used_register_entries"], json!(["KD-starttls", "KD-uid"]));
        assert_eq!(written["counts"]["x509"], json!({"zeek": 1, "pqsee": 0}));
        assert_eq!(written["verdict"], "PASS");
        assert_eq!(stale(&results, &register, "default", "smoke").unwrap(), Vec::<String>::new());
        assert_eq!(stale(&results, &register, "default", "custom").unwrap(), ["KD-custom"]);
        assert_eq!(stale(&results, &register, "extended", "smoke").unwrap(), ["KD-unused"]);
        // Without the register, the uid and the missing records are unregistered.
        let options = Options { register: None, report: None, ..options };
        assert!(!compare(&options).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
