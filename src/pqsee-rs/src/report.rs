//! Write public counts. Only catalog labels, protocol fields, dates and counts reach CSVs.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::Path;

use crate::analyze::{Counts, OtherPqc};
use crate::catalog::{Labels, CATALOG, FAILED, MISSING};
use crate::pyfmt::{write_table, Cell};
use crate::row;
use crate::transition::{Priority, Verdict, NOT_CHECKED, RULES_DATE};

/// The transition priority of each algorithm. The other tables do not depend on it.
const TRANSITION_CSV: &str = "transition-status.csv";
const DAILY_HEADER: [&str; 9] = [
    "archive_date",
    "hours",
    "protocol",
    "measure",
    "log_records_in_scope",
    "records_with_algorithm",
    "pqc_records",
    "pqc_pct_of_records_with_algorithm",
    "pqsee_full_log_matches",
];
const TLS_HEADER: [&str; 9] = [
    "dimension",
    "value",
    "records",
    "established_false",
    "established_true",
    "with_recorded_group",
    "hybrid_group",
    "established_with_recorded_group",
    "established_with_hybrid_group",
];
const PQ_FIELDS: [&str; 5] = ["kex_alg", "host_key_alg", "curve", "certificate.key_alg", "certificate.sig_alg"];

fn unavailable(value: &str) -> bool {
    value == MISSING || value == FAILED
}

/// Returns the daily-adoption row and its PQC record count.
#[allow(clippy::too_many_arguments)]
fn daily_row<'a>(
    day: &str,
    n: &Counts,
    protocol: &str,
    measure: &str,
    hist: impl Iterator<Item = (&'a Vec<String>, &'a u64)>,
    index: usize,
    labels: &Labels,
    screen: Option<u64>,
) -> (Vec<Cell>, u64) {
    let (mut population, mut known, mut hybrid) = (0u64, 0u64, 0u64);
    for (key, count) in hist {
        population += count;
        if !unavailable(&key[index]) {
            known += count;
        }
        if labels.get(key[index].as_str()) == Some(&true) {
            hybrid += count;
        }
    }
    let percent = if known > 0 { format!("{:.6}", (100 * hybrid) as f64 / known as f64) } else { String::new() };
    let screen = screen.map_or(String::new(), |s| s.to_string());
    (row![day, n.hours, protocol, measure, population, known, hybrid, percent, screen], hybrid)
}

#[derive(Default)]
struct Outcome {
    records: u64,
    established_false: u64,
    established_true: u64,
    with_recorded_group: u64,
    hybrid_group: u64,
    established_with_recorded_group: u64,
    established_with_hybrid_group: u64,
}

pub fn publish(directory: &Path, daily: &BTreeMap<(String, String), Counts>, totals: &BTreeMap<String, Counts>) -> io::Result<()> {
    let catalog = &*CATALOG;
    let (mut daily_rows, mut host_rows) = (Vec::new(), Vec::new());
    let scopes = daily
        .iter()
        .map(|((day, proto), n)| (day.as_str(), proto.as_str(), n))
        .chain(totals.iter().map(|(proto, n)| ("TOTAL", proto.as_str(), n)));
    for (day, proto, n) in scopes {
        let hist = &n.algorithms;
        match proto {
            "ssl" => {
                let established = hist.iter().filter(|(key, _)| key[3] == "true");
                daily_rows.push(daily_row(day, n, "TLS", "hybrid_key_exchange", hist.iter(), 2, &catalog.curve, Some(n.screen)).0);
                daily_rows.push(
                    daily_row(day, n, "TLS", "hybrid_key_exchange_established_only", established, 2, &catalog.curve, None).0,
                );
            }
            "ssh" => {
                daily_rows.push(daily_row(day, n, "SSH", "hybrid_key_exchange", hist.iter(), 0, &catalog.kex_alg, Some(n.screen)).0);
                let (host, pq_host_records) = daily_row(day, n, "SSH", "host_key", hist.iter(), 1, &catalog.host_key_alg, None);
                daily_rows.push(host);
                host_rows.push(row![day, pq_host_records, n.pq_host_with_hybrid, n.pq_host_with_address, n.responders.len()]);
            }
            _ => {
                daily_rows.push(daily_row(day, n, "X.509", "certificate_public_key", hist.iter(), 0, &catalog.cert_key_alg, None).0);
                daily_rows.push(
                    daily_row(day, n, "X.509", "certificate_signature", hist.iter(), 1, &catalog.cert_sig_alg, Some(n.screen)).0,
                );
            }
        }
    }
    write_table(&directory.join("daily-adoption.csv"), &DAILY_HEADER, daily_rows)?;
    write_table(
        &directory.join("ssh-host-key-summary.csv"),
        &["archive_date", "pqc_host_key_records", "with_hybrid_kex", "with_responder_address", "distinct_responder_addresses"],
        host_rows,
    )?;

    let fields: [(&str, &[(usize, &str)]); 3] = [
        ("ssl", &[(2, "curve"), (3, "established")]),
        ("ssh", &[(0, "kex_alg"), (1, "host_key_alg")]),
        ("x509", &[(0, "certificate.key_alg"), (1, "certificate.sig_alg")]),
    ];
    let mut alg_rows: Vec<(&str, &str, String, u64)> = Vec::new();
    for (proto, columns) in fields {
        let Some(total) = totals.get(proto) else { continue };
        for &(index, field) in columns {
            let mut counts: HashMap<&str, u64> = HashMap::new();
            for (key, n) in &total.algorithms {
                *counts.entry(key[index].as_str()).or_default() += n;
            }
            let mut counts: Vec<(&str, u64)> = counts.into_iter().collect();
            counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
            alg_rows.extend(counts.into_iter().map(|(value, n)| (proto, field, value.to_string(), n)));
        }
    }
    write_table(
        &directory.join("algorithm-totals.csv"),
        &["protocol_log", "field", "value", "records"],
        alg_rows.iter().map(|(proto, field, value, n)| row![*proto, *field, value.as_str(), *n]),
    )?;

    let mut transition_rows: Vec<(&str, &str, Verdict, u64)> = Vec::new();
    for (proto, columns) in fields {
        let Some(total) = totals.get(proto) else { continue };
        for &(_, field) in columns {
            let mut rows: Vec<_> = total.transition.iter().filter(|((f, _), _)| *f == field).map(|((_, v), n)| (proto, field, *v, *n)).collect();
            rows.sort_by(|a, b| a.2.priority.cmp(&b.2.priority).then(b.3.cmp(&a.3)).then(a.2.label.cmp(b.2.label)));
            transition_rows.extend(rows);
        }
    }
    write_table(
        &directory.join(TRANSITION_CSV),
        &["protocol_log", "field", "algorithm", "transition", "records", "rules_date"],
        transition_rows.iter().map(|(proto, field, v, n)| row![*proto, *field, v.label, v.priority.name(), *n, RULES_DATE]),
    )?;

    let mut pq_counts: BTreeMap<&str, HashMap<&str, u64>> = BTreeMap::new();
    for (_, field, value, count) in &alg_rows {
        if PQ_FIELDS.contains(field) && catalog.is_pq(field, value) {
            *pq_counts.entry(value.as_str()).or_default().entry(field).or_default() += count;
        }
    }
    let mut header = vec!["algorithm"];
    header.extend(PQ_FIELDS);
    write_table(
        &directory.join("pqc-algorithms.csv"),
        &header,
        pq_counts.iter().map(|(value, counts)| {
            let mut cells = row![*value];
            cells.extend(PQ_FIELDS.iter().map(|f| Cell::from(counts.get(f).copied().unwrap_or(0))));
            cells
        }),
    )?;

    let mut pairs: BTreeMap<(&str, &str, &str), [u64; 2]> = BTreeMap::new();
    let mut outcomes: HashMap<(&str, &str), Outcome> = HashMap::new();
    if let Some(ssl) = totals.get("ssl") {
        for (key, &count) in &ssl.algorithms {
            let (version, cipher, group, status) = (key[0].as_str(), key[1].as_str(), key[2].as_str(), key[3].as_str());
            let established = status == "true";
            pairs.entry((version, cipher, group)).or_default()[usize::from(established)] += count;
            let mut keys = vec![("cipher", cipher), ("curve", group), ("population", "all_tls_records")];
            if !unavailable(cipher) {
                keys.push(("population", "recorded_cipher"));
            }
            if !unavailable(group) {
                keys.push(("population", "recorded_group"));
            }
            for key in keys {
                let row = outcomes.entry(key).or_default();
                row.records += count;
                if established {
                    row.established_true += count;
                } else {
                    row.established_false += count;
                }
                if !unavailable(group) {
                    row.with_recorded_group += count;
                    if established {
                        row.established_with_recorded_group += count;
                    }
                }
                if catalog.curve.get(group) == Some(&true) {
                    row.hybrid_group += count;
                    if established {
                        row.established_with_hybrid_group += count;
                    }
                }
            }
        }
    }
    write_table(
        &directory.join("tls-cipher-group-pairs.csv"),
        &["zeek_version", "cipher_suite", "key_exchange_group", "records", "established_false", "established_true"],
        pairs.iter().map(|((v, c, g), [no, yes])| row![*v, *c, *g, no + yes, *no, *yes]),
    )?;
    let mut order: Vec<(&(&str, &str), &Outcome)> = outcomes.iter().collect();
    order.sort_by(|(a, ra), (b, rb)| a.0.cmp(b.0).then(rb.records.cmp(&ra.records)).then(a.1.cmp(b.1)));
    write_table(
        &directory.join("tls-handshake-outcomes.csv"),
        &TLS_HEADER,
        order.into_iter().map(|((dimension, value), r)| {
            row![
                *dimension,
                *value,
                r.records,
                r.established_false,
                r.established_true,
                r.with_recorded_group,
                r.hybrid_group,
                r.established_with_recorded_group,
                r.established_with_hybrid_group,
            ]
        }),
    )
}

/// Splits one CSV line as Python's `csv` module writes it.
pub(crate) fn csv_fields(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                chars.next();
                fields.last_mut().expect("field").push('"');
            }
            ('"', _) => quoted = !quoted,
            (',', false) => fields.push(String::new()),
            (c, _) => fields.last_mut().expect("field").push(c),
        }
    }
    fields
}

fn read_csv(path: &Path) -> io::Result<Vec<Vec<String>>> {
    let text = std::fs::read_to_string(path)?;
    Ok(text.lines().skip(1).filter(|l| !l.is_empty()).map(csv_fields).collect())
}

/// A plain-text PQC adoption summary of a published CSV directory, from the
/// TOTAL rows of daily-adoption.csv and the PQC labels in algorithm-totals.csv.
/// `clock` names the clock of the dates, such as " (UTC)"; `other` holds the records
/// that only `--extended` counts, from [`crate::analyze::Published`].
pub fn adoption_summary(directory: &Path, clock: &str, packets: bool, other: &OtherPqc) -> io::Result<String> {
    // (protocol, measure) -> (label, protocol log, field, unit)
    const MEASURES: [(&str, &str, &str, &str, &str, &str); 6] = [
        ("TLS", "hybrid_key_exchange", "TLS key exchange", "ssl", "curve", "connections"),
        ("TLS", "hybrid_key_exchange_established_only", "  completed handshakes only", "", "", "connections"),
        ("SSH", "hybrid_key_exchange", "SSH key exchange", "ssh", "kex_alg", "sessions"),
        ("SSH", "host_key", "SSH server host key", "ssh", "host_key_alg", "sessions"),
        ("X.509", "certificate_public_key", "X.509 certificate key", "x509", "certificate.key_alg", "certificates"),
        ("X.509", "certificate_signature", "X.509 certificate signature", "x509", "certificate.sig_alg", "certificates"),
    ];
    // Leave out a row that is cut short, such as the last one of a file copied in part.
    let mut daily = read_csv(&directory.join("daily-adoption.csv"))?;
    daily.retain(|row| row.len() >= 7);
    let algorithms = read_csv(&directory.join("algorithm-totals.csv"))?;
    let days: Vec<&str> = daily.iter().map(|r| r[0].as_str()).filter(|d| *d != "TOTAL").collect();
    let (Some(first), Some(last)) = (days.iter().min(), days.iter().max()) else {
        return Ok("No TLS, SSH or X.509 records were found, so there is no PQC adoption to report.\n".into());
    };
    let span = if first == last { (*first).to_string() } else { format!("{first} to {last}") };
    let mut text = format!("PQC adoption, {span}{clock}:\n");
    for (protocol, measure, label, log, field, unit) in MEASURES {
        let Some(row) = daily.iter().find(|r| r[0] == "TOTAL" && r[2] == protocol && r[3] == measure) else {
            continue;
        };
        let (known, pqc): (u64, u64) = (row[5].parse().unwrap_or(0), row[6].parse().unwrap_or(0));
        let share = if known == 0 { "    -".to_string() } else { format!("{:5.1}%", 100.0 * pqc as f64 / known as f64) };
        let mut seen: Vec<(u64, &str)> = algorithms
            .iter()
            .filter(|r| r.len() == 4 && r[0] == log && r[1] == field && CATALOG.is_pq(field, &r[2]))
            .map(|r| (r[3].parse().unwrap_or(0), r[2].as_str()))
            .collect();
        seen.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
        let mut names: Vec<String> = seen.iter().take(3).map(|(n, name)| format!("{name} {n}")).collect();
        if seen.len() > 3 {
            names.push(format!("+{} more", seen.len() - 3));
        }
        let counts = format!("{pqc} of {known} {unit}");
        text += format!("  {label:<29} {counts:<26} {share}  {}", names.join(", ")).trim_end();
        text.push('\n');
    }
    // PQSee logs a certificate of its captures once in 24 hours. Other logs count as they are.
    let certificates = if packets { "a certificate counts once in 24 hours" } else { "a certificate counts once for each log record" };
    text += &format!("Counts include only records that name an algorithm; {certificates}.\n");
    text += &other_pqc(other);
    text += &transition_summary(directory)?;
    Ok(text)
}

/// The labels of the summary are fixed, so that reports stay comparable. These lines say when the
/// identifier catalog of `--extended` has more post-quantum algorithms in the same logs.
fn other_pqc(other: &OtherPqc) -> String {
    let mut text = String::new();
    for (field, what) in [
        ("curve", "TLS key exchanges"),
        ("kex_alg", "SSH key exchanges"),
        ("host_key_alg", "SSH server host keys"),
        ("certificate.key_alg", "Certificate keys"),
        ("certificate.sig_alg", "Certificate signatures"),
    ] {
        let mut more: Vec<(u64, &str)> = other.iter().filter(|((f, _), _)| *f == field).map(|((_, name), n)| (*n, name.as_str())).collect();
        if more.is_empty() {
            continue;
        }
        more.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
        let total: u64 = more.iter().map(|(n, _)| n).sum();
        let mut names: Vec<String> = more.iter().take(3).map(|(n, name)| format!("{name} {n}")).collect();
        if more.len() > 3 {
            names.push(format!("+{} more", more.len() - 3));
        }
        text += &format!("{what} with other PQC identifiers, not counted above but counted by --extended: {total} ({}).\n", names.join(", "));
    }
    text
}

/// The transition priorities of a published directory, most urgent first.
/// Empty for a directory of an earlier release, which has no such table.
fn transition_summary(directory: &Path) -> io::Result<String> {
    let path = directory.join(TRANSITION_CSV);
    if !path.exists() {
        return Ok(String::new());
    }
    let rows = read_csv(&path)?;
    let kind = |field: &str| match field {
        "curve" => "TLS key exchange",
        "kex_alg" => "SSH key exchange",
        "host_key_alg" => "SSH host key",
        "certificate.key_alg" => "certificate key",
        _ => "certificate signature",
    };
    let mut text = String::new();
    for priority in Priority::ALL.into_iter().filter(|p| *p != Priority::Pqc) {
        let mut seen: Vec<(u64, &str, &str)> = rows
            .iter()
            .filter(|r| r.len() == 6 && r[3] == priority.name())
            .map(|r| (r[4].parse().unwrap_or(0), r[2].as_str(), kind(&r[1])))
            .collect();
        if seen.is_empty() {
            continue;
        }
        seen.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
        for (i, (n, label, kind)) in seen.iter().take(4).enumerate() {
            let title = if i == 0 { priority.title() } else { "" };
            text += &format!("  {title:<25} {kind:<22} {label} {n}\n");
        }
        if seen.len() > 4 {
            text += &format!("  {:<25} +{} more in {TRANSITION_CSV}\n", "", seen.len() - 4);
        }
    }
    if text.is_empty() {
        return Ok(text);
    }
    Ok(format!("\nTransition priority under the U.S. guidance (NIST, NSA, CISA) of {RULES_DATE}:\n{text}{NOT_CHECKED}\n"))
}

#[cfg(test)]
mod summary_tests {
    use super::*;

    #[test]
    fn csv_fields_follow_python_quoting() {
        assert_eq!(csv_fields("a,\"b,c\",\"d\"\"e\","), vec!["a", "b,c", "d\"e", ""]);
    }

    #[test]
    fn summary_reads_published_tables() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("daily-adoption.csv"),
            "h\n2025-01-02,1,TLS,hybrid_key_exchange,9,8,2,25.0,2\nTOTAL,1,TLS,hybrid_key_exchange,9,8,2,25.0,2\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("algorithm-totals.csv"),
            "h\nssl,curve,x25519,6\nssl,curve,X25519MLKEM768,2\n",
        )
        .unwrap();
        let text = adoption_summary(dir.path(), " (UTC)", true, &OtherPqc::new()).unwrap();
        assert!(text.starts_with("PQC adoption, 2025-01-02 (UTC):\n"), "{text}");
        assert!(text.contains("TLS key exchange              2 of 8 connections"), "{text}");
        assert!(text.contains(" 25.0%  X25519MLKEM768 2\n"), "{text}");
        assert!(!text.contains("not counted above"), "{text}");

        std::fs::write(
            dir.path().join("daily-adoption.csv"),
            "h\n2025-01-02,1,TLS,hybrid_key_exchange,9,8,2,25.0,2\nTOTAL,1,TLS,hybrid_key_exchange,9,8,2,25.0,2\nTOTAL,1\nTOTAL,1,SSH,host_key,3\n",
        )
        .unwrap();
        assert_eq!(adoption_summary(dir.path(), " (UTC)", true, &OtherPqc::new()).unwrap(), text, "rows cut short");

        let other = [(("curve", "unknown-12109 = Test"), 3), (("kex_alg", "a"), 1), (("kex_alg", "b"), 5), (("kex_alg", "c"), 1), (("kex_alg", "d"), 1)];
        let other: OtherPqc = other.map(|((field, name), n)| ((field, name.to_string()), n)).into();
        let text = adoption_summary(dir.path(), " (UTC)", true, &other).unwrap();
        assert!(text.contains("TLS key exchanges with other PQC identifiers, not counted above but counted by --extended: 3 (unknown-12109 = Test 3).\n"), "{text}");
        assert!(text.contains("--extended: 8 (b 5, a 1, c 1, +1 more).\n"), "{text}");
        assert!(!text.contains("Transition priority"), "an earlier release wrote no such table: {text}");

        std::fs::write(
            dir.path().join(TRANSITION_CSV),
            "h\nssl,curve,x25519,transition-quickly,6,d\nssl,curve,X25519MLKEM768,post-quantum,2,d\nx509,certificate.key_alg,DSA,mitigate-immediately,1,d\n",
        )
        .unwrap();
        let text = adoption_summary(dir.path(), " (UTC)", true, &OtherPqc::new()).unwrap();
        let at = |part: &str| text.find(part).unwrap_or_else(|| panic!("{part}: {text}"));
        assert!(at("Mitigate immediately") < at("DSA 1") && at("DSA 1") < at("Transition quickly") && at("Transition quickly") < at("x25519 6"));
        assert!(!text.contains("not counted above but counted by --extended: 1"), "{text}");
        assert!(text.matches("X25519MLKEM768 2").count() == 1 && text.ends_with(&format!("{NOT_CHECKED}\n")), "{text}");
    }
}

mod community;
#[cfg(not(windows))]
pub use community::system_curl;
pub use community::{
    Capture as CommunityCapture, Exported as CommunityReport, Location as CommunityLocation, export as write_community_pqc_adoption,
    host_fields as community_host_fields,
};
