//! Opt-in public report. Only allowlisted measures and coarse location leave this module.
use super::read_csv;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::{io, path::Path};

/// The coarse location of a community report, from IPinfo: city, region,
/// country and AS number. Never the IP address or host name.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Location {
    city: String,
    region: String,
    country: String,
    /// "AS38 University of Illinois": only the AS number is kept.
    #[serde(rename = "org")]
    organization: String,
    #[serde(skip)]
    asn: String,
}

/// The system's curl, by its full path: a privileged capture must not run
/// whatever comes first on the PATH.
#[cfg(not(windows))]
pub fn system_curl() -> &'static str {
    // The BSDs install packages under /usr/local or /usr/pkg. NixOS has no /usr/bin/curl.
    let places: &[&str] = if cfg!(any(target_os = "freebsd", target_os = "openbsd")) {
        &["/usr/local/bin/curl"]
    } else if cfg!(target_os = "netbsd") {
        &["/usr/pkg/bin/curl"]
    } else {
        &["/usr/bin/curl", "/run/current-system/sw/bin/curl"]
    };
    places.iter().find(|path| std::path::Path::new(path).exists()).unwrap_or(&places[0])
}

impl Location {
    fn parse(bytes: &[u8]) -> Option<Self> {
        // Deserialize only these fields. Never log the response or store the IP.
        let mut geo: Self = serde_json::from_slice(bytes).ok()?;
        geo.asn = asn(&geo.organization).unwrap_or_default();
        geo.organization.clear();
        let name = regex::Regex::new(r"^\p{L}[\p{L}\p{M}0-9 .'’()-]{0,79}$").unwrap();
        for field in [&mut geo.city, &mut geo.region] {
            if !name.is_match(field) {
                field.clear();
            }
        }
        if geo.country.len() != 2 || !geo.country.bytes().all(|c| c.is_ascii_uppercase()) {
            return None;
        }
        Some(geo)
    }

    /// Ask IPinfo, which sees the public IP address, for the location.
    pub fn lookup() -> Option<Self> {
        #[cfg(windows)]
        let curl =
            std::path::PathBuf::from(std::env::var_os("SystemRoot")?).join("System32/curl.exe");
        #[cfg(not(windows))]
        let curl = system_curl();
        let output = std::process::Command::new(curl)
            .args([
                "-q",
                "--fail",
                "--silent",
                "--max-time",
                "5",
                "--max-filesize",
                "16384",
                "https://ipinfo.io/json",
            ])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        Self::parse(&output.stdout)
    }
}

/// "AS38" from IPinfo's "AS38 University of Illinois", without the name.
fn asn(organization: &str) -> Option<String> {
    let digits = organization.strip_prefix("AS")?.split(' ').next()?;
    let number: u32 = digits.parse().ok().filter(|&n| n > 0)?;
    (digits == number.to_string()).then(|| format!("AS{number}"))
}

/// What the community files say about the capture besides the algorithm counts.
#[derive(Clone, Debug, Default)]
pub struct Capture {
    pub os_version: String,
    pub kernel: String,
    pub cpu: String,
    pub link_speed_mbps: Option<u64>,
    pub seconds: u64,
    pub traffic: Option<crate::capture::Summary>,
    /// The contributor's own note, for example the kind of network.
    pub note: String,
    /// A location looked up before the capture, so that the live view shows
    /// what the report says. Without one, the report looks it up itself.
    pub location: Option<Location>,
    /// The TLS and X.509 records by label, from [`crate::analyze::Published`]. The tables lack the
    /// algorithms without a name in the log, which the metadata counts by their numbers and OIDs.
    pub labels: Option<crate::analyze::MeasureLabels>,
}

/// What a community report says about the machine and its network, as the
/// report writes it: OS, kernel, AS number, location, CPU and link speed.
pub fn host_fields(capture: &Capture) -> crate::capture::ReportedHost {
    let location = capture.location.clone().unwrap_or_default();
    let place = [&location.city, &location.region, &location.country]
        .into_iter()
        .filter(|part| !part.is_empty())
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    crate::capture::ReportedHost {
        os: os_version(&capture.os_version),
        kernel: tidy(&capture.kernel, KERNEL_CHARS, 120),
        asn: location.asn,
        location: place,
        cpu: tidy(&capture.cpu, KERNEL_CHARS, 120),
        link: link_speed(capture).map(|speed| format!("{speed} Mbit/s")).unwrap_or_default(),
    }
}

/// The characters the community validator accepts in the kernel and CPU.
const KERNEL_CHARS: &str = " ._()/;:+@-";

/// The link speed in Mbit/s, when it is plausible.
fn link_speed(capture: &Capture) -> Option<u64> {
    capture.link_speed_mbps.filter(|&n| (1..100_000_000).contains(&n))
}

/// The saved report and its metadata, with their contents for review.
pub struct Exported {
    pub report: std::path::PathBuf,
    pub csv: String,
    pub metadata: std::path::PathBuf,
    pub metadata_csv: String,
}

/// `text` limited to the characters the community validator accepts: commas
/// become semicolons, other characters are dropped, and the text starts with
/// a letter or digit so a spreadsheet never reads it as a formula.
fn tidy(text: &str, allowed: &str, max: usize) -> String {
    let kept: String = text
        .replace(',', ";")
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|&c| c.is_ascii_alphanumeric() || allowed.contains(c))
        .collect();
    let kept = kept.split(' ').filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
    let start = kept.find(|c: char| c.is_ascii_alphanumeric()).unwrap_or(kept.len());
    kept[start..].chars().take(max).collect::<String>().trim_end().to_string()
}

fn os_version(text: &str) -> String {
    let version = tidy(text, " ._()/+-", 60);
    if version.starts_with(|c: char| c.is_ascii_alphabetic()) { version } else { String::new() }
}

// The order is shared with the CSV header and the community validator.
const KINDS: [&str; 9] = [
    "kem",
    "hybrid-kem",
    "signature",
    "hybrid-signature",
    "composite-signature",
    "stateful-signature",
    "other-pqc",
    "classical",
    "unclassified",
];

// Only canonical names from compiled-in catalogs can reach the public CSV.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Algorithm {
    name: &'static str,
    family: &'static str,
    kind: &'static str,
    origin: &'static str,
    status: &'static str,
}

fn algorithm(field: &str, label: &str) -> Algorithm {
    if let Some(id) = crate::transition::identifier(field, label) {
        return Algorithm {
            name: &id.name,
            family: &id.family,
            kind: &id.kind,
            origin: &id.origin,
            status: &id.status,
        };
    }
    for line in include_str!("../../data/community-classical.csv")
        .lines()
        .skip(1)
    {
        let mut fields = line.split(',');
        let (Some(key), Some(name), Some(family)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if key == field && name == label {
            return Algorithm {
                name,
                family,
                kind: "classical",
                origin: "",
                status: "",
            };
        }
    }
    let kind = if crate::catalog::CATALOG.is_pq(field, label) {
        "other-pqc"
    } else {
        "unclassified"
    };
    Algorithm {
        name: "",
        family: "",
        kind,
        origin: "",
        status: "",
    }
}

#[derive(Default)]
struct Breakdown {
    counts: [u64; 9],
    algorithms: BTreeMap<Algorithm, u64>,
}

fn breakdown(directory: &Path, protocol: &str, measure: &str) -> io::Result<Breakdown> {
    let (file, field, field_col, label_col, count_col) = match (protocol, measure) {
        ("TLS", "hybrid_key_exchange_established_only") => {
            ("tls-handshake-outcomes.csv", "curve", 0, 1, 4)
        }
        ("TLS", _) => ("algorithm-totals.csv", "curve", 1, 2, 3),
        ("SSH", "host_key") => ("algorithm-totals.csv", "host_key_alg", 1, 2, 3),
        ("SSH", _) => ("algorithm-totals.csv", "kex_alg", 1, 2, 3),
        ("X.509", "certificate_public_key") => {
            ("algorithm-totals.csv", "certificate.key_alg", 1, 2, 3)
        }
        _ => ("algorithm-totals.csv", "certificate.sig_alg", 1, 2, 3),
    };
    let mut records = Vec::new();
    for row in read_csv(&directory.join(file))? {
        if row.len() <= count_col || row[field_col] != field {
            continue;
        }
        let n = row[count_col]
            .parse::<u64>()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        records.push((row[label_col].clone(), n));
    }
    kinds(field, records.iter().map(|(label, n)| (label.as_str(), *n)))
}

/// The records of one field by the kind of algorithm.
fn kinds<'a>(field: &str, records: impl Iterator<Item = (&'a str, u64)>) -> io::Result<Breakdown> {
    let mut result = Breakdown::default();
    for (label, n) in records {
        if super::unavailable(label) {
            continue;
        }
        let info = algorithm(field, label);
        let index = KINDS
            .iter()
            .position(|&k| k == info.kind)
            .ok_or(io::ErrorKind::InvalidData)?;
        if n == 0 {
            continue;
        }
        result.counts[index] = result.counts[index]
            .checked_add(n)
            .ok_or(io::ErrorKind::InvalidData)?;
        *result.algorithms.entry(info).or_default() += n;
    }
    Ok(result)
}

pub fn export(directory: &Path, capture: &Capture) -> io::Result<Option<Exported>> {
    write_report(directory, capture, || capture.location.clone().or_else(Location::lookup))
}

fn write_report(
    directory: &Path,
    capture: &Capture,
    lookup: impl FnOnce() -> Option<Location>,
) -> io::Result<Option<Exported>> {
    let seconds = capture.seconds;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    let mut rows = Vec::new();
    for row in read_csv(&directory.join("daily-adoption.csv"))? {
        if row.len() != super::DAILY_HEADER.len() || row[0] != "TOTAL" {
            continue;
        }
        let (protocol, measure) = (row[2].as_str(), row[3].as_str());
        if !matches!(
            (protocol, measure),
            (
                "TLS",
                "hybrid_key_exchange" | "hybrid_key_exchange_established_only"
            ) | ("SSH", "hybrid_key_exchange" | "host_key")
                | ("X.509", "certificate_public_key" | "certificate_signature")
        ) {
            continue;
        }
        let number = |s: &str| s.parse::<u64>().map_err(|_| io::ErrorKind::InvalidData);
        let (total, known, pqc) = (number(&row[4])?, number(&row[5])?, number(&row[6])?);
        if pqc > known || known > total {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if total == 0 {
            continue;
        }
        // SSH has a measure of the same name as TLS, and its log has names only.
        let labels = capture.labels.as_ref().filter(|_| protocol != "SSH").and_then(|labels| labels.get(measure));
        let (known, Breakdown { counts, algorithms }) = match labels {
            Some(labels) => {
                let field = match measure {
                    "certificate_public_key" => "certificate.key_alg",
                    "certificate_signature" => "certificate.sig_alg",
                    _ => "curve",
                };
                let found = kinds(field, labels.iter().map(|(label, n)| (label.as_str(), *n)))?;
                (found.counts.iter().sum(), found)
            }
            None => (known, breakdown(directory, protocol, measure)?),
        };
        if known > total {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if counts.iter().map(|&n| u128::from(n)).sum::<u128>() != u128::from(known) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // Numeric group IDs can be recognized by the full identifier catalog
        // even when the legacy Zeek summary has no corresponding label.
        let pqc: u64 = counts[..7].iter().sum();
        let detail = counts.map(|n| n.to_string()).join(",");
        let pct = if known == 0 {
            String::new()
        } else {
            format!("{:.6}", 100.0 * pqc as f64 / known as f64)
        };
        rows.push(format!(
            "{protocol},{measure},{total},{known},{pqc},{pct},{detail},,,,,,,"
        ));
        // Leave all thirteen measure totals empty on detail rows to prevent double counting.
        for (info, records) in algorithms {
            let percentage = 100.0 * records as f64 / known as f64;
            rows.push(format!(
                "{protocol},{measure},{},{},{},{},{},{},{records},{percentage:.6}",
                ",".repeat(12),
                info.name,
                info.family,
                info.kind,
                info.origin,
                info.status
            ));
        }
    }
    if rows.is_empty() {
        return Ok(None);
    }
    let geo = lookup().unwrap_or_else(|| {
        eprintln!("IPinfo lookup unavailable. Leaving city, state, country and ASN blank.");
        Location::default()
    });
    let mut csv = String::from(concat!(
        "pqsee_version,os,os_version,duration_seconds,city,state,country,asn,link_speed_mbps,protocol,measure,",
        "log_records_in_scope,records_with_algorithm,pqc_records,pqc_pct_of_records_with_algorithm,",
        "kem,hybrid_kem,signature,hybrid_signature,composite_signature,stateful_signature,",
        "other_pqc,classical,unclassified,",
        "algorithm_name,algorithm_family,algorithm_type,algorithm_origin,standardization_status,",
        "algorithm_records,algorithm_percentage\n"
    ));
    let version = os_version(&capture.os_version);
    let speed = link_speed(capture).map(|n| n.to_string()).unwrap_or_default();
    for row in rows {
        csv.push_str(&format!(
            "{},{},{version},{seconds},{},{},{},{},{speed},{row}\n",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            geo.city,
            geo.region,
            geo.country,
            geo.asn,
        ));
    }
    let hash = format!("{:x}", Sha256::digest(csv.as_bytes()));
    let path = directory.join(format!("community-pqc-adoption-{}.csv", &hash[..16]));
    // A capture run via sudo must leave a report the invoking user can read.
    std::fs::File::create_new(&path)?.write_all(csv.as_bytes())?;
    let metadata_csv = metadata(directory, capture, &version, &geo.asn, &speed)?;
    let metadata = directory.join(format!("community-pqc-adoption-{}-metadata.csv", &hash[..16]));
    std::fs::File::create_new(&metadata)?.write_all(metadata_csv.as_bytes())?;
    Ok(Some(Exported { report: path, csv, metadata, metadata_csv }))
}

/// The capture's metadata as section,field,value rows: the machine, the
/// traffic, the extended offered and in-use shares, the origins and
/// endorsements of the PQC records, and the contributor's note.
fn metadata(directory: &Path, capture: &Capture, version: &str, asn: &str, speed: &str) -> io::Result<String> {
    let mut csv = String::from("section,field,value\n");
    let mut row = |section: &str, field: &str, value: &str| csv.push_str(&format!("{section},{field},{value}\n"));
    let date = jiff::Timestamp::now().strftime("%Y-%m-%d").to_string();
    for (field, value) in [
        ("pqsee_version", env!("CARGO_PKG_VERSION").to_string()),
        ("os", std::env::consts::OS.to_string()),
        ("os_version", version.to_string()),
        ("kernel", tidy(&capture.kernel, KERNEL_CHARS, 120)),
        ("cpu", tidy(&capture.cpu, KERNEL_CHARS, 120)),
        ("link_speed_mbps", speed.to_string()),
        ("asn", asn.to_string()),
        ("duration_seconds", capture.seconds.to_string()),
        ("capture_date", date),
    ] {
        row("capture", field, &value);
    }
    if let Some(t) = &capture.traffic {
        use crate::capture::dated::Kind;
        for (field, value) in [
            ("packets", t.packets),
            ("bytes", t.bytes),
            ("parsed_bytes", t.parsed_bytes),
            ("tcp_segments", t.tcp_segments),
            ("udp_datagrams", t.udp_datagrams),
            ("tunneled", t.tunneled),
            ("other_packets", t.undecoded),
            ("connections", t.connections),
            ("ssl_records", t.records.of(Kind::Ssl)),
            ("ssh_records", t.records.of(Kind::Ssh)),
            ("x509_records", t.records.of(Kind::X509)),
            ("dnssec_records", t.records.of(Kind::Dnssec)),
        ] {
            row("traffic", field, &value.to_string());
        }
    }
    // IKEv2 and WireGuard are left out, here and in the traffic counts: the intake service rejects a report with
    // a field that it does not know, so the service has to accept them first.
    let protocol = |p: &str| matches!(p, "TLS" | "SSH" | "X.509" | "DNSSEC" | "QUIC");
    let measure = regex::Regex::new(r"^[a-z][a-z0-9_]{0,59}$").unwrap();
    let role = |r: &str| matches!(r, "in_use" | "offered");
    let number = |s: &str| s.parse::<u64>().ok();
    // Extended mode: PQC records of the records that carry each field, from
    // the TOTAL rows over all days.
    let mut shares: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    if let Ok(rows) = read_csv(&directory.join("extended-adoption.csv")) {
        for r in rows.iter().filter(|r| r.len() >= 7 && r[0] == "TOTAL") {
            let (Some(with), Some(pqc)) = (number(&r[5]), number(&r[6])) else { continue };
            if with > 0 && pqc <= with && protocol(&r[1]) && measure.is_match(&r[2]) && role(&r[3]) {
                let entry = shares.entry(format!("{}.{}.{}", r[1], r[2], r[3])).or_default();
                *entry = (entry.0 + pqc, entry.1 + with);
            }
        }
    }
    for (field, (pqc, with)) in shares {
        row("extended", &field, &format!("{pqc}/{with}"));
    }
    let group = regex::Regex::new(r"^[A-Za-z][A-Za-z0-9 _-]{0,39}$").unwrap();
    let mut groups: BTreeMap<(String, String), u64> = BTreeMap::new();
    if let Ok(rows) = read_csv(&directory.join("extended-origins.csv")) {
        for r in rows.iter().filter(|r| r.len() >= 6) {
            let Some(pqc) = number(&r[5]).filter(|&n| n > 0) else { continue };
            if matches!(r[0].as_str(), "origin" | "endorsed_by") && group.is_match(&r[1]) && protocol(&r[2]) && measure.is_match(&r[3]) && role(&r[4]) {
                *groups.entry((r[0].clone(), format!("{}.{}.{}.{}", r[1], r[2], r[3], r[4]))).or_default() += pqc;
            }
        }
    }
    for ((section, field), pqc) in groups {
        row(&section, &field, &pqc.to_string());
    }
    row("note", "note", &tidy(&capture.note, " ._()/;:'?!+@-", 200));
    Ok(csv)
}

#[test]
fn community_pqc_adoption_only_exports_allowlisted_totals_and_recomputes_percentages() {
    let dir = tempfile::tempdir().unwrap();
    let daily = dir.path().join("daily-adoption.csv");
    std::fs::write(
        &daily,
        "header\n2026-01-01,1,TLS,hybrid_key_exchange,3,2,1,50,1\nTOTAL,1,SSH,secret,3,2,1,,\n",
    )
    .unwrap();
    assert!(
        write_report(dir.path(), &Capture { seconds: 30, ..Capture::default() }, || unreachable!())
            .unwrap()
            .is_none()
    );
    std::fs::write(&daily, "header\nTOTAL,1,TLS,hybrid_key_exchange,3,2,1,secret,secret\nTOTAL,1,SSH,host_key,1,0,0,,\n").unwrap();
    std::fs::write(dir.path().join("algorithm-totals.csv"),
        "protocol_log,field,value,records\nssl,curve,X25519MLKEM768,1\nssl,curve,x25519,1\nssl,curve,(missing),1\nssh,host_key_alg,(missing),1\n").unwrap();
    let mut records = crate::capture::dated::Ledger::new();
    for _ in 0..52 {
        assert!(records.admit(crate::capture::dated::Kind::Ssl, crate::capture::dated::DatedTime::new(0)).is_some());
    }
    let capture = Capture {
        os_version: "macOS 26.7.3".into(),
        kernel: "Darwin 25.6.0".into(),
        cpu: "aarch64, 12 logical CPUs, Apple M4 Pro".into(),
        link_speed_mbps: Some(1000),
        seconds: 30,
        traffic: Some(crate::capture::Summary { packets: 2119, bytes: 1_840_200, parsed_bytes: 61_440, tcp_segments: 1992, connections: 103, records, ..Default::default() }),
        note: "=campus Wi-Fi, building 2\nsecond line".into(),
        location: None,
        labels: None,
    };
    let exported = write_report(dir.path(), &capture, || Location::parse(
        r#"{"city":"Montréal","region":"Quebec","country":"CA","ip":"192.0.2.1","hostname":"secret","org":"AS38 University of Illinois"}"#.as_bytes()
    )).unwrap().unwrap();
    let csv = std::fs::read_to_string(&exported.report).unwrap();
    assert_eq!(csv, exported.csv);
    assert_eq!(csv.lines().count(), 5);
    assert!(csv.starts_with("pqsee_version,os,os_version,duration_seconds,city,state,country,asn,link_speed_mbps,protocol,"));
    assert!(csv.contains(
        ",macOS 26.7.3,30,Montréal,Quebec,CA,AS38,1000,TLS,hybrid_key_exchange,3,2,1,50.000000,0,1,0,0,0,0,0,1,0,,,,,,,\n"
    ));
    assert!(csv.ends_with(",30,Montréal,Quebec,CA,AS38,1000,SSH,host_key,1,0,0,,0,0,0,0,0,0,0,0,0,,,,,,,\n"));
    assert!(csv.lines().all(|line| line.split(',').count() == 31));
    assert!(!csv.contains("University") && !exported.metadata_csv.contains("University"));
    // The metadata shares the report's ID and describes the machine and the traffic.
    let name = exported.report.file_name().unwrap().to_str().unwrap().replace(".csv", "-metadata.csv");
    assert_eq!(exported.metadata.file_name().unwrap().to_str().unwrap(), name);
    let meta = std::fs::read_to_string(&exported.metadata).unwrap();
    assert_eq!(meta, exported.metadata_csv);
    for line in [
        "section,field,value", "capture,os_version,macOS 26.7.3", "capture,kernel,Darwin 25.6.0",
        "capture,cpu,aarch64; 12 logical CPUs; Apple M4 Pro", "capture,link_speed_mbps,1000", "capture,asn,AS38",
        "capture,duration_seconds,30", "traffic,packets,2119", "traffic,bytes,1840200", "traffic,parsed_bytes,61440", "traffic,connections,103", "traffic,ssl_records,52",
        "note,note,campus Wi-Fi; building 2 second line",
    ] {
        assert!(meta.lines().any(|l| l == line), "{line}\n{meta}");
    }
    assert!(meta.lines().all(|line| line.split(',').count() == 3), "{meta}");
    assert!(csv.contains(",X25519MLKEM768,ML-KEM,hybrid-kem,NIST,standard,1,50.000000"));
    assert!(csv.contains(",x25519,ECDH,classical,,,1,50.000000"));
    assert!(!csv.contains("secret"));
    assert!(!csv.contains("192.0.2.1"));
    std::fs::write(&daily, "header\nTOTAL,1,SSH,host_key,1,0,1,,\n").unwrap();
    assert!(write_report(dir.path(), &Capture { seconds: 30, ..Capture::default() }, || unreachable!()).is_err());
}

#[test]
fn rejects_untrusted_location_fields() {
    let geo =
        Location::parse(br#"{"city":"=SUM(A1)","region":"bad,field","country":"US"}"#).unwrap();
    assert!(geo.city.is_empty() && geo.region.is_empty());
    assert!(Location::parse(br#"{"country":"192.0.2.1"}"#).is_none());
    assert!(Location::parse(b"unavailable").is_none());
}

#[test]
fn distinguish_classical_unlisted_and_catalog_kinds() {
    let kind = |field: &str, label: &str| algorithm(field, label).kind;
    assert_eq!(
        algorithm("curve", "unknown-4588"),
        algorithm("curve", "X25519MLKEM768")
    );
    assert_eq!(algorithm("curve", "private-host").name, "");
    assert_eq!(kind("curve", "unknown-4588"), "hybrid-kem");
    assert_eq!(kind("curve", "MLKEM768"), "kem");
    assert_eq!(kind("curve", "unknown-65535"), "unclassified");
    assert_eq!(kind("curve", "(unlisted)"), "unclassified");
    assert_eq!(kind("kex_alg", "mlkem768x25519-sha256"), "hybrid-kem");
    assert_eq!(
        kind("host_key_alg", "ssh-mldsa44-ed25519"),
        "composite-signature"
    );
    assert_eq!(
        kind("certificate.key_alg", "2.16.840.1.101.3.4.3.17"),
        "signature"
    );
    assert_eq!(
        kind("certificate.sig_alg", "sha256WithRSAEncryption"),
        "classical"
    );
}

/// What the scan of a community report writes for a catalogued name still tells its kind, for each entry.
#[test]
fn each_catalogued_name_keeps_its_kind() {
    use crate::identifiers::{Catalog, Protocol};
    let mut checked = 0;
    for id in Catalog::builtin().entries() {
        // A wildcard row stands for the names and OIDs below it.
        let sample = id.value.replace('*', if id.protocol == Protocol::X509Oid { "1" } else { "x" });
        let (fields, value): (&[&'static str], _) = match id.protocol {
            Protocol::TlsGroup => (&["curve"], &id.name),
            Protocol::SshKex => (&["kex_alg"], &sample),
            Protocol::SshHostkey => (&["host_key_alg"], &sample),
            Protocol::X509Oid => (&["certificate.key_alg", "certificate.sig_alg"], &sample),
            _ => continue,
        };
        for (field, value) in fields.iter().flat_map(|field| [value].into_iter().chain(&id.aliases).map(move |value| (field, value))) {
            let label = crate::analyze::community_label(field, value);
            assert_eq!(algorithm(field, &label).kind, algorithm(field, value).kind, "{field} {value} as {label}");
            assert_ne!(algorithm(field, &label).kind, "unclassified", "{field} {value} as {label}");
            // The fixed labels alone decide the default counts, which the name must not change.
            let fixed = crate::analyze::summary_verdict(field, Some(value)) == crate::analyze::SummaryVerdict::Pqc;
            assert_eq!(crate::catalog::CATALOG.is_pq(field, &label), fixed, "{field} {value} as {label}");
            checked += 1;
        }
    }
    assert!(checked > 1200, "{checked}");
}

/// The report and its metadata agree on an algorithm that only the identifier catalog has.
#[test]
fn the_report_counts_what_its_metadata_counts() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let day = dir.path().join("logs/2026-12-30");
    std::fs::create_dir_all(&day).unwrap();
    let file = std::fs::File::create(day.join("ssh.10_00_00-11_00_00.log.gz")).unwrap();
    let mut log = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
    for (exchange, key) in [("bike-l1-sha512", "ssh-mayo2"), ("curve25519-sha256", "ssh-ed25519"), ("private@example.org", "ssh-ed25519")] {
        writeln!(log, r#"{{"ts":1798624800.0,"id.resp_h":"192.0.2.1","kex_alg":"{exchange}","host_key_alg":"{key}"}}"#).unwrap();
    }
    log.finish().unwrap();
    let file = std::fs::File::create(day.join("x509.10_00_00-11_00_00.log.gz")).unwrap();
    let mut log = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
    writeln!(log, r#"{{"ts":1798624800.0,"pqsee.key_alg_oid":"2.16.840.1.101.3.4.3.18","pqsee.sig_alg_oid":"1.2.840.113549.1.1.11"}}"#).unwrap();
    // As PQSee logs them: OpenSSL names the first, and the others only by an OID, of HAETAE and of no catalog.
    for (text, oid) in [("ML-DSA-65", "2.16.840.1.101.3.4.3.18"), ("", "1.3.6.1.4.1.22554.2.18.1"), ("", "1.2.643.99.1"), ("", ""), ("", "2.16.840.1.101.3.4.3.18")] {
        writeln!(log, r#"{{"ts":1798624800.0,"certificate.key_alg":"rsaEncryption","certificate.sig_alg":"{text}","pqsee.key_alg_oid":"1.2.840.113549.1.1.1","pqsee.sig_alg_oid":"{oid}"}}"#).unwrap();
    }
    log.finish().unwrap();
    let file = std::fs::File::create(day.join("ssl.10_00_00-11_00_00.log.gz")).unwrap();
    let mut log = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
    // The number of the group in place of its name, as PQSee and as Zeek's ssl-log-ext write it.
    for (group, established) in [(r#""pqsee.group":4588"#, true), (r#""server_key_share_group":4588"#, false), (r#""curve":"x25519""#, true), (r#""curve":"-""#, true), (r#""curve":"x25519mlkem768","server_key_share_group":4588"#, false)] {
        writeln!(log, r#"{{"ts":1798624800.0,{group},"established":{established}}}"#).unwrap();
    }
    log.finish().unwrap();
    let output = dir.path().join("out");
    let options = crate::analyze::Options {
        input: dir.path().join("logs"),
        output: Some(output.clone()),
        start: None,
        end: None,
        jobs: 1,
        enrich: false,
        min_count: 50,
        asn_tsv: None,
        extended: Some(crate::identifiers::Catalog::builtin()),
    };
    let Ok(published) = crate::analyze::run(&options) else { panic!() };
    let other = |field: &'static str, name: &str| published.other_pqc.get(&(field, name.to_string())).copied();
    assert_eq!(other("kex_alg", "bike-l1-sha512 (OQS)"), Some(1));
    assert_eq!(other("certificate.sig_alg", "haetae2 (Bouncy Castle)"), Some(1));
    // ML-DSA-65 counts above where the log has its name, and here where it has only the OID.
    assert_eq!(other("certificate.sig_alg", "ML-DSA-65"), Some(1));
    assert_eq!(other("certificate.key_alg", "ML-DSA-65"), Some(1));
    assert_eq!(other("curve", "X25519MLKEM768"), Some(3));
    let capture = Capture { labels: Some(published.labels), ..Capture::default() };
    let report = write_report(&output, &capture, || Some(Location::default())).unwrap().unwrap();
    assert!(report.csv.contains("SSH,hybrid_key_exchange,3,3,1,33.333333,1,0,"), "{}", report.csv);
    assert!(report.csv.contains("SSH,host_key,3,3,1,33.333333,"), "{}", report.csv);
    assert!(report.csv.contains(",bike-l1-sha512 (OQS),BIKE,kem,OQS,experimental,1,"), "{}", report.csv);
    assert!(report.csv.contains("X.509,certificate_signature,6,5,3,60.000000,"), "{}", report.csv);
    assert!(report.csv.contains("X.509,certificate_public_key,6,6,1,16.666667,"), "{}", report.csv);
    assert!(report.csv.contains("TLS,hybrid_key_exchange,5,4,3,75.000000,"), "{}", report.csv);
    assert!(report.csv.contains("TLS,hybrid_key_exchange_established_only,3,2,1,50.000000,"), "{}", report.csv);
    assert!(report.csv.contains(",haetae2 (Bouncy Castle),HAETAE,signature,Korea,"), "{}", report.csv);
    assert!(!report.csv.contains("private"));
    for line in ["extended,SSH.key_exchange.in_use,1/3", "extended,SSH.host_key.in_use,1/3", "extended,X.509.certificate_signature.in_use,3/5", "extended,X.509.certificate_public_key.in_use,1/6", "extended,TLS.key_exchange.in_use,3/4"] {
        assert!(report.metadata_csv.contains(line), "{line}\n{}", report.metadata_csv);
    }
    // The default counts stay those of the fixed labels.
    let daily = std::fs::read_to_string(output.join("daily-adoption.csv")).unwrap();
    assert!(daily.contains("TOTAL,1,SSH,hybrid_key_exchange,3,3,0,"), "{daily}");
    assert!(daily.contains("TOTAL,1,X.509,certificate_signature,6,1,1,"), "{daily}");
}

#[test]
fn completed_tls_uses_established_counts_only() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tls-handshake-outcomes.csv"),
        "dimension,value,records,established_false,established_true\ncurve,X25519MLKEM768,6,2,4\ncurve,x25519,5,2,3\ncurve,(unlisted),3,2,1\n").unwrap();
    assert_eq!(
        breakdown(dir.path(), "TLS", "hybrid_key_exchange_established_only")
            .unwrap()
            .counts,
        [0, 4, 0, 0, 0, 0, 0, 3, 1]
    );
}

#[test]
fn aggregate_aliases_and_never_export_unrecognized_labels() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("daily-adoption.csv"),
        "header\nTOTAL,1,TLS,hybrid_key_exchange,6,6,3,50,3\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("algorithm-totals.csv"),
        concat!(
            "protocol_log,field,value,records\n",
            "ssl,curve,X25519MLKEM768,2\nssl,curve,unknown-4588,1\n",
            "ssl,curve,private-label,1\nssl,curve,unknown-65535,2\n"
        ),
    )
    .unwrap();
    let csv = write_report(dir.path(), &Capture { seconds: 30, ..Capture::default() }, || Some(Location::default()))
        .unwrap()
        .unwrap()
        .csv;
    assert_eq!(csv.lines().count(), 4);
    assert!(csv.contains(",X25519MLKEM768,ML-KEM,hybrid-kem,NIST,standard,3,50.000000"));
    assert!(csv.contains(",,,unclassified,,,3,50.000000"));
    assert!(!csv.contains("private-label") && !csv.contains("unknown-"));
}

#[test]
fn asn_keeps_only_the_number() {
    assert_eq!(asn("AS38 University of Illinois").as_deref(), Some("AS38"));
    assert_eq!(asn("AS4294967295").as_deref(), Some("AS4294967295"));
    for bad in ["", "AS", "AS0", "AS038 x", "38 University", "AS4294967296", "AS1x"] {
        assert_eq!(asn(bad), None, "{bad}");
    }
    assert_eq!(os_version("=Windows NT 10.0.26100"), "Windows NT 10.0.26100");
    assert_eq!(os_version("12, odd"), "");
}

#[test]
fn metadata_sums_extended_shares_and_keeps_known_fields_only() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("extended-adoption.csv"), concat!(
        "archive_date,protocol,measure,role,log_records,records_with_value,pqc_records,pct,catalog\n",
        "2026-12-15,TLS,key_exchange,in_use,52,52,43,82.7,43\n2026-12-16,TLS,key_exchange,in_use,8,8,1,12.5,1\n",
        "TOTAL,TLS,key_exchange,in_use,60,60,44,73.3,44\n",
        "2026-12-15,TLS,client_groups,offered,52,52,49,94.2,49\nTOTAL,TLS,client_groups,offered,52,52,49,94.2,49\n",
        "TOTAL,DNSSEC,signature,in_use,0,0,0,,0\nTOTAL,Secret,=cmd,in_use,1,1,1,100,1\nTOTAL,IKEv2,key_exchange,in_use,1,1,1,100,1\n",
    )).unwrap();
    std::fs::write(dir.path().join("extended-origins.csv"), concat!(
        "grouping,value,protocol,measure,role,pqc_records,classical_records\n",
        "origin,NIST,TLS,key_exchange,in_use,43,0\nendorsed_by,CRYPTREC-draft,TLS,client_groups,offered,49,0\n",
        "origin,China,TLS,client_groups,offered,0,60\nkind,hybrid-kem,TLS,key_exchange,in_use,43,0\n",
    )).unwrap();
    let meta = metadata(dir.path(), &Capture::default(), "", "", "").unwrap();
    for line in ["extended,TLS.key_exchange.in_use,44/60", "extended,TLS.client_groups.offered,49/52",
                 "origin,NIST.TLS.key_exchange.in_use,43", "endorsed_by,CRYPTREC-draft.TLS.client_groups.offered,49",
                 "note,note,"] {
        assert!(meta.lines().any(|l| l == line), "{line}\n{meta}");
    }
    assert!(!meta.contains("Secret") && !meta.to_lowercase().contains("ike") && !meta.contains("DNSSEC") && !meta.contains("China") && !meta.contains("kind,"), "{meta}");
    assert!(!meta.contains("traffic,"), "{meta}");
}

#[test]
fn the_live_view_shows_the_host_fields_the_report_writes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("daily-adoption.csv"), "header\nTOTAL,1,TLS,hybrid_key_exchange,3,2,1,secret,secret\n").unwrap();
    std::fs::write(
        dir.path().join("algorithm-totals.csv"),
        "protocol_log,field,value,records\nssl,curve,X25519MLKEM768,1\nssl,curve,x25519,1\n",
    )
    .unwrap();
    let location = Location::parse(
        r#"{"city":"Montréal","region":"Quebec","country":"CA","ip":"192.0.2.1","hostname":"secret","org":"AS38 University of Illinois"}"#
            .as_bytes(),
    );
    let capture = Capture {
        os_version: "macOS 26.7.3".into(),
        kernel: "Darwin 25.6.0".into(),
        cpu: "aarch64, 12 logical CPUs, Apple M4 Pro".into(),
        link_speed_mbps: Some(1000),
        seconds: 30,
        location,
        ..Capture::default()
    };
    let fields = host_fields(&capture);
    let expected = crate::capture::ReportedHost {
        os: "macOS 26.7.3".into(),
        kernel: "Darwin 25.6.0".into(),
        asn: "AS38".into(),
        location: "Montréal, Quebec, CA".into(),
        cpu: "aarch64; 12 logical CPUs; Apple M4 Pro".into(),
        link: "1000 Mbit/s".into(),
    };
    assert_eq!(fields, expected);
    // The report uses the location looked up before the capture, without asking IPinfo again.
    let exported = export(dir.path(), &capture).unwrap().unwrap();
    let both = format!("{}{}", exported.csv, exported.metadata_csv);
    for field in ["macOS 26.7.3", "Darwin 25.6.0", "AS38", "Montréal,Quebec,CA", "aarch64; 12 logical CPUs; Apple M4 Pro", ",1000,"] {
        assert!(both.contains(field), "{field}");
    }
    assert!(!both.contains("192.0.2.1") && !both.contains("secret"));
    // A failed lookup leaves the location blank in the view and the report alike.
    let blank = Capture { location: Some(Location::default()), ..capture };
    assert_eq!(host_fields(&blank), crate::capture::ReportedHost { asn: String::new(), location: String::new(), ..expected });
}
