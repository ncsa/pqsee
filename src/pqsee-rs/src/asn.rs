//! Offline IPv4 → ASN lookup from an `ip2asn-v4.tsv` table.
//!
//! The first PQSee enricher used two loaders: one in C++ for TLS logs and one
//! in Python for SSH and X.509 logs. They parse the table and treat private
//! space differently, so both are kept to preserve published counts.
//! `CppTable` is the C++ loader and `PyTable` is the Python one.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use regex::Regex;

use crate::net;
use crate::pyfmt::{c_isspace, py_strip};

/// `OfflineASNLookup._classify_org`.
pub fn classify_org(org: &str) -> &'static str {
    let low = org.to_lowercase();
    let any = |words: &[&str]| words.iter().any(|w| low.contains(w));
    if any(&["university", "college", "esnet", "internet2", "oarnet", "national lab", "geant", "research"]) {
        "R&E"
    } else if any(&["cloudflare", "akamai", "fastly", "cdn"]) {
        "CDN"
    } else if any(&["google", "amazon", "microsoft", "apple", "github", "meta", "oracle"]) {
        "Cloud"
    } else {
        "Other"
    }
}

static EDU_ASN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b(",
        r"universit[a-z]*|college[s]?|polytechnic|institute of technology|tech(?:nical)? institute|",
        r"school of|schools|acad(?:emic|emy)|educat[a-z]*|higher ed|k-?12|",
        r"internet2|esnet|oarnet|cenic|merit|nysernet|kanren|morenet|wiscnet|",
        r"i-?light|flrnet|lonestar education|suny|cuny|calstate|ucop|ucsd|ucla|ucb|mit-gateways|",
        r"stanford|harvard|cornell|princeton|purdue|indiana university|michigan state|ohio state|",
        r"penn state|northwestern|uchicago|cmu|carnegie mellon|caltech|georgia tech|virginia tech|",
        r"texas a&m|utexas|unc|duke|nyu|columbia|yale|upenn|umich|umn|wisc|ucdavis|ucsf|",
        r"geant|jisc|surfnet|canarie|aarnet|cernet|sinet|kreonet|dfn|renater|garr|rediris|heanet|nordunet|",
        r"national lab[a-z]*|argonne|fermilab|ornl|lbl|nersc|bnl|slac|sdsc|tacc|ucar|ncar|psc|cern",
        r")\b",
    ))
    .unwrap()
});

static EDU_ASN_EXCLUDE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b(comcast|verizon|at&t|t-mobile|google|amazon|microsoft|apple|meta|facebook|cloudflare|akamai|",
        r"fastly|oracle|alibaba|tencent|bytedance|tiktok|netflix|spotify|digitalocean|linode|ovh|hetzner|",
        r"vultr|cogent|level3|lumen|gtt|zayo|ntt|telia|arelion|hurricane electric|zenlayer|pavlov)\b",
    ))
    .unwrap()
});

/// `enrich.is_edu_asn_org`.
pub fn is_edu_asn_org(org: &str) -> bool {
    EDU_ASN_RE.is_match(org) && !EDU_ASN_EXCLUDE_RE.is_match(org)
}

/// Built-in fallback ranges of a few large networks, used by the Python loader
/// (SSH) in a run without a table. TLS records have no fallback.
const BUILTIN_ASN_PREFIXES: [(&str, &str, &str, &str); 15] = [
    ("198.124.0.0/15", "AS293", "ESnet (Energy Sciences Network)", "R&E"),
    ("198.128.0.0/15", "AS293", "ESnet (Energy Sciences Network)", "R&E"),
    ("163.253.0.0/16", "AS11537", "Internet2", "R&E"),
    ("199.18.0.0/16", "AS3112", "OARNET", "R&E"),
    ("104.16.0.0/12", "AS13335", "Cloudflare", "CDN"),
    ("172.64.0.0/13", "AS13335", "Cloudflare", "CDN"),
    ("142.250.0.0/15", "AS15169", "Google LLC", "Cloud"),
    ("172.217.0.0/16", "AS15169", "Google LLC", "Cloud"),
    ("23.32.0.0/11", "AS20940", "Akamai Technologies", "CDN"),
    ("151.101.0.0/16", "AS54113", "Fastly", "CDN"),
    ("140.82.112.0/20", "AS36459", "GitHub", "Cloud"),
    ("13.64.0.0/11", "AS8075", "Microsoft Corporation", "Cloud"),
    ("20.0.0.0/11", "AS8075", "Microsoft Corporation", "Cloud"),
    ("52.0.0.0/11", "AS16509", "Amazon AWS", "Cloud"),
    ("54.0.0.0/11", "AS16509", "Amazon AWS", "Cloud"),
];

pub struct PyRange {
    start: u32,
    end: u32,
    pub asn: String,
    pub org: String,
    pub eco: &'static str,
    /// `is_edu_asn_org(org)`, computed only for `--edu-only` runs.
    pub edu: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PyLookup {
    /// IPv6 addresses are reported as ASN "IPv6".
    V6,
    Private,
    Unmapped,
    Range(usize),
}

/// The ASN lookup of the Python loader in the first enricher.
pub struct PyTable {
    ranges: Vec<PyRange>,
}

impl PyTable {
    pub fn empty() -> Self {
        PyTable { ranges: Vec::new() }
    }

    pub fn from_lines<'a>(lines: impl IntoIterator<Item = &'a str>, edu_only: bool) -> Self {
        let mut ranges = Vec::new();
        for line in lines {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 5 || parts[2] == "0" || parts[2] == "AS0" {
                continue;
            }
            let (Ok(start), Ok(end)) = (parts[0].parse::<Ipv4Addr>(), parts[1].parse::<Ipv4Addr>()) else { continue };
            let asn = if parts[2].starts_with("AS") { parts[2].to_string() } else { format!("AS{}", parts[2]) };
            let org = match py_strip(parts[4]) {
                "" => "Unknown".to_string(),
                org => org.to_string(),
            };
            let eco = classify_org(&org);
            ranges.push(PyRange { start: start.into(), end: end.into(), asn, org, eco, edu: false });
        }
        Self::sorted(ranges, edu_only)
    }

    /// The built-in ranges, for a run without a table. A table that the filters leave empty stays empty.
    pub fn builtin(edu_only: bool) -> Self {
        let ranges = BUILTIN_ASN_PREFIXES.map(|(cidr, asn, org, eco)| {
            let (address, prefix) = cidr.split_once('/').expect("CIDR");
            let start = u32::from(address.parse::<Ipv4Addr>().expect("IPv4 network"));
            let size: u32 = prefix.parse().expect("prefix length");
            let end = start | (u32::MAX >> size);
            PyRange { start, end, asn: asn.into(), org: org.into(), eco, edu: false }
        });
        Self::sorted(ranges.into(), edu_only)
    }

    fn sorted(mut ranges: Vec<PyRange>, edu_only: bool) -> Self {
        ranges.sort_by_key(|r| r.start);
        if edu_only {
            for range in &mut ranges {
                range.edu = is_edu_asn_org(&range.org);
            }
        }
        PyTable { ranges }
    }

    pub fn range(&self, index: usize) -> &PyRange {
        &self.ranges[index]
    }

    pub fn lookup(&self, ip: IpAddr) -> PyLookup {
        let IpAddr::V4(v4) = ip else { return PyLookup::V6 };
        if net::py_is_private_v4(v4) {
            return PyLookup::Private;
        }
        let value = u32::from(v4);
        let after = self.ranges.partition_point(|r| r.start <= value);
        match after.checked_sub(1) {
            Some(i) if value <= self.ranges[i].end => PyLookup::Range(i),
            _ => PyLookup::Unmapped,
        }
    }
}

pub struct CppRange {
    start: u32,
    end: u32,
    pub asn: u32,
    pub org: String,
}

/// The table loader and the lookup of the C++ loader in the first enricher.
pub struct CppTable {
    ranges: Vec<CppRange>,
}

/// `std::stoul` followed by a cast to `uint32_t`.
fn c_stoul_u32(text: &str) -> Option<u32> {
    let b = text.as_bytes();
    let mut i = b.iter().take_while(|c| c_isspace(**c)).count();
    let negative = b.get(i) == Some(&b'-');
    if matches!(b.get(i), Some(b'+' | b'-')) {
        i += 1;
    }
    let digits = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let mut value: u64 = 0;
    for c in &b[i..i + digits] {
        value = value.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
    }
    Some(if negative { value.wrapping_neg() } else { value } as u32)
}

impl CppTable {
    pub fn empty() -> Self {
        CppTable { ranges: Vec::new() }
    }

    pub fn from_lines<'a>(lines: impl IntoIterator<Item = &'a str>) -> Self {
        let mut ranges = Vec::new();
        for line in lines {
            let mut tabs = line.match_indices('\t').map(|(i, _)| i);
            let (Some(t1), Some(t2), Some(t3), Some(t4)) = (tabs.next(), tabs.next(), tabs.next(), tabs.next()) else {
                continue;
            };
            let Some(asn) = c_stoul_u32(&line[t2 + 1..t3]) else { continue };
            if asn == 0 {
                continue;
            }
            let (Some(start), Some(end)) = (net::inet_pton4(&line[..t1]), net::inet_pton4(&line[t1 + 1..t2])) else {
                continue;
            };
            let org = line[t4 + 1..].strip_suffix('\r').unwrap_or(&line[t4 + 1..]).to_string();
            ranges.push(CppRange { start, end, asn, org });
        }
        ranges.sort_by_key(|r| r.start);
        CppTable { ranges }
    }

    pub fn range(&self, index: usize) -> &CppRange {
        &self.ranges[index]
    }

    pub fn lookup(&self, ip: u32) -> Option<usize> {
        if self.ranges.is_empty() || net::cpp_is_private_v4(ip) {
            return None;
        }
        let after = self.ranges.partition_point(|r| r.start <= ip);
        let i = after.checked_sub(1)?;
        (ip <= self.ranges[i].end).then_some(i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: [&str; 4] = [
        "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.",
        "100.64.0.0\t100.64.255.255\t64496\tUS\t  Example University  ",
        "8.8.8.0\t8.8.8.255\tAS15169\tUS\tGOOGLE",
        "9.9.9.0\t9.9.9.255\t0\tUS\tNone",
    ];

    #[test]
    fn python_loader() {
        let table = PyTable::from_lines(TABLE, true);
        let PyLookup::Range(i) = table.lookup("100.64.1.1".parse().unwrap()) else { panic!() };
        assert_eq!((table.range(i).asn.as_str(), table.range(i).org.as_str()), ("AS64496", "Example University"));
        assert!(table.range(i).edu);
        let PyLookup::Range(i) = table.lookup("8.8.8.8".parse().unwrap()) else { panic!() };
        assert_eq!(table.range(i).asn, "AS15169");
        assert_eq!(table.lookup("9.9.9.9".parse().unwrap()), PyLookup::Unmapped);
        assert_eq!(table.lookup("10.1.1.1".parse().unwrap()), PyLookup::Private);
        assert_eq!(table.lookup("::1".parse().unwrap()), PyLookup::V6);
    }

    #[test]
    fn python_loader_falls_back_to_builtin_ranges() {
        let table = PyTable::builtin(false);
        let PyLookup::Range(i) = table.lookup("163.253.1.1".parse().unwrap()) else { panic!() };
        assert_eq!(table.range(i).asn, "AS11537");
        assert_eq!(table.range(i).eco, "R&E");
        // A table that the filters emptied names nothing.
        assert_eq!(PyTable::from_lines([], false).lookup("163.253.1.1".parse().unwrap()), PyLookup::Unmapped);
        // Shared address space belongs to no organization.
        assert_eq!(table.lookup("100.64.1.1".parse().unwrap()), PyLookup::Unmapped);
    }

    #[test]
    fn cpp_loader() {
        let table = CppTable::from_lines(TABLE);
        let i = table.lookup(u32::from("100.64.1.1".parse::<Ipv4Addr>().unwrap())).unwrap();
        assert_eq!((table.range(i).asn, table.range(i).org.as_str()), (64496, "  Example University  "));
        // "AS15169" is not a number for stoul, so that row is skipped.
        assert_eq!(table.lookup(u32::from("8.8.8.8".parse::<Ipv4Addr>().unwrap())), None);
        assert_eq!(c_stoul_u32(" 42x"), Some(42));
        assert_eq!(c_stoul_u32("-1"), Some(u32::MAX));
        assert_eq!(c_stoul_u32("99999999999999999999"), None);
    }

    #[test]
    fn edu_patterns() {
        assert!(is_edu_asn_org("EXAMPLE - Example University"));
        assert!(!is_edu_asn_org("GOOGLE - Google LLC research"));
        assert!(!is_edu_asn_org("IPv6 Network"));
    }
}
