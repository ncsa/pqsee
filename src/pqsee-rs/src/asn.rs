//! Offline IPv4 → ASN lookup from an `ip2asn-v4.tsv` table.
//!
//! The table follows the Python loader of the first PQSee enricher, which used it for
//! SSH. TLS had a loader in C++ that read fewer tables.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use regex::Regex;

use crate::net;
use crate::pyfmt::py_strip;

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

/// Gives all ranges of a number the name that most of its addresses have, so that a network which
/// the table spells in two ways is one row.
fn one_name_per_network(ranges: &mut [PyRange]) {
    let mut first: HashMap<&str, &str> = HashMap::new();
    let mut spelled: HashMap<String, BTreeMap<String, u64>> = HashMap::new();
    for range in &*ranges {
        if *first.entry(&range.asn).or_insert(&range.org) != range.org {
            spelled.entry(range.asn.clone()).or_default();
        }
    }
    if spelled.is_empty() {
        return;
    }
    for range in &*ranges {
        if let Some(names) = spelled.get_mut(&range.asn) {
            *names.entry(range.org.clone()).or_default() += range.addresses;
        }
    }
    for range in ranges {
        let Some(names) = spelled.get(&range.asn) else { continue };
        // The first in the alphabet of equally common names.
        if let Some((name, _)) = names.iter().rev().max_by_key(|(_, addresses)| **addresses) {
            range.org.clone_from(name);
            range.eco = classify_org(name);
        }
    }
}

/// The stretches of addresses that have one smallest row, and the range of that row. Of two equal rows the
/// later one counts. A row without a range names nobody, but it still hides what is around it.
fn places(rows: &[(u32, u32, Option<usize>)]) -> Vec<(u32, u32, usize)> {
    // Where each row starts, and the address after it.
    let mut edges: Vec<(u64, bool, usize)> = Vec::with_capacity(2 * rows.len());
    for (i, &(start, end, _)) in rows.iter().enumerate() {
        edges.extend([(u64::from(start), true, i), (u64::from(end) + 1, false, i)]);
    }
    edges.sort_unstable();
    let mut places: Vec<(u32, u32, usize)> = Vec::with_capacity(rows.len());
    let mut open = BTreeSet::new();
    for (n, &(at, starts, i)) in edges.iter().enumerate() {
        let key = (rows[i].1 - rows[i].0, Reverse(i));
        if starts { open.insert(key) } else { open.remove(&key) };
        let Some(&(next, ..)) = edges.get(n + 1).filter(|(next, ..)| *next > at) else { continue };
        let Some((_, Reverse(smallest))) = open.first() else { continue };
        if let Some(range) = rows[*smallest].2 {
            places.push((at as u32, (next - 1) as u32, range));
        }
    }
    places
}

pub struct PyRange {
    addresses: u64,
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
    /// The first and the last address of each stretch, in order, and its range: the smallest one that
    /// holds it, as a table can have a network inside that of its provider.
    places: Vec<(u32, u32, usize)>,
    /// Rows left out because their range, address or number makes no sense.
    pub damaged: usize,
}

impl PyTable {
    pub fn empty() -> Self {
        PyTable { ranges: Vec::new(), places: Vec::new(), damaged: 0 }
    }

    /// With `us_only`, only the ranges in the United States have a name. Others, and those of no
    /// network (0), still hide what is around them.
    pub fn from_lines<'a>(lines: impl IntoIterator<Item = &'a str>, edu_only: bool, us_only: bool) -> Self {
        let mut ranges = Vec::new();
        let mut rows = Vec::new();
        let mut damaged = 0;
        for line in lines {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            // A reversed range would hide the one before it.
            let row = (|| {
                let (start, end) = (parts[0].parse::<IpAddr>().ok()?, parts.get(1)?.parse::<IpAddr>().ok()?);
                let number = parts.get(2)?.trim();
                let number = number.strip_prefix("AS").unwrap_or(number).parse::<u32>().ok()?;
                (parts.len() >= 5 && start.is_ipv4() == end.is_ipv4() && start <= end).then_some((start, end, number))
            })();
            let Some((start, end, number)) = row else {
                damaged += 1;
                continue;
            };
            // A table can hold IPv6, which has no lookup.
            let (IpAddr::V4(start), IpAddr::V4(end)) = (start, end) else { continue };
            let (start, end) = (u32::from(start), u32::from(end));
            // Tables list unused addresses under 0.
            if number == 0 || us_only && py_strip(parts[3]).to_uppercase() != "US" {
                rows.push((start, end, None));
                continue;
            }
            let asn = format!("AS{number}");
            let org = match py_strip(parts[4]) {
                "" => "Unknown".to_string(),
                org => org.to_string(),
            };
            let eco = classify_org(&org);
            rows.push((start, end, Some(ranges.len())));
            ranges.push(PyRange { addresses: u64::from(end - start) + 1, asn, org, eco, edu: false });
        }
        PyTable { damaged, ..Self::of(ranges, &rows, edu_only) }
    }

    /// The built-in ranges, for a run without a table. A table that the filters leave empty stays empty.
    pub fn builtin(edu_only: bool) -> Self {
        let mut rows = Vec::new();
        let ranges = BUILTIN_ASN_PREFIXES.map(|(cidr, asn, org, eco)| {
            let (address, prefix) = cidr.split_once('/').expect("CIDR");
            let start = u32::from(address.parse::<Ipv4Addr>().expect("IPv4 network"));
            let size: u32 = prefix.parse().expect("prefix length");
            let end = start | (u32::MAX >> size);
            rows.push((start, end, Some(rows.len())));
            PyRange { addresses: u64::from(end - start) + 1, asn: asn.into(), org: org.into(), eco, edu: false }
        });
        Self::of(ranges.into(), &rows, edu_only)
    }

    fn of(mut ranges: Vec<PyRange>, rows: &[(u32, u32, Option<usize>)], edu_only: bool) -> Self {
        one_name_per_network(&mut ranges);
        if edu_only {
            for range in &mut ranges {
                range.edu = is_edu_asn_org(&range.org);
            }
        }
        let places = places(rows);
        PyTable { ranges, places, damaged: 0 }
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
        let after = self.places.partition_point(|(start, ..)| *start <= value);
        match after.checked_sub(1).map(|i| self.places[i]) {
            Some((_, end, range)) if value <= end => PyLookup::Range(range),
            _ => PyLookup::Unmapped,
        }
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
        let table = PyTable::from_lines(TABLE, true, false);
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
    fn a_network_has_one_name() {
        let rows = [
            "8.8.8.0\t8.8.8.255\t64512\tUS\tExample University",
            "8.8.9.0\t8.8.9.255\tAS64512\tUS\tEXAMPLE UNIVERSITY",
            "8.8.16.0\t8.8.31.255\t064512\tUS\tExample University",
            "9.9.9.0\t9.9.9.255\t64513\tUS\tb",
            "9.9.10.0\t9.9.10.255\t64513\tUS\ta",
        ];
        let table = PyTable::from_lines(rows, false, false);
        let names: Vec<_> = table.ranges.iter().map(|r| (r.asn.as_str(), r.org.as_str(), r.eco)).collect();
        assert_eq!(names[..3], [("AS64512", "Example University", "R&E"); 3]);
        assert_eq!(names[3..], [("AS64513", "a", "Other"); 2]);
    }

    #[test]
    fn the_smallest_range_names_an_address() {
        let rows = [
            "8.0.0.0\t8.255.255.255\t64512\tUS\tOuter",
            "8.8.0.0\t8.8.255.255\t64513\tCA\tInner",
            "8.8.8.0\t8.8.8.255\t64514\tUS\tInnermost",
            "8.0.0.0\t8.0.0.255\t64515\tUS\tSame start",
            "8.255.255.0\t9.0.0.255\t64516\tUS\tAcross the end",
            "11.0.0.0\t11.0.0.0\t64517\tUS\tFirst",
            "11.0.0.0\t11.0.0.0\t64518\tUS\tLater",
            "255.0.0.0\t255.255.255.255\t64519\tUS\tLast",
        ];
        for turn in 0..5 {
            let mut turned = rows;
            turned[..5].rotate_left(turn);
            for us_only in [false, true] {
                let table = PyTable::from_lines(turned, false, us_only);
                let asn = |ip: &str| match table.lookup(ip.parse().unwrap()) {
                    PyLookup::Range(i) => table.range(i).asn[2..].parse().unwrap(),
                    _ => 0,
                };
                // Another country inside a range of the United States is not in the United States.
                let inner = if us_only { 0 } else { 64513 };
                for (ip, number) in [("8.0.0.7", 64515), ("8.0.1.0", 64512), ("8.7.255.255", 64512), ("8.8.0.0", inner), ("8.8.8.8", 64514), ("8.8.9.0", inner),
                    ("8.9.0.0", 64512), ("8.255.255.1", 64516), ("9.0.0.255", 64516), ("9.0.1.0", 0), ("11.0.0.0", 64518), ("11.0.0.1", 0)] {
                    assert_eq!(asn(ip), number, "{ip}, turn {turn}, US {us_only}");
                }
                assert_eq!(table.places.last().unwrap().1, u32::MAX);
            }
        }
    }

    #[test]
    fn the_later_of_two_equal_rows_counts_with_each_filter() {
        let row = |number: u32, country: &str| format!("8.8.8.0\t8.8.8.255\t{number}\t{country}\tExample");
        let (us, ca, none) = (row(64512, "US"), row(64513, "CA"), row(0, "None"));
        let asn = |rows: &[&String], us_only: bool| {
            let outer = "8.0.0.0\t8.255.255.255\t64514\tUS\tOuter";
            let table = PyTable::from_lines(rows.iter().map(|row| row.as_str()).chain([outer]), false, us_only);
            // Beside the smaller range, the larger one counts.
            assert!(matches!(table.lookup("8.8.9.0".parse().unwrap()), PyLookup::Range(i) if table.range(i).asn == "AS64514"));
            match table.lookup("8.8.8.8".parse().unwrap()) {
                PyLookup::Range(i) => table.range(i).asn[2..].parse().unwrap(),
                _ => 0,
            }
        };
        // Without the filter, and with it.
        for (rows, all, filtered) in [
            (&[&us, &ca][..], 64513, 0),
            (&[&ca, &us], 64512, 64512),
            (&[&us, &none], 0, 0),
            (&[&none, &us], 64512, 64512),
            (&[&none], 0, 0),
        ] {
            assert_eq!((asn(rows, false), asn(rows, true)), (all, filtered), "{rows:?}");
        }
    }

    #[test]
    fn rows_that_make_no_sense_are_left_out() {
        let good = "8.8.0.0\t8.8.255.255\tAS64512\tUS\tExample";
        let fine = [good, "# comment", "", "9.0.0.0\t9.0.0.255\t0\tNone\tNot routed", "2001:db8::\t2001:db8::ff\t64512\tUS\tExample"];
        let bad = [
            "8.8.8.0\t8.8.7.0\t64513\tUS\tReversed",
            "8.8.8.0\t8.8.8.255\tASAS64513\tUS\tTwo prefixes",
            "8.8.8.0\t2001:db8::\t64513\tUS\tMixed",
            "8.8.8.0\t8.8.8.255\t64513",
            "8.8.8\t8.8.8.255\t64513\tUS\tShort",
        ];
        let table = PyTable::from_lines(fine.into_iter().chain(bad), false, false);
        assert_eq!((table.ranges.len(), table.damaged), (1, bad.len()));
        assert_eq!(table.lookup("8.8.8.8".parse().unwrap()), PyLookup::Range(0));
    }

    #[test]
    fn python_loader_falls_back_to_builtin_ranges() {
        let table = PyTable::builtin(false);
        let PyLookup::Range(i) = table.lookup("163.253.1.1".parse().unwrap()) else { panic!() };
        assert_eq!(table.range(i).asn, "AS11537");
        assert_eq!(table.range(i).eco, "R&E");
        // A table that the filters emptied names nothing.
        assert_eq!(PyTable::from_lines([], false, false).lookup("163.253.1.1".parse().unwrap()), PyLookup::Unmapped);
        // Shared address space belongs to no organization.
        assert_eq!(table.lookup("100.64.1.1".parse().unwrap()), PyLookup::Unmapped);
    }

    #[test]
    fn edu_patterns() {
        assert!(is_edu_asn_org("EXAMPLE - Example University"));
        assert!(!is_edu_asn_org("GOOGLE - Google LLC research"));
        assert!(!is_edu_asn_org("IPv6 Network"));
    }
}
