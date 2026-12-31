//! Reads pcap and pcapng captures without Zeek and writes ssl, ssh and
//! x509 logs as hourly JSON archives that `pqsee analyze` and
//! `pqsee enrich` read. By default the logs are PQSee's own (`Native`);
//! `--zeek 9` selects the log schema and analyzer behavior of Zeek 9
//! instead, for 1:1 compatibility; see [`ZeekVersion`].
//!
//! The pipeline mirrors Zeek's: [`decode`] strips link layers and tunnels,
//! [`tcp`] tracks and reassembles connections and attaches analyzers by port
//! or by Zeek's dynamic protocol detection signatures, and [`tls`] and
//! [`ssh`] port Zeek's binpac grammars and base scripts.

pub mod decode;
mod dns;
pub(crate) mod ike;
pub mod dtoa;
pub mod live;
pub mod livestats;
pub mod tui;
mod system_info;
pub use system_info::{Host, Link, Medium, ReportedHost, SystemInfo, link_speed_mbps, os_version};
#[cfg(test)]
use system_info::short_model as system_info_short_model;
pub mod json;
mod oid_names;
pub mod pcap;
mod quic;
// Verus and ReFlex check these modules as written, so their lints are
// allowed here instead of rewriting the checked code.
#[allow(clippy::len_zero)]
mod quicpn;
mod quicsalt;
mod ssh;
mod tcp;
mod der;
#[allow(dead_code, clippy::question_mark)]
mod bounded;
#[allow(clippy::wrong_self_convention)]
mod connection;
#[allow(clippy::manual_range_contains)]
pub mod dated;
mod ikewire;
mod negotiation;
mod dnsside;
#[allow(clippy::ptr_arg, clippy::question_mark)]
mod fragments;
mod expandlabel;
mod dnsheader;
#[allow(clippy::question_mark)]
mod dnsname;
#[allow(clippy::question_mark)]
mod handshake;
#[allow(clippy::type_complexity)]
mod kexinit;
#[allow(dead_code)]
mod record;
mod sshpacket;
#[allow(clippy::type_complexity)]
mod tlsbody;
mod varint;
#[allow(dead_code, clippy::collapsible_if, clippy::collapsible_match, clippy::chunks_exact_to_as_chunks)]
pub(crate) mod tls;
mod udp;
mod writer;
pub mod x509;
mod zeek_names;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use dated::{DatedTime, Kind, Ledger};
use json::JsonLine;

/// Whose logs the capture parser reproduces: PQSee's own (`Native`, the
/// default), or those of Zeek 9 (`--zeek 9`), blind spots
/// included. Compatibility mode also matches Zeek where Zeek sees less
/// than the wire offers: no SSH authentication inference, host key or
/// reply parsing for key exchanges binpac does not know (FrodoKEM under
/// Zeek 9.0.2); no `certificate.key_type` for ML-KEM keys; and no certificate at all when OpenSSL's strict
/// DER decoder rejects it, such as a non-minimal serial INTEGER.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ZeekVersion {
    /// PQSee's own output: the fresh parser's best reading of the wire,
    /// with the newest naming and no Zeek blind spots. This is the
    /// default; `--zeek 9` opts into compatibility.
    #[default]
    Native,
    V9,
}

impl ZeekVersion {
    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "native" | "pqsee" => Ok(ZeekVersion::Native),
            _ => match text.trim_start_matches(['v', 'V']).split('.').next() {
                Some("9") => Ok(ZeekVersion::V9),
                _ => Err(format!("unsupported Zeek version {text:?}; use 9 or native")),
            },
        }
    }

    /// Compatibility personalities reproduce a Zeek release's logs
    /// exactly, blind spots included. Native follows the newer
    /// behavior everywhere the releases differ, plus PQSee's own
    /// superset (parse every key exchange reply, name ML-KEM keys,
    /// accept non-canonical DER serials, infer SSH authentication
    /// for key exchanges Zeek does not know).
    pub(crate) fn is_compat(self) -> bool {
        self != ZeekVersion::Native
    }
}

impl fmt::Display for ZeekVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ZeekVersion::Native => "native",
            ZeekVersion::V9 => "9",
        })
    }
}

/// An IP network in CIDR form.
#[derive(Clone, Copy, Debug)]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (address, prefix) = text.split_once('/').unwrap_or((text, ""));
        let address: IpAddr = address.parse().map_err(|_| format!("invalid network {text:?}"))?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        let prefix = if prefix.is_empty() { max } else { prefix.parse().map_err(|_| format!("invalid network {text:?}"))? };
        if prefix > max {
            return Err(format!("invalid network {text:?}"));
        }
        Ok(Network { address, prefix })
    }

    fn contains(&self, address: IpAddr) -> bool {
        let (a, b, max) = match (self.address, address) {
            (IpAddr::V4(n), IpAddr::V4(a)) => (u128::from(u32::from(n)), u128::from(u32::from(a)), 32),
            (IpAddr::V6(n), IpAddr::V6(a)) => (u128::from(n), u128::from(a), 128),
            _ => return false,
        };
        let shift = max - u32::from(self.prefix);
        shift >= max || (a >> shift) == (b >> shift)
    }

    /// True when `networks` is empty or holds either address.
    pub(crate) fn wanted(networks: &[Network], src: IpAddr, dst: IpAddr) -> bool {
        networks.is_empty() || networks.iter().any(|n| n.contains(src) || n.contains(dst))
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

/// Site::private_address_space, which Zeek treats as local by default.
const PRIVATE_NETWORKS: &[&str] = &[
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/24", "239.0.0.0/8", "240.0.0.0/4", "255.255.255.255/32",
    "2002:0000::/24", "2002:0a00::/24", "2002:6440::/26", "2002:7f00::/24", "2002:a9fe::/32", "2002:ac10::/28",
    "2002:c000::/40", "2002:c000:0200::/40", "2002:c0a8::/32", "2002:c612::/31", "2002:c633:6400::/40",
    "2002:cb00:7100::/40", "2002:e000::/40", "2002:ef00::/24", "2002:f000::/20", "2002:ffff:ffff::/48",
    "::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:2::/48", "2001:db8::/32", "fc00::/7",
    "fe80::/10", "fec0::/10",
];

pub struct Options {
    pub zeek: ZeekVersion,
    /// Networks that count as local for ssh.log's `direction`, in addition
    /// to the private address space.
    pub local_networks: Vec<Network>,
    /// `--cidr`: when not empty, only packets to or from these networks reach
    /// TCP reassembly and the parsers. The others are counted and skipped.
    pub only: Vec<Network>,
    pub features: Features,
    /// The most connections tracked at once, TCP and QUIC each. A busy mirror
    /// port opens connections faster than idle ones time out; past this, the
    /// least recently active one ends early, as if it had timed out.
    pub max_connections: usize,
    /// `--lite`: hold back far fewer bytes, for a router or a small machine.
    pub lite: bool,
}

/// A 64-bit counter shared between threads, with a lock where the processor has none.
#[cfg(not(target_has_atomic = "64"))]
use portable_atomic::AtomicU64;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;

/// `Options::max_connections` unless the user chooses another limit.
pub const MAX_CONNECTIONS: usize = 1_000_000;

/// `Options::max_connections` with `--lite`, about 12 MB for TCP and for QUIC
/// if every connection stops in the middle of its handshake.
pub const LITE_CONNECTIONS: usize = 5_000;

/// Output beyond Zeek's default logs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features {
    /// The ssl.log fields of Zeek's optional `policy/protocols/ssl/ssl-log-ext`.
    pub ssl_log_ext: bool,
    /// What pqsee parses beyond Zeek: `pqsee.*` fields, STARTTLS,
    /// connections seen without their SYN, and SSH offers.
    /// Implies `ssl_log_ext`.
    pub extended: bool,
}

impl Features {
    pub fn extended() -> Self {
        Features { ssl_log_ext: true, extended: true }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub packets: u64,
    pub tcp_segments: u64,
    pub udp_datagrams: u64,
    pub tunneled: u64,
    /// IP fragments read, and the datagrams rebuilt from them.
    pub fragments: u64,
    pub reassembled: u64,
    pub undecoded: u64,
    pub connections: u64,
    /// The records written, by log. Only extended mode has DNSSEC records.
    pub records: Ledger,
    pub files: u64,
    /// Captured bytes of all packets.
    pub bytes: u64,
    /// Bytes handed to the TLS, SSH, QUIC and DNS parsers, after reassembly:
    /// handshakes and the first bytes of connections read to find them.
    pub parsed_bytes: u64,
    /// Connections ended before their timeout to stay under the limit of
    /// connections tracked at once.
    pub closed_early: u64,
    /// TCP streams given up to stay under the memory budget for out-of-order data.
    pub streams_cut: u64,
    /// Packets skipped because neither address is in the `--cidr` networks.
    pub outside: u64,
    /// Captures that ended in a damaged or cut-off packet, with the reason.
    /// Their packets up to that point are kept, as Zeek does.
    pub damaged: Vec<String>,
    /// Packets left out because their time is not in the years 1 to 9999.
    pub undated: u64,
    /// Packets left out because the capture has no time for them.
    pub untimed: u64,
    /// Why a live capture ended before its limit or a stop. The records before that are kept.
    pub live_failure: Option<String>,
}

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [ssl, ssh, x509, dnssec, ike] = [Kind::Ssl, Kind::Ssh, Kind::X509, Kind::Dnssec, Kind::Ike].map(|kind| self.records.of(kind));
        let udp = if self.udp_datagrams > 0 { format!(", {} UDP", self.udp_datagrams) } else { String::new() };
        let fragments = if self.fragments > 0 {
            format!(", {} IP fragments into {} datagrams", self.fragments, self.reassembled)
        } else {
            String::new()
        };
        let dnssec = if dnssec > 0 { format!(", {dnssec} dnssec") } else { String::new() };
        let ike = if ike > 0 { format!(", {ike} ike") } else { String::new() };
        let outside = if self.outside > 0 { format!(", {} of them outside --cidr and skipped", self.outside) } else { String::new() };
        write!(
            f,
            "{} packets ({} TCP{udp}, {} tunneled{fragments}, {} other){outside}, {} connections; \
             wrote {ssl} ssl, {ssh} ssh{dnssec}{ike} and {x509} x509 records to {} hourly files",
            self.packets,
            self.tcp_segments,
            self.tunneled,
            self.undecoded,
            self.connections,
            self.files
        )
    }
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Ssl => "ssl",
            Kind::Ssh => "ssh",
            Kind::X509 => "x509",
            Kind::Dnssec => "dnssec",
            Kind::Ike => "ike",
        }
    }
}

/// A connection's uid and 4-tuple as Zeek logs them.
pub(crate) struct ConnInfo {
    pub uid: String,
    pub orig_h: IpAddr,
    pub orig_p: u16,
    pub resp_h: IpAddr,
    pub resp_p: u16,
}

impl ConnInfo {
    /// Orders connections of the same time, so that the logs are the same each time.
    pub fn ends(&self) -> (IpAddr, u16, IpAddr, u16) {
        (self.orig_h, self.orig_p, self.resp_h, self.resp_p)
    }

    /// Writes `ts`, `uid` and the `id.*` fields.
    pub fn header(&self, line: &mut JsonLine, ts: f64) {
        line.time("ts", ts);
        line.str("uid", &self.uid);
        line.addr("id.orig_h", self.orig_h);
        line.int("id.orig_p", i128::from(self.orig_p));
        line.addr("id.resp_h", self.resp_h);
        line.int("id.resp_p", i128::from(self.resp_p));
    }
}

/// State shared by all connections: log output and X.509 deduplication.
pub(crate) struct Sink {
    local: Vec<Network>,
    writer: writer::HourlyWriter,
    /// X509::known_log_certs: (fingerprint, host_cert, client_cert) → first log time.
    known_certs: KnownCerts,
    pub summary: Summary,
    /// The live view of a capture on an interface, when it was asked for.
    live: Option<std::sync::Arc<livestats::LiveStats>>,
}

impl Sink {
    pub fn write(&mut self, kind: Kind, time: f64, line: &JsonLine) -> io::Result<()> {
        let saved = line.finish();
        self.write_record(kind, time, &saved, &saved)
    }

    /// Plain ssl.log has no transport field. Preserve the QUIC attribution
    /// in the live counters without adding fields to the saved record.
    fn write_plain_quic(&mut self, time: f64, mut line: JsonLine) -> io::Result<()> {
        let saved = line.finish();
        line.str("pqsee.transport", "quic");
        self.write_record(Kind::Ssl, time, &saved, &line.finish())
    }

    fn write_record(&mut self, kind: Kind, time: f64, saved: &str, live_line: &str) -> io::Result<()> {
        let Some(record) = self.summary.records.admit(kind, DatedTime::of(time)) else { return Ok(()) };
        if let Some(live) = &self.live {
            live.record(&record, live_line);
        }
        self.writer.write(record, saved)
    }

    /// True when a live view shows the bytes of handshake fields.
    pub fn live_view(&self) -> bool {
        self.live.is_some()
    }

    /// Hands the bytes of one handshake field to the live view. They go to no log.
    pub fn wire(&self, wire: livestats::Wire) {
        if let Some(live) = &self.live {
            live.wire(wire);
        }
    }

    /// A handshake field and the server of its connection.
    pub fn wire_to(&self, wire: livestats::Wire, server: Option<livestats::Server>) {
        if let Some(live) = &self.live {
            live.wire_to(wire, server);
        }
    }

    /// Site::is_local_addr with the private address space counted as local.
    pub fn is_local(&self, address: IpAddr) -> bool {
        let address = match address {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
            v4 => v4,
        };
        self.local.iter().any(|n| n.contains(address))
    }

    /// X.509 deduplication: log each (certificate, role) once in 24 hours, as Zeek does.
    pub fn first_sighting(&mut self, fingerprint: &str, host_cert: bool, client_cert: bool, now: f64) -> bool {
        // A record without a date is left out, so it must not stand for a later one.
        DatedTime::of(now).is_none_or(|now| self.known_certs.first_sighting((fingerprint.to_string(), host_cert, client_cert), now))
    }
}

/// The certificates logged within the last day.
#[derive(Default)]
struct KnownCerts {
    /// When each was logged, in microseconds.
    seen: HashMap<(String, bool, bool), i64>,
    /// When the entries older than a day were last removed.
    pruned: i64,
}

impl KnownCerts {
    const DAY: i64 = 86_400_000_000;

    fn first_sighting(&mut self, key: (String, bool, bool), now: DatedTime) -> bool {
        let now = now.micros();
        // Hourly, so that a capture of many days does not keep every certificate.
        if now - self.pruned >= Self::DAY / 24 {
            self.seen.retain(|_, seen| now - *seen < Self::DAY);
            self.pruned = now;
        }
        match self.seen.get(&key) {
            Some(seen) if now - seen < Self::DAY => false,
            _ => {
                self.seen.insert(key, now);
                true
            }
        }
    }
}

/// What an analyzer sees of its connection while it handles data.
pub(crate) struct Ctx<'a> {
    pub now: f64,
    pub conn: &'a ConnInfo,
    pub sink: &'a mut Sink,
    /// Bytes both endpoints sent so far, for DPD::ignore_violations_after.
    pub size: u64,
}

/// The captures directly inside `dir`, in the order of their first packet,
/// so rotated tcpdump files (`-G` or `-C`) are read in sequence whatever
/// their names. Files that are not pcap or pcapng are skipped, with a warning for
/// a capture that ends within its header and for other files named as captures.
pub fn find_captures(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let hidden = path.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.'));
        if hidden || !path.is_file() {
            continue;
        }
        let (problem, damaged) = match pcap::Reader::probe(&path) {
            pcap::Probe::Capture(first) => {
                found.push((first, path));
                continue;
            }
            pcap::Probe::Damaged(problem) => (problem, true),
            pcap::Probe::Other(problem) => (problem, false),
        };
        let name = path.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
        if let Err(error) = std::fs::File::open(&path)
            && [".pcap", ".cap"].iter().any(|kind| name.contains(kind)) {
                return Err(io::Error::new(error.kind(), format!("{}: {error}", path.display())));
            }
        let plain_name = name.strip_suffix(".gz").unwrap_or(&name);
        if damaged || [".pcap", ".pcapng", ".cap"].iter().any(|kind| plain_name.ends_with(kind)) {
            eprintln!("Warning: left out {}, which cannot be read as a capture ({problem}).", path.display());
        }
    }
    found.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(without_copies(found.into_iter().map(|(_, path)| path).collect()))
}

/// Leaves out a capture that is given twice, under whatever path or link, and one that is the
/// compressed copy of another one, or the reverse, with a warning. The first of them stays.
pub fn without_copies(captures: Vec<PathBuf>) -> Vec<PathBuf> {
    // The files that are one, as the position of the first.
    let mut first: Vec<usize> = (0..captures.len()).collect();
    let join = |first: &mut Vec<usize>, a: usize, b: usize| {
        let (low, high) = (first[a].min(first[b]), first[a].max(first[b]));
        first.iter_mut().filter(|at| **at == high).for_each(|at| *at = low);
    };
    let (mut files, mut names) = (HashMap::new(), BTreeMap::<PathBuf, Vec<usize>>::new());
    for (i, path) in captures.iter().enumerate() {
        // Standard input is no file, also when a file has its name. A pipe can be read only once.
        if path == Path::new("-") || !path.is_file() {
            continue;
        }
        let Some((real, id)) = path.canonicalize().ok().and_then(|real| Some((real.clone(), file_id(&real)?))) else { continue };
        let same = *files.entry(id).or_insert(i);
        join(&mut first, same, i);
        // A link and its file can both have the name of a compressed copy.
        let folder = path.parent().map(|folder| if folder.as_os_str().is_empty() { Path::new(".") } else { folder });
        let link = folder.and_then(|folder| folder.canonicalize().ok()).zip(path.file_name()).map(|(folder, name)| folder.join(name));
        for name in link.into_iter().chain([real]) {
            names.entry(without_gz(&name)).or_default().push(i);
        }
    }
    // Copies have one name before compression. Equal files with other names can come from two sensors.
    // At most two files have one, so the first of them stands for all that are not the other.
    for alike in names.values() {
        let a = alike[0];
        for &b in &alike[1..] {
            // A file that cannot be read stays: reading it gives the error.
            if first[a] != first[b] && crate::gz::same_content(&captures[a], &captures[b]).unwrap_or(false) {
                join(&mut first, a, b);
            }
        }
    }
    for (i, &at) in first.iter().enumerate().filter(|(i, at)| i != *at) {
        eprintln!("Warning: {} has the same content as {}, so only the latter is read.", captures[i].display(), captures[at].display());
    }
    captures.into_iter().enumerate().filter(|(i, _)| first[*i] == *i).map(|(_, path)| path).collect()
}

/// What names a file or a folder itself, so that links to it are the same.
#[cfg(unix)]
pub(crate) fn file_id(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    path.metadata().ok().map(|file| (file.dev(), file.ino()))
}

/// What names a file. Rust does not show the number of a file on Windows, so a hard link counts as a file.
#[cfg(not(unix))]
pub(crate) fn file_id(path: &Path) -> Option<PathBuf> {
    path.canonicalize().ok()
}

/// The name of a file before compression.
fn without_gz(path: &Path) -> PathBuf {
    if path.extension().is_some_and(|extension| extension == "gz") { path.with_extension("") } else { path.to_path_buf() }
}

/// What a directory of unrotated Zeek logs must hold to be read.
pub const NOT_JSON_LOGS: &str = "Zeek logs must be JSON, one record per line, with epoch timestamps (LogAscii::use_json=T).";

/// Zeek's unrotated logs directly inside `dir`: `ssl.log`, `ssh.log` and `x509.log` (and the
/// `dnssec.log` and `ike.log` that `pqsee capture --extended` adds), plain or gzip-compressed.
fn plain_logs(dir: &Path, extended: bool) -> Vec<(Kind, PathBuf)> {
    let mut found = Vec::new();
    for kind in [Kind::Ssl, Kind::Ssh, Kind::X509, Kind::Dnssec, Kind::Ike] {
        if matches!(kind, Kind::Dnssec | Kind::Ike) && !extended {
            continue;
        }
        for suffix in ["log", "log.gz"] {
            let path = dir.join(format!("{}.{suffix}", kind.name()));
            if path.is_file() {
                found.push((kind, path));
            }
        }
    }
    found
}

/// Whether `dir` holds logs as a running Zeek, or `zeek -r`, writes them, before rotation.
/// `extended`: a dnssec.log and an ike.log count too, as with `--extended`.
pub fn has_plain_logs(dir: &Path, extended: bool) -> bool {
    !plain_logs(dir, extended).is_empty()
}

/// The protocols of the logs before rotation that only `--extended` reads, for a message.
pub fn extended_plain_logs(dir: &Path) -> String {
    let logs = plain_logs(dir, true);
    let found = [("DNSSEC", Kind::Dnssec), ("IKEv2", Kind::Ike)].into_iter().filter(|(_, kind)| logs.iter().any(|(log, _)| log == kind));
    found.map(|(name, _)| name).collect::<Vec<_>>().join(" and ")
}

/// Regroups the unrotated JSON logs in `dir` into hourly archives below `output`, each record
/// in the UTC hour of its `ts`, and returns how many records it wrote.
pub fn archive_plain_logs(dir: &Path, output: &Path, extended: bool) -> io::Result<u64> {
    use std::io::BufRead;
    let mut writer = writer::HourlyWriter::new(output);
    let mut records = Ledger::new();
    for (kind, path) in crate::gz::without_copies(plain_logs(dir, extended), |(_, path)| path, |(kind, _)| kind.name()) {
        let mut number = 0;
        let mut visit = |line: &[u8]| -> io::Result<()> {
            number += 1;
            let wrong = |what: &str| {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                io::Error::new(io::ErrorKind::InvalidData, format!("{name}, line {number}: {what}"))
            };
            let not_json = || wrong(NOT_JSON_LOGS);
            if line.iter().all(u8::is_ascii_whitespace) {
                return Ok(());
            }
            let [ts] = crate::json::parse_row(line, &["ts"]).map_err(|_| not_json())?;
            let time = match ts {
                Some(crate::json::Val::Float(seconds)) => seconds,
                Some(crate::json::Val::Int(seconds)) => seconds as f64,
                Some(crate::json::Val::UInt(seconds)) => seconds as f64,
                _ => return Err(not_json()),
            };
            let Some(record) = records.admit(kind, DatedTime::of(time)) else {
                return Err(wrong(&format!("the time {time} is after the year 9999 or before the year 1. The field ts is in seconds since 1970.")));
            };
            writer.write(record, std::str::from_utf8(line).map_err(|_| not_json())?)?;
            Ok(())
        };
        if path.extension().is_some_and(|extension| extension == "gz") {
            crate::gz::for_each_line(&path, &mut visit)?;
        } else {
            for line in io::BufReader::new(std::fs::File::open(&path)?).split(b'\n') {
                visit(&line?)?;
            }
        }
    }
    writer.finish()?;
    Ok(records.total())
}

/// Where packets come from: a capture file (or `-`), or a live interface.
enum Input<'a> {
    File(&'a Path),
    Live(&'a live::Config),
}

impl Input<'_> {
    fn name(&self) -> String {
        match self {
            Input::File(path) => path.display().to_string(),
            Input::Live(config) => config.interface.clone(),
        }
    }

    fn open(&self) -> io::Result<pcap::Reader> {
        match self {
            Input::File(path) => pcap::Reader::open(path).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", self.name()))),
            // The live source's own message already names the interface.
            Input::Live(config) => pcap::Reader::from_read(config.stream()?),
        }
    }

    /// When the capture must be open, in microseconds: at its first packet. Pipes and
    /// files that cannot be read are opened first.
    fn first(&self) -> i64 {
        match self {
            Input::File(path) if path.is_file() => match pcap::Reader::probe(path) {
                pcap::Probe::Capture(time) => DatedTime::of(time).map_or(i64::MAX, |time| time.micros()),
                pcap::Probe::Damaged(_) | pcap::Probe::Other(_) => i64::MIN,
            },
            _ => i64::MIN,
        }
    }
}

/// Parses the captures in the order of their packet times and writes hourly ssl, ssh and x509 archives below `output`.
pub fn run(inputs: &[PathBuf], output: &Path, options: &Options) -> io::Result<Summary> {
    run_inputs(inputs.iter().map(|path| Input::File(path)).collect(), output, options, None, None)
}

/// Captures on a live interface until its limits or a signal, and writes the same archives.
pub fn run_live(config: &live::Config, output: &Path, options: &Options) -> io::Result<Summary> {
    run_live_with_info(config, output, options, None)
}

/// Like run_live, with optional analysis host details in the dashboard.
pub fn run_live_with_info(config: &live::Config, output: &Path, options: &Options, info: Option<&SystemInfo>) -> io::Result<Summary> {
    run_inputs(vec![Input::Live(config)], output, options, None, info)
}

/// As [`run`], with the live view: the packets pass at the pace of their time stamps.
pub fn run_replay(inputs: &[PathBuf], output: &Path, options: &Options, replay: &Replay) -> io::Result<Summary> {
    run_replay_with_info(inputs, output, options, replay, None)
}

/// Like run_replay, with optional analysis host details in the dashboard.
pub fn run_replay_with_info(inputs: &[PathBuf], output: &Path, options: &Options, replay: &Replay, info: Option<&SystemInfo>) -> io::Result<Summary> {
    run_inputs(inputs.iter().map(|path| Input::File(path)).collect(), output, options, Some(replay), info)
}

/// The live view for capture files.
pub struct Replay {
    /// Seconds between two updates of the view.
    pub refresh: f64,
    /// Capture seconds for each second of the replay. 0 reads without a pause.
    pub speed: f64,
    /// The output directory as the user gave it, for the view.
    pub output: String,
    /// Show the interactive full-screen view instead of the printed one.
    pub tui: bool,
    /// The identifier catalog that names algorithms in the view.
    pub catalog: &'static crate::identifiers::Catalog,
}

/// The longest wait between two packets of a replay, in seconds. A capture
/// with an idle hour would otherwise stop the view for an hour.
const LONGEST_PAUSE: f64 = 2.0;

/// The seconds that a replay waits for a packet `gap` capture seconds after the packet before it.
fn pause(gap: f64, speed: f64) -> f64 {
    if speed > 0.0 { (gap / speed).min(LONGEST_PAUSE) } else { 0.0 }
}

/// Releases the packets of capture files at the pace of their time stamps.
struct Pace {
    speed: f64,
    started: std::time::Instant,
    /// When the next packet is due, in seconds after `started`.
    due: f64,
    /// The time stamp of the packet before, in the same file.
    previous: Option<f64>,
    /// The capture time that has passed, over all files.
    capture_seconds: f64,
}

impl Pace {
    fn new(speed: f64) -> Self {
        Pace { speed, started: std::time::Instant::now(), due: 0.0, previous: None, capture_seconds: 0.0 }
    }

    /// Waits until the packet is due. False when a signal stopped the replay.
    fn wait(&mut self, ts: f64) -> bool {
        let gap = self.previous.map_or(0.0, |previous| (ts - previous).max(0.0));
        self.previous = Some(ts);
        self.capture_seconds += gap;
        self.due += pause(gap, self.speed);
        loop {
            if live::stopped() {
                return false;
            }
            let left = self.due - self.started.elapsed().as_secs_f64();
            if left <= 0.0 {
                return true;
            }
            // Sleep in short steps so that a stop is noticed soon.
            std::thread::sleep(std::time::Duration::from_secs_f64(left.min(0.05)));
        }
    }
}

/// The name of capture files in the live view: no folder, and at most 24 characters.
fn replay_name(inputs: &[Input]) -> String {
    match inputs {
        [Input::File(path)] if path.as_os_str() == "-" => "standard input".to_string(),
        [Input::File(path)] => {
            let name = path.file_name().map_or_else(|| path.display().to_string(), |name| name.to_string_lossy().into_owned());
            if name.chars().count() > 24 { format!("{}...", name.chars().take(21).collect::<String>()) } else { name }
        }
        _ => format!("{} capture files", inputs.len()),
    }
}

/// How far the first packets of a rotated file can lie before the last ones of the file before it, in
/// microseconds: a system with several processors can write packets slightly out of order.
const ROTATION: i64 = 10_000;

/// Whether a capture that starts at `next` can follow one with these first and last packets. Two sensors
/// that see the same short exchange also overlap by less than [`ROTATION`], but by most of the capture.
fn follows(first: i64, last: i64, next: i64) -> bool {
    let overlap = last.saturating_sub(next);
    first < next && overlap <= ROTATION.min(last.saturating_sub(first) / 10)
}

/// One place of observation: a capture, or rotated files that follow each other. Two captures of the
/// same time can come from different networks with the same addresses, so each has its own connections.
struct Chain {
    /// The capture read last, and the times of its first and its last packet in microseconds.
    path: PathBuf,
    first: i64,
    last: i64,
    /// Whether that capture has more packets.
    open: bool,
}

/// What the packets of one [`Chain`] have in progress.
struct Observer {
    decoder: decode::PacketDecoder,
    table: tcp::Table,
    quic: udp::QuicTable,
    dns: dns::DnsUdp,
    ike: ike::IkeTable,
}

impl Observer {
    fn new(options: &Options, number: usize) -> Self {
        // Equal connections of two observers still get their own identifiers.
        let salt = (number as u64) << 40;
        let limit = options.max_connections.max(1);
        let mut table = tcp::Table::new(options.zeek, options.features, limit, options.lite);
        let mut quic = udp::QuicTable::new(options.zeek, options.features, limit);
        (table.salt, quic.salt) = (salt, salt);
        let dns = dns::DnsUdp { salt, ..Default::default() };
        Observer { decoder: decode::PacketDecoder::with_memory(true, options.lite), table, quic, dns, ike: ike::IkeTable::new(limit, salt) }
    }

    fn advance(&mut self, ts: f64, sink: &mut Sink) -> io::Result<()> {
        self.table.advance(ts, sink)?;
        self.ike.advance(ts, sink)?;
        self.quic.advance(ts, sink)
    }
}

/// The packet of a capture that comes next.
enum Next {
    /// Its bytes are still in the reader.
    Read(pcap::Frame),
    /// It was read ahead.
    Held(pcap::Frame, Vec<u8>),
}

/// A capture that is read together with the others.
struct Source<'a> {
    input: Input<'a>,
    /// Its place in `Merge::chains`, once its first packet is read.
    chain: Option<usize>,
    /// From the first packet of the capture to its end.
    reader: Option<pcap::Reader>,
    next: Option<Next>,
    /// Packets that were read ahead, to see whether the capture ends, with their times.
    ahead: VecDeque<(i64, pcap::Frame, Vec<u8>)>,
    /// The capture that continues this one, with the time of its first packet. It waits for the end.
    then: Option<(i64, usize)>,
}

/// How many packets and bytes are read ahead in one capture at most. Past this, it does not count as ended.
const AHEAD: (usize, usize) = (100_000, 1 << 26);

/// Several captures as one, in the order of the packet times. Captures that overlap, for example
/// from two sensors, would otherwise move the clock back at each file. The packets of one capture
/// keep their order. A capture is opened when its first packet is due, so that a folder with
/// many rotated files needs few open files.
struct Merge<'a> {
    sources: Vec<Source<'a>>,
    /// When each capture is due, in microseconds, with its position in `sources`.
    due: BinaryHeap<Reverse<(i64, usize)>>,
    chains: Vec<Chain>,
    /// How many captures are open.
    open: usize,
    /// The capture whose packet is in use.
    current: Option<usize>,
}

/// Raises the limit of open files, 256 on macOS, for many captures of the same hours.
fn allow_open_files() {
    #[cfg(unix)]
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            let wanted = limit.rlim_max.min(10_240);
            if limit.rlim_cur < wanted {
                limit.rlim_cur = wanted;
                libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
            }
        }
    }
}

impl<'a> Merge<'a> {
    fn new(inputs: Vec<Input<'a>>) -> Self {
        // One capture needs no order, and a stream cannot be read twice.
        let several = inputs.len() > 1;
        if inputs.len() > 100 {
            allow_open_files();
        }
        let due = |input: &Input| if several { input.first() } else { i64::MIN };
        let due = inputs.iter().enumerate().map(|(at, input)| Reverse((due(input), at))).collect();
        let sources = inputs.into_iter().map(|input| Source { input, chain: None, reader: None, next: None, ahead: VecDeque::new(), then: None }).collect();
        Merge { sources, due, chains: Vec::new(), open: 0, current: None }
    }

    /// The chain of a capture whose first packet has this time: the one it continues, or a new one.
    /// The last packets of a rotated file can come after the first ones of the next.
    fn chain(&mut self, path: PathBuf, first: i64, summary: &mut Summary) -> usize {
        for at in 0..self.sources.len() {
            if self.sources[at].chain.is_some_and(|chain| self.chains[chain].open && self.chains[chain].first < first) {
                self.look_ahead(at, first.saturating_add(ROTATION), summary);
            }
        }
        // Of several that ended, the one with the most similar name, then the latest.
        let alike = |chain: &Chain| {
            let (a, b) = (chain.path.as_os_str().as_encoded_bytes(), path.as_os_str().as_encoded_bytes());
            a.iter().zip(b).take_while(|(a, b)| a == b).count()
        };
        let ended = self.chains.iter().enumerate().filter(|(_, chain)| !chain.open && follows(chain.first, chain.last, first));
        let found = ended.max_by_key(|(_, chain)| (alike(chain), chain.last)).map(|(at, _)| at);
        let chain = Chain { path, first, last: first, open: true };
        match found {
            Some(at) => {
                self.chains[at] = chain;
                at
            }
            None => {
                self.chains.push(chain);
                self.chains.len() - 1
            }
        }
    }

    /// Reads a capture until a packet is later than `until`, or to its end.
    fn look_ahead(&mut self, at: usize, until: i64, summary: &mut Summary) {
        // The reader has room for one packet.
        let source = &mut self.sources[at];
        if let (Some(Next::Read(_)), Some(reader)) = (&source.next, &source.reader)
            && let Some(Next::Read(frame)) = source.next.take() {
                let data = reader.data(&frame).to_vec();
                source.next = Some(Next::Held(frame, data));
            }
        let mut bytes: usize = source.ahead.iter().map(|(_, _, data)| data.len()).sum();
        while self.sources[at].ahead.back().is_none_or(|(time, ..)| *time <= until) && self.sources[at].ahead.len() < AHEAD.0 && bytes < AHEAD.1 {
            let Some((time, frame)) = self.read(at, summary) else { break };
            let source = &mut self.sources[at];
            let data = source.reader.as_ref().map_or_else(Vec::new, |reader| reader.data(&frame).to_vec());
            bytes += data.len();
            source.ahead.push_back((time, frame, data));
        }
    }

    /// Moves a capture to its next packet with a date. Returns its time in microseconds, or `None` at the end.
    fn load(&mut self, at: usize, summary: &mut Summary) -> Option<i64> {
        self.sources[at].next = None;
        if let Some((time, frame, data)) = self.sources[at].ahead.pop_front() {
            self.sources[at].next = Some(Next::Held(frame, data));
            return Some(time);
        }
        let read = self.read(at, summary).map(|(time, frame)| {
            self.sources[at].next = Some(Next::Read(frame));
            time
        });
        if read.is_none() && let Some(next) = self.sources[at].then.take() {
            self.due.push(Reverse(next));
        }
        read
    }

    /// Reads up to the next packet with a date, and closes the capture at its end.
    fn read(&mut self, at: usize, summary: &mut Summary) -> Option<(i64, pcap::Frame)> {
        let source = &mut self.sources[at];
        let reader = source.reader.as_mut()?;
        loop {
            match reader.next_frame() {
                Ok(Some(frame)) => match frame.ts.map(DatedTime::of) {
                    Some(Some(time)) => {
                        let time = time.micros();
                        if let Some(chain) = source.chain {
                            self.chains[chain].last = self.chains[chain].last.max(time);
                        }
                        return Some((time, frame));
                    }
                    // Its time would move every clock, and no folder has its day.
                    Some(None) => summary.undated += 1,
                    None => summary.untimed += 1,
                },
                Ok(None) => break,
                // A capture cut off mid-write (for example, tcpdump stopped
                // by a signal) still yields its earlier packets.
                Err(e) if matches!(source.input, Input::Live(_)) => {
                    summary.live_failure = Some(e.to_string());
                    break;
                }
                Err(e) => {
                    summary.damaged.push(format!("{}: {e}", source.input.name()));
                    break;
                }
            }
        }
        source.reader = None;
        if let Some(chain) = source.chain {
            self.chains[chain].open = false;
        }
        self.open -= 1;
        None
    }

    /// Moves to the next packet of all captures; false at the end. The packet before is no longer
    /// needed, so a live packet is handled before this waits for another one.
    /// `opened` gets each capture that opens, and whether no other one is open.
    fn advance(&mut self, summary: &mut Summary, mut opened: impl FnMut(&Input, bool)) -> io::Result<bool> {
        if let Some(at) = self.current.take()
            && let Some(time) = self.load(at, summary) {
                if self.due.peek().is_none_or(|Reverse(other)| (time, at) <= *other) {
                    self.current = Some(at);
                    return Ok(true);
                }
                self.due.push(Reverse((time, at)));
            }
        while let Some(Reverse((_, at))) = self.due.pop() {
            let source = &mut self.sources[at];
            if source.next.is_some() {
                self.current = Some(at);
                return Ok(true);
            }
            source.reader = Some(source.input.open()?);
            opened(&source.input, self.open == 0);
            self.open += 1;
            let Some(time) = self.load(at, summary) else { continue };
            let path = PathBuf::from(self.sources[at].input.name());
            let chain = self.chain(path, time, summary);
            // The one it continues can have packets left that were read ahead.
            let before = self.sources.iter().position(|source| source.chain == Some(chain) && source.next.is_some() && source.then.is_none());
            self.sources[at].chain = Some(chain);
            match before {
                Some(before) => self.sources[before].then = Some((time, at)),
                None => self.due.push(Reverse((time, at))),
            }
        }
        Ok(false)
    }

    /// The packet in use, with its chain and its time.
    fn packet(&self) -> Option<(usize, f64, pcap::Packet<'_>)> {
        let source = &self.sources[self.current?];
        let (frame, data) = match source.next.as_ref()? {
            Next::Read(frame) => (frame, source.reader.as_ref()?.data(frame)),
            Next::Held(frame, data) => (frame, &data[..]),
        };
        Some((source.chain?, frame.ts?, pcap::Packet { ts: frame.ts, linktype: frame.linktype, data }))
    }
}

fn run_inputs(inputs: Vec<Input>, output: &Path, options: &Options, replay: Option<&Replay>, info: Option<&SystemInfo>) -> io::Result<Summary> {
    // The first reader would keep the second one waiting for ever.
    if inputs.iter().filter(|input| matches!(input, Input::File(path) if path.as_os_str() == "-")).count() > 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "standard input (-) can be given only once"));
    }
    let mut local: Vec<Network> = PRIVATE_NETWORKS.iter().map(|n| Network::parse(n).expect("network")).collect();
    local.extend(options.local_networks.iter().copied());
    let mut sink = Sink {
        local,
        writer: writer::HourlyWriter::new(output),
        known_certs: KnownCerts::default(),
        summary: Summary::default(),
        live: None,
    };
    // One for each chain of the merge.
    let mut observers: Vec<Observer> = Vec::new();
    let mut counters = decode::Counters::default();
    // The second of capture time that all observers have reached.
    let mut second = f64::NEG_INFINITY;
    // Bytes of DNS datagrams handed to the DNSSEC parser.
    let mut dns_parsed = 0u64;
    // The same for IKE.
    let mut ike_parsed = 0u64;
    // Packets outside the --cidr networks.
    let mut outside = 0u64;
    let only = options.only.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
    let extended = options.features.extended;
    // The live view of a replay covers every file and ends after the last one.
    let replay_name = replay_name(&inputs);
    let _replay_display = replay.map(|replay| {
        let stats = livestats::LiveStats::with_info(livestats::Setup {
            interface: replay_name.clone(),
            promiscuous: false,
            seconds: None,
            packets: None,
            refresh: replay.refresh,
            extended: options.features.extended,
            catalog: replay.catalog,
            output: replay.output.clone(),
            replay: Some(replay.speed),
            tui: replay.tui,
            only: only.clone(),
        }, info);
        sink.live = Some(std::sync::Arc::clone(&stats));
        live::stop_on_signals();
        livestats::Display::start(stats, std::time::Duration::from_secs_f64(replay.refresh.clamp(0.1, 3600.0)))
    });
    let mut pace = replay.map(|replay| Pace::new(replay.speed));
    let mut stopped = false;
    // The live view starts after the interface is open and ends after the last records.
    let mut _live_display = None;
    let mut merge = Merge::new(inputs);
    loop {
        let more = merge.advance(&mut sink.summary, |input, alone| {
            // The replay does not wait for the time between two captures.
            if alone && let Some(pace) = &mut pace {
                pace.previous = None;
            }
            if let Input::Live(config) = input {
                _live_display = config.stats.map(|seconds| {
                    let stats = livestats::LiveStats::with_info(livestats::Setup {
                        interface: config.interface.clone(),
                        promiscuous: !cfg!(windows) && config.promiscuous,
                        seconds: config.seconds,
                        packets: config.packets,
                        refresh: seconds,
                        extended: options.features.extended,
                        catalog: config.catalog,
                        output: config.output.clone(),
                        replay: None,
                        tui: config.tui,
                        only: only.clone(),
                    }, info);
                    sink.live = Some(std::sync::Arc::clone(&stats));
                    livestats::Display::start(stats, std::time::Duration::from_secs_f64(seconds.clamp(0.1, 3600.0)))
                });
            }
        })?;
        if !more {
            break;
        }
        let Some((chain, ts, packet)) = merge.packet() else { break };
        while observers.len() <= chain {
            observers.push(Observer::new(options, observers.len()));
        }
        // The connections of the others end in time, too.
        if observers.len() > 1 && ts.floor() > second {
            second = ts.floor();
            for (_, other) in observers.iter_mut().enumerate().filter(|(at, _)| *at != chain) {
                other.advance(ts, &mut sink)?;
            }
        }
        let Observer { decoder, table, quic, dns, ike } = &mut observers[chain];
        // The counts cover the packets of all observers.
        decoder.counters = counters;
        if let Some(pace) = &mut pace {
            if !pace.wait(ts) {
                stopped = true;
                break;
            }
            if let Some(live) = &sink.live {
                live.clock(pace.capture_seconds);
            }
        }
        ike.advance(ts, &mut sink)?;
        match decoder.decode(ts, packet.linktype, packet.data) {
            // Outside --cidr: no reassembly and no parsing, only the clocks of the tables move.
            Some(segment) if !Network::wanted(&options.only, segment.src, segment.dst) => {
                outside += 1;
                table.advance(ts, &mut sink)?;
                quic.advance(ts, &mut sink)?;
            }
            Some(segment) if segment.udp => {
                table.advance(ts, &mut sink)?;
                if extended && (dns::is_dns_port(segment.sport) || dns::is_dns_port(segment.dport)) {
                    quic.advance(ts, &mut sink)?;
                    dns_parsed += segment.payload.len() as u64;
                    dns.datagram(ts, &segment, &mut sink)?;
                } else if extended && ike.datagram(ts, &segment, &mut sink)? {
                    quic.advance(ts, &mut sink)?;
                    ike_parsed += segment.payload.len() as u64;
                } else {
                    quic.packet(ts, &segment, &mut sink)?;
                }
            }
            Some(segment) => {
                table.packet(ts, &segment, &mut sink)?;
                quic.advance(ts, &mut sink)?;
            }
            None => {
                table.advance(ts, &mut sink)?;
                quic.advance(ts, &mut sink)?;
            }
        }
        decoder.counters.outside = outside;
        counters = decoder.counters;
        if let Some(live) = &sink.live {
            let sum = |count: fn(&Observer) -> u64| observers.iter().map(count).sum();
            live.progress(&counters, packet.linktype, sum(|o| o.table.connections()), sum(|o| o.quic.connections()), live::dropped());
        }
    }
    for observer in &mut observers {
        observer.table.finish(&mut sink)?;
        observer.quic.finish(&mut sink)?;
        observer.ike.finish(&mut sink)?;
    }
    if let Some(text) = live::ending() {
        livestats::message(&text);
    }
    if replay.is_some() {
        // The last update of the view has the records of the connections that were still open.
        let packets = counters.packets;
        let noun = if packets == 1 { "packet" } else { "packets" };
        let ending = if stopped { "Stopped the replay after" } else { "Replayed" };
        livestats::message(&format!("{ending} {packets} {noun} of {replay_name}."));
    }
    sink.summary.files = sink.writer.finish()?;
    let mut summary = sink.summary;
    summary.packets = counters.packets;
    summary.tcp_segments = counters.tcp;
    summary.udp_datagrams = counters.udp;
    summary.tunneled = counters.tunneled;
    summary.fragments = counters.fragments;
    summary.reassembled = counters.reassembled;
    summary.undecoded = counters.undecoded;
    summary.bytes = counters.bytes;
    summary.parsed_bytes = dns_parsed + ike_parsed;
    for Observer { table, quic, ike, .. } in &observers {
        summary.connections += table.connections() + quic.connections() + ike.negotiations();
        summary.parsed_bytes += table.parsed() + quic.parsed();
        let (evicted, cut) = table.shed();
        summary.closed_early += evicted + quic.evicted();
        summary.streams_cut += cut;
    }
    summary.outside = outside;
    Ok(summary)
}

#[cfg(test)]
mod plain_log_tests {
    use super::*;

    /// One file is read once, however its path is written, and so is its compressed copy.
    #[test]
    fn a_capture_given_twice_is_read_once() {
        let dir = tempfile::tempdir().unwrap();
        fs_write(&dir.path().join("a.pcap"), b"one");
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let gz = std::fs::File::create(dir.path().join("a.pcap.gz")).unwrap();
        let mut gz = flate2::write::GzEncoder::new(gz, flate2::Compression::fast());
        io::Write::write_all(&mut gz, b"one").unwrap();
        gz.finish().unwrap();
        // The same content under the same name in another folder can come from another sensor.
        fs_write(&dir.path().join("sub/a.pcap"), b"one");
        let first = dir.path().join("a.pcap");
        for second in ["a.pcap", "./a.pcap", "sub/../a.pcap", "a.pcap.gz", "sub/../a.pcap.gz"] {
            let mut both = vec![first.clone(), dir.path().join(second)];
            assert_eq!(without_copies(both.clone()), both[..1], "{second}");
            both.reverse();
            assert_eq!(without_copies(both.clone()), both[..1], "{second}, reversed");
        }
        let other = vec![first.clone(), dir.path().join("sub/a.pcap")];
        assert_eq!(without_copies(other.clone()), other);
        let input = vec![PathBuf::from("-"), first.clone()];
        assert_eq!(without_copies(input.clone()), input);
        #[cfg(unix)]
        {
            // A link with another name, and one whose file has another name than the copy.
            fs_write(&dir.path().join("blob"), &std::fs::read(dir.path().join("a.pcap.gz")).unwrap());
            std::fs::create_dir(dir.path().join("links")).unwrap();
            fs_write(&dir.path().join("links/b.pcap"), b"one");
            for (file, link) in [("a.pcap", "latest.pcap"), ("blob", "links/b.pcap.gz")] {
                std::os::unix::fs::symlink(dir.path().join(file), dir.path().join(link)).unwrap();
            }
            for pair in [["a.pcap", "latest.pcap"], ["latest.pcap", "a.pcap.gz"], ["links/b.pcap", "links/b.pcap.gz"]] {
                let both = pair.map(|name| dir.path().join(name)).to_vec();
                assert_eq!(without_copies(both.clone()), both[..1], "{pair:?}");
            }
            // The link tells that the other two are copies, wherever it stands.
            std::fs::hard_link(dir.path().join("a.pcap"), dir.path().join("other.pcap")).unwrap();
            fs_write(&dir.path().join("recent.pcap.gz"), &std::fs::read(dir.path().join("a.pcap.gz")).unwrap());
            std::os::unix::fs::symlink("a.pcap", dir.path().join("recent.pcap")).unwrap();
            for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
                let all = order.map(|i| dir.path().join(["a.pcap", "recent.pcap", "recent.pcap.gz"][i])).to_vec();
                assert_eq!(without_copies(all.clone()), all[..1], "{order:?}");
            }
            let hard = vec![dir.path().join("a.pcap"), dir.path().join("other.pcap")];
            assert_eq!(without_copies(hard.clone()), hard[..1]);
            // Compressed bytes under a plain name.
            std::fs::copy(dir.path().join("a.pcap.gz"), dir.path().join("c.pcap")).unwrap();
            std::fs::copy(dir.path().join("a.pcap.gz"), dir.path().join("c.pcap.gz")).unwrap();
            fs_write(&dir.path().join("d.pcap.gz"), b"one");
            fs_write(&dir.path().join("d.pcap"), b"one");
            for name in ["c", "d"] {
                let both = vec![dir.path().join(format!("{name}.pcap")), dir.path().join(format!("{name}.pcap.gz"))];
                assert_eq!(without_copies(both.clone()), both[..1], "{name}");
            }
        }
    }

    fn fs_write(path: &Path, content: &[u8]) {
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn cidr_networks_keep_packets_with_either_address_inside() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let only: Vec<Network> = [" 141.142.0.0/16", "192.17.0.0/16 ", "2620:0:e00::/48", "8.8.4.4"].iter().map(|n| Network::parse(n).unwrap()).collect();
        assert_eq!(only.iter().map(ToString::to_string).collect::<Vec<_>>(), ["141.142.0.0/16", "192.17.0.0/16", "2620:0:e00::/48", "8.8.4.4/32"]);
        assert!(Network::wanted(&only, ip("141.142.9.1"), ip("1.1.1.1")));
        assert!(Network::wanted(&only, ip("1.1.1.1"), ip("192.17.255.255")));
        assert!(Network::wanted(&only, ip("2620:0:e00:1::5"), ip("2001:db8::1")));
        assert!(Network::wanted(&only, ip("8.8.4.4"), ip("1.1.1.1")));
        assert!(!Network::wanted(&only, ip("141.143.0.1"), ip("8.8.8.8")));
        assert!(!Network::wanted(&only, ip("2620:0:e01::1"), ip("::ffff:141.142.0.1")));
        // Without --cidr every packet is parsed.
        assert!(Network::wanted(&[], ip("1.1.1.1"), ip("8.8.8.8")));
        for bad in ["141.142.0.0/33", "141.142.0/16", "", "::/129"] {
            assert!(Network::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn certificates_are_forgotten_after_a_day() {
        let mut known = KnownCerts::default();
        let key = |n: u32| (n.to_string(), true, false);
        let at = |seconds: f64| DatedTime::of(seconds).unwrap();
        let start = 1_700_000_000.0;
        for n in 0..100 {
            assert!(known.first_sighting(key(n), at(start)));
        }
        assert!(!known.first_sighting(key(1), at(start + 80_000.0)));
        assert_eq!(known.seen.len(), 100);
        assert!(known.first_sighting(key(1), at(start + 86_400.0)));
        assert_eq!(known.seen.len(), 1);
    }

    #[test]
    fn a_certificate_without_a_date_does_not_hide_a_later_one() {
        let mut sink = test_sink(Path::new("unused"));
        for time in [9e18, -9e18, f64::NAN] {
            assert!(sink.first_sighting("a", true, false, time));
        }
        assert!(sink.first_sighting("a", true, false, 1_700_000_000.0));
        assert!(!sink.first_sighting("a", true, false, 1_700_000_001.0));
    }

    fn test_sink(output: &Path) -> Sink {
        Sink {
            local: Vec::new(),
            writer: writer::HourlyWriter::new(output),
            known_certs: KnownCerts::default(),
            summary: Summary::default(),
            live: None,
        }
    }

    /// A pcapng capture with one-byte packets at these times in seconds. `None`: no time.
    fn capture(times: &[Option<u64>]) -> Vec<u8> {
        let block = |kind: u32, body: &[u8]| {
            let length = (12 + body.len() as u32).to_le_bytes();
            [&kind.to_le_bytes(), &length[..], body, &length].concat()
        };
        let words = |words: &[u32]| words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>();
        let mut file = block(0x0A0D_0D0A, &words(&[0x1A2B_3C4D, 1, u32::MAX, u32::MAX]));
        // One tick is one second.
        file.extend(block(1, &words(&[1, 0, 9 | 1 << 16, 0, 0])));
        for time in times {
            file.extend(match time {
                Some(time) => block(6, &words(&[0, (time >> 32) as u32, *time as u32, 1, 1, 0])),
                None => block(3, &words(&[1, 0])),
            });
        }
        file
    }

    /// The packet times in the order of the merge, the summary, and the most captures open at once.
    fn merged(paths: &[PathBuf]) -> (Vec<i64>, Summary, usize) {
        let mut merge = Merge::new(paths.iter().map(|path| Input::File(path)).collect());
        let (mut times, mut summary, mut open) = (Vec::new(), Summary::default(), 0);
        while merge.advance(&mut summary, |_, _| {}).unwrap() {
            times.push(merge.packet().unwrap().1 as i64);
            open = open.max(merge.open);
        }
        (times, summary, open)
    }

    #[test]
    fn captures_are_merged_by_packet_time() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, times: &[u64]| {
            let path = dir.path().join(name);
            std::fs::write(&path, capture(&times.iter().map(|time| Some(*time)).collect::<Vec<_>>())).unwrap();
            path
        };
        let long = file("long", &[100, 200, 900]);
        let inside = file("inside", &[150, 160, 300]);
        let (late, early) = (file("late", &[5000, 5001]), file("early", &[10, 20]));
        let (times, summary, open) = merged(&[late.clone(), long, inside, early.clone()]);
        assert_eq!(times, [10, 20, 100, 150, 160, 200, 300, 900, 5000, 5001]);
        assert!(summary.damaged.is_empty());
        // A capture is opened at its first packet and closed after its last one.
        assert_eq!(open, 2);
        // The packets of one capture keep their order, and equal times the order of the captures.
        let back = file("back", &[15, 12, 30]);
        assert_eq!(merged(&[early, back]).0, [10, 15, 12, 20, 30]);
        // A cut-off capture gives its packets, and a file that is no capture stops the run.
        let bytes = std::fs::read(&late).unwrap();
        std::fs::write(&late, &bytes[..bytes.len() - 3]).unwrap();
        let (times, summary, _) = merged(std::slice::from_ref(&late));
        assert_eq!((times, summary.damaged.len()), (vec![5000], 1));
        std::fs::write(dir.path().join("text"), "no capture").unwrap();
        let mut merge = Merge::new(vec![Input::File(&late), Input::File(Path::new("text"))]);
        assert!(merge.advance(&mut Summary::default(), |_, _| {}).is_err());
    }

    #[test]
    fn packets_without_a_date_are_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mixed.pcapng");
        std::fs::write(&path, capture(&[Some(300_000_000_000), None, Some(1_700_000_000), None, Some(1_700_000_001)])).unwrap();
        assert!(matches!(pcap::Reader::probe(&path), pcap::Probe::Capture(1_700_000_000.0)));
        let (times, summary, _) = merged(std::slice::from_ref(&path));
        assert_eq!((times, summary.undated, summary.untimed), (vec![1_700_000_000, 1_700_000_001], 1, 2));
        let features = Features::default();
        let options = Options { zeek: ZeekVersion::Native, local_networks: vec![], only: vec![], features, max_connections: 10, lite: false };
        let summary = run(&[path], &dir.path().join("out"), &options).unwrap();
        assert_eq!((summary.packets, summary.undated, summary.untimed), (2, 1, 2));
        // A time of zero is a time.
        let zero = dir.path().join("zero.pcapng");
        std::fs::write(&zero, capture(&[Some(0)])).unwrap();
        assert_eq!(merged(&[zero]).0, [0]);
    }

    #[test]
    fn only_captures_that_follow_each_other_share_connections() {
        let dir = tempfile::tempdir().unwrap();
        // The chain of the packets, by time, for captures with these names and packet times.
        let chains = |files: &[(&str, &[u64])]| {
            let paths: Vec<PathBuf> = files.iter().map(|(name, times)| {
                let path = dir.path().join(name);
                std::fs::write(&path, capture(&times.iter().map(|time| Some(*time)).collect::<Vec<_>>())).unwrap();
                path
            }).collect();
            let mut merge = Merge::new(paths.iter().map(|path| Input::File(path)).collect());
            let mut found = Vec::new();
            while merge.advance(&mut Summary::default(), |_, _| {}).unwrap() {
                let (chain, time, _) = merge.packet().unwrap();
                found.push((time as u64, chain));
            }
            found
        };
        // Rotated files, also when the next one starts at the time of the last packet.
        assert_eq!(chains(&[("a2", &[20, 30]), ("a1", &[10, 20])]), [(10, 0), (20, 0), (20, 0), (30, 0)]);
        // Two captures of the same time.
        assert_eq!(chains(&[("a", &[10, 11]), ("b", &[10, 11])]), [(10, 0), (10, 1), (11, 0), (11, 1)]);
        assert_eq!(chains(&[("a", &[10]), ("b", &[10])]), [(10, 0), (10, 1)]);
        // Two sensors with rotated files: the name tells which one goes on.
        let sensors: &[(&str, &[u64])] = &[("a1", &[10, 20]), ("b1", &[11, 21]), ("b2", &[30, 40]), ("a2", &[31, 41])];
        assert_eq!(chains(sensors), [(10, 0), (11, 1), (20, 0), (21, 1), (30, 1), (31, 0), (40, 1), (41, 0)]);
    }

    /// The first packets of a capture do not wait for a file that it could continue.
    #[test]
    fn overlapping_captures_keep_the_order_of_time() {
        let dir = tempfile::tempdir().unwrap();
        // The packet times in milliseconds and their chains.
        let order = |files: &[(&str, &[u32])]| {
            let paths: Vec<PathBuf> = files.iter().map(|(name, times)| {
                let words = |words: &[u32]| words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>();
                let mut file = words(&[0xA1B2_C3D4, 0x0004_0002, 0, 0, 65535, 1]);
                // The one byte of a packet is its time, to tell that it goes with its own bytes.
                file.extend(times.iter().flat_map(|time| [words(&[1000, time * 1000, 1, 1]), vec![*time as u8]].concat()));
                let path = dir.path().join(name);
                std::fs::write(&path, file).unwrap();
                path
            }).collect();
            let mut merge = Merge::new(paths.iter().map(|path| Input::File(path)).collect());
            let mut found = Vec::new();
            while merge.advance(&mut Summary::default(), |_, _| {}).unwrap() {
                let (chain, time, packet) = merge.packet().unwrap();
                let time = ((time - 1000.0) * 1000.0).round() as u32;
                assert_eq!(packet.data, [time as u8]);
                found.push((time, chain));
            }
            assert_eq!((merge.open, merge.chains.iter().any(|chain| chain.open)), (0, false));
            found
        };
        // Two sensors.
        assert_eq!(order(&[("a", &[0, 5]), ("b", &[1, 2])]), [(0, 0), (1, 1), (2, 1), (5, 0)]);
        assert_eq!(order(&[("b", &[1, 2]), ("a", &[0, 5])]), [(0, 0), (1, 1), (2, 1), (5, 0)]);
        assert_eq!(order(&[("a", &[0, 5, 8, 300]), ("b", &[1, 2, 200])]), [(0, 0), (1, 1), (2, 1), (5, 0), (8, 0), (200, 1), (300, 0)]);
        // Rotated files of one sensor, whose last packets are late, next to another sensor.
        let rotated: &[(&str, &[u32])] = &[("a1", &[0, 100, 198, 205]), ("a2", &[200, 206, 400]), ("b", &[50, 201, 203, 500])];
        assert_eq!(order(rotated), [(0, 0), (50, 1), (100, 0), (198, 0), (201, 1), (203, 1), (205, 0), (200, 0), (206, 0), (400, 0), (500, 1)]);
        // A short file in the middle, which ends before the one before it is done.
        assert_eq!(order(&[("a1", &[0, 206]), ("a2", &[200, 205, 207]), ("a3", &[208, 220])]), [(0, 0), (206, 0), (200, 0), (205, 0), (207, 0), (208, 0), (220, 0)]);
        // The limit is 10 ms.
        assert_eq!(order(&[("a1", &[0, 211]), ("a2", &[200, 212])]), [(0, 0), (200, 1), (211, 0), (212, 1)]);
    }

    #[test]
    fn standard_input_is_read_once() {
        let dir = tempfile::tempdir().unwrap();
        let options = Options { zeek: ZeekVersion::Native, local_networks: vec![], only: vec![], features: Features::default(), max_connections: 10, lite: false };
        let error = run(&["-".into(), "-".into()], &dir.path().join("out"), &options).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_capture_with_a_cut_off_header_is_not_taken_for_another_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        let mut pcap = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        pcap.resize(24, 0);
        let whole = capture(&[Some(5)]);
        let probe = |bytes: &[u8]| {
            std::fs::write(&path, bytes).unwrap();
            pcap::Reader::probe(&path)
        };
        for cut in [&pcap[..4], &pcap[..23], &whole[..4], &whole[..12], &whole[..20]] {
            assert!(matches!(probe(cut), pcap::Probe::Damaged(_)), "{} bytes", cut.len());
        }
        for other in [&b""[..], b"{\"", b"{\"ts\":1}"] {
            assert!(matches!(probe(other), pcap::Probe::Other(_)));
        }
        assert!(matches!(probe(&pcap), pcap::Probe::Capture(f64::INFINITY)));
        assert!(matches!(probe(&whole), pcap::Probe::Capture(5.0)));
        assert_eq!(find_captures(dir.path()).unwrap(), [path]);
    }

    #[test]
    fn a_dnssec_log_is_read_only_in_extended_mode() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("dnssec.log"), "#not json\n").unwrap();
        assert_eq!([false, true].map(|dnssec| has_plain_logs(dir.path(), dnssec)), [false, true]);
        std::fs::write(dir.path().join("ssl.log"), "{\"ts\":1735689600.5}\n").unwrap();
        let out = dir.path().join("archive");
        assert_eq!(archive_plain_logs(dir.path(), &out, false).unwrap(), 1);
        assert!(archive_plain_logs(dir.path(), &out, true).is_err());
    }

    #[test]
    fn records_without_a_date_are_not_counted() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = test_sink(dir.path());
        let line = JsonLine::new();
        for kind in [Kind::Ssl, Kind::Ssh, Kind::X509, Kind::Dnssec] {
            for time in [253_402_300_800.0, -62_135_596_801.0] {
                sink.write(kind, time, &line).unwrap();
            }
        }
        sink.write_plain_quic(9e18, JsonLine::new()).unwrap();
        assert_eq!((sink.summary.records.total(), sink.summary.records.undated()), (0, 9));
        sink.write(Kind::Ssl, 1_700_000_000.0, &line).unwrap();
        assert_eq!((sink.summary.records.of(Kind::Ssl), sink.summary.records.undated(), sink.writer.finish().unwrap()), (1, 9, 1));
    }

    #[test]
    fn a_replay_keeps_the_pace_of_the_capture() {
        // One capture second lasts one second, half a second at 2x, and no time without pauses.
        assert_eq!([pause(1.0, 1.0), pause(1.0, 2.0), pause(1.0, 0.0)], [1.0, 0.5, 0.0]);
        // An idle hour in the capture lasts two seconds.
        assert_eq!(pause(3600.0, 1.0), LONGEST_PAUSE);
        // The capture time adds the gaps of each file, and a new file starts without a gap.
        let mut pace = Pace::new(0.0);
        for ts in [100.0, 100.5, 103.0] {
            assert!(pace.wait(ts));
        }
        pace.previous = None;
        for ts in [5.0, 6.0, 5.5] {
            assert!(pace.wait(ts));
        }
        assert_eq!(pace.capture_seconds, 4.0);
        assert_eq!(replay_name(&[Input::File(Path::new("-"))]), "standard input");
        assert_eq!(replay_name(&[Input::File(Path::new("some/folder/tls.pcap"))]), "tls.pcap");
        assert_eq!(replay_name(&[Input::File(Path::new("zone-rollover-ecdsa-to-mldsa44.pcap"))]), "zone-rollover-ecdsa-t...");
        assert_eq!(replay_name(&[Input::File(Path::new("a.pcap")), Input::File(Path::new("b.pcap"))]), "2 capture files");
    }

    #[test]
    fn unrotated_logs_are_regrouped_by_hour() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        assert!(!has_plain_logs(&logs, true));
        // 1735689600 is 2025-01-01T00:00:00Z; the second record is in the next hour.
        std::fs::write(logs.join("ssl.log"), "{\"ts\":1735689600.5,\"curve\":\"X25519MLKEM768\"}\n\n{\"ts\":1735693200,\"curve\":\"x25519\"}\n").unwrap();
        std::fs::write(logs.join("ssh.log"), "{\"ts\":1735689601.25,\"kex_alg\":\"mlkem768x25519-sha256\"}").unwrap();
        assert!(has_plain_logs(&logs, true));
        let out = dir.path().join("archive");
        assert_eq!(archive_plain_logs(&logs, &out, true).unwrap(), 3);
        let path = |name: &str| {
            let day = out.join("2025-01-01");
            if cfg!(windows) { day.join(name.replace(':', "_")) } else { day.join(name) }
        };
        for name in ["ssl.00:00:00-01:00:00.log.gz", "ssl.01:00:00-02:00:00.log.gz", "ssh.00:00:00-01:00:00.log.gz"] {
            assert!(path(name).is_file(), "{name}");
        }
        let mut lines = Vec::new();
        crate::gz::for_each_line(&path("ssl.00:00:00-01:00:00.log.gz"), |line| {
            lines.push(String::from_utf8(line.to_vec()).unwrap());
            Ok::<(), io::Error>(())
        })
        .unwrap();
        assert_eq!(lines, ["{\"ts\":1735689600.5,\"curve\":\"X25519MLKEM768\"}"]);
    }

    #[test]
    fn tab_separated_logs_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("x509.log"), "#separator \\x09\n#fields\tts\tfingerprint\n").unwrap();
        let error = archive_plain_logs(dir.path(), &dir.path().join("archive"), true).unwrap_err();
        assert_eq!(error.to_string(), format!("x509.log, line 1: {NOT_JSON_LOGS}"));
    }

    #[test]
    fn a_time_in_milliseconds_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ssl.log"), "{\"ts\":1798675200.0}\n{\"ts\":1798675200000}\n").unwrap();
        let error = archive_plain_logs(dir.path(), &dir.path().join("archive"), true).unwrap_err().to_string();
        assert!(error.starts_with("ssl.log, line 2: the time 1798675200000 "), "{error}");
    }
}
