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

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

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
    pub ssl: u64,
    pub ssh: u64,
    pub x509: u64,
    /// Extended mode: DNSSEC records (`dnssec` log).
    pub dnssec: u64,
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
    /// Records left out because their packets have no date from the year 1 to 9999.
    pub undated: u64,
    /// Why a live capture ended before its limit or a stop. The records before that are kept.
    pub live_failure: Option<String>,
}

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let udp = if self.udp_datagrams > 0 { format!(", {} UDP", self.udp_datagrams) } else { String::new() };
        let fragments = if self.fragments > 0 {
            format!(", {} IP fragments into {} datagrams", self.fragments, self.reassembled)
        } else {
            String::new()
        };
        let dnssec = if self.dnssec > 0 { format!(", {} dnssec", self.dnssec) } else { String::new() };
        let outside = if self.outside > 0 { format!(", {} of them outside --cidr and skipped", self.outside) } else { String::new() };
        write!(
            f,
            "{} packets ({} TCP{udp}, {} tunneled{fragments}, {} other){outside}, {} connections; \
             wrote {} ssl, {} ssh{dnssec} and {} x509 records to {} hourly files",
            self.packets,
            self.tcp_segments,
            self.tunneled,
            self.undecoded,
            self.connections,
            self.ssl,
            self.ssh,
            self.x509,
            self.files
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    Ssl,
    Ssh,
    X509,
    Dnssec,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Ssl => "ssl",
            Kind::Ssh => "ssh",
            Kind::X509 => "x509",
            Kind::Dnssec => "dnssec",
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
        // No folder has such a day, so no count includes the record.
        if !writer::has_date(time) {
            self.summary.undated += 1;
            return Ok(());
        }
        match kind {
            Kind::Ssl => self.summary.ssl += 1,
            Kind::Ssh => self.summary.ssh += 1,
            Kind::X509 => self.summary.x509 += 1,
            Kind::Dnssec => self.summary.dnssec += 1,
        }
        if let Some(live) = &self.live {
            live.record(kind, live_line);
        }
        self.writer.write(kind, time, saved)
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
        self.known_certs.first_sighting((fingerprint.to_string(), host_cert, client_cert), now)
    }
}

/// The certificates logged within the last day.
#[derive(Default)]
struct KnownCerts {
    seen: HashMap<(String, bool, bool), f64>,
    /// When the entries older than a day were last removed.
    pruned: f64,
}

impl KnownCerts {
    const DAY: f64 = 86400.0;

    fn first_sighting(&mut self, key: (String, bool, bool), now: f64) -> bool {
        // A record without a date is left out, so it must not stand for a later one.
        if !writer::has_date(now) {
            return true;
        }
        // Hourly, so that a capture of many days does not keep every certificate.
        if now - self.pruned >= 3600.0 {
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
/// their names. Files that are not pcap or pcapng are skipped.
pub fn find_captures(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let hidden = path.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.'));
        if hidden || !path.is_file() {
            continue;
        }
        if let Some(first) = pcap::Reader::probe(&path) {
            found.push((first, path));
            continue;
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
        if let Err(error) = std::fs::File::open(&path)
            && [".pcap", ".cap"].iter().any(|kind| name.contains(kind)) {
                return Err(io::Error::new(error.kind(), format!("{}: {error}", path.display())));
            }
    }
    found.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(without_copies(found.into_iter().map(|(_, path)| path).collect()))
}

/// Leaves out a capture that is the compressed copy of another one, or the reverse, with a warning.
pub fn without_copies(captures: Vec<PathBuf>) -> Vec<PathBuf> {
    crate::gz::without_copies(captures, |path| path, |path| without_gz(path))
}

/// The name of a file before compression.
fn without_gz(path: &Path) -> PathBuf {
    if path.extension().is_some_and(|extension| extension == "gz") { path.with_extension("") } else { path.to_path_buf() }
}

/// What a directory of unrotated Zeek logs must hold to be read.
pub const NOT_JSON_LOGS: &str = "Zeek logs must be JSON, one record per line, with epoch timestamps (LogAscii::use_json=T).";

/// Zeek's unrotated logs directly inside `dir`: `ssl.log`, `ssh.log` and `x509.log` (and the
/// `dnssec.log` that `pqsee capture --extended` adds), plain or gzip-compressed.
fn plain_logs(dir: &Path) -> Vec<(Kind, PathBuf)> {
    let mut found = Vec::new();
    for kind in [Kind::Ssl, Kind::Ssh, Kind::X509, Kind::Dnssec] {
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
pub fn has_plain_logs(dir: &Path) -> bool {
    !plain_logs(dir).is_empty()
}

/// Regroups the unrotated JSON logs in `dir` into hourly archives below `output`, each record
/// in the UTC hour of its `ts`, and returns how many records it wrote.
pub fn archive_plain_logs(dir: &Path, output: &Path) -> io::Result<u64> {
    use std::io::BufRead;
    let mut writer = writer::HourlyWriter::new(output);
    let mut records = 0;
    for (kind, path) in crate::gz::without_copies(plain_logs(dir), |(_, path)| path, |(kind, _)| kind.name()) {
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
            if !writer::has_date(time) {
                return Err(wrong(&format!("the time {time} is after the year 9999 or before the year 1. The field ts is in seconds since 1970.")));
            }
            writer.write(kind, time, std::str::from_utf8(line).map_err(|_| not_json())?)?;
            records += 1;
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
    Ok(records)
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
            Input::File(path) => pcap::Reader::open(path),
            Input::Live(config) => pcap::Reader::from_read(config.stream()?),
        }
    }
}

/// Parses every capture in order and writes hourly ssl, ssh and x509 archives below `output`.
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

fn run_inputs(inputs: Vec<Input>, output: &Path, options: &Options, replay: Option<&Replay>, info: Option<&SystemInfo>) -> io::Result<Summary> {
    let mut local: Vec<Network> = PRIVATE_NETWORKS.iter().map(|n| Network::parse(n).expect("network")).collect();
    local.extend(options.local_networks.iter().copied());
    let mut sink = Sink {
        local,
        writer: writer::HourlyWriter::new(output),
        known_certs: KnownCerts::default(),
        summary: Summary::default(),
        live: None,
    };
    let mut table = tcp::Table::new(options.zeek, options.features, options.max_connections.max(1), options.lite);
    let mut quic = udp::QuicTable::new(options.zeek, options.features, options.max_connections.max(1));
    let mut dns = dns::DnsUdp::default();
    // Bytes of DNS datagrams handed to the DNSSEC parser.
    let mut dns_parsed = 0u64;
    // Packets outside the --cidr networks.
    let mut outside = 0u64;
    let only = options.only.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
    let extended = options.features.extended;
    let mut decoder = decode::PacketDecoder::with_memory(true, options.lite);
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
    for input in &inputs {
        if stopped {
            break;
        }
        if let Some(pace) = &mut pace {
            pace.previous = None;
        }
        let mut reader = match input {
            Input::File(_) => input.open().map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", input.name())))?,
            // The live source's own message already names the interface.
            Input::Live(_) => input.open()?,
        };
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
        loop {
            let packet = match reader.next_packet() {
                Ok(Some(packet)) => packet,
                Ok(None) => break,
                // A capture cut off mid-write (for example, tcpdump stopped
                // by a signal) still yields its earlier packets.
                Err(e) if matches!(input, Input::Live(_)) => {
                    sink.summary.live_failure = Some(e.to_string());
                    break;
                }
                Err(e) => {
                    sink.summary.damaged.push(format!("{}: {e}", input.name()));
                    break;
                }
            };
            let ts = packet.ts;
            if let Some(pace) = &mut pace {
                if !pace.wait(ts) {
                    stopped = true;
                    break;
                }
                if let Some(live) = &sink.live {
                    live.clock(pace.capture_seconds);
                }
            }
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
            if let Some(live) = &sink.live {
                live.progress(&decoder.counters, packet.linktype, table.connections(), quic.connections(), live::dropped());
            }
        }
    }
    table.finish(&mut sink)?;
    quic.finish(&mut sink)?;
    if let Some(text) = live::ending() {
        livestats::message(&text);
    }
    if replay.is_some() {
        // The last update of the view has the records of the connections that were still open.
        let packets = decoder.counters.packets;
        let noun = if packets == 1 { "packet" } else { "packets" };
        let ending = if stopped { "Stopped the replay after" } else { "Replayed" };
        livestats::message(&format!("{ending} {packets} {noun} of {replay_name}."));
    }
    sink.summary.files = sink.writer.finish()?;
    let mut summary = sink.summary;
    let counters = decoder.counters;
    summary.packets = counters.packets;
    summary.tcp_segments = counters.tcp;
    summary.udp_datagrams = counters.udp;
    summary.tunneled = counters.tunneled;
    summary.fragments = counters.fragments;
    summary.reassembled = counters.reassembled;
    summary.undecoded = counters.undecoded;
    summary.connections = table.connections() + quic.connections();
    summary.bytes = counters.bytes;
    summary.parsed_bytes = table.parsed() + quic.parsed() + dns_parsed;
    let (evicted, cut) = table.shed();
    summary.closed_early = evicted + quic.evicted();
    summary.streams_cut = cut;
    summary.outside = outside;
    Ok(summary)
}

#[cfg(test)]
mod plain_log_tests {
    use super::*;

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
        let start = 1_700_000_000.0;
        for n in 0..100 {
            assert!(known.first_sighting(key(n), start));
        }
        assert!(!known.first_sighting(key(1), start + 80_000.0));
        assert_eq!(known.seen.len(), 100);
        assert!(known.first_sighting(key(1), start + 86_400.0));
        assert_eq!(known.seen.len(), 1);
    }

    #[test]
    fn a_certificate_without_a_date_does_not_hide_a_later_one() {
        let mut known = KnownCerts::default();
        let key = || ("a".to_string(), true, false);
        for time in [9e18, -9e18, f64::NAN] {
            assert!(known.first_sighting(key(), time));
        }
        assert!(known.first_sighting(key(), 1_700_000_000.0));
        assert!(!known.first_sighting(key(), 1_700_000_001.0));
    }

    #[test]
    fn records_without_a_date_are_not_counted() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = Sink {
            local: Vec::new(),
            writer: writer::HourlyWriter::new(dir.path()),
            known_certs: KnownCerts::default(),
            summary: Summary::default(),
            live: None,
        };
        let line = JsonLine::new();
        for kind in [Kind::Ssl, Kind::Ssh, Kind::X509, Kind::Dnssec] {
            for time in [253_402_300_800.0, -62_135_596_801.0] {
                sink.write(kind, time, &line).unwrap();
            }
        }
        sink.write_plain_quic(9e18, JsonLine::new()).unwrap();
        let summary = &sink.summary;
        assert_eq!((summary.ssl, summary.ssh, summary.x509, summary.dnssec, summary.undated), (0, 0, 0, 0, 9));
        sink.write(Kind::Ssl, 1_700_000_000.0, &line).unwrap();
        assert_eq!((sink.summary.ssl, sink.summary.undated, sink.writer.finish().unwrap()), (1, 9, 1));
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
        assert!(!has_plain_logs(&logs));
        // 1735689600 is 2025-01-01T00:00:00Z; the second record is in the next hour.
        std::fs::write(logs.join("ssl.log"), "{\"ts\":1735689600.5,\"curve\":\"X25519MLKEM768\"}\n\n{\"ts\":1735693200,\"curve\":\"x25519\"}\n").unwrap();
        std::fs::write(logs.join("ssh.log"), "{\"ts\":1735689601.25,\"kex_alg\":\"mlkem768x25519-sha256\"}").unwrap();
        assert!(has_plain_logs(&logs));
        let out = dir.path().join("archive");
        assert_eq!(archive_plain_logs(&logs, &out).unwrap(), 3);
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
        let error = archive_plain_logs(dir.path(), &dir.path().join("archive")).unwrap_err();
        assert_eq!(error.to_string(), format!("x509.log, line 1: {NOT_JSON_LOGS}"));
    }

    #[test]
    fn a_time_in_milliseconds_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ssl.log"), "{\"ts\":1798675200.0}\n{\"ts\":1798675200000}\n").unwrap();
        let error = archive_plain_logs(dir.path(), &dir.path().join("archive")).unwrap_err().to_string();
        assert!(error.starts_with("ssl.log, line 2: the time 1798675200000 "), "{error}");
    }
}
