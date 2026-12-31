//! Live statistics for a capture on an interface (`--live`).
//!
//! Every record that the parser writes also goes to [`LiveStats::record`],
//! which counts it with the code of the extended report
//! ([`crate::extended::LiveTally`]), so the live numbers and the report agree.
//! Without `--extended` the run prints only the PQC adoption summary, and the
//! lines that the summary also has count as the summary counts them.
//! A display thread prints the counts on standard error at a fixed interval:
//! as a view that is redrawn in place on a terminal, and as one line per
//! interval when standard error is a file or a pipe.
//!
//! The view compares aggregate client offers with independently counted
//! observations by layer. The right column lists algorithms or traffic
//! details. The hexdump below shows the latest handshake fields.
//!
//! The view shows counts, algorithm names and the hex of the bytes that
//! identify an algorithm: a TLS group and key length, an SSH algorithm
//! name-list, a certificate signature-algorithm OID, the eight header
//! bytes of an RRSIG. Never key material, a certificate key, a signature,
//! or any other payload. The views name the servers of key exchanges, so
//! that they can say which ones to upgrade. The `r` key of the interactive
//! dashboard masks them on screen, in snapshots and in the frame it leaves behind.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{IsTerminal, Write};
use super::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::decode::Counters;
use super::tui;
use super::dated::Admitted;
use super::Kind;
use crate::analyze::{Proto, SummaryVerdict};
use crate::catalog::FAILED;
use crate::extended::{dnssec_name, ike_name, LiveTally, Measure, Named};
use crate::identifiers::{Catalog, Protocol};
use crate::transition::{self, Priority};
use crate::unlisted;

mod components;
mod dashboard;

/// PQC events kept: as many as the rows of Algorithms Seen, which stands beside them.
const MAX_EVENTS: usize = 13;
/// Rows for the events on a screen too narrow for Algorithms Seen.
const NARROW_EVENTS: usize = 6;
/// Distinct (destination, offer, choice) rows of the upgrade targets; the least recent gives way.
const MAX_TARGETS: usize = 1000;

#[derive(Clone)]
struct PqcEvent {
    time: Option<jiff::Timestamp>,
    name: &'static str,
    /// The server of the record: its name, or its address and port.
    destination: Option<String>,
}

/// Who should upgrade so that a key exchange uses PQC.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Action {
    /// The client offered PQC and the server chose a classical key exchange.
    Server,
    /// The client offered no PQC key exchange.
    Client,
    /// The record carries no client offer, so either side may be the cause.
    Unknown,
    /// The key exchange uses PQC.
    Ok,
}

/// The key exchanges with one server, for one client offer and one server choice.
#[derive(Clone, PartialEq, Eq, Hash)]
struct TargetKey {
    protocol: &'static str,
    destination: String,
    /// None without a client list, otherwise the PQC key exchange offered, if any.
    offered: Option<Option<&'static str>>,
    chosen: String,
    pqc: bool,
}

impl TargetKey {
    fn action(&self) -> Action {
        match (self.pqc, self.offered) {
            (true, _) => Action::Ok,
            (false, Some(Some(_))) => Action::Server,
            (false, Some(None)) => Action::Client,
            (false, None) => Action::Unknown,
        }
    }
}

#[derive(Clone)]
struct Target {
    key: TargetKey,
    records: u64,
    last: u64,
}

/// One line of a layer.
#[derive(Clone, Copy)]
enum Row {
    /// The algorithms in use of a measure, and the measure of what the clients offer.
    Algorithm(&'static str, Measure, Option<Measure>),
    /// The key exchanges of TLS and SSH together.
    Sessions,
    /// The TLS handshakes that QUIC carries.
    Quic,
    Tcp,
    Udp,
    Ipv4,
    Ipv6,
    Link,
    Interface,
}

/// TCP/IP combines OSI layers 7–5 in Application and 2–1 in Link.
const APPLICATION: u8 = 4;
const TRANSPORT: u8 = 3;
const SESSION_KEYS: &str = "session keys";
const LAYERS: [(u8, &str, &[Row]); 4] = [
    (
        APPLICATION,
        "APPLICATION",
        &[
            Row::Algorithm("TLS key exchange", Measure::TlsGroup, Some(Measure::TlsGroupOffer)),
            Row::Algorithm("TLS 1.2 signature", Measure::TlsServerSignature, Some(Measure::TlsSignatureOffer)),
            Row::Algorithm("X.509 signature", Measure::CertSignature, None),
            Row::Algorithm("X.509 public key", Measure::CertKey, None),
            Row::Sessions,
            Row::Algorithm("SSH key exchange", Measure::SshKex, Some(Measure::SshKexClientOffer)),
            Row::Algorithm("SSH host key", Measure::SshHostKey, Some(Measure::SshHostKeyClientOffer)),
            Row::Algorithm("DNSSEC RRSIG", Measure::DnsSignature, None),
            Row::Algorithm("DNSSEC DNSKEY", Measure::DnsKey, None),
            Row::Algorithm("IKEv2 key exchange", Measure::IkeKex, Some(Measure::IkeKexOffer)),
            Row::Algorithm("WireGuard KEX", Measure::WireGuardKex, None),
        ],
    ),
    (TRANSPORT, "TRANSPORT", &[Row::Quic, Row::Tcp, Row::Udp]),
    (2, "INTERNET", &[Row::Ipv4, Row::Ipv6]),
    (1, "LINK", &[Row::Link, Row::Interface]),
];

/// The measures of the line that goes to a file or a pipe, by section. With
/// `--extended` the line also has what the peers offer and the fields that
/// only the extended logs carry.
const SECTIONS: [(bool, &[Measure]); 4] = [
    (false, &[Measure::TlsGroup, Measure::SshKex, Measure::IkeKex, Measure::WireGuardKex]),
    (true, &[Measure::TlsGroupOffer, Measure::TlsKeyShare, Measure::SshKexClientOffer, Measure::SshKexServerOffer, Measure::IkeKexOffer]),
    (false, &[Measure::TlsServerSignature, Measure::CertSignature, Measure::CertKey, Measure::SshHostKey, Measure::DnsSignature, Measure::DnsKey]),
    (true, &[Measure::TlsSignatureOffer, Measure::SshHostKeyClientOffer, Measure::SshHostKeyServerOffer]),
];
/// Measures that need the extended logs although their section does not.
const EXTENDED_ONLY: [Measure; 5] =
    [Measure::TlsServerSignature, Measure::DnsSignature, Measure::DnsKey, Measure::IkeKex, Measure::WireGuardKex];

/// The width of the client column and of the layer box with its borders.
const LEFT: usize = 23;
const CENTER: usize = 39;
/// The cells of the bar of a layer.
const BAR_WIDTH: usize = 6;
/// The width of the titles of the lines below the layers.
const TITLE_WIDTH: usize = 10;
/// The width of the view when the terminal does not tell its own.
const DEFAULT_WIDTH: usize = 110;
/// The lines of the hexdump panel, the bytes on one line and the header bytes kept of one field.
const WIRE_ROWS: usize = 9;
const HEX_WIDTH: usize = 24;
const WIRE_BYTES: usize = 2 * HEX_WIDTH;
/// Peers choose SSH names freely; keep the table of names bounded.
const MAX_NAMES: usize = 2_000;

/// The settings of the run, shown at the bottom of the view.
pub struct Setup {
    pub interface: String,
    pub promiscuous: bool,
    pub seconds: Option<f64>,
    pub packets: Option<u64>,
    pub refresh: f64,
    pub extended: bool,
    /// The identifier catalog that names algorithms: `--catalog`, else the built-in one.
    pub catalog: &'static Catalog,
    pub output: String,
    /// The view replays capture files: capture seconds for each second of the
    /// replay, and 0 for a replay without pauses. `interface` then names the files.
    pub replay: Option<f64>,
    /// Interactive full-screen view: keyboard control, alternate screen.
    pub tui: bool,
    /// The `--cidr` networks, comma separated; empty when every packet is parsed.
    pub only: String,
}

/// The handshake field that a hexdump shows.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// The `key_share` extension of a ClientHello or a ServerHello (RFC 9846).
    TlsKeyShare { quic: bool },
    /// The `kex_algorithms` name-list of a KEXINIT message (RFC 4253).
    SshKexInit,
    /// The `signatureAlgorithm` of a certificate (RFC 5280).
    CertSignature,
    /// The first eight bytes of the RDATA of an RRSIG record (RFC 4034).
    DnsSignature,
}

impl Source {
    fn layer(self) -> u8 {
        match self {
            Self::TlsKeyShare { quic: true } => TRANSPORT,
            _ => APPLICATION,
        }
    }
}

/// The header bytes of one handshake field, for the hexdump of the live
/// view: only bytes that identify an algorithm, never key material or
/// payload. For a TLS key share that is the group and the key length.
/// The server of a handshake field, for the fields that the view shows with their server.
pub(crate) struct Server<'a> {
    /// The connection, which links the field to the record logged when the connection ends.
    pub uid: &'a str,
    /// The server name of the ClientHello, when the client sent one.
    pub name: Option<&'a [u8]>,
    pub address: std::net::IpAddr,
    pub port: u16,
    /// The time stamp of the packet.
    pub time: f64,
}

/// The QUIC connections whose PQC key exchange is already an event, at most this many.
const MAX_QUIC_EVENTS: usize = 4096;

/// A server as the view shows it: its name, else its address, then the port.
fn destination(host: String, port: Option<u64>) -> String {
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    port.map_or(host.clone(), |port| format!("{host}:{port}"))
}

pub(crate) struct Wire<'a> {
    pub source: Source,
    /// True for a field that the client sent.
    pub client: bool,
    pub algorithm: Named<'a>,
    /// The name of the algorithm, used when the catalog does not list it.
    pub name: &'a str,
    pub bytes: &'a [u8],
}

/// How the view tags an algorithm.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tag {
    Pqc,
    Classical,
    /// A code point or an OID that no table names: it is neither known as classical nor as post-quantum.
    Unlisted,
}

impl Tag {
    fn of(name: &str) -> Tag {
        let dotted = name.as_bytes().first().is_some_and(u8::is_ascii_digit) && name.contains('.');
        // DNSSEC 253 and 254: the private algorithm behind them can be anything.
        let private = matches!(name, "PRIVATEDNS" | "PRIVATEOID");
        if dotted || private || ["unknown-", "0x", "algorithm ", "private-", "unassigned-"].iter().any(|start| name.starts_with(start)) {
            Tag::Unlisted
        } else {
            Tag::Classical
        }
    }

    /// The tag of a name that the printed summary classifies (without `--extended`).
    fn summary(verdict: SummaryVerdict, name: &str) -> Tag {
        match verdict {
            SummaryVerdict::Pqc => Tag::Pqc,
            SummaryVerdict::Classical => Tag::Classical,
            SummaryVerdict::Unlisted => Tag::Unlisted,
            SummaryVerdict::Unnamed => Tag::of(name),
        }
    }

    fn text(self) -> (Style, &'static str) {
        match self {
            Tag::Pqc => (Style::Pqc, "[pqc]"),
            Tag::Classical => (Style::Warn, "[classical]"),
            Tag::Unlisted => (Style::Dim, "[unlisted]"),
        }
    }
}

/// One hexdump of the panel.
#[derive(Clone)]
struct Event {
    seconds: u64,
    source: Source,
    client: bool,
    tag: Tag,
    name: String,
    /// The length of the whole field.
    length: usize,
    /// Header bytes that identify the algorithm; never key material or payload.
    bytes: Vec<u8>,
    /// The server of a TLS or QUIC key share.
    destination: Option<String>,
}

impl Event {
    fn caption(&self) -> String {
        let hello = if self.client { "ClientHello" } else { "ServerHello" };
        let field = match self.source {
            Source::TlsKeyShare { quic: false } => format!("TLS {hello} key_share"),
            Source::TlsKeyShare { quic: true } => format!("QUIC Initial, TLS {hello} key_share"),
            Source::SshKexInit => format!("SSH {} KEXINIT kex_algorithms", if self.client { "client" } else { "server" }),
            Source::CertSignature => "X.509 signatureAlgorithm".to_string(),
            Source::DnsSignature => "DNSSEC RRSIG type covered, algorithm, labels, TTL".to_string(),
        };
        format!("L{} {field}", self.source.layer())
    }
}

/// Where the view keeps the names of the algorithms in use.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Slot {
    Measure(Measure),
    Quic,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    Plain,
    Bold,
    Dim,
    Title,
    Good,
    Pqc,
    Warn,
    Info,
    /// Bold orange: a sovereign PQC algorithm is in the traffic.
    Alert,
    /// Bold red: an algorithm that the guidance disallows now.
    Urgent,
}

/// The colors of a rendered line: the classic terminal colors, or MATRIX
/// green on black with classical algorithms in red.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Palette {
    Classic,
    Matrix,
}

impl Style {
    fn code(self, palette: Palette) -> &'static str {
        if palette == Palette::Matrix {
            return match self {
                Style::Plain | Style::Good => "\x1b[32;40m",
                Style::Bold => "\x1b[1;32;40m",
                Style::Dim => "\x1b[2;32;40m",
                Style::Title => "\x1b[1;97;40m",
                Style::Pqc => "\x1b[1;92;40m",
                Style::Warn => "\x1b[91;40m",
                Style::Info => "\x1b[92;40m",
                Style::Alert => "\x1b[1;38;5;208;40m",
                Style::Urgent => "\x1b[1;38;5;196;40m",
            };
        }
        match self {
            Style::Plain => "",
            Style::Bold => "\x1b[1m",
            Style::Dim => "\x1b[2m",
            Style::Title => "\x1b[1;36m",
            Style::Good => "\x1b[32m",
            Style::Pqc => "\x1b[1;32m",
            Style::Warn => "\x1b[33m",
            Style::Info => "\x1b[36m",
            Style::Alert => "\x1b[1;38;5;208m",
            Style::Urgent => "\x1b[1;38;5;196m",
        }
    }
}

type Runs = Vec<(Style, String)>;

fn width_of(runs: &Runs) -> usize {
    runs.iter().map(|(_, text)| text.chars().count()).sum()
}

/// One line of the view: runs of text in one style each.
#[derive(Default)]
struct Line(Runs);

impl Line {
    fn of(style: Style, text: impl Into<String>) -> Line {
        Line(vec![(style, text.into())])
    }

    fn add(mut self, style: Style, text: impl Into<String>) -> Line {
        self.0.push((style, text.into()));
        self
    }

    fn len(&self) -> usize {
        width_of(&self.0)
    }

    /// The line cut to `width` columns, with colors when `color` is set.
    fn render(&self, width: usize, color: bool) -> String {
        self.paint(width, color.then_some(Palette::Classic))
    }

    /// The line cut to `width` columns, in `palette` or without colors.
    fn paint(&self, width: usize, palette: Option<Palette>) -> String {
        let (mut out, mut left) = (String::new(), width);
        for (style, text) in &self.0 {
            if left == 0 {
                break;
            }
            let part: String = text.chars().take(left).collect();
            left -= part.chars().count();
            match palette.map(|palette| style.code(palette)) {
                Some(code) if !code.is_empty() => out += &format!("{code}{part}\x1b[0m"),
                _ => out += &part,
            }
        }
        out
    }
}

/// A titled list of items on as many lines as it needs.
fn wrapped(title: &str, items: Vec<Runs>, joiner: &str, width: usize) -> Vec<Line> {
    let mut lines = vec![Line::of(Style::Title, format!("{title:<TITLE_WIDTH$}"))];
    for item in items {
        let line = lines.last_mut().expect("a first line");
        let first = line.len() <= TITLE_WIDTH;
        if !first && line.len() + joiner.chars().count() + width_of(&item) > width {
            lines.push(Line::of(Style::Plain, " ".repeat(TITLE_WIDTH)));
        } else if !first {
            line.0.push((Style::Dim, joiner.to_string()));
        }
        lines.last_mut().expect("a line").0.extend(item);
    }
    lines
}

/// The characters of the drawing: box lines and bars, or plain ASCII.
struct Glyphs {
    horizontal: char,
    vertical: char,
    top: (char, char),
    middle: (char, char),
    bottom: (char, char),
    full: char,
    empty: char,
    edge: char,
    rule: &'static str,
    dot: &'static str,
    /// The T-joints where a divided panel meets the frame above and below it.
    tee: (char, char),
    /// The cursor of the interactive table and the names of the arrow keys.
    pointer: char,
    arrows: (&'static str, &'static str),
    /// Marks for an algorithm in use: post-quantum, classical, and unlisted.
    marks: (char, char, char),
    /// The chart: the latest point, a rise, a fall, a level step, a steep
    /// step, and the grid dots.
    plot: [char; 6],
    /// A step trace instead of slopes: the corners that leave a level and
    /// enter the next, for a rise (╯╭) and for a fall (╮╰).
    corners: Option<[char; 4]>,
    /// Digital rain behind the chart, drawn from these characters.
    rain: Option<&'static [char]>,
}

const UTF8: Glyphs = Glyphs {
    horizontal: '━',
    vertical: '┃',
    top: ('┏', '┓'),
    middle: ('┣', '┫'),
    bottom: ('┗', '┛'),
    full: '█',
    empty: '░',
    edge: '│',
    rule: "─",
    dot: " · ",
    tee: ('┳', '┻'),
    pointer: '▸',
    arrows: ("↑↓", "←→"),
    marks: ('✓', '✗', '?'),
    plot: ['*', '/', '\\', '-', '|', '.'],
    corners: None,
    rain: None,
};

/// The NEON theme of the interactive dashboard: rounded frames, segmented
/// bars and a step trace, in the classic colors.
const NEON: Glyphs = Glyphs {
    horizontal: '─',
    vertical: '│',
    top: ('╭', '╮'),
    middle: ('├', '┤'),
    bottom: ('╰', '╯'),
    full: '▰',
    empty: '▱',
    edge: '┊',
    rule: "─",
    dot: " · ",
    tee: ('┬', '┴'),
    pointer: '❯',
    arrows: ("↑↓", "←→"),
    marks: ('✓', '✗', '?'),
    plot: ['•', '─', '─', '─', '│', '·'],
    corners: Some(['╯', '╭', '╮', '╰']),
    rain: None,
};

/// Half-width katakana and digits: one column each, like the rain of code
/// in a famous film.
const RAIN: [char; 30] = [
    'ｱ', 'ｲ', 'ｳ', 'ｴ', 'ｵ', 'ｶ', 'ｷ', 'ｸ', 'ｹ', 'ｺ', 'ｻ', 'ｼ', 'ｽ', 'ｾ', 'ｿ', 'ﾀ', 'ﾁ', 'ﾂ', 'ﾃ', 'ﾄ', 'ﾅ', 'ﾆ', 'ﾇ', 'ﾈ',
    'ﾊ', 'ﾋ', 'ﾌ', '0', '1', '7',
];

/// The MATRIX theme: square frames, shaded bars, a step trace and digital
/// rain behind the chart, in green on black.
const MATRIX: Glyphs = Glyphs {
    horizontal: '─',
    vertical: '│',
    top: ('┌', '┐'),
    middle: ('├', '┤'),
    bottom: ('└', '┘'),
    full: '▓',
    empty: '░',
    edge: '╎',
    rule: "─",
    dot: " : ",
    tee: ('┬', '┴'),
    pointer: '»',
    arrows: ("↑↓", "←→"),
    marks: ('✓', '✗', '?'),
    plot: ['■', '─', '─', '─', '│', ' '],
    corners: Some(['┘', '┌', '┐', '└']),
    rain: Some(&RAIN),
};

const ASCII: Glyphs = Glyphs {
    horizontal: '=',
    vertical: '|',
    top: ('+', '+'),
    middle: ('+', '+'),
    bottom: ('+', '+'),
    full: '#',
    empty: '.',
    edge: '|',
    rule: "-",
    dot: " | ",
    tee: ('+', '+'),
    pointer: '>',
    arrows: ("j k", "[ ]"),
    marks: ('+', '-', '?'),
    plot: ['*', '/', '\\', '-', '|', '.'],
    corners: None,
    rain: None,
};

/// The printed view and interactive dashboard share the same 39-column stack.
fn layer_heading(number: u8, name: &str, gauge: Option<(&str, u64, u64)>, glyphs: &Glyphs) -> Line {
    let horizontal = |n: usize| glyphs.horizontal.to_string().repeat(n);
    // The title of the layer closes the box of the layer above it.
    let (open, close) = if number == APPLICATION { glyphs.top } else { glyphs.middle };
    let label = format!("{number} {name}");
    let mut title = Line::of(Style::Info, format!("{open}{} ", glyphs.horizontal)).add(Style::Bold, label.clone());
    match gauge {
        Some((unit, part, all)) => {
            let filled = if all == 0 { 0 } else { ((part as f64 / all as f64) * BAR_WIDTH as f64).round() as usize };
            let fill = CENTER.saturating_sub(label.chars().count() + BAR_WIDTH + unit.len() + 15);
            title = title
                .add(Style::Info, format!(" {} ", horizontal(fill)))
                .add(Style::Dim, format!("{unit} "))
                .add(Style::Good, glyphs.full.to_string().repeat(filled))
                .add(Style::Dim, glyphs.empty.to_string().repeat(BAR_WIDTH - filled))
                .add(if part > 0 { Style::Good } else { Style::Plain }, format!(" {:>6} ", share(part, all)));
        }
        None => title = title.add(Style::Info, format!(" {}", horizontal(CENTER.saturating_sub(label.chars().count() + 5)))),
    }
    title.add(Style::Info, close.to_string())
}

fn measure_line(title: &str, share: &str, count: &str, style: Style, selected: bool, glyphs: &Glyphs) -> Line {
    // Borrow the gap before the count for long ratios, keeping the edge fixed.
    Line::of(Style::Info, glyphs.vertical.to_string())
        .add(if selected { Style::Title } else { Style::Plain }, if selected { ">" } else { " " })
        .add(if selected { Style::Bold } else { Style::Plain }, format!("{} ", fit(title, 17)))
        .add(style, format!("{share:>6}"))
        .add(Style::Plain, format!("{count:>11} "))
        .add(Style::Info, glyphs.vertical.to_string())
}

/// One line of a layer, before it is drawn.
struct Lane {
    client: Runs,
    title: String,
    share: String,
    count: String,
    server: Runs,
    share_style: Style,
}

/// The packet counters of the parser.
#[derive(Clone, Copy, Default)]
struct Traffic {
    counters: Counters,
    linktype: u32,
    tcp_connections: u64,
    quic_connections: u64,
    /// Packets the kernel dropped before PQSee read them.
    dropped: u64,
}

#[derive(Default)]
struct Counts {
    tally: LiveTally,
    records: u64,
    /// The algorithms in use: (line, name) → (records, tag).
    names: HashMap<(Slot, String), (u64, Tag)>,
    /// The traditional algorithms in use, by transition priority: the times that records name each.
    traditional: HashMap<(Priority, &'static str), u64>,
    /// The key shares of QUIC Initial packets, (post-quantum, all): of the servers, and of the clients.
    /// The record of a QUIC handshake comes when its connection ends, so the view counts the key shares.
    quic: [(u64, u64); 2],
    /// The latest handshake fields, one for each kind of field.
    wire: VecDeque<Event>,
    // One event for each catalog match in use. Names refer to the catalog of the run.
    pqc_events: VecDeque<PqcEvent>,
    /// The QUIC connections whose PQC key exchange is an event already, by
    /// uid, so that their record at the end of the connection adds no second one.
    quic_events: HashSet<String>,
    /// The QUIC connections whose server key share passed and whose record
    /// has not come yet, by uid: whether the share is post-quantum.
    quic_pending: HashMap<String, bool>,
    /// QUIC server key shares that came without their connection, so that no record can match them, (post-quantum, all).
    quic_unmatched: (u64, u64),
    /// Key exchanges by server: (records, sequence number of the latest).
    targets: HashMap<TargetKey, (u64, u64)>,
    sequence: u64,
    /// Packets, bytes and time at the last update, for the rates.
    rate_from: Option<(u64, u64, f64)>,
    packet_rate: f64,
    bit_rate: f64,
}

impl Counts {
    /// The PQC records and all records of the Application and Transport
    /// layers: the log records, plus the QUIC server key shares whose
    /// connection has no record yet, which the Transport row counts as soon
    /// as they pass.
    fn record_totals(&self) -> (u64, u64) {
        let (_, application) = self.tally.pqc_totals();
        let quic_pqc = self.quic_pending.values().filter(|&&pqc| pqc).count() as u64 + self.quic_unmatched.0;
        let quic_all = self.quic_pending.len() as u64 + self.quic_unmatched.1;
        (application + quic_pqc, self.records + quic_all)
    }

    /// Keeps the newest events by record time, newest first. A record comes
    /// when its connection ends, so a long connection can arrive after newer
    /// ones; it goes to its place in time. Among events of the same second,
    /// and for an event without a time, the later arrival comes first.
    fn event(&mut self, event: PqcEvent) {
        let at = match event.time {
            None => 0,
            Some(time) => self.pqc_events.iter().position(|e| e.time.is_some_and(|other| other <= time)).unwrap_or(self.pqc_events.len()),
        };
        self.pqc_events.insert(at, event);
        self.pqc_events.truncate(MAX_EVENTS);
    }

    /// Counts one key exchange with a server. A full table drops its least recent row.
    fn target(&mut self, key: TargetKey) {
        self.sequence += 1;
        let sequence = self.sequence;
        if !self.targets.contains_key(&key) && self.targets.len() >= MAX_TARGETS {
            let oldest = self.targets.iter().min_by_key(|&(_, &(_, last))| last).map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.targets.remove(&oldest);
            }
        }
        let entry = self.targets.entry(key).or_default();
        entry.0 += 1;
        entry.1 = sequence;
    }

    /// The upgrade targets, servers to upgrade first, then the most frequent.
    fn targets(&self, most: usize) -> Vec<Target> {
        let mut targets: Vec<Target> =
            self.targets.iter().map(|(key, &(records, last))| Target { key: key.clone(), records, last }).collect();
        targets.sort_by(|a, b| {
            (a.key.action(), std::cmp::Reverse(a.records), std::cmp::Reverse(a.last))
                .cmp(&(b.key.action(), std::cmp::Reverse(b.records), std::cmp::Reverse(b.last)))
        });
        targets.truncate(most);
        targets
    }

    /// Counts one more record of an algorithm in use.
    fn name(&mut self, slot: Slot, name: String, tag: Tag) {
        let room = self.names.len() < MAX_NAMES;
        match self.names.get_mut(&(slot, name.clone())) {
            Some(entry) => entry.0 += 1,
            None if room => {
                self.names.insert((slot, name), (1, tag));
            }
            None => {}
        }
    }
}

/// Counts shared by the parser and the display thread.
pub struct LiveStats {
    setup: Setup,
    system: Option<super::SystemInfo>,
    /// Wi-Fi or Ethernet and the negotiated speed of a live capture's interface.
    link: super::Link,
    started: Instant,
    local_start: String,
    /// The time in the capture files of a replay, in seconds, as the bits of an `f64`.
    capture_clock: AtomicU64,
    traffic: Mutex<Traffic>,
    counts: Mutex<Counts>,
    /// Seconds from the start to the end of the view, as the bits of an `f64`; 0 while it runs.
    ended: AtomicU64,
    /// The dashboard's `r` key masked the servers; the printed frame masks them too.
    redact: AtomicBool,
}

/// A stand-in for a server name or address, the same throughout a run. The hash
/// is keyed anew each run, so nobody can test guesses against a screenshot.
fn stand_in(destination: &str) -> String {
    use std::hash::{BuildHasher, RandomState};
    static KEY: std::sync::LazyLock<RandomState> = std::sync::LazyLock::new(RandomState::new);
    let (host, port) = match destination.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() && (!host.contains(':') || host.starts_with('[')) => (host, Some(port)),
        _ => (destination, None),
    };
    let masked = format!("server-{:04x}", KEY.hash_one(host) & 0xffff);
    port.map_or(masked.clone(), |port| format!("{masked}:{port}"))
}

/// The view of the last live session, for its summary after the reports.
static LAST: Mutex<Option<Arc<LiveStats>>> = Mutex::new(None);

/// A short table of the last live session or replay, at most once: the
/// capture, then each measure with records, its PQC share and its top algorithm.
pub fn summary() -> Option<String> {
    let stats = lock(&LAST).take()?;
    Some(stats.summary_table(utf8()).join("\n"))
}

/// What the live view has on the screen. One lock covers every write, so a
/// frame and a message never mix.
struct Screen {
    stats: Option<Arc<LiveStats>>,
    /// Standard error is a terminal: the view is redrawn in place.
    terminal: bool,
    color: bool,
    /// The TUI alternate screen is showing the view.
    alt: bool,
    /// The terminal input mode of the full-screen view. Dropping it restores the mode before.
    raw: Option<tui::RawMode>,
    /// Lines of the frame on the screen.
    drawn: usize,
    /// The last line written to a file or a pipe.
    last: String,
}

static SCREEN: Mutex<Screen> =
    Mutex::new(Screen { stats: None, terminal: false, color: false, alt: false, raw: None, drawn: 0, last: String::new() });

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The columns and rows of the terminal on standard error.
#[cfg(unix)]
fn terminal_size() -> Option<(usize, usize)> {
    // SAFETY: TIOCGWINSZ fills the zeroed winsize that the pointer names.
    let size = unsafe {
        let mut size: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ as _, &mut size) != 0 {
            return None;
        }
        size
    };
    (size.ws_col > 0 && size.ws_row > 0).then(|| (usize::from(size.ws_col), usize::from(size.ws_row)))
}

#[cfg(windows)]
fn terminal_size() -> Option<(usize, usize)> {
    use windows_sys::Win32::System::Console::*;
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: the console API writes to a live buffer. Use the visible
    // window dimensions, since scrollback can be much taller.
    if unsafe { GetConsoleScreenBufferInfo(GetStdHandle(STD_ERROR_HANDLE), &mut info) } == 0 {
        return None;
    }
    let rect = info.srWindow;
    window_size([rect.Left, rect.Top, rect.Right, rect.Bottom])
}

/// The columns and rows of a console window from its left, top, right and bottom edges, which are
/// part of it. `None` for a window without any, such as an inverted one.
#[cfg(any(windows, test))]
fn window_size([left, top, right, bottom]: [i16; 4]) -> Option<(usize, usize)> {
    let cells = |first: i16, last: i16| usize::try_from(i32::from(last) - i32::from(first) + 1).ok().filter(|n| *n > 0);
    Some((cells(left, right)?, cells(top, bottom)?))
}

#[cfg(not(any(unix, windows)))]
fn terminal_size() -> Option<(usize, usize)> {
    None
}

/// True when the locale says that the terminal shows UTF-8.
fn utf8() -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
        .is_some_and(|value| value.to_ascii_lowercase().replace('-', "").contains("utf8"))
}

/// A count with thousands separators.
pub(super) fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn clock(seconds: u64) -> String {
    format!("{:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60)
}

impl Screen {
    /// Leaves the full-screen view, once: a second time would move the cursor back over what was
    /// printed since. The input mode goes first, since it also turned off line endings.
    fn leave(&mut self) {
        self.raw = None;
        if std::mem::take(&mut self.alt) {
            eprint!("\x1b[?25h\x1b[?1049l");
            self.drawn = 0;
        }
    }

    /// Writes the current counts: over the last frame on a terminal, as one more line elsewhere.
    fn draw(&mut self) {
        let Some(stats) = &self.stats else { return };
        let mut out = String::new();
        if self.terminal {
            // A line that wraps, or a frame taller than the terminal, would break
            // the move back to the top of the frame.
            let (columns, rows) = terminal_size().unwrap_or((DEFAULT_WIDTH + 1, 60));
            let width = columns.saturating_sub(1);
            if self.drawn > 0 {
                out += &format!("\x1b[{}A", self.drawn);
            }
            let frame = stats.frame(width.max(40), rows.saturating_sub(1).max(4), utf8());
            for line in &frame {
                out += &format!("\r\x1b[2K{}\n", line.render(width, self.color));
            }
            // A terminal that became shorter leaves old lines below the frame.
            for _ in frame.len()..self.drawn {
                out += "\r\x1b[2K\n";
            }
            if self.drawn > frame.len() {
                out += &format!("\x1b[{}A", self.drawn - frame.len());
            }
            self.drawn = frame.len();
        } else {
            // The last update of a capture repeats the line before it when nothing arrived since.
            let line = stats.line();
            if line == self.last {
                return;
            }
            out = format!("{line}\n");
            self.last = line;
        }
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(out.as_bytes());
        let _ = stderr.flush();
    }
}

/// Prints a message below the live view, after a last update of the view, and
/// ends the view so that the message stays where it is. Without a live view
/// this is a plain message.
pub fn message(text: &str) {
    let mut screen = lock(&SCREEN);
    if screen.stats.is_some() {
        if screen.alt {
            // Leave the full-screen view so the message stays visible.
            screen.leave();
        } else if screen.terminal {
            // Clear what the terminal echoed for Ctrl-C.
            eprint!("\r\x1b[2K");
        }
        screen.draw();
        screen.stats = None;
    }
    eprintln!("{text}");
}

/// A count in at most five columns: 4,200 is "4.2k" and 11,247 is "11k".
fn compact(n: u64) -> String {
    match n {
        0..=999 => n.to_string(),
        1_000..=9_999 => format!("{:.1}k", n as f64 / 1e3),
        10_000..=999_999 => format!("{:.0}k", n as f64 / 1e3),
        1_000_000..=9_999_999 => format!("{:.1}M", n as f64 / 1e6),
        10_000_000..=999_999_999 => format!("{:.0}M", n as f64 / 1e6),
        1_000_000_000..=999_999_999_999 => format!("{:.0}G", n as f64 / 1e9),
        1_000_000_000_000..=999_999_999_999_999 => format!("{:.0}T", n as f64 / 1e12),
        1_000_000_000_000_000..=999_999_999_999_999_999 => format!("{:.0}P", n as f64 / 1e15),
        _ => format!("{:.0}E", n as f64 / 1e18),
    }
}

fn share(part: u64, all: u64) -> String {
    if all == 0 {
        "-".to_string()
    } else {
        format!("{:.1}%", 100.0 * part as f64 / all as f64)
    }
}

/// The share of packets the kernel dropped, of those it had, and whether it
/// is high enough to warn about: "1.2%", or "<0.1%" for a few.
pub(super) fn drop_share(dropped: u64, packets: u64) -> Option<(String, bool)> {
    if dropped == 0 {
        return None;
    }
    let fraction = dropped as f64 / dropped.saturating_add(packets) as f64;
    let text = if fraction < 0.001 { "<0.1%".to_string() } else { format!("{:.1}%", 100.0 * fraction) };
    Some((text, fraction >= super::live::DROP_WARNING))
}

fn plural(n: u64, noun: &str) -> String {
    format!("{} {noun}{}", grouped(n), if n == 1 { "" } else { "s" })
}

fn bytes_text(bytes: u64) -> String {
    if bytes < 1_000 {
        return format!("{bytes} B");
    }
    // A data center link fills terabytes: at most 8 columns up to 18.4 EB.
    scaled(bytes as f64, &["kB", "MB", "GB", "TB", "PB", "EB"])
}

/// `value` with one decimal in the largest of the 1,000-fold `units`, from
/// 1e3 up, that keeps it under 1,000 after rounding: 999,960 is "1.0 MB",
/// not "1000.0 kB".
pub(super) fn scaled(value: f64, units: &[&str]) -> String {
    let mut scaled = value / 1e3;
    for unit in &units[..units.len() - 1] {
        if scaled < 999.95 {
            return format!("{scaled:.1} {unit}");
        }
        scaled /= 1e3;
    }
    format!("{scaled:.1} {}", units[units.len() - 1])
}

/// The rate against the negotiated speed of the link, when the system
/// reports one: "1.0 Mbit/s of 239.0 Mbit/s link".
fn link_rate_text(bits: f64, link: &super::Link) -> String {
    match link.bits {
        Some(max) => format!("{} of {} link", rate_text(bits), rate_text(max as f64)),
        None => rate_text(bits),
    }
}

pub(super) fn rate_text(bits: f64) -> String {
    scaled(bits, &["kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"])
}

/// `text` cut or padded to `width` columns.
fn fit(text: &str, width: usize) -> String {
    let cut: String = text.chars().take(width).collect();
    format!("{cut:<width$}")
}

/// The name of a link type of a capture.
fn link_name(linktype: u32) -> &'static str {
    match linktype {
        1 => "Ethernet",
        0 | 108 => "Loopback",
        12 | 14 | 101 | 228 | 229 => "Raw IP",
        113 | 276 => "Cooked",
        _ => "Link",
    }
}

/// The log field that the names of a measure come from, for [`transition`].
fn name_field(measure: Measure) -> Option<&'static str> {
    Some(match measure {
        // The wireguard log writes the names of TLS.
        Measure::TlsGroup | Measure::WireGuardKex => "curve",
        Measure::TlsServerSignature => "signature_scheme",
        Measure::SshKex => "kex_alg",
        Measure::SshHostKey => "host_key_alg",
        Measure::CertSignature => "certificate.sig_alg",
        Measure::DnsSignature | Measure::DnsKey => "dnssec",
        Measure::IkeKex => "ike",
        _ => return None,
    })
}

/// Whether PQSee knows the name as post-quantum, whatever the catalog in use says.
fn named_post_quantum(measure: Measure, name: &str) -> bool {
    let field = if measure == Measure::CertKey { Some("certificate.sig_alg") } else { name_field(measure) };
    field.and_then(|field| transition::classify(field, name)).is_some_and(|verdict| verdict.priority.is_post_quantum())
}

/// The transition priority and the name of a traditional algorithm in a log record.
fn traditional(measure: Measure, name: &str, row: &serde_json::Value) -> Option<(Priority, &'static str)> {
    let field = match measure {
        Measure::CertKey => {
            // The size and the curve decide.
            let text = |key: &str| row.get(key).and_then(|value| value.as_str()).unwrap_or("");
            let bits = row.get("certificate.key_length").and_then(|value| value.as_i64()).map(i128::from);
            return transition::traditional_key(text("certificate.key_alg"), text("certificate.key_type"), text("certificate.curve"), bits);
        }
        _ => name_field(measure)?,
    };
    transition::traditional(field, name)
}

/// The IANA name of a classical TLS signature scheme, or its code point. DSA has the names of TLS 1.2.
fn signature_scheme(code: u64) -> String {
    let name = match code {
        0x0201 => "rsa_pkcs1_sha1",
        0x0202 => "dsa_sha1",
        0x0203 => "ecdsa_sha1",
        0x0301 => "rsa_pkcs1_sha224",
        0x0302 => "dsa_sha224",
        0x0303 => "ecdsa_sha224",
        0x0402 => "dsa_sha256",
        0x0502 => "dsa_sha384",
        0x0602 => "dsa_sha512",
        0x0708 => "sm2sig_sm3",
        0x0401 => "rsa_pkcs1_sha256",
        0x0403 => "ecdsa_secp256r1_sha256",
        0x0501 => "rsa_pkcs1_sha384",
        0x0503 => "ecdsa_secp384r1_sha384",
        0x0601 => "rsa_pkcs1_sha512",
        0x0603 => "ecdsa_secp521r1_sha512",
        0x0804 => "rsa_pss_rsae_sha256",
        0x0805 => "rsa_pss_rsae_sha384",
        0x0806 => "rsa_pss_rsae_sha512",
        0x0807 => "ed25519",
        0x0808 => "ed448",
        0x0809 => "rsa_pss_pss_sha256",
        0x080a => "rsa_pss_pss_sha384",
        0x080b => "rsa_pss_pss_sha512",
        0x081a => "ecdsa_brainpoolP256r1tls13_sha256",
        0x081b => "ecdsa_brainpoolP384r1tls13_sha384",
        0x081c => "ecdsa_brainpoolP512r1tls13_sha512",
        _ => return format!("0x{code:04x}"),
    };
    name.to_string()
}

/// A name as the view prints it: printable ASCII, at most 40 characters.
fn printable(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(40).collect()
}

/// The algorithms of one line as "[pqc] a 3, b 2 +1 [classical] c 4": as many
/// names as `room` columns hold, then how many more there are, then the records alone.
fn tagged(names: &[(String, u64, Tag)], room: usize) -> Runs {
    type Named<'a> = &'a (String, u64, Tag);
    let of = |tag: Tag| -> Vec<Named> { names.iter().filter(|(_, _, t)| *t == tag).collect() };
    let groups: Vec<(Tag, Vec<Named>)> =
        [Tag::Pqc, Tag::Classical, Tag::Unlisted].into_iter().map(|tag| (tag, of(tag))).filter(|(_, list)| !list.is_empty()).collect();
    // The text of a group with its first `shown` names; with none, its records.
    let part = |list: &[Named], shown: usize| -> String {
        if shown == 0 {
            return grouped(list.iter().map(|(_, n, _)| n).sum());
        }
        let mut text = list.iter().take(shown).map(|(name, n, _)| format!("{name} {}", grouped(*n))).collect::<Vec<_>>().join(", ");
        if list.len() > shown {
            text += &format!(" +{}", list.len() - shown);
        }
        text
    };
    // How many names each group shows, most generous first. The first group keeps its
    // names longest; a plan that is shorter than the groups leaves the last groups out.
    let plans: &[&[usize]] = match groups.len() {
        0 => return Vec::new(),
        1 => &[&[3], &[2], &[1], &[0]],
        2 => &[&[2, 2], &[2, 1], &[1, 1], &[2, 0], &[1, 0], &[1], &[0, 0]],
        _ => &[&[2, 2, 1], &[2, 1, 0], &[1, 1, 0], &[1, 0, 0], &[1, 0], &[1], &[0, 0, 0]],
    };
    let build = |plan: &[usize]| -> Runs {
        let mut runs = Runs::new();
        for ((tag, list), shown) in groups.iter().zip(plan) {
            let (style, text) = tag.text();
            runs.push((style, format!("{}{text}", if runs.is_empty() { "" } else { " " })));
            runs.push((if *tag == Tag::Pqc { Style::Good } else { Style::Plain }, format!(" {}", part(list, (*shown).min(list.len())))));
        }
        runs
    };
    plans.iter().map(|plan| build(plan)).find(|runs| width_of(runs) <= room).unwrap_or_else(|| build(plans[plans.len() - 1]))
}

/// Always count PQC offers in the numerator, including when there are none.
fn offered((pqc, all): (u64, u64)) -> Runs {
    if all == 0 {
        return Runs::new();
    }
    let count = format!("{}/{}", compact(pqc), compact(all));
    vec![(Style::Plain, "PQC offered ".to_string()), (Style::Bold, count)]
}

/// The lines of a hexdump: the offset, the bytes and their ASCII text.
fn hexdump(bytes: &[u8], glyphs: &Glyphs) -> Vec<Line> {
    bytes
        .chunks(HEX_WIDTH)
        .enumerate()
        .map(|(row, chunk)| {
            let mut hex = String::new();
            for (i, byte) in chunk.iter().enumerate() {
                hex += &format!("{byte:02x} ");
                if i + 1 == HEX_WIDTH / 2 {
                    hex.push(' ');
                }
            }
            let text: String = chunk.iter().map(|b| if b.is_ascii_graphic() || *b == b' ' { char::from(*b) } else { '.' }).collect();
            Line::of(Style::Dim, format!("  {:04x}  ", row * HEX_WIDTH))
                .add(Style::Info, fit(&hex, 3 * HEX_WIDTH + 2))
                .add(Style::Dim, format!("{0}{1}{0}", glyphs.edge, fit(&text, HEX_WIDTH)))
        })
        .collect()
}

fn local_time(start: &jiff::Zoned) -> String {
    start.strftime("%Y-%m-%d %H:%M:%S %Z").to_string()
}

/// Shared by the printed lanes and the interactive measure table.
struct Observation {
    title: &'static str,
    used: (u64, u64),
    offer: Option<(u64, u64)>,
    names: Vec<(String, u64, Tag)>,
}

impl LiveStats {
    pub fn new(setup: Setup) -> Arc<Self> {
        Self::with_info(setup, None)
    }

    pub(super) fn with_info(setup: Setup, info: Option<&super::SystemInfo>) -> Arc<Self> {
        let tally = LiveTally::new(setup.catalog, !setup.extended);
        let link = if setup.replay.is_none() { super::Link::of(&setup.interface) } else { super::Link::default() };
        Arc::new(LiveStats {
            setup,
            system: info.cloned(),
            link,
            started: Instant::now(),
            local_start: local_time(&jiff::Zoned::now()),
            capture_clock: AtomicU64::new(0f64.to_bits()),
            traffic: Mutex::new(Traffic::default()),
            counts: Mutex::new(Counts { tally, ..Counts::default() }),
            ended: AtomicU64::new(0),
            redact: AtomicBool::new(false),
        })
    }

    /// The time in the capture files of a replay, before each packet.
    pub fn clock(&self, capture_seconds: f64) {
        self.capture_clock.store(capture_seconds.to_bits(), Ordering::Relaxed);
    }

    /// Seconds since the capture began: on the wall clock for an interface, in
    /// the time stamps of the packets for a replay.
    fn seconds(&self) -> f64 {
        match self.setup.replay {
            Some(_) => f64::from_bits(self.capture_clock.load(Ordering::Relaxed)),
            None => self.started.elapsed().as_secs_f64(),
        }
    }

    /// How a replay paces the packets.
    fn replay_text(speed: f64) -> String {
        if speed > 0.0 { format!("replay at {speed}x") } else { "replay without pauses".to_string() }
    }

    /// The packet counters of the parser, after each packet.
    pub fn progress(&self, counters: &Counters, linktype: u32, tcp_connections: u64, quic_connections: u64, dropped: u64) {
        let mut t = lock(&self.traffic);
        t.dropped = dropped;
        t.counters = *counters;
        t.linktype = linktype;
        t.tcp_connections = tcp_connections;
        t.quic_connections = quic_connections;
    }

    /// Counts one log record.
    pub(crate) fn record(&self, record: &Admitted, line: &str) {
        self.show(record.kind(), line);
    }

    /// A record that does not parse is skipped.
    fn show(&self, kind: Kind, line: &str) {
        let proto = match kind {
            Kind::Ssl => Proto::Ssl,
            Kind::Ssh => Proto::Ssh,
            Kind::X509 => Proto::X509,
            Kind::Dnssec => Proto::Dnssec,
            Kind::Ike => Proto::Ike,
            Kind::WireGuard => Proto::WireGuard,
        };
        let row: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
        let text = |name: &str| row.get(name).and_then(|value| value.as_str()).filter(|text| !text.is_empty()).map(printable);
        let number = |name: &str| row.get(name).and_then(|value| value.as_u64());
        let mut counts = lock(&self.counts);
        counts.records += 1;
        // The record replaces its QUIC server key share in the totals.
        if kind == Kind::Ssl
            && let Some(uid) = text("uid") {
                counts.quic_pending.remove(&uid);
            }
        let found = counts.tally.record(proto, line.as_bytes());
        // The server: its TLS name, else its address and port.
        let destination = || Some(destination(text("server_name").or_else(|| text("id.resp_h"))?, number("id.resp_p")));
        // A QUIC key exchange is an event when the server key share shows it.
        let shown = kind == Kind::Ssl
            && text("pqsee.transport").as_deref() == Some("quic")
            && text("uid").is_some_and(|uid| counts.quic_events.remove(&uid));
        if self.setup.tui && !found.is_empty() {
            // Use the original log time even when a replay is accelerated.
            let time = row.get("ts").and_then(|v| v.as_f64()).and_then(|ts| jiff::Timestamp::from_second(ts.floor() as i64).ok());
            let destination = destination();
            for (i, &(measure, name)) in found.iter().enumerate() {
                // A certificate can use the same algorithm for its key and signature.
                if !(shown && measure == Measure::TlsGroup) && !found[..i].iter().any(|&(_, previous)| previous == name) {
                    counts.event(PqcEvent { time, name, destination: destination.clone() });
                }
            }
        }
        // A failed SSH negotiation chose no algorithm.
        let agreed = |key: &str| text(key).filter(|name| name != FAILED);
        // The key exchange with this server, for the upgrade targets.
        let exchange = match kind {
            Kind::Ssl => text("curve").map(|chosen| {
                let quic = text("pqsee.transport").as_deref() == Some("quic");
                (if quic { "QUIC" } else { "TLS" }, chosen, Measure::TlsGroup)
            }),
            Kind::Ssh => agreed("kex_alg").map(|chosen| ("SSH", chosen, Measure::SshKex)),
            _ => None,
        };
        if self.setup.tui
            && let Some((protocol, chosen, measure)) = exchange
            && let Some(destination) = destination()
        {
            let pqc = found.iter().find(|(m, _)| *m == measure).map(|(_, name)| *name);
            let offered = counts.tally.last_kex_offer();
            let key = TargetKey { protocol, destination, offered, chosen: pqc.map_or(chosen, str::to_string), pqc: pqc.is_some() };
            counts.target(key);
        }
        // The name of the algorithm in use: the catalog's for a post-quantum one, else the record's.
        // Without --extended, the summary's verdict tags the record's name.
        let mut seen: Vec<(Slot, String, Tag)> = Vec::new();
        let tally = &counts.tally;
        let mut note = |measure: Measure, other: Option<String>| {
            let entry = match (found.iter().find(|(m, _)| *m == measure), other, tally.summary_verdict(measure)) {
                (Some((_, name)), _, _) => Some((name.to_string(), Tag::Pqc)),
                (None, Some(_), Some(SummaryVerdict::Unnamed)) | (None, None, _) => None,
                (None, Some(name), Some(verdict)) => Some((name.clone(), Tag::summary(verdict, &name))),
                // What a custom catalog lacks is unlisted in the report, too.
                (None, Some(name), None) if tally.last_unlisted(measure) || named_post_quantum(measure, &name) => Some((name, Tag::Unlisted)),
                (None, Some(name), None) => Some((name.clone(), Tag::of(&name))),
            };
            if let Some((name, tag)) = entry {
                seen.push((Slot::Measure(measure), name, tag));
            }
        };
        match kind {
            Kind::Ssl => {
                note(Measure::TlsGroup, text("curve"));
                note(Measure::TlsServerSignature, number("pqsee.server_signature").map(signature_scheme));
            }
            Kind::Ssh => {
                note(Measure::SshKex, agreed("kex_alg"));
                note(Measure::SshHostKey, agreed("host_key_alg"));
            }
            Kind::X509 => {
                note(Measure::CertSignature, text("certificate.sig_alg").or_else(|| text("pqsee.sig_alg_oid")));
                // The curve of an elliptic curve key decides its transition priority.
                let curve = text("certificate.curve").filter(|_| text("certificate.key_alg").as_deref() == Some("id-ecPublicKey"));
                note(Measure::CertKey, text("certificate.key_alg"));
                if let (Some(curve), Some((_, name, _))) = (curve, seen.last_mut().filter(|(slot, ..)| *slot == Slot::Measure(Measure::CertKey))) {
                    *name = printable(&format!("{name} {curve}"));
                }
            }
            Kind::Dnssec => {
                let measure = match text("rrtype").as_deref() {
                    Some("RRSIG") => Some(Measure::DnsSignature),
                    Some("DNSKEY" | "CDNSKEY") => Some(Measure::DnsKey),
                    _ => None,
                };
                if let (Some(measure), Some(algorithm)) = (measure, number("algorithm")) {
                    note(measure, Some(dnssec_name(algorithm as u32)));
                }
            }
            // The methods run together, so a post-quantum one, which the tally finds, makes the tunnel
            // post-quantum. One without a name can be post-quantum, too.
            Kind::Ike => {
                let more = row.get("additional_key_exchanges").and_then(|list| list.as_array());
                let codes: Vec<u32> = number("key_exchange").into_iter().chain(more.into_iter().flatten().filter_map(|code| code.as_u64())).map(|code| code as u32).collect();
                let unlisted = codes.iter().find(|code| !unlisted::classical_code(Protocol::IkeKe, **code));
                note(Measure::IkeKex, unlisted.or(codes.first()).map(|code| ike_name(*code)));
            }
            Kind::WireGuard => note(Measure::WireGuardKex, text("key_exchange")),
        }
        for (slot, name, tag) in seen {
            if tag != Tag::Pqc
                && let Slot::Measure(measure) = slot
                && let Some(found) = traditional(measure, &name, &row)
            {
                *counts.traditional.entry(found).or_default() += 1;
            }
            counts.name(slot, name, tag);
        }
    }

    /// Keeps the header bytes of one handshake field for the hexdump.
    pub(crate) fn wire(&self, wire: Wire) {
        self.wire_to(wire, None);
    }

    /// A handshake field with its server. The record of a QUIC connection
    /// comes when the connection ends, so a PQC key exchange that a QUIC
    /// server key share shows is an event at once, with the server.
    pub(crate) fn wire_to(&self, wire: Wire, server: Option<Server>) {
        let seconds = self.seconds() as u64;
        let mut counts = lock(&self.counts);
        // Without --extended, the summary's labels decide what is post-quantum.
        let verdict = counts.tally.summary_verdict_of(&wire.algorithm, wire.name);
        let pqc = match (verdict, wire.source, wire.client, &wire.algorithm) {
            (Some(verdict), ..) if verdict != SummaryVerdict::Pqc => None,
            (_, Source::TlsKeyShare { .. }, false, Named::TlsGroup(code)) => counts.tally.observe_server_group(*code),
            _ => counts.tally.post_quantum(&wire.algorithm),
        };
        let (tag, name) = match (pqc, verdict, &wire.algorithm) {
            (Some(name), _, _) => (Tag::Pqc, name.to_string()),
            (None, Some(verdict), _) => (Tag::summary(verdict, wire.name), printable(wire.name)),
            (None, None, Named::Dnssec(number)) => {
                let name = dnssec_name(*number);
                (Tag::of(&name), name)
            }
            (None, None, Named::TlsGroup(code)) if !unlisted::classical_code(Protocol::TlsGroup, *code) => (Tag::Unlisted, printable(wire.name)),
            (None, None, Named::SshKex(name)) if named_post_quantum(Measure::SshKex, name) => (Tag::Unlisted, printable(wire.name)),
            (None, None, _) => (Tag::of(wire.name), printable(wire.name)),
        };
        let destination = server.as_ref().map(|server| {
            let host = server.name.map(|name| printable(&String::from_utf8_lossy(name)));
            destination(host.unwrap_or_else(|| server.address.to_string()), Some(u64::from(server.port)))
        });
        if let (Some(server), Some(name), Source::TlsKeyShare { quic: true }, false) = (&server, pqc, wire.source, wire.client)
            && self.setup.tui
        {
            if counts.quic_events.len() >= MAX_QUIC_EVENTS {
                counts.quic_events.clear();
            }
            counts.quic_events.insert(server.uid.to_string());
            let time = jiff::Timestamp::from_second(server.time.floor() as i64).ok();
            counts.event(PqcEvent { time, name, destination: destination.clone() });
        }
        if wire.source == (Source::TlsKeyShare { quic: true }) {
            let side = usize::from(wire.client);
            counts.quic[side].0 += u64::from(tag == Tag::Pqc);
            counts.quic[side].1 += 1;
            if !wire.client {
                // With the table full, the totals count the connection when its record comes.
                match &server {
                    Some(server) if counts.quic_pending.len() < MAX_QUIC_EVENTS => {
                        counts.quic_pending.insert(server.uid.to_string(), tag == Tag::Pqc);
                    }
                    Some(_) => {}
                    None => {
                        counts.quic_unmatched.0 += u64::from(tag == Tag::Pqc);
                        counts.quic_unmatched.1 += 1;
                    }
                }
            }
            if !wire.client {
                counts.name(Slot::Quic, name.clone(), tag);
                // Seen now. The record of the connection counts it later.
                if tag != Tag::Pqc
                    && let Some(found) = transition::traditional("curve", &name)
                {
                    counts.traditional.entry(found).or_default();
                }
            }
        }
        // The identifier as the bytes carry it, so that a reader finds it in the hexdump.
        let name = match &wire.algorithm {
            Named::TlsGroup(code) => format!("{name} (0x{code:04x})"),
            Named::Dnssec(number) if !name.starts_with("algorithm ") => format!("{name} ({number})"),
            Named::Oid(oid) if name != *oid => format!("{name} ({})", printable(oid)),
            _ => name,
        };
        // One hexdump for each kind of field: the panel shows the variety, not the busiest protocol.
        counts.wire.retain(|event| event.source != wire.source);
        // A key share contributes only its entry header (group and key
        // length); the share bytes are key material. Callers already pass
        // headers, and this cap keeps it so.
        let (length, shown) = match wire.source {
            Source::TlsKeyShare { .. } if wire.bytes.len() >= 4 => (
                4 + usize::from(u16::from_be_bytes([wire.bytes[2], wire.bytes[3]])),
                &wire.bytes[..4],
            ),
            Source::TlsKeyShare { .. } => (wire.bytes.len(), wire.bytes),
            _ => (wire.bytes.len(), &wire.bytes[..wire.bytes.len().min(WIRE_BYTES)]),
        };
        counts.wire.push_front(Event { seconds, source: wire.source, client: wire.client, tag, name, length, bytes: shown.to_vec(), destination });
    }

    /// Whether the view has the line: some lines need the extended logs, and
    /// IKEv2 and WireGuard have a line once there is a tunnel.
    fn has(&self, row: Row, counts: &Counts) -> bool {
        match row {
            Row::Algorithm(_, measure @ (Measure::IkeKex | Measure::WireGuardKex), _) => counts.tally.coverage(measure).records > 0,
            Row::Algorithm(_, measure, _) => self.setup.extended || !EXTENDED_ONLY.contains(&measure),
            Row::Quic => self.setup.extended,
            _ => true,
        }
    }

    fn observation(&self, row: Row, counts: &Counts) -> Option<Observation> {
        let coverage = |measure: Measure| {
            let coverage = counts.tally.coverage(measure);
            (coverage.pqc, coverage.with_value)
        };
        let names = |slot: Slot| -> Vec<(String, u64, Tag)> {
            let mut names: Vec<(String, u64, Tag)> =
                counts.names.iter().filter(|((s, _), _)| *s == slot).map(|((_, name), (n, tag))| (name.clone(), *n, *tag)).collect();
            names.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            names
        };
        let algorithms = |title, used, offer: Option<(u64, u64)>, names| {
            Some(Observation { title, used, offer: offer.filter(|_| self.setup.extended), names })
        };
        match row {
            Row::Algorithm(title, used, offer) => algorithms(title, coverage(used), offer.map(coverage), names(Slot::Measure(used))),
            Row::Sessions => {
                let (tls, ssh) = (coverage(Measure::TlsGroup), coverage(Measure::SshKex));
                let (tls_offer, ssh_offer) = (coverage(Measure::TlsGroupOffer), coverage(Measure::SshKexClientOffer));
                let unlisted = |slot: Slot| counts.names.iter().filter(|((s, _), (_, tag))| *s == slot && *tag == Tag::Unlisted).map(|(_, (n, _))| *n).sum::<u64>();
                let mut sessions = Vec::new();
                for (protocol, (pqc, all), measure) in [("TLS", tls, Measure::TlsGroup), ("SSH", ssh, Measure::SshKex)] {
                    let other = unlisted(Slot::Measure(measure));
                    for (n, tag) in [(pqc, Tag::Pqc), ((all - pqc).saturating_sub(other), Tag::Classical), (other, Tag::Unlisted)] {
                        if n > 0 {
                            sessions.push((protocol.to_string(), n, tag));
                        }
                    }
                }
                let offer = (tls_offer.0 + ssh_offer.0, tls_offer.1 + ssh_offer.1);
                algorithms(SESSION_KEYS, (tls.0 + ssh.0, tls.1 + ssh.1), Some(offer), sessions)
            }
            Row::Quic => algorithms("QUIC key exchange", counts.quic[0], Some(counts.quic[1]), names(Slot::Quic)),
            _ => None,
        }
    }

    fn lane(&self, row: Row, counts: &Counts, traffic: &Traffic, room: usize, dot: &str) -> Lane {
        if let Some(Observation { title, used, offer, names }) = self.observation(row, counts) {
            let client = offered(offer.unwrap_or((0, 0)));
            let server = match tagged(&names, room) {
                runs if runs.is_empty() => vec![(Style::Dim, "no record yet".to_string())],
                runs => runs,
            };
            let share_style = if used.0 > 0 { Style::Good } else { Style::Plain };
            let count = format!("{}/{}", compact(used.0), compact(used.1));
            return Lane { client, title: title.to_string(), share: share(used.0, used.1), count, server, share_style };
        }
        // A line of traffic: the share of the packets that have the protocol.
        let packets = traffic.counters.packets;
        let carried = |title: String, part: u64, detail: String| {
            let share = if matches!(row, Row::Tcp | Row::Udp) { share(part, packets) } else { String::new() };
            let count = format!("{}/{}", compact(part), compact(packets));
            Lane { client: Runs::new(), title, share, count, server: vec![(Style::Plain, detail)], share_style: Style::Plain }
        };
        match row {
            Row::Algorithm(..) | Row::Sessions | Row::Quic => unreachable!(),
            Row::Tcp => {
                let detail = format!("{}{dot}{}", plural(traffic.counters.tcp, "segment"), plural(traffic.tcp_connections, "connection"));
                carried("TCP packets".to_string(), traffic.counters.tcp, detail)
            }
            Row::Udp => {
                let detail = format!("{}{dot}{}", plural(traffic.counters.udp, "datagram"), plural(traffic.quic_connections, "QUIC connection"));
                carried("UDP packets".to_string(), traffic.counters.udp, detail)
            }
            Row::Ipv4 => carried("IPv4 packets".to_string(), traffic.counters.ipv4, plural(traffic.counters.ipv4, "packet")),
            Row::Ipv6 => carried("IPv6 packets".to_string(), traffic.counters.ipv6, plural(traffic.counters.ipv6, "packet")),
            Row::Link => {
                let other = packets.saturating_sub(traffic.counters.ipv4 + traffic.counters.ipv6);
                let detail = format!("{}{dot}{}{dot}{} without IP", plural(packets, "frame"), bytes_text(traffic.counters.bytes), grouped(other));
                carried(format!("{} frames", link_name(traffic.linktype)), packets, detail)
            }
            Row::Interface => {
                let mode = match self.setup.replay {
                    Some(speed) => Self::replay_text(speed),
                    None => format!("promiscuous {}", if self.setup.promiscuous { "on" } else { "off" }),
                };
                let medium = self.link.medium.map(|medium| format!("{dot}{}", medium.name())).unwrap_or_default();
                let drops = drop_share(traffic.dropped, traffic.counters.packets)
                    .map(|(share, _)| format!("{dot}dropped {} ({share})", grouped(traffic.dropped)))
                    .unwrap_or_default();
                let detail = format!("{}{drops}{medium}{dot}{mode}", link_rate_text(counts.bit_rate, &self.link));
                Lane {
                    client: Runs::new(),
                    title: if self.setup.replay.is_some() { "capture file".to_string() } else { self.setup.interface.clone() },
                    share: String::new(),
                    count: format!("{}/s", compact(counts.packet_rate.round() as u64)),
                    server: vec![(Style::Plain, detail)],
                    share_style: Style::Plain,
                }
            }
        }
    }

    /// PQC share of observed key exchanges, using the same server totals as the rows.
    fn gauge(&self, layer: u8, counts: &Counts) -> Option<(&'static str, u64, u64)> {
        let coverage = |measure: Measure| {
            let coverage = counts.tally.coverage(measure);
            (coverage.pqc, coverage.with_value)
        };
        let (tls, ssh) = (coverage(Measure::TlsGroup), coverage(Measure::SshKex));
        match layer {
            APPLICATION => Some(("kex", tls.0 + ssh.0, tls.1 + ssh.1)),
            TRANSPORT if self.setup.extended => Some(("QUIC", counts.quic[0].0, counts.quic[0].1)),
            _ => None,
        }
    }

    fn stop_condition(&self) -> String {
        match (self.setup.seconds, self.setup.packets) {
            (Some(seconds), Some(packets)) => format!("{seconds} s or {} packets", grouped(packets)),
            (Some(seconds), None) => format!("{seconds} s"),
            (None, Some(packets)) => format!("{} packets", grouped(packets)),
            (None, None) => "Ctrl-C".to_string(),
        }
    }

    fn update_rates(counts: &mut Counts, traffic: &Traffic, now: f64) {
        let (packets, bytes) = (traffic.counters.packets, traffic.counters.bytes);
        // The rates since the update before this one.
        match counts.rate_from {
            Some((before, bytes_before, then)) if now - then >= 0.5 => {
                let seconds = now - then;
                counts.packet_rate = packets.saturating_sub(before) as f64 / seconds;
                counts.bit_rate = 8.0 * bytes.saturating_sub(bytes_before) as f64 / seconds;
                counts.rate_from = Some((packets, bytes, now));
            }
            None => counts.rate_from = Some((packets, bytes, now)),
            _ => {}
        }
    }

    /// The view: at most `rows` lines of at most `width` columns.
    fn frame(&self, width: usize, rows: usize, utf8: bool) -> Vec<Line> {
        let glyphs = if utf8 { &UTF8 } else { &ASCII };
        let traffic = *lock(&self.traffic);
        let mut counts = lock(&self.counts);
        let now = self.seconds();
        let packets = traffic.counters.packets;
        Self::update_rates(&mut counts, &traffic, now);
        let counts = &*counts;
        let separator = || Line::of(Style::Dim, glyphs.rule.repeat(width));
        let room = width.saturating_sub(LEFT + CENTER + 3);

        let mut lines = Vec::new();
        let left = Line::of(Style::Bold, format!("PQSee {} live", env!("CARGO_PKG_VERSION")))
            .add(Style::Plain, format!("{}{} {}", glyphs.dot, if self.setup.replay.is_some() { "replay of" } else { "post-quantum cryptography on" }, self.setup.interface))
            .add(Style::Dim, format!("{0}{1}{0}{2}", glyphs.dot, plural(packets, "packet"), plural(counts.record_totals().1, "record")));
        let right = format!("{} {}", clock(now as u64), if self.setup.replay.is_some() { "capture time" } else { "elapsed" });
        let gap = width.saturating_sub(left.len() + right.chars().count()).max(1);
        lines.push(left.add(Style::Plain, " ".repeat(gap)).add(Style::Bold, right));
        let unique = counts.tally.pqc_totals().0;
        let accumulated = counts.record_totals().0;
        lines.push(
            Line::of(Style::Dim, format!("Started {}{}", self.local_start, glyphs.dot))
                .add(Style::Bold, grouped(accumulated))
                .add(Style::Plain, if accumulated == 1 { " PQC record" } else { " PQC records" })
                .add(Style::Dim, glyphs.dot)
                .add(Style::Bold, format!("{unique}/{}", counts.tally.pqc_catalog_entries()))
                .add(Style::Plain, if unique == 1 { " unique PQC identifier used" } else { " unique PQC identifiers used" }),
        );
        lines.push(
            Line::of(Style::Bold, fit("Client offers", LEFT))
                .add(Style::Dim, format!("  {} {:>6} {:>10}  ", fit("TCP/IP layers", 17), "share", "part/all"))
                .add(Style::Bold, "   Server Accepted Algo"),
        );

        let horizontal = |n: usize| glyphs.horizontal.to_string().repeat(n);
        for (number, name, rows) in LAYERS.iter() {
            let mut title = Line::of(Style::Plain, " ".repeat(LEFT));
            title.0.extend(layer_heading(*number, name, self.gauge(*number, counts), glyphs).0);
            lines.push(title);
            for row in rows.iter().copied().filter(|row| self.has(*row, counts)) {
                let lane = self.lane(row, counts, &traffic, room, glyphs.dot);
                let client = Line(lane.client);
                let gap = LEFT.saturating_sub(client.len());
                let mut line = client.add(Style::Plain, " ".repeat(gap));
                line.0.extend(measure_line(&lane.title, &lane.share, &lane.count, lane.share_style, false, glyphs).0);
                line = line.add(Style::Plain, "   ");
                line.0.extend(lane.server);
                lines.push(line);
            }
        }
        // The hexdumps start on the line that closes the box.
        lines.push(
            Line::of(Style::Title, fit("WIRE", TITLE_WIDTH))
                .add(Style::Dim, fit("latest fields", LEFT - TITLE_WIDTH))
                .add(Style::Info, format!("{}{}{}", glyphs.bottom.0, horizontal(CENTER - 2), glyphs.bottom.1))
                .add(Style::Dim, "   hex of algorithm headers only, no keys or payload"),
        );
        let mut panel: Vec<Line> = Vec::new();
        let redact = self.redact.load(Ordering::Relaxed);
        for event in &counts.wire {
            let dump = hexdump(&event.bytes, glyphs);
            // A field that does not fit leaves its lines to a shorter one.
            if panel.len() + 1 + dump.len() > WIRE_ROWS {
                continue;
            }
            let (style, tag) = event.tag.text();
            panel.push(
                Line::of(Style::Dim, format!("{} ", clock(event.seconds)))
                    .add(Style::Bold, event.caption())
                    .add(style, format!("  {tag}"))
                    .add(if event.tag == Tag::Pqc { Style::Good } else { Style::Plain }, format!(" {}", event.name))
                    .add(Style::Dim, format!("  {}", plural(event.length as u64, "byte")))
                    .add(Style::Info, event.destination.as_ref().map(|d| if redact { format!("  {}", stand_in(d)) } else { format!("  {d}") }).unwrap_or_default()),
            );
            panel.extend(dump);
        }
        if panel.is_empty() {
            panel.push(Line::of(Style::Dim, "no handshake field yet"));
        }
        // The panel keeps its height, so that the view does not move.
        panel.resize_with(WIRE_ROWS, Line::default);
        lines.extend(panel);
        lines.push(separator());

        let stop = self.stop_condition();
        let dim = |value| vec![(Style::Dim, value)];
        let mut settings = vec![
            vec![(Style::Dim, "PQC catalog ".into()), (Style::Bold, counts.tally.pqc_catalog_entries().to_string()), (Style::Dim, " identifiers".into())],
            dim(match self.setup.replay {
                Some(speed) => Self::replay_text(speed),
                None => format!("stop after {stop}"),
            }),
            dim(format!("refresh {} s", self.setup.refresh)),
        ];
        if self.setup.extended {
            settings.push(dim("extended fields".into()));
        }
        if !self.setup.only.is_empty() {
            settings.push(dim(format!("only {} ({} packets outside skipped)", self.setup.only, grouped(traffic.counters.outside))));
        }
        settings.push(dim(format!("output {}", self.setup.output)));
        settings.push(dim(format!("unlisted identifiers that may be PQC {}", counts.tally.unlisted())));
        lines.extend(wrapped("Settings", settings, glyphs.dot, width));
        // Reserve space even when the terminal cannot show the full hexdump.
        if let Some(info) = &self.system {
            let footer = info.rows(traffic.counters.tcp, traffic.counters.udp);
            lines.truncate(rows.saturating_sub(footer.len()));
            for (label, value) in footer {
                lines.push(Line::of(Style::Title, format!("{label:<TITLE_WIDTH$}")).add(Style::Dim, value));
            }
        }
        // A terminal with few rows gets the top of the view.
        lines.truncate(rows);
        lines
    }

    /// The view as plain text.
    pub fn text(&self, width: usize) -> Vec<String> {
        self.frame(width, usize::MAX, true).iter().map(|line| line.render(width, false).trim_end().to_string()).collect()
    }

    /// The measures of the line for a file or a pipe.
    fn measures(&self) -> Vec<Measure> {
        SECTIONS
            .iter()
            .filter(|(extended, _)| self.setup.extended || !extended)
            .flat_map(|(_, measures)| measures.iter().copied())
            .filter(|measure| self.setup.extended || !EXTENDED_ONLY.contains(measure))
            .collect()
    }

    /// The summary table of the session. Records that arrive after the view
    /// ends, such as QUIC connections that close with the capture, count too.
    fn summary_table(&self, utf8: bool) -> Vec<String> {
        let counts = lock(&self.counts);
        let traffic = lock(&self.traffic);
        let c = &traffic.counters;
        let ended = f64::from_bits(self.ended.load(Ordering::Relaxed));
        let seconds = if ended > 0.0 { ended } else { self.seconds() };
        let source = if self.setup.replay.is_some() { format!("replay of {}", self.setup.interface) } else { self.setup.interface.clone() };
        let dot = if utf8 { " · " } else { ", " };
        let title = format!(
            "PQSee live session summary: {source}{dot}{}{dot}{}{dot}{}{dot}{} TCP and {} QUIC connections",
            clock(seconds as u64),
            plural(c.packets, "packet"),
            bytes_text(c.bytes),
            grouped(traffic.tcp_connections),
            grouped(traffic.quic_connections),
        );
        let mut rows: Vec<[String; 4]> = Vec::new();
        for row in LAYERS.iter().flat_map(|(_, _, rows)| rows.iter().copied()) {
            if matches!(row, Row::Sessions) || !self.has(row, &counts) {
                continue;
            }
            let Some(Observation { title, used, names, .. }) = self.observation(row, &counts) else { continue };
            if used.1 == 0 {
                continue;
            }
            // The PQC algorithm in use, else the classical one that PQC should replace.
            let top = names
                .iter()
                .find(|(_, _, tag)| *tag == Tag::Pqc)
                .or_else(|| names.first())
                .map(|(name, n, tag)| format!("{} {name} {}", tag.text().1, grouped(*n)))
                .unwrap_or_default();
            rows.push([title.to_string(), format!("{}/{}", grouped(used.0), grouped(used.1)), share(used.0, used.1), top]);
        }
        // By now every connection has its record, QUIC ones included, so the
        // records alone are the total; the key shares would count QUIC twice.
        let (unique, pqc) = counts.tally.pqc_totals();
        let all = counts.records;
        let total = ["All records".to_string(), format!("{}/{}", grouped(pqc), grouped(all)), share(pqc, all),
                     format!("{unique} unique PQC {}", if unique == 1 { "identifier" } else { "identifiers" })];
        let header = ["Measure", "PQC/all", "Share", "Top algorithm in use"].map(str::to_string);
        let mut widths = [0; 4];
        for cells in rows.iter().chain([&header, &total]) {
            for (width, cell) in widths.iter_mut().zip(cells) {
                *width = (*width).max(cell.chars().count());
            }
        }
        // A session without records says so across the four columns.
        let empty = "No TLS, QUIC, SSH, X.509, DNSSEC, IKEv2 or WireGuard record named an algorithm";
        let inner = |widths: &[usize; 4]| widths.iter().sum::<usize>() + 9;
        if rows.is_empty() {
            widths[3] += empty.len().saturating_sub(inner(&widths));
        }
        let [h, v, tl, tm, tr, ml, mm, mr, bl, bm, br] =
            if utf8 { ["─", "│", "┌", "┬", "┐", "├", "┼", "┤", "└", "┴", "┘"] } else { ["-", "|", "+", "+", "+", "+", "+", "+", "+", "+", "+"] };
        let rule = |left: &str, middle: &str, right: &str| {
            let parts: Vec<String> = widths.iter().map(|w| h.repeat(w + 2)).collect();
            format!("{left}{}{right}", parts.join(middle))
        };
        let line = |cells: &[String; 4]| {
            let parts: Vec<String> = cells
                .iter()
                .zip(widths)
                .enumerate()
                .map(|(i, (cell, w))| if i == 1 || i == 2 { format!(" {cell:>w$} ") } else { format!(" {cell:<w$} ") })
                .collect();
            format!("{v}{}{v}", parts.join(v))
        };
        let mut lines = vec![String::new(), title, rule(tl, tm, tr), line(&header), rule(ml, mm, mr)];
        if rows.is_empty() {
            let w = inner(&widths);
            lines.push(format!("{v} {empty:<w$} {v}"));
        }
        lines.extend(rows.iter().map(line));
        lines.push(rule(ml, mm, mr));
        lines.push(line(&total));
        lines.push(rule(bl, bm, br));
        lines
    }

    /// One line for a log file: the clock, the packets, and each measure that has records.
    pub fn line(&self) -> String {
        let counts = lock(&self.counts);
        let mut parts = vec![format!("{} packets", lock(&self.traffic).counters.packets)];
        for measure in self.measures() {
            let coverage = counts.tally.coverage(measure);
            if coverage.with_value > 0 {
                parts.push(format!("{} {} of {}", measure.label(), coverage.pqc, coverage.with_value));
            }
        }
        format!("[{}] {}", clock(self.seconds() as u64), parts.join("; "))
    }
}

/// The display thread. Dropping it stops the thread and ends the live view.
pub struct Display {
    stats: Arc<LiveStats>,
    stop: Arc<AtomicBool>,
    /// The key reader thread is another one, detached: it blocks on stdin and ends with the process.
    thread: Option<JoinHandle<()>>,
}

impl Display {
    /// Prints the statistics every `interval` until it is dropped or a message ends the view.
    /// With `--tui` on a terminal, the view is full-screen and interactive
    /// instead; without a terminal it falls back to the printed lines.
    pub fn start(stats: Arc<LiveStats>, _interval: Duration) -> Display {
        // A Windows console without escape-sequence support gets plain lines.
        let terminal = std::io::stderr().is_terminal() && tui::enable_ansi();
        let color = terminal && std::env::var_os("NO_COLOR").is_none() && std::env::var("TERM").map_or(true, |term| term != "dumb");
        let tui_active = stats.setup.tui && terminal && std::io::stdin().is_terminal();
        if stats.setup.tui && !tui_active {
            eprintln!("--tui needs a terminal; showing the printed live view instead.");
        }
        let mut raw = None;
        if tui_active {
            eprint!("\x1b[?1049h\x1b[?25l");
            raw = Some(tui::RawMode::enter());
        }
        *lock(&LAST) = Some(Arc::clone(&stats));
        let view = Arc::clone(&stats);
        *lock(&SCREEN) = Screen { stats: Some(Arc::clone(&stats)), terminal, color, alt: tui_active, raw, drawn: 0, last: String::new() };
        let keys = tui_active.then(tui::spawn_keys);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            if let Some(keys) = keys {
                dashboard::run(&stats, &stopped, keys);
                return;
            }
            while !stopped.load(Ordering::Relaxed) {
                {
                    let mut screen = lock(&SCREEN);
                    if screen.stats.is_none() {
                        break;
                    }
                    screen.draw();
                }
                let deadline = Instant::now() + Duration::from_secs_f64(stats.setup.refresh.clamp(0.1, 3600.0));
                while Instant::now() < deadline && !stopped.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now())));
                }
            }
        });
        Display { stats: view, stop, thread: Some(thread) }
    }
}

impl Drop for Display {
    fn drop(&mut self) {
        self.stats.ended.store(self.stats.seconds().to_bits(), Ordering::Relaxed);
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let mut screen = lock(&SCREEN);
        screen.stats = None;
        screen.leave();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn stats(extended: bool) -> Arc<LiveStats> {
        LiveStats::new(Setup {
            interface: "test0".to_string(),
            promiscuous: true,
            seconds: Some(20.0),
            packets: None,
            refresh: 1.0,
            extended,
            catalog: Catalog::builtin(),
            output: "out".to_string(),
            replay: None,
            tui: false,
            only: String::new(),
        })
    }

    #[test]
    fn names_keep_their_spaces_and_lose_control_characters() {
        assert_eq!(printable("Ethernet 2"), "Ethernet 2");
        assert_eq!(printable("a\x1b[31m\tb\n"), "a[31mb");
        assert_eq!(printable(&"x".repeat(50)).len(), 40);
    }

    #[test]
    fn a_full_table_of_quic_connections_counts_each_connection_once() {
        let stats = stats(true);
        let most = MAX_QUIC_EVENTS as u64;
        for i in 0..most + 10 {
            let uid = format!("C{i}");
            let server = Server { uid: &uid, name: None, address: "192.0.2.1".parse().unwrap(), port: 443, time: 0.0 };
            stats.wire_to(Wire { source: Source::TlsKeyShare { quic: true }, client: false, algorithm: Named::TlsGroup(0x11ec), name: "test", bytes: &[] }, Some(server));
        }
        assert_eq!(lock(&stats.counts).record_totals(), (most, most));
        for i in 0..most + 10 {
            stats.show(Kind::Ssl, &format!(r#"{{"uid":"C{i}","curve":"X25519MLKEM768"}}"#));
        }
        assert_eq!(lock(&stats.counts).record_totals(), (most + 10, most + 10));
    }

    #[test]
    fn a_private_dnssec_algorithm_is_not_known_as_classical() {
        for (number, tag) in [(253, Tag::Unlisted), (254, Tag::Unlisted), (99, Tag::Unlisted), (13, Tag::Classical)] {
            assert!(Tag::of(&dnssec_name(number)) == tag, "{number}");
        }
    }

    #[test]
    fn signature_schemes_reach_their_priority_group() {
        for (code, group) in [
            (0x0402, (Priority::Immediate, "DSA")),
            (0x081a, (Priority::Quick, "Brainpool curves")),
            (0x0708, (Priority::Quick, "SM2")),
            (0x0807, (Priority::Quick, "Ed25519")),
            (0x0403, (Priority::Undetermined, "ECDSA")),
        ] {
            assert_eq!(transition::traditional("signature_scheme", &signature_scheme(code)), Some(group), "{code:#x}");
            // The details of a row show the priority of the same name.
            assert_eq!(transition::of_name(Catalog::builtin(), &signature_scheme(code)), Some(group.0), "{code:#x}");
        }
        assert_eq!(signature_scheme(0x1234), "0x1234");
    }

    #[test]
    fn console_windows_have_a_size_or_none() {
        assert_eq!(window_size([0, 100, 119, 129]), Some((120, 30)));
        assert_eq!(window_size([5, 5, 4, 10]), None);
        assert_eq!(window_size([0, 10, 79, 3]), None);
        assert_eq!(window_size([i16::MIN, 0, i16::MAX, 0]), Some((65536, 1)));
    }

    #[test]
    fn system_footer_is_opt_in_and_stays_visible_on_short_screens() {
        let mut view = stats(true);
        fill(&view);
        let plain = view.text(110);
        assert!(!plain.iter().any(|line| line.starts_with("System ")));
        Arc::get_mut(&mut view).unwrap().system = Some(super::super::SystemInfo::collect(Some("test0")));
        let full = view.text(110);
        assert_eq!(full.len(), plain.len() + 2);
        let short = view.frame(110, 12, false);
        assert_eq!(short.len(), 12);
        let footer: Vec<_> = short[10..].iter().map(|line| line.render(110, false)).collect();
        assert!(footer[0].starts_with("System ") && footer[0].contains("Kernel"));
        assert!(full[full.len() - 2].contains(&format!("| CPU {}", std::env::consts::ARCH)));
        assert!(footer[1].contains("test0 | TCP 4000 segments | UDP 150 datagrams"));
    }

    pub(super) fn counters(packets: u64, tcp: u64, udp: u64, ipv4: u64, ipv6: u64) -> Counters {
        Counters { packets, bytes: 1000 * packets, tcp, udp, ipv4, ipv6, ..Counters::default() }
    }

    pub(super) fn fill(stats: &LiveStats) {
        stats.progress(&counters(4200, 4000, 150, 3000, 1180), 1, 12, 2, 0);
        stats.show(Kind::Ssl, r#"{"curve":"X25519MLKEM768","established":true,"pqsee.transport":"tcp","client_curves":[4588,29]}"#);
        stats.show(Kind::Ssl, r#"{"curve":"x25519","pqsee.transport":"quic","client_curves":[29,23]}"#);
        stats.show(Kind::Ssl, r#"{"version":"TLSv13"}"#);
        stats.show(Kind::Ssh, r#"{"kex_alg":"mlkem768x25519-sha256","host_key_alg":"ssh-ed25519"}"#);
        stats.show(Kind::X509, r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#);
        stats.show(Kind::X509, r#"{"certificate.key_alg":"id-ecPublicKey","certificate.sig_alg":"ecdsa-with-SHA256"}"#);
        stats.show(Kind::Dnssec, r#"{"rrtype":"RRSIG","algorithm":18,"signature_bytes":2420}"#);
        stats.show(Kind::Dnssec, r#"{"rrtype":"RRSIG","algorithm":13,"signature_bytes":64}"#);
        stats.show(Kind::Dnssec, r#"{"rrtype":"DNSKEY","algorithm":254,"private_algorithm":"2.16.840.1.101.3.4.3.18","key_bytes":1952}"#);
        stats.show(Kind::Dnssec, r#"{"rrtype":"DS","algorithm":18}"#);
        let classical: Vec<u8> = [0x00, 0x1d, 0x00, 0x20].into_iter().chain(1..=32).collect();
        for client in [true, false] {
            stats.wire(Wire { source: Source::TlsKeyShare { quic: true }, client, algorithm: Named::TlsGroup(29), name: "x25519", bytes: &classical });
        }
        let share: Vec<u8> = [0x11, 0xec, 0x04, 0x60].into_iter().chain((0u8..60).map(|i| i.wrapping_mul(7))).collect();
        stats.wire(Wire { source: Source::TlsKeyShare { quic: false }, client: false, algorithm: Named::TlsGroup(0x11ec), name: "unknown-4588", bytes: &share });
        let kex = b"mlkem768x25519-sha256,curve25519-sha256,ext-info-c";
        stats.wire(Wire { source: Source::SshKexInit, client: true, algorithm: Named::SshKex("mlkem768x25519-sha256"), name: "mlkem768x25519-sha256", bytes: kex });
        let oid = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        stats.wire(Wire { source: Source::CertSignature, client: false, algorithm: Named::Oid("1.2.840.10045.4.3.2"), name: "ecdsa-with-SHA256", bytes: &oid });
        stats.wire(Wire { source: Source::DnsSignature, client: false, algorithm: Named::Dnssec(13), name: "", bytes: &[0, 1, 13, 2, 0, 0, 1, 44] });
    }

    #[test]
    fn local_start_uses_seasonal_zone_abbreviations() {
        for (date, zone) in [("2026-01-12", "CST"), ("2026-07-12", "CDT")] {
            let start = format!("{date}T10:11:12[America/Chicago]").parse().unwrap();
            assert_eq!(local_time(&start), format!("{date} 10:11:12 {zone}"));
        }
    }

    #[test]
    fn a_failed_negotiation_is_no_algorithm() {
        let stats = stats(true);
        stats.show(Kind::Ssh, &format!(r#"{{"kex_alg":"{FAILED}","host_key_alg":"{FAILED}"}}"#));
        assert!(!stats.text(110).join("\n").contains(FAILED));
    }

    #[test]
    fn the_layers_show_clients_servers_and_shares() {
        let stats = stats(true);
        fill(&stats);
        let text = stats.text(110);
        let find = |start: &str| text.iter().find(|line| line.contains(start)).unwrap_or_else(|| panic!("{start}: {text:#?}")).clone();
        assert!(text[0].starts_with("PQSee ") && text[0].contains("on test0 · 4,200 packets · 11 records") && text[0].ends_with("00:00:00 elapsed"));
        assert!(text[2].starts_with("Client offers") && text[2].ends_with("Server Accepted Algo"), "{}", text[2]);
        let titles: Vec<&String> = text.iter().filter(|line| line.trim_start().starts_with(['┏', '┣'])).collect();
        let names = ["4 APPLICATION", "3 TRANSPORT", "2 INTERNET", "1 LINK"];
        assert_eq!(titles.len(), names.len());
        assert!(titles.iter().zip(names).all(|(title, name)| title.contains(name)), "{titles:#?}");
        assert!(titles[0].ends_with("kex ████░░  66.7% ┓"), "{titles:#?}");
        assert!(titles[1].ends_with("QUIC ░░░░░░   0.0% ┫") && titles[2..].iter().all(|line| !line.contains('%')), "{titles:#?}");
        // A line: what the clients offer, the layer, what the servers select.
        assert_eq!(find("TLS key exchange"), "PQC offered 1/2        ┃ TLS key exchange   50.0%        1/2 ┃   [pqc] X25519MLKEM768 1 [classical] x25519 1");
        assert!(find("SSH key exchange").ends_with("100.0%        1/1 ┃   [pqc] mlkem768x25519-sha256 1"));
        assert!(find("SSH host key").ends_with("0.0%        0/1 ┃   [classical] ssh-ed25519 1"));
        assert!(find("DNSSEC RRSIG ").ends_with("50.0%        1/2 ┃   [pqc] MLDSA44 1 [classical] ECDSAP256SHA256 1"));
        assert!(find("DNSSEC DNSKEY").ends_with("1/1 ┃   [pqc] ML-DSA-65 1"));
        assert!(find("X.509 signature").ends_with("1/2 ┃   [pqc] ML-DSA-65 1 [classical] 1"), "{}", find("X.509 signature"));
        assert!(find("TLS 1.2 signature").ends_with("0/0 ┃   no record yet"));
        assert!(find("session keys").ends_with("66.7%        2/3 ┃   [pqc] TLS 1, SSH 1 [classical] TLS 1"));
        // The QUIC handshake of the capture has classical key shares only.
        assert_eq!(find("QUIC key exchange"), "PQC offered 0/1        ┃ QUIC key exchange   0.0%        0/1 ┃   [classical] x25519 1");
        assert!(find("TCP packets").ends_with("95.2%  4.0k/4.2k ┃   4,000 segments · 12 connections"));
        assert!(find("UDP packets").ends_with("3.6%   150/4.2k ┃   150 datagrams · 2 QUIC connections"));
        assert!(find("IPv4 packets").ends_with("3.0k/4.2k ┃   3,000 packets") && ["IPv4 packets", "IPv6 packets", "Ethernet frames"].iter().all(|name| !find(name).contains('%')));
        assert!(find("Ethernet frames").ends_with("4.2k/4.2k ┃   4,200 frames · 4.2 MB · 20 without IP"));
        assert!(find("┃ test0 ").ends_with("0/s ┃   0.0 kbit/s · promiscuous on"));
        let settings = text[text.iter().position(|line| line.starts_with("Settings")).unwrap()..].join(" ");
        assert!(settings.starts_with("Settings  PQC catalog 1299 identifiers · stop after 20 s · refresh 1 s · extended fields") && !settings.contains("Zeek"), "{settings}");
        assert!(text.iter().all(|line| line.chars().count() <= 110));
        let line = stats.line();
        assert!(line.contains("4200 packets; TLS key exchange 1 of 2; SSH key exchange 1 of 1"), "{line}");
    }

    /// A catalog that lacks an algorithm does not make it classical, on any protocol.
    #[test]
    fn a_custom_catalog_does_not_make_an_algorithm_classical() {
        let catalog = Catalog::parse("protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n\
            ikev2-ke,0x438,ML-KEM of a vendor,,ML-KEM,kem,NIST,experimental,,https://example.org\n").unwrap();
        let view = stats(true);
        lock(&view.counts).tally = LiveTally::new(Box::leak(Box::new(catalog)), false);
        view.show(Kind::Ike, r#"{"key_exchange":20,"additional_key_exchanges":[36]}"#);
        view.show(Kind::Ssl, r#"{"curve":"X25519MLKEM768","version":"TLSv13"}"#);
        view.show(Kind::Ssl, r#"{"curve":"x25519","version":"TLSv13"}"#);
        view.show(Kind::Ssh, r#"{"kex_alg":"mlkem768x25519-sha256","host_key_alg":"ssh-ed25519"}"#);
        view.show(Kind::X509, r#"{"certificate.sig_alg":"ML-DSA-87","certificate.key_alg":"ML-DSA-87"}"#);
        view.wire(Wire { source: Source::TlsKeyShare { quic: false }, client: false, algorithm: Named::TlsGroup(4588), name: "X25519MLKEM768", bytes: &[0x11, 0xEC] });
        let counts = lock(&view.counts);
        let mut names: Vec<(&str, &str)> = counts.names.iter().map(|((_, name), (_, tag))| (name.as_str(), tag.text().1)).collect();
        names.sort();
        assert_eq!(names, [("ML-DSA-87", "[unlisted]"), ("ML-DSA-87", "[unlisted]"), ("X25519MLKEM768", "[unlisted]"), ("mlkem768", "[unlisted]"),
            ("mlkem768x25519-sha256", "[unlisted]"), ("ssh-ed25519", "[classical]"), ("x25519", "[classical]")]);
        assert!(counts.wire.iter().all(|event| event.tag == Tag::Unlisted));
    }

    /// A post-quantum group of the run's catalog is not traditional, also when a rule for curves fits its name.
    #[test]
    fn a_quic_key_share_of_a_custom_catalog_is_not_traditional() {
        let catalog = Catalog::parse("protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n\
            tls-group,0xFD77,brainpoolVendorKEM,,ML-KEM,hybrid-kem,NIST,experimental,,https://example.org\n").unwrap();
        let view = stats(true);
        lock(&view.counts).tally = LiveTally::new(Box::leak(Box::new(catalog)), false);
        let share = |code, name| view.wire(Wire { source: Source::TlsKeyShare { quic: true }, client: false, algorithm: Named::TlsGroup(code), name, bytes: &[] });
        share(0xFD77, "unknown-64887");
        assert!(lock(&view.counts).names.keys().any(|(_, name)| name == "brainpoolVendorKEM"));
        assert!(lock(&view.counts).traditional.is_empty());
        share(29, "x25519");
        assert_eq!(lock(&view.counts).traditional.keys().map(|(_, name)| *name).collect::<Vec<_>>(), ["X25519"]);
    }

    /// A vendor's own number can stand for ML-KEM, so it is not called classical, nor is its tunnel.
    #[test]
    fn ike_numbers_without_a_name_are_unlisted() {
        let view = stats(true);
        for row in [r#"{"key_exchange":1080,"additional_key_exchanges":[]}"#, r#"{"key_exchange":50,"additional_key_exchanges":[]}"#,
                    r#"{"key_exchange":20,"additional_key_exchanges":[1081]}"#, r#"{"key_exchange":20,"additional_key_exchanges":[1081,36]}"#,
                    r#"{"key_exchange":19,"additional_key_exchanges":[]}"#] {
            view.show(Kind::Ike, row);
        }
        let counts = lock(&view.counts);
        let mut names: Vec<(&str, &str)> = counts.names.iter().map(|((_, name), (_, tag))| (name.as_str(), tag.text().1)).collect();
        names.sort();
        assert_eq!(names, [("ML-KEM-768", "[pqc]"), ("ecp256", "[classical]"), ("private-1080", "[unlisted]"), ("private-1081", "[unlisted]"), ("unassigned-50", "[unlisted]")]);
        assert_eq!(counts.traditional.keys().map(|(_, name)| *name).collect::<Vec<_>>(), ["P-256"]);
    }

    #[test]
    fn wireguard_has_a_line_once_there_is_a_tunnel() {
        let view = stats(true);
        assert!(!view.text(110).iter().any(|line| line.contains("WireGuard")));
        view.show(Kind::WireGuard, r#"{"key_exchange":"x25519"}"#);
        view.show(Kind::WireGuard, r#"{"key_exchange":"X25519MLKEM768","product":"Tailscale"}"#);
        assert!(view.text(110).iter().any(|line| line.contains("WireGuard KEX ")), "{:#?}", view.text(110));
        assert!(view.line().contains("WireGuard key exchange 1 of 2"), "{}", view.line());
        assert_eq!(lock(&view.counts).traditional.keys().map(|(_, name)| *name).collect::<Vec<_>>(), ["X25519"]);
    }

    #[test]
    fn header_counts_catalog_ids_and_records_independently() {
        let view = stats(true);
        view.show(Kind::Ssl, r#"{"curve":"x25519","client_curves":[4588,29]}"#);
        assert!(view.text(110)[1].ends_with("0 PQC records · 0/1299 unique PQC identifiers used"));
        let cert = r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#;
        view.show(Kind::X509, cert);
        assert!(view.text(110)[1].ends_with("1 PQC record · 1/1299 unique PQC identifier used"));
        view.show(Kind::X509, cert);
        view.show(Kind::Ssl, r#"{"curve":"X25519MLKEM768"}"#);
        assert!(view.text(110)[1].ends_with("3 PQC records · 2/1299 unique PQC identifiers used"));
    }

    #[test]
    fn server_shares_count_immediately_and_deduplicate_across_transports_and_records() {
        let view = stats(true);
        let share = |quic, client, code| {
            view.wire(Wire { source: Source::TlsKeyShare { quic }, client, algorithm: Named::TlsGroup(code), name: "test", bytes: &[] });
        };
        let totals = || lock(&view.counts).tally.pqc_totals();
        share(true, true, 0x11ec);
        share(false, true, 0x11eb);
        share(true, false, 29);
        share(true, false, 0xffff);
        assert_eq!(totals(), (0, 0));

        share(true, false, 0x11ec);
        assert_eq!(totals(), (1, 0));
        share(true, false, 0x11ec);
        share(false, false, 0x11ec);
        view.show(Kind::Ssl, r#"{"curve":"X25519MLKEM768"}"#);
        assert_eq!(totals(), (1, 1));

        share(true, false, 0x11eb);
        assert_eq!(totals(), (2, 1));
        view.show(Kind::Ssl, r#"{"curve":"SecP256r1MLKEM768","pqsee.transport":"quic"}"#);
        assert_eq!(totals(), (2, 2));
        share(false, false, 0x11ed);
        assert_eq!(totals(), (3, 2));
    }

    #[test]
    fn plain_quic_records_keep_their_layer_without_changing_the_archive() {
        use crate::capture::{json::JsonLine, writer::HourlyWriter, Sink};
        use std::io::Read;

        let view = stats(false);
        let dir = tempfile::tempdir().unwrap();
        let mut sink = Sink {
            local: Vec::new(),
            writer: HourlyWriter::new(dir.path()),
            known_certs: Default::default(),
            summary: Default::default(),
            live: Some(view.clone()),
        };
        let mut line = JsonLine::new();
        line.str("curve", "X25519MLKEM768");
        sink.write_plain_quic(0.0, line).unwrap();
        let kinds = lock(&view.counts).tally.pqc_distribution();
        assert_eq!(kinds["hybrid-kem"].used, 1);
        assert_eq!(sink.writer.finish().unwrap(), 1);
        let file = std::fs::read_dir(dir.path().join("1970-01-01")).unwrap().next().unwrap().unwrap();
        let mut saved = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(file.path()).unwrap()).read_to_string(&mut saved).unwrap();
        assert_eq!(saved.trim_end(), r#"{"curve":"X25519MLKEM768"}"#);
    }

    #[test]
    fn transport_gauge_uses_quic_server_selections() {
        let view = stats(true);
        fill(&view);
        view.wire(Wire { source: Source::TlsKeyShare { quic: true }, client: false, algorithm: Named::TlsGroup(0x11ec), name: "X25519MLKEM768", bytes: &[] });
        let text = view.text(110);
        let title = text.iter().find(|line| line.contains("3 TRANSPORT")).unwrap();
        let row = text.iter().find(|line| line.contains("QUIC key exchange")).unwrap();
        assert!(title.ends_with("QUIC ███░░░  50.0% ┫"), "{title}");
        assert!(row.starts_with("PQC offered 0/1") && row.contains("50.0%        1/2"), "{row}");
        assert_eq!(title.chars().count(), LEFT + CENTER);
        assert!(!stats(false).text(110).iter().any(|line| line.contains("QUIC key exchange") || (line.contains("3 TRANSPORT") && line.contains("QUIC"))));
    }

    #[test]
    fn signature_offers_and_observed_signatures_have_independent_totals() {
        let stats = stats(true);
        for _ in 0..105 {
            stats.show(Kind::Ssl, r#"{"sigalgs":[5],"hashalgs":[9]}"#);
        }
        for _ in 0..4 {
            stats.show(Kind::Ssl, r#"{"sigalgs":[3],"hashalgs":[4]}"#);
        }
        for _ in 0..21 {
            stats.show(Kind::Ssl, r#"{"pqsee.server_signature":2052}"#);
        }
        for utf8 in [true, false] {
            let frame = stats.frame(110, 45, utf8);
            let row = frame.iter().map(|l| l.render(110, false)).find(|l| l.contains("TLS 1.2 signature")).unwrap();
            assert!(row.starts_with("PQC offered 105/109") && row.contains("0/21") && row.contains("[classical]"), "{row}");
            assert!(!row.contains('▶') && !row.contains("->"));
        }
    }

    #[test]
    fn the_session_ends_with_a_table_of_its_measures() {
        let stats = stats(true);
        fill(&stats);
        for utf8 in [true, false] {
            let lines = stats.summary_table(utf8);
            assert!(lines[1].starts_with("PQSee live session summary: test0"), "{lines:#?}");
            let table = &lines[2..];
            // Every row of the table has the same width, and the totals come last.
            assert!(table.iter().all(|line| line.chars().count() == table[0].chars().count()), "{lines:#?}");
            assert!(table[1].contains("Measure") && table[1].contains("PQC/all") && table[1].contains("Top algorithm in use"));
            assert!(table[table.len() - 2].contains("All records"), "{lines:#?}");
            let tls = table.iter().find(|line| line.contains("TLS key exchange")).unwrap();
            assert!(tls.contains("[pqc] X25519MLKEM768"), "{tls}");
            // Measures without records stay out.
            assert!(!table.iter().any(|line| line.contains("TLS 1.2 signature")), "{lines:#?}");
            assert_eq!(lines.iter().all(|line| line.is_ascii()), !utf8, "{lines:#?}");
        }
        // The summary of the last session prints once.
        *lock(&LAST) = Some(Arc::clone(&stats));
        assert!(summary().is_some_and(|table| table.contains("All records")));
        assert!(summary().is_none());
    }

    #[test]
    fn the_hexdump_shows_the_latest_fields() {
        let stats = stats(true);
        let text = stats.text(110);
        let wire = text.iter().position(|line| line.starts_with("WIRE")).unwrap();
        assert_eq!(text[wire + 1], "no handshake field yet");
        fill(&stats);
        let text = stats.text(110);
        // The latest field comes first; the TLS key share of three lines has room after the shorter fields.
        assert_eq!(text[wire + 1], "00:00:00 L4 DNSSEC RRSIG type covered, algorithm, labels, TTL  [classical] ECDSAP256SHA256 (13)  8 bytes");
        assert!(text[wire + 2].starts_with("  0000  00 01 0d 02 00 00 01 2c ") && text[wire + 2].ends_with("│.......,                │"), "{}", text[wire + 2]);
        assert_eq!(text[wire + 3], "00:00:00 L4 X.509 signatureAlgorithm  [classical] ecdsa-with-SHA256 (1.2.840.10045.4.3.2)  12 bytes");
        assert!(text[wire + 4].starts_with("  0000  30 0a 06 08 2a 86 48 ce 3d 04 03 02 "));
        assert_eq!(text[wire + 5], "00:00:00 L4 SSH client KEXINIT kex_algorithms  [pqc] mlkem768x25519-sha256  50 bytes");
        assert_eq!(text[wire + 6], "  0000  6d 6c 6b 65 6d 37 36 38 78 32 35 35  31 39 2d 73 68 61 32 35 36 2c 63 75  │mlkem768x25519-sha256,cu│");
        assert!(text[wire + 7].starts_with("  0018  72 76 65 "), "{}", text[wire + 7]);
        // The TLS key share fits now that its dump is the one header row:
        // group and key length from the header, none of the share bytes.
        assert!(text[wire + 8].contains("L4 TLS ServerHello key_share") && text[wire + 8].contains("X25519MLKEM768 (0x11ec)"), "{}", text[wire + 8]);
        assert!(text[wire + 9].starts_with("  0000  11 ec 04 60 ") && text[wire + 10].starts_with('─'), "{text:#?}");
        // A new field takes the place of the last field of its kind.
        let share: Vec<u8> = [0x00, 0x1d, 0x00, 0x20].into_iter().chain(1..=32).collect();
        for _ in 0..2 {
            stats.wire(Wire { source: Source::TlsKeyShare { quic: true }, client: false, algorithm: Named::TlsGroup(29), name: "x25519", bytes: &share });
        }
        let text = stats.text(110);
        assert_eq!(text[wire + 1], "00:00:00 L3 QUIC Initial, TLS ServerHello key_share  [classical] x25519 (0x001d)  36 bytes");
        // A key share dumps only its entry header (group and key length):
        // one hex row, and none of the share bytes that follow it.
        assert!(text[wire + 2].starts_with("  0000  00 1d 00 20 "), "{}", text[wire + 2]);
        assert!(text[wire + 3].contains("L4 DNSSEC") && text.iter().filter(|line| line.contains("QUIC Initial")).count() == 1, "{text:#?}");
        assert!(!text[wire + 2].contains("01 02"), "{}", text[wire + 2]);
    }

    #[test]
    fn the_view_fits_the_terminal() {
        // Without --extended the view has the fields of the Zeek logs only.
        let plain = stats(false);
        fill(&plain);
        let text = plain.text(110);
        assert!(!text.iter().any(|line| line.contains("┃ DNSSEC") || line.contains("QUIC key") || line.contains("TLS 1.2")), "{text:#?}");
        assert!(text.iter().any(|line| line.starts_with("                       ┃ TLS key exchange   50.0%")), "{text:#?}");
        assert_eq!(text.len(), 3 + LAYERS.len() + 12 + 1 + WIRE_ROWS + 1 + 2);
        assert_eq!(stats(true).text(110).len(), 3 + LAYERS.len() + 16 + 1 + WIRE_ROWS + 1 + 2);
        // A short terminal keeps the top of the view.
        let short = plain.frame(60, 6, false);
        assert_eq!(short.len(), 6);
        assert!(short[4].render(60, false).contains("| TLS key exchange   50.0%"), "{}", short[4].render(60, false));
        // Many algorithms: the line names those that fit and counts the rest.
        let many = stats(true);
        for curve in ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024", "x25519", "secp256r1"] {
            many.show(Kind::Ssl, &format!(r#"{{"curve":"{curve}"}}"#));
        }
        many.show(Kind::Ssl, r#"{"curve":"MLKEM512"}"#);
        many.show(Kind::Ssl, r#"{"curve":"unknown-60000"}"#);
        let row = many.text(110).into_iter().find(|line| line.contains("TLS key exchange")).unwrap();
        assert!(row.ends_with("70.0%       7/10 ┃   [pqc] MLKEM512 2 +5 [classical] 2") && row.chars().count() <= 110, "{row}");
        let row = many.text(140).into_iter().find(|line| line.contains("TLS key exchange")).unwrap();
        assert!(row.ends_with("[pqc] MLKEM512 2, MLKEM1024 1 +4 [classical] secp256r1 1 +1 [unlisted] 1"), "{row}");
        // A replay of capture files names the files and shows the time in the capture.
        let replay = LiveStats::new(Setup {
            interface: "handshakes.pcap".to_string(),
            promiscuous: false,
            seconds: None,
            packets: None,
            refresh: 1.0,
            extended: false,
            catalog: Catalog::builtin(),
            output: "out".to_string(),
            replay: Some(4.0),
            tui: false,
            only: String::new(),
        });
        fill(&replay);
        replay.clock(75.4);
        let text = replay.text(110);
        assert!(text[0].contains("live · replay of handshakes.pcap · 4,200 packets") && text[0].ends_with("00:01:15 capture time"), "{}", text[0]);
        assert!(text.iter().any(|line| line.contains("┃ capture file") && line.ends_with("replay at 4x")), "{text:#?}");
        assert!(text.iter().any(|line| line.starts_with("Settings  PQC catalog 1299 identifiers · replay at 4x")), "{text:#?}");
        assert_eq!(LiveStats::replay_text(0.0), "replay without pauses");
        // Counts of any size keep their columns.
        assert_eq!([compact(999), compact(11_247), compact(123_456), compact(1_234_567), compact(123_456_789)], ["999", "11k", "123k", "1.2M", "123M"]);
    }
}
