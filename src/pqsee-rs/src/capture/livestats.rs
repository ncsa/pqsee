//! Live statistics for a capture on an interface (`--live`).
//!
//! Every record that the parser writes also goes to [`LiveStats::record`],
//! which counts it with the code of the extended report
//! ([`crate::extended::LiveTally`]), so the live numbers and the report agree.
//! A display thread prints the counts on standard error at a fixed interval:
//! as a view that is redrawn in place on a terminal, and as one line per
//! interval when standard error is a file or a pipe.
//!
//! The view compares aggregate client offers with independently counted
//! observations by layer. The right column lists algorithms or traffic
//! details. The hexdump below shows the latest handshake fields.
//!
//! The view shows counts, algorithm names and the bytes of fields that name
//! no peer: never an address, a host name, a certificate key or a signature.

use std::collections::{HashMap, VecDeque};
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::decode::Counters;
use super::Kind;
use crate::analyze::Proto;
use crate::extended::{dnssec_name, LiveTally, Measure, Named};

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

/// The layers of the OSI model, top first, with the lines of each.
/// TLS has no layer of its own in the model: the view lists it at layer 6,
/// where the model places encryption, and counts the keys of its sessions at layer 5.
const LAYERS: [(u8, &str, &[Row]); 7] = [
    (
        7,
        "APPLICATION",
        &[
            Row::Algorithm("SSH key exchange", Measure::SshKex, Some(Measure::SshKexClientOffer)),
            Row::Algorithm("SSH host key", Measure::SshHostKey, Some(Measure::SshHostKeyClientOffer)),
            Row::Algorithm("DNSSEC RRSIG", Measure::DnsSignature, None),
            Row::Algorithm("DNSSEC DNSKEY", Measure::DnsKey, None),
        ],
    ),
    (
        6,
        "PRESENTATION",
        &[
            Row::Algorithm("TLS key exchange", Measure::TlsGroup, Some(Measure::TlsGroupOffer)),
            Row::Algorithm("TLS 1.2 signature", Measure::TlsServerSignature, Some(Measure::TlsSignatureOffer)),
            Row::Algorithm("X.509 signature", Measure::CertSignature, None),
            Row::Algorithm("X.509 public key", Measure::CertKey, None),
        ],
    ),
    (5, "SESSION", &[Row::Sessions]),
    (4, "TRANSPORT", &[Row::Quic, Row::Tcp, Row::Udp]),
    (3, "NETWORK", &[Row::Ipv4, Row::Ipv6]),
    (2, "DATA LINK", &[Row::Link]),
    (1, "PHYSICAL", &[Row::Interface]),
];

/// The measures of the line that goes to a file or a pipe, by section. With
/// `--extended` the line also has what the peers offer and the fields that
/// only the extended logs carry.
const SECTIONS: [(bool, &[Measure]); 4] = [
    (false, &[Measure::TlsGroup, Measure::SshKex]),
    (true, &[Measure::TlsGroupOffer, Measure::TlsKeyShare, Measure::SshKexClientOffer, Measure::SshKexServerOffer]),
    (false, &[Measure::TlsServerSignature, Measure::CertSignature, Measure::CertKey, Measure::SshHostKey, Measure::DnsSignature, Measure::DnsKey]),
    (true, &[Measure::TlsSignatureOffer, Measure::SshHostKeyClientOffer, Measure::SshHostKeyServerOffer]),
];
/// Measures that need the extended logs although their section does not.
const EXTENDED_ONLY: [Measure; 3] = [Measure::TlsServerSignature, Measure::DnsSignature, Measure::DnsKey];

/// The width of the client column and of the layer box with its borders.
const LEFT: usize = 23;
const CENTER: usize = 39;
/// The cells of the bar of a layer.
const BAR_WIDTH: usize = 6;
/// The width of the titles of the lines below the layers.
const TITLE_WIDTH: usize = 10;
/// The width of the view when the terminal does not tell its own.
const DEFAULT_WIDTH: usize = 110;
/// The lines of the hexdump panel, the bytes on one line and the bytes kept of one field.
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
    pub output: String,
    /// The view replays capture files: capture seconds for each second of the
    /// replay, and 0 for a replay without pauses. `interface` then names the files.
    pub replay: Option<f64>,
}

/// The handshake field that a hexdump shows.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// The `key_share` extension of a ClientHello or a ServerHello (RFC 8446).
    TlsKeyShare { quic: bool },
    /// The `kex_algorithms` name-list of a KEXINIT message (RFC 4253).
    SshKexInit,
    /// The `signatureAlgorithm` of a certificate (RFC 5280).
    CertSignature,
    /// The first eight bytes of the RDATA of an RRSIG record (RFC 4034).
    DnsSignature,
}

/// The bytes of one handshake field, for the hexdump of the live view.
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
        if dotted || ["unknown-", "0x", "algorithm "].iter().any(|start| name.starts_with(start)) {
            Tag::Unlisted
        } else {
            Tag::Classical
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
struct Event {
    seconds: u64,
    source: Source,
    client: bool,
    tag: Tag,
    name: String,
    /// The length of the whole field.
    length: usize,
    bytes: Vec<u8>,
}

impl Event {
    fn caption(&self) -> String {
        let hello = if self.client { "ClientHello" } else { "ServerHello" };
        match self.source {
            Source::TlsKeyShare { quic: false } => format!("L6 TLS {hello} key_share"),
            Source::TlsKeyShare { quic: true } => format!("L4 QUIC Initial, TLS {hello} key_share"),
            Source::SshKexInit => format!("L7 SSH {} KEXINIT kex_algorithms", if self.client { "client" } else { "server" }),
            Source::CertSignature => "L6 X.509 signatureAlgorithm".to_string(),
            Source::DnsSignature => "L7 DNSSEC RRSIG type covered, algorithm, labels, TTL".to_string(),
        }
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
}

impl Style {
    fn code(self) -> &'static str {
        match self {
            Style::Plain => "",
            Style::Bold => "\x1b[1m",
            Style::Dim => "\x1b[2m",
            Style::Title => "\x1b[1;36m",
            Style::Good => "\x1b[32m",
            Style::Pqc => "\x1b[1;32m",
            Style::Warn => "\x1b[33m",
            Style::Info => "\x1b[36m",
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
        let (mut out, mut left) = (String::new(), width);
        for (style, text) in &self.0 {
            if left == 0 {
                break;
            }
            let part: String = text.chars().take(left).collect();
            left -= part.chars().count();
            match (color, style.code()) {
                (true, code) if !code.is_empty() => out += &format!("{code}{part}\x1b[0m"),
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
};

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
}

#[derive(Default)]
struct Counts {
    tally: LiveTally,
    records: u64,
    /// The algorithms in use: (line, name) → (records, tag).
    names: HashMap<(Slot, String), (u64, Tag)>,
    /// The key shares of QUIC Initial packets, (post-quantum, all): of the servers, and of the clients.
    /// The record of a QUIC handshake comes when its connection ends, so the view counts the key shares.
    quic: [(u64, u64); 2],
    /// The latest handshake fields, one for each kind of field.
    wire: VecDeque<Event>,
    /// Packets, bytes and time at the last update, for the rates.
    rate_from: Option<(u64, u64, f64)>,
    packet_rate: f64,
    bit_rate: f64,
}

impl Counts {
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
    started: Instant,
    local_start: String,
    /// The time in the capture files of a replay, in seconds, as the bits of an `f64`.
    capture_clock: AtomicU64,
    traffic: Mutex<Traffic>,
    counts: Mutex<Counts>,
}

/// What the live view has on the screen. One lock covers every write, so a
/// frame and a message never mix.
struct Screen {
    stats: Option<Arc<LiveStats>>,
    /// Standard error is a terminal: the view is redrawn in place.
    terminal: bool,
    color: bool,
    /// Lines of the frame on the screen.
    drawn: usize,
    /// The last line written to a file or a pipe.
    last: String,
}

static SCREEN: Mutex<Screen> = Mutex::new(Screen { stats: None, terminal: false, color: false, drawn: 0, last: String::new() });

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
    Some(((rect.Right - rect.Left + 1) as usize, (rect.Bottom - rect.Top + 1) as usize))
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
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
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
    /// Writes the current counts: over the last frame on a terminal, as one more line elsewhere.
    fn draw(&mut self) {
        let Some(stats) = &self.stats else { return };
        let mut out = String::new();
        if self.terminal {
            // A line that wraps, or a frame taller than the terminal, would break
            // the move back to the top of the frame.
            let (columns, rows) = terminal_size().unwrap_or((DEFAULT_WIDTH + 1, 60));
            let width = columns.saturating_sub(1).max(40);
            if self.drawn > 0 {
                out += &format!("\x1b[{}A", self.drawn);
            }
            let frame = stats.frame(width, rows.saturating_sub(1).max(4), utf8());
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
        if screen.terminal {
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
        _ => format!("{:.0}M", n as f64 / 1e6),
    }
}

fn share(part: u64, all: u64) -> String {
    if all == 0 {
        "-".to_string()
    } else {
        format!("{:.1}%", 100.0 * part as f64 / all as f64)
    }
}

fn plural(n: u64, noun: &str) -> String {
    format!("{} {noun}{}", grouped(n), if n == 1 { "" } else { "s" })
}

fn bytes_text(bytes: u64) -> String {
    match bytes {
        0..=999 => format!("{bytes} B"),
        1_000..=999_999 => format!("{:.1} kB", bytes as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.1} MB", bytes as f64 / 1e6),
        _ => format!("{:.1} GB", bytes as f64 / 1e9),
    }
}

fn rate_text(bits: f64) -> String {
    if bits >= 1e9 {
        format!("{:.1} Gbit/s", bits / 1e9)
    } else if bits >= 1e6 {
        format!("{:.1} Mbit/s", bits / 1e6)
    } else {
        format!("{:.1} kbit/s", bits / 1e3)
    }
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

/// The IANA name of a classical TLS signature scheme, or its code point.
fn signature_scheme(code: u64) -> String {
    let name = match code {
        0x0201 => "rsa_pkcs1_sha1",
        0x0203 => "ecdsa_sha1",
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
        _ => return format!("0x{code:04x}"),
    };
    name.to_string()
}

/// A name as the view prints it: printable ASCII, at most 40 characters.
fn printable(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_graphic()).take(40).collect()
}

/// The algorithms of one line as "[pqc] a 3, b 2 +1 [classical] c 4": as many
/// names as `room` columns hold, then how many more there are, then the records alone.
fn tagged(names: &[(String, u64, Tag)], room: usize) -> Runs {
    let of = |tag: Tag| -> Vec<&(String, u64, Tag)> { names.iter().filter(|(_, _, t)| *t == tag).collect() };
    let groups: Vec<(Tag, Vec<&(String, u64, Tag)>)> =
        [Tag::Pqc, Tag::Classical, Tag::Unlisted].into_iter().map(|tag| (tag, of(tag))).filter(|(_, list)| !list.is_empty()).collect();
    // The text of a group with its first `shown` names; with none, its records.
    let part = |list: &[&(String, u64, Tag)], shown: usize| -> String {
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

impl LiveStats {
    pub fn new(setup: Setup) -> Arc<Self> {
        Self::with_info(setup, None)
    }

    pub(super) fn with_info(setup: Setup, info: Option<&super::SystemInfo>) -> Arc<Self> {
        Arc::new(LiveStats {
            setup,
            system: info.cloned(),
            started: Instant::now(),
            local_start: local_time(&jiff::Zoned::now()),
            capture_clock: AtomicU64::new(0f64.to_bits()),
            traffic: Mutex::new(Traffic::default()),
            counts: Mutex::new(Counts::default()),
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
    pub fn progress(&self, counters: &Counters, linktype: u32, tcp_connections: u64, quic_connections: u64) {
        *lock(&self.traffic) = Traffic { counters: *counters, linktype, tcp_connections, quic_connections };
    }

    /// Counts one log record. A record that does not parse is skipped.
    pub(crate) fn record(&self, kind: Kind, line: &str) {
        let proto = match kind {
            Kind::Ssl => Proto::Ssl,
            Kind::Ssh => Proto::Ssh,
            Kind::X509 => Proto::X509,
            Kind::Dnssec => Proto::Dnssec,
        };
        let row: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
        let text = |name: &str| row.get(name).and_then(|value| value.as_str()).filter(|text| !text.is_empty()).map(printable);
        let number = |name: &str| row.get(name).and_then(|value| value.as_u64());
        let mut counts = lock(&self.counts);
        counts.records += 1;
        let found = counts.tally.record(proto, line.as_bytes());
        // The name of the algorithm in use: the catalog's for a post-quantum one, else the record's.
        let mut seen: Vec<(Slot, String, Tag)> = Vec::new();
        let mut note = |measure: Measure, other: Option<String>| match (found.iter().find(|(m, _)| *m == measure), other) {
            (Some((_, name)), _) => seen.push((Slot::Measure(measure), name.to_string(), Tag::Pqc)),
            (None, Some(name)) => seen.push((Slot::Measure(measure), name.clone(), Tag::of(&name))),
            (None, None) => {}
        };
        match kind {
            Kind::Ssl => {
                note(Measure::TlsGroup, text("curve"));
                note(Measure::TlsServerSignature, number("pqsee.server_signature").map(signature_scheme));
            }
            Kind::Ssh => {
                note(Measure::SshKex, text("kex_alg"));
                note(Measure::SshHostKey, text("host_key_alg"));
            }
            Kind::X509 => {
                note(Measure::CertSignature, text("certificate.sig_alg").or_else(|| text("pqsee.sig_alg_oid")));
                note(Measure::CertKey, text("certificate.key_alg"));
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
        }
        for (slot, name, tag) in seen {
            counts.name(slot, name, tag);
        }
    }

    /// Keeps the first bytes of one handshake field for the hexdump.
    pub(crate) fn wire(&self, wire: Wire) {
        let seconds = self.seconds() as u64;
        let mut counts = lock(&self.counts);
        let (tag, name) = match (counts.tally.post_quantum(&wire.algorithm), &wire.algorithm) {
            (Some(name), _) => (Tag::Pqc, name.to_string()),
            (None, Named::Dnssec(number)) => {
                let name = dnssec_name(*number);
                (Tag::of(&name), name)
            }
            (None, _) => (Tag::of(wire.name), printable(wire.name)),
        };
        if wire.source == (Source::TlsKeyShare { quic: true }) {
            let side = usize::from(wire.client);
            counts.quic[side].0 += u64::from(tag == Tag::Pqc);
            counts.quic[side].1 += 1;
            if !wire.client {
                counts.name(Slot::Quic, name.clone(), tag);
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
        let bytes = wire.bytes[..wire.bytes.len().min(WIRE_BYTES)].to_vec();
        counts.wire.push_front(Event { seconds, source: wire.source, client: wire.client, tag, name, length: wire.bytes.len(), bytes });
    }

    /// Whether the view has the line: some lines need the extended logs.
    fn has(&self, row: Row) -> bool {
        match row {
            Row::Algorithm(_, measure, _) => self.setup.extended || !EXTENDED_ONLY.contains(&measure),
            Row::Quic => self.setup.extended,
            _ => true,
        }
    }

    /// One line of a layer from the counts.
    fn lane(&self, row: Row, counts: &Counts, traffic: &Traffic, room: usize, dot: &str) -> Lane {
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
        // A line of algorithms: the share of the records with a post-quantum one.
        let algorithms = |title: &str, used: (u64, u64), offer: Option<(u64, u64)>, names: Vec<(String, u64, Tag)>| {
            let client = offered(offer.filter(|_| self.setup.extended).unwrap_or((0, 0)));
            let server = match tagged(&names, room) {
                runs if runs.is_empty() => vec![(Style::Dim, "no record yet".to_string())],
                runs => runs,
            };
            let share_style = if used.0 > 0 { Style::Good } else { Style::Plain };
            let count = format!("{}/{}", compact(used.0), compact(used.1));
            Lane { client, title: title.to_string(), share: share(used.0, used.1), count, server, share_style }
        };
        // A line of traffic: the share of the packets that have the protocol.
        let packets = traffic.counters.packets;
        let carried = |title: String, part: u64, detail: String| {
            let share = if matches!(row, Row::Tcp | Row::Udp) { share(part, packets) } else { String::new() };
            let count = format!("{}/{}", compact(part), compact(packets));
            Lane { client: Runs::new(), title, share, count, server: vec![(Style::Plain, detail)], share_style: Style::Plain }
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
                algorithms("session keys", (tls.0 + ssh.0, tls.1 + ssh.1), Some(offer), sessions)
            }
            Row::Quic => algorithms("QUIC key exchange", counts.quic[0], Some(counts.quic[1]), names(Slot::Quic)),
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
                let detail = format!("{}{dot}{mode}", rate_text(counts.bit_rate));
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
            7 => Some(("kex", ssh.0, ssh.1)),
            6 => Some(("kex", tls.0, tls.1)),
            5 => Some(("kex", tls.0 + ssh.0, tls.1 + ssh.1)),
            4 if self.setup.extended => Some(("QUIC", counts.quic[0].0, counts.quic[0].1)),
            _ => None,
        }
    }

    /// The view: at most `rows` lines of at most `width` columns.
    fn frame(&self, width: usize, rows: usize, utf8: bool) -> Vec<Line> {
        let glyphs = if utf8 { &UTF8 } else { &ASCII };
        let traffic = *lock(&self.traffic);
        let mut counts = lock(&self.counts);
        let now = self.seconds();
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
        let counts = &*counts;
        let separator = || Line::of(Style::Dim, glyphs.rule.repeat(width));
        let room = width.saturating_sub(LEFT + CENTER + 3);

        let mut lines = Vec::new();
        let left = Line::of(Style::Bold, format!("PQSee {} live", env!("CARGO_PKG_VERSION")))
            .add(Style::Plain, format!("{}{} {}", glyphs.dot, if self.setup.replay.is_some() { "replay of" } else { "post-quantum cryptography on" }, self.setup.interface))
            .add(Style::Dim, format!("{0}{1}{0}{2}", glyphs.dot, plural(packets, "packet"), plural(counts.records, "record")));
        let right = format!("{} {}", clock(now as u64), if self.setup.replay.is_some() { "capture time" } else { "elapsed" });
        let gap = width.saturating_sub(left.len() + right.chars().count()).max(2);
        lines.push(left.add(Style::Plain, " ".repeat(gap)).add(Style::Bold, right));
        let (unique, accumulated) = counts.tally.pqc_totals();
        lines.push(
            Line::of(Style::Dim, format!("Started {}{}", self.local_start, glyphs.dot))
                .add(Style::Bold, grouped(accumulated))
                .add(Style::Plain, if accumulated == 1 { " accumulated PQC record" } else { " accumulated PQC records" })
                .add(Style::Dim, glyphs.dot)
                .add(Style::Bold, format!("{unique}/{}", counts.tally.catalog_entries()))
                .add(Style::Plain, if unique == 1 { " PQC unique record seen" } else { " PQC unique records seen" }),
        );
        lines.push(
            Line::of(Style::Bold, fit("Client offers", LEFT))
                .add(Style::Dim, format!("  {} {:>6} {:>10}  ", fit("layer and measure", 17), "share", "part/all"))
                .add(Style::Bold, "   Server Accepted Algo"),
        );

        let horizontal = |n: usize| glyphs.horizontal.to_string().repeat(n);
        for (index, (number, name, rows)) in LAYERS.iter().enumerate() {
            // The title of the layer closes the box of the layer above it.
            let (open, close) = if index == 0 { glyphs.top } else { glyphs.middle };
            let label = format!("{number} {name}");
            let mut title = Line::of(Style::Plain, " ".repeat(LEFT)).add(Style::Info, format!("{open}{} ", glyphs.horizontal)).add(Style::Bold, label.clone());
            match self.gauge(*number, counts) {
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
            lines.push(title.add(Style::Info, close.to_string()));
            for row in rows.iter().copied().filter(|row| self.has(*row)) {
                let lane = self.lane(row, counts, &traffic, room, glyphs.dot);
                let client = Line(lane.client);
                let gap = LEFT.saturating_sub(client.len());
                let mut line = client
                    .add(Style::Plain, " ".repeat(gap))
                    .add(Style::Info, glyphs.vertical.to_string())
                    .add(Style::Plain, format!(" {} ", fit(&lane.title, 17)))
                    .add(lane.share_style, format!("{:>6}", lane.share))
                    .add(Style::Plain, format!(" {:>10} ", lane.count))
                    .add(Style::Info, glyphs.vertical.to_string())
                    .add(Style::Plain, "   ");
                line.0.extend(lane.server);
                lines.push(line);
            }
        }
        // The hexdumps start on the line that closes the box.
        lines.push(
            Line::of(Style::Title, fit("WIRE", TITLE_WIDTH))
                .add(Style::Dim, fit("latest fields", LEFT - TITLE_WIDTH))
                .add(Style::Info, format!("{}{}{}", glyphs.bottom.0, horizontal(CENTER - 2), glyphs.bottom.1))
                .add(Style::Dim, "   first bytes as they were captured"),
        );
        let mut panel: Vec<Line> = Vec::new();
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
                    .add(Style::Dim, format!("  {}", plural(event.length as u64, "byte"))),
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

        let stop = match (self.setup.seconds, self.setup.packets) {
            (Some(seconds), Some(packets)) => format!("{seconds} s or {} packets", grouped(packets)),
            (Some(seconds), None) => format!("{seconds} s"),
            (None, Some(packets)) => format!("{} packets", grouped(packets)),
            (None, None) => "Ctrl-C".to_string(),
        };
        let dim = |value| vec![(Style::Dim, value)];
        let mut settings = vec![
            vec![(Style::Dim, "PQC catalog ".into()), (Style::Bold, counts.tally.catalog_entries().to_string()), (Style::Dim, " identifiers".into())],
            dim(match self.setup.replay {
                Some(speed) => Self::replay_text(speed),
                None => format!("stop after {stop}"),
            }),
            dim(format!("refresh {} s", self.setup.refresh)),
        ];
        if self.setup.extended {
            settings.push(dim("extended fields".into()));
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
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Display {
    /// Prints the statistics every `interval` until it is dropped or a message ends the view.
    pub fn start(stats: Arc<LiveStats>, interval: Duration) -> Display {
        let terminal = std::io::stderr().is_terminal();
        let color = terminal && std::env::var_os("NO_COLOR").is_none() && std::env::var("TERM").map_or(true, |term| term != "dumb");
        *lock(&SCREEN) = Screen { stats: Some(stats), terminal, color, drawn: 0, last: String::new() };
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            let mut next = Instant::now();
            while !stopped.load(Ordering::Relaxed) {
                {
                    let mut screen = lock(&SCREEN);
                    if screen.stats.is_none() {
                        break;
                    }
                    screen.draw();
                }
                // Sleep in short steps so that a stop is noticed soon.
                next += interval;
                while Instant::now() < next && !stopped.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(50).min(next.saturating_duration_since(Instant::now())));
                }
            }
        });
        Display { stop, thread: Some(thread) }
    }
}

impl Drop for Display {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        lock(&SCREEN).stats = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(extended: bool) -> Arc<LiveStats> {
        LiveStats::new(Setup {
            interface: "test0".to_string(),
            promiscuous: true,
            seconds: Some(20.0),
            packets: None,
            refresh: 1.0,
            extended,
            output: "out".to_string(),
            replay: None,
        })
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

    fn counters(packets: u64, tcp: u64, udp: u64, ipv4: u64, ipv6: u64) -> Counters {
        Counters { packets, bytes: 1000 * packets, tcp, udp, ipv4, ipv6, ..Counters::default() }
    }

    fn fill(stats: &LiveStats) {
        stats.progress(&counters(4200, 4000, 150, 3000, 1180), 1, 12, 2);
        stats.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768","established":true,"pqsee.transport":"tcp","client_curves":[4588,29]}"#);
        stats.record(Kind::Ssl, r#"{"curve":"x25519","pqsee.transport":"quic","client_curves":[29,23]}"#);
        stats.record(Kind::Ssl, r#"{"version":"TLSv13"}"#);
        stats.record(Kind::Ssh, r#"{"kex_alg":"mlkem768x25519-sha256","host_key_alg":"ssh-ed25519"}"#);
        stats.record(Kind::X509, r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#);
        stats.record(Kind::X509, r#"{"certificate.key_alg":"id-ecPublicKey","certificate.sig_alg":"ecdsa-with-SHA256"}"#);
        stats.record(Kind::Dnssec, r#"{"rrtype":"RRSIG","algorithm":18,"signature_bytes":2420}"#);
        stats.record(Kind::Dnssec, r#"{"rrtype":"RRSIG","algorithm":13,"signature_bytes":64}"#);
        stats.record(Kind::Dnssec, r#"{"rrtype":"DNSKEY","algorithm":254,"private_algorithm":"2.16.840.1.101.3.4.3.18","key_bytes":1952}"#);
        stats.record(Kind::Dnssec, r#"{"rrtype":"DS","algorithm":18}"#);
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
    fn the_layers_show_clients_servers_and_shares() {
        let stats = stats(true);
        fill(&stats);
        let text = stats.text(110);
        let find = |start: &str| text.iter().find(|line| line.contains(start)).unwrap_or_else(|| panic!("{start}: {text:#?}")).clone();
        assert!(text[0].starts_with("PQSee ") && text[0].contains("on test0 · 4,200 packets · 10 records") && text[0].ends_with("00:00:00 elapsed"));
        assert!(text[2].starts_with("Client offers") && text[2].ends_with("Server Accepted Algo"), "{}", text[2]);
        // The seven layers, top first, each with its share.
        let titles: Vec<&String> = text.iter().filter(|line| line.trim_start().starts_with(['┏', '┣'])).collect();
        let names: Vec<&str> = ["7 APPLICATION", "6 PRESENTATION", "5 SESSION", "4 TRANSPORT", "3 NETWORK", "2 DATA LINK", "1 PHYSICAL"].to_vec();
        assert_eq!(titles.len(), 7);
        assert!(titles.iter().zip(&names).all(|(title, name)| title.contains(name)), "{titles:#?}");
        assert!(titles[0].ends_with("kex ██████ 100.0% ┓") && titles[1].ends_with("kex ███░░░  50.0% ┫") && titles[2].ends_with("kex ████░░  66.7% ┫"), "{titles:#?}");
        assert!(titles[3].ends_with("QUIC ░░░░░░   0.0% ┫") && titles[4..].iter().all(|line| !line.contains('%')), "{titles:#?}");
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
        assert!(settings.starts_with("Settings  PQC catalog 336 identifiers · stop after 20 s · refresh 1 s · extended fields") && !settings.contains("Zeek"), "{settings}");
        assert!(text.iter().all(|line| line.chars().count() <= 110));
        let line = stats.line();
        assert!(line.contains("4200 packets; TLS key exchange 1 of 2; SSH key exchange 1 of 1"), "{line}");
    }

    #[test]
    fn header_counts_catalog_ids_and_records_independently() {
        let view = stats(true);
        view.record(Kind::Ssl, r#"{"curve":"x25519","client_curves":[4588,29]}"#);
        assert!(view.text(110)[1].ends_with("0 accumulated PQC records · 0/336 PQC unique records seen"));
        let cert = r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#;
        view.record(Kind::X509, cert);
        assert!(view.text(110)[1].ends_with("1 accumulated PQC record · 1/336 PQC unique record seen"));
        view.record(Kind::X509, cert);
        view.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768"}"#);
        assert!(view.text(110)[1].ends_with("3 accumulated PQC records · 2/336 PQC unique records seen"));
    }

    #[test]
    fn transport_gauge_uses_quic_server_selections() {
        let view = stats(true);
        fill(&view);
        view.wire(Wire { source: Source::TlsKeyShare { quic: true }, client: false, algorithm: Named::TlsGroup(0x11ec), name: "X25519MLKEM768", bytes: &[] });
        let text = view.text(110);
        let title = text.iter().find(|line| line.contains("4 TRANSPORT")).unwrap();
        let row = text.iter().find(|line| line.contains("QUIC key exchange")).unwrap();
        assert!(title.ends_with("QUIC ███░░░  50.0% ┫"), "{title}");
        assert!(row.starts_with("PQC offered 0/1") && row.contains("50.0%        1/2"), "{row}");
        assert_eq!(title.chars().count(), LEFT + CENTER);
        assert!(!stats(false).text(110).iter().any(|line| line.contains("QUIC key exchange") || (line.contains("4 TRANSPORT") && line.contains("QUIC"))));
    }

    #[test]
    fn signature_offers_and_observed_signatures_have_independent_totals() {
        let stats = stats(true);
        for _ in 0..105 {
            stats.record(Kind::Ssl, r#"{"sigalgs":[5],"hashalgs":[9]}"#);
        }
        for _ in 0..4 {
            stats.record(Kind::Ssl, r#"{"sigalgs":[3],"hashalgs":[4]}"#);
        }
        for _ in 0..21 {
            stats.record(Kind::Ssl, r#"{"pqsee.server_signature":2052}"#);
        }
        for utf8 in [true, false] {
            let frame = stats.frame(110, 45, utf8);
            let row = frame.iter().map(|l| l.render(110, false)).find(|l| l.contains("TLS 1.2 signature")).unwrap();
            assert!(row.starts_with("PQC offered 105/109") && row.contains("0/21") && row.contains("[classical]"), "{row}");
            assert!(!row.contains('▶') && !row.contains("->"));
        }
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
        assert_eq!(text[wire + 1], "00:00:00 L7 DNSSEC RRSIG type covered, algorithm, labels, TTL  [classical] ECDSAP256SHA256 (13)  8 bytes");
        assert!(text[wire + 2].starts_with("  0000  00 01 0d 02 00 00 01 2c ") && text[wire + 2].ends_with("│.......,                │"), "{}", text[wire + 2]);
        assert_eq!(text[wire + 3], "00:00:00 L6 X.509 signatureAlgorithm  [classical] ecdsa-with-SHA256 (1.2.840.10045.4.3.2)  12 bytes");
        assert!(text[wire + 4].starts_with("  0000  30 0a 06 08 2a 86 48 ce 3d 04 03 02 "));
        assert_eq!(text[wire + 5], "00:00:00 L7 SSH client KEXINIT kex_algorithms  [pqc] mlkem768x25519-sha256  50 bytes");
        assert_eq!(text[wire + 6], "  0000  6d 6c 6b 65 6d 37 36 38 78 32 35 35  31 39 2d 73 68 61 32 35 36 2c 63 75  │mlkem768x25519-sha256,cu│");
        assert!(text[wire + 7].starts_with("  0018  72 76 65 ") && text[wire + 8].is_empty() && text[wire + 9].is_empty() && text[wire + 10].starts_with('─'), "{text:#?}");
        // A new field takes the place of the last field of its kind.
        let share: Vec<u8> = [0x00, 0x1d, 0x00, 0x20].into_iter().chain(1..=32).collect();
        for _ in 0..2 {
            stats.wire(Wire { source: Source::TlsKeyShare { quic: true }, client: false, algorithm: Named::TlsGroup(29), name: "x25519", bytes: &share });
        }
        let text = stats.text(110);
        assert_eq!(text[wire + 1], "00:00:00 L4 QUIC Initial, TLS ServerHello key_share  [classical] x25519 (0x001d)  36 bytes");
        assert!(text[wire + 2].starts_with("  0000  00 1d 00 20 01 02 ") && text[wire + 3].starts_with("  0018  15 16 "), "{text:#?}");
        assert!(text[wire + 4].contains("L7 DNSSEC") && text.iter().filter(|line| line.contains("QUIC Initial")).count() == 1, "{text:#?}");
    }

    #[test]
    fn the_view_fits_the_terminal() {
        // Without --extended the view has the fields of the Zeek logs only.
        let plain = stats(false);
        fill(&plain);
        let text = plain.text(110);
        assert!(!text.iter().any(|line| line.contains("┃ DNSSEC") || line.contains("QUIC key") || line.contains("TLS 1.2")), "{text:#?}");
        assert!(text.iter().any(|line| line.starts_with("                       ┃ TLS key exchange   50.0%")), "{text:#?}");
        assert_eq!(text.len(), 3 + 7 + 12 + 1 + WIRE_ROWS + 1 + 2);
        assert_eq!(stats(true).text(110).len(), 3 + 7 + 16 + 1 + WIRE_ROWS + 1 + 2);
        // A short terminal keeps the top of the view.
        let short = plain.frame(60, 6, false);
        assert_eq!(short.len(), 6);
        assert!(short[4].render(60, false).contains("| SSH key exchange  100.0%"), "{}", short[4].render(60, false));
        // Many algorithms: the line names those that fit and counts the rest.
        let many = stats(true);
        for curve in ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024", "x25519", "secp256r1"] {
            many.record(Kind::Ssl, &format!(r#"{{"curve":"{curve}"}}"#));
        }
        many.record(Kind::Ssl, r#"{"curve":"MLKEM512"}"#);
        many.record(Kind::Ssl, r#"{"curve":"unknown-60000"}"#);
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
            output: "out".to_string(),
            replay: Some(4.0),
        });
        fill(&replay);
        replay.clock(75.4);
        let text = replay.text(110);
        assert!(text[0].contains("live · replay of handshakes.pcap · 4,200 packets") && text[0].ends_with("00:01:15 capture time"), "{}", text[0]);
        assert!(text.iter().any(|line| line.contains("┃ capture file") && line.ends_with("replay at 4x")), "{text:#?}");
        assert!(text.iter().any(|line| line.starts_with("Settings  PQC catalog 336 identifiers · replay at 4x")), "{text:#?}");
        assert_eq!(LiveStats::replay_text(0.0), "replay without pauses");
        // Counts of any size keep their columns.
        assert_eq!([compact(999), compact(11_247), compact(123_456), compact(1_234_567), compact(123_456_789)], ["999", "11k", "123k", "1.2M", "123M"]);
    }
}
