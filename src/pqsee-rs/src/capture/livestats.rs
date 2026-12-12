//! Live statistics for a capture on an interface (`--live`).
//!
//! Every record that the parser writes also goes to [`LiveStats::record`],
//! which counts it with the code of the extended report
//! ([`crate::extended::LiveTally`]), so the live numbers and the report agree.
//! A display thread prints the counts on standard error at a fixed interval:
//! as a view that is redrawn in place on a terminal, and as one line per
//! interval when standard error is a file or a pipe.
//!
//! The view has the packet and record counters, one line for each measure
//! (post-quantum records, all records that name an algorithm, the share and
//! the algorithms), the latest post-quantum algorithms, and the settings of
//! the run. It shows counts and algorithm names only, never an address.

use std::collections::VecDeque;
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::Kind;
use crate::analyze::Proto;
use crate::extended::{LiveTally, Measure};

/// The measures of the view, by section. With `--extended` the view also has
/// what the peers offer and the fields that only the extended logs carry.
const SECTIONS: [(&str, bool, &[Measure]); 4] = [
    ("Key exchange in use", false, &[Measure::TlsGroup, Measure::SshKex]),
    ("Key exchange offered", true, &[Measure::TlsGroupOffer, Measure::TlsKeyShare, Measure::SshKexClientOffer, Measure::SshKexServerOffer]),
    (
        "Signatures and keys in use",
        false,
        &[Measure::TlsServerSignature, Measure::CertSignature, Measure::CertKey, Measure::SshHostKey, Measure::DnsSignature, Measure::DnsKey],
    ),
    ("Signatures offered", true, &[Measure::TlsSignatureOffer, Measure::SshHostKeyClientOffer, Measure::SshHostKeyServerOffer]),
];
/// Measures that need the extended logs although their section does not.
const EXTENDED_ONLY: [Measure; 3] = [Measure::TlsServerSignature, Measure::DnsSignature, Measure::DnsKey];

const LABEL_WIDTH: usize = 31;
const BAR_WIDTH: usize = 14;
/// The width of the titles of the lines below the measures.
const TITLE_WIDTH: usize = 12;
/// The width of the view when the terminal does not tell its own.
const DEFAULT_WIDTH: usize = 100;

/// The settings of the run, shown at the bottom of the view.
pub struct Setup {
    pub interface: String,
    pub promiscuous: bool,
    pub seconds: Option<f64>,
    pub packets: Option<u64>,
    pub refresh: f64,
    pub extended: bool,
    /// The Zeek release whose fields the logs have.
    pub zeek: u8,
    pub output: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    Plain,
    Bold,
    Dim,
    Title,
    Good,
}

impl Style {
    fn code(self) -> &'static str {
        match self {
            Style::Plain => "",
            Style::Bold => "\x1b[1m",
            Style::Dim => "\x1b[2m",
            Style::Title => "\x1b[1;36m",
            Style::Good => "\x1b[32m",
        }
    }
}

/// One line of the view: runs of text in one style each.
#[derive(Default)]
struct Line(Vec<(Style, String)>);

impl Line {
    fn of(style: Style, text: impl Into<String>) -> Line {
        Line(vec![(style, text.into())])
    }

    fn add(mut self, style: Style, text: impl Into<String>) -> Line {
        self.0.push((style, text.into()));
        self
    }

    fn len(&self) -> usize {
        self.0.iter().map(|(_, text)| text.chars().count()).sum()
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

/// A titled list of items on as many lines as it needs, at most `most`.
/// An item that does not fit on the last line is left out.
fn wrapped(title: &str, items: Vec<Vec<(Style, String)>>, joiner: &str, width: usize, most: usize) -> Vec<Line> {
    let mut lines = vec![Line::of(Style::Title, format!("{title:<TITLE_WIDTH$}"))];
    for item in items {
        let size: usize = item.iter().map(|(_, text)| text.chars().count()).sum();
        let line = lines.last_mut().expect("a first line");
        let first = line.len() <= TITLE_WIDTH;
        if !first && line.len() + joiner.chars().count() + size > width {
            if lines.len() == most {
                break;
            }
            lines.push(Line::of(Style::Plain, " ".repeat(TITLE_WIDTH)));
        } else if !first {
            line.0.push((Style::Dim, joiner.to_string()));
        }
        lines.last_mut().expect("a line").0.extend(item);
    }
    lines
}

#[derive(Default)]
struct Counts {
    tally: LiveTally,
    /// Records by log: ssl, ssh, x509, dnssec.
    records: [u64; 4],
    /// The latest post-quantum algorithms in use: seconds since the start, measure, name.
    latest: VecDeque<(u64, Measure, &'static str)>,
    /// Packets and time at the last update, for the packet rate.
    rate_from: Option<(u64, Instant)>,
    rate: f64,
}

/// Counts shared by the parser and the display thread.
pub struct LiveStats {
    setup: Setup,
    started: Instant,
    packets: AtomicU64,
    tcp: AtomicU64,
    udp: AtomicU64,
    connections: AtomicU64,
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

#[cfg(not(unix))]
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
            let (columns, rows) = terminal_size().unwrap_or((DEFAULT_WIDTH + 1, 50));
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

impl LiveStats {
    pub fn new(setup: Setup) -> Arc<Self> {
        Arc::new(LiveStats {
            setup,
            started: Instant::now(),
            packets: AtomicU64::new(0),
            tcp: AtomicU64::new(0),
            udp: AtomicU64::new(0),
            connections: AtomicU64::new(0),
            counts: Mutex::new(Counts::default()),
        })
    }

    /// The packet counters of the parser, after each packet.
    pub fn progress(&self, packets: u64, tcp: u64, udp: u64, connections: u64) {
        self.packets.store(packets, Ordering::Relaxed);
        self.tcp.store(tcp, Ordering::Relaxed);
        self.udp.store(udp, Ordering::Relaxed);
        self.connections.store(connections, Ordering::Relaxed);
    }

    /// Counts one log record. A record that does not parse is skipped.
    pub(crate) fn record(&self, kind: Kind, line: &str) {
        let (slot, proto) = match kind {
            Kind::Ssl => (0, Proto::Ssl),
            Kind::Ssh => (1, Proto::Ssh),
            Kind::X509 => (2, Proto::X509),
            Kind::Dnssec => (3, Proto::Dnssec),
        };
        let seconds = self.started.elapsed().as_secs();
        let mut counts = lock(&self.counts);
        counts.records[slot] += 1;
        for (measure, name) in counts.tally.record(proto, line.as_bytes()) {
            // One entry for each algorithm: the view shows the variety, not a busy server.
            counts.latest.retain(|(_, m, n)| (m.protocol(), *n) != (measure.protocol(), name));
            counts.latest.push_front((seconds, measure, name));
            counts.latest.truncate(8);
        }
    }

    /// The measures of the view with their section titles.
    fn sections(&self) -> Vec<(&'static str, Vec<Measure>)> {
        SECTIONS
            .iter()
            .filter(|(_, extended, _)| self.setup.extended || !extended)
            .map(|(title, _, measures)| {
                (*title, measures.iter().copied().filter(|m| self.setup.extended || !EXTENDED_ONLY.contains(m)).collect())
            })
            .collect()
    }

    /// The view: at most `rows` lines of at most `width` columns.
    fn frame(&self, width: usize, rows: usize, utf8: bool) -> Vec<Line> {
        let (full, empty, rule, dot) = if utf8 { ('█', '░', "─", " · ") } else { ('#', '-', "-", " | ") };
        let mut counts = lock(&self.counts);
        let elapsed = self.started.elapsed();
        let packets = self.packets.load(Ordering::Relaxed);
        let (tcp, udp) = (self.tcp.load(Ordering::Relaxed), self.udp.load(Ordering::Relaxed));
        // The packet rate since the update before this one.
        let now = Instant::now();
        match counts.rate_from {
            Some((before, then)) if now.duration_since(then) >= Duration::from_millis(500) => {
                counts.rate = packets.saturating_sub(before) as f64 / now.duration_since(then).as_secs_f64();
                counts.rate_from = Some((packets, now));
            }
            None => counts.rate_from = Some((packets, now)),
            _ => {}
        }
        let separator = || Line::of(Style::Dim, rule.repeat(width));

        let mut lines = Vec::new();
        let left = Line::of(Style::Bold, format!("PQSee {} live", env!("CARGO_PKG_VERSION")))
            .add(Style::Plain, format!("{dot}post-quantum cryptography on {}", self.setup.interface));
        let right = format!("{} elapsed", clock(elapsed.as_secs()));
        let gap = width.saturating_sub(left.len() + right.chars().count()).max(2);
        lines.push(left.add(Style::Plain, " ".repeat(gap)).add(Style::Bold, right));
        lines.push(
            Line::of(Style::Plain, format!("Packets {}", grouped(packets)))
                .add(Style::Dim, format!(" ({}/s)", grouped(counts.rate.round() as u64)))
                .add(
                    Style::Plain,
                    format!(
                        "   TCP {}   UDP {}   other {}   Connections {}",
                        grouped(tcp),
                        grouped(udp),
                        grouped(packets.saturating_sub(tcp + udp)),
                        grouped(self.connections.load(Ordering::Relaxed))
                    ),
                ),
        );
        let [ssl, ssh, x509, dnssec] = counts.records;
        let mut records = format!("Records {}   ssl {}   ssh {}   x509 {}", grouped(ssl + ssh + x509 + dnssec), grouped(ssl), grouped(ssh), grouped(x509));
        if self.setup.extended {
            records += &format!("   dnssec {}", grouped(dnssec));
        }
        lines.push(Line::of(Style::Plain, records).add(Style::Dim, format!("   unlisted identifiers that may be PQC: {}", counts.tally.unlisted())));
        lines.push(separator());

        let columns = format!("{:>5} / {:<5} {:>6}", "PQC", "all", "share");
        for (index, (title, measures)) in self.sections().into_iter().enumerate() {
            let mut heading = Line::of(Style::Title, format!("{title:<width$}", width = LABEL_WIDTH + 2));
            if index == 0 {
                heading = heading.add(Style::Dim, columns.clone());
            }
            lines.push(heading);
            for measure in measures {
                let coverage = counts.tally.coverage(measure);
                let (pqc, all) = (coverage.pqc, coverage.with_value);
                let share = if all == 0 { "-".to_string() } else { format!("{:.1}%", 100.0 * pqc as f64 / all as f64) };
                let filled = if all == 0 { 0 } else { ((pqc as f64 / all as f64) * BAR_WIDTH as f64).round() as usize };
                let mut line = Line::of(Style::Plain, format!("  {:<width$}", measure.label(), width = LABEL_WIDTH))
                    .add(if pqc > 0 { Style::Good } else { Style::Plain }, format!("{:>5}", grouped(pqc)))
                    .add(Style::Plain, format!(" / {:<5} {share:>6}  ", grouped(all)))
                    .add(Style::Good, full.to_string().repeat(filled))
                    .add(Style::Dim, empty.to_string().repeat(BAR_WIDTH - filled))
                    .add(Style::Plain, "  ");
                // The most frequent algorithms that the line has room for, then how many more there are.
                let names = counts.tally.algorithms(measure);
                let room = width.saturating_sub(line.len());
                let (mut shown, mut hidden) = (String::new(), 0);
                for (i, (name, n)) in names.iter().enumerate() {
                    let item = format!("{}{name} {}", if shown.is_empty() { "" } else { ", " }, grouped(*n));
                    // Keep room for the count of the algorithms that are left out.
                    let rest = if hidden > 0 || i + 1 < names.len() { format!(", +{} more", names.len()).len() } else { 0 };
                    if shown.chars().count() + item.chars().count() + rest <= room {
                        shown += &item;
                    } else {
                        hidden += 1;
                    }
                }
                if hidden > 0 {
                    shown += &format!("{}+{hidden} more", if shown.is_empty() { "" } else { ", " });
                }
                line = line.add(Style::Plain, shown);
                lines.push(line);
            }
        }

        lines.push(separator());
        // The latest algorithms take two lines, so that the view keeps its height.
        let latest: Vec<Vec<(Style, String)>> = counts
            .latest
            .iter()
            .map(|(seconds, measure, name)| vec![(Style::Dim, format!("{} {} ", clock(*seconds), measure.protocol())), (Style::Good, name.to_string())])
            .collect();
        let mut latest = wrapped("Latest PQC", latest, dot, width, 2);
        if counts.latest.is_empty() {
            latest[0] = Line::of(Style::Title, format!("{:<TITLE_WIDTH$}", "Latest PQC")).add(Style::Dim, "none yet");
        }
        latest.resize_with(2, Line::default);
        lines.extend(latest);
        lines.push(separator());

        let stop = match (self.setup.seconds, self.setup.packets) {
            (Some(seconds), Some(packets)) => format!("{seconds} s or {} packets", grouped(packets)),
            (Some(seconds), None) => format!("{seconds} s"),
            (None, Some(packets)) => format!("{} packets", grouped(packets)),
            (None, None) => "Ctrl-C".to_string(),
        };
        let fields = if self.setup.extended { format!("Zeek {} and extended", self.setup.zeek) } else { format!("Zeek {}", self.setup.zeek) };
        let settings = [
            format!("interface {}", self.setup.interface),
            format!("promiscuous {}", if self.setup.promiscuous { "on" } else { "off" }),
            format!("stop after {stop}"),
            format!("refresh {} s", self.setup.refresh),
            format!("fields {fields}"),
            format!("output {}", self.setup.output),
            format!("catalog of {} identifiers", counts.tally.catalog_entries()),
        ];
        lines.extend(wrapped("Settings", settings.into_iter().map(|item| vec![(Style::Dim, item)]).collect(), dot, width, usize::MAX));

        // A terminal with few rows gets the top of the view.
        lines.truncate(rows);
        lines
    }

    /// The view as plain text.
    pub fn text(&self, width: usize) -> Vec<String> {
        self.frame(width, usize::MAX, true).iter().map(|line| line.render(width, false).trim_end().to_string()).collect()
    }

    /// One line for a log file: the clock, the packets, and each measure that has records.
    pub fn line(&self) -> String {
        let counts = lock(&self.counts);
        let mut parts = vec![format!("{} packets", self.packets.load(Ordering::Relaxed))];
        for measure in self.sections().into_iter().flat_map(|(_, measures)| measures) {
            let coverage = counts.tally.coverage(measure);
            if coverage.with_value > 0 {
                parts.push(format!("{} {} of {}", measure.label(), coverage.pqc, coverage.with_value));
            }
        }
        format!("[{}] {}", clock(self.started.elapsed().as_secs()), parts.join("; "))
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
            zeek: 9,
            output: "out".to_string(),
        })
    }

    #[test]
    fn records_are_counted_by_measure() {
        let stats = stats(true);
        stats.progress(4200, 4000, 150, 12);
        stats.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768","established":true}"#);
        stats.record(Kind::Ssl, r#"{"curve":"x25519"}"#);
        stats.record(Kind::Ssl, r#"{"version":"TLSv13"}"#);
        stats.record(Kind::Ssh, r#"{"kex_alg":"mlkem768x25519-sha256","host_key_alg":"ssh-ed25519"}"#);
        stats.record(Kind::X509, r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#);
        stats.record(Kind::Dnssec, r#"{"rrtype":"RRSIG","algorithm":18,"signature_bytes":2420}"#);
        stats.record(Kind::Dnssec, r#"{"rrtype":"RRSIG","algorithm":13,"signature_bytes":64}"#);
        stats.record(Kind::Dnssec, r#"{"rrtype":"DNSKEY","algorithm":254,"private_algorithm":"2.16.840.1.101.3.4.3.18","key_bytes":1952}"#);
        stats.record(Kind::Dnssec, r#"{"rrtype":"DS","algorithm":18}"#);
        let text = stats.text(110);
        let find = |start: &str| text.iter().find(|line| line.trim_start().starts_with(start)).unwrap_or_else(|| panic!("{start}: {text:#?}")).clone();
        assert!(text[0].starts_with("PQSee ") && text[0].contains("on test0") && text[0].ends_with("00:00:00 elapsed"));
        assert!(find("Packets").contains("Packets 4,200") && find("Packets").contains("TCP 4,000   UDP 150   other 50   Connections 12"));
        assert!(find("Records").starts_with("Records 9   ssl 3   ssh 1   x509 1   dnssec 4"));
        assert!(find("TLS key exchange").contains("1 / 2") && find("TLS key exchange").contains("50.0%") && find("TLS key exchange").ends_with("X25519MLKEM768 1"));
        assert!(find("SSH key exchange").contains("1 / 1") && find("SSH key exchange").contains("100.0%"));
        assert!(find("SSH negotiated host key").contains("0 / 1"));
        assert!(find("X.509 certificate key").ends_with("ML-DSA-65 1"));
        assert!(find("DNSSEC key (DNSKEY)").contains("1 / 1") && find("DNSSEC key (DNSKEY)").ends_with("ML-DSA-65 1"));
        assert!(find("DNSSEC signature (RRSIG)").contains("1 / 2") && find("DNSSEC signature (RRSIG)").ends_with("MLDSA44 1"));
        // The latest algorithm comes first; the list has two lines.
        let latest = text.iter().position(|line| line.starts_with("Latest PQC")).unwrap();
        assert!(text[latest].starts_with("Latest PQC  00:00:00 DNSSEC MLDSA44 · 00:00:00 DNSSEC ML-DSA-65 · 00:00:00 X.509 ML-DSA-65"), "{}", text[latest]);
        assert!(text[latest + 1].contains("00:00:00 TLS X25519MLKEM768") && text[latest + 2].starts_with("─"), "{}", text[latest + 1]);
        let settings = text[text.iter().position(|line| line.starts_with("Settings")).unwrap()..].join(" ");
        assert!(settings.contains("interface test0 · promiscuous on · stop after 20 s · refresh 1 s · fields Zeek 9 and extended"), "{settings}");
        assert!(settings.contains("output out") && settings.ends_with("catalog of 336 identifiers"), "{settings}");
        assert!(text.iter().all(|line| line.chars().count() <= 110));
        let line = stats.line();
        assert!(line.contains("4200 packets; TLS key exchange 1 of 2; SSH key exchange 1 of 1"), "{line}");
    }

    #[test]
    fn the_view_fits_the_terminal() {
        // Without --extended the view has the fields of the Zeek logs only.
        let plain = stats(false);
        let text = plain.text(100);
        let latest = text.iter().position(|line| line == "Latest PQC  none yet").expect("the latest line");
        assert_eq!(latest, 12, "{text:#?}");
        assert!(text[latest + 1].is_empty() && text[latest + 3].starts_with("Settings    interface test0"), "{text:#?}");
        assert!(!text.iter().any(|line| line.contains("DNSSEC") || line.contains("offered")));
        // A short terminal keeps the top of the view.
        let short = plain.frame(60, 6, false);
        assert_eq!(short.len(), 6);
        assert!(short[5].render(60, false).trim_start().starts_with("TLS key exchange"));
        // Many algorithms: the line names those that fit and counts the rest.
        let many = stats(true);
        for curve in ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024"] {
            many.record(Kind::Ssl, &format!(r#"{{"curve":"{curve}"}}"#));
        }
        let row = many.text(110).into_iter().find(|line| line.trim_start().starts_with("TLS key exchange")).unwrap();
        assert!(row.contains("6 / 6") && row.ends_with("MLKEM1024 1, MLKEM512 1, +4 more") && row.chars().count() <= 110, "{row}");
        // An algorithm with a long name does not hide the shorter ones after it.
        many.record(Kind::Ssl, r#"{"curve":"SecP384r1MLKEM1024"}"#);
        many.record(Kind::Ssl, r#"{"curve":"MLKEM512"}"#);
        let row = many.text(110).into_iter().find(|line| line.trim_start().starts_with("TLS key exchange")).unwrap();
        assert!(row.ends_with("MLKEM512 2, MLKEM1024 1, +4 more") && row.contains("8 / 8"), "{row}");
    }
}
