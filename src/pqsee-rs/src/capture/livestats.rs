//! Live statistics for a capture on an interface (`--live`).
//!
//! Every record that the parser writes also goes to [`LiveStats::record`],
//! which counts it under its protocol measure with the labels of the base
//! catalog, as the report at the end does. A display thread prints the counts
//! on standard error at a fixed interval: in place on a terminal, and as one
//! line per interval when standard error is a file or a pipe.

use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::Kind;
use crate::catalog::CATALOG;
use crate::identifiers::{Catalog as Identifiers, Protocol};
use crate::json::{field_str, parse_row};

/// The measures of the live view: label and the unit of its records.
const MEASURES: [(&str, &str); 7] = [
    ("TLS key exchange", "connections"),
    ("SSH key exchange", "sessions"),
    ("SSH server host key", "sessions"),
    ("X.509 certificate key", "certificates"),
    ("X.509 certificate signature", "certificates"),
    ("DNSSEC key (DNSKEY)", "answers"),
    ("DNSSEC signature (RRSIG)", "answers"),
];
const TLS: usize = 0;
const SSH_KEX: usize = 1;
const SSH_HOST_KEY: usize = 2;
const CERT_KEY: usize = 3;
const CERT_SIGNATURE: usize = 4;
const DNS_KEY: usize = 5;
const DNS_SIGNATURE: usize = 6;

#[derive(Default)]
struct Measure {
    /// Records that name an algorithm.
    with_value: u64,
    /// Those whose algorithm is post-quantum or hybrid.
    pqc: u64,
    /// Post-quantum algorithm → records.
    names: HashMap<String, u64>,
}

impl Measure {
    fn count(&mut self, name: &str, pqc: bool) {
        self.with_value += 1;
        if pqc {
            self.pqc += 1;
            *self.names.entry(name.to_string()).or_default() += 1;
        }
    }
}

/// Counts shared by the parser and the display thread.
pub struct LiveStats {
    interface: String,
    started: Instant,
    /// With `--extended` the DNSSEC measures are shown too.
    extended: bool,
    pub packets: AtomicU64,
    measures: Mutex<[Measure; 7]>,
}

/// What the live view has on the screen. One lock covers every write, so a
/// frame and a message never mix.
struct Screen {
    stats: Option<Arc<LiveStats>>,
    /// Standard error is a terminal: the view is redrawn in place.
    terminal: bool,
    /// Lines of the frame on the screen.
    drawn: usize,
    /// The last line written to a file or a pipe.
    last: String,
}

static SCREEN: Mutex<Screen> = Mutex::new(Screen { stats: None, terminal: false, drawn: 0, last: String::new() });

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The columns of the terminal on standard error.
fn columns() -> usize {
    // SAFETY: TIOCGWINSZ fills the zeroed winsize that the pointer names.
    let size = unsafe {
        let mut size: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ as _, &mut size) != 0 {
            return 80;
        }
        size
    };
    if size.ws_col == 0 { 80 } else { usize::from(size.ws_col) }
}

impl Screen {
    /// Writes the current counts: over the last frame on a terminal, as one more line elsewhere.
    fn draw(&mut self) {
        let Some(stats) = &self.stats else { return };
        let mut out = String::new();
        if self.terminal {
            // A line that wraps would break the move back to the top of the frame.
            let width = columns().saturating_sub(1).max(20);
            if self.drawn > 0 {
                out += &format!("\x1b[{}A", self.drawn);
            }
            let frame = stats.frame();
            for line in &frame {
                let line: String = line.chars().take(width).collect();
                out += &format!("\r\x1b[2K{line}\n");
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
    pub fn new(interface: &str, extended: bool) -> Arc<Self> {
        Arc::new(LiveStats {
            interface: interface.to_string(),
            started: Instant::now(),
            extended,
            packets: AtomicU64::new(0),
            measures: Mutex::new(Default::default()),
        })
    }

    /// Counts one log record. A record that does not parse is skipped.
    pub(crate) fn record(&self, kind: Kind, line: &str) {
        let line = line.as_bytes();
        let mut measures = lock(&self.measures);
        match kind {
            Kind::Ssl => {
                let Ok([curve]) = parse_row(line, &["curve"]) else { return };
                if let Some(curve) = field_str(&curve).filter(|c| !c.is_empty()) {
                    measures[TLS].count(curve, CATALOG.is_pq("curve", curve));
                }
            }
            Kind::Ssh => {
                let Ok([kex, host_key]) = parse_row(line, &["kex_alg", "host_key_alg"]) else { return };
                if let Some(kex) = field_str(&kex).filter(|k| !k.is_empty()) {
                    measures[SSH_KEX].count(kex, CATALOG.is_pq("kex_alg", kex));
                }
                if let Some(host_key) = field_str(&host_key).filter(|k| !k.is_empty()) {
                    measures[SSH_HOST_KEY].count(host_key, CATALOG.is_pq("host_key_alg", host_key));
                }
            }
            Kind::X509 => {
                let Ok([key, signature]) = parse_row(line, &["certificate.key_alg", "certificate.sig_alg"]) else { return };
                if let Some(key) = field_str(&key).filter(|k| !k.is_empty()) {
                    measures[CERT_KEY].count(key, CATALOG.is_pq("certificate.key_alg", key));
                }
                if let Some(signature) = field_str(&signature).filter(|s| !s.is_empty()) {
                    measures[CERT_SIGNATURE].count(signature, CATALOG.is_pq("certificate.sig_alg", signature));
                }
            }
            Kind::Dnssec => {
                let Ok([rrtype, algorithm, private]) = parse_row(line, &["rrtype", "algorithm", "private_algorithm"]) else { return };
                let measure = match field_str(&rrtype) {
                    Some("DNSKEY" | "CDNSKEY") => DNS_KEY,
                    Some("RRSIG") => DNS_SIGNATURE,
                    _ => return,
                };
                let Some(number) = algorithm.as_ref().and_then(|a| a.as_int()).and_then(|n| u32::try_from(n).ok()) else { return };
                // PRIVATEOID names its algorithm by OID; everything else by number.
                let catalog = Identifiers::builtin();
                let entry = match field_str(&private).filter(|p| p.as_bytes().first().is_some_and(u8::is_ascii_digit)) {
                    Some(oid) => catalog.oid(oid),
                    None => catalog.code(Protocol::DnssecAlg, number),
                };
                match entry.filter(|e| e.is_post_quantum()) {
                    Some(entry) => measures[measure].count(&entry.name, true),
                    None => measures[measure].count("", false),
                }
            }
        }
    }

    fn rows(&self) -> usize {
        if self.extended { MEASURES.len() } else { DNS_KEY }
    }

    fn clock(&self) -> String {
        let seconds = self.started.elapsed().as_secs();
        format!("{:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60)
    }

    /// The live view: a title and one line for each measure.
    pub fn frame(&self) -> Vec<String> {
        let measures = lock(&self.measures);
        let mut lines = vec![format!(
            "Live PQC statistics on {}, {} elapsed, {} packets",
            self.interface,
            self.clock(),
            self.packets.load(Ordering::Relaxed)
        )];
        for ((label, unit), measure) in MEASURES.iter().zip(measures.iter()).take(self.rows()) {
            let share = match measure.with_value {
                0 => "     -".to_string(),
                total => format!("{:5.1}%", 100.0 * measure.pqc as f64 / total as f64),
            };
            let mut names: Vec<(&String, &u64)> = measure.names.iter().collect();
            names.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            let mut shown: Vec<String> = names.iter().take(3).map(|(name, records)| format!("{name} {records}")).collect();
            if names.len() > 3 {
                shown.push(format!("+{} more", names.len() - 3));
            }
            let counts = format!("{} of {} {unit}", measure.pqc, measure.with_value);
            lines.push(format!("  {label:<29} {counts:<26} {share}  {}", shown.join(", ")).trim_end().to_string());
        }
        lines
    }

    /// One line for a log file: the clock, the packets, and each measure that has records.
    pub fn line(&self) -> String {
        let measures = lock(&self.measures);
        let mut parts = vec![format!("{} packets", self.packets.load(Ordering::Relaxed))];
        for ((label, _), measure) in MEASURES.iter().zip(measures.iter()).take(self.rows()) {
            if measure.with_value > 0 {
                parts.push(format!("{label} {} of {}", measure.pqc, measure.with_value));
            }
        }
        format!("[{}] {}", self.clock(), parts.join("; "))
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
        *lock(&SCREEN) = Screen { stats: Some(stats), terminal: std::io::stderr().is_terminal(), drawn: 0, last: String::new() };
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

    #[test]
    fn records_are_counted_by_measure() {
        let stats = LiveStats::new("test0", true);
        stats.packets.store(42, Ordering::Relaxed);
        stats.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768","established":true}"#);
        stats.record(Kind::Ssl, r#"{"curve":"x25519"}"#);
        stats.record(Kind::Ssl, r#"{"version":"TLSv13"}"#);
        stats.record(Kind::Ssh, r#"{"kex_alg":"mlkem768x25519-sha256","host_key_alg":"ssh-ed25519"}"#);
        stats.record(Kind::X509, r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#);
        stats.record(Kind::Dnssec, r#"{"rrtype":"RRSIG","algorithm":18,"signature_bytes":2420}"#);
        stats.record(Kind::Dnssec, r#"{"rrtype":"RRSIG","algorithm":13,"signature_bytes":64}"#);
        stats.record(Kind::Dnssec, r#"{"rrtype":"DNSKEY","algorithm":254,"private_algorithm":"2.16.840.1.101.3.4.3.18","key_bytes":1952}"#);
        stats.record(Kind::Dnssec, r#"{"rrtype":"DS","algorithm":18}"#);
        let frame = stats.frame();
        assert_eq!(frame.len(), 8);
        assert!(frame[0].starts_with("Live PQC statistics on test0") && frame[0].ends_with("42 packets"));
        assert!(frame[1].contains("1 of 2 connections") && frame[1].contains("50.0%") && frame[1].ends_with("X25519MLKEM768 1"));
        assert!(frame[2].contains("1 of 1 sessions") && frame[3].contains("0 of 1 sessions"));
        assert!(frame[4].contains("1 of 1 certificates") && frame[5].ends_with("ML-DSA-65 1"));
        assert!(frame[6].contains("1 of 1 answers") && frame[6].ends_with("ML-DSA-65 1"));
        assert!(frame[7].contains("1 of 2 answers") && frame[7].ends_with("MLDSA44 1"));
        let line = stats.line();
        assert!(line.contains("42 packets; TLS key exchange 1 of 2; SSH key exchange 1 of 1"));
        // Without --extended the DNSSEC measures are left out.
        assert_eq!(LiveStats::new("test0", false).frame().len(), 6);
    }
}
