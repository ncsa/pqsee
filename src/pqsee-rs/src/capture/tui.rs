//! Interactive terminal input for the `--tui` live view.
//!
//! Raw mode and key decoding by hand, on the `libc` and `windows-sys`
//! dependencies pqsee already has: no new crate, so the binary stays small.
//! The reader thread turns stdin bytes into [`Key`] events; arrow keys
//! arrive as escape sequences, also on Windows, whose console is asked for them.
//! A control sequence is read whole (ECMA-48), so a modified key such as
//! Shift+Right leaves no stray bytes, and Esc alone is the Escape key once
//! no sequence follows it within [`ESCAPE_TIMEOUT`].

use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

/// How long the rest of an escape sequence may take to arrive. Terminals send
/// a sequence in one write; a pause this long after Esc means the Escape key.
const ESCAPE_TIMEOUT: Duration = Duration::from_millis(50);

/// The longest control sequence kept; longer input is dropped.
const MAX_SEQUENCE: usize = 32;

/// One key of the live view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// q, or Ctrl-C in raw mode: end the capture so the report is written.
    Quit,
    /// p: freeze the view (the capture continues).
    Pause,
    /// l or Tab: return to the plain stack.
    Layers,
    /// Number keys jump directly to a TCP/IP layer.
    Layer(u8),
    /// Left/right or [ and ]: change the inspected layer.
    PreviousLayer,
    NextLayer,
    /// Page through a long list of algorithms.
    PageUp,
    PageDown,
    /// d: toggle the selected row’s inline details.
    ToggleDetail,
    /// c: toggle the rolling PQC chart.
    ToggleChart,
    /// h: show or hide the wire header bytes (algorithm headers only).
    ToggleWire,
    /// + (or =): redraw more often.
    Faster,
    /// - (or _): redraw less often.
    Slower,
    /// ?: show or hide the key help.
    Help,
    /// s: write the current frame to pqsee-live-snapshot.txt.
    Snapshot,
    /// Up arrow or k: select the previous measure.
    ScrollUp,
    /// Down arrow or j: select the next measure.
    ScrollDown,
    /// t: show the upgrade targets in place of the recent events.
    Targets,
    /// r: mask or show the server names and addresses.
    Redact,
    /// v: cycle through the classic, NEON and MATRIX themes.
    Theme,
    /// Esc: close the help or the details, else leave the selected layer.
    Back,
}

/// Decodes one key at the head of `bytes`, returning it and the bytes it
/// used. `None` with 0 used means the bytes are a partial escape sequence.
pub fn parse_key(bytes: &[u8]) -> (Option<Key>, usize) {
    match bytes.first() {
        None => (None, 0),
        Some(b'q') | Some(b'Q') | Some(0x03) => (Some(Key::Quit), 1),
        Some(b'p') | Some(b'P') => (Some(Key::Pause), 1),
        Some(b'1'..=b'4') => (Some(Key::Layer(bytes[0] - b'0')), 1),
        Some(b'l') | Some(b'L') | Some(b'\t') => (Some(Key::Layers), 1),
        Some(b'[') => (Some(Key::PreviousLayer), 1),
        Some(b']') => (Some(Key::NextLayer), 1),
        Some(b',') => (Some(Key::PageUp), 1),
        Some(b'.') => (Some(Key::PageDown), 1),
        Some(b'd') | Some(b'D') => (Some(Key::ToggleDetail), 1),
        Some(b'c') | Some(b'C') => (Some(Key::ToggleChart), 1),
        Some(b'h') | Some(b'H') => (Some(Key::ToggleWire), 1),
        Some(b'+') | Some(b'=') => (Some(Key::Faster), 1),
        Some(b'-') | Some(b'_') => (Some(Key::Slower), 1),
        Some(b'?') => (Some(Key::Help), 1),
        Some(b's') | Some(b'S') => (Some(Key::Snapshot), 1),
        Some(b't') | Some(b'T') => (Some(Key::Targets), 1),
        Some(b'r') | Some(b'R') => (Some(Key::Redact), 1),
        Some(b'v') | Some(b'V') => (Some(Key::Theme), 1),
        Some(b'k') => (Some(Key::ScrollUp), 1),
        Some(b'j') => (Some(Key::ScrollDown), 1),
        // Esc alone waits: a sequence may follow, else the reader times out to Back.
        Some(b'\x1b') => match bytes.get(1) {
            None => (None, 0),
            Some(b'[') => control_sequence(bytes),
            // SS3: one final byte, as arrow keys send in application mode.
            Some(b'O') => match bytes.get(2) {
                None => (None, 0),
                Some(&last) => (cursor_key(last, &[]), 3),
            },
            // Esc, then another key: the Escape key, and that key on its own.
            Some(_) => (Some(Key::Back), 1),
        },
        Some(_) => (None, 1),
    }
}

/// A control sequence (ECMA-48): `ESC [`, parameter bytes 0x30–0x3F,
/// intermediate bytes 0x20–0x2F, then one final byte 0x40–0x7E. The whole
/// sequence is one key, whatever modifiers its parameters carry.
fn control_sequence(bytes: &[u8]) -> (Option<Key>, usize) {
    for (end, &byte) in bytes.iter().enumerate().skip(2) {
        match byte {
            0x20..=0x3f if end < MAX_SEQUENCE => {}
            0x40..=0x7e => return (cursor_key(byte, &bytes[2..end]), end + 1),
            // Not a control sequence, or too long: drop what was read.
            _ => return (None, end),
        }
    }
    (None, 0)
}

/// The key of a cursor or editing sequence: its final byte and parameters.
fn cursor_key(last: u8, parameters: &[u8]) -> Option<Key> {
    let first = parameters.split(|&b| b == b';').next().unwrap_or_default();
    match (last, first) {
        (b'A', _) => Some(Key::ScrollUp),
        (b'B', _) => Some(Key::ScrollDown),
        (b'C', _) => Some(Key::NextLayer),
        (b'D', _) => Some(Key::PreviousLayer),
        (b'~', b"5") => Some(Key::PageUp),
        (b'~', b"6") => Some(Key::PageDown),
        _ => None,
    }
}

/// Reads what stdin has, at least one byte. On Unix the reader bypasses the
/// buffer of `std::io::stdin`, so that [`input_ready`] sees every unread byte.
fn read_input(buffer: &mut [u8]) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        // SAFETY: read writes at most buffer.len() bytes into buffer.
        let n = unsafe { libc::read(libc::STDIN_FILENO, buffer.as_mut_ptr().cast(), buffer.len()) };
        if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
    }
    #[cfg(not(unix))]
    {
        std::io::Read::read(&mut std::io::stdin(), buffer)
    }
}

/// Whether a key arrives within `timeout`. True when the platform cannot tell,
/// so that the reader blocks as before.
fn input_ready(timeout: Duration) -> bool {
    #[cfg(unix)]
    {
        let mut fd = libc::pollfd { fd: libc::STDIN_FILENO, events: libc::POLLIN, revents: 0 };
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            // SAFETY: poll reads and writes the one pollfd above.
            match unsafe { libc::poll(&mut fd, 1, left.as_millis() as libc::c_int) } {
                0 => return false,
                1.. => return true,
                // A signal is not a key: wait for the rest of the time.
                _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {}
                _ => return true,
            }
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::*;
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let deadline = std::time::Instant::now() + timeout;
        loop {
            // SAFETY: an all-zero INPUT_RECORD is valid, and PeekConsoleInputW
            // writes at most records.len() of them.
            let mut records: [INPUT_RECORD; 16] = unsafe { std::mem::zeroed() };
            let mut count = 0u32;
            if unsafe { PeekConsoleInputW(handle, records.as_mut_ptr(), records.len() as u32, &mut count) } == 0 {
                return true;
            }
            // Key releases and focus events queue too, but give no byte to read.
            let typed = records[..count as usize].iter().any(|record| {
                u32::from(record.EventType) == KEY_EVENT
                    // SAFETY: EventType says that the union holds a KeyEvent.
                    && unsafe { record.Event.KeyEvent.bKeyDown != 0 && record.Event.KeyEvent.uChar.UnicodeChar != 0 }
            });
            if typed {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = timeout;
        true
    }
}

/// Starts the stdin reader thread and returns its channel. The thread is
/// detached (it blocks on stdin) and ends with the process.
pub fn spawn_keys() -> Receiver<Key> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut pending: Vec<u8> = Vec::new();
        let mut buffer = [0u8; 64];
        loop {
            // A sequence cut short: Esc on its own is the Escape key, and the rest is dropped.
            if !pending.is_empty() && !input_ready(ESCAPE_TIMEOUT) {
                if pending[0] == b'\x1b' && tx.send(Key::Back).is_err() {
                    return;
                }
                pending.clear();
            }
            match read_input(&mut buffer) {
                Ok(0) => return,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return,
                Ok(n) => {
                    pending.extend_from_slice(&buffer[..n]);
                    loop {
                        let (key, used) = parse_key(&pending);
                        if used == 0 {
                            break;
                        }
                        pending.drain(..used);
                        if let Some(key) = key
                            && tx.send(key).is_err() {
                                return;
                            }
                        if pending.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
    });
    rx
}

/// Lets the console interpret the escape sequences of the live view.
/// Windows Terminal does so already; the classic Windows console needs
/// `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on the output handle. False when
/// the console refuses, so the caller can fall back to plain lines.
pub fn enable_ansi() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::*;
        let handle = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
        let mut mode = 0u32;
        if handle.is_null() || unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
            return false;
        }
        mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0
            || unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) } != 0
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Terminal raw mode for stdin, restored on drop. Inactive where the
/// platform has no raw mode here or stdin is not a terminal.
pub struct RawMode {
    #[cfg(unix)]
    saved: Option<libc::termios>,
    #[cfg(windows)]
    saved: Option<u32>,
    #[cfg(not(any(unix, windows)))]
    saved: (),
}

impl RawMode {
    pub fn enter() -> RawMode {
        #[cfg(unix)]
        {
            // SAFETY: tcgetattr writes into the termios we hand it.
            let mut termios: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut termios) } != 0 {
                return RawMode { saved: None };
            }
            let saved = termios;
            let mut raw = termios;
            raw.c_iflag &= !(libc::BRKINT | libc::ICRNL | libc::INPCK | libc::ISTRIP | libc::IXON);
            raw.c_oflag &= !libc::OPOST;
            raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::IEXTEN | libc::ISIG);
            raw.c_cflag |= libc::CS8;
            raw.c_cc[libc::VMIN] = 1;
            raw.c_cc[libc::VTIME] = 0;
            // SAFETY: termios was filled by tcgetattr above.
            if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) } != 0 {
                return RawMode { saved: None };
            }
            RawMode { saved: Some(saved) }
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::*;
            let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            let mut mode = 0u32;
            if handle.is_null() || unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
                return RawMode { saved: None };
            }
            let raw = mode & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
            // Arrow and page keys have no character of their own; this mode sends them as escape
            // sequences. A console without it still gets the letter keys.
            if unsafe { SetConsoleMode(handle, raw | ENABLE_VIRTUAL_TERMINAL_INPUT) } == 0 && unsafe { SetConsoleMode(handle, raw) } == 0 {
                return RawMode { saved: None };
            }
            RawMode { saved: Some(mode) }
        }
        #[cfg(not(any(unix, windows)))]
        {
            RawMode { saved: () }
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(saved) = &self.saved {
            // SAFETY: the termios came from tcgetattr in enter.
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, saved) };
        }
        #[cfg(windows)]
        if let Some(mode) = self.saved {
            use windows_sys::Win32::System::Console::*;
            let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            if !handle.is_null() {
                unsafe { SetConsoleMode(handle, mode) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_decode_and_partial_sequences_wait() {
        assert_eq!(parse_key(b"q"), (Some(Key::Quit), 1));
        assert_eq!(parse_key(b"\x03"), (Some(Key::Quit), 1));
        assert_eq!(parse_key(b"4"), (Some(Key::Layer(4)), 1));
        assert_eq!(parse_key(b"5"), (None, 1));
        assert_eq!(parse_key(b"l"), (Some(Key::Layers), 1));
        assert_eq!(parse_key(b"\t"), (Some(Key::Layers), 1));
        assert_eq!(parse_key(b"\x1b[C"), (Some(Key::NextLayer), 3));
        assert_eq!(parse_key(b"\x1b[D"), (Some(Key::PreviousLayer), 3));
        assert_eq!(parse_key(b"\x1b[5"), (None, 0));
        assert_eq!(parse_key(b"\x1b[5~"), (Some(Key::PageUp), 4));
        assert_eq!(parse_key(b"\x1b[6~"), (Some(Key::PageDown), 4));
        assert_eq!(parse_key(b"c"), (Some(Key::ToggleChart), 1));
        assert_eq!(parse_key(b"p"), (Some(Key::Pause), 1));
        assert_eq!(parse_key(b"t"), (Some(Key::Targets), 1));
        assert_eq!(parse_key(b"r"), (Some(Key::Redact), 1));
        assert_eq!(parse_key(b"v"), (Some(Key::Theme), 1));
        assert_eq!(parse_key(b"+"), (Some(Key::Faster), 1));
        assert_eq!(parse_key(b"_"), (Some(Key::Slower), 1));
        assert_eq!(parse_key(b"\x1b[A"), (Some(Key::ScrollUp), 3));
        assert_eq!(parse_key(b"\x1bOB"), (Some(Key::ScrollDown), 3));
        assert_eq!(parse_key(b"\x1b["), (None, 0));
        assert_eq!(parse_key(b"\x1b"), (None, 0));
        assert_eq!(parse_key(b"\x1bx"), (Some(Key::Back), 1));
        assert_eq!(parse_key(b"\x1b\x1b"), (Some(Key::Back), 1));
        assert_eq!(parse_key(b"\xe0"), (None, 1));
        assert_eq!(parse_key(b"z"), (None, 1));
        assert_eq!(parse_key(b""), (None, 0));
    }

    #[test]
    fn control_sequences_are_read_whole() {
        // Shift+Right and Ctrl+Up carry modifiers; none of their bytes is a key of its own.
        assert_eq!(parse_key(b"\x1b[1;2C"), (Some(Key::NextLayer), 6));
        assert_eq!(parse_key(b"\x1b[1;5A"), (Some(Key::ScrollUp), 6));
        assert_eq!(parse_key(b"\x1b[5;2~"), (Some(Key::PageUp), 6));
        assert_eq!(parse_key(b"\x1b[1;2"), (None, 0));
        // Keys without a binding: Home, End, F5, Delete.
        assert_eq!(parse_key(b"\x1b[H"), (None, 3));
        assert_eq!(parse_key(b"\x1bOF"), (None, 3));
        assert_eq!(parse_key(b"\x1b[15~"), (None, 5));
        assert_eq!(parse_key(b"\x1b[3~q"), (None, 4));
        // A byte that cannot be part of a sequence ends it.
        assert_eq!(parse_key(b"\x1b[1\x03"), (None, 3));
        let long = [b"\x1b[".as_slice(), &[b'1'; 40]].concat();
        assert_eq!(parse_key(&long).1, MAX_SEQUENCE);
    }
}
