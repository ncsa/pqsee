//! Zeek-style JSON log lines.
//!
//! Strings follow Zeek's `json_escape_utf8`: a string made only of printable
//! ASCII, `\b\f\n\r\t` and acceptable UTF-8 characters is written as is.
//! Otherwise every control byte and every byte at or above 0x80 becomes the
//! four characters `\xNN`. Times use rapidjson's double layout.

use std::fmt::Write as _;
use std::net::IpAddr;

use super::dtoa::write_f64;

/// Whether one UTF-8 character passes Zeek's `check_ok_utf8`.
fn acceptable(c: char) -> bool {
    let c = u32::from(c);
    !(c <= 0x1F || c == 0x7F || (0x80..=0x9F).contains(&c) || (0xE000..=0xF8FF).contains(&c) || (0xFFF0..=0xFFFF).contains(&c))
}

fn printable_control(b: u8) -> bool {
    matches!(b, 0x08 | 0x0C | b'\n' | b'\r' | b'\t')
}

/// True when Zeek would keep the string's bytes unescaped.
fn clean(value: &[u8]) -> bool {
    match std::str::from_utf8(value) {
        Ok(text) => text.chars().all(|c| (c as u32) < 0x80 && ((0x20..0x7F).contains(&(c as u32)) || printable_control(c as u8)) || (c as u32) >= 0x80 && acceptable(c)),
        Err(_) => false,
    }
}

fn push_json_char(out: &mut String, c: char) {
    match c {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{8}' => out.push_str("\\b"),
        '\u{c}' => out.push_str("\\f"),
        c => out.push(c),
    }
}

pub fn push_string(out: &mut String, value: &[u8]) {
    out.push('"');
    if clean(value) {
        for c in std::str::from_utf8(value).unwrap().chars() {
            push_json_char(out, c);
        }
    } else {
        for &b in value {
            if (0x20..0x7F).contains(&b) || printable_control(b) {
                push_json_char(out, char::from(b));
            } else {
                let _ = write!(out, "\\\\x{b:02x}");
            }
        }
    }
    out.push('"');
}

/// Zeek's text form of an address: IPv4-mapped IPv6 addresses print as IPv4.
pub fn addr_text(address: IpAddr) -> String {
    match address {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
        IpAddr::V4(v4) => v4.to_string(),
    }
}

/// An ordered JSON object written field by field.
#[derive(Clone, Default)]
pub struct JsonLine {
    body: String,
}

impl JsonLine {
    pub fn new() -> Self {
        JsonLine { body: String::with_capacity(512) }
    }

    fn key(&mut self, key: &str) {
        if !self.body.is_empty() {
            self.body.push(',');
        }
        self.body.push('"');
        self.body.push_str(key);
        self.body.push_str("\":");
    }

    pub fn str(&mut self, key: &str, value: &str) {
        self.bytes(key, value.as_bytes());
    }

    pub fn bytes(&mut self, key: &str, value: &[u8]) {
        self.key(key);
        push_string(&mut self.body, value);
    }

    pub fn int(&mut self, key: &str, value: i128) {
        self.key(key);
        let _ = write!(self.body, "{value}");
    }

    pub fn time(&mut self, key: &str, value: f64) {
        self.key(key);
        write_f64(value, &mut self.body);
    }

    pub fn bool(&mut self, key: &str, value: bool) {
        self.key(key);
        self.body.push_str(if value { "true" } else { "false" });
    }

    pub fn addr(&mut self, key: &str, value: IpAddr) {
        self.key(key);
        self.body.push('"');
        self.body.push_str(&addr_text(value));
        self.body.push('"');
    }

    pub fn list<T: AsRef<[u8]>>(&mut self, key: &str, items: &[T]) {
        self.key(key);
        self.body.push('[');
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.body.push(',');
            }
            push_string(&mut self.body, item.as_ref());
        }
        self.body.push(']');
    }

    /// A vector of count, as Zeek logs it.
    pub fn counts<T: Copy + Into<u64>>(&mut self, key: &str, items: &[T]) {
        self.key(key);
        self.body.push('[');
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.body.push(',');
            }
            let value: u64 = (*item).into();
            let _ = write!(self.body, "{value}");
        }
        self.body.push(']');
    }

    pub fn addr_list(&mut self, key: &str, items: &[IpAddr]) {
        self.key(key);
        self.body.push('[');
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.body.push(',');
            }
            self.body.push('"');
            self.body.push_str(&addr_text(*item));
            self.body.push('"');
        }
        self.body.push(']');
    }

    /// Appends the fields of another line.
    pub fn extend(&mut self, other: &JsonLine) {
        if other.body.is_empty() {
            return;
        }
        if !self.body.is_empty() {
            self.body.push(',');
        }
        self.body.push_str(&other.body);
    }

    pub fn finish(&self) -> String {
        format!("{{{}}}", self.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esc(value: &[u8]) -> String {
        let mut out = String::new();
        push_string(&mut out, value);
        out
    }

    #[test]
    fn matches_zeek_escaping() {
        assert_eq!(esc(b"quote\"back\\slash/"), r#""quote\"back\\slash/""#);
        assert_eq!(esc(b"ctl\x01\x1f\x7f"), r#""ctl\\x01\\x1f\\x7f""#);
        assert_eq!(esc(b"nl\n\r\t\x08\x0c"), r#""nl\n\r\t\b\f""#);
        assert_eq!(esc("café €".as_bytes()), "\"café €\"");
        assert_eq!(esc(b"p\xc3\xa9\xff\xc3\xa9"), r#""p\\xc3\\xa9\\xff\\xc3\\xa9""#);
        assert_eq!(esc(b"C\xc3\xa9\x01"), r#""C\\xc3\\xa9\\x01""#);
        assert_eq!(esc(b"H\x01\n"), r#""H\\x01\n""#);
        assert_eq!(esc(b"d\xef\xbf\xbf"), r#""d\\xef\\xbf\\xbf""#);
        assert_eq!(esc(b"f\xc2\x80"), r#""f\\xc2\\x80""#);
        assert_eq!(esc(b"x\xee\x80\x80"), r#""x\\xee\\x80\\x80""#);
        assert_eq!(esc("u\u{fdd0}".as_bytes()), "\"u\u{fdd0}\"");
        assert_eq!(esc("r\u{10ffff}".as_bytes()), "\"r\u{10ffff}\"");
    }

    #[test]
    fn mapped_addresses_print_as_ipv4() {
        assert_eq!(addr_text("::ffff:1.2.3.4".parse().unwrap()), "1.2.3.4");
        assert_eq!(addr_text("2001:db8::1".parse().unwrap()), "2001:db8::1");
    }
}
