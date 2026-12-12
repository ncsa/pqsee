//! Formatting and string rules that keep output byte-identical to the Python tools.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

/// One CSV cell. Python's csv module renders ints with `str` and floats with `repr`.
#[derive(Clone, Debug)]
pub enum Cell {
    Str(String),
    Int(i128),
    Float(f64),
}

impl From<&str> for Cell {
    fn from(value: &str) -> Self {
        Cell::Str(value.to_string())
    }
}
impl From<String> for Cell {
    fn from(value: String) -> Self {
        Cell::Str(value)
    }
}
impl From<u64> for Cell {
    fn from(value: u64) -> Self {
        Cell::Int(value.into())
    }
}
impl From<i64> for Cell {
    fn from(value: i64) -> Self {
        Cell::Int(value.into())
    }
}
impl From<usize> for Cell {
    fn from(value: usize) -> Self {
        Cell::Int(value as i128)
    }
}
impl From<f64> for Cell {
    fn from(value: f64) -> Self {
        Cell::Float(value)
    }
}

/// Builds a row of cells from heterogeneous values.
#[macro_export]
macro_rules! row {
    ($($value:expr_2021),* $(,)?) => { vec![$($crate::pyfmt::Cell::from($value)),*] };
}

impl Cell {
    fn render(&self) -> String {
        match self {
            Cell::Str(text) => text.clone(),
            Cell::Int(n) => n.to_string(),
            Cell::Float(x) => py_float_repr(*x),
        }
    }
}

/// Writes rows the way `csv.writer` does with the default dialect:
/// CRLF line endings and minimal quoting.
pub fn write_table(path: &Path, header: &[&str], rows: impl IntoIterator<Item = Vec<Cell>>) -> io::Result<()> {
    let mut out = BufWriter::new(File::create(path)?);
    let header: Vec<Cell> = header.iter().map(|h| Cell::from(*h)).collect();
    write_row(&mut out, &header)?;
    for row in rows {
        write_row(&mut out, &row)?;
    }
    out.flush()
}

fn write_row(out: &mut impl Write, row: &[Cell]) -> io::Result<()> {
    for (i, cell) in row.iter().enumerate() {
        if i > 0 {
            out.write_all(b",")?;
        }
        let text = cell.render();
        if text.contains([',', '"', '\r', '\n']) || (text.is_empty() && row.len() == 1) {
            out.write_all(b"\"")?;
            out.write_all(text.replace('"', "\"\"").as_bytes())?;
            out.write_all(b"\"")?;
        } else {
            out.write_all(text.as_bytes())?;
        }
    }
    out.write_all(b"\r\n")
}

/// Python `repr(float)`: shortest round-trip digits, `.0` on integral values,
/// and exponent notation outside 1e-4 <= |x| < 1e16.
pub fn py_float_repr(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf".into() } else { "-inf".into() };
    }
    let magnitude = x.abs();
    if x != 0.0 && !(1e-4..1e16).contains(&magnitude) {
        let text = format!("{x:e}");
        let (mantissa, exponent) = text.split_once('e').expect("exponent form");
        let exponent: i32 = exponent.parse().expect("integer exponent");
        let sign = if exponent < 0 { '-' } else { '+' };
        return format!("{mantissa}e{sign}{:02}", exponent.abs());
    }
    let text = format!("{x}");
    if text.contains('.') {
        text
    } else {
        text + ".0"
    }
}

/// Python `round(x, digits)` for floats: correctly rounded, ties to even on the
/// exact binary value. Rust's fixed-precision formatting rounds the same way.
pub fn py_round(x: f64, digits: usize) -> f64 {
    if !x.is_finite() {
        return x;
    }
    format!("{x:.digits$}").parse().expect("formatted float parses")
}

/// Python `str.isspace` for one character.
pub fn py_isspace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\x0b'
            | '\x0c'
            | '\r'
            | '\x1c'..='\x1f'
            | ' '
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

/// Python `str.strip()` with no arguments.
pub fn py_strip(text: &str) -> &str {
    text.trim_matches(py_isspace)
}

/// C `isspace` in the C locale.
pub fn c_isspace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// Decodes UTF-8 the way Python's `errors="ignore"` does: invalid bytes are dropped.
pub fn decode_ignore(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => std::borrow::Cow::Borrowed(text),
        Err(_) => {
            let mut text = String::with_capacity(bytes.len());
            for chunk in bytes.utf8_chunks() {
                text.push_str(chunk.valid());
            }
            std::borrow::Cow::Owned(text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float_repr_matches_python() {
        assert_eq!(py_float_repr(0.0), "0.0");
        assert_eq!(py_float_repr(100.0), "100.0");
        assert_eq!(py_float_repr(12.5), "12.5");
        assert_eq!(py_float_repr(33.3333), "33.3333");
        assert_eq!(py_float_repr(0.0001), "0.0001");
        assert_eq!(py_float_repr(0.00001), "1e-05");
        assert_eq!(py_float_repr(1e16), "1e+16");
        assert_eq!(py_float_repr(1.5e300), "1.5e+300");
    }

    #[test]
    fn round_ties_to_even_on_exact_value() {
        assert_eq!(py_round(2.675, 2), 2.67);
        assert_eq!(py_round(0.125, 2), 0.12);
        assert_eq!(py_round(100.0 / 3.0, 4), 33.3333);
    }

    #[test]
    fn csv_quoting_matches_python() {
        let mut out = Vec::new();
        write_row(&mut out, &row!["a,b", "q\"x", " lead", "t\tab", "cr\rx", "", 1u64, 0.0, "nl\nx"]).unwrap();
        write_row(&mut out, &row![""]).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\"a,b\",\"q\"\"x\", lead,t\tab,\"cr\rx\",,1,0.0,\"nl\nx\"\r\n\"\"\r\n"
        );
    }

    #[test]
    fn strip_and_decode() {
        assert_eq!(py_strip("\u{a0} {\"a\":1}\x1c\r"), "{\"a\":1}");
        assert_eq!(decode_ignore(b"a\xffb\xc3\xa9"), "abé");
    }
}
