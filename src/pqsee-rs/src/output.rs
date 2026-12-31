//! Printing for the program and its library: `println!` and its relatives, for the modules after this one.
//!
//! The macros of the standard library panic when nobody reads the output any more, as in
//! `pqsee analyze ... | head`. A capture or a report must not end half-way for that.

use std::fmt::Arguments;
use std::io::{ErrorKind, Write};

/// Writes to standard output. A reader that left is fine; a full disk is not.
pub fn out(text: Arguments, end: &str) {
    let mut to = std::io::stdout().lock();
    if let Err(error) = to.write_fmt(text).and_then(|()| to.write_all(end.as_bytes()))
        && error.kind() != ErrorKind::BrokenPipe
    {
        err(format_args!("Could not write the output: {error}"), "\n");
        std::process::exit(1);
    }
}

/// Writes to standard error, which has no other place for its own errors.
pub fn err(text: Arguments, end: &str) {
    let mut to = std::io::stderr().lock();
    let _ = to.write_fmt(text).and_then(|()| to.write_all(end.as_bytes()));
}

#[allow(unused_macros)]
macro_rules! print {
    ($($text:tt)*) => { $crate::output::out(format_args!($($text)*), "") };
}
#[allow(unused_macros)]
macro_rules! println {
    ($($text:tt)*) => { $crate::output::out(format_args!($($text)*), "\n") };
}
#[allow(unused_macros)]
macro_rules! eprint {
    ($($text:tt)*) => { $crate::output::err(format_args!($($text)*), "") };
}
#[allow(unused_macros)]
macro_rules! eprintln {
    () => { $crate::output::err(format_args!(""), "\n") };
    ($($text:tt)*) => { $crate::output::err(format_args!($($text)*), "\n") };
}
