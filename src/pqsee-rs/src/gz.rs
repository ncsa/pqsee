//! Streaming reads of gzip-compressed, newline-delimited logs.

use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use flate2::bufread::MultiGzDecoder;

/// Calls `visit` with each line of a gzip file, without the trailing `\n`.
/// A final line without a newline is still visited. Concatenated gzip members
/// are read in sequence, as `gzip -cd` does.
pub fn for_each_line<E>(path: &Path, mut visit: impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E>
where
    E: From<io::Error>,
{
    let file = File::open(path)?;
    let decoder = MultiGzDecoder::new(BufReader::with_capacity(1 << 18, file));
    let mut reader = BufReader::with_capacity(1 << 20, decoder);
    let mut line = Vec::with_capacity(4096);
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        visit(&line)?;
    }
}
