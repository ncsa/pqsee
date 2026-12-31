//! Streaming reads of gzip-compressed, newline-delimited logs.

use std::collections::HashMap;
use std::fs::File;
use std::hash::Hash;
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

/// A file's bytes, decompressed if they are gzip, whatever the file's name.
fn open(path: &Path) -> io::Result<Box<dyn BufRead>> {
    let mut file = BufReader::with_capacity(1 << 18, File::open(path)?);
    let gzip = file.fill_buf()?.starts_with(&[0x1f, 0x8b]);
    Ok(if gzip { Box::new(BufReader::with_capacity(1 << 18, MultiGzDecoder::new(file))) } else { Box::new(file) })
}

pub(crate) fn same_content(a: &Path, b: &Path) -> io::Result<bool> {
    let (mut a, mut b) = (open(a)?, open(b)?);
    loop {
        let (left, right) = (a.fill_buf()?, b.fill_buf()?);
        let n = left.len().min(right.len());
        if n == 0 {
            return Ok(left.len() == right.len());
        }
        if left[..n] != right[..n] {
            return Ok(false);
        }
        a.consume(n);
        b.consume(n);
    }
}

/// Leaves out each file with the content of an earlier one that has the same `key`, and says so.
/// Files with different content can hold the records of two sensors, so they stay.
pub fn without_copies<T, K: Eq + Hash>(files: Vec<T>, path: impl Fn(&T) -> &Path, key: impl Fn(&T) -> K) -> Vec<T> {
    let mut kept: Vec<T> = Vec::with_capacity(files.len());
    let mut by_key: HashMap<K, Vec<usize>> = HashMap::new();
    for file in files {
        let others = by_key.entry(key(&file)).or_default();
        // A file that cannot be read stays: reading it gives the error.
        let copied = others.iter().map(|&i| path(&kept[i])).find(|other| same_content(other, path(&file)).unwrap_or(false));
        if let Some(original) = copied {
            eprintln!("Warning: {} has the same content as {}, so only the latter is read.", path(&file).display(), original.display());
            continue;
        }
        others.push(kept.len());
        kept.push(file);
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_copy_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &[u8]| {
            let path = dir.path().join(name);
            let mut file = File::create(&path).unwrap();
            if name.ends_with(".gz") {
                let mut gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
                io::Write::write_all(&mut gz, text).unwrap();
                gz.finish().unwrap();
            } else {
                io::Write::write_all(&mut file, text).unwrap();
            }
            path
        };
        let long = vec![7; 600_000];
        let files = vec![write("a", &long), write("a.gz", &long), write("b", b"x"), write("b.gz", b"xy"), write("c", &long)];
        let expected = [&files[0], &files[2], &files[3], &files[4]].map(Clone::clone);
        assert_eq!(without_copies(files, |p| p, |p| p.with_extension("")), expected);
        // An unreadable file is not a copy.
        let missing = vec![dir.path().join("d"), dir.path().join("d")];
        assert_eq!(without_copies(missing, |p| p, |_| 0).len(), 2);
    }
}
