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
pub fn for_each_line<E>(path: &Path, visit: impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E>
where
    E: From<io::Error>,
{
    let file = File::open(path)?;
    let decoder = MultiGzDecoder::new(BufReader::with_capacity(1 << 18, file));
    lines(BufReader::with_capacity(1 << 20, decoder), visit)
}

/// As [`for_each_line`], also of a file that is not compressed. Its bytes decide, not its
/// name; an empty `.gz` file is still damaged.
pub fn for_each_plain_line<E>(path: &Path, visit: impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E>
where
    E: From<io::Error>,
{
    if is_named(path) && path.metadata()?.len() == 0 {
        return for_each_line(path, visit);
    }
    lines(open(path)?, visit)
}

fn lines<E: From<io::Error>>(mut reader: impl BufRead, mut visit: impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> {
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

/// Whether the name of a file ends in `.gz`, in small or large letters.
pub(crate) fn is_named(path: &Path) -> bool {
    path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("gz"))
}

/// A file's bytes, decompressed if they are gzip, whatever the file's name.
fn open(path: &Path) -> io::Result<Box<dyn BufRead>> {
    let mut file = BufReader::with_capacity(1 << 18, File::open(path)?);
    let gzip = file.fill_buf()?.starts_with(&[0x1f, 0x8b]);
    Ok(if gzip { Box::new(BufReader::with_capacity(1 << 18, MultiGzDecoder::new(file))) } else { Box::new(file) })
}

fn same_content(a: &Path, b: &Path) -> io::Result<bool> {
    if a.canonicalize()? == b.canonicalize()? {
        return Ok(true);
    }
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

/// Leaves out a file with the content of an earlier one that has the same key, with a warning. Files with
/// different content can hold the records of two sensors, so they stay, as do equal ones with different
/// keys. `key` is `None` for what is no file.
pub fn without_copies<T, K: Eq + Hash>(files: Vec<T>, path: impl Fn(&T) -> &Path, key: impl Fn(&T) -> Option<K>) -> Vec<T> {
    let mut kept: Vec<T> = Vec::with_capacity(files.len());
    let mut by_key: HashMap<K, Vec<usize>> = HashMap::new();
    for file in files {
        if let Some(key) = key(&file) {
            let alike = by_key.entry(key).or_default();
            // A file that cannot be read stays: reading it gives the error.
            if let Some(&original) = alike.iter().find(|&&i| same_content(path(&kept[i]), path(&file)).unwrap_or(false)) {
                eprintln!("Warning: {} has the same content as {}, so only the latter is read.", path(&file).display(), path(&kept[original]).display());
                continue;
            }
            alike.push(kept.len());
        }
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
        assert_eq!(without_copies(files, |p| p, |p| Some(p.with_extension(""))), expected);
        // An unreadable file is not a copy.
        let missing = vec![dir.path().join("d"), dir.path().join("d")];
        assert_eq!(without_copies(missing, |p| p, |_| Some(0)).len(), 2);
    }

    #[test]
    fn the_bytes_tell_whether_a_log_is_compressed() {
        let dir = tempfile::tempdir().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        io::Write::write_all(&mut gz, b"1\n2").unwrap();
        let count = |name: &str, bytes: &[u8]| {
            let path = dir.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            let mut lines = Vec::new();
            for_each_plain_line(&path, |line| {
                lines.push(line.to_vec());
                Ok::<(), io::Error>(())
            })
            .map(|()| lines.concat())
        };
        let compressed = gz.finish().unwrap();
        for (name, bytes) in [("ssl.log", &b"1\n2\n"[..]), ("ssl.log", &compressed), ("ssl.log.gz", &compressed), ("ssl.log.gz", b"1\n2")] {
            assert_eq!(count(name, bytes).unwrap(), b"12", "{name}");
        }
        assert_eq!(count("ssl.log", b"").unwrap(), b"");
        assert!(count("ssl.log.gz", b"").is_err());
        assert!(count("ssl.log", &compressed[..compressed.len() - 9]).is_err());
    }
}
