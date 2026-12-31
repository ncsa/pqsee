//! Hourly gzip archives named the way Zeek's log rotation names them:
//! `YYYY-MM-DD/ssl.HH:00:00-HH:00:00.log.gz`, in UTC.
//!
//! A record goes into the hour in which Zeek would write it (for ssl.log,
//! when the handshake completes or the connection ends), not the hour of its
//! `ts`. A bounded set of files stays open; a file reopened later in the run
//! gets another gzip member, which `gzip -cd` and pqsee read as one stream.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use flate2::write::GzEncoder;
use flate2::Compression;

use super::Kind;

const MAX_OPEN: usize = 24;

type Encoder = GzEncoder<BufWriter<File>>;

pub(crate) struct HourlyWriter {
    root: PathBuf,
    open: HashMap<(Kind, i64), (Encoder, u64)>,
    created: HashSet<PathBuf>,
    clock: u64,
    /// Records without a date that a folder can have.
    undated: u64,
}

/// Whether a time in seconds since 1970 is in the years 1 to 9999.
pub(crate) fn has_date(time: f64) -> bool {
    (-62_135_596_800.0..253_402_300_800.0).contains(&time)
}

/// Days since 1970-01-01 to a proleptic Gregorian (year, month, day).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Zeek names an hourly file `ssl.10:00:00-11:00:00.log.gz`. Windows does not
/// allow a colon in a file name, so there the name has `_` in its place.
fn relative_path(kind: Kind, hour: i64) -> PathBuf {
    let (year, month, day) = civil(hour.div_euclid(24));
    let h = hour.rem_euclid(24);
    let s = if cfg!(windows) { '_' } else { ':' };
    PathBuf::from(format!("{year:04}-{month:02}-{day:02}"))
        .join(format!("{}.{h:02}{s}00{s}00-{:02}{s}00{s}00.log.gz", kind.name(), (h + 1) % 24))
}

impl HourlyWriter {
    pub fn new(root: &Path) -> Self {
        HourlyWriter { root: root.to_path_buf(), open: HashMap::new(), created: HashSet::new(), clock: 0, undated: 0 }
    }

    pub fn write(&mut self, kind: Kind, time: f64, line: &str) -> io::Result<()> {
        if !has_date(time) {
            self.undated += 1;
            return Ok(());
        }
        let hour = (time / 3600.0).floor() as i64;
        self.clock += 1;
        let clock = self.clock;
        if !self.open.contains_key(&(kind, hour)) {
            if self.open.len() >= MAX_OPEN {
                let oldest = *self.open.iter().min_by_key(|(_, (_, used))| *used).expect("open file").0;
                let (encoder, _) = self.open.remove(&oldest).expect("open file");
                encoder.finish()?.flush()?;
            }
            let path = self.root.join(relative_path(kind, hour));
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let fresh = self.created.insert(path.clone());
            let file = OpenOptions::new().create(true).write(true).append(!fresh).truncate(fresh).open(&path)?;
            let encoder = GzEncoder::new(BufWriter::with_capacity(1 << 16, file), Compression::default());
            self.open.insert((kind, hour), (encoder, clock));
        }
        let (encoder, used) = self.open.get_mut(&(kind, hour)).expect("open file");
        *used = clock;
        encoder.write_all(line.as_bytes())?;
        encoder.write_all(b"\n")
    }

    /// How many records had no date.
    pub fn undated(&self) -> u64 {
        self.undated
    }

    /// Closes every file; returns how many distinct files the run wrote.
    pub fn finish(mut self) -> io::Result<u64> {
        for (_, (encoder, _)) in self.open.drain() {
            encoder.finish()?.flush()?;
        }
        Ok(self.created.len() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_have_four_digit_years() {
        assert!(has_date(0.0) && has_date(253_402_300_799.9) && has_date(-62_135_596_800.0));
        assert!(!has_date(253_402_300_800.0) && !has_date(-62_135_596_801.0) && !has_date(f64::NAN));
        assert_eq!((civil(253_402_300_799 / 86400), civil(-62_135_596_800 / 86400)), ((9999, 12, 31), (1, 1, 1)));
        let dir = tempfile::tempdir().unwrap();
        let mut writer = HourlyWriter::new(dir.path());
        writer.write(Kind::Ssl, 9e18, "{}").unwrap();
        assert_eq!((writer.undated(), writer.finish().unwrap()), (1, 0));
    }

    #[test]
    fn names_follow_zeek_rotation() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(19_723), (2024, 1, 1));
        assert_eq!(civil(11_016), (2000, 2, 29));
        let hour = 1_700_000_000 / 3600;
        let day = PathBuf::from("2023-11-14");
        let ssl = if cfg!(windows) { "ssl.22_00_00-23_00_00.log.gz" } else { "ssl.22:00:00-23:00:00.log.gz" };
        let x509 = if cfg!(windows) { "x509.23_00_00-00_00_00.log.gz" } else { "x509.23:00:00-00:00:00.log.gz" };
        assert_eq!(relative_path(Kind::Ssl, hour), day.join(ssl));
        assert_eq!(relative_path(Kind::X509, hour + 1), day.join(x509));
    }
}
