#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
//! Times that have a date, and the count of the log records.
//!
//! From the crate root, run `verus --crate-type lib src/capture/dated.rs`
//! with Verus 0.2026.12.13.c2ee748 and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover:
//!
//! - a `DatedTime` is in the years 1 to 9999, and `hour` is the hour that
//!   it falls in;
//! - `Ledger::admit` adds one to the count of the record's kind and gives
//!   out one `Admitted`, or counts the record as undated and gives out none;
//! - after any sequence of records, each count is the number of `Admitted`
//!   of that kind, and the counts and the undated records add up to all.
//!
//! The writer, the live view and the table of certificates take only these
//! types, and nothing else can make them, so the compiler rules out a record
//! that is counted and not written, or shown and not counted. That the
//! writer saves what it takes, and the conversion from `f64`, are outside
//! the proofs.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// The start of the year 1, in microseconds since 1970.
#[cfg_attr(verus_keep_ghost, verus_verify)]
const FIRST: i64 = -62_135_596_800_000_000;
/// The end of the year 9999.
#[cfg_attr(verus_keep_ghost, verus_verify)]
const END: i64 = 253_402_300_800_000_000;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const HOUR: i64 = 3_600_000_000;
/// Hours from the start of the year 1 to 1970.
#[cfg_attr(verus_keep_ghost, verus_verify)]
const FIRST_HOURS: i64 = 17_259_888;

/// A time in the years 1 to 9999, in whole microseconds.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy)]
pub struct DatedTime {
    micros: i64,
}

/// The logs that PQSee writes.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Ssl,
    Ssh,
    X509,
    Dnssec,
    Ike,
    WireGuard,
}

/// A record that has been counted. The writer takes it by value, so it can be written once.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[must_use]
pub struct Admitted {
    kind: Kind,
    time: DatedTime,
}

/// How many records of each kind there are, and how many had no date.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    ssl: u64,
    ssh: u64,
    x509: u64,
    dnssec: u64,
    ike: u64,
    wireguard: u64,
    undated: u64,
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn has_date(micros: int) -> bool {
        -62_135_596_800_000_000 <= micros < 253_402_300_800_000_000
    }

    impl DatedTime {
        #[verifier::type_invariant]
        spec fn wf(self) -> bool { has_date(self.micros as int) }
        /// Microseconds since 1970.
        pub closed spec fn at(self) -> int { self.micros as int }
    }

    impl Admitted {
        pub closed spec fn of(self) -> (Kind, int) { (self.kind, self.time.at()) }
    }

    /// The records so far: the kind, and whether the record had a date.
    pub type History = Seq<(Kind, bool)>;

    pub open spec fn admitted(h: History, k: Kind) -> int
        decreases h.len(),
    {
        if h.len() == 0 { 0 } else { admitted(h.drop_last(), k) + if h.last() == (k, true) { 1int } else { 0 } }
    }

    pub open spec fn undated(h: History) -> int
        decreases h.len(),
    {
        if h.len() == 0 { 0 } else { undated(h.drop_last()) + if h.last().1 { 0int } else { 1 } }
    }

    impl Ledger {
        pub closed spec fn count(self, k: Kind) -> int {
            match k { Kind::Ssl => self.ssl as int, Kind::Ssh => self.ssh as int,
                Kind::X509 => self.x509 as int, Kind::Dnssec => self.dnssec as int, Kind::Ike => self.ike as int,
                Kind::WireGuard => self.wireguard as int }
        }
        pub closed spec fn left_out(self) -> int { self.undated as int }
        /// The counts are those of the history.
        pub open spec fn counts(self, h: History) -> bool {
            self.left_out() == undated(h) && forall|k: Kind| #[trigger] self.count(k) == admitted(h, k)
        }
    }

    /// No record is lost and none is counted twice.
    pub proof fn all_are_counted(h: History)
        ensures admitted(h, Kind::Ssl) + admitted(h, Kind::Ssh) + admitted(h, Kind::X509) + admitted(h, Kind::Dnssec)
            + admitted(h, Kind::Ike) + admitted(h, Kind::WireGuard) + undated(h) == h.len(),
            forall|k: Kind| 0 <= #[trigger] admitted(h, k) <= h.len(),
            0 <= undated(h) <= h.len(),
        decreases h.len(),
    {
        if h.len() > 0 {
            all_are_counted(h.drop_last());
            let (k, dated) = h.last();
            assert(h.last() == (k, dated));
            match k { Kind::Ssl => {}, Kind::Ssh => {}, Kind::X509 => {}, Kind::Dnssec => {}, Kind::Ike => {}, Kind::WireGuard => {} }
            assert(undated(h) == undated(h.drop_last()) + if dated { 0int } else { 1 });
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl DatedTime {
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures match r { Some(t) => has_date(micros as int) && t.at() == micros, None => !has_date(micros as int) },
    ))]
    pub fn new(micros: i64) -> Option<DatedTime> {
        if FIRST <= micros && micros < END { Some(DatedTime { micros }) } else { None }
    }

    /// From seconds since 1970.
    #[cfg_attr(verus_keep_ghost, verus_verify(external))]
    pub fn of(seconds: f64) -> Option<DatedTime> {
        // A cast makes 0 of NaN, and the nearest i64 of a number out of range.
        if seconds.is_nan() { None } else { DatedTime::new((seconds * 1e6).floor() as i64) }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.at(), has_date(r as int)))]
    pub fn micros(self) -> i64 {
        #[cfg(verus_keep_ghost)]
        proof! { use_type_invariant(self); }
        self.micros
    }

    /// Whole hours since 1970, rounded down.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r * 3_600_000_000 <= self.at() < (r + 1) * 3_600_000_000,
            -17_259_888 <= r < 70_389_528,
    ))]
    pub fn hour(self) -> i64 {
        #[cfg(verus_keep_ghost)]
        proof! { use_type_invariant(self); }
        (self.micros - FIRST) / HOUR - FIRST_HOURS
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Admitted {
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.of().0))]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.at() == self.of().1))]
    pub fn time(&self) -> DatedTime {
        self.time
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Ledger {
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.counts(Seq::empty())))]
    pub fn new() -> Ledger {
        Ledger { ssl: 0, ssh: 0, x509: 0, dnssec: 0, ike: 0, wireguard: 0, undated: 0 }
    }

    /// Counts a record. Only one with a date is to be shown and written.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        with Ghost(h): Ghost<History>
        requires old(self).counts(h), h.len() < u64::MAX,
        ensures
            final(self).counts(h.push((kind, time is Some))),
            match (r, time) { (Some(a), Some(t)) => a.of() == (kind, t.at()), (None, None) => true, _ => false },
    ))]
    pub fn admit(&mut self, kind: Kind, time: Option<DatedTime>) -> Option<Admitted> {
        #[cfg(verus_keep_ghost)]
        proof! {
            all_are_counted(h);
            assert(self.count(kind) == admitted(h, kind) && admitted(h, kind) <= h.len());
            let after = h.push((kind, time is Some));
            assert(after.drop_last() =~= h && after.last() == (kind, time is Some));
            assert(undated(after) == undated(h) + if time is Some { 0int } else { 1 });
            assert forall|k: Kind| #[trigger] admitted(after, k)
                == self.count(k) + if k == kind && time is Some { 1int } else { 0 } by {
                assert(self.count(k) == admitted(h, k));
            }
        }
        let Some(time) = time else {
            self.undated += 1;
            return None;
        };
        match kind {
            Kind::Ssl => self.ssl += 1,
            Kind::Ssh => self.ssh += 1,
            Kind::X509 => self.x509 += 1,
            Kind::Dnssec => self.dnssec += 1,
            Kind::Ike => self.ike += 1,
            Kind::WireGuard => self.wireguard += 1,
        }
        Some(Admitted { kind, time })
    }

    /// The records of one kind.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.count(kind)))]
    pub fn of(&self, kind: Kind) -> u64 {
        match kind {
            Kind::Ssl => self.ssl,
            Kind::Ssh => self.ssh,
            Kind::X509 => self.x509,
            Kind::Dnssec => self.dnssec,
            Kind::Ike => self.ike,
            Kind::WireGuard => self.wireguard,
        }
    }

    /// The records left out because they had no date.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.left_out()))]
    pub fn undated(&self) -> u64 {
        self.undated
    }

    /// The records of all kinds.
    #[cfg_attr(verus_keep_ghost, verus_verify(external))]
    pub fn total(&self) -> u64 {
        [Kind::Ssl, Kind::Ssh, Kind::X509, Kind::Dnssec, Kind::Ike, Kind::WireGuard].map(|kind| self.of(kind)).iter().sum()
    }
}
