#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
//! A table with a deadline and a byte count for each entry, and a limit on
//! both the entries and the bytes. It holds the TCP and QUIC connections and
//! the IP datagrams that wait for fragments.
//!
//! From the crate root, run `verus --crate-type lib src/capture/bounded.rs`
//! with Verus 0.2026.12.13.c2ee748 and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover, after every call:
//!
//! - at most `max_entries` entries, and at most `max_held` bytes;
//! - the byte total is the sum over the entries, so nothing leaks;
//! - every entry has exactly one place in the queue and the queue has no
//!   other places, so a full table always finds an entry to end;
//! - `evict` ends an entry with the earliest deadline, and `expire` ends
//!   entries until none is due.
//!
//! The proofs trust the one-line wrappers of `HashMap` and `BTreeSet` below,
//! which assume keys with lawful `Eq`, `Hash` and `Ord`. Callers report the
//! bytes and the deadline of an entry with `settle`; that they report what
//! the entry really holds is outside the proofs.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;

/// One value with its accounts.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Entry<V> {
    pub value: V,
    pub held: usize,
    pub due: i64,
    /// The entry's place in the queue: no later than `due`. A deadline that
    /// moves away leaves the place alone, which spares a busy connection a
    /// queue update for each packet.
    pub at: i64,
}

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verifier::reject_recursive_types(K))]
#[cfg_attr(verus_keep_ghost, verifier::reject_recursive_types(V))]
struct Entries<K, V>(HashMap<K, Entry<V>>);

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verifier::reject_recursive_types(K))]
struct Queue<K>(BTreeSet<(i64, K)>);

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verifier::reject_recursive_types(K))]
#[cfg_attr(verus_keep_ghost, verifier::reject_recursive_types(V))]
pub struct Bounded<K, V> {
    entries: Entries<K, V>,
    queue: Queue<K>,
    /// The sum of `Entry::held`.
    total: usize,
    max_entries: usize,
    max_held: usize,
}

#[cfg(verus_keep_ghost)]
verus! {
    impl<K, V> View for Entries<K, V> {
        type V = Map<K, Entry<V>>;
        uninterp spec fn view(&self) -> Map<K, Entry<V>>;
    }

    impl<K> View for Queue<K> {
        type V = Set<(i64, K)>;
        uninterp spec fn view(&self) -> Set<(i64, K)>;
    }

    pub open spec fn sum<K, V>(m: Map<K, Entry<V>>) -> int
        decreases m.dom().len(),
    {
        if m.dom().len() > 0 {
            let k = m.dom().choose();
            m[k].held + sum(m.remove(k))
        } else {
            0
        }
    }

    /// Any entry can be the one that the sum takes out first.
    proof fn sum_remove<K, V>(m: Map<K, Entry<V>>, k: K)
        requires m.contains_key(k),
        ensures sum(m) == m[k].held + sum(m.remove(k)),
        decreases m.dom().len(),
    {
        let j = m.dom().choose();
        assert(m.dom().contains(k));
        assert(m.dom().len() > 0) by {
            if m.dom().len() == 0 { assert(m.dom() =~= Set::empty()); }
        }
        assert(m.contains_key(j));
        if j != k {
            assert(m.remove(j).dom().len() < m.dom().len());
            sum_remove(m.remove(j), k);
            assert(m.remove(k).dom().len() < m.dom().len());
            sum_remove(m.remove(k), j);
            assert(m.remove(j).remove(k) =~= m.remove(k).remove(j));
        }
    }

    proof fn sum_insert<K, V>(m: Map<K, Entry<V>>, k: K, e: Entry<V>)
        requires !m.contains_key(k),
        ensures sum(m.insert(k, e)) == sum(m) + e.held,
    {
        sum_remove(m.insert(k, e), k);
        assert(m.insert(k, e).remove(k) =~= m);
    }

    proof fn sum_nonnegative<K, V>(m: Map<K, Entry<V>>)
        ensures sum(m) >= 0,
        decreases m.dom().len(),
    {
        if m.dom().len() > 0 {
            sum_nonnegative(m.remove(m.dom().choose()));
        }
    }

    /// The same entries, whatever their places in the queue.
    pub open spec fn same<K, V>(a: Map<K, Entry<V>>, b: Map<K, Entry<V>>) -> bool {
        &&& a.dom() =~= b.dom()
        &&& forall|k: K| #[trigger] a.contains_key(k) ==>
            a[k].value == b[k].value && a[k].held == b[k].held && a[k].due == b[k].due
    }

    /// The entries whose place in the queue is out of date.
    spec fn behind<K, V>(m: Map<K, Entry<V>>) -> Set<K> {
        m.dom().filter(|k: K| m[k].at < m[k].due)
    }

    impl<K, V> Bounded<K, V> {
        /// The entries with their accounts.
        pub closed spec fn all(&self) -> Map<K, Entry<V>> {
            self.entries@
        }
        pub closed spec fn wf(&self) -> bool {
            &&& self.total == sum(self.entries@)
            &&& self.total <= self.max_held
            &&& 1 <= self.max_entries
            &&& self.entries@.dom().len() <= self.max_entries
            &&& forall|k: K| #[trigger] self.entries@.contains_key(k) ==>
                self.queue@.contains((self.entries@[k].at, k)) && self.entries@[k].at <= self.entries@[k].due
            &&& forall|p: (i64, K)| #[trigger] self.queue@.contains(p) ==>
                self.entries@.contains_key(p.1) && self.entries@[p.1].at == p.0
        }
        /// The most entries and the most bytes.
        pub closed spec fn limits(&self) -> (usize, usize) {
            (self.max_entries, self.max_held)
        }
    }
}

// The trusted wrappers: each is one call of the standard library.
#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<K: Eq + Hash + Copy, V> Entries<K, V> {
    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r@ == Map::<K, Entry<V>>::empty()))]
    fn new() -> Self {
        Entries(HashMap::new())
    }

    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self@.dom().len()))]
    fn len(&self) -> usize {
        self.0.len()
    }

    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures match r { Some(e) => self@.contains_key(*k) && *e == self@[*k], None => !self@.contains_key(*k) },
    ))]
    fn get(&self, k: &K) -> Option<&Entry<V>> {
        self.0.get(k)
    }

    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures final(self)@ == old(self)@.insert(k, e)))]
    fn insert(&mut self, k: K, e: Entry<V>) {
        self.0.insert(k, e);
    }

    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            final(self)@ == old(self)@.remove(*k),
            match r { Some(e) => old(self)@.contains_key(*k) && e == old(self)@[*k], None => !old(self)@.contains_key(*k) },
    ))]
    fn remove(&mut self, k: &K) -> Option<Entry<V>> {
        self.0.remove(k)
    }

    /// Changes the accounts of an entry in place.
    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self)@.contains_key(*k),
        ensures final(self)@ == old(self)@.insert(*k, Entry { value: old(self)@[*k].value, held, due, at }),
    ))]
    fn account(&mut self, k: &K, held: usize, due: i64, at: i64) {
        if let Some(e) = self.0.get_mut(k) {
            (e.held, e.due, e.at) = (held, due, at);
        }
    }

    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures final(self)@ == Map::<K, Entry<V>>::empty()))]
    fn drain(&mut self) -> Vec<V> {
        self.0.drain().map(|(_, e)| e.value).collect()
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<K: Ord + Copy> Queue<K> {
    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r@ == Set::<(i64, K)>::empty()))]
    fn new() -> Self {
        Queue(BTreeSet::new())
    }

    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures final(self)@ == old(self)@.insert((at, k))))]
    fn insert(&mut self, at: i64, k: K) {
        self.0.insert((at, k));
    }

    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures final(self)@ == old(self)@.remove((at, k))))]
    fn remove(&mut self, at: i64, k: K) {
        self.0.remove(&(at, k));
    }

    /// An earliest place.
    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures match r {
            Some(p) => self@.contains(p) && forall|q: (i64, K)| #[trigger] self@.contains(q) ==> p.0 <= q.0,
            None => forall|q: (i64, K)| !#[trigger] self@.contains(q),
        },
    ))]
    fn first(&self) -> Option<(i64, K)> {
        self.0.first().copied()
    }
}

impl<K: Eq + Hash + Ord + Copy, V> Bounded<K, V> {
    pub fn contains(&self, k: &K) -> bool {
        self.get(k).is_some()
    }

    /// The value alone: its accounts change through `settle` only. Outside
    /// the proofs, because it hands out a mutable reference.
    pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        self.entries.0.get_mut(k).map(|e| &mut e.value)
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<K: Eq + Hash + Ord + Copy, V> Bounded<K, V> {
    /// An empty table for at least one entry.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            r.wf(), r.all() == Map::<K, Entry<V>>::empty(), r.limits().1 == max_held,
            r.limits().0 == if max_entries == 0 { 1 } else { max_entries },
    ))]
    pub fn new(max_entries: usize, max_held: usize) -> Self {
        let max_entries = if max_entries == 0 { 1 } else { max_entries };
        Bounded { entries: Entries::new(), queue: Queue::new(), total: 0, max_entries, max_held }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.all().dom().len()))]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// The bytes that all entries hold.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => requires self.wf(), ensures r == sum(self.all()), r <= self.limits().1))]
    pub fn held(&self) -> usize {
        self.total
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures match r {
            Some(v) => self.all().contains_key(*k) && *v == self.all()[*k].value,
            None => !self.all().contains_key(*k),
        },
    ))]
    pub fn get(&self, k: &K) -> Option<&V> {
        match self.entries.get(k) {
            Some(e) => Some(&e.value),
            None => None,
        }
    }

    /// Takes an entry out, with the bytes it holds.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(), final(self).limits() == old(self).limits(),
            final(self).all() == old(self).all().remove(*k),
            match r {
                Some(v) => old(self).all().contains_key(*k) && v == old(self).all()[*k].value,
                None => !old(self).all().contains_key(*k),
            },
    ))]
    pub fn remove(&mut self, k: &K) -> Option<V> {
        #[cfg(verus_keep_ghost)]
        proof! {
            if self.entries@.contains_key(*k) {
                sum_remove(self.entries@, *k);
                sum_nonnegative(self.entries@.remove(*k));
            } else {
                assert(self.entries@.remove(*k) =~= self.entries@);
            }
        }
        match self.entries.remove(k) {
            Some(e) => {
                self.queue.remove(e.at, *k);
                self.total -= e.held;
                Some(e.value)
            }
            None => None,
        }
    }

    /// The entry with the earliest deadline, if that is `now` or before.
    /// Brings places in the queue up to date on the way.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(), final(self).limits() == old(self).limits(),
            same(old(self).all(), final(self).all()),
            match r {
                Some(k) => {
                    &&& final(self).all().contains_key(k) && final(self).all()[k].due <= now
                    &&& forall|j: K| #[trigger] final(self).all().contains_key(j) ==>
                        final(self).all()[k].due <= final(self).all()[j].due
                },
                None => forall|j: K| #[trigger] final(self).all().contains_key(j) ==> final(self).all()[j].due > now,
            },
    ))]
    fn earliest(&mut self, now: i64) -> Option<K> {
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.wf(), self.limits() == old(self).limits(),
                same(old(self).all(), self.all()),
            decreases behind(self.all()).len(),
        ))]
        loop {
            let (at, k) = match self.queue.first() {
                Some(first) => first,
                None => return None,
            };
            if at > now {
                return None;
            }
            #[cfg(verus_keep_ghost)]
            proof! { assert(self.all().contains_key(k)); }
            let (held, due) = match self.entries.get(&k) {
                Some(e) => (e.held, e.due),
                None => return None,
            };
            if due <= at {
                return Some(k);
            }
            #[cfg(verus_keep_ghost)]
            proof! {
                let was = self.all();
                let e = Entry { value: was[k].value, held, due, at: due };
                let is = was.insert(k, e);
                sum_remove(was, k);
                sum_remove(is, k);
                assert(is.remove(k) =~= was.remove(k));
                assert(is.dom() =~= was.dom());
                assert(behind(is) =~= behind(was).remove(k));
                assert(behind(was).contains(k));
            }
            self.queue.remove(at, k);
            self.queue.insert(due, k);
            self.entries.account(&k, held, due, due);
        }
    }

    /// Ends the entry with the earliest deadline.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(), final(self).limits() == old(self).limits(),
            match r {
                Some(v) => exists|k: K| {
                    &&& #[trigger] old(self).all().contains_key(k) && v == old(self).all()[k].value
                    &&& same(old(self).all().remove(k), final(self).all())
                    &&& forall|j: K| #[trigger] old(self).all().contains_key(j) ==>
                        old(self).all()[k].due <= old(self).all()[j].due
                },
                None => old(self).all().dom().len() == 0 && final(self).all().dom().len() == 0,
            },
    ))]
    pub fn evict(&mut self) -> Option<V> {
        match self.earliest(i64::MAX) {
            Some(k) => {
                let ended = self.remove(&k);
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(old(self).entries@.contains_key(k));
                    assert(same(old(self).entries@.remove(k), self.entries@));
                }
                ended
            }
            None => {
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert forall|j: K| !self.entries@.dom().contains(j) by {
                        if self.entries@.contains_key(j) { assert(self.entries@[j].due > i64::MAX); }
                    }
                    assert(self.entries@.dom() =~= Set::empty());
                }
                None
            }
        }
    }

    /// Ends one entry whose deadline is `now` or before, the earliest first;
    /// `None` once no entry is due.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(), final(self).limits() == old(self).limits(),
            match r {
                Some(v) => exists|k: K| {
                    &&& #[trigger] old(self).all().contains_key(k) && v == old(self).all()[k].value
                    &&& old(self).all()[k].due <= now
                    &&& same(old(self).all().remove(k), final(self).all())
                    &&& forall|j: K| #[trigger] old(self).all().contains_key(j) ==>
                        old(self).all()[k].due <= old(self).all()[j].due
                },
                None => same(old(self).all(), final(self).all())
                    && forall|j: K| #[trigger] final(self).all().contains_key(j) ==> final(self).all()[j].due > now,
            },
    ))]
    pub fn expire(&mut self, now: i64) -> Option<V> {
        match self.earliest(now) {
            Some(k) => {
                let ended = self.remove(&k);
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(old(self).entries@.contains_key(k));
                    assert(same(old(self).entries@.remove(k), self.entries@));
                }
                ended
            }
            None => None,
        }
    }

    /// Adds an entry that holds nothing yet, in place of one with the same
    /// key. In a full table, ends the entry with the earliest deadline and
    /// returns it.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(), final(self).limits() == old(self).limits(),
            final(self).all().contains_key(k),
            final(self).all()[k].value == value, final(self).all()[k].held == 0, final(self).all()[k].due == due,
            r is None ==> same(old(self).all().remove(k), final(self).all().remove(k)),
            r is Some ==> old(self).all().dom().len() == old(self).limits().0,
    ))]
    pub fn insert(&mut self, k: K, value: V, due: i64) -> Option<V> {
        self.remove(&k);
        let ended = if self.entries.len() >= self.max_entries { self.evict() } else { None };
        #[cfg(verus_keep_ghost)]
        proof! {
            sum_insert(self.entries@, k, Entry { value, held: 0, due, at: due });
        }
        self.queue.insert(due, k);
        self.entries.insert(k, Entry { value, held: 0, due, at: due });
        ended
    }

    /// Records the bytes that an entry holds now and its deadline. True if
    /// they do not fit the budget: then the entry counts as holding nothing,
    /// and the caller must make it so.
    #[cfg_attr(verus_keep_ghost, verus_spec(over =>
        requires old(self).wf(),
        ensures
            final(self).wf(), final(self).limits() == old(self).limits(),
            !old(self).all().contains_key(*k) ==> !over && final(self).all() == old(self).all(),
            old(self).all().contains_key(*k) ==> {
                let e = final(self).all()[*k];
                &&& final(self).all().contains_key(*k)
                &&& e.value == old(self).all()[*k].value && e.due == due
                &&& e.held == if over { 0 } else { held }
                &&& over == (sum(old(self).all()) - old(self).all()[*k].held + held > old(self).limits().1)
                &&& final(self).all().remove(*k) =~= old(self).all().remove(*k)
            },
    ))]
    pub fn settle(&mut self, k: &K, held: usize, due: i64) -> bool {
        let (before, place) = match self.entries.get(k) {
            Some(e) => (e.held, e.at),
            None => return false,
        };
        #[cfg(verus_keep_ghost)]
        proof! {
            sum_remove(self.entries@, *k);
            sum_nonnegative(self.entries@.remove(*k));
        }
        let others = self.total - before;
        let over = held > self.max_held - others;
        let held = if over { 0 } else { held };
        let at = if due < place { due } else { place };
        #[cfg(verus_keep_ghost)]
        proof! {
            let was = self.entries@;
            let is = was.insert(*k, Entry { value: was[*k].value, held, due, at });
            sum_remove(is, *k);
            assert(is.remove(*k) =~= was.remove(*k));
            assert(is.dom() =~= was.dom());
        }
        if at < place {
            self.queue.remove(place, *k);
            self.queue.insert(at, *k);
        }
        self.entries.account(k, held, due, at);
        self.total = others + held;
        over
    }

    /// `settle` with the deadline that the entry has.
    #[cfg_attr(verus_keep_ghost, verus_spec(over =>
        requires old(self).wf(),
        ensures
            final(self).wf(), final(self).limits() == old(self).limits(),
            !old(self).all().contains_key(*k) ==> !over && final(self).all() == old(self).all(),
            old(self).all().contains_key(*k) ==> {
                let (e, was) = (final(self).all()[*k], old(self).all()[*k]);
                &&& final(self).all().contains_key(*k)
                &&& e.value == was.value && e.due == was.due && e.held == if over { 0 } else { held }
                &&& over == (sum(old(self).all()) - was.held + held > old(self).limits().1)
                &&& final(self).all().remove(*k) =~= old(self).all().remove(*k)
            },
    ))]
    pub fn charge(&mut self, k: &K, held: usize) -> bool {
        let due = match self.entries.get(k) {
            Some(e) => e.due,
            None => return false,
        };
        self.settle(k, held, due)
    }

    /// Ends entries, the earliest deadline first, until `extra` more bytes
    /// fit the budget. False if they never would.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(), final(self).limits() == old(self).limits(),
            r == (extra <= old(self).limits().1),
            r ==> sum(final(self).all()) + extra <= final(self).limits().1,
    ))]
    pub fn make_room(&mut self, extra: usize) -> bool {
        if extra > self.max_held {
            return false;
        }
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant self.wf(), self.limits() == old(self).limits(), extra <= self.limits().1,
            decreases self.all().dom().len(),
        ))]
        while self.total > self.max_held - extra {
            if self.evict().is_none() {
                return true;
            }
        }
        true
    }

    /// Takes every entry out, in no particular order.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(), final(self).limits() == old(self).limits(),
            final(self).all() == Map::<K, Entry<V>>::empty(),
    ))]
    pub fn drain(&mut self) -> Vec<V> {
        self.queue = Queue::new();
        self.total = 0;
        self.entries.drain()
    }
}

#[cfg(test)]
impl<K, V> Bounded<K, V> {
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.0.values().map(|e| &e.value)
    }
}

#[cfg(test)]
mod tests {
    use super::Bounded;
    use std::collections::BTreeMap;

    /// Every operation at random against a plain map that searches for the
    /// earliest deadline. This also runs the wrappers that the proofs trust.
    #[test]
    fn agrees_with_a_plain_model() {
        let mut seed = 7u64;
        let mut random = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for round in 0..60 {
            let (max_entries, max_held) = (1 + random(12) as usize, random(200) as usize);
            let mut table: Bounded<u8, u64> = Bounded::new(max_entries, max_held);
            // key -> (value, held, due)
            let mut model: BTreeMap<u8, (u64, usize, i64)> = BTreeMap::new();
            let earliest = |model: &BTreeMap<u8, (u64, usize, i64)>| model.iter().map(|(k, e)| (e.2, *k)).min();
            for step in 0..2000u64 {
                let (k, due) = (random(24) as u8, random(50) as i64);
                match random(8) {
                    0..=2 => {
                        model.remove(&k);
                        let ended = (model.len() >= max_entries).then(|| model.remove(&earliest(&model).unwrap().1).unwrap().0);
                        model.insert(k, (step, 0, due));
                        assert_eq!(table.insert(k, step, due), ended);
                    }
                    3 | 4 => {
                        let held = random(60) as usize;
                        let others: usize = model.iter().filter(|(j, _)| **j != k).map(|(_, e)| e.1).sum();
                        let over = model.get_mut(&k).is_some_and(|e| {
                            let over = others + held > max_held;
                            (e.1, e.2) = (if over { 0 } else { held }, due);
                            over
                        });
                        assert_eq!(table.settle(&k, held, due), over);
                    }
                    5 => assert_eq!(table.remove(&k), model.remove(&k).map(|e| e.0)),
                    6 => {
                        let now = random(12) as i64;
                        let ended = earliest(&model).filter(|first| first.0 <= now).map(|first| model.remove(&first.1).unwrap().0);
                        assert_eq!(table.expire(now), ended);
                    }
                    _ => {
                        let extra = random(60) as usize;
                        while extra <= max_held && model.values().map(|e| e.1).sum::<usize>() + extra > max_held {
                            model.remove(&earliest(&model).unwrap().1);
                        }
                        assert_eq!(table.make_room(extra), extra <= max_held);
                    }
                }
                assert_eq!((table.len(), table.held()), (model.len(), model.values().map(|e| e.1).sum()));
                assert_eq!(table.queue.0.len(), model.len());
                assert_eq!(table.get(&k), model.get(&k).map(|e| &e.0));
            }
            let mut left = table.drain();
            left.sort();
            let mut expected: Vec<u64> = model.values().map(|e| e.0).collect();
            expected.sort();
            assert_eq!((left, table.len(), table.held()), (expected, 0, 0), "round {round}");
        }
    }
}
