#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
//! Reassembly of one IP datagram from its fragments (RFC 791 §3.2,
//! RFC 8200 §4.5).
//!
//! From the crate root, run `verus --crate-type lib src/capture/fragments.rs`
//! with Verus 0.2026.12.13.c2ee748 and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover:
//!
//! - a payload is released only when the fragments cover it without a gap,
//!   and always when they do;
//! - each of its bytes is the one that the first fragment to arrive with
//!   that offset carried there;
//! - a datagram keeps at most `MAX_PIECES` fragments and
//!   `MAX_PARTIAL_BYTES` bytes, and counts them right.
//!
//! The proofs trust the sorting of the standard library. The limits across
//! all datagrams are those of `bounded.rs`, and `decode.rs` connects the two.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// The largest reassembled payload: an IPv4 datagram's or a non-jumbo IPv6 payload's.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_DATAGRAM: usize = 65535;
/// Fragments kept per datagram. A full-size datagram has about 120 at the
/// smallest IPv4 MTU in use; more are repeats or an attack.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_PIECES: usize = 512;
/// Bytes kept per datagram: overlapping copies may double it.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_PARTIAL_BYTES: usize = 131070;
/// What a kept fragment costs besides its data.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PIECE_OVERHEAD: usize = 64;

/// One datagram that waits for the rest of its fragments.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Partial {
    /// Pieces in arrival order. Earlier data wins where pieces overlap.
    pieces: Vec<(usize, Vec<u8>)>,
    /// Data bytes of all pieces.
    bytes: usize,
    /// The payload size, from the first fragment that said it is the last.
    total: Option<usize>,
}

#[cfg(verus_keep_ghost)]
verus! {
    pub type Piece = (usize, Vec<u8>);

    pub open spec fn covers(p: Piece, i: int) -> bool {
        p.0 <= i < p.0 + p.1@.len()
    }

    /// The byte at offset `i` of the first piece from `from` on that has one.
    pub open spec fn pick(ps: Seq<Piece>, from: int, i: int) -> Option<u8>
        decreases ps.len() - from,
    {
        if from < 0 || from >= ps.len() {
            None
        } else if covers(ps[from], i) {
            Some(ps[from].1@[i - ps[from].0])
        } else {
            pick(ps, from + 1, i)
        }
    }

    /// The first `total` bytes are all there.
    pub open spec fn full(ps: Seq<Piece>, total: int) -> bool {
        forall|i: int| 0 <= i < total ==> #[trigger] pick(ps, 0, i) is Some
    }

    pub open spec fn size(ps: Seq<Piece>) -> int
        decreases ps.len(),
    {
        if ps.len() == 0 { 0 } else { size(ps.drop_last()) + ps.last().1@.len() }
    }

    proof fn picked(ps: Seq<Piece>, from: int, j: int, i: int)
        requires 0 <= from <= j < ps.len(), covers(ps[j], i),
        ensures pick(ps, from, i) is Some,
        decreases j - from,
    {
        if !covers(ps[from], i) { picked(ps, from + 1, j, i); }
    }

    proof fn not_picked(ps: Seq<Piece>, from: int, i: int)
        requires 0 <= from, forall|j: int| from <= j < ps.len() ==> !covers(#[trigger] ps[j], i),
        ensures pick(ps, from, i) is None,
        decreases ps.len() - from,
    {
        if from < ps.len() { not_picked(ps, from + 1, i); }
    }

    spec fn span_of(p: Piece) -> (usize, usize) {
        (p.0, (p.0 + p.1@.len()) as usize)
    }

    impl Partial {
        pub closed spec fn all(&self) -> Seq<Piece> {
            self.pieces@
        }
        pub closed spec fn size_known(&self) -> Option<usize> {
            self.total
        }
        pub closed spec fn wf(&self) -> bool {
            &&& self.bytes == size(self.pieces@)
            &&& self.bytes <= MAX_PARTIAL_BYTES
            &&& self.pieces@.len() <= MAX_PIECES
            &&& forall|j: int| 0 <= j < self.pieces@.len() ==>
                (#[trigger] self.pieces@[j]).0 + self.pieces@[j].1@.len() <= MAX_DATAGRAM
            &&& self.total matches Some(t) ==> t <= MAX_DATAGRAM
        }
    }
}

/// The spans in ascending order. Trusted: one call of the standard library.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(
    ensures
        final(spans)@.to_multiset() == old(spans)@.to_multiset(),
        forall|a: int, b: int| 0 <= a <= b < final(spans)@.len() ==> (#[trigger] final(spans)@[a]).0 <= (#[trigger] final(spans)@[b]).0,
))]
fn sort(spans: &mut Vec<(usize, usize)>) {
    spans.sort_unstable();
}

/// Whether the pieces cover the first `total` bytes without a gap.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        forall|j: int| 0 <= j < pieces@.len() ==> (#[trigger] pieces@[j]).0 + pieces@[j].1@.len() <= MAX_DATAGRAM,
    ensures r == full(pieces@, total as int),
))]
fn covered(pieces: &Vec<(usize, Vec<u8>)>, total: usize) -> bool {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut n = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            n <= pieces@.len(), spans@.len() == n,
            forall|j: int| 0 <= j < pieces@.len() ==> (#[trigger] pieces@[j]).0 + pieces@[j].1@.len() <= MAX_DATAGRAM,
            forall|j: int| 0 <= j < n ==> #[trigger] spans@[j] == span_of(pieces@[j]),
        decreases pieces@.len() - n,
    ))]
    while n < pieces.len() {
        let end = pieces[n].0 + pieces[n].1.len();
        spans.push((pieces[n].0, end));
        n += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost unsorted = spans@; }
    sort(&mut spans);
    #[cfg(verus_keep_ghost)]
    proof! {
        same_elements(unsorted, spans@);
        assert forall|j: int| 0 <= j < pieces@.len() implies spans@.contains(span_of(#[trigger] pieces@[j])) by {
            assert(spans@.contains(unsorted[j]));
        }
        assert forall|a: int| 0 <= a < spans@.len() implies
            exists|j: int| 0 <= j < pieces@.len() && #[trigger] spans@[a] == span_of(#[trigger] pieces@[j]) by {
            assert(unsorted.contains(spans@[a]));
            let j = choose|j: int| 0 <= j < unsorted.len() && unsorted[j] == spans@[a];
            assert(spans@[a] == span_of(pieces@[j]));
        }
    }
    let mut covered = 0;
    let mut at = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            at <= spans@.len(), spans@.len() == pieces@.len(),
            forall|a: int, b: int| 0 <= a <= b < spans@.len() ==> (#[trigger] spans@[a]).0 <= (#[trigger] spans@[b]).0,
            forall|j: int| 0 <= j < pieces@.len() ==> (#[trigger] pieces@[j]).0 + pieces@[j].1@.len() <= MAX_DATAGRAM,
            forall|j: int| 0 <= j < pieces@.len() ==> spans@.contains(span_of(#[trigger] pieces@[j])),
            forall|a: int| 0 <= a < spans@.len() ==> exists|j: int| 0 <= j < pieces@.len() && #[trigger] spans@[a] == span_of(#[trigger] pieces@[j]),
            forall|i: int| 0 <= i < covered ==> #[trigger] pick(pieces@, 0, i) is Some,
            forall|a: int| 0 <= a < at ==> (#[trigger] spans@[a]).1 <= covered,
        decreases spans@.len() - at,
    ))]
    while at < spans.len() {
        let (start, end) = spans[at];
        if start > covered {
            #[cfg(verus_keep_ghost)]
            proof! {
                // Nothing covers the byte at `covered`: earlier spans end
                // before it and later ones start after it.
                gap(pieces@, spans@, at as int, covered as int);
                if covered < total { assert(pick(pieces@, 0, covered as int) is None); }
            }
            return covered >= total;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            let j = choose|j: int| 0 <= j < pieces@.len() && spans@[at as int] == span_of(#[trigger] pieces@[j]);
            assert forall|i: int| 0 <= i < end implies #[trigger] pick(pieces@, 0, i) is Some by {
                if i >= covered { picked(pieces@, 0, j, i); }
            }
        }
        if end > covered {
            covered = end;
        }
        at += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        gap(pieces@, spans@, at as int, covered as int);
        if covered < total { assert(pick(pieces@, 0, covered as int) is None); }
    }
    covered >= total
}

#[cfg(verus_keep_ghost)]
verus! {
    proof fn same_elements(a: Seq<(usize, usize)>, b: Seq<(usize, usize)>)
        requires a.to_multiset() == b.to_multiset(),
        ensures
            a.len() == b.len(),
            forall|j: int| 0 <= j < a.len() ==> b.contains(#[trigger] a[j]),
            forall|j: int| 0 <= j < b.len() ==> a.contains(#[trigger] b[j]),
    {
        broadcast use vstd::seq_lib::group_to_multiset_ensures;
        a.to_multiset_ensures();
        b.to_multiset_ensures();
        assert forall|j: int| 0 <= j < a.len() implies b.contains(#[trigger] a[j]) by {
            assert(a.to_multiset().count(a[j]) > 0);
        }
        assert forall|j: int| 0 <= j < b.len() implies a.contains(#[trigger] b[j]) by {
            assert(b.to_multiset().count(b[j]) > 0);
        }
    }

    proof fn gap(ps: Seq<Piece>, spans: Seq<(usize, usize)>, at: int, i: int)
        requires
            0 <= at <= spans.len(),
            forall|j: int| 0 <= j < ps.len() ==> (#[trigger] ps[j]).0 + ps[j].1@.len() <= MAX_DATAGRAM,
            forall|j: int| 0 <= j < ps.len() ==> spans.contains(span_of(#[trigger] ps[j])),
            forall|a: int| 0 <= a < at ==> (#[trigger] spans[a]).1 <= i,
            forall|a: int| at <= a < spans.len() ==> (#[trigger] spans[a]).0 > i,
        ensures pick(ps, 0, i) is None,
    {
        assert forall|j: int| 0 <= j < ps.len() implies !covers(#[trigger] ps[j], i) by {
            let a = choose|a: int| 0 <= a < spans.len() && spans[a] == span_of(ps[j]);
            assert(spans[a] == span_of(ps[j]));
        }
        not_picked(ps, 0, i);
    }
}

/// The first `total` bytes of the pieces, the earlier piece where they overlap.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires full(pieces@, total as int),
    ensures
        r@.len() == total,
        forall|i: int| 0 <= i < total ==> pick(pieces@, 0, i) == Some(#[trigger] r@[i]),
))]
fn payload(pieces: &Vec<(usize, Vec<u8>)>, total: usize) -> Vec<u8> {
    let mut out = vec![0u8; total];
    let mut n = pieces.len();
    // From the last piece to the first, so that earlier ones overwrite later ones.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            n <= pieces@.len(), out@.len() == total,
            forall|i: int| 0 <= i < total && pick(pieces@, n as int, i) is Some ==>
                pick(pieces@, n as int, i) == Some(#[trigger] out@[i]),
        decreases n,
    ))]
    while n > 0 {
        n -= 1;
        let at = pieces[n].0;
        let data = &pieces[n].1;
        let count = if at >= total { 0 } else if data.len() < total - at { data.len() } else { total - at };
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost before = out@; }
        let mut i = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                n < pieces@.len(), at == pieces@[n as int].0, data@ == pieces@[n as int].1@,
                i <= count, count <= data@.len(), out@.len() == total, before.len() == total,
                count > 0 ==> at + count <= total,
                forall|j: int| 0 <= j < total ==> #[trigger] out@[j]
                    == if at <= j < at + i { data@[j - at] } else { before[j] },
            decreases count - i,
        ))]
        while i < count {
            out[at + i] = data[i];
            i += 1;
        }
    }
    out
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Partial {
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.wf(), r.all().len() == 0, r.size_known() is None))]
    pub fn new() -> Self {
        Partial { pieces: Vec::new(), bytes: 0, total: None }
    }

    /// What the datagram counts towards the limit across datagrams.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires self.wf(),
        ensures r == size(self.all()) + self.all().len() * PIECE_OVERHEAD,
            r <= MAX_PARTIAL_BYTES + MAX_PIECES * PIECE_OVERHEAD,
    ))]
    pub fn held(&self) -> usize {
        self.bytes + self.pieces.len() * PIECE_OVERHEAD
    }

    /// Whether the datagram may keep one more fragment of this size.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires self.wf(),
        ensures r == (self.all().len() < MAX_PIECES && size(self.all()) + len <= MAX_PARTIAL_BYTES),
    ))]
    pub fn takes(&self, len: usize) -> bool {
        self.pieces.len() < MAX_PIECES && len <= MAX_PARTIAL_BYTES - self.bytes
    }

    /// Keeps one fragment and returns the payload once it is complete. A
    /// fragment past the size limits or the end of any datagram is ignored.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(),
            ({
                let kept = old(self).all().len() < MAX_PIECES && size(old(self).all()) + data@.len() <= MAX_PARTIAL_BYTES
                    && offset + data@.len() <= MAX_DATAGRAM;
                &&& !kept ==> r is None && final(self).all() == old(self).all() && final(self).size_known() == old(self).size_known()
                &&& kept ==> final(self).all() == old(self).all().push((offset, data))
                    && final(self).size_known() == (if old(self).size_known() is None && !more {
                        Some((offset + data@.len()) as usize)
                    } else { old(self).size_known() })
                    && r is Some == (final(self).size_known() is Some && full(final(self).all(), final(self).size_known()->0 as int))
            }),
            r matches Some(p) ==> final(self).size_known() == Some(p@.len() as usize)
                && forall|i: int| 0 <= i < p@.len() ==> pick(final(self).all(), 0, i) == Some(#[trigger] p@[i]),
    ))]
    pub fn add(&mut self, offset: usize, more: bool, data: Vec<u8>) -> Option<Vec<u8>> {
        if !self.takes(data.len()) || data.len() > MAX_DATAGRAM || offset > MAX_DATAGRAM - data.len() {
            return None;
        }
        if !more && self.total.is_none() {
            self.total = Some(offset + data.len());
        }
        self.bytes += data.len();
        self.pieces.push((offset, data));
        #[cfg(verus_keep_ghost)]
        proof! { assert(self.pieces@.drop_last() =~= old(self).pieces@); }
        let total = match self.total {
            Some(total) => total,
            None => return None,
        };
        // Too few bytes cannot cover it, so most fragments need no sorting.
        if self.bytes < total {
            #[cfg(verus_keep_ghost)]
            proof! { too_few(self.pieces@, total as int); }
            return None;
        }
        if covered(&self.pieces, total) { Some(payload(&self.pieces, total)) } else { None }
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    /// The offsets below `total` that a sequence of pieces covers.
    spec fn offsets(ps: Seq<Piece>, total: int) -> Set<int>
        decreases ps.len(),
    {
        if ps.len() == 0 {
            Set::empty()
        } else {
            offsets(ps.drop_last(), total).union(vstd::set_lib::set_int_range(ps.last().0 as int, ps.last().0 + ps.last().1@.len()))
        }
    }

    proof fn offsets_count(ps: Seq<Piece>, total: int)
        ensures
            offsets(ps, total).len() <= size(ps),
            forall|j: int, i: int| 0 <= j < ps.len() && covers(#[trigger] ps[j], i) ==> #[trigger] offsets(ps, total).contains(i),
        decreases ps.len(),
    {
        if ps.len() > 0 {
            let p = ps.last();
            let range = vstd::set_lib::set_int_range(p.0 as int, p.0 + p.1@.len());
            offsets_count(ps.drop_last(), total);
            vstd::set_lib::lemma_int_range(p.0 as int, p.0 + p.1@.len());
            vstd::set_lib::lemma_len_union(offsets(ps.drop_last(), total), range);
            assert forall|j: int, i: int| 0 <= j < ps.len() && covers(#[trigger] ps[j], i) implies
                #[trigger] offsets(ps, total).contains(i) by {
                if j < ps.len() - 1 { assert(ps.drop_last()[j] == ps[j]); }
            }
        }
    }

    proof fn found(ps: Seq<Piece>, from: int, i: int) -> (j: int)
        requires 0 <= from, pick(ps, from, i) is Some,
        ensures from <= j < ps.len(), covers(ps[j], i),
        decreases ps.len() - from,
    {
        if covers(ps[from], i) { from } else { found(ps, from + 1, i) }
    }

    /// Pieces with fewer bytes than the payload leave a gap.
    proof fn too_few(ps: Seq<Piece>, total: int)
        requires size(ps) < total,
        ensures !full(ps, total),
    {
        if full(ps, total) {
            offsets_count(ps, total);
            let range = vstd::set_lib::set_int_range(0, total);
            vstd::set_lib::lemma_int_range(0, total);
            assert forall|i: int| range.contains(i) implies #[trigger] offsets(ps, total).contains(i) by {
                assert(pick(ps, 0, i) is Some);
                let j = found(ps, 0, i);
                assert(covers(ps[j], i));
            }
            assert(range.subset_of(offsets(ps, total)));
            vstd::set_lib::lemma_len_subset(range, offsets(ps, total));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Partial, MAX_DATAGRAM, MAX_PIECES};

    /// The reassembly that this module replaced.
    fn reference(pieces: &[(usize, Vec<u8>)], total: usize) -> Option<Vec<u8>> {
        let mut spans: Vec<(usize, usize)> = pieces.iter().map(|(at, d)| (*at, at + d.len())).collect();
        spans.sort_unstable();
        let mut covered = 0;
        for (start, end) in spans {
            if start > covered {
                // It gave up here even when the gap was past the payload.
                if covered >= total {
                    break;
                }
                return None;
            }
            covered = covered.max(end);
        }
        if covered < total {
            return None;
        }
        let mut payload = vec![0u8; total];
        for (at, data) in pieces.iter().rev() {
            let end = (at + data.len()).min(total);
            if *at < end {
                payload[*at..end].copy_from_slice(&data[..end - at]);
            }
        }
        Some(payload)
    }

    #[test]
    fn agrees_with_the_code_it_replaced() {
        let mut seed = 11u64;
        let mut random = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let mut completed = 0;
        for _ in 0..20_000 {
            let size = 1 + random(60);
            let mut partial = Partial::new();
            let (mut pieces, mut total) = (Vec::new(), None);
            for _ in 0..12 {
                let at = random(size);
                let end = at + random(size - at + 1);
                let data: Vec<u8> = (at..end).map(|_| random(256) as u8).collect();
                let more = end != size && random(20) != 0;
                if !more {
                    total.get_or_insert(end);
                }
                pieces.push((at, data.clone()));
                let expected = total.and_then(|total| reference(&pieces, total));
                let payload = partial.add(at, more, data);
                assert_eq!(payload, expected);
                if payload.is_some() {
                    completed += 1;
                    break;
                }
            }
        }
        assert!(completed > 1000, "{completed}");
    }

    #[test]
    fn a_fragment_past_the_end_does_not_hold_the_payload_back() {
        let mut partial = Partial::new();
        assert!(partial.add(24, true, vec![9; 8]).is_none());
        assert!(partial.add(8, false, vec![2; 8]).is_none());
        assert_eq!(partial.add(0, true, vec![1; 8]).unwrap(), [[1; 8], [2; 8]].concat());
    }

    #[test]
    fn sizes_are_limited() {
        let mut partial = Partial::new();
        assert!(partial.add(MAX_DATAGRAM, false, vec![1]).is_none());
        assert!(partial.add(usize::MAX, false, vec![1]).is_none());
        assert_eq!(partial.held(), 0);
        for _ in 0..2 * MAX_PIECES {
            partial.add(8, true, vec![1]);
        }
        assert_eq!(partial.held(), MAX_PIECES * 65);
    }
}
