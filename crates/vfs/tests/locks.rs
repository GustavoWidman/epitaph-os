//! The byte-range locks against a model that keeps one entry per byte.

use vfs::{Lock, LockKind, Locks, Span, LAST_BYTE};

const BYTES: u64 = 24;
const OWNERS: usize = 3;

fn span(first: u64, last: u64) -> Span {
    Span { first, last }
}

fn lock(owner: usize, kind: LockKind, span: Span) -> Lock<usize> {
    Lock { owner, kind, span }
}

/// What each owner holds of each byte.
#[derive(Default)]
struct Model([[Option<LockKind>; BYTES as usize]; OWNERS]);

impl Model {
    fn conflicts(&self, wanted: &Lock<usize>) -> bool {
        (0..OWNERS).filter(|&o| o != wanted.owner).any(|o| {
            (wanted.span.first..=wanted.span.last).any(|byte| {
                self.0[o][byte as usize].is_some_and(|held| {
                    held == LockKind::Exclusive || wanted.kind == LockKind::Exclusive
                })
            })
        })
    }

    fn set(&mut self, owner: usize, span: Span, kind: Option<LockKind>) {
        for byte in span.first..=span.last {
            self.0[owner][byte as usize] = kind;
        }
    }

    /// The locks it stands for, the longest runs of each owner.
    fn runs(&self) -> Vec<(u64, usize, u64, LockKind)> {
        let mut runs = Vec::new();
        for (owner, bytes) in self.0.iter().enumerate() {
            for byte in 0..BYTES {
                let Some(kind) = bytes[byte as usize] else {
                    continue;
                };
                match runs.last_mut() {
                    Some((_, o, last, k)) if (*o, *last + 1, *k) == (owner, byte, kind) => {
                        *last = byte;
                    }
                    _ => runs.push((byte, owner, byte, kind)),
                }
            }
        }
        runs.sort_by_key(|&(first, owner, ..)| (first, owner));
        runs
    }
}

#[test]
fn agrees_with_a_model_of_every_byte() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    let mut locks = Locks::default();
    let mut model = Model::default();
    let (mut given, mut refused) = (0, 0);
    for _ in 0..20_000 {
        let owner = next(OWNERS as u64) as usize;
        let (a, b) = (next(BYTES), next(BYTES));
        let bytes = span(a.min(b), a.max(b));
        let kind = match next(5) {
            0 | 1 => Some(LockKind::Shared),
            2 => Some(LockKind::Exclusive),
            _ => None,
        };
        match kind {
            Some(kind) => {
                let wanted = lock(owner, kind, bytes);
                let conflict = locks.conflict(&wanted);
                assert_eq!(conflict.is_some(), model.conflicts(&wanted));
                if conflict.is_some() {
                    refused += 1;
                    continue;
                }
                given += 1;
                locks.lock(wanted);
            }
            None => {
                let held =
                    (bytes.first..=bytes.last).any(|byte| model.0[owner][byte as usize].is_some());
                assert_eq!(locks.unlock(owner, bytes), held);
            }
        }
        model.set(owner, bytes, kind);
        let mut runs: Vec<_> = locks
            .iter()
            .map(|held| (held.span.first, held.owner, held.span.last, held.kind))
            .collect();
        assert!(runs.is_sorted_by_key(|&(first, owner, ..)| (owner, first)));
        runs.sort_by_key(|&(first, owner, ..)| (first, owner));
        assert_eq!(runs, model.runs());
        // From any place on, whether a lock starts there or not.
        let place = (next(OWNERS as u64) as usize, next(BYTES));
        let starts = |held: &Lock<usize>| (held.owner, held.span.first);
        let rest: Vec<_> = locks.after(Some(place)).map(|held| starts(&held)).collect();
        let all = locks.after(None).map(|held| starts(&held));
        assert_eq!(rest, all.filter(|&at| at > place).collect::<Vec<_>>());
    }
    assert!(
        given > 1000 && refused > 1000,
        "{given} given, {refused} refused"
    );
}

#[test]
fn a_lock_to_the_end_covers_every_later_byte() {
    let mut locks = Locks::default();
    locks.lock(lock(0, LockKind::Exclusive, span(100, LAST_BYTE)));
    assert!(locks
        .conflict(&lock(1, LockKind::Shared, span(1 << 40, 1 << 40)))
        .is_some());
    assert!(locks
        .conflict(&lock(1, LockKind::Shared, span(0, 99)))
        .is_none());
    // Its neighbour joins it, and unlocking all of the file clears both.
    locks.lock(lock(0, LockKind::Exclusive, span(0, 99)));
    assert_eq!(locks.iter().count(), 1);
    assert!(locks.release(0).is_some());
    assert!(locks.is_empty());
}
