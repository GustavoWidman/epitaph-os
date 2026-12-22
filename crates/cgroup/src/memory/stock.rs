//! The pages a CPU has charged ahead.

use core::sync::atomic::{AtomicU64, Ordering};

use super::BATCH;

/// The pages one CPU holds that are charged to one account, which it goes
/// by a number other than 0 here, and that no memory stands behind yet. The
/// CPU takes pages out and puts them back without touching what other CPUs
/// use, and any CPU may empty it.
#[derive(Debug, Default)]
#[repr(align(64))]
pub struct Stock(
    /// The account in the upper half, and how many pages in the lower.
    AtomicU64,
);

const fn pack(account: u32, pages: u32) -> u64 {
    (account as u64) << 32 | pages as u64
}

const fn unpack(value: u64) -> (u32, u32) {
    ((value >> 32) as u32, value as u32)
}

impl Stock {
    pub const fn new() -> Stock {
        Stock(AtomicU64::new(0))
    }

    /// The account and how many pages of it there are.
    pub fn get(&self) -> (u32, u32) {
        unpack(self.0.load(Ordering::Relaxed))
    }

    /// Takes a page of `account`; `false` if there is none.
    pub fn take(&self, account: u32) -> bool {
        self.take_all(account, 1)
    }

    /// Takes `count` pages of `account`; `false`, and none, if there are not
    /// as many.
    pub fn take_all(&self, account: u32, count: u32) -> bool {
        self.change(|(held, pages)| match pages.checked_sub(count) {
            Some(left) if held == account => Some((held, left)),
            _ => None,
        })
        .is_some()
    }

    /// Puts `pages` of `account` in. Returns what there is no room for, as
    /// an account and how many pages to give back to it: all that another
    /// account had, or what is more than twice [`BATCH`].
    pub fn put(&self, account: u32, pages: u32) -> Option<(u32, u32)> {
        let keep = |held: u32| if held > 2 * BATCH { BATCH } else { held };
        let before = self.change(|(held, stock)| {
            Some(match held == account {
                true => (account, keep(stock + pages)),
                false => (account, pages),
            })
        });
        let (held, stock) = before.unwrap_or_default();
        let spilled = match held == account {
            true => (account, stock + pages - keep(stock + pages)),
            false => (held, stock),
        };
        (spilled.1 > 0).then_some(spilled)
    }

    /// Puts `count` pages of `account` back that became free. Returns what to
    /// give back to the account: the pages themselves while another's are
    /// here.
    pub fn put_back(&self, account: u32, count: u32) -> Option<(u32, u32)> {
        let keep = |pages: u32| if pages > 2 * BATCH { BATCH } else { pages };
        let before = self.change(|(held, pages)| {
            (held == account || pages == 0).then(|| (account, keep(pages + count)))
        });
        let spilled = match before {
            Some((_, pages)) => pages + count - keep(pages + count),
            None => count,
        };
        (spilled > 0).then_some((account, spilled))
    }

    /// Takes everything out if it belongs to an account that `wanted`
    /// names.
    pub fn empty(&self, wanted: impl Fn(u32) -> bool) -> Option<(u32, u32)> {
        self.change(|(held, pages)| (pages > 0 && wanted(held)).then_some((0, 0)))
    }

    /// Replaces what is held by what `f` makes of it, and returns what was.
    fn change(&self, f: impl Fn((u32, u32)) -> Option<(u32, u32)>) -> Option<(u32, u32)> {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |value| {
                f(unpack(value)).map(|(account, pages)| pack(account, pages))
            })
            .ok()
            .map(unpack)
    }
}
