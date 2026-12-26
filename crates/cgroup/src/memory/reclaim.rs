//! What reclaim looked at, and for whom.

use core::{
    cell::Cell,
    sync::atomic::{AtomicU64, Ordering},
};

/// Who takes memory back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reclaimer {
    /// The thread that does so ahead of a shortage.
    Background,
    /// Whoever is short of memory.
    Direct,
    /// Whoever writes to `memory.reclaim`.
    Asked,
}

impl Reclaimer {
    pub(super) const COUNT: usize = 3;
}

/// How many pages reclaim came by.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Looks {
    /// Those it decided about, whether they went or stayed.
    pub scanned: u64,
    /// Those that went.
    pub taken: u64,
    /// Those that were used since it last came by, which it only noted as
    /// unused.
    pub aged: u64,
}

impl Looks {
    const NONE: Looks = Looks {
        scanned: 0,
        taken: 0,
        aged: 0,
    };
    pub const SCANNED: Looks = Looks {
        scanned: 1,
        taken: 0,
        aged: 0,
    };
    pub const TAKEN: Looks = Looks {
        scanned: 0,
        taken: 1,
        aged: 0,
    };
    pub const AGED: Looks = Looks {
        scanned: 0,
        taken: 0,
        aged: 1,
    };

    pub const fn and(self, more: Looks) -> Looks {
        Looks {
            scanned: self.scanned + more.scanned,
            taken: self.taken + more.taken,
            aged: self.aged + more.aged,
        }
    }
}

/// The sum of [`Looks`], by [`Reclaimer`] where Linux tells them apart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reclaimed {
    pub scanned: [u64; Reclaimer::COUNT],
    pub taken: [u64; Reclaimer::COUNT],
    pub aged: u64,
}

impl Reclaimed {
    pub fn scanned(&self) -> u64 {
        self.scanned.iter().sum()
    }

    pub fn taken(&self) -> u64 {
        self.taken.iter().sum()
    }

    /// The sum of both.
    pub fn and(&self, other: &Reclaimed) -> Reclaimed {
        let add = |a: [u64; Reclaimer::COUNT], b: [u64; Reclaimer::COUNT]| {
            core::array::from_fn(|at| a[at] + b[at])
        };
        Reclaimed {
            scanned: add(self.scanned, other.scanned),
            taken: add(self.taken, other.taken),
            aged: self.aged + other.aged,
        }
    }

    /// The lines of `memory.stat` and `/proc/vmstat` that tell apart who took
    /// the pages.
    pub fn named(&self) -> [(&'static str, u64); 2 * Reclaimer::COUNT] {
        [
            ("pgsteal_kswapd", self.taken[Reclaimer::Background as usize]),
            ("pgsteal_direct", self.taken[Reclaimer::Direct as usize]),
            ("pgsteal_proactive", self.taken[Reclaimer::Asked as usize]),
            (
                "pgscan_kswapd",
                self.scanned[Reclaimer::Background as usize],
            ),
            ("pgscan_direct", self.scanned[Reclaimer::Direct as usize]),
            ("pgscan_proactive", self.scanned[Reclaimer::Asked as usize]),
        ]
    }
}

/// Where [`Reclaimed`] is counted.
#[derive(Default)]
pub struct Reclaims {
    scanned: [AtomicU64; Reclaimer::COUNT],
    taken: [AtomicU64; Reclaimer::COUNT],
    aged: AtomicU64,
}

impl Reclaims {
    pub const fn new() -> Reclaims {
        Reclaims {
            scanned: [const { AtomicU64::new(0) }; Reclaimer::COUNT],
            taken: [const { AtomicU64::new(0) }; Reclaimer::COUNT],
            aged: AtomicU64::new(0),
        }
    }

    /// Adds `looks` of `by`. What went is seen no sooner than that it was
    /// looked at.
    pub fn add(&self, by: Reclaimer, looks: Looks) {
        let to = |count: &AtomicU64, pages: u64, order| {
            if pages != 0 {
                count.fetch_add(pages, order);
            }
        };
        to(&self.scanned[by as usize], looks.scanned, Ordering::Relaxed);
        to(&self.taken[by as usize], looks.taken, Ordering::Release);
        to(&self.aged, looks.aged, Ordering::Relaxed);
    }

    /// Has these be `sum`, for a part that is new.
    pub(super) fn go_on(&self, sum: Reclaimed) {
        let Reclaimed {
            scanned,
            taken,
            aged,
        } = sum;
        let to = |counts: &[AtomicU64], sums: [u64; Reclaimer::COUNT]| {
            for (count, sum) in counts.iter().zip(sums) {
                count.store(sum, Ordering::Relaxed);
            }
        };
        to(&self.scanned, scanned);
        to(&self.taken, taken);
        self.aged.store(aged, Ordering::Relaxed);
    }

    /// What was counted in all of `parts`.
    pub fn sum<'a>(parts: impl Iterator<Item = &'a Reclaims> + Clone) -> Reclaimed {
        let mut sum = Reclaimed::default();
        // Before what was looked at, which is then no less.
        for part in parts.clone() {
            for (sum, count) in sum.taken.iter_mut().zip(&part.taken) {
                *sum += count.load(Ordering::Acquire);
            }
        }
        for part in parts {
            for (sum, count) in sum.scanned.iter_mut().zip(&part.scanned) {
                *sum += count.load(Ordering::Relaxed);
            }
            sum.aged += part.aged.load(Ordering::Relaxed);
        }
        sum
    }
}

/// Gathers [`Looks`] for one payer at a time, as the pages of one come in a
/// row. `P` is what the caller needs to add them, and keeps the payer there:
/// its last page may be among those that went.
pub struct Batch<P> {
    payer: Cell<Option<P>>,
    /// What the caller knows `payer` by.
    of: Cell<Option<u32>>,
    looks: Cell<Looks>,
}

impl<P> Batch<P> {
    /// The most pages that wait to be added, so that who watches a long
    /// shortage sees it.
    pub const MOST: u64 = 512;

    pub const fn new() -> Batch<P> {
        Batch {
            payer: Cell::new(None),
            of: Cell::new(None),
            looks: Cell::new(Looks::NONE),
        }
    }

    /// Counts `look` at a page of the payer `of`, which `payer` finds if it is
    /// another than before. `add` gets what is to be added, by the payer.
    #[inline]
    pub fn count(&self, of: u32, look: Looks, payer: impl FnOnce() -> P, add: impl Fn(&P, Looks)) {
        if self.of.get() != Some(of) {
            self.flush(&add);
            self.of.set(Some(of));
            self.payer.set(Some(payer()));
        }
        let looks = self.looks.get().and(look);
        self.looks.set(looks);
        if looks.scanned + looks.aged >= Self::MOST {
            self.flush(add);
        }
    }

    /// Has `add` add what was gathered.
    pub fn flush(&self, add: impl Fn(&P, Looks)) {
        let looks = self.looks.replace(Looks::NONE);
        if looks == Looks::NONE {
            return;
        }
        let payer = self.payer.take();
        if let Some(payer) = &payer {
            add(payer, looks);
        }
        self.payer.set(payer);
    }
}

impl<P> Default for Batch<P> {
    fn default() -> Batch<P> {
        Batch::new()
    }
}
