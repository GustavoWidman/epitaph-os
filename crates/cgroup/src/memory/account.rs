//! What the pages of a group are charged to.

use alloc::{boxed::Box, sync::Arc};
use core::{
    iter,
    sync::atomic::{AtomicU64, Ordering},
};

use super::{
    protection::Claim,
    reclaim::{Looks, Reclaimed, Reclaimer, Reclaims},
    Settings, NO_LIMIT,
};

/// Set in [`Account::pages`] until the group is gone.
const LIVE: u64 = 1 << 63;
/// Where [`Account::pages`] counts pages in swap, above those in memory,
/// so that an account stays until the last of either is gone.
const SWAP_SHIFT: u32 = 37;
const SWAP_PAGE: u64 = 1 << SWAP_SHIFT;
const MEMORY: u64 = SWAP_PAGE - 1;
const SWAP: u64 = (LIVE - 1) & !MEMORY;
/// The most pages in swap that one account counts.
pub const MOST_SWAP: u64 = SWAP >> SWAP_SHIFT;

/// What a page holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// Memory of a process's own.
    Private,
    /// What a disk has too.
    File,
    /// Shared memory and files that are only in memory.
    Shared,
    /// Kernel stacks.
    Stack,
    /// Page tables.
    Table,
    /// Large buffers of the kernel, and what it shares with a program.
    Buffer,
    /// Small objects of the kernel.
    Object,
}

impl Kind {
    /// Every kind, in the order of their numbers.
    pub const ALL: [Kind; 7] = [
        Kind::Private,
        Kind::File,
        Kind::Shared,
        Kind::Stack,
        Kind::Table,
        Kind::Buffer,
        Kind::Object,
    ];
}

/// The charged pages of each [`Kind`], and what happened, since the group
/// began.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub private: u64,
    pub files: u64,
    pub shared: u64,
    pub stacks: u64,
    pub tables: u64,
    pub buffers: u64,
    pub objects: u64,
    pub reclaimed: Reclaimed,
    pub faults: u64,
    pub major_faults: u64,
}

/// What one CPU counted. A page may be charged on one and given back on
/// another, so only the sum over all of them means something.
#[derive(Default)]
#[repr(align(64))]
struct Counts {
    pages: [AtomicU64; Kind::ALL.len()],
    reclaimed: Reclaims,
    faults: AtomicU64,
    major_faults: AtomicU64,
}

/// The pages charged to a group and to those below it. `owner` is what its
/// user knows it by.
///
/// A page stays charged to the group it was first used in, and the account
/// of a group that is gone stays until the last of them is free. The call
/// that finds neither pages nor the group left says so, exactly once.
pub struct Account<T> {
    pub owner: T,
    parent: Option<Arc<Account<T>>>,
    /// The charged pages in memory, those in swap above them, and
    /// [`LIVE`].
    pages: AtomicU64,
    /// The most that were charged at once: ever, and since
    /// [`Account::restart_peak`].
    peak: AtomicU64,
    recent_peak: AtomicU64,
    max: AtomicU64,
    high: AtomicU64,
    /// What `memory.min` and `memory.low` say.
    pub(super) min: Claim,
    pub(super) low: Claim,
    /// The most pages in swap, and the most that ever were.
    swap_max: AtomicU64,
    swap_peak: AtomicU64,
    /// How often a page could not go to swap for `swap_max` here, and for
    /// any reason.
    swap_events: [AtomicU64; 2],
    cpus: Box<[Counts]>,
}

/// What an account counted that its pages do not say, on its way to another
/// kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counted {
    pub peak: u64,
    pub recent_peak: u64,
    pub swap_peak: u64,
    /// How often each [`SwapEvent`] happened.
    pub swap_events: [u64; 2],
    pub reclaimed: Reclaimed,
    pub faults: u64,
    pub major_faults: u64,
}

/// Why a page of a group did not go to swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapEvent {
    /// The group or one above it has as many as it may.
    Max,
    /// The page stayed in memory.
    Fail,
}

impl<T> Drop for Account<T> {
    /// The accounts above go one after the other, not one within the other:
    /// groups have no greatest depth.
    fn drop(&mut self) {
        let mut next = self.parent.take();
        while let Some(above) = next {
            next = Arc::into_inner(above).and_then(|mut above| above.parent.take());
        }
    }
}

impl<T> Account<T> {
    /// An account below `parent`, for a machine with `cpus` CPUs.
    pub fn new(owner: T, parent: Option<Arc<Account<T>>>, cpus: usize) -> Arc<Account<T>> {
        Arc::new(Account {
            owner,
            parent,
            pages: AtomicU64::new(LIVE),
            peak: AtomicU64::new(0),
            recent_peak: AtomicU64::new(0),
            max: AtomicU64::new(NO_LIMIT),
            high: AtomicU64::new(NO_LIMIT),
            min: Claim::default(),
            low: Claim::default(),
            swap_max: AtomicU64::new(NO_LIMIT),
            swap_peak: AtomicU64::new(0),
            swap_events: [const { AtomicU64::new(0) }; 2],
            cpus: (0..cpus).map(|_| Counts::default()).collect(),
        })
    }

    /// The account and every one above it.
    pub fn upward(&self) -> impl Iterator<Item = &Account<T>> {
        iter::successors(Some(self), |account| account.parent.as_deref())
    }

    /// Whether the account is `above` or somewhere below it.
    pub fn is_within(&self, above: &Account<T>) -> bool {
        self.upward().any(|account| core::ptr::eq(account, above))
    }

    pub fn configure(&self, settings: Settings) {
        self.max.store(settings.max, Ordering::Relaxed);
        self.high.store(settings.high, Ordering::Relaxed);
        self.swap_max.store(settings.swap_max, Ordering::Relaxed);
        self.claim(settings.min, settings.low);
    }

    /// The charged pages, with those that CPUs hold in stock.
    pub fn pages(&self) -> u64 {
        self.pages.load(Ordering::Relaxed) & MEMORY
    }

    /// The pages in swap that are charged here.
    pub fn swap(&self) -> u64 {
        (self.pages.load(Ordering::Relaxed) & SWAP) >> SWAP_SHIFT
    }

    pub fn swap_max(&self) -> u64 {
        self.swap_max.load(Ordering::Relaxed)
    }

    pub fn swap_peak(&self) -> u64 {
        self.swap_peak.load(Ordering::Relaxed)
    }

    /// How often `event` happened here.
    pub fn swap_events(&self, event: SwapEvent) -> u64 {
        self.swap_events[event as usize].load(Ordering::Relaxed)
    }

    /// Counts that a page charged here did not go to swap, for `event`.
    pub fn count_swap(&self, event: SwapEvent) {
        self.swap_events[event as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Charges a page in swap here and above, or nothing: then returns the
    /// first account whose limit is in the way.
    pub fn try_charge_swap(&self) -> Result<(), &Account<T>> {
        for account in self.upward() {
            let now = account.pages.fetch_add(SWAP_PAGE, Ordering::Relaxed) + SWAP_PAGE;
            let now = (now & SWAP) >> SWAP_SHIFT;
            if now > account.swap_max() || now == MOST_SWAP {
                for charged in self.upward() {
                    charged.pages.fetch_sub(SWAP_PAGE, Ordering::Relaxed);
                    if core::ptr::eq(charged, account) {
                        account.count_swap(SwapEvent::Max);
                        return Err(account);
                    }
                }
            }
            if now > account.swap_peak.load(Ordering::Relaxed) {
                account.swap_peak.fetch_max(now, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    /// Charges `pages` that are in swap already, whatever the limits.
    pub fn charge_swap(&self, pages: u64) {
        for account in self.upward() {
            let more = pages << SWAP_SHIFT;
            let now = account.pages.fetch_add(more, Ordering::Relaxed) + more;
            let now = (now & SWAP) >> SWAP_SHIFT;
            account.swap_peak.fetch_max(now, Ordering::Relaxed);
        }
    }

    /// Gives a page in swap back, and has `gone` let go of each account
    /// that nothing uses any more.
    pub fn uncharge_swap(&self, mut gone: impl FnMut(&Account<T>)) {
        for account in self.upward() {
            if account.pages.fetch_sub(SWAP_PAGE, Ordering::AcqRel) == SWAP_PAGE {
                gone(account);
            }
        }
    }

    pub fn max(&self) -> u64 {
        self.max.load(Ordering::Relaxed)
    }

    pub fn high(&self) -> u64 {
        self.high.load(Ordering::Relaxed)
    }

    /// Sets what `memory.min` and `memory.low` say.
    fn claim(&self, min: u64, low: u64) {
        self.min.set(min);
        self.low.set(low);
        self.count_claims(self.pages());
    }

    /// Notes for the account above what the group uses of its claims at
    /// `usage`, which only counts for a group that has any.
    #[inline]
    fn use_claims(&self, usage: impl FnOnce() -> u64) {
        if !(self.min.is_idle() && self.low.is_idle()) {
            self.count_claims(usage());
        }
    }

    #[cold]
    fn count_claims(&self, usage: u64) {
        let above = self.parent.as_deref();
        self.min.count(usage, above.map(|above| &above.min));
        self.low.count(usage, above.map(|above| &above.low));
    }

    pub fn peak(&self) -> u64 {
        self.peak.load(Ordering::Relaxed)
    }

    /// The most that were charged at once since [`Account::restart_peak`].
    pub fn recent_peak(&self) -> u64 {
        self.recent_peak.load(Ordering::Relaxed)
    }

    /// Looks for the most charged pages again, from now on. Returns how many
    /// there are, and the most until now.
    pub fn restart_peak(&self) -> (u64, u64) {
        let pages = self.pages();
        (pages, self.recent_peak.swap(pages, Ordering::Relaxed))
    }

    pub fn counted(&self) -> Counted {
        let tally = self.tally();
        Counted {
            peak: self.peak(),
            recent_peak: self.recent_peak(),
            swap_peak: self.swap_peak(),
            swap_events: [SwapEvent::Max, SwapEvent::Fail].map(|event| self.swap_events(event)),
            reclaimed: tally.reclaimed,
            faults: tally.faults,
            major_faults: tally.major_faults,
        }
    }

    /// Goes on from what the account `counted` under another kernel, which is
    /// for one that is new.
    pub fn go_on(&self, counted: Counted) {
        let Counted {
            peak,
            recent_peak,
            swap_peak,
            swap_events,
            reclaimed,
            faults,
            major_faults,
        } = counted;
        self.peak.store(peak, Ordering::Relaxed);
        self.recent_peak.store(recent_peak, Ordering::Relaxed);
        self.swap_peak.store(swap_peak, Ordering::Relaxed);
        for (count, events) in self.swap_events.iter().zip(swap_events) {
            count.store(events, Ordering::Relaxed);
        }
        // Only the sum over all CPUs means something.
        let first = &self.cpus[0];
        first.reclaimed.go_on(reclaimed);
        first.faults.store(faults, Ordering::Relaxed);
        first.major_faults.store(major_faults, Ordering::Relaxed);
    }

    /// How many pages fit below the limits here and above.
    pub fn room(&self) -> u64 {
        let room = |account: &Account<T>| account.max().saturating_sub(account.pages());
        self.upward().map(room).min().unwrap_or(u64::MAX)
    }

    /// Charges `pages` here and above, or nothing: then returns the first
    /// account whose limit is in the way. The group must not go meanwhile.
    pub fn try_charge(&self, pages: u64) -> Result<(), &Account<T>> {
        for account in self.upward() {
            let now = (account.pages.fetch_add(pages, Ordering::Relaxed) + pages) & MEMORY;
            if now > account.max() {
                for charged in self.upward() {
                    let before = charged.pages.fetch_sub(pages, Ordering::Relaxed);
                    charged.use_claims(|| (before - pages) & MEMORY);
                    if core::ptr::eq(charged, account) {
                        return Err(account);
                    }
                }
            }
            account.use_claims(|| now);
            account.reached(now);
        }
        Ok(())
    }

    /// Charges `pages` here and above, whatever the limits.
    pub fn charge(&self, pages: u64) {
        for account in self.upward() {
            let now = (account.pages.fetch_add(pages, Ordering::Relaxed) + pages) & MEMORY;
            account.use_claims(|| now);
            account.reached(now);
        }
    }

    fn reached(&self, now: u64) {
        for peak in [&self.peak, &self.recent_peak] {
            if now > peak.load(Ordering::Relaxed) {
                peak.fetch_max(now, Ordering::Relaxed);
            }
        }
    }

    /// Gives `pages` back, and has `gone` let go of each account that
    /// nothing uses any more.
    pub fn uncharge(&self, pages: u64, mut gone: impl FnMut(&Account<T>)) {
        for account in self.upward() {
            // Before the pages are given back, as the account may go with them.
            account.use_claims(|| account.pages().saturating_sub(pages));
            if account.give_back(pages) {
                gone(account);
            }
        }
    }

    /// Gives `pages` back here alone. Returns whether nothing uses the
    /// account any more.
    pub(super) fn give_back(&self, pages: u64) -> bool {
        let is_over = self.pages.fetch_sub(pages, Ordering::AcqRel) == pages;
        if is_over {
            self.leave();
        }
        is_over
    }

    /// Takes back what the account above still counts of the claims of this
    /// one, which nothing uses any more: a CPU that read them before
    /// [`Account::retire`] may have noted their use after it.
    fn leave(&self) {
        self.count_claims(0);
    }

    /// Ends the account of a group that is gone. Returns whether nothing
    /// uses it any more; else [`Account::uncharge`] tells.
    pub fn retire(&self) -> bool {
        self.claim(0, 0);
        let is_over = self.pages.fetch_and(!LIVE, Ordering::AcqRel) == LIVE;
        if is_over {
            self.leave();
        }
        is_over
    }

    /// Counts `pages` of `kind` that `cpu` took from the charged ones.
    pub fn add(&self, cpu: usize, kind: Kind, pages: u64) {
        for account in self.upward() {
            account.cpus[cpu].pages[kind as usize].fetch_add(pages, Ordering::Relaxed);
        }
    }

    /// Counts `pages` of `kind` that became free on `cpu`.
    pub fn remove(&self, cpu: usize, kind: Kind, pages: u64) {
        for account in self.upward() {
            account.cpus[cpu].pages[kind as usize].fetch_sub(pages, Ordering::Relaxed);
        }
    }

    /// Counts a page fault on `cpu`.
    pub fn faulted(&self, cpu: usize) {
        for account in self.upward() {
            account.cpus[cpu].faults.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Counts a page fault on `cpu` that read from a disk.
    pub fn read(&self, cpu: usize) {
        for account in self.upward() {
            account.cpus[cpu]
                .major_faults
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Counts on `cpu` what `by` did with pages charged here.
    pub fn reclaimed(&self, cpu: usize, by: Reclaimer, looks: Looks) {
        for account in self.upward() {
            account.cpus[cpu].reclaimed.add(by, looks);
        }
    }

    pub fn tally(&self) -> Tally {
        let sum = |count: fn(&Counts) -> &AtomicU64| {
            let counts = self.cpus.iter().map(count);
            counts.fold(0u64, |sum, count| {
                sum.wrapping_add(count.load(Ordering::Relaxed))
            })
        };
        // The sum of one moment may miss a page that another CPU counted.
        let pages = |kind: Kind| {
            let counts = self.cpus.iter().map(|cpu| &cpu.pages[kind as usize]);
            let sum = counts.fold(0u64, |sum, count| {
                sum.wrapping_add(count.load(Ordering::Relaxed))
            });
            (sum as i64).max(0) as u64
        };
        Tally {
            private: pages(Kind::Private),
            files: pages(Kind::File),
            shared: pages(Kind::Shared),
            stacks: pages(Kind::Stack),
            tables: pages(Kind::Table),
            buffers: pages(Kind::Buffer),
            objects: pages(Kind::Object),
            reclaimed: Reclaims::sum(self.cpus.iter().map(|cpu| &cpu.reclaimed)),
            faults: sum(|cpu| &cpu.faults),
            major_faults: sum(|cpu| &cpu.major_faults),
        }
    }
}
