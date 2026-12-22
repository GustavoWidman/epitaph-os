//! What `memory.min` and `memory.low` keep from being taken back.
//!
//! A group's protection is what it claims, but no more than the group above
//! it has. If the groups below one use more of their claims than it has, each
//! gets a part by what it uses of its claim. If they use less, the rest
//! protects, with `memory_recursiveprot`, what they use beyond their claims,
//! by how much that is.
//!
//! Each account keeps what those right below it use of their claims, so what
//! a group has takes a walk up from it, and neither one over all groups nor
//! memory: pages are also taken back where none can be had.

use core::{
    cell::Cell,
    sync::atomic::{AtomicU64, Ordering},
};

use super::Account;

/// A claim to memory: `memory.min` or `memory.low` of one group.
#[derive(Default)]
pub(super) struct Claim {
    /// What the file says, in pages.
    pages: AtomicU64,
    /// What the group uses of it, as counted in `below` of the account above.
    used: AtomicU64,
    /// What the groups right below use of theirs.
    below: AtomicU64,
}

impl Claim {
    pub(super) fn get(&self) -> u64 {
        self.pages.load(Ordering::Relaxed)
    }

    pub(super) fn set(&self, pages: u64) {
        self.pages.store(pages, Ordering::Relaxed);
    }

    /// Whether there is nothing to count while the group's use changes.
    #[inline]
    pub(super) fn is_idle(&self) -> bool {
        self.pages.load(Ordering::Relaxed) | self.used.load(Ordering::Relaxed) == 0
    }

    /// Notes that the group uses `usage`, for `above`. Two CPUs may do so in
    /// the wrong order, which the next one puts right.
    pub(super) fn count(&self, usage: u64, above: Option<&Claim>) {
        self.note(usage.min(self.get()), above);
    }

    /// Notes that the group uses `used` of the claim, for `above`.
    pub(super) fn note(&self, used: u64, above: Option<&Claim>) {
        if used == self.used.load(Ordering::Relaxed) {
            return;
        }
        let before = self.used.swap(used, Ordering::Relaxed);
        if let Some(above) = above {
            let more = used.wrapping_sub(before);
            above.below.fetch_add(more, Ordering::Relaxed);
        }
    }

    fn below(&self) -> u64 {
        // The sum may be short of a change that another CPU is about to add.
        (self.below.load(Ordering::Relaxed) as i64).max(0) as u64
    }
}

/// How far memory is taken back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Depth {
    /// What `memory.low` protects stays.
    Low,
    /// Only what `memory.min` protects stays, as nothing else is left.
    Min,
}

/// The pages of a group that may go before it is down to what is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spare {
    pub above_low: u64,
    pub above_min: u64,
}

impl Spare {
    const ALL: Spare = Spare {
        above_low: u64::MAX,
        above_min: u64::MAX,
    };
}

/// How many levels below the one that is short of memory have a protection of
/// their own. Groups further down are protected together, as the one of the
/// last level that they are in.
const LEVELS: usize = 32;

impl<T> Account<T> {
    /// What may be taken of the group for a shortage of `target` or, without
    /// one, of the machine. The claims of `target` itself do not count, as
    /// they hold against others. `recursive` is `memory_recursiveprot`.
    pub fn spare(&self, target: Option<&Account<T>>, recursive: bool) -> Spare {
        let is_target = |account: &Account<T>| target.is_some_and(|it| core::ptr::eq(it, account));
        let mut path = [None; LEVELS];
        let mut depth = 0;
        for account in self.upward().take_while(|account| !is_target(account)) {
            path[depth % LEVELS] = Some(account);
            depth += 1;
        }
        // Right below the target a claim holds as it is, and where there is
        // none nobody further down has one.
        let mut above: Option<(&Account<T>, u64, u64)> = None;
        for level in (depth.saturating_sub(LEVELS)..depth).rev() {
            let account = path[level % LEVELS].expect("the path is that long");
            let (min, low) = (account.min.get(), account.low.get());
            let (min, low) = match above {
                None => (min, low),
                Some((parent, above_min, above_low)) => {
                    let part = |claim, above, below| Part {
                        usage: account.pages(),
                        above_usage: parent.pages(),
                        claim,
                        above,
                        below,
                        recursive,
                    };
                    (
                        part(min, above_min, parent.min.below()).effective(),
                        part(low, above_low, parent.low.below()).effective(),
                    )
                }
            };
            if min | low == 0 {
                return Spare::ALL;
            }
            above = Some((account, min, low));
        }
        let Some((account, min, low)) = above else {
            return Spare::ALL;
        };
        let usage = account.pages();
        Spare {
            above_low: usage.saturating_sub(low.max(min)),
            above_min: usage.saturating_sub(min),
        }
    }
}

/// What decides on the protection of one group from that of the one above it.
struct Part {
    usage: u64,
    above_usage: u64,
    claim: u64,
    /// The protection of the group above.
    above: u64,
    /// What it and those beside it use of their claims.
    below: u64,
    recursive: bool,
}

impl Part {
    fn effective(&self) -> u64 {
        let part = |of: u64, part: u64, whole: u64| {
            (u128::from(of) * u128::from(part) / u128::from(whole)) as u64
        };
        let protected = self.usage.min(self.claim);
        if self.below > self.above {
            return part(self.above, protected, self.below).min(protected);
        }
        // The numbers are not of one moment, so that a part may come out
        // larger than the whole.
        let open = self.above_usage.saturating_sub(self.below);
        if !self.recursive || open == 0 {
            return protected;
        }
        let beyond = part(self.above - self.below, self.usage - protected, open);
        (protected + beyond).min(self.usage).min(self.above)
    }
}

/// How many groups may give up what `memory.low` protects in one pass; where
/// there are more, the rest wait for the next.
const BREACHED: usize = 16;

/// Decides page by page what goes in one pass over them for a shortage of
/// `target`, or of the machine. It knows each account by a number that its
/// user has for it and never uses again, as the account may go once its last
/// page did.
pub struct Protection<'a, T> {
    target: Option<&'a Account<T>>,
    recursive: bool,
    depth: Cell<Depth>,
    /// Whether a page stayed for `memory.low` alone.
    held_low: Cell<bool>,
    /// What is left to take of the group of the page before, as pages of one
    /// group come in a row.
    last: Cell<Option<(u64, Spare)>>,
    breached: Cell<([u64; BREACHED], usize)>,
}

impl<'a, T> Protection<'a, T> {
    pub fn new(target: Option<&'a Account<T>>, recursive: bool) -> Protection<'a, T> {
        Protection {
            target,
            recursive,
            depth: Cell::new(Depth::Low),
            held_low: Cell::new(false),
            last: Cell::new(None),
            breached: Cell::new(([0; BREACHED], 0)),
        }
    }

    /// One that begins anew as deep as this one is.
    pub fn again(&self) -> Protection<'a, T> {
        let again = Protection::new(self.target, self.recursive);
        again.depth.set(self.depth.get());
        again
    }

    /// Whether something stayed for `memory.low` alone, which
    /// [`Protection::deepen`] would find.
    pub fn may_deepen(&self) -> bool {
        self.depth.get() == Depth::Low && self.held_low.get()
    }

    /// Goes on to what `memory.low` protects. `false` if that would find
    /// nothing more.
    pub fn deepen(&self) -> bool {
        let more = self.may_deepen();
        if more {
            self.depth.set(Depth::Min);
        }
        more
    }

    /// The accounts that gave up what `memory.low` protects.
    pub fn breached(&self) -> impl Iterator<Item = u64> {
        let (breached, len) = self.breached.get();
        breached.into_iter().take(len)
    }

    fn spare(&self, number: u64, account: &Account<T>) -> Spare {
        if let Some((last, spare)) = self.last.get() {
            if last == number {
                return spare;
            }
        }
        let spare = account.spare(self.target, self.recursive);
        self.last.set(Some((number, spare)));
        spare
    }

    /// Whether a page of `account`, which is `number`, may go.
    pub fn may_take(&self, number: u64, account: &Account<T>) -> bool {
        let spare = self.spare(number, account);
        if spare.above_low > 0 {
            return true;
        }
        if spare.above_min == 0 {
            return false;
        }
        if self.depth.get() == Depth::Low {
            self.held_low.set(true);
            return false;
        }
        let (breached, len) = self.breached.get();
        len < BREACHED || breached.contains(&number)
    }

    /// Counts that a page of `account`, which is `number`, goes.
    pub fn take(&self, number: u64, account: &Account<T>) {
        let Spare {
            above_low,
            above_min,
        } = self.spare(number, account);
        if above_low == 0 {
            let (mut breached, len) = self.breached.get();
            if len < BREACHED && !breached[..len].contains(&number) {
                breached[len] = number;
                self.breached.set((breached, len + 1));
            }
        }
        let less = |pages: u64| match pages {
            u64::MAX => pages,
            pages => pages.saturating_sub(1),
        };
        let spare = Spare {
            above_low: less(above_low),
            above_min: less(above_min),
        };
        self.last.set(Some((number, spare)));
    }
}
