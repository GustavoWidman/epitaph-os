//! The bytes of charged pages, which pay for objects smaller than a page.
//!
//! An object keeps the number of its account. What the pages of an account
//! have beside its objects is with the CPUs, as [`Bytes`], or [`Loose`].

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::PAGE;

const BYTES: u32 = PAGE as u32;
/// With this many ahead a CPU gives half of them back.
const MOST: u32 = 4 * BYTES;

/// How many accounts a CPU keeps bytes of. A CPU that frees what another one
/// made for another group has two, and one that serves several groups more.
pub const PLACES: usize = 4;

/// How many turns a place was not used for when an account that only gives
/// bytes may take it from another.
const UNUSED: u32 = 32;

/// What one CPU has ahead of the pages of a few accounts, which it goes by
/// numbers other than 0 here. Only that CPU changes it, one change at a time.
/// Others may look at whose the bytes are, and ask for those of an account.
///
/// Of each account a CPU has less than [`MOST`] bytes ahead, so an account has
/// up to 4 pages with each CPU, and a CPU up to 4 times [`PLACES`] of them.
/// They stay charged until the CPU gives them back.
#[derive(Debug, Default)]
#[repr(C, align(64))]
pub struct Bytes {
    /// The place used last.
    last: AtomicU32,
    /// How often another place came to be the last one, or an account had none.
    turns: AtomicU32,
    places: [Place; PLACES],
}

/// The bytes of one account.
#[derive(Debug, Default)]
struct Place {
    /// It changes only when the place goes to another account, so whoever
    /// looks at all places finds each account that has one.
    account: AtomicU32,
    left: AtomicU32,
    /// Whether another CPU asked for the bytes, whosever they are when the
    /// owner looks. The place may go to another account while it is asked for,
    /// and then two CPUs ask for one each: with a number, one could overwrite
    /// that of the other.
    asked: AtomicBool,
    /// [`Bytes::turns`] when it came to be the last one.
    turn: AtomicU32,
}

impl Place {
    const fn new() -> Place {
        Place {
            account: AtomicU32::new(0),
            left: AtomicU32::new(0),
            asked: AtomicBool::new(false),
            turn: AtomicU32::new(0),
        }
    }

    fn account(&self) -> u32 {
        self.account.load(Ordering::Relaxed)
    }

    fn left(&self) -> u32 {
        self.left.load(Ordering::Relaxed)
    }

    /// Gives the place to `account`, with `left` bytes, and returns what was
    /// here of another.
    fn replace(&self, account: u32, left: u32) -> Option<(u32, u32)> {
        let before = (self.account(), self.left());
        self.account.store(account, Ordering::Relaxed);
        self.left.store(left, Ordering::Relaxed);
        (before.1 > 0).then_some(before)
    }
}

impl Bytes {
    pub const fn new() -> Bytes {
        Bytes {
            last: AtomicU32::new(0),
            turns: AtomicU32::new(0),
            places: [const { Place::new() }; PLACES],
        }
    }

    #[inline(always)]
    fn last(&self) -> &Place {
        &self.places[self.last.load(Ordering::Relaxed) as usize % PLACES]
    }

    /// The place of `account`, which is the last one from then on.
    #[inline(always)]
    fn of(&self, account: u32) -> Option<&Place> {
        let last = self.last();
        match last.account() == account {
            true => Some(last),
            false => self.turn_to(account),
        }
    }

    #[inline(never)]
    fn turn_to(&self, account: u32) -> Option<&Place> {
        let at = self
            .places
            .iter()
            .position(|place| place.account() == account)?;
        Some(self.use_place(at))
    }

    fn use_place(&self, at: usize) -> &Place {
        let turn = self.turns.load(Ordering::Relaxed).wrapping_add(1);
        self.turns.store(turn, Ordering::Relaxed);
        self.last.store(at as u32, Ordering::Relaxed);
        self.places[at].turn.store(turn, Ordering::Relaxed);
        &self.places[at]
    }

    /// Whether the place `at` is free, and for how many turns it was not used.
    fn unused(&self, at: usize) -> (bool, u32) {
        let (place, turns) = (&self.places[at], self.turns.load(Ordering::Relaxed));
        let since = turns.wrapping_sub(place.turn.load(Ordering::Relaxed));
        (place.account() == 0, since)
    }

    /// The place for the next account that has none: a free one, or that which
    /// was not used for longest.
    fn next(&self) -> usize {
        (0..PLACES).max_by_key(|&at| self.unused(at)).unwrap_or(0)
    }

    /// Gives `account`, which has no place, the next one with `left` bytes.
    /// Returns what was there.
    fn enter(&self, account: u32, left: u32) -> Option<(u32, u32)> {
        self.use_place(self.next()).replace(account, left)
    }

    /// Whether an account that [`Bytes::put`] found no place of is to have one
    /// with [`Bytes::put_first`]. Not while all places are in use: a CPU that
    /// frees for more accounts in turn than it has places would have each of
    /// them take that of another, which costs more than to add the bytes to
    /// what is [`Loose`].
    pub fn has_room(&self) -> bool {
        let turn = self.turns.load(Ordering::Relaxed).wrapping_add(1);
        self.turns.store(turn, Ordering::Relaxed);
        let (is_free, since) = self.unused(self.next());
        is_free || since > UNUSED
    }

    /// Whether there are bytes of `account`.
    pub fn has(&self, account: u32) -> bool {
        let mut places = self.places.iter();
        places.any(|place| place.account() == account && place.left() > 0)
    }

    /// Takes `size` bytes of `account`; `false`, and none, if there are not
    /// as many.
    #[inline(always)]
    pub fn take(&self, account: u32, size: u32) -> bool {
        let Some(place) = self.of(account) else {
            return false;
        };
        let left = place.left();
        let is_enough = left >= size;
        if is_enough {
            place.left.store(left - size, Ordering::Relaxed);
        }
        is_enough
    }

    /// Takes `size` bytes, less than a page, of a page more that was charged
    /// to `account`. Returns what has to go for that, of another account, and
    /// is to become [`Loose`].
    pub fn take_of_page(&self, account: u32, size: u32) -> Option<(u32, u32)> {
        let more = BYTES - size;
        match self.of(account) {
            Some(place) => {
                place.left.store(place.left() + more, Ordering::Relaxed);
                None
            }
            None => self.enter(account, more),
        }
    }

    /// Puts back `size` bytes of `account` that an object had, and returns
    /// how many pages to give back to it. `None` if the account has no place
    /// here, see [`Bytes::has_room`].
    #[inline(always)]
    pub fn put(&self, account: u32, size: u32) -> Option<u32> {
        let place = self.of(account)?;
        let left = place.left() + size;
        let pages = if left < MOST { 0 } else { MOST / BYTES / 2 };
        place.left.store(left - pages * BYTES, Ordering::Relaxed);
        Some(pages)
    }

    /// Puts `size` bytes, less than [`MOST`], of `account`, which has no place
    /// here, in one. Returns what has to go for that, of another account, and
    /// is to become [`Loose`].
    pub fn put_first(&self, account: u32, size: u32) -> Option<(u32, u32)> {
        self.enter(account, size)
    }

    /// Takes everything of `account` out, which is to become [`Loose`].
    pub fn empty(&self, account: u32) -> Option<(u32, u32)> {
        let mut places = self.places.iter();
        places
            .find(|place| place.account() == account)?
            .replace(0, 0)
    }

    /// Asks the CPU, from another one, for the bytes of the accounts that
    /// `wanted` picks. Returns whether there are any. An account that takes
    /// over such a place meanwhile loses its bytes too.
    pub fn ask(&self, wanted: impl Fn(u32) -> bool) -> bool {
        let mut any = false;
        for place in &self.places {
            let account = place.account();
            if account != 0 && wanted(account) {
                place.asked.store(true, Ordering::Relaxed);
                any = true;
            }
        }
        any
    }

    /// Whether the CPU has yet to give what others asked for.
    pub fn is_asked(&self) -> bool {
        let mut asked = self.places.iter().map(|place| &place.asked);
        asked.any(|asked| asked.load(Ordering::Acquire))
    }

    /// Takes out what others asked for, which `loosen` makes [`Loose`].
    pub fn empty_asked(&self, mut loosen: impl FnMut(u32, u32)) {
        let asked = |place: &&Place| place.asked.load(Ordering::Relaxed);
        for place in self.places.iter().filter(asked) {
            if let Some((account, bytes)) = place.replace(0, 0) {
                loosen(account, bytes);
            }
            // Whoever asks again before this saw an account that is out.
            place.asked.store(false, Ordering::Release);
        }
    }
}

/// The bytes of an account's pages that neither an object nor a CPU has: less
/// than a page.
#[derive(Debug, Default)]
pub struct Loose(AtomicU32);

impl Loose {
    pub const fn new() -> Loose {
        Loose(AtomicU32::new(0))
    }

    /// Adds `bytes`, and returns how many whole pages that makes, which the
    /// caller gives back. The account stays only as long as it has a page, so
    /// after 0 it may be gone.
    pub fn add(&self, bytes: u32) -> u32 {
        let rest = |before: u32| (before + bytes) % BYTES;
        let before = self.0.update(Ordering::AcqRel, Ordering::Relaxed, rest);
        (before + bytes) / BYTES
    }
}
