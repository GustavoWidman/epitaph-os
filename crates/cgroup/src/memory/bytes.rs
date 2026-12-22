//! The bytes of charged pages, which pay for objects smaller than a page.
//!
//! An object keeps the number of its account. What the pages of an account
//! have beside its objects is with the CPUs, as [`Bytes`], or [`Loose`].

use core::sync::atomic::{AtomicU32, Ordering};

use super::PAGE;

const BYTES: u32 = PAGE as u32;
/// With this many ahead a CPU gives half of them back.
const MOST: u32 = 4 * BYTES;

/// What one CPU has ahead of the pages of one account, which it goes by a
/// number other than 0 here. Only that CPU changes it, one change at a time.
/// Another may look at whose they are.
#[derive(Debug, Default)]
pub struct Bytes {
    account: AtomicU32,
    left: AtomicU32,
}

impl Bytes {
    pub const fn new() -> Bytes {
        Bytes {
            account: AtomicU32::new(0),
            left: AtomicU32::new(0),
        }
    }

    /// The account that the bytes are of, or 0 if there never were any.
    pub fn account(&self) -> u32 {
        self.account.load(Ordering::Relaxed)
    }

    fn set(&self, account: u32, left: u32) {
        self.account.store(account, Ordering::Relaxed);
        self.left.store(left, Ordering::Relaxed);
    }

    /// Takes `size` bytes of `account`; `false`, and none, if there are not
    /// as many.
    #[inline(always)]
    pub fn take(&self, account: u32, size: u32) -> bool {
        let left = self.left.load(Ordering::Relaxed);
        let is_enough = self.account() == account && left >= size;
        if is_enough {
            self.left.store(left - size, Ordering::Relaxed);
        }
        is_enough
    }

    /// Takes `size` bytes, less than a page, of a page more that was charged
    /// to `account`. Returns what was here of another account and is to
    /// become [`Loose`].
    pub fn take_of_page(&self, account: u32, size: u32) -> Option<(u32, u32)> {
        let (before, left) = (self.account(), self.left.load(Ordering::Relaxed));
        let own = if before == account { left } else { 0 };
        self.set(account, own + BYTES - size);
        (before != account && left > 0).then_some((before, left))
    }

    /// Puts back `size` bytes of `account` that an object had, and returns
    /// how many pages to give back to it. `None` if the bytes here are of
    /// another account, and those of the object are to become [`Loose`].
    #[inline(always)]
    pub fn put(&self, account: u32, size: u32) -> Option<u32> {
        if self.account() != account {
            return None;
        }
        let left = self.left.load(Ordering::Relaxed) + size;
        let pages = if left < MOST { 0 } else { MOST / BYTES / 2 };
        self.left.store(left - pages * BYTES, Ordering::Relaxed);
        Some(pages)
    }

    /// Takes everything out, which is to become [`Loose`].
    pub fn empty(&self) -> Option<(u32, u32)> {
        let (account, left) = (self.account(), self.left.load(Ordering::Relaxed));
        self.set(0, 0);
        (left > 0).then_some((account, left))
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
