//! Whether an area in memory is still worth it.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// How many pages in a row are looked at together.
const PAGES: u32 = 1024;
/// They have to free at least one frame in so many.
const LEAST: u32 = 16;
/// For how long nothing goes to an area that was not worth it.
const REST: u64 = 1_000_000_000;

/// What an area in memory needs for the pages it gets. If that is nearly as much
/// as they had, as for what is compressed already, a machine short of memory gets
/// nowhere with it, however many slots are free.
///
/// Several CPUs may note pages at once. It does not matter to which of two rows
/// one of these counts.
#[derive(Default)]
pub struct Worth {
    pages: AtomicU32,
    /// The frames that the area took for them.
    frames: AtomicU32,
    /// When it is worth a look again, in nanoseconds.
    again: AtomicU64,
}

impl Worth {
    /// Notes that the area took `frames` more frames for a page.
    pub fn note(&self, frames: u32, now: u64) {
        let frames = self.frames.fetch_add(frames, Ordering::Relaxed) + frames;
        if self.pages.fetch_add(1, Ordering::Relaxed) + 1 < PAGES {
            return;
        }
        self.pages.store(0, Ordering::Relaxed);
        self.frames.store(0, Ordering::Relaxed);
        match PAGES.saturating_sub(frames) < PAGES / LEAST {
            true => self.rest(now),
            false => self.again.store(0, Ordering::Relaxed),
        }
    }

    /// Notes that it took no page, or not for enough.
    pub fn rest(&self, now: u64) {
        self.again.store(now + REST, Ordering::Relaxed);
    }

    /// Has the next row of pages say it again.
    pub fn look_again(&self) {
        let all = [&self.pages, &self.frames];
        all.iter()
            .for_each(|count| count.store(0, Ordering::Relaxed));
        self.again.store(0, Ordering::Relaxed);
    }

    pub fn is_spent(&self, now: u64) -> bool {
        now < self.again.load(Ordering::Relaxed)
    }
}
