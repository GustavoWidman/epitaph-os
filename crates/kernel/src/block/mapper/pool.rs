//! The pages that data is encrypted or copied into on its way to a disk.
//!
//! Swap and writeback are what frees memory when it is short, and they may
//! go through here, so each target has some pages of its own from the start.
//! Who takes pages holds none yet, and those that are out come back when the
//! disk is done with them, whatever else happens. So whoever waits gets some.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use vfs::{Page, PAGE_SIZE};

use crate::{
    mm,
    sched::{self, WaitQueue},
    sync::IrqSpinLock,
};

/// The pages a target keeps: 256 KiB.
const RESERVE: usize = 64;
/// The most a target has out: 32 MiB, or a part of the memory.
const MOST: usize = 8192;
const PART: u64 = 64;

pub(super) struct Pool {
    state: IrqSpinLock<State>,
    most: usize,
    returned: WaitQueue,
}

struct State {
    spare: Vec<Page>,
    out: usize,
}

/// Pages of a pool, which go back to it.
pub(super) struct Pages {
    pages: Vec<Page>,
    pool: Arc<Pool>,
}

impl core::ops::Deref for Pages {
    type Target = [Page];

    fn deref(&self) -> &[Page] {
        &self.pages
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        let mut state = self.pool.state.lock();
        state.out -= self.pages.len();
        let room = RESERVE - state.spare.len();
        let rest = self.pages.len().saturating_sub(room);
        state.spare.extend(self.pages.drain(rest..));
        drop(state);
        self.pool.returned.wake_all();
    }
}

impl Pool {
    pub(super) fn new() -> Result<Arc<Pool>, Errno> {
        let mut spare = Vec::with_capacity(RESERVE);
        for _ in 0..RESERVE {
            spare.push(Page::uninit()?);
        }
        let part = mm::stats().total_bytes / PART / PAGE_SIZE as u64;
        Ok(Arc::new(Pool {
            state: IrqSpinLock::new(State { spare, out: 0 }),
            most: MOST.min(part as usize).max(RESERVE),
            returned: WaitQueue::new(),
        }))
    }

    /// Between `least` pages and `want`, with what they last held in them.
    /// Waits while there are fewer. `least` is no more than [`RESERVE`].
    pub(super) fn take(self: &Arc<Self>, least: usize, want: usize) -> Pages {
        loop {
            if let Some(pages) = self.try_take(least, want) {
                return pages;
            }
            let some = || {
                let state = self.state.lock();
                (state.out + least <= self.most && state.spare.len() >= least).then_some(())
            };
            sched::io_wait(|| self.returned.wait_until(some));
        }
    }

    /// What [`Pool::take`] takes, unless it would wait.
    pub(super) fn try_take(self: &Arc<Self>, least: usize, want: usize) -> Option<Pages> {
        let mut pages = Vec::with_capacity(want);
        let want = {
            let mut state = self.state.lock();
            let want = want.min(self.most - state.out);
            let left = state.spare.len().saturating_sub(want);
            pages.extend(state.spare.drain(left..));
            state.out += want;
            want
        };
        while pages.len() < want {
            match Page::uninit() {
                Ok(page) => pages.push(page),
                Err(_) => break,
            }
        }
        self.state.lock().out -= want - pages.len();
        let pages = Pages {
            pages,
            pool: self.clone(),
        };
        (pages.len() >= least).then_some(pages)
    }
}
