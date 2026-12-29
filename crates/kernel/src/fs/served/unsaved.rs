//! The files of a mount with changes that their server does not have.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    ops::Bound,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use abi::Errno;
use vfs::spans;

use super::{
    file::{let_go_if_clean, Served},
    turns::wait_for_changes,
};
use crate::{cgroup::memory, fs::caches, poll::Head, process::signal, sched, sync::SpinLock};

type Result<T> = core::result::Result<T, Errno>;

/// How many files are written back at a time. There can be very many, so that
/// a list of all takes memory that may be short. One of so many takes less
/// than a page.
const FILES_AT_ONCE: usize = 64;

/// What a mount knows of pages that its server does not have.
pub struct Unsaved<F: Served> {
    pub(super) pages: AtomicUsize,
    /// How many times a page changed since writers last had all of them sent.
    pub(super) fresh: AtomicUsize,
    /// The files that have some, by address, and those that had some while a
    /// [`Unsaved::sync`] is under way.
    pub(super) files: SpinLock<BTreeMap<usize, Entry<F>>>,
    /// How many of these there are. Changes with `files` locked.
    pub(super) syncs: AtomicUsize,
    /// Announces that there are fewer.
    pub(super) room: Head,
    /// They are to be written soon.
    is_urgent: AtomicBool,
    /// Has somebody look whether files are to be written.
    pub(super) wake: fn(),
    server: ServedFrom,
}

/// Where the server of a mount runs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ServedFrom {
    /// On this machine, whose memory it needs to answer.
    Here,
    Elsewhere,
}

/// A file with changed pages.
pub(super) struct Entry<F: Served> {
    /// The open file that they go to the server through. It is there whenever
    /// a page of the file is dirty or on its way, and `None` once the server
    /// has them all.
    pub through: Option<Arc<F::Open>>,
    pub file: Arc<F>,
}

impl<F: Served> Unsaved<F> {
    pub fn new(wake: fn(), server: ServedFrom) -> Unsaved<F> {
        Unsaved {
            pages: AtomicUsize::new(0),
            fresh: AtomicUsize::new(0),
            files: SpinLock::new(BTreeMap::new()),
            syncs: AtomicUsize::new(0),
            room: Head::new(),
            is_urgent: AtomicBool::new(false),
            wake,
            server,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.files.lock().is_empty()
    }

    /// How many pages the server does not have.
    pub fn owed(&self) -> usize {
        self.pages.load(Ordering::Relaxed)
    }

    /// Has what changed written without the usual wait. Waits for nothing.
    pub(super) fn write_soon(&self) {
        self.is_urgent.store(true, Ordering::Release);
        (self.wake)();
    }

    pub fn takes_urgent(&self) -> bool {
        self.is_urgent.swap(false, Ordering::AcqRel)
    }

    /// The next few files that have some, after the one at the address
    /// `last`, which goes on. None at the end.
    fn files_after(&self, last: &mut usize) -> Vec<Arc<F>> {
        let files = self.files.lock();
        let later = files.range((Bound::Excluded(*last), Bound::Unbounded));
        let few = later.take(FILES_AT_ONCE).map(|(&address, entry)| {
            *last = address;
            entry.file.clone()
        });
        few.collect()
    }

    /// Calls `visit` with a few files that have some at a time, with no lock
    /// held, until it fails.
    fn each_few(&self, mut visit: impl FnMut(&[Arc<F>]) -> Result<()>) -> Result<()> {
        let mut last = 0;
        loop {
            let files = self.files_after(&mut last);
            if files.is_empty() {
                return Ok(());
            }
            visit(&files)?;
        }
    }

    /// Has the files stay that are clean from now on, until the result goes.
    fn keep(&self) -> Kept<'_, F> {
        let _files = self.files.lock();
        self.syncs.fetch_add(1, Ordering::Relaxed);
        Kept(self)
    }

    /// Calls `visit` with every file that has some, with no lock held.
    pub fn each(&self, visit: impl Fn(&Arc<F>)) {
        let _ = self.each_few(|files| {
            files.iter().for_each(&visit);
            Ok(())
        });
    }

    /// Writes back whatever changed with `save`, which waits for the server,
    /// until it `is_over` or the caller is to end. A file that the server
    /// refuses keeps no other from getting there. The first error is the
    /// result.
    pub fn sync(
        &self,
        save: impl Fn(&Arc<F>) -> Result<()>,
        is_over: impl Fn() -> bool,
    ) -> Result<()> {
        // A file whose pages get there before its turn comes below still has
        // its times to save.
        let _kept = self.keep();
        self.each(|file| _ = file.start_write_back());
        let task = sched::current();
        let gives_up = || task.user().is_some_and(signal::gives_up);
        let mut result = Ok(());
        let _ = self.each_few(|files| {
            files.iter().try_for_each(|file| {
                result = result.and(save(file));
                match gives_up() || is_over() {
                    true => Err(Errno::EINTR),
                    false => Ok(()),
                }
            })
        });
        result
    }

    /// Has somebody who changes pages wait while the server owes too many.
    /// `write_back` starts to write back whatever changed, which happens before
    /// that, a batch at a time. The caller holds nothing that the server could
    /// need.
    pub fn wait_for_room(&self, write_back: impl Fn()) -> Result<()> {
        let most = caches::dirty_thresholds().most as u64;
        let others = match self.server {
            ServedFrom::Here => None,
            ServedFrom::Elsewhere => {
                let all = super::data::dirty_pages() + super::data::writeback_pages();
                Some(all.saturating_sub(self.owed()) as u64)
            }
        };
        let most = spans::allowance(most, others, memory::least_limit()) as usize;
        let send = || {
            self.fresh.store(0, Ordering::Relaxed);
            write_back();
        };
        let batch = spans::batch(most as u64) as usize;
        if self.owed() > most / 2 && self.fresh.load(Ordering::Relaxed) >= batch {
            send();
        }
        wait_for_changes(&self.room, || {
            if self.owed() <= most {
                return Some(());
            }
            // Others may have changed more since.
            send();
            None
        })
    }
}

/// See [`Unsaved::keep`].
struct Kept<'a, F: Served>(&'a Unsaved<F>);

impl<F: Served> Drop for Kept<'_, F> {
    fn drop(&mut self) {
        let is_last = {
            let _files = self.0.files.lock();
            self.0.syncs.fetch_sub(1, Ordering::Relaxed) == 1
        };
        if is_last {
            self.0.each(let_go_if_clean);
        }
    }
}
