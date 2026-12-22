//! Where an open file is read and written next, and whose turn it is.

use alloc::sync::Arc;
use core::ops::Deref;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, Ordering};

use crate::{OpenFile, Result, SleepyGuard, SleepyMutex};

/// The offset of an open file. A call holds it from where it reads it to
/// where it moves it, so that no two calls get the same bytes. That may take as
/// long as a disk or a server likes, so who only looks does not wait for it.
#[derive(Default)]
pub(crate) struct Position {
    at: AtomicU64,
    /// Whether the call that uses the file is the only one that can, and
    /// needs no lock: see [`ForCall`].
    alone: AtomicBool,
    turn: SleepyMutex<()>,
}

impl Position {
    /// `EINTR` once the caller is killed while it waits.
    #[inline]
    pub fn hold(&self) -> Result<Held<'_>> {
        // Acquire: with `false` comes the offset that the lone call left.
        let turn = match self.alone.load(Ordering::Acquire) {
            true => None,
            false => Some(self.turn.lock_killable()?),
        };
        Ok(Held {
            at: &self.at,
            _turn: turn,
        })
    }

    #[inline]
    pub fn get(&self) -> u64 {
        self.at.load(Ordering::Relaxed)
    }
}

/// The offset of an open file, held.
pub(crate) struct Held<'a> {
    at: &'a AtomicU64,
    _turn: Option<SleepyGuard<'a, ()>>,
}

impl Held<'_> {
    #[inline]
    pub fn get(&self) -> u64 {
        self.at.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn set(&self, at: u64) {
        self.at.store(at, Ordering::Relaxed);
    }

    #[inline]
    pub fn advance(&self, by: usize) {
        self.set(self.get() + by as u64);
    }
}

/// An open file for the length of one call, by the thread whose descriptor
/// it is.
///
/// A thread that shares neither its table nor the description finds nobody
/// else at the offset, so its call goes without the lock. That stays true
/// until the call is over: only the thread itself could pass the descriptor
/// on. The exception is `pidfd_getfd` from another process at that very time,
/// whose first calls may then get the bytes this one gets, as on Linux.
pub struct ForCall {
    file: Arc<OpenFile>,
    alone: bool,
}

impl ForCall {
    /// `alone` is whether the caller's table and this have the only
    /// references to `file`, and the caller the only one to the table.
    #[inline]
    pub(crate) fn new(file: Arc<OpenFile>, alone: bool) -> ForCall {
        if alone {
            // What the last other user did to the offset comes before the end
            // of its reference, which the caller saw.
            fence(Ordering::Acquire);
            file.offset.alone.store(true, Ordering::Relaxed);
        }
        ForCall { file, alone }
    }
}

impl Deref for ForCall {
    type Target = OpenFile;

    #[inline]
    fn deref(&self) -> &OpenFile {
        &self.file
    }
}

impl Drop for ForCall {
    #[inline]
    fn drop(&mut self) {
        if self.alone {
            self.file.offset.alone.store(false, Ordering::Release);
        }
    }
}
