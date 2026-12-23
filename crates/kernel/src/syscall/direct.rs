//! `O_DIRECT` transfers that a request starts and that end once the disk is
//! done, with no thread waiting in between.

use alloc::{boxed::Box, sync::Arc};
use core::sync::atomic::{AtomicU64, Ordering};

use abi::{Errno, Iovec};
use vfs::{DirectIo, OpenFile, Watcher};

use super::{
    rw::{self, Manner},
    Result,
};
use crate::{cgroup::memory, mm};

/// The longest transfer that is started this way.
const LONGEST: u64 = 1 << 20;
/// The part of the memory that the transfers under way may take together.
const SHARE: u64 = 32;

/// The bytes of every transfer under way.
static UNDER_WAY: AtomicU64 = AtomicU64::new(0);

/// The memory of one transfer, counted in [`UNDER_WAY`].
struct Room(u64);

impl Room {
    fn take(len: u64) -> Option<Room> {
        let before = UNDER_WAY.fetch_add(len, Ordering::Relaxed);
        let room = Room(len);
        (before + len <= mm::stats().total_bytes / SHARE).then_some(room)
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        UNDER_WAY.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// A transfer between a file's disk and memory of the kernel's.
pub(crate) struct Direct {
    io: Box<dyn DirectIo>,
    is_write: bool,
    _room: Room,
}

impl Direct {
    /// Starts to read `file` at `offset` into `vectors`. `None` if only a
    /// call that waits can do it.
    pub fn read(file: &OpenFile, offset: i64, vectors: &[Iovec]) -> Result<Option<Direct>> {
        Direct::start(file, vectors, false, |len| {
            file.start_direct_read(offset, len)
        })
    }

    /// Starts to write `vectors` to `file` at `offset`, as `manner` says.
    /// `None` if only a call that waits can do it, as for one that has to be
    /// atomic, which [`rw::write_vectors`] checks.
    pub fn write(
        file: &OpenFile,
        offset: i64,
        manner: Manner,
        vectors: &[Iovec],
    ) -> Result<Option<Direct>> {
        if manner.atomic {
            return Ok(None);
        }
        Direct::start(file, vectors, true, |len| {
            if rw::write_room(file, Some(offset), len as u64)? < len as u64 {
                return Ok(None);
            }
            memory::check()?;
            rw::shed_privileges(file)?;
            let mut source = rw::Cursor::new(vectors);
            file.start_direct_write(
                manner.flags,
                offset,
                len,
                &mut |whole| match source.take(whole) == whole.len() {
                    true => Ok(()),
                    false => Err(Errno::EFAULT),
                },
            )
        })
    }

    fn start(
        file: &OpenFile,
        vectors: &[Iovec],
        is_write: bool,
        start: impl FnOnce(usize) -> Result<Option<Box<dyn DirectIo>>>,
    ) -> Result<Option<Direct>> {
        if file.direct_alignment().is_none() {
            return Ok(None);
        }
        rw::check_direct_vectors(file, vectors)?;
        let len = rw::total(vectors);
        let Some(room) = Some(len)
            .filter(|&len| (1..=LONGEST).contains(&len))
            .and_then(Room::take)
        else {
            return Ok(None);
        };
        match start(len as usize) {
            Ok(io) => Ok(io.map(|io| Direct {
                io,
                is_write,
                _room: room,
            })),
            Err(Errno::EAGAIN) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Wakes `watcher` once the disk is done, maybe from an interrupt
    /// handler; `false`, and it is not woken, if it is.
    pub fn watch(&self, watcher: Arc<dyn Watcher>) -> bool {
        self.io.watch(watcher)
    }

    /// Ends the transfer, which the disk is done with, and hands what it
    /// read to the calling thread's `vectors`.
    pub fn finish(self, file: &OpenFile, vectors: &[Iovec]) -> Result {
        let moved = match self.is_write {
            false => {
                let read = self.io.finish(&mut rw::to_vectors(vectors))?;
                file.accessed(read);
                read
            }
            true => {
                let written = self.io.finish(&mut |_| Ok(0));
                rw::shed_privileges(file)?;
                let written = written?;
                file.modified(written);
                written
            }
        };
        Ok(moved as u64)
    }
}
