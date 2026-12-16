//! One worker per binding. A batch leaves the queue before the worker
//! enters the backing filesystem. A change drains the queue while keeping
//! new submissions out, so no earlier request reaches the new file.

use abi::{loop_device::LO_FLAGS_DIRECT_IO, Errno, FallocFlags};
use alloc::{collections::VecDeque, sync::Arc, vec, vec::Vec};
use vfs::{Result, WriteAt};

use super::{Backing, Loop};
use crate::{
    block::{cache, Bounce, Op, Piece, Request, SECTOR_SIZE},
    sched::{self, WaitQueue},
    sync::{IrqSpinLock, Mutex},
};

/// The file and memory stay alive even for reads that nobody waits for.
struct Work {
    backing: Arc<Backing>,
    requests: Vec<Request>,
    pieces: Vec<Piece>,
    buffer: Option<Arc<Mutex<Bounce>>>,
}

#[derive(Default)]
/// Only the worker takes work. It signals an empty queue after completing
/// the last request, including its callbacks.
struct Pending {
    waiting: VecDeque<Work>,
    active: bool,
    stop: bool,
}

/// The worker owns just the queue, so it never holds the disk open.
pub(super) struct Queue {
    pending: IrqSpinLock<Pending>,
    ready: WaitQueue,
    idle: WaitQueue,
}

impl Queue {
    /// Starts the worker before publishing the binding.
    pub(super) fn start() -> Result<Arc<Self>> {
        let queue = Arc::new(Self {
            pending: IrqSpinLock::new(Pending::default()),
            ready: WaitQueue::new(),
            idle: WaitQueue::new(),
        });
        let worker = queue.clone();
        sched::spawn("loop", move || worker.run()).map_err(|_| Errno::ENOMEM)?;
        Ok(queue)
    }

    fn run(&self) {
        while let Some(work) = self.ready.wait_until(|| {
            let mut pending = self.pending.lock();
            if pending.stop {
                return Some(None);
            }
            pending.waiting.pop_front().map(Some)
        }) {
            work.perform();
            let idle = {
                let mut pending = self.pending.lock();
                pending.active = !pending.waiting.is_empty();
                !pending.active
            };
            if idle {
                self.idle.wake_all();
            }
        }
    }

    /// The caller holds the binding lock. The worker never takes it.
    pub(super) fn drain(&self) {
        self.idle
            .wait_until(|| (!self.pending.lock().active).then_some(()));
    }

    /// Finishes outstanding work and asks the worker to exit.
    pub(super) fn stop(&self) {
        self.drain();
        self.pending.lock().stop = true;
        self.ready.wake_all();
    }
}

impl Loop {
    /// Queues every request of a batch with one wakeup.
    pub(in crate::block) fn submit(
        &self,
        requests: Vec<Request>,
        pieces: Vec<Piece>,
        buffer: Option<Arc<Mutex<Bounce>>>,
    ) {
        let state = self.state.lock();
        let Some(binding) = state.as_ref() else {
            for request in requests {
                request.done.complete(request.op == Op::Flush);
            }
            return;
        };
        let queue = &binding.queue;
        let mut pending = queue.pending.lock();
        let wake = !pending.active;
        pending.active = true;
        pending.waiting.push_back(Work {
            backing: binding.backing.clone(),
            requests,
            pieces,
            buffer,
        });
        drop(pending);
        if wake {
            queue.ready.wake_all();
        }
    }
}

/// Where the next byte lies in the batch. A file page can straddle two
/// disk pages when the offset of the binding is not page aligned.
struct Cursor<'a> {
    pieces: &'a [Piece],
    within: usize,
    buffer: Option<&'a mut Bounce>,
}

impl Cursor<'_> {
    fn copy(
        &mut self,
        len: usize,
        mut transfer: impl FnMut(&Piece, usize, usize, usize, Option<&mut Bounce>),
    ) -> Result<usize> {
        let mut done = 0;
        while done < len {
            let piece = self.pieces.first().ok_or(Errno::EIO)?;
            let n = (piece.len - self.within).min(len - done);
            if piece.page.is_none() && self.buffer.is_none() {
                return Err(Errno::EIO);
            }
            transfer(
                piece,
                piece.start + self.within,
                done,
                n,
                self.buffer.as_deref_mut(),
            );
            done += n;
            self.within += n;
            if self.within == piece.len {
                self.within = 0;
                self.pieces = &self.pieces[1..];
            }
        }
        Ok(done)
    }

    fn put(&mut self, data: &[u8]) -> Result<usize> {
        self.copy(data.len(), |piece, at, done, n, buffer| {
            let bytes = &data[done..done + n];
            if let Some(page) = &piece.page {
                cache::store(page, at, bytes);
            } else if let Some(buffer) = buffer {
                buffer.put(at, bytes);
            }
        })
    }

    fn take(&mut self, dst: &mut [u8]) -> Result<usize> {
        self.copy(dst.len(), |piece, at, done, n, buffer| {
            let bytes = &mut dst[done..done + n];
            if let Some(page) = &piece.page {
                page.read(at, bytes);
            } else if let Some(buffer) = buffer {
                bytes.copy_from_slice(&buffer.bytes_mut()[at..at + n]);
            }
        })
    }
}

impl Work {
    fn perform(self) {
        let mut guard = self.buffer.as_ref().map(|buffer| buffer.lock());
        let mut cursor = Cursor {
            pieces: &self.pieces,
            within: 0,
            buffer: guard.as_deref_mut(),
        };
        let mut ok = true;
        for request in self.requests {
            // A short or failed transfer leaves the cursor in this request.
            // Every request in a batch shares one completion.
            ok = ok && self.backing.transfer(&request, &mut cursor).is_ok();
            request.done.complete(ok);
        }
    }
}

impl Backing {
    fn transfer(&self, request: &Request, cursor: &mut Cursor<'_>) -> Result<()> {
        let offset = self.info.lo_offset + request.sector * SECTOR_SIZE;
        let len = (request.sectors * SECTOR_SIZE) as usize;
        let direct = self.info.lo_flags & LO_FLAGS_DIRECT_IO != 0;
        let inode = &self.inode;
        match request.op {
            Op::Flush => self.flush(),
            Op::Discard | Op::WriteZeroes => {
                if let Some(block) = &self.block {
                    return block
                        .device
                        .erase(Op::WriteZeroes, [(offset / SECTOR_SIZE, request.sectors)]);
                }
                let flags = FallocFlags::FALLOC_FL_KEEP_SIZE | FallocFlags::FALLOC_FL_PUNCH_HOLE;
                inode.fallocate(flags, offset, len as u64)
            }
            Op::Read => {
                let got = if self.block.is_some() {
                    self.file
                        .pread_to(len, offset as i64, &mut |data| cursor.put(data))?
                } else if direct {
                    inode.read_direct(offset, len, &mut |data| cursor.put(data))?
                } else {
                    inode.read_to(offset, len, &mut |data| cursor.put(data))?
                };
                if got < len {
                    cursor.put(&vec![0; len - got])?;
                }
                Ok(())
            }
            Op::Write => {
                let at = WriteAt::Offset(offset);
                let written = if self.block.is_some() || direct {
                    let mut bytes = vec![0; len];
                    cursor.take(&mut bytes)?;
                    if self.block.is_some() {
                        self.file.pwrite(&bytes, offset as i64)?
                    } else {
                        inode.write_direct(at, &bytes)?.0
                    }
                } else {
                    inode.write_from(at, len, &mut |_, dst| cursor.take(dst))?.0
                };
                if written == len {
                    Ok(())
                } else {
                    Err(Errno::EIO)
                }
            }
        }
    }
}
