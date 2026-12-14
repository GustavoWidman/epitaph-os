//! Pipes: a ring buffer between the read ends and the write ends of one
//! pipe. A write of up to `PIPE_BUF` bytes goes in whole or waits; a
//! longer one goes in pieces as room frees up. Writing with no reader left
//! raises `SIGPIPE` and fails with `EPIPE`.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::{Errno, Signal};
use vfs::{AnonymousInode, Dev, FileOps, OpenFile, PollEvents, PollHead};

use crate::{
    poll::{self, Head},
    process::{
        current,
        signal::{self, Restart, SI_USER},
    },
    sync::IrqSpinLock,
};

/// 16 pages, Linux's default pipe size.
pub const CAPACITY: usize = 16 * 4096;
/// The longest write that never interleaves with another.
pub const PIPE_BUF: usize = 4096;

struct Ring {
    buf: alloc::boxed::Box<[u8]>,
    /// Where the oldest byte is.
    head: usize,
    len: usize,
    readers: usize,
    writers: usize,
}

impl Ring {
    fn free(&self) -> usize {
        self.buf.len() - self.len
    }

    fn pop(&mut self, out: &mut [u8]) -> usize {
        let count = out.len().min(self.len);
        let first = count.min(self.buf.len() - self.head);
        out[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        out[first..count].copy_from_slice(&self.buf[..count - first]);
        self.head = (self.head + count) % self.buf.len();
        self.len -= count;
        count
    }

    fn push(&mut self, data: &[u8]) -> usize {
        let count = data.len().min(self.free());
        let tail = (self.head + self.len) % self.buf.len();
        let first = count.min(self.buf.len() - tail);
        self.buf[tail..tail + first].copy_from_slice(&data[..first]);
        self.buf[..count - first].copy_from_slice(&data[first..count]);
        self.len += count;
        count
    }
}

struct Pipe {
    ring: IrqSpinLock<Ring>,
    /// Readers watch for `IN`, writers for `OUT`.
    head: Arc<Head>,
}

/// Bytes arrived.
const FILLED: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
/// Room freed up.
const DRAINED: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);

/// One end of a pipe, as the `FileOps` of its open file.
struct End {
    pipe: Arc<Pipe>,
    reads: bool,
}

/// A new pipe: its read end and its write end.
pub fn new() -> (Arc<dyn FileOps>, Arc<dyn FileOps>) {
    let pipe = Arc::new(Pipe {
        ring: IrqSpinLock::new(Ring {
            buf: vec![0u8; CAPACITY].into_boxed_slice(),
            head: 0,
            len: 0,
            readers: 1,
            writers: 1,
        }),
        head: Arc::new(Head::new()),
    });
    (
        Arc::new(End {
            pipe: pipe.clone(),
            reads: true,
        }),
        Arc::new(End { pipe, reads: false }),
    )
}

/// The device of every pipe's inode, an anonymous one as on Linux.
const PIPE_DEV: Dev = Dev::new(0, 14);
const S_IFIFO: u32 = 0o010000;

impl End {
    /// The pipe's inode number. Its address is as unique while it lives.
    fn ino(&self) -> u64 {
        Arc::as_ptr(&self.pipe) as u64 / 64
    }
}

impl FileOps for End {
    fn name(&self) -> Vec<u8> {
        alloc::format!("pipe:[{}]", self.ino()).into_bytes()
    }

    fn inode(&self) -> AnonymousInode {
        AnonymousInode {
            mode: S_IFIFO | 0o600,
            dev: PIPE_DEV,
            ino: self.ino(),
        }
    }

    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        loop {
            {
                let mut ring = self.pipe.ring.lock();
                if ring.len > 0 {
                    let count = ring.pop(buf);
                    drop(ring);
                    self.pipe.head.notify(DRAINED);
                    return Ok(count);
                }
                if ring.writers == 0 || buf.is_empty() {
                    return Ok(0);
                }
            }
            if file.nonblocking() {
                return Err(Errno::EAGAIN);
            }
            self.pipe.head.wait(FILLED, None, Restart::Sys, || {
                let ring = self.pipe.ring.lock();
                (ring.len > 0 || ring.writers == 0).then_some(())
            })?;
        }
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // A short write goes in whole, so it waits for room for all of it.
        let room_needed = if buf.len() <= PIPE_BUF { buf.len() } else { 1 };
        let mut written = 0;
        loop {
            {
                let mut ring = self.pipe.ring.lock();
                if ring.readers == 0 {
                    drop(ring);
                    raise_sigpipe();
                    return if written > 0 {
                        Ok(written)
                    } else {
                        Err(Errno::EPIPE)
                    };
                }
                if ring.free() >= room_needed {
                    written += ring.push(&buf[written..]);
                    drop(ring);
                    self.pipe.head.notify(FILLED);
                    if written == buf.len() {
                        return Ok(written);
                    }
                    continue;
                }
            }
            if file.nonblocking() {
                return if written > 0 {
                    Ok(written)
                } else {
                    Err(Errno::EAGAIN)
                };
            }
            let waited = self.pipe.head.wait(DRAINED, None, Restart::Sys, || {
                let ring = self.pipe.ring.lock();
                (ring.readers == 0 || ring.free() >= room_needed).then_some(())
            });
            if let Err(err) = waited {
                return if written > 0 { Ok(written) } else { Err(err) };
            }
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.pipe.head.clone())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let ring = self.pipe.ring.lock();
        let mut events = PollEvents(0);
        if self.reads {
            if ring.len > 0 {
                events = events | PollEvents::IN | PollEvents::RDNORM;
            }
            if ring.writers == 0 {
                events = events | PollEvents::HUP;
            }
        } else {
            if ring.free() >= PIPE_BUF {
                events = events | PollEvents::OUT | PollEvents::WRNORM;
            }
            if ring.readers == 0 {
                events = events | PollEvents::ERR;
            }
        }
        events
    }

    fn release(&self, _file: &OpenFile) {
        {
            let mut ring = self.pipe.ring.lock();
            if self.reads {
                ring.readers -= 1;
            } else {
                ring.writers -= 1;
            }
        }
        // The other ends see `HUP` or `ERR`, which every watcher hears.
        self.pipe.head.notify(poll::ALWAYS);
    }
}

/// A write to a pipe with no reader sends the writer `SIGPIPE`.
fn raise_sigpipe() {
    let current = current();
    let process = current.process();
    let info = signal::info_from(Signal::SIGPIPE, SI_USER, process.pid(), process.cred().uid);
    let _ = signal::send_thread(current.task(), info);
}
