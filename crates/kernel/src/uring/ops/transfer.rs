//! Reads and writes.

use alloc::sync::Arc;

use abi::{rw::RWF_HIPRI, uring::*, Errno};
use cred::Capability;
use vfs::{OpenFile, PollEvents};

use super::{without_memory, Context, Flow, Memory, Outcome, Stage};
use crate::{
    process::{capable, workers::Class},
    syscall::{
        between_steps,
        direct::Direct,
        net::AnySocket,
        rw::{self, Manner, Vectors},
    },
    uring::{resources::FileRef, Result},
};

const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
const WRITABLE: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);
/// How often a request with many results goes on before others have a turn.
pub(super) const ROUNDS: usize = 32;

pub(in crate::uring) struct Transfer {
    memory: Memory,
    /// -1 is the file's own position.
    offset: i64,
    flags: u32,
    is_write: bool,
    /// Whether it goes on after a result.
    repeats: bool,
    /// The bytes there are to move, once it has its memory.
    wanted: u64,
    /// Those moved so far.
    done: u64,
}

impl Transfer {
    /// How many bytes it holds besides itself.
    pub fn weight(&self) -> u64 {
        self.memory.weight()
    }

    pub fn read(op: Op, sqe: &Sqe) -> Result<Transfer> {
        // Says what `addr3` points to, such as integrity data.
        if sqe.pad2 != 0 {
            return Err(Errno::EINVAL);
        }
        uring::check_priority(sqe.ioprio, || {
            capable(Capability::SysNice) || capable(Capability::SysAdmin)
        })?;
        let len = u64::from(sqe.len);
        let selects = sqe.flags & IOSQE_BUFFER_SELECT != 0;
        let memory = match op {
            Op::READ_MULTISHOT if !selects => return Err(Errno::EINVAL),
            Op::READV if selects => {
                // One vector, of which only the length counts.
                let vectors = match len {
                    1 => Vectors::read(sqe.addr, 1)?,
                    _ => return Err(Errno::EINVAL),
                };
                Memory::group(sqe.buf_index, vectors[0].iov_len, false)
            }
            _ if selects => Memory::group(sqe.buf_index, len, false),
            Op::READ | Op::WRITE => Memory::own(Vectors::one(sqe.addr, len)),
            Op::READV | Op::WRITEV => Memory::own(Vectors::read(sqe.addr, len)?),
            Op::READ_FIXED | Op::WRITE_FIXED => {
                Memory::registered(sqe.buf_index, Vectors::one(sqe.addr, len))
            }
            _ => Memory::registered(sqe.buf_index, Vectors::read(sqe.addr, len)?),
        };
        let is_write = matches!(
            op,
            Op::WRITE | Op::WRITEV | Op::WRITE_FIXED | Op::WRITEV_FIXED
        );
        Ok(Transfer {
            memory,
            offset: sqe.off as i64,
            flags: sqe.op_flags,
            is_write,
            repeats: op == Op::READ_MULTISHOT,
            wanted: 0,
            done: 0,
        })
    }

    /// Checks that `file` can do it, and says how.
    fn manner(&self, context: &Context, file: &Arc<OpenFile>) -> Result<Manner> {
        let access = file.access().ok_or(Errno::EBADF)?;
        let allowed = match self.is_write {
            true => access.writable(),
            false => access.readable(),
        };
        if !allowed {
            return Err(Errno::EBADF);
        }
        let manner = Manner::with_flags(file, self.flags, self.is_write)?;
        let polls = context.ring.has(IORING_SETUP_IOPOLL);
        match () {
            () if polls && file.direct_alignment().is_none() => Err(Errno::EOPNOTSUPP),
            () if !polls && self.flags & RWF_HIPRI != 0 => Err(Errno::EINVAL),
            () if !matches!(self.offset, 0 | -1) && AnySocket::of(file).is_ok() => {
                Err(Errno::ESPIPE)
            }
            () if self.repeats
                && (file.has_offsets() || file.ops().is_none() || file.poll_head().is_none()) =>
            {
                Err(Errno::EBADFD)
            }
            () => Ok(manner),
        }
    }

    /// Where the rest goes; `None` for a stream and for the position of the
    /// file.
    fn place(&self, file: &OpenFile) -> Result<Option<i64>> {
        match self.offset {
            _ if !file.has_offsets() => Ok(None),
            -1 => Ok(None),
            offset if offset < 0 => Err(Errno::EINVAL),
            offset => {
                let at = offset.checked_add(self.done as i64);
                at.map(Some).ok_or(Errno::EINVAL)
            }
        }
    }

    fn move_some(&self, file: &OpenFile, manner: Manner) -> Result {
        let place = self.place(file)?;
        let vectors = &self.memory.vectors;
        match self.is_write {
            true => rw::write_vectors(file, place, manner, vectors),
            false => rw::read_vectors(file, place, vectors),
        }
    }

    pub fn run(&mut self, context: &Context) -> Flow {
        let file = context.file();
        let manner = match self.manner(context, file) {
            Ok(manner) => manner,
            Err(err) => return Flow::Done(Outcome::error(err)),
        };
        match self.repeats {
            true => self.read_on(context, file, manner),
            false => self.go_on(context, file, manner),
        }
    }

    fn go_on(&mut self, context: &Context, file: &Arc<OpenFile>, manner: Manner) -> Flow {
        if let Err(err) = self.memory.prepare(context.ring) {
            return Flow::Done(Outcome::error(err));
        }
        if self.done == 0 {
            self.wanted = rw::total(&self.memory.vectors);
        }
        let waits = context.stage == Stage::Worker;
        // A worker leaves the disk alone with a write as well, but what a
        // read brings is the request's thread's to take.
        if file.direct_alignment().is_some() && (!waits || self.is_write) {
            match manner.run(|| self.start(file, manner)) {
                Ok(Some(direct)) => return Flow::Direct(direct),
                // The disk alone cannot do it.
                Ok(None) if waits => {}
                Ok(None) if manner.nowait => return self.end(Err(Errno::EAGAIN)),
                Ok(None) => return Flow::Worker(Class::Bounded),
                Err(err) => return self.end(Err(err)),
            }
        }
        if !waits && self.is_write {
            if manner.nowait && rw::writes_through_cache(file) {
                return self.end(Err(Errno::EAGAIN));
            }
            // A worker waits for the disk, so it gets the write before any
            // of it is made.
            if file.syncs_writes(manner.flags) {
                return Flow::Worker(Class::Bounded);
            }
        }
        loop {
            let moved = match waits {
                true => manner.run(|| self.move_some(file, manner)),
                false => self.move_some(file, manner),
            };
            match moved {
                Ok(moved) => {
                    self.done += moved;
                    // A file that only comes up short at its end is read and
                    // written to there.
                    let is_over = moved == 0 || self.done == self.wanted;
                    if is_over || !file.has_offsets() {
                        return self.end(Ok(()));
                    }
                    // It came up short because the thread is to end.
                    if between_steps().is_err() {
                        return self.end(Ok(()));
                    }
                    self.memory.vectors.advance(moved);
                }
                Err(Errno::EAGAIN) if !manner.nowait && !waits => {
                    return self.wait(file);
                }
                Err(err) => return self.end(Err(err)),
            }
        }
    }

    /// What it takes for another try to get further.
    fn wait(&mut self, file: &OpenFile) -> Flow {
        if !file.has_offsets() && file.ops().is_none() {
            // Nobody announces when an inode that is a stream has more.
            return Flow::Worker(Class::Unbounded);
        }
        if !file.has_offsets() {
            self.memory.give_back();
            return Flow::Ready(match self.is_write {
                true => WRITABLE,
                false => READABLE,
            });
        }
        match self.is_write {
            true => Flow::Worker(Class::Bounded),
            false => match self.place(file) {
                Ok(Some(offset)) => Flow::Arrival(offset),
                _ => Flow::Arrival(file.position() as i64),
            },
        }
    }

    /// Starts it on the disk, if that is how it goes.
    fn start(&self, file: &OpenFile, manner: Manner) -> Result<Option<Direct>> {
        match self.place(file)? {
            None => Ok(None),
            Some(offset) if self.is_write => {
                Direct::write(file, offset, manner, &self.memory.vectors)
            }
            Some(offset) => Direct::read(file, offset, &self.memory.vectors),
        }
    }

    pub fn finish(&mut self, file: &FileRef, direct: Direct) -> Outcome {
        let moved = direct.finish(file, &self.memory.vectors);
        self.done = *moved.as_ref().unwrap_or(&0);
        self.outcome(moved.map(drop))
    }

    fn end(&mut self, result: Result<()>) -> Flow {
        Flow::Done(self.outcome(result))
    }

    /// What it moved, or the error of `result` if that is nothing.
    fn outcome(&mut self, result: Result<()>) -> Outcome {
        match result {
            Err(err) if self.done == 0 => Outcome::error(err),
            _ => Outcome {
                flags: self.memory.used(self.done),
                has_failed: self.done < self.wanted,
                ..Outcome::ok(self.done)
            },
        }
    }

    /// Reads for as long as there is something, one result for each buffer.
    fn read_on(&mut self, context: &Context, file: &OpenFile, manner: Manner) -> Flow {
        for _ in 0..ROUNDS {
            if let Err(err) = self.memory.prepare(context.ring) {
                return without_memory(context, file, err);
            }
            match self.move_some(file, manner) {
                Ok(0) => {
                    self.memory.give_back();
                    return Flow::Done(Outcome::ok(0));
                }
                Ok(moved) => {
                    let flags = self.memory.used(moved);
                    if !context.post_more(moved as i32, flags) {
                        return Flow::Done(Outcome {
                            flags,
                            ..Outcome::ok(moved)
                        });
                    }
                }
                Err(Errno::EAGAIN) => {
                    self.memory.give_back();
                    return Flow::Ready(READABLE);
                }
                Err(err) => return Flow::Done(Outcome::error(err)),
            }
        }
        Flow::Yield
    }
}
