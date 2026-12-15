//! What a program asks of rings themselves: to cancel, to tell another ring
//! something, to change what is registered.

use alloc::{boxed::Box, sync::Arc};
use core::sync::atomic::Ordering;

use abi::{uring::*, Errno};

use super::{plain, Action, Context, Flow, How, Operation, Outcome};
use crate::{
    epoll::Epoll,
    process::current,
    syscall::event,
    uring::{completion::Completion, resources::Place, Result, Ring, RingFile},
};

/// The most buffers of a group: their numbers have 16 bits.
const MOST_BUFFERS: u64 = 1 << 16;

pub(super) fn nop(sqe: &Sqe) -> Result<Action> {
    let flags = sqe.op_flags;
    let known = IORING_NOP_INJECT_RESULT
        | IORING_NOP_FILE
        | IORING_NOP_FIXED_FILE
        | IORING_NOP_FIXED_BUFFER
        | IORING_NOP_TW;
    if flags & !known != 0 {
        return Err(Errno::EINVAL);
    }
    let res = match flags & IORING_NOP_INJECT_RESULT {
        0 => 0,
        _ => sqe.len as i32,
    };
    if flags & (IORING_NOP_FILE | IORING_NOP_FIXED_BUFFER) == 0 {
        return Ok(Action::Nop(Ok(res)));
    }
    Ok(Action::Other(Box::new(Nop {
        res,
        flags,
        fd: sqe.fd,
        buffer: sqe.buf_index,
    })))
}

/// One that looks up a file or a buffer before it does nothing.
struct Nop {
    res: i32,
    flags: u32,
    fd: i32,
    buffer: u16,
}

impl Operation for Nop {
    fn run(&mut self, context: &Context) -> Flow {
        let has = |flag: u32| self.flags & flag != 0;
        let ring = context.ring;
        if has(IORING_NOP_FILE) && ring.file(self.fd, has(IORING_NOP_FIXED_FILE)).is_err() {
            return Flow::Done(Outcome::error(Errno::EBADF));
        }
        let buffer = || ring.buffers.lock().get(self.buffer.into());
        if has(IORING_NOP_FIXED_BUFFER) && buffer().is_none() {
            return Flow::Done(Outcome::error(Errno::EFAULT));
        }
        Action::Nop(Ok(self.res)).run(context)
    }
}

pub(super) fn read(_ring: &Arc<Ring>, op: Op, sqe: &Sqe) -> Result<Action> {
    let Sqe {
        fd,
        off,
        addr,
        len,
        op_flags: flags,
        buf_index: group,
        ..
    } = *sqe;
    let is_fixed = sqe.flags & IOSQE_FIXED_FILE != 0;
    match op {
        Op::ASYNC_CANCEL => {
            if is_fixed {
                return Err(Errno::EINVAL);
            }
            plain(How::Here, move |context| {
                context.ring.cancel_meant(flags, addr, len, fd)
            })
        }
        Op::MSG_RING => message(sqe),
        Op::FILES_UPDATE => {
            if is_fixed || len == 0 {
                return Err(Errno::EINVAL);
            }
            let offset = off as u32;
            plain(How::Here, move |context| match offset {
                IORING_FILE_INDEX_ALLOC => context.ring.add_files(addr, len),
                offset => context.ring.update_files(offset, addr, 0, len),
            })
        }
        Op::FIXED_FD_INSTALL => {
            if !is_fixed {
                return Err(Errno::EBADF);
            }
            if sqe.personality != 0 {
                return Err(Errno::EPERM);
            }
            if flags & !IORING_FIXED_FD_NO_CLOEXEC != 0 {
                return Err(Errno::EINVAL);
            }
            plain(How::Here, move |context| {
                let closes_on_exec = flags & IORING_FIXED_FD_NO_CLOEXEC == 0;
                let file = context.file().clone();
                context
                    .ring
                    .install(file, Place::Descriptor, closes_on_exec)
            })
        }
        Op::PROVIDE_BUFFERS => {
            let count = fd as u32;
            if count == 0 || u64::from(count) > MOST_BUFFERS || off > u16::MAX.into() {
                return Err(Errno::E2BIG);
            }
            if len == 0 || off + u64::from(count) > MOST_BUFFERS {
                return Err(Errno::EINVAL);
            }
            let end = addr.checked_add(u64::from(len) * u64::from(count));
            end.ok_or(Errno::EOVERFLOW)?;
            plain(How::Here, move |context| {
                context.ring.provide(group, count, addr, len, off as u16)
            })
        }
        Op::REMOVE_BUFFERS => {
            let count = fd as u32;
            if count == 0 || u64::from(count) > MOST_BUFFERS {
                return Err(Errno::EINVAL);
            }
            plain(How::Here, move |context| {
                context.ring.unprovide(group, count)
            })
        }
        _ => {
            let personality = current().process().personality();
            let control = event::read_control(personality, len, addr)?;
            let mut control = Some(control);
            plain(How::Here, move |_| {
                let files = current().thread().files();
                let me = files.get(fd)?;
                let epoll = me.ops_as::<Epoll>().ok_or(Errno::EINVAL)?;
                let file = files.get(off as i32)?;
                let control = control.take().ok_or(Errno::EINVAL)?;
                epoll.control(&me, off as i32, &file, control)?;
                Ok(0)
            })
        }
    }
}

/// Something for another ring.
#[derive(Clone, Copy)]
pub(in crate::uring) struct Message {
    command: u64,
    user_data: u64,
    len: u32,
    /// The registered file to send, and where it goes, which is also what
    /// the flags of the result are in a message of data.
    file: u64,
    to: u32,
    flags: u32,
}

impl Message {
    pub fn read(sqe: &Sqe) -> Result<Message> {
        let message = Message {
            command: sqe.addr,
            user_data: sqe.off,
            len: sqe.len,
            file: sqe.addr3,
            to: sqe.file_index,
            flags: sqe.op_flags,
        };
        let passes = message.flags & IORING_MSG_RING_FLAGS_PASS != 0;
        let known = IORING_MSG_RING_CQE_SKIP | IORING_MSG_RING_FLAGS_PASS;
        let wrong = match message.command {
            _ if message.flags & !known != 0 => true,
            IORING_MSG_DATA => {
                message.file != 0
                    || message.flags & !IORING_MSG_RING_FLAGS_PASS != 0
                    || !passes && message.to != 0
            }
            IORING_MSG_SEND_FD => message.len != 0,
            _ => true,
        };
        match wrong {
            true => Err(Errno::EINVAL),
            false => Ok(message),
        }
    }

    /// Gives it to `target`, from `source` unless it comes from no ring.
    pub fn send(&self, source: Option<&Arc<Ring>>, target: &Arc<Ring>) -> Result {
        if !target.is_enabled.load(Ordering::Acquire) {
            return Err(Errno::EBADFD);
        }
        let sent = match self.command {
            IORING_MSG_DATA => 0,
            _ => {
                let source = source.ok_or(Errno::EINVAL)?;
                if Arc::ptr_eq(source, target) {
                    return Err(Errno::EINVAL);
                }
                let at = u32::try_from(self.file).map_err(|_| Errno::EBADF)?;
                let file = source.file(at as i32, true)?;
                let place = match Place::from_raw(self.to) {
                    Place::Descriptor => return Err(Errno::EINVAL),
                    place => place,
                };
                target.install(file.clone(), place, false)?
            }
        };
        if self.flags & IORING_MSG_RING_CQE_SKIP == 0 {
            let passes = self.flags & IORING_MSG_RING_FLAGS_PASS != 0;
            let is_posted = target.post_extra(Completion {
                user_data: self.user_data,
                res: match self.command {
                    IORING_MSG_DATA => self.len as i32,
                    _ => sent as i32,
                },
                flags: if passes { self.to } else { 0 },
            });
            if !is_posted {
                return Err(Errno::EOVERFLOW);
            }
            target.announce(true);
        }
        Ok(sent)
    }
}

fn message(sqe: &Sqe) -> Result<Action> {
    let message = Message::read(sqe)?;
    plain(How::Here, move |context| {
        let target = RingFile::of(context.file()).ok_or(Errno::EBADFD)?;
        message.send(Some(context.ring), &target)
    })
}
