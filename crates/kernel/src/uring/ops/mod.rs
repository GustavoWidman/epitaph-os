//! What the operations do, each as an [`Action`] that is made of an entry and
//! tried until it is over.

mod control;
mod files;
mod net;
mod poll;
mod transfer;
mod wait;

use alloc::{boxed::Box, sync::Arc};
use core::cell::Cell;

use abi::{uring::*, Errno};
use vfs::{OpenFile, PollEvents, Watcher};

use super::{
    buffers::Taken,
    completion::Completion,
    request::Name,
    resources::{Buffer, FileRef, Node},
    timeout::Timeout,
    Result, Ring,
};
use crate::{
    process::workers::Class,
    sched,
    syscall::{direct::Direct, rw::Vectors},
    time::Instant,
};
pub(super) use control::Message;
use net::{Receive, Send as Sending};
pub(super) use poll::{Poll, Removal as PollRemoval};
use transfer::Transfer;

/// Who makes a request, and for which time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stage {
    /// Its thread in the call that submits it, which is not to wait.
    First,
    /// Its thread, now that what it waited for may have come.
    Again,
    /// A worker, which waits as long as it takes.
    Worker,
}

/// How a request goes on.
pub(super) enum Flow {
    Done(Outcome),
    /// It is made again when its file announces one of these.
    Ready(PollEvents),
    /// It is made again when the page at this offset of its file is there.
    Arrival(i64),
    /// The disk is at it.
    Direct(Direct),
    /// It is made again then, or once there have been so many results.
    Timer(Instant, Option<i64>),
    /// It is made again when what it waits for, which is no file, calls it.
    Enlist,
    /// It has to wait for something that cannot call it.
    Worker(Class),
    /// It is made again soon, after others.
    Yield,
}

/// How a request ended.
#[derive(Clone, Copy, Debug)]
pub(super) struct Outcome {
    pub res: i32,
    pub flags: u32,
    /// Whether those linked to it are not made.
    pub has_failed: bool,
    /// The result of the notification that follows, for an operation that
    /// has one.
    pub notice: i32,
}

impl Outcome {
    pub fn ok(value: u64) -> Outcome {
        Outcome {
            res: value as i32,
            flags: 0,
            has_failed: false,
            notice: 0,
        }
    }

    pub fn error(error: Errno) -> Outcome {
        Outcome {
            res: -(error as i32),
            has_failed: true,
            ..Outcome::ok(0)
        }
    }

    pub fn is(&self, error: Errno) -> bool {
        self.res == -(error as i32)
    }
}

impl From<Result> for Outcome {
    fn from(result: Result) -> Outcome {
        match result {
            Ok(value) => Outcome::ok(value),
            Err(error) => Outcome::error(error),
        }
    }
}

/// What an action needs to know of the request it belongs to.
pub(super) struct Context<'a> {
    pub ring: &'a Arc<Ring>,
    pub name: &'a Name,
    pub file: Option<&'a FileRef>,
    pub stage: Stage,
    /// The submission makes it itself, and not after a request before it.
    pub is_prompt: bool,
    /// What it waited for came of a ring, so that it should not go on.
    pub is_echo: bool,
    /// Whether it posted results that nobody heard of.
    pub has_posted: Cell<bool>,
}

impl Context<'_> {
    fn file(&self) -> &Arc<OpenFile> {
        self.file.expect("operations on a file have one")
    }

    /// Posts one of several results. `false` if there is no room for it, and
    /// the request has to end with it.
    pub fn post_more(&self, res: i32, flags: u32) -> bool {
        let posted = self.ring.post_more(Completion {
            user_data: self.name.user_data,
            res,
            flags: flags | IORING_CQE_F_MORE,
        });
        self.has_posted.set(self.has_posted.get() || posted);
        posted
    }
}

/// An operation that is rare enough to be in memory of its own.
pub(super) trait Operation: Send {
    fn run(&mut self, context: &Context) -> Flow;

    /// Which workers do it if the program asks for one.
    fn class(&self) -> Option<Class> {
        None
    }

    /// Has `watcher` called when it is worth another try; returns how the
    /// request ends if there is nothing to wait for.
    fn enlist(&mut self, _watcher: Arc<dyn Watcher>) -> Option<Outcome> {
        None
    }

    /// Waits no more. Returns how the request ends if what it waited for has
    /// come.
    fn call_off(&mut self) -> Option<Outcome> {
        None
    }
}

pub(super) enum Action {
    /// Ends in this, if it is of any use.
    Nop(Result<i32>),
    Transfer(Transfer),
    Send(Sending),
    Receive(Receive),
    Poll(Poll),
    Timeout(Timeout),
    Other(Box<dyn Operation>),
}

impl Action {
    pub fn run(&mut self, context: &Context) -> Flow {
        match self {
            Action::Nop(Ok(res)) => Flow::Done(Outcome {
                res: *res,
                has_failed: *res < 0,
                ..Outcome::ok(0)
            }),
            Action::Nop(Err(err)) => Flow::Done(Outcome::error(*err)),
            Action::Transfer(transfer) => transfer.run(context),
            Action::Send(send) => send.run(context),
            Action::Receive(receive) => receive.run(context),
            Action::Poll(poll) => poll.run(context),
            Action::Timeout(timeout) => timeout.run(context),
            Action::Other(other) => match other.run(context) {
                Flow::Done(outcome) if never_fails(context.name.op, &outcome) => {
                    Flow::Done(Outcome {
                        has_failed: false,
                        ..outcome
                    })
                }
                flow => flow,
            },
        }
    }

    /// How many bytes it holds at most besides itself, as `op` made of `sqe`.
    pub fn weight(&self, op: Op, sqe: &Sqe) -> u64 {
        /// The longest path, with what keeps it.
        const PATH: u64 = 4096;
        match self {
            Action::Transfer(transfer) => transfer.weight(),
            Action::Send(send) => send.weight(),
            Action::Receive(receive) => receive.weight(),
            Action::Other(_) => match op {
                Op::OPENAT | Op::OPENAT2 | Op::STATX | Op::UNLINKAT | Op::MKDIRAT => PATH,
                Op::GETXATTR | Op::FGETXATTR => 2 * PATH,
                Op::RENAMEAT | Op::LINKAT | Op::SYMLINKAT => 2 * PATH,
                Op::SETXATTR | Op::FSETXATTR => 2 * PATH + u64::from(sqe.len),
                Op::FUTEX_WAITV => u64::from(sqe.len) * 128,
                _ => 0,
            },
            Action::Nop(_) | Action::Poll(_) | Action::Timeout(_) => 0,
        }
    }

    /// Which workers make it on `file` if the program asks for one; `None` if
    /// it never has to sleep.
    pub fn class(&self, file: Option<&FileRef>) -> Option<Class> {
        match self {
            Action::Transfer(_) if file.is_some_and(|file| file.has_offsets()) => {
                Some(Class::Bounded)
            }
            Action::Other(other) => other.class(),
            _ => None,
        }
    }

    /// Ends what the disk did for it.
    pub fn finish(&mut self, file: &FileRef, direct: Direct) -> Outcome {
        match self {
            Action::Transfer(transfer) => transfer.finish(file, direct),
            _ => unreachable!("only a transfer waits for the disk"),
        }
    }

    pub fn enlist(&mut self, watcher: Arc<dyn Watcher>) -> Option<Outcome> {
        match self {
            Action::Other(other) => other.enlist(watcher),
            _ => None,
        }
    }

    pub fn call_off(&mut self) -> Option<Outcome> {
        match self {
            Action::Other(other) => other.call_off(),
            _ => None,
        }
    }
}

/// Whether those linked to a request with `op` are made even if it ends in an
/// error, as on Linux, where each operation has its own idea of that.
fn never_fails(op: Op, outcome: &Outcome) -> bool {
    match op {
        Op::SHUTDOWN => !outcome.is(Errno::ENOTSOCK),
        Op::FSYNC | Op::SYNC_FILE_RANGE | Op::FALLOCATE | Op::FTRUNCATE | Op::MADVISE => true,
        Op::STATX | Op::RENAMEAT | Op::UNLINKAT | Op::MKDIRAT | Op::SYMLINKAT | Op::LINKAT => true,
        Op::GETXATTR | Op::FGETXATTR | Op::SETXATTR | Op::FSETXATTR => true,
        _ => false,
    }
}

/// How a request goes on that got no memory to read `file` into. One that has
/// waited or read before needs a provided buffer only once there is something
/// to put there.
fn without_memory(context: &Context, file: &OpenFile, err: Errno) -> Flow {
    let has_begun = context.stage == Stage::Again || context.has_posted.get();
    let readable = PollEvents::IN | PollEvents::RDNORM;
    let ends = readable | PollEvents::HUP | PollEvents::ERR;
    match err {
        Errno::ENOBUFS if has_begun && !file.poll().intersects(ends) => Flow::Ready(readable),
        _ => Flow::Done(Outcome::error(err)),
    }
}

/// Where a call is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum How {
    /// By its thread at once, as it takes no time.
    Here,
    /// By its thread if it need not wait, and by a worker otherwise.
    Try(Class),
    /// By a worker.
    Away(Class),
}

/// An operation that is one call.
struct Call<F> {
    how: How,
    call: F,
}

impl<F: FnMut(&Context) -> Outcome + Send> Operation for Call<F> {
    fn run(&mut self, context: &Context) -> Flow {
        match (self.how, context.stage) {
            (How::Here, _) => Flow::Done(sched::patiently(|| (self.call)(context))),
            (_, Stage::Worker) => Flow::Done((self.call)(context)),
            (How::Try(class), _) => match (self.call)(context) {
                outcome if outcome.is(Errno::EAGAIN) => Flow::Worker(class),
                outcome => Flow::Done(outcome),
            },
            (How::Away(class), _) => Flow::Worker(class),
        }
    }

    fn class(&self) -> Option<Class> {
        match self.how {
            How::Here => None,
            How::Try(class) | How::Away(class) => Some(class),
        }
    }
}

/// `call` as an action.
fn call(how: How, call: impl FnMut(&Context) -> Outcome + Send + 'static) -> Result<Action> {
    Ok(Action::Other(Box::new(Call { how, call })))
}

/// A `call` that returns what a system call would.
fn plain(how: How, mut make: impl FnMut(&Context) -> Result + Send + 'static) -> Result<Action> {
    call(how, move |context| make(context).into())
}

/// Memory that a transfer reads or writes.
struct Memory {
    vectors: Vectors,
    origin: Origin,
}

/// Where it comes from.
enum Origin {
    Program,
    /// A registered buffer, which the request holds once it found it.
    Registered(u16, Option<Arc<Node<Buffer>>>),
    /// A group of provided ones, of which the request takes `most` bytes.
    Group {
        id: u16,
        most: u64,
        is_bundle: bool,
        taken: Option<Taken>,
    },
}

impl Memory {
    /// How many bytes its vectors take elsewhere.
    fn weight(&self) -> u64 {
        self.vectors.held()
    }

    fn own(vectors: Vectors) -> Memory {
        Memory {
            vectors,
            origin: Origin::Program,
        }
    }

    fn registered(index: u16, vectors: Vectors) -> Memory {
        Memory {
            vectors,
            origin: Origin::Registered(index, None),
        }
    }

    /// Of group `id`, up to `most` bytes, where 0 is no limit.
    fn group(id: u16, most: u64, is_bundle: bool) -> Memory {
        let most = if most == 0 { u64::MAX } else { most };
        Memory {
            vectors: Vectors::one(0, 0),
            origin: Origin::Group {
                id,
                most,
                is_bundle,
                taken: None,
            },
        }
    }

    /// Makes sure that the vectors name memory to use.
    fn prepare(&mut self, ring: &Ring) -> Result<()> {
        match &mut self.origin {
            Origin::Registered(index, node @ None) => {
                let found = ring.buffers.lock().get(u32::from(*index));
                let found = found.ok_or(Errno::EFAULT)?;
                for vector in self.vectors.iter() {
                    found.value.check(vector)?;
                }
                *node = Some(found);
            }
            Origin::Group {
                id,
                most,
                is_bundle,
                taken: taken @ None,
            } => {
                let buffers = ring.take_buffer(*id, *most, *is_bundle)?;
                self.vectors = match buffers.one(*most) {
                    Some(vector) => Vectors::one(vector.iov_base, vector.iov_len),
                    None => Vectors::Several(buffers.vectors(*most)),
                };
                *taken = Some(buffers);
            }
            _ => {}
        }
        Ok(())
    }

    /// Gives back the provided buffers, which nothing was done with.
    fn give_back(&mut self) {
        if let Origin::Group { taken, .. } = &mut self.origin {
            taken.take();
        }
    }

    /// What the completion says about provided buffers of which `used` bytes
    /// were.
    fn used(&mut self, used: u64) -> u32 {
        match &mut self.origin {
            Origin::Group { taken, .. } => taken.take().map_or(0, |taken| taken.used(used)),
            _ => 0,
        }
    }
}

/// Makes of `sqe` what its operation does. What it points to is copied here,
/// while the caller keeps it as it is.
pub(super) fn read(ring: &Arc<Ring>, op: Op, sqe: &Sqe) -> Result<Action> {
    match op {
        Op::NOP => control::nop(sqe),
        Op::READ
        | Op::WRITE
        | Op::READV
        | Op::WRITEV
        | Op::READ_FIXED
        | Op::WRITE_FIXED
        | Op::READV_FIXED
        | Op::WRITEV_FIXED
        | Op::READ_MULTISHOT => Transfer::read(op, sqe).map(Action::Transfer),
        Op::SEND | Op::SENDMSG | Op::SEND_ZC | Op::SENDMSG_ZC => {
            Sending::read(op, sqe).map(Action::Send)
        }
        Op::RECV | Op::RECVMSG => Receive::read(op, sqe).map(Action::Receive),
        Op::ACCEPT => net::accept(sqe),
        Op::CONNECT => net::connect(sqe),
        Op::SOCKET => net::socket(sqe),
        Op::URING_CMD => net::command(sqe),
        Op::BIND | Op::LISTEN | Op::SHUTDOWN => net::control(op, sqe),
        Op::POLL_ADD => Poll::read(sqe).map(Action::Poll),
        Op::POLL_REMOVE => {
            let removal = PollRemoval::read(sqe)?;
            plain(How::Here, move |context| removal.run(context.ring))
        }
        Op::TIMEOUT => Timeout::read(sqe, false).map(Action::Timeout),
        Op::LINK_TIMEOUT => Timeout::read(sqe, true).map(Action::Timeout),
        Op::TIMEOUT_REMOVE => {
            let removal = super::timeout::Removal::read(sqe)?;
            plain(How::Here, move |context| removal.run(context.ring))
        }
        Op::EPOLL_WAIT | Op::WAITID | Op::FUTEX_WAIT | Op::FUTEX_WAITV | Op::FUTEX_WAKE => {
            wait::read(op, sqe)
        }
        Op::ASYNC_CANCEL
        | Op::MSG_RING
        | Op::FILES_UPDATE
        | Op::FIXED_FD_INSTALL
        | Op::PROVIDE_BUFFERS
        | Op::REMOVE_BUFFERS
        | Op::EPOLL_CTL => control::read(ring, op, sqe),
        _ => files::read(op, sqe),
    }
}
