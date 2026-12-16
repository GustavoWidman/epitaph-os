//! Message queues, and the threads that wait for them.

use alloc::{sync::Arc, vec::Vec};

pub use ::ipc::msg::{Message, Want};
use ::ipc::{msg::Queue, Ids, Perm, READ, WRITE};
use abi::Errno;
use cred::{Capability, UserNs};

use super::{now, Limit};
use crate::{
    process::{current, signal, Pid, Restart},
    sched::WaitQueue,
    sync::IrqSpinLock,
};

/// The queues of a namespace. The table's lock comes before that of a
/// queue.
pub struct Queues {
    table: IrqSpinLock<Ids<Arc<Shared>>>,
    /// The most bytes in a message.
    pub message: Limit,
    /// The bytes a new queue has room for.
    pub room: Limit,
    /// The most queues.
    pub count: Limit,
}

/// A queue with those who wait for it.
struct Shared {
    state: IrqSpinLock<State>,
    /// Those who wait for a message.
    receivers: WaitQueue,
    /// Those who wait for room.
    senders: WaitQueue,
}

struct State {
    queue: Queue,
    removed: bool,
    times: Times,
}

/// What a queue remembers of those who used it, and its room.
#[derive(Clone, Copy, Default)]
pub struct Times {
    pub room: u64,
    pub sender: Pid,
    pub receiver: Pid,
    pub sent: i64,
    pub received: i64,
    pub changed: i64,
}

/// A queue, as `msgctl` reports it.
pub struct Status {
    pub perm: Perm,
    pub messages: usize,
    pub bytes: usize,
    pub times: Times,
}

/// What becomes of the message `msgrcv` finds.
#[derive(Clone, Copy)]
pub struct Receive {
    pub want: Want,
    /// The bytes there is room for.
    pub max: usize,
    /// A longer message is cut to that.
    pub cut: bool,
    pub nowait: bool,
}

impl Shared {
    /// `EIDRM` once the queue was removed.
    fn with<R>(&self, f: impl FnOnce(&mut State) -> Result<R, Errno>) -> Result<R, Errno> {
        let mut state = self.state.lock();
        match state.removed {
            true => Err(Errno::EIDRM),
            false => f(&mut state),
        }
    }

    fn status(&self, perm: &Perm) -> Status {
        let state = self.state.lock();
        Status {
            perm: *perm,
            messages: state.queue.len(),
            bytes: state.queue.bytes(),
            times: state.times,
        }
    }
}

impl Queues {
    pub(super) fn next_id(&self) -> Option<u32> {
        self.table.lock().next_id()
    }

    pub(super) fn request_id(&self, id: u32) {
        self.table.lock().request_id(id);
    }

    pub(super) const fn new(owner: UserNs) -> Queues {
        Queues {
            table: IrqSpinLock::new(Ids::new(owner)),
            message: Limit::new(8192),
            room: Limit::new(16384),
            count: Limit::new(32000),
        }
    }

    /// `msgget`: the queue `key` names, or a new one.
    pub fn get(&self, key: i32, flags: u32) -> Result<i32, Errno> {
        let cred = current().thread().cred();
        let mut table = self.table.lock();
        if let Some(id) = table.find(key, flags, &cred, |_| true)? {
            return Ok(id);
        }
        let times = Times {
            room: self.room.get(),
            changed: now(),
            ..Times::default()
        };
        let queue = Shared {
            state: IrqSpinLock::new(State {
                queue: Queue::default(),
                removed: false,
                times,
            }),
            receivers: WaitQueue::new(),
            senders: WaitQueue::new(),
        };
        let perm = Perm::new(key, &cred, flags);
        table.insert(self.count.count(), perm, Arc::new(queue))
    }

    fn access(&self, id: i32, want: u32) -> Result<Arc<Shared>, Errno> {
        let cred = current().thread().cred();
        let mut table = self.table.lock();
        let (_, queue) = table.access(id, &cred, want)?;
        Ok(queue.clone())
    }

    /// `msgsnd`: waits for room in the queue, or fails with `EAGAIN`.
    pub fn send(&self, id: i32, message: Message, nowait: bool) -> Result<(), Errno> {
        let queue = self.access(id, WRITE)?;
        let pid = current().process().pid();
        let mut message = Some(message);
        let mut send = || {
            let sent = queue.with(|state| {
                let len = message.as_ref().map_or(0, |message| message.data.len());
                if !state.queue.fits(len, state.times.room as usize) {
                    return Ok(false);
                }
                state.queue.push(message.take().expect("it is sent once"));
                (state.times.sender, state.times.sent) = (pid, now());
                Ok(true)
            });
            match sent {
                Ok(false) if nowait => Some(Err(Errno::EAGAIN)),
                Ok(false) => None,
                Ok(true) => Some(Ok(())),
                Err(err) => Some(Err(err)),
            }
        };
        let sent = signal::wait(&queue.senders, None, Restart::Never, &mut send)?;
        sent.expect("there is no deadline")?;
        queue.receivers.wake_all();
        Ok(())
    }

    /// `msgrcv`: waits for a message `how` asks for, or fails with `ENOMSG`.
    pub fn receive(&self, id: i32, how: Receive) -> Result<Message, Errno> {
        let queue = self.access(id, READ)?;
        let pid = current().process().pid();
        let receive = || {
            let taken = queue.with(|state| {
                let taken = state.queue.take(how.want, how.max, how.cut)?;
                if taken.is_some() {
                    (state.times.receiver, state.times.received) = (pid, now());
                }
                Ok(taken)
            });
            match taken {
                Ok(None) if how.nowait => Some(Err(Errno::ENOMSG)),
                Ok(None) => None,
                Ok(Some(message)) => Some(Ok(message)),
                Err(err) => Some(Err(err)),
            }
        };
        let received = signal::wait(&queue.receivers, None, Restart::Never, receive)?;
        let message = received.expect("there is no deadline")?;
        queue.senders.wake_all();
        Ok(message)
    }

    /// `MSG_COPY`: message number `at`, which stays in the queue.
    pub fn copy(&self, id: i32, at: usize, max: usize) -> Result<Message, Errno> {
        let queue = self.access(id, READ)?;
        queue.with(|state| state.queue.copy(at, max))
    }

    /// The id of the queue in the place `index`.
    pub fn at(&self, index: i32) -> Result<i32, Errno> {
        self.table.lock().at(index)
    }

    pub fn status(&self, id: i32, anyone: bool) -> Result<Status, Errno> {
        let want = if anyone { 0 } else { READ };
        let cred = current().thread().cred();
        let mut table = self.table.lock();
        let (perm, queue) = table.access(id, &cred, want)?;
        Ok(queue.status(perm))
    }

    /// `IPC_SET`. Only `CAP_SYS_RESOURCE` gives a queue more room than a new
    /// one gets.
    pub fn set(&self, id: i32, uid: u32, gid: u32, mode: u32, room: u64) -> Result<(), Errno> {
        let cred = current().thread().cred();
        let queue = {
            let mut table = self.table.lock();
            let (perm, queue) = table.own(id, &cred)?;
            if room > self.room.get() && !cred.capable(Capability::SysResource) {
                return Err(Errno::EPERM);
            }
            perm.change(uid, gid, mode);
            let mut state = queue.state.lock();
            (state.times.room, state.times.changed) = (room, now());
            queue.clone()
        };
        queue.senders.wake_all();
        Ok(())
    }

    /// Takes the queue away with its messages. Those who wait for it fail
    /// with `EIDRM`.
    pub fn remove(&self, id: i32) -> Result<(), Errno> {
        let cred = current().thread().cred();
        let queue = {
            let mut table = self.table.lock();
            table.own(id, &cred)?;
            table.remove(id)?
        };
        let messages = {
            let mut state = queue.state.lock();
            state.removed = true;
            core::mem::take(&mut state.queue)
        };
        drop(messages);
        queue.receivers.wake_all();
        queue.senders.wake_all();
        Ok(())
    }

    pub fn highest(&self) -> i32 {
        self.table.lock().highest()
    }

    pub fn list(&self) -> Vec<(i32, Status)> {
        let table = self.table.lock();
        let each = table.iter();
        each.map(|(id, perm, it)| (id, it.status(perm))).collect()
    }
}
