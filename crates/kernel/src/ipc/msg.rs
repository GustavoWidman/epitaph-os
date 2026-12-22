//! Message queues, and the threads that wait for them.
//!
//! Who sends a message hands it to the first thread that waits for one like
//! it, and who makes room wakes those whose messages fit.

use alloc::{sync::Arc, vec::Vec};

pub use ::ipc::msg::{Message, Receive, Want};
use ::ipc::{
    msg::{Queue, Sent},
    Ids, Perm, READ, WRITE,
};
use abi::Errno;
use cred::{Capability, UserNs};

use super::{now, Limit, Waiter};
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
}

struct State {
    queue: Queue<Arc<Receiver>>,
    /// Those who wait for room, in the order they came.
    senders: Vec<Arc<Sender>>,
    removed: bool,
    times: Times,
}

/// A thread that waits for a message.
struct Receiver {
    pid: Pid,
    message: Waiter<Message>,
}

impl PartialEq for Receiver {
    fn eq(&self, other: &Receiver) -> bool {
        core::ptr::eq(self, other)
    }
}

/// A thread that waits for room for a message of `len` bytes.
struct Sender {
    len: usize,
    woken: WaitQueue,
}

impl State {
    /// Those whose messages fit after a change. What they send may take the
    /// room from each other, and who finds none waits again.
    fn fitting(&self) -> Vec<Arc<Sender>> {
        let fits = |sender: &&Arc<Sender>| self.fits(sender.len);
        self.senders.iter().filter(fits).cloned().collect()
    }

    fn fits(&self, len: usize) -> bool {
        self.queue.fits(len, self.times.room as usize)
    }
}

fn wake(senders: Vec<Arc<Sender>>) {
    for sender in senders {
        sender.woken.wake_all();
    }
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
                senders: Vec::new(),
                removed: false,
                times,
            }),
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
        let len = message.data.len();
        let mut message = Some(message);
        let mut send = |state: &mut State| {
            if !state.fits(len) {
                return None;
            }
            let mut refused = Vec::new();
            let message = message.take().expect("it is sent once");
            let sent = state.queue.send(message, &mut refused);
            (state.times.sender, state.times.sent) = (current().process().pid(), now());
            if let Sent::To(receiver, _) = &sent {
                (state.times.receiver, state.times.received) = (receiver.pid, now());
            }
            Some((sent, refused))
        };
        let me = Arc::new(Sender {
            len,
            woken: WaitQueue::new(),
        });
        let sent = queue.with(|state| match send(state) {
            None if nowait => Err(Errno::EAGAIN),
            None => {
                state.senders.push(me.clone());
                Ok(None)
            }
            sent => Ok(sent),
        })?;
        let (sent, refused) = match sent {
            Some(sent) => sent,
            None => {
                let look = || queue.with(|state| Ok(send(state))).transpose();
                let sent = signal::wait(&me.woken, None, Restart::Never, look);
                let mut state = queue.state.lock();
                state.senders.retain(|sender| !Arc::ptr_eq(sender, &me));
                drop(state);
                sent?.expect("there is no deadline")?
            }
        };
        for receiver in refused {
            receiver.message.finish(Err(Errno::E2BIG));
        }
        if let Sent::To(receiver, message) = sent {
            receiver.message.finish(Ok(message));
        }
        Ok(())
    }

    /// `msgrcv`: waits for a message `how` asks for, or fails with `ENOMSG`.
    pub fn receive(&self, id: i32, how: Receive, nowait: bool) -> Result<Message, Errno> {
        let queue = self.access(id, READ)?;
        let pid = current().process().pid();
        let receiver = Arc::new(Receiver {
            pid,
            message: Waiter::new(),
        });
        let taken = queue.with(|state| match state.queue.take(how)? {
            Some(message) => {
                (state.times.receiver, state.times.received) = (pid, now());
                Ok(Some((message, state.fitting())))
            }
            None if nowait => Err(Errno::ENOMSG),
            None => {
                state.queue.wait(receiver.clone(), how);
                Ok(None)
            }
        })?;
        if let Some((message, senders)) = taken {
            wake(senders);
            return Ok(message);
        }
        receiver.message.wait(None, || {
            let cancelled = queue.with(|state| Ok(state.queue.cancel(&receiver)));
            // Without the queue, its removal finished the receiver.
            cancelled.unwrap_or(false)
        })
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
        let senders = {
            let mut table = self.table.lock();
            let (perm, queue) = table.own(id, &cred)?;
            if room > self.room.get() && !cred.capable(Capability::SysResource) {
                return Err(Errno::EPERM);
            }
            perm.change(uid, gid, mode);
            let mut state = queue.state.lock();
            (state.times.room, state.times.changed) = (room, now());
            state.fitting()
        };
        wake(senders);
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
        let (rest, senders) = {
            let mut state = queue.state.lock();
            state.removed = true;
            (core::mem::take(&mut state.queue), state.senders.clone())
        };
        for receiver in rest.end() {
            receiver.message.finish(Err(Errno::EIDRM));
        }
        wake(senders);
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
