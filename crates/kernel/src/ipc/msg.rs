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
    mm::asked,
    process::{current, signal, Pid, Restart},
    sched::WaitQueue,
    sync::IrqSpinLock,
};

/// The queues of a namespace. The table's lock comes before that of a
/// queue.
pub struct Queues {
    pub(super) table: IrqSpinLock<Ids<Arc<Shared>>>,
    /// The most bytes in a message.
    pub message: Limit,
    /// The bytes a new queue has room for.
    pub room: Limit,
    /// The most queues.
    pub count: Limit,
}

/// What a receiver's wait ends with when `IPC_SET` changes the queue. Nothing
/// else ends a call for a message with it.
const ASK_AGAIN: Errno = Errno::EAGAIN;

/// A queue with those who wait for it.
pub(super) struct Shared {
    pub(super) state: IrqSpinLock<State>,
}

pub(super) struct State {
    pub(super) queue: Queue<Arc<Receiver>>,
    /// Those who wait for room, in the order they came.
    senders: Vec<Arc<Sender>>,
    removed: bool,
    /// How often `IPC_SET` changed the queue, and with it who may use it.
    changes: u64,
    pub(super) times: Times,
}

/// A queue that the calling thread may use, unless it changed since.
struct Allowed {
    queue: Arc<Shared>,
    /// [`State::changes`] when it was allowed.
    changes: u64,
}

/// A thread that waits for a message.
pub(super) struct Receiver {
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
    pub(super) fn new(queue: Queue<Arc<Receiver>>, times: Times) -> Arc<Shared> {
        Arc::new(Shared {
            state: IrqSpinLock::new(State {
                queue,
                senders: Vec::new(),
                removed: false,
                changes: 0,
                times,
            }),
        })
    }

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

/// Why a queue is not there, for a call that may be made again after all programs
/// have rested. It was there before that, so somebody has removed it.
fn since_rest(why: Errno) -> Errno {
    match why {
        Errno::EINVAL if signal::left().is_some() => Errno::EIDRM,
        why => why,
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
        let queue = Shared::new(Queue::default(), times);
        let perm = Perm::new(key, &cred, flags);
        table.insert(self.count.count(), perm, queue)
    }

    fn access(&self, id: i32, want: u32) -> Result<Allowed, Errno> {
        let cred = current().thread().cred();
        let mut table = self.table.lock();
        let (_, queue) = table.access(id, &cred, want)?;
        let changes = queue.state.lock().changes;
        Ok(Allowed {
            queue: queue.clone(),
            changes,
        })
    }

    /// Has `f` use queue `id`, which `allowed` came from. If the queue changed
    /// since, the thread needs the permission `want` again.
    fn with<R>(
        &self,
        id: i32,
        want: u32,
        allowed: &mut Allowed,
        f: impl FnOnce(&mut State) -> Result<R, Errno>,
    ) -> Result<R, Errno> {
        loop {
            {
                let mut state = allowed.queue.state.lock();
                if state.removed {
                    return Err(Errno::EIDRM);
                }
                if state.changes == allowed.changes {
                    return f(&mut state);
                }
            }
            let again = self.access(id, want);
            allowed.changes = again
                .map_err(|err| match err {
                    // It was removed meanwhile.
                    Errno::EINVAL => Errno::EIDRM,
                    err => err,
                })?
                .changes;
        }
    }

    /// `msgsnd`: waits for room in the queue, or fails with `EAGAIN`.
    pub fn send(&self, id: i32, message: Message, nowait: bool) -> Result<(), Errno> {
        let mut allowed = self.access(id, WRITE).map_err(since_rest)?;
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
        let sent = self.with(id, WRITE, &mut allowed, |state| match send(state) {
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
                let look = || {
                    let sent = self.with(id, WRITE, &mut allowed, |state| Ok(send(state)));
                    sent.transpose()
                };
                let sent = signal::wait(&me.woken, None, Restart::NoHandler, look);
                let mut state = allowed.queue.state.lock();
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
        let mut allowed = self.access(id, READ).map_err(since_rest)?;
        loop {
            match self.receive_once(id, &mut allowed, how, nowait) {
                Err(ASK_AGAIN) => {}
                outcome => return outcome,
            }
        }
    }

    /// [`Queues::receive`], or [`ASK_AGAIN`].
    fn receive_once(
        &self,
        id: i32,
        allowed: &mut Allowed,
        how: Receive,
        nowait: bool,
    ) -> Result<Message, Errno> {
        let pid = current().process().pid();
        let receiver = Arc::new(Receiver {
            pid,
            message: Waiter::new(),
        });
        let taken = self.with(id, READ, allowed, |state| match state.queue.take(how)? {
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
        receiver.message.wait(Restart::NoHandler, || {
            let cancelled = allowed
                .queue
                .with(|state| Ok(state.queue.cancel(&receiver)));
            // Without the queue, its removal finished the receiver.
            cancelled.unwrap_or(false)
        })
    }

    /// `MSG_COPY`: message number `at`, which stays in the queue.
    pub fn copy(&self, id: i32, at: usize, max: usize) -> Result<Message, Errno> {
        let mut allowed = self.access(id, READ)?;
        let room = asked::room(max.min(self.message.count()))?;
        self.with(id, READ, &mut allowed, |state| {
            state.queue.copy(at, max, room)
        })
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
        let (receivers, senders) = {
            let mut table = self.table.lock();
            let (perm, queue) = table.own(id, &cred)?;
            if room > self.room.get() && !cred.capable(Capability::SysResource) {
                return Err(Errno::EPERM);
            }
            perm.change(uid, gid, mode);
            let mut state = queue.state.lock();
            (state.times.room, state.times.changed) = (room, now());
            state.changes += 1;
            (state.queue.release(), state.fitting())
        };
        // Who waits for a message may not be allowed to any more. Who waits
        // for room asks once there is some.
        for receiver in receivers {
            receiver.message.finish(Err(ASK_AGAIN));
        }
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
        let (mut rest, senders) = {
            let mut state = queue.state.lock();
            state.removed = true;
            (core::mem::take(&mut state.queue), state.senders.clone())
        };
        for receiver in rest.release() {
            receiver.message.finish(Err(Errno::EIDRM));
        }
        wake(senders);
        Ok(())
    }

    /// How many queues there are, and the messages and bytes in them.
    pub fn totals(&self) -> [usize; 3] {
        let table = self.table.lock();
        let each = table.iter().map(|(_, perm, it)| it.status(perm));
        each.fold([0; 3], |[queues, messages, bytes], queue| {
            [queues + 1, messages + queue.messages, bytes + queue.bytes]
        })
    }

    pub fn highest(&self) -> i32 {
        self.table.lock().highest()
    }

    /// Those from the place `from` in the table on, but no more than `most`.
    pub fn list(&self, from: u32, most: usize) -> Vec<(i32, Status)> {
        let table = self.table.lock();
        let each = table.iter_from(from).take(most);
        each.map(|(id, perm, it)| (id, it.status(perm))).collect()
    }
}
