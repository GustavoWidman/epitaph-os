//! The living threads by their ids, so that a call that names one takes no
//! walk through the processes.
//!
//! Each bucket of the table has a lock of its own, the last one that anybody
//! takes: whoever holds it takes no other. A thread is in the table exactly
//! while it is in the list of its process, and comes and goes under the lock
//! of that list. The chain of a bucket goes through the threads themselves, so
//! that a thread that comes or goes takes and frees no memory for it.
//!
//! The chain has a reference of its own to every task in it, which goes only
//! after the task was taken out under the bucket's lock. Whoever finds a task
//! takes another one under the same lock, so nobody comes to one that is gone.

use alloc::{boxed::Box, sync::Arc};
use core::mem;

use spin::{Mutex, MutexGuard, Once};

use super::Pid;
use crate::{mm, sched::Task, sync::IrqSpinLock};

/// A task under one of its ids.
#[derive(Clone)]
struct Held {
    id: Pid,
    /// Which place of the task the chain goes on from.
    role: Role,
    task: Arc<Task>,
}

/// What a thread has an id as.
#[derive(Clone, Copy)]
enum Role {
    /// The one that it was made with.
    Thread,
    /// The second one, that of its process, which it gets because it runs a
    /// new program. It has both until all others have ended.
    Process,
}

type Chain = Option<Held>;

/// What a thread has for its places in the table.
#[derive(Default)]
pub(super) struct Places {
    as_thread: Mutex<Place>,
    as_process: Mutex<Place>,
}

/// Only who has the lock of the bucket looks at it.
#[derive(Default)]
struct Place {
    /// The thread that gets the id once this one ends, because it runs a new
    /// program.
    heir: Option<Arc<Task>>,
    next: Chain,
}

impl Held {
    /// Nobody else can have it, as the bucket is the caller's.
    fn place(&self) -> MutexGuard<'_, Place> {
        let places = &self.task.user().expect("a user task").places;
        let place = match self.role {
            Role::Thread => &places.as_thread,
            Role::Process => &places.as_process,
        };
        let place = place.try_lock();
        place.expect("two change a bucket of threads at once")
    }
}

/// Interrupts are masked, as threads come and go under the lock of a process's
/// threads, which the interrupt of a timer takes to send `SIGALRM`: one that
/// came to the holder of a bucket could wait for a CPU that waits for the
/// bucket.
type Bucket = IrqSpinLock<Chain>;

static BUCKETS: Once<Box<[Bucket]>> = Once::new();

/// The memory of the machine for each bucket. The kernel lets eight threads
/// run in as much, unless `threads-max` is raised.
const MEMORY_PER_BUCKET: u64 = 1 << 20;
const FEWEST_BUCKETS: u64 = 256;
const MOST_BUCKETS: u64 = 1 << 16;

/// Makes the table, before there is a thread.
pub(super) fn init() {
    BUCKETS.call_once(|| {
        let count = mm::stats().total_bytes / MEMORY_PER_BUCKET;
        let count = count
            .clamp(FEWEST_BUCKETS, MOST_BUCKETS)
            .next_power_of_two();
        (0..count).map(|_| Bucket::new(None)).collect()
    });
}

/// The bucket of `id`. Ids that follow each other go to different ones, which
/// are far apart, as threads made at the same time are used at the same time.
fn bucket(id: Pid) -> &'static Bucket {
    /// Odd, so that no two ids of a range as long as the table share a bucket.
    const SPREAD: u32 = 0x9e37_79b1;
    let buckets = BUCKETS.get().expect("no process was made");
    let place = (id as u32).wrapping_mul(SPREAD) as usize;
    &buckets[place & (buckets.len() - 1)]
}

/// Who has `id` in `chain`, after the one before it unless it is the first.
fn seek(chain: &Chain, id: Pid) -> Option<(Chain, Held)> {
    let mut before = None;
    let mut here = chain.clone()?;
    while here.id != id {
        let next = here.place().next.clone()?;
        before = Some(mem::replace(&mut here, next));
    }
    Some((before, here))
}

/// What the table had of a task, to be dropped without the lock of the
/// bucket.
type Gone = [Chain; 2];

fn put(chain: &mut Chain, held: Held) {
    debug_assert!(seek(chain, held.id).is_none(), "two have id {}", held.id);
    held.place().next = chain.take();
    *chain = Some(held);
}

fn take(chain: &mut Chain, id: Pid) -> Gone {
    let Some((before, held)) = seek(chain, id) else {
        return [None, None];
    };
    let next = held.place().next.take();
    let link = match &before {
        Some(before) => mem::replace(&mut before.place().next, next),
        None => mem::replace(chain, next),
    };
    [link, Some(held)]
}

/// Takes out who has `id`, and gives that to the heir if there is one.
fn hand_on(chain: &mut Chain, id: Pid) -> Gone {
    let gone = take(chain, id);
    let heir = gone[1].as_ref().and_then(|held| held.place().heir.take());
    if let Some(task) = heir {
        let role = Role::Process;
        put(chain, Held { id, role, task });
    }
    gone
}

/// The living thread with `id`.
#[cfg(feature = "ktest")]
pub(crate) fn find(id: Pid) -> Option<Arc<Task>> {
    let chain = bucket(id).lock();
    seek(&chain, id).map(|(_, held)| held.task)
}

/// Whether `id` names `task`. Lets go of what it looks at while the chain
/// still has it, so that any lock may be held.
pub(super) fn is(id: Pid, task: &Arc<Task>) -> bool {
    let chain = bucket(id).lock();
    seek(&chain, id).is_some_and(|(_, held)| Arc::ptr_eq(&held.task, task))
}

/// Puts `task`, which is new, in the table under `id`.
pub(super) fn enter(id: Pid, task: &Arc<Task>) {
    let (role, task) = (Role::Thread, task.clone());
    put(&mut bucket(id).lock(), Held { id, role, task });
}

/// The thread with `id` ends: its heir has the id from here on, or nobody.
pub(super) fn leave(id: Pid) {
    let _gone = hand_on(&mut bucket(id).lock(), id);
}

/// Has `task` get `id` as soon as the thread that has it ends, unless it is
/// the one that has it.
pub(crate) fn bequeath(id: Pid, task: &Arc<Task>) {
    let _old = {
        let chain = bucket(id).lock();
        let held = seek(&chain, id).map(|(_, held)| held);
        let held = held.filter(|held| !Arc::ptr_eq(&held.task, task));
        held.and_then(|held| held.place().heir.replace(task.clone()))
    };
}

/// Undoes [`bequeath`] for a `task` that ends itself, whether or not it has
/// `id` by now. Another heir stays: the thread that has `task` end.
pub(crate) fn renounce(id: Pid, task: &Arc<Task>) {
    let _gone = {
        let mut chain = bucket(id).lock();
        let held = seek(&chain, id).map(|(_, held)| held);
        let is_heir = |heir: &mut Arc<Task>| Arc::ptr_eq(heir, task);
        let heir = held
            .as_ref()
            .and_then(|held| held.place().heir.take_if(is_heir));
        let has_it = held.is_some_and(|held| Arc::ptr_eq(&held.task, task));
        (heir, has_it.then(|| hand_on(&mut chain, id)))
    };
}

/// `task` gives up `old` for `id`, whose thread has ended. It has that by
/// [`bequeath`] unless the thread ended before.
pub(super) fn inherit(old: Pid, id: Pid, task: &Arc<Task>) {
    let _gone = take(&mut bucket(old).lock(), old);
    if !is(id, task) {
        let (role, task) = (Role::Process, task.clone());
        put(&mut bucket(id).lock(), Held { id, role, task });
    }
}
