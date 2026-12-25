//! Futexes whose word holds the TID of their owner. The kernel hands them
//! from one thread to the next, the best rank first, and lends the owner the
//! rank of the best real-time thread that waits, as [`pi`] works it out.
//!
//! A futex is known here only while threads wait for it, or between the end
//! of an owner and the moment when the next one has put its own TID into the
//! word. Only that thread can, as the one that ended may have had other
//! memory. Until then the word names nobody, or the one that ended, so what
//! is known here goes before what the word says.
//!
//! Lock order: [`LOCKS`], then the address space or a bucket, then what
//! `sched::wake` takes. Nothing sleeps under it: a word that is not in memory
//! is read in without it, and the call looks at everything again.

use alloc::sync::Arc;
use core::{
    cmp,
    sync::atomic::{fence, AtomicU8, Ordering},
};

use abi::{futex::*, Errno};
use pi::{Lent, Locks};

use super::{dequeue, has_plain_waiter, key, mark, Key, Room, Sleeper, Ticket, Waiter};
use crate::{
    mm::VirtAddr,
    process::{
        self, current,
        signal::{self, Restart},
        with_mm, Thread,
    },
    sched::{self, Task, WaitQueue},
    sync::{SpinLock, SpinLockGuard},
    time::wall::{self, Deadline},
    uaccess,
};

type Table = Locks<Key, Party>;

static LOCKS: SpinLock<Table> = SpinLock::new(Locks::new());

/// Those that wait until a thread is through with [`leave_all`].
static LEAVING: WaitQueue = WaitQueue::new();

/// A thread that has a futex or waits for one, which goes by its address.
#[derive(Clone)]
struct Party(Arc<Task>);

impl Party {
    fn thread(&self) -> &Thread {
        self.0.user().expect("only user threads have futexes")
    }

    fn stake(&self) -> &Stake {
        &self.thread().stake
    }

    /// The number that the caller knows it by, as it is in the word.
    fn shown_tid(&self) -> u32 {
        process::shown(self.thread().tid()) as u32
    }
}

impl PartialEq for Party {
    fn eq(&self, other: &Party) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Party {}

impl PartialOrd for Party {
    fn partial_cmp(&self, other: &Party) -> Option<cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Party {
    fn cmp(&self, other: &Party) -> cmp::Ordering {
        Arc::as_ptr(&self.0).cmp(&Arc::as_ptr(&other.0))
    }
}

/// What a thread has to do with [`LOCKS`], so that one that has nothing to do
/// with them need not look there.
#[derive(Default)]
pub struct Stake(AtomicU8);

/// The thread is or was known as an owner, or may be made one.
const OWNS: u8 = 1;
/// It waits, and nobody has handed it the futex.
const WAITS: u8 = 1 << 1;
/// It lets go of all it has, and gets no more until that is over.
const LEAVES: u8 = 1 << 2;
/// It has let go of all for good.
const GONE: u8 = 1 << 3;
/// Somebody waits until it is through.
const WATCHED: u8 = 1 << 4;

impl Stake {
    fn set(&self, flags: u8) -> u8 {
        self.0.fetch_or(flags, Ordering::SeqCst)
    }

    fn clear(&self, flags: u8) {
        self.0.fetch_and(!flags, Ordering::SeqCst);
    }

    fn has(&self, flags: u8) -> bool {
        self.0.load(Ordering::Acquire) & flags != 0
    }
}

/// Changes the word at `address` as `AddressSpace::update_word` does, unless
/// it cannot be written at once.
fn change(address: u64, change: impl Fn(u32) -> Option<u32>) -> Option<Result<u32, u32>> {
    let word = with_mm(|mm| {
        mm.with(|space| {
            let word = space.update_word(VirtAddr::new(address), change);
            // `bring_in` finds it again.
            drop(space.take_missing());
            word
        })
    });
    word.ok()
}

/// Has the word at `address` in memory where it can be written. The caller
/// holds no lock.
fn bring_in(address: u64) -> Result<(), Errno> {
    let stays = |_| None;
    with_mm(|mm| mm.with_faults(|space| space.update_word(VirtAddr::new(address), stays))).map(drop)
}

fn lend(lent: Lent<Party>) {
    for (party, rank) in lent {
        sched::lend(&party.0, rank);
    }
}

/// Hands the futex to the best of those that wait, if any does.
fn hand_over(mut locks: SpinLockGuard<'_, Table>, key: Key, is_unsettled: bool) -> bool {
    let Some((next, lent)) = locks.hand_over(key, is_unsettled) else {
        // Nobody is left to settle it.
        locks.settle(key);
        return false;
    };
    lend(lent);
    next.stake().clear(WAITS);
    drop(locks);
    sched::wake(&next.0);
    true
}

/// What came of an attempt to get a futex.
enum Attempt {
    Has,
    Fails(Errno),
    /// The word has to be brought into memory.
    IsAbsent,
    /// The word names this thread, which is to be looked up.
    Names(u32),
    /// The owner lets go of its futexes, or marks them in memory.
    Leaves(Arc<Task>),
    /// There is to be memory for the mark.
    NeedsRoom,
    /// The thread waits, which the mark says to other calls.
    Waits,
}

/// What a thread that waits is marked with.
struct Mark {
    ticket: Arc<Ticket>,
    room: Room<Waiter>,
}

/// A thread that a word named.
struct Named {
    tid: u32,
    task: Option<Arc<Task>>,
}

/// `FUTEX_LOCK_PI`, or `FUTEX_TRYLOCK_PI` if it `only_tries`.
pub fn lock(address: u64, key: Key, deadline: Deadline, only_tries: bool) -> Result<u64, Errno> {
    let me = Party(current().task().clone());
    let mut named = None;
    let mut mark: Option<Mark> = None;
    loop {
        match attempt(address, key, &me, named.as_ref(), mark.as_mut(), only_tries) {
            Attempt::Has => return Ok(0),
            Attempt::Fails(error) => return Err(error),
            Attempt::Waits => break,
            Attempt::NeedsRoom => {
                let new = || Mark {
                    ticket: Ticket::new(Sleeper::Task(me.0.clone()), key),
                    room: Room::new(),
                };
                mark.get_or_insert_with(new).room.make()?;
            }
            Attempt::IsAbsent => bring_in(address)?,
            Attempt::Names(tid) => {
                let task = process::named(tid as i32).and_then(process::find_thread);
                named = Some(Named { tid, task });
            }
            Attempt::Leaves(task) => await_leaving(&Party(task)),
        }
        // Others may change the word for ever.
        if signal::pending() {
            return Err(signal::interrupted(Restart::Always));
        }
    }
    let is_interrupted = wall::sleep_until_woken(deadline.into(), || {
        !me.stake().has(WAITS) || signal::pending()
    });
    let gives_up = {
        let mut locks = LOCKS.lock();
        let lent = locks.leave(&me);
        me.stake().clear(WAITS);
        lent.map(lend).is_some()
    };
    if let Some(mark) = mark {
        dequeue(&mark.ticket);
    }
    if !gives_up {
        settle(address, key, &me)
    } else if is_interrupted {
        Err(signal::interrupted(Restart::Always))
    } else {
        Err(Errno::ETIMEDOUT)
    }
}

fn attempt(
    address: u64,
    key: Key,
    me: &Party,
    named: Option<&Named>,
    marked: Option<&mut Mark>,
    only_tries: bool,
) -> Attempt {
    let own = me.shown_tid();
    let refused = |word: u32| match word & FUTEX_TID_MASK == own {
        true => Attempt::Fails(Errno::EDEADLK),
        false => Attempt::Fails(Errno::EINVAL),
    };
    let mut locks = LOCKS.lock();
    let owner = match locks.owner(key).cloned() {
        Some(owner) if locks.is_unsettled(key) => owner,
        Some(owner) => {
            let tid = owner.shown_tid();
            let fits = |word: u32| match word & FUTEX_TID_MASK {
                // Marked by the owner, which ends and then hands it over.
                0 => word & FUTEX_OWNER_DIED != 0,
                named => named == tid && named != own,
            };
            match change(address, |word| fits(word).then_some(word | FUTEX_WAITERS)) {
                Some(Ok(_)) => owner,
                Some(Err(word)) => return refused(word),
                None => return Attempt::IsAbsent,
            }
        }
        None => {
            let is_plain = has_plain_waiter(key);
            let word = change(address, |word| match word & FUTEX_TID_MASK {
                tid if tid == own || is_plain => None,
                0 => Some(word & FUTEX_OWNER_DIED | own),
                _ => Some(word | FUTEX_WAITERS),
            });
            let tid = match word {
                Some(Ok(word)) => word & FUTEX_TID_MASK,
                Some(Err(word)) => return refused(word),
                None => return Attempt::IsAbsent,
            };
            if tid == 0 {
                return Attempt::Has;
            }
            let Some(named) = named.filter(|named| named.tid == tid) else {
                return Attempt::Names(tid);
            };
            let Some(owner) = named.task.clone().map(Party) else {
                return Attempt::Fails(Errno::ESRCH);
            };
            // A thread that leaves later sees that it owns one.
            match owner.stake().set(OWNS) {
                stake if stake & GONE != 0 => return Attempt::Fails(Errno::ESRCH),
                stake if stake & LEAVES != 0 => return Attempt::Leaves(owner.0),
                _ => owner,
            }
        }
    };
    if only_tries {
        return Attempt::Fails(Errno::EAGAIN);
    }
    let Some(marked) = marked else {
        return Attempt::NeedsRoom;
    };
    if !mark(key, &marked.ticket, &mut marked.room) {
        return Attempt::NeedsRoom;
    }
    // Whoever changes the rank from here on sees that the thread waits.
    me.stake().set(OWNS | WAITS);
    fence(Ordering::SeqCst);
    let rank = me.0.scheduling().rank();
    match locks.wait(key, &owner, me, rank) {
        Ok(lent) => {
            lend(lent);
            Attempt::Waits
        }
        Err(pi::Deadlock) => {
            dequeue(&marked.ticket);
            me.stake().clear(WAITS);
            Attempt::Fails(Errno::EDEADLK)
        }
    }
}

/// Waits until `owner` is through with [`leave_all`], which may read its
/// robust list from slow storage, or until a signal comes.
fn await_leaving(owner: &Party) {
    LEAVING.wait_until(|| {
        let stake = owner.stake().set(WATCHED);
        (stake & LEAVES == 0 || signal::pending()).then_some(())
    });
}

/// Has the word name `me`, who has the futex, if it came from a thread that
/// ended. Hands it on if the word cannot be written.
fn settle(address: u64, key: Key, me: &Party) -> Result<u64, Errno> {
    let word = me.shown_tid() | FUTEX_WAITERS | FUTEX_OWNER_DIED;
    loop {
        let mut locks = LOCKS.lock();
        if locks.owner(key) != Some(me) || !locks.is_unsettled(key) {
            return Ok(0);
        }
        if change(address, |_| Some(word)).is_some() {
            locks.settle(key);
            return Ok(0);
        }
        drop(locks);
        if let Err(error) = bring_in(address) {
            hand_over(LOCKS.lock(), key, true);
            return Err(error);
        }
    }
}

/// `FUTEX_UNLOCK_PI`. Whose the futex is matters before what `address` is.
pub fn unlock(address: u64, private: bool) -> Result<u64, Errno> {
    let me = Party(current().task().clone());
    let own = me.shown_tid();
    let is_own = |word: u32| word & FUTEX_TID_MASK == own;
    loop {
        if !is_own(uaccess::read(address)?) {
            return Err(Errno::EPERM);
        }
        let key = key(address, private)?;
        let locks = LOCKS.lock();
        let (word, next) = match (locks.owner(key), locks.next(key)) {
            (None, _) if has_plain_waiter(key) => return Err(Errno::EINVAL),
            (Some(owner), _) if *owner != me => return Err(Errno::EINVAL),
            (_, None) => (0, None),
            (_, Some(next)) => (next.shown_tid() | FUTEX_WAITERS, Some(key)),
        };
        match (change(address, |old| is_own(old).then_some(word)), next) {
            (Some(Ok(_)), None) => return Ok(0),
            (Some(Ok(_)), Some(key)) => {
                hand_over(locks, key, false);
                return Ok(0);
            }
            (Some(Err(_)), None) => {}
            (Some(Err(_)), Some(_)) => return Err(Errno::EINVAL),
            (None, _) => {
                drop(locks);
                bring_in(address)?;
            }
        }
    }
}

/// Hands over every futex that the calling thread has, as it `ends` or its
/// memory does. `leave_robust` marks those on its list before.
pub fn leave_all(ends: bool, leave_robust: impl FnOnce()) {
    let me = Party(current().task().clone());
    let had = me.stake().set(LEAVES);
    leave_robust();
    if had & OWNS != 0 {
        hand_over_all(&me);
    }
    let left = if ends { GONE } else { 0 };
    if me.stake().0.swap(left, Ordering::SeqCst) & WATCHED != 0 {
        LEAVING.wake_all();
    }
}

fn hand_over_all(owner: &Party) {
    loop {
        let locks = LOCKS.lock();
        let Some(key) = locks.first_owned(owner) else {
            return;
        };
        hand_over(locks, key, true);
    }
}

/// Puts `task`, whose own rank has changed, where it belongs among those that
/// wait for the same futex.
pub fn rerank(task: &Arc<Task>) {
    let Some(thread) = task.user() else {
        return;
    };
    fence(Ordering::SeqCst);
    if thread.stake.has(WAITS) {
        let mut locks = LOCKS.lock();
        lend(locks.rerank(&Party(task.clone()), task.scheduling().rank()));
    }
}
