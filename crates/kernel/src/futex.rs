//! Futexes: threads sleep on a 32-bit word of user memory until another
//! thread wakes the word, or leave a watcher to be woken in their place.
//!
//! A word is known by a key. A private futex, or any word in a private
//! mapping, is the pair of its address space and its address; a word in a
//! shared mapping is the pair of the object that is mapped and the place
//! there, so every process that maps it meets on it. Address spaces and
//! objects go by numbers that are never given again: a waiter keeps neither
//! of them alive, and may stay in its queue when the word is long gone.
//!
//! Waiters sit in buckets by the hash of their key, each under its own lock,
//! so that futexes on different words do not contend. [`pi`] has the futexes
//! that the kernel hands from owner to owner.
//! Lock order: a bucket, then the bucket with the higher index (only
//! `requeue` holds two), then what `sched::wake` takes.

pub mod pi;

use alloc::{sync::Arc, vec::Vec};
use core::{
    cell::{Cell, RefCell, UnsafeCell},
    ops::Range,
    ptr::NonNull,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use abi::{futex::*, Errno, Pod};
use vfs::{Line, PollEvents, Room, Watcher};

use crate::{
    cgroup::memory,
    mm::VirtAddr,
    poll::PAUSE,
    process::{
        self,
        signal::{self, Restart},
        slack, Mm,
    },
    sched::{self, Task},
    sync::IrqSpinLock,
    time::wall::{self, Deadline},
    uaccess,
};

/// `FUTEX_BITSET_MATCH_ANY`.
pub const MATCH_ANY: u32 = u32::MAX;

/// The bitset of a [`mark`], which no waiter may have.
const MARK: u32 = 0;

const BUCKETS: usize = 256;

/// What a waiter sleeps on. The page of the word may go to the disk and come
/// back in another frame, or go away and be made anew, which changes neither
/// kind of key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Private {
        mm: u64,
        address: u64,
    },
    /// What [`AddressSpace::shared_place`] says.
    ///
    /// [`AddressSpace::shared_place`]: crate::mm::user::AddressSpace::shared_place
    Shared {
        object: u64,
        place: u64,
    },
}

impl Key {
    fn bucket(self) -> usize {
        let (a, b) = match self {
            Key::Private { mm, address } => (mm, address),
            Key::Shared { object, place } => (object, place),
        };
        let mixed = (a.rotate_left(29) ^ b).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        (mixed >> 56) as usize % BUCKETS
    }
}

/// Whom a wake reaches.
enum Sleeper {
    /// A thread that sleeps until then.
    Task(Arc<Task>),
    /// What a thread left to wait for it.
    Watcher(Arc<dyn Watcher>),
}

/// What a waiter and the threads that wake or move it share.
pub struct Ticket {
    sleeper: Sleeper,
    /// The bucket the waiter is in, which `requeue` changes under both
    /// buckets' locks.
    bucket: AtomicUsize,
    /// Its place there, which changes with it.
    place: AtomicU64,
    /// Cleared, under the bucket's lock, when a waker takes the waiter out.
    queued: AtomicBool,
    /// The next of those that a waker took out with it, for [`Taken`].
    next: UnsafeCell<Option<Arc<Ticket>>>,
}

// SAFETY: only the owner of the one `Taken` that a ticket is ever in uses `next`,
// and that owner is one at a time.
unsafe impl Sync for Ticket {}

impl Ticket {
    fn new(sleeper: Sleeper, key: Key) -> Arc<Ticket> {
        Arc::new(Ticket {
            sleeper,
            bucket: AtomicUsize::new(key.bucket()),
            place: AtomicU64::new(0),
            queued: AtomicBool::new(true),
            next: UnsafeCell::new(None),
        })
    }

    /// Whether no wake has reached it, as long as nobody takes it out.
    pub fn is_queued(&self) -> bool {
        self.queued.load(Ordering::Acquire)
    }
}

struct Waiter {
    key: Key,
    bitset: u32,
    ticket: Arc<Ticket>,
}

static WAITERS: [IrqSpinLock<Line<Waiter>>; BUCKETS] =
    [const { IrqSpinLock::new(Line::new()) }; BUCKETS];

/// The key of the word at `address` for the calling thread. `private` is the
/// `FUTEX_PRIVATE_FLAG`: the caller promises only its own address space
/// uses the word.
pub fn key(address: u64, private: bool) -> Result<Key, Errno> {
    if !address.is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }
    match private {
        true => Ok(Key::Private {
            mm: process::mm_serial(),
            address,
        }),
        false => process::with_mm(|mm| key_in(mm, address)),
    }
}

/// The key of the word at `address`, a multiple of 4, in `mm`.
fn key_in(mm: &Mm, address: u64) -> Result<Key, Errno> {
    let place = mm.with_faults(|space| space.shared_place(VirtAddr::new(address)))?;
    Ok(match place {
        Some((object, place)) => Key::Shared { object, place },
        None => Key::Private {
            mm: mm.serial(),
            address,
        },
    })
}

/// Reads the word under a bucket lock, which a page that is not in memory
/// cannot be read in under: `None` for that, when the caller drops the lock
/// and has [`bring_word`] read it in. `key` brought in the page of a shared
/// mapping, but a private one may have gone to swap since.
fn read_word(address: u64) -> Option<Result<u32, Errno>> {
    match uaccess::read_atomic(address) {
        Err(Errno::EFAULT) => None,
        read => Some(read),
    }
}

/// Brings the word at `address` into memory, with no lock held, after
/// [`read_word`] found it was not: `EFAULT` if nothing can be read there.
fn bring_word(address: u64) -> Result<(), Errno> {
    uaccess::read::<u32>(address).map(|_| ())
}

/// `FUTEX_WAIT`: sleeps while the word at `address` holds `expected`,
/// until a wake that matches `bitset`, `deadline`, or a signal, which has the
/// call restart as `restart` says. It may also return when nobody woke it, as it
/// does before long when there is no memory to wait with.
pub fn wait(
    address: u64,
    key: Key,
    expected: u32,
    bitset: u32,
    deadline: Deadline,
    restart: Restart,
) -> Result<u64, Errno> {
    memory::settle_before_sleep();
    let sleeper = Sleeper::Task(sched::current());
    let ticket = match enqueue(address, key, expected, bitset, sleeper) {
        // Nobody could wake the thread, so that it is to look again soon.
        Err(Errno::ENOMEM) => {
            sched::sleep(PAUSE);
            return Ok(0);
        }
        ticket => ticket?,
    };
    // Another thread may take the signal, or `SIGCONT` end the stop, before
    // this one could look again.
    let is_interrupted = wall::sleep_until_woken(deadline.within(slack::own()), || {
        !ticket.is_queued() || signal::pending()
    });
    if !dequeue(&ticket) {
        Ok(0)
    } else if is_interrupted {
        Err(signal::interrupted(restart))
    } else {
        Err(Errno::ETIMEDOUT)
    }
}

/// A word that `wait_any` waits on.
pub struct Wanted {
    pub address: u64,
    pub key: Key,
    pub expected: u32,
}

/// `futex_waitv`: sleeps while every word holds what is expected of it,
/// until one is woken, `deadline`, or a signal. Returns the index of one that
/// was woken.
pub fn wait_any(words: &[Wanted], deadline: Deadline) -> Result<u64, Errno> {
    let mut tickets: Vec<Arc<Ticket>> = Vec::with_capacity(words.len());
    memory::settle_before_sleep();
    // Takes every ticket back, so that nobody can wake another, and returns
    // the last that was woken.
    let leave = |tickets: &[Arc<Ticket>]| {
        let mut last = None;
        for (index, ticket) in tickets.iter().enumerate() {
            if !dequeue(ticket) {
                last = Some(index as u64);
            }
        }
        last
    };
    for word in words {
        let sleeper = Sleeper::Task(sched::current());
        match enqueue(word.address, word.key, word.expected, MATCH_ANY, sleeper) {
            Ok(ticket) => tickets.push(ticket),
            Err(error) => return leave(&tickets).ok_or(error),
        }
    }
    let is_interrupted = wall::sleep_until_woken(deadline.within(slack::own()), || {
        tickets.iter().any(|ticket| !ticket.is_queued()) || signal::pending()
    });
    match leave(&tickets) {
        Some(index) => Ok(index),
        None if is_interrupted => Err(signal::interrupted(Restart::Sys)),
        None => Err(Errno::ETIMEDOUT),
    }
}

/// Has `watcher` woken as [`wait`] would be, without waiting. It stays in the
/// queue until then or until [`dequeue`] takes it out.
pub fn enlist(
    address: u64,
    key: Key,
    expected: u32,
    bitset: u32,
    watcher: Arc<dyn Watcher>,
) -> Result<Arc<Ticket>, Errno> {
    enqueue(address, key, expected, bitset, Sleeper::Watcher(watcher))
}

/// Puts `sleeper` in the queue, unless the word at `address` does not hold
/// `expected`.
fn enqueue(
    address: u64,
    key: Key,
    expected: u32,
    bitset: u32,
    sleeper: Sleeper,
) -> Result<Arc<Ticket>, Errno> {
    if bitset == 0 {
        return Err(Errno::EINVAL);
    }
    let ticket = Ticket::new(sleeper, key);
    let mut room = Room::new();
    // The word is read under the lock a waker takes, so a waker that changes
    // it and then wakes cannot slip in between.
    loop {
        let mut waiters = WAITERS[key.bucket()].lock();
        let is_here = match read_word(address) {
            Some(word) if word? != expected => return Err(Errno::EAGAIN),
            word => word.is_some(),
        };
        if is_here && push(&mut waiters, key, bitset, &ticket, &mut room) {
            return Ok(ticket);
        }
        drop(waiters);
        match is_here {
            true => room.make()?,
            false => bring_word(address)?,
        }
    }
}

/// Adds the waiter that `ticket` is of, unless that takes memory that `room` has
/// not.
fn push(
    waiters: &mut Line<Waiter>,
    key: Key,
    bitset: u32,
    ticket: &Arc<Ticket>,
    room: &mut Room<Waiter>,
) -> bool {
    if !waiters.fits(room) {
        return false;
    }
    let ticket = ticket.clone();
    put(
        waiters,
        Waiter {
            key,
            bitset,
            ticket,
        },
        room,
    );
    true
}

/// Adds `waiter`, for whom there is room.
fn put(waiters: &mut Line<Waiter>, waiter: Waiter, room: &mut Room<Waiter>) {
    // Whoever takes it out looks at the place under the lock that is held.
    let place = waiters.next_place();
    waiter.ticket.place.store(place, Ordering::Relaxed);
    let pushed = waiters.push(waiter, room);
    pushed.unwrap_or_else(|_| unreachable!("there was room"));
}

/// Has the calls that wake or move waiters on `key` fail, as the task of `ticket`
/// waits for [`pi`] to hand it that futex, until [`dequeue`] takes the mark
/// away. Returns false if that takes memory that `room` has not.
fn mark(key: Key, ticket: &Arc<Ticket>, room: &mut Room<Waiter>) -> bool {
    push(&mut WAITERS[key.bucket()].lock(), key, MARK, ticket, room)
}

/// Whether anybody waits on `key` for a wake.
fn has_plain_waiter(key: Key) -> bool {
    let waiters = WAITERS[key.bucket()].lock();
    let mut waiters = waiters.iter();
    waiters.any(|(_, waiter)| waiter.key == key && waiter.bitset != MARK)
}

/// Takes a waiter that stopped waiting out of its bucket, and reports
/// whether it was still there, which means no wake took it.
pub fn dequeue(ticket: &Arc<Ticket>) -> bool {
    // A waiter that is out never gets back in.
    if !ticket.is_queued() {
        return false;
    }
    loop {
        let bucket = ticket.bucket.load(Ordering::Acquire);
        let mut waiters = WAITERS[bucket].lock();
        if !ticket.is_queued() {
            return false;
        }
        if ticket.bucket.load(Ordering::Acquire) != bucket {
            // Requeued to another bucket since the load above.
            continue;
        }
        waiters
            .remove(ticket.place.load(Ordering::Relaxed))
            .expect("a queued waiter is in its bucket");
        ticket.queued.store(false, Ordering::Release);
        return true;
    }
}

/// `FUTEX_WAKE`: wakes up to `count` waiters on `key` whose bitset meets
/// `bitset`, oldest first, and returns how many. Fails if one of them waits
/// for the futex itself.
pub fn wake(key: Key, count: u32, bitset: u32) -> Result<u64, Errno> {
    if bitset == 0 {
        return Err(Errno::EINVAL);
    }
    let taken = Taken::out_of(
        &mut WAITERS[key.bucket()].lock(),
        key,
        count,
        bitset,
        0..u64::MAX,
    );
    taken.wake().map(u64::from)
}

/// Waiters taken out of their bucket, the oldest first. They are woken once its
/// lock is free, so that none runs only to wait for it.
///
/// Each has a reference to the next, so that to take many needs no memory under
/// the lock, and none goes before it is woken. One whose time is up or that has
/// a signal meanwhile finds that it is not queued any more, returns as a woken
/// one and lets go of its own reference only. The wake then reaches a task that
/// does something else, which has to expect that.
#[derive(Default)]
struct Taken {
    first: Option<Arc<Ticket>>,
    last: Option<NonNull<Ticket>>,
    count: u32,
    /// A [`mark`] was among them.
    met_mark: bool,
}

impl Taken {
    /// Takes the oldest `count` waiters on `key` whose bitset meets `bitset`, of
    /// those at `places`.
    fn out_of(
        waiters: &mut Line<Waiter>,
        key: Key,
        count: u32,
        bitset: u32,
        places: Range<u64>,
    ) -> Taken {
        let mut taken = Taken::default();
        let met_mark = Cell::new(false);
        let is_meant = |waiter: &Waiter| {
            if waiter.key != key {
                return false;
            }
            if waiter.bitset == MARK {
                met_mark.set(true);
            }
            waiter.bitset & bitset != 0
        };
        waiters.extract(places, count, is_meant, |_, waiter| {
            waiter.ticket.queued.store(false, Ordering::Release);
            taken.add(waiter.ticket);
        });
        taken.met_mark = met_mark.get();
        taken
    }

    /// Adds `ticket`, which was in a bucket until now.
    fn add(&mut self, ticket: Arc<Ticket>) {
        self.count += 1;
        let place = match self.last.replace(NonNull::from(&*ticket)) {
            None => &mut self.first,
            // SAFETY: the last one is there, as this has it. A ticket leaves the
            // buckets once, so it is in no other `Taken`, whose owner alone uses
            // the link.
            Some(last) => unsafe { &mut *last.as_ref().next.get() },
        };
        *place = Some(ticket);
    }

    /// The first, which leaves.
    fn pop(&mut self) -> Option<Arc<Ticket>> {
        let ticket = self.first.take()?;
        // SAFETY: as in `add`.
        self.first = unsafe { (*ticket.next.get()).take() };
        Some(ticket)
    }

    /// Wakes them, and returns how many there are if no [`mark`] was among
    /// them.
    fn wake(mut self) -> Result<u32, Errno> {
        while let Some(ticket) = self.pop() {
            match &ticket.sleeper {
                Sleeper::Task(task) => sched::wake(task),
                Sleeper::Watcher(watcher) => watcher.clone().wake(PollEvents::IN),
            }
        }
        match self.met_mark {
            true => Err(Errno::EINVAL),
            false => Ok(self.count),
        }
    }
}

/// `FUTEX_REQUEUE` and `FUTEX_CMP_REQUEUE`: wakes up to `wake_count`
/// waiters on `from` and moves up to `requeue_count` more to `to`. With
/// `expected`, fails with `EAGAIN` unless the word at `address` holds it.
/// Returns how many were woken or moved. Those that there is no memory to move
/// are woken, and look at what they wait for themselves.
pub fn requeue(
    address: u64,
    from: Key,
    to: Key,
    wake_count: u32,
    requeue_count: u32,
    expected: Option<u32>,
) -> Result<u64, Errno> {
    let mut requeue = Requeue {
        from,
        to,
        wakes: wake_count,
        moves: requeue_count,
        among: None,
        is_unmarked: false,
        room: Room::new(),
    };
    let mut done = 0;
    loop {
        let (count, goes_on) = match requeue.step(address, expected)? {
            Step::Absent => {
                bring_word(address)?;
                continue;
            }
            Step::Moved(taken, moved, goes_on) => (taken.wake()? + moved, goes_on),
        };
        done += u64::from(count);
        if !goes_on {
            return Ok(done);
        }
        if requeue.room.make().is_err() {
            requeue.wakes = requeue.wakes.saturating_add(requeue.moves);
            requeue.moves = 0;
        }
    }
}

/// What is left of a call of [`requeue`].
struct Requeue {
    from: Key,
    to: Key,
    wakes: u32,
    moves: u32,
    /// The places on `from` where those are that the call is about and that it
    /// has not come by.
    among: Option<Range<u64>>,
    /// No [`mark`] is among them.
    is_unmarked: bool,
    room: Room<Waiter>,
}

/// What came of a step of [`requeue`].
enum Step {
    /// The word has to be brought into memory.
    Absent,
    /// Those to wake, how many others were moved, and whether there may be
    /// more to do once there is room.
    Moved(Taken, u32, bool),
}

impl Requeue {
    /// Wakes and moves as many as can be without memory being made.
    fn step(&mut self, address: u64, expected: Option<u32>) -> Result<Step, Errno> {
        let (from, to) = (self.from, self.to);
        let (from_bucket, to_bucket) = (from.bucket(), to.bucket());
        // Locked in index order, and released the other way round, which also
        // restores the interrupt state each lock saved.
        let mut low = WAITERS[from_bucket.min(to_bucket)].lock();
        let mut high =
            (from_bucket != to_bucket).then(|| WAITERS[from_bucket.max(to_bucket)].lock());
        // The call is about those that were there while the word held that, so
        // what it changes to between two steps makes no difference.
        if let Some(expected) = expected.filter(|_| self.among.is_none()) {
            match read_word(address) {
                Some(word) if word? != expected => return Err(Errno::EAGAIN),
                Some(_) => {}
                None => return Ok(Step::Absent),
            }
        }
        let (source, target) = match high.as_mut() {
            Some(high) if from_bucket > to_bucket => (high, Some(&mut low)),
            high => (&mut low, high),
        };
        let among = self.among.get_or_insert(0..source.next_place());
        let mut taken = Taken::out_of(source, from, self.wakes, MATCH_ANY, among.clone());
        self.wakes -= taken.count;
        // Nobody comes to those places any more, so one look is enough.
        if !self.is_unmarked {
            let is_mark = |(place, waiter): (u64, &Waiter)| {
                place < among.end && waiter.key == from && waiter.bitset == MARK
            };
            taken.met_mark |= source.iter().any(is_mark);
            self.is_unmarked = true;
        }
        if taken.met_mark {
            return Ok(Step::Moved(taken, 0, false));
        }
        let is_meant = |waiter: &Waiter| waiter.key == from;
        let is_full = Cell::new(false);
        let moved = match target {
            None => {
                let waiters = source.iter_mut().filter(|waiter| is_meant(waiter));
                let moved = waiters.take(self.moves as usize);
                moved.map(|waiter| waiter.key = to).count() as u32
            }
            Some(target) => {
                let target = RefCell::new((&mut **target, &mut self.room));
                let fits = |waiter: &Waiter| {
                    if is_full.get() || !is_meant(waiter) {
                        return false;
                    }
                    let (target, room) = &mut *target.borrow_mut();
                    is_full.set(!target.fits(room));
                    !is_full.get()
                };
                source.extract(among.clone(), self.moves, fits, |place, mut waiter| {
                    waiter.key = to;
                    among.start = place + 1;
                    // Whoever takes it out looks at both under the locks held
                    // here.
                    waiter.ticket.bucket.store(to_bucket, Ordering::Release);
                    let (target, room) = &mut *target.borrow_mut();
                    put(target, waiter, room);
                })
            }
        };
        self.moves -= moved;
        Ok(Step::Moved(taken, moved, is_full.get()))
    }
}

/// Wakes `count` waiters on the word at `address`, for a thread's
/// `clear_child_tid` at its exit.
pub fn wake_address(mm: &Arc<Mm>, address: u64, count: u32) {
    if !address.is_multiple_of(4) {
        return;
    }
    if let Ok(key) = key_in(mm, address) {
        let _ = wake(key, count, MATCH_ANY);
    }
}

/// Lets go of the futexes that thread `tid` holds and has on the robust list
/// at `head` in `mm`, as it will not come back to them: marks each as left
/// by its owner and wakes a thread that waits for it, which then repairs
/// what the futex protects. The list is user memory and may say anything.
pub fn leave_robust(mm: &Arc<Mm>, tid: u32, head: u64) {
    // An entry's lowest bit says that [`pi`] has the futex.
    let entry = |pointer: u64| pointer & !1;
    let is_pi = |pointer: u64| pointer & 1 != 0;
    let Some(list) = read_in::<RobustListHead>(mm, head) else {
        return;
    };
    let futex = |entry: u64| entry.wrapping_add_signed(list.futex_offset);
    let pending = entry(list.list_op_pending);
    let mut link = list.list;
    for _ in 0..ROBUST_LIST_LIMIT {
        let at = entry(link);
        if at == head {
            break;
        }
        // Whoever gets the futex may take the entry apart.
        let next = read_in::<u64>(mm, at);
        if at != pending {
            leave_word(mm, tid, futex(at), is_pi(link), false);
        }
        let Some(next) = next else {
            return;
        };
        link = next;
    }
    if pending != 0 {
        let is_pi = is_pi(list.list_op_pending);
        leave_word(mm, tid, futex(pending), is_pi, true);
    }
}

/// Lets go of the futex at `address` if `tid` holds it. While it was being
/// `changed`, the thread may have let go of it but woken nobody. One that
/// `is_pi` is handed over later.
fn leave_word(mm: &Arc<Mm>, tid: u32, address: u64, is_pi: bool, changed: bool) {
    if !address.is_multiple_of(4) {
        return;
    }
    let left = |word: u32| {
        let held = word & FUTEX_TID_MASK == tid;
        held.then_some(word & FUTEX_WAITERS | FUTEX_OWNER_DIED)
    };
    let word = mm.with_faults(|space| space.update_word(VirtAddr::new(address), left));
    match word {
        _ if is_pi => {}
        Ok(Ok(word)) if word & FUTEX_WAITERS != 0 => wake_address(mm, address, 1),
        Ok(Err(0)) if changed => wake_address(mm, address, 1),
        _ => {}
    }
}

fn read_in<T: Pod>(mm: &Arc<Mm>, address: u64) -> Option<T> {
    let mut bytes = [0; size_of::<RobustListHead>()];
    let bytes = &mut bytes[..size_of::<T>()];
    mm.with_faults(|space| space.copy_from_user(VirtAddr::new(address), bytes))
        .ok()?;
    T::read_from(bytes)
}
