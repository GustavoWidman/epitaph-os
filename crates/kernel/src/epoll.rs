//! `epoll`: an interest list of open files and a ready list that the
//! files' heads fill.
//!
//! Each interest is a watcher on its file's head. When the file announces
//! an event the interest asked about, the interest puts itself on the
//! ready list, unless it is there already, and the epoll announces `IN` on
//! its own head, where `epoll_wait` callers and outer pollers watch. So a
//! wait costs the ready interests, not the watched ones. `epoll_wait`
//! checks each ready interest's file again: a level-triggered one that is
//! still ready stays on the list, at its end, an edge-triggered one waits
//! for the next event, and a one-shot one is disabled until
//! `EPOLL_CTL_MOD`.
//!
//! Several may look at once. Files are asked without the lock, as letting
//! go of one may end it and so come back here. A level-triggered interest
//! is on the list all the while, so that nobody else finds the list empty
//! and waits for an event that has been. It leaves once its file is found
//! not ready, unless something happened to it since that look began.
//!
//! An interest is known by its descriptor and open file, as on Linux. It
//! holds neither strongly; when the open file goes away, its release hook
//! takes the interest out of every list it is on.
//!
//! Interests count for the user who made the epoll, since a process can make
//! many more of them than it has descriptors. A walk over many lets go of the
//! lock, which keeps interrupts off, after every few.

mod list;
pub mod record;
mod user;

use alloc::{
    collections::{btree_map::Entry, BTreeMap},
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use core::{any::Any, fmt, ops::Bound, pin::Pin, ptr};

use abi::{EpollEvent, EpollFlags, Errno};
use vfs::{FileOps, OpenFile, PollEvents, PollHead, WatchPlace, Watcher};

use self::{
    list::{Kind, Link, List},
    user::User,
};
use crate::{
    mm,
    poll::{Head, BY_RING},
    sched,
    sync::{IrqSpinLock, IrqSpinLockGuard, Mutex},
};

/// Flags that change how an interest reports rather than what it waits for.
const PRIVATE: u32 = EpollFlags::EPOLLWAKEUP.0
    | EpollFlags::EPOLLONESHOT.0
    | EpollFlags::EPOLLET.0
    | EpollFlags::EPOLLEXCLUSIVE.0;
/// What an interest with `EPOLLEXCLUSIVE` may also ask for.
const EXCLUSIVE_OK: u32 = EpollFlags::EPOLLIN.0
    | EpollFlags::EPOLLOUT.0
    | EpollFlags::EPOLLERR.0
    | EpollFlags::EPOLLHUP.0
    | EpollFlags::EPOLLWAKEUP.0
    | EpollFlags::EPOLLET.0
    | EpollFlags::EPOLLEXCLUSIVE.0;
/// How many epolls may be around another, as Linux's `EP_MAX_NESTS`.
const MAX_NESTING: usize = 4;
/// How many ways may lead up from a file through two epolls, through three and
/// so on, as on Linux: each is one more announcement for an event of the
/// file. Any number of epolls may have the file itself.
const MAX_PATHS: [u32; MAX_NESTING] = [500, 100, 50, 10];
/// The `IN` an epoll announces when an interest becomes ready.
const READY: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
/// How many interests are gone through with a lock held.
const BATCH: usize = 64;

/// The most interests a user may have, as `/proc/sys/fs/epoll/max_user_watches`
/// shows and sets it.
pub static MAX_INTERESTS: AtomicU64 = AtomicU64::new(0);

/// Lets each user have as many interests as Linux does: those that fit in a
/// 25th of memory at the 192 bytes that each takes there.
pub fn init() {
    let interests = mm::stats().total_bytes / 25 / 192;
    MAX_INTERESTS.store(interests, Ordering::Relaxed);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    fd: i32,
    /// The open file's address, which its interest's weak reference keeps
    /// from being reused.
    file: usize,
}

/// Held while an epoll goes into another, from the check that they may nest
/// until they do.
static NESTING: Mutex<()> = Mutex::new(());

/// Where the files' heads leave the interests they call, for whoever next
/// looks at the epoll. So the CPUs that announce events keep away from what
/// those work on that wait for them: it takes a block of 128 bytes together with
/// the counts of its `Arc`, and the heap has each of those at a multiple of that.
/// Asking for the alignment would take twice as much, as the counts come first.
struct Gate {
    called: IrqSpinLock<List<Called>>,
    /// How many there are. Changed with the lock held.
    count: AtomicU32,
    /// `epoll_wait` callers, `poll` on the epoll and outer epolls watch it.
    head: Arc<Head>,
    /// Whom the interests count for: the real user who made the epoll. An
    /// interest that outlives the epoll still has the gate.
    user: Arc<User>,
    _rest: [u64; 8],
}

const _: () = assert!(size_of::<Gate>() + 2 * size_of::<AtomicUsize>() == 128);

impl Gate {
    /// Takes `interest` in, for who looks next.
    fn leave(&self, interest: &Arc<Interest>) {
        let mut called = self.called.lock();
        called.push(interest.clone());
        let count = self.count.load(Ordering::Relaxed) + 1;
        self.count.store(count, Ordering::Release);
    }

    /// Takes out the first `most` that were called.
    fn take(&self, most: usize) -> List<Called> {
        let mut called = self.called.lock();
        let count = self.count.load(Ordering::Relaxed) as usize;
        let rest = count.saturating_sub(most);
        self.count.store(rest as u32, Ordering::Relaxed);
        called.split(count, most)
    }
}

/// The list of interests in the gate.
struct Called;

impl Kind for Called {
    fn link(interest: &Interest) -> &Link {
        &interest.called
    }
}

/// The list of interests that may be ready.
struct Ready;

impl Kind for Ready {
    fn link(interest: &Interest) -> &Link {
        &interest.ready
    }
}

pub struct Epoll {
    /// Held by `epoll_ctl` from the first of its steps to the last.
    changing: Mutex<()>,
    /// The epolls that this one is in.
    outer: IrqSpinLock<Near>,
    state: IrqSpinLock<State>,
    gate: Arc<Gate>,
}

/// Epolls next to another, by their addresses, each with how many interests
/// lie between the two.
#[derive(Default)]
struct Near(BTreeMap<usize, (Weak<Epoll>, u32)>);

impl Near {
    fn add(&mut self, epoll: &Arc<Epoll>) {
        let address = Arc::as_ptr(epoll) as usize;
        let new = || (Arc::downgrade(epoll), 0);
        self.0.entry(address).or_insert_with(new).1 += 1;
    }

    /// Takes one interest between the two away.
    fn remove(&mut self, epoll: &Epoll) {
        let address = ptr::from_ref(epoll) as usize;
        if let Entry::Occupied(mut near) = self.0.entry(address) {
            near.get_mut().1 -= 1;
            if near.get().1 == 0 {
                near.remove();
            }
        }
    }

    /// Up to [`BATCH`] of those after `last`, which goes on to the last of
    /// them; `None` at the end.
    fn next(&self, last: &mut Bound<usize>) -> Option<Vec<(Arc<Epoll>, u32)>> {
        let rest = self.0.range((*last, Bound::Unbounded)).take(BATCH);
        let mut next = Vec::new();
        let mut is_over = true;
        for (&address, (epoll, times)) in rest {
            next.extend(epoll.upgrade().map(|epoll| (epoll, *times)));
            *last = Bound::Excluded(address);
            is_over = false;
        }
        (!is_over).then_some(next)
    }
}

/// The ways from a file up through the epolls around it, by how many epolls
/// they lead through after the first.
#[derive(Default)]
struct Paths([u32; MAX_NESTING]);

impl Paths {
    /// Counts the ways that go on from `epoll`, to which `times` lead through
    /// `passed` others. `EINVAL` if there are too many.
    fn count(&mut self, epoll: &Epoll, passed: usize, times: u32) -> Result<(), Errno> {
        let mut is_end = true;
        let mut last = Bound::Unbounded;
        while let Some(outer) = epoll.around(&mut last) {
            for (outer, more) in outer {
                if passed == MAX_NESTING {
                    return Err(Errno::EINVAL);
                }
                is_end = false;
                self.count(&outer, passed + 1, times.saturating_mul(more))?;
            }
        }
        if !is_end || passed == 0 {
            return Ok(());
        }
        let count = &mut self.0[passed - 1];
        *count = count.saturating_add(times);
        match *count > MAX_PATHS[passed - 1] {
            true => Err(Errno::EINVAL),
            false => Ok(()),
        }
    }
}

struct State {
    interest: BTreeMap<Key, Arc<Interest>>,
    /// The epolls in this one.
    inner: Near,
    ready: List<Ready>,
    /// Goes on with everything that happens to the ready list.
    clock: u64,
}

struct Interest {
    me: Weak<Interest>,
    epoll: Weak<Epoll>,
    gate: Arc<Gate>,
    file: Weak<OpenFile>,
    /// The epoll that the file is, if it is one.
    inner: Option<Weak<Epoll>>,
    key: Key,
    head: Arc<dyn PollHead>,
    /// The requested events with `ERR` and `HUP`, and the flags. A one-shot
    /// interest that fired keeps only the flags. Changed under the epoll's
    /// state lock.
    events: AtomicU32,
    data: AtomicU64,
    /// On the ready list; changed under the state lock, as are `placed` and
    /// `stirred`.
    ready: Link,
    /// On the list of the gate.
    called: Link,
    /// Among the watchers of the head.
    watch_place: WatchPlace,
    /// Whether it is in the gate. What takes it out looks at its file after
    /// clearing this, and so sees what was announced while it was set.
    is_called: AtomicBool,
    /// When it last came to the end of the ready list.
    placed: AtomicU64,
    /// When something last happened that may have made it ready.
    stirred: AtomicU64,
}

impl Drop for Interest {
    fn drop(&mut self) {
        self.gate.user.remove();
    }
}

/// An interest as it was when somebody began to look at its file.
struct Look {
    interest: Arc<Interest>,
    events: u32,
    data: u64,
    at: u64,
}

impl Look {
    fn begin(interest: Arc<Interest>, state: &State) -> Look {
        Look {
            events: interest.events.load(Ordering::Relaxed),
            data: interest.data.load(Ordering::Relaxed),
            interest,
            at: state.clock,
        }
    }

    /// What it waits for and `file` has ready.
    fn found(&self, file: &OpenFile) -> PollEvents {
        file.poll() & PollEvents(self.events & !PRIVATE)
    }

    fn flag(&self, flag: EpollFlags) -> bool {
        self.events & flag.0 != 0
    }
}

impl Interest {
    fn watcher(&self) -> Arc<dyn Watcher> {
        self.me
            .upgrade()
            .expect("an interest is alive while in use")
    }

    fn watch_place(&self) -> Pin<&WatchPlace> {
        // SAFETY: an interest is made in its `Arc` and never leaves it.
        unsafe { Pin::new_unchecked(&self.watch_place) }
    }

    /// The events it waits for now, without the flags.
    fn wanted(&self) -> PollEvents {
        PollEvents(self.events.load(Ordering::Relaxed) & !PRIVATE)
    }

    fn flag(&self, flag: EpollFlags) -> bool {
        self.events.load(Ordering::Relaxed) & flag.0 != 0
    }

    /// Takes note of `events`, if it waits for them and nothing came since
    /// somebody last looked at the epoll.
    fn is_stirred_by(self: &Arc<Self>, events: PollEvents) -> bool {
        if !self.wanted().intersects(events) || self.is_called.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.gate.leave(self);
        true
    }

    /// Has the file's head call it from here on.
    fn listen(&self) {
        let shared = match self.flag(EpollFlags::EPOLLEXCLUSIVE) {
            true => PollEvents::SHARED,
            false => PollEvents(0),
        };
        self.head
            .watch(self.watch_place(), self.watcher(), self.wanted() | shared);
    }

    /// It may be ready: puts it on the ready list unless it is there.
    fn stir(self: &Arc<Self>, state: &mut State) {
        state.clock += 1;
        self.stirred.store(state.clock, Ordering::Relaxed);
        if !self.ready.is_in() {
            self.place(state);
        }
    }

    /// Puts it, which is not on the ready list, at the end of that.
    fn place(self: &Arc<Self>, state: &mut State) {
        state.clock += 1;
        self.placed.store(state.clock, Ordering::Relaxed);
        state.ready.push(self.clone());
    }
}

impl State {
    /// Takes in the first [`BATCH`] of the interests that were called.
    fn settle(&mut self, gate: &Gate) {
        if gate.count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut called = gate.take(BATCH);
        while let Some(interest) = called.pop() {
            interest.is_called.swap(false, Ordering::AcqRel);
            interest.stir(self);
        }
    }

    /// Takes `interest`, which is one of this epoll's, off the ready list if
    /// it is there.
    fn take_off(&mut self, interest: &Arc<Interest>) {
        // SAFETY: `place` alone puts interests on lists of this kind, and
        // each on the one of its own epoll.
        unsafe { self.ready.remove(interest) }
    }
}

impl Watcher for Interest {
    fn wake(self: Arc<Self>, events: PollEvents) {
        let gate = &self.gate;
        if self.is_stirred_by(events) && gate.head.is_watched() {
            gate.head.notify(READY | events & BY_RING);
        }
    }

    /// With `EPOLLEXCLUSIVE`. An epoll that nobody waits for will tell who
    /// looks at it next, and leaves the work to another.
    fn wake_to_share(self: Arc<Self>, events: PollEvents) -> bool {
        let gate = &self.gate;
        self.is_stirred_by(events)
            && gate.head.is_watched()
            && gate.head.share(READY | events & BY_RING)
    }

    fn released(self: Arc<Self>) {
        // No event puts it back on the list once the head has let go of it.
        self.head.unwatch(self.watch_place());
        if let Some(epoll) = self.epoll.upgrade() {
            epoll.forget(&self);
        }
    }
}

/// What `epoll_ctl` asks for.
#[derive(Clone, Copy, Debug)]
pub enum Control {
    Add(EpollEvent),
    Modify(EpollEvent),
    Delete,
}

impl Epoll {
    /// An epoll whose interests count for the real user `uid`.
    pub fn new(uid: u32) -> Arc<Epoll> {
        let gate = Arc::new(Gate {
            called: IrqSpinLock::new(List::new()),
            count: AtomicU32::new(0),
            head: Arc::new(Head::new()),
            user: User::of(uid),
            _rest: [0; 8],
        });
        Arc::new(Epoll {
            changing: Mutex::new(()),
            outer: IrqSpinLock::default(),
            state: IrqSpinLock::new(State {
                interest: BTreeMap::new(),
                inner: Near::default(),
                ready: List::new(),
                clock: 0,
            }),
            gate,
        })
    }

    pub fn head(&self) -> &Arc<Head> {
        &self.gate.head
    }

    /// `epoll_ctl` on descriptor `fd`, which is `file`; `me` is the epoll's
    /// own open file.
    pub fn control(
        self: &Arc<Self>,
        me: &Arc<OpenFile>,
        fd: i32,
        file: &Arc<OpenFile>,
        control: Control,
    ) -> Result<(), Errno> {
        if Arc::ptr_eq(me, file) {
            return Err(Errno::EINVAL);
        }
        let key = Key {
            fd,
            file: Arc::as_ptr(file) as usize,
        };
        let _changing = self.changing.lock();
        let changed = match control {
            Control::Add(event) => {
                let head = file.poll_head().ok_or(Errno::EPERM)?;
                return self.add(key, file, head, event);
            }
            Control::Modify(event) => self.modify(key, file, event),
            Control::Delete => self.delete(key, file),
        };
        changed.map_err(|error| match file.poll_head() {
            Some(_) => error,
            // It cannot be watched at all.
            None => Errno::EPERM,
        })
    }

    fn add(
        self: &Arc<Self>,
        key: Key,
        file: &Arc<OpenFile>,
        head: Arc<dyn PollHead>,
        event: EpollEvent,
    ) -> Result<(), Errno> {
        let inner = file.ops_as::<Epoll>();
        if event.events & EpollFlags::EPOLLEXCLUSIVE.0 != 0
            && (inner.is_some() || event.events & !EXCLUSIVE_OK != 0)
        {
            return Err(Errno::EINVAL);
        }
        let _nesting = inner.as_ref().map(|_| NESTING.lock());
        if let Some(inner) = &inner {
            self.may_hold(inner)?;
        }
        if self.state.lock().interest.contains_key(&key) {
            return Err(Errno::EEXIST);
        }
        let limit = MAX_INTERESTS.load(Ordering::Relaxed);
        if !self.gate.user.add(limit) {
            return Err(Errno::ENOSPC);
        }
        let events = event.events | PollEvents::ERR.0 | PollEvents::HUP.0;
        let event = EpollEvent { events, ..event };
        let interest = self.insert(key, file, head, event, inner.as_ref());
        // Whichever of two comes last, an interest or an epoll around its
        // epoll, sees the other here.
        let checked = match &inner {
            Some(inner) => check_paths_in(inner),
            None if self.outer.lock().0.is_empty() => Ok(()),
            None => {
                let _nesting = NESTING.lock();
                check_paths(file)
            }
        };
        if let Err(err) = checked {
            file.forget_release(&interest.watcher());
            self.forget(&interest);
            return Err(err);
        }
        self.begin(&interest, file);
        Ok(())
    }

    /// Puts an interest in `file` among the others, which goes with the file.
    /// It counts for the user already, and hears of no event yet.
    fn insert(
        self: &Arc<Self>,
        key: Key,
        file: &Arc<OpenFile>,
        head: Arc<dyn PollHead>,
        event: EpollEvent,
        inner: Option<&Arc<Epoll>>,
    ) -> Arc<Interest> {
        let interest = Arc::new_cyclic(|me| Interest {
            me: me.clone(),
            epoll: Arc::downgrade(self),
            gate: self.gate.clone(),
            file: Arc::downgrade(file),
            inner: inner.map(Arc::downgrade),
            key,
            head,
            events: AtomicU32::new(event.events),
            data: AtomicU64::new(event.data),
            ready: Link::default(),
            called: Link::default(),
            watch_place: WatchPlace::new(),
            is_called: AtomicBool::new(false),
            placed: AtomicU64::new(0),
            stirred: AtomicU64::new(0),
        });
        self.state.lock().interest.insert(key, interest.clone());
        if let Some(inner) = inner {
            self.state.lock().inner.add(inner);
            inner.outer.lock().add(self);
        }
        file.on_release(interest.watcher());
        interest
    }

    /// Has `interest` hear of what happens to `file`, and of what did.
    fn begin(&self, interest: &Arc<Interest>, file: &OpenFile) {
        interest.listen();
        self.check_now(interest, file);
    }

    fn modify(&self, key: Key, file: &Arc<OpenFile>, event: EpollEvent) -> Result<(), Errno> {
        if event.events & EpollFlags::EPOLLEXCLUSIVE.0 != 0 {
            return Err(Errno::EINVAL);
        }
        let interest = {
            let state = self.state.lock();
            let interest = state.interest.get(&key).ok_or(Errno::ENOENT)?.clone();
            if interest.flag(EpollFlags::EPOLLEXCLUSIVE) {
                return Err(Errno::EINVAL);
            }
            let events = event.events | PollEvents::ERR.0 | PollEvents::HUP.0;
            interest.events.store(events, Ordering::Relaxed);
            interest.data.store(event.data, Ordering::Relaxed);
            interest
        };
        // The head filters by what was asked at `ADD`; watch again for the
        // new events.
        interest.listen();
        self.check_now(&interest, file);
        Ok(())
    }

    fn delete(&self, key: Key, file: &OpenFile) -> Result<(), Errno> {
        let interest = {
            let state = self.state.lock();
            state.interest.get(&key).ok_or(Errno::ENOENT)?.clone()
        };
        let watcher = interest.watcher();
        // First, so that no event puts it back on the list.
        interest.head.unwatch(interest.watch_place());
        file.forget_release(&watcher);
        self.forget(&interest);
        Ok(())
    }

    /// Queues `interest` if its file is ready now.
    fn check_now(&self, interest: &Arc<Interest>, file: &OpenFile) {
        if !file.poll().intersects(interest.wanted()) {
            return;
        }
        interest.stir(&mut self.settled());
        self.gate.head.notify(READY);
    }

    /// The lists, once those that were called before are on the ready list.
    fn settled(&self) -> IrqSpinLockGuard<'_, State> {
        // What is called from here on comes after these.
        let mut before = self.gate.count.load(Ordering::Acquire) as usize;
        loop {
            let mut state = self.state.lock();
            state.settle(&self.gate);
            if before <= BATCH {
                return state;
            }
            before -= BATCH;
        }
    }

    /// What `look` makes of up to [`BATCH`] of the interests after `last`,
    /// which goes on to the last of them; `None` at the end.
    fn next_interests<T>(
        &self,
        last: &mut Bound<Key>,
        look: impl Fn(&Arc<Interest>, &State) -> Option<T>,
    ) -> Option<Vec<T>> {
        sched::reschedule_if_needed();
        let state = self.state.lock();
        let rest = state.interest.range((*last, Bound::Unbounded)).take(BATCH);
        let mut next = Vec::new();
        let mut is_over = true;
        for (&key, interest) in rest {
            next.extend(look(interest, &state));
            *last = Bound::Excluded(key);
            is_over = false;
        }
        (!is_over).then_some(next)
    }

    /// The files in it that are no epolls, some at a time.
    fn files(&self, last: &mut Bound<Key>) -> Option<Vec<Arc<OpenFile>>> {
        self.next_interests(last, |interest, _| match interest.inner {
            Some(_) => None,
            None => interest.file.upgrade(),
        })
    }

    /// Takes an interest that no head calls any more out of both lists.
    fn forget(&self, interest: &Arc<Interest>) {
        let mut state = self.settled();
        state.take_off(interest);
        let current = state.interest.get(&interest.key);
        // It may be out already, and another in its place.
        if !current.is_some_and(|current| Arc::ptr_eq(current, interest)) {
            return;
        }
        state.interest.remove(&interest.key);
        drop(state);
        self.leave(interest);
    }

    /// The epoll of `interest`, if that is in one, is in this one by one
    /// interest less. For whoever took `interest` out of those of this epoll.
    fn leave(&self, interest: &Interest) {
        if let Some(inner) = interest.inner.as_ref().and_then(Weak::upgrade) {
            inner.outer.lock().remove(self);
            self.state.lock().inner.remove(&inner);
        }
    }

    /// Whether `inner` may go into this epoll: `ELOOP` if this one is in
    /// that already, or if more than [`MAX_NESTING`] would be in one another.
    /// The caller holds [`NESTING`].
    fn may_hold(self: &Arc<Self>, inner: &Arc<Epoll>) -> Result<(), Errno> {
        let below = levels(inner, Epoll::inside, self, MAX_NESTING - 1)?;
        levels(self, Epoll::around, inner, MAX_NESTING - 1 - below)?;
        Ok(())
    }

    /// The next of the epolls in this one: see [`Near::next`].
    fn inside(&self, last: &mut Bound<usize>) -> Option<Vec<(Arc<Epoll>, u32)>> {
        self.state.lock().inner.next(last)
    }

    /// The next of the epolls that this one is in.
    fn around(&self, last: &mut Bound<usize>) -> Option<Vec<(Arc<Epoll>, u32)>> {
        self.outer.lock().next(last)
    }

    /// Hands up to `max` ready interests' events to `emit` and returns
    /// how many. What came to the list after the first was reported is for
    /// the next call, so that this one reports each once. An interest whose
    /// event `emit` refuses stays on the list.
    pub fn collect(
        &self,
        max: usize,
        mut emit: impl FnMut(EpollEvent) -> Result<(), Errno>,
    ) -> Result<usize, Errno> {
        drop(self.settled());
        let mut count = 0;
        let mut last = u64::MAX;
        while count < max {
            let Some(mut look) = self.next(last) else {
                break;
            };
            // Let go of outside the lock, as it may be the last to hold it.
            let Some(file) = look.interest.file.upgrade() else {
                self.discard(&look);
                continue;
            };
            let found = loop {
                let found = look.found(&file);
                if found.0 == 0 || self.claim(&mut look) {
                    break found;
                }
            };
            if found.0 == 0 {
                self.discard(&look);
                continue;
            }
            let event = EpollEvent {
                events: found.0,
                data: look.data,
            };
            if let Err(err) = emit(event) {
                self.refused(&look);
                return Err(err);
            }
            if count == 0 {
                last = look.at;
            }
            count += 1;
        }
        Ok(count)
    }

    /// Begins to look at the first interest on the ready list, if that came
    /// there no later than `last`. One that is level-triggered goes to the
    /// end, any other leaves.
    fn next(&self, last: u64) -> Option<Look> {
        let mut state = self.state.lock();
        if state.ready.first()?.placed.load(Ordering::Relaxed) > last {
            return None;
        }
        let interest = state.ready.pop()?;
        let look = Look::begin(interest, &state);
        if !look.flag(EpollFlags::EPOLLET) && !look.flag(EpollFlags::EPOLLONESHOT) {
            look.interest.place(&mut state);
        }
        Some(look)
    }

    /// Whether the event of `look` is the caller's to report. A one-shot
    /// interest has one event for all who look, and is disabled with that.
    /// If it is another by now, `look` begins anew.
    fn claim(&self, look: &mut Look) -> bool {
        if !look.flag(EpollFlags::EPOLLONESHOT) {
            return true;
        }
        let state = self.state.lock();
        let now = Look::begin(look.interest.clone(), &state);
        let same = (now.events, now.data) == (look.events, look.data);
        if same {
            let events = look.events & PRIVATE;
            look.interest.events.store(events, Ordering::Relaxed);
        } else {
            *look = now;
        }
        same
    }

    /// Nobody took the event of `look`, which the caller claimed.
    fn refused(&self, look: &Look) {
        {
            let mut state = self.settled();
            let interest = &look.interest;
            if interest.events.load(Ordering::Relaxed) == look.events & PRIVATE {
                interest.events.store(look.events, Ordering::Relaxed);
            }
            interest.stir(&mut state);
        }
        self.gate.head.notify(READY);
    }

    /// `look` found nothing: takes its interest off the ready list, unless
    /// something happened to it since.
    fn discard(&self, look: &Look) {
        let mut state = self.state.lock();
        if look.interest.stirred.load(Ordering::Relaxed) <= look.at {
            state.take_off(&look.interest);
        }
    }

    /// Whether some interest on the ready list is ready now. Interests
    /// found not ready leave the list.
    fn any_ready(&self) -> bool {
        drop(self.settled());
        loop {
            let look = {
                let state = self.state.lock();
                let first = state.ready.first();
                let Some(first) = first.and_then(|first| first.me.upgrade()) else {
                    return false;
                };
                Look::begin(first, &state)
            };
            let file = look.interest.file.upgrade();
            if file.is_some_and(|file| look.found(&file).0 != 0) {
                return true;
            }
            self.discard(&look);
        }
    }
}

/// Some of the epolls next to one, and where the next ones begin.
type Next = fn(&Epoll, &mut Bound<usize>) -> Option<Vec<(Arc<Epoll>, u32)>>;

/// The epolls that `next` gives for one of `level`, each once.
fn next_level(level: &[Arc<Epoll>], next: Next) -> Vec<Arc<Epoll>> {
    let mut found = BTreeMap::new();
    for epoll in level {
        let mut last = Bound::Unbounded;
        while let Some(some) = next(epoll, &mut last) {
            found.extend(
                some.into_iter()
                    .map(|(epoll, _)| (Arc::as_ptr(&epoll), epoll)),
            );
            sched::reschedule_if_needed();
        }
    }
    found.into_values().collect()
}

/// How many epolls one can go from `epoll`, each time to one of those that
/// `next` gives. `ELOOP` if that is more than `most`, or if it leads to
/// `end`.
fn levels(epoll: &Arc<Epoll>, next: Next, end: &Arc<Epoll>, most: usize) -> Result<usize, Errno> {
    let mut level = vec![epoll.clone()];
    for passed in 0..=most {
        if level.iter().any(|epoll| Arc::ptr_eq(epoll, end)) {
            return Err(Errno::ELOOP);
        }
        level = next_level(&level, next);
        if level.is_empty() {
            return Ok(passed);
        }
    }
    Err(Errno::ELOOP)
}

/// Whether there are no more ways than [`MAX_PATHS`] up from any file in
/// `epoll` or in the epolls in that. The caller holds [`NESTING`].
fn check_paths_in(epoll: &Arc<Epoll>) -> Result<(), Errno> {
    let mut level = vec![epoll.clone()];
    while !level.is_empty() {
        for epoll in &level {
            let mut last = Bound::Unbounded;
            while let Some(files) = epoll.files(&mut last) {
                files.iter().try_for_each(check_paths)?;
            }
        }
        level = next_level(&level, Epoll::inside);
    }
    Ok(())
}

/// Whether there are no more ways than [`MAX_PATHS`] up from `file`. The
/// caller holds [`NESTING`].
fn check_paths(file: &Arc<OpenFile>) -> Result<(), Errno> {
    let mut paths = Paths::default();
    let mut last = Bound::Unbounded;
    while let Some(hooks) = file.next_release_hooks(&mut last, BATCH) {
        for hook in hooks {
            let hook: Arc<dyn Any + Send + Sync> = hook;
            let interest = hook.downcast::<Interest>().ok();
            let epoll = interest.and_then(|interest| interest.epoll.upgrade());
            if let Some(epoll) = epoll {
                paths.count(&epoll, 0, 1)?;
            }
        }
        sched::reschedule_if_needed();
    }
    Ok(())
}

impl FileOps for Epoll {
    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        if self.any_ready() {
            READY
        } else {
            PollEvents(0)
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.gate.head.clone())
    }

    fn release(&self, _file: &OpenFile) {
        // Those on the ready list go when they are taken out of both.
        let interests = core::mem::take(&mut self.state.lock().interest);
        for interest in interests.into_values() {
            let watcher = interest.watcher();
            interest.head.unwatch(interest.watch_place());
            if let Some(file) = interest.file.upgrade() {
                file.forget_release(&watcher);
            }
            self.state.lock().take_off(&interest);
            self.leave(&interest);
            sched::reschedule_if_needed();
        }
        // No head calls any of them any more. The last ones called hold on to
        // the gate, and it to them.
        while self.gate.count.load(Ordering::Acquire) != 0 {
            drop(self.gate.take(BATCH));
        }
    }

    /// Lists registrations without holding the ready list lock while
    /// inspecting a file, whose last reference may go away here.
    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        let mut last = Bound::Unbounded;
        let look =
            |interest: &Arc<Interest>, state: &State| Some(Look::begin(interest.clone(), state));
        while let Some(some) = self.next_interests(&mut last, look) {
            for look in some {
                let Some(file) = look.interest.file.upgrade() else {
                    continue;
                };
                let stat = file.stat();
                let dev = vfs::Dev::decode(stat.dev);
                let device = u64::from(dev.major) << 20 | u64::from(dev.minor);
                writeln!(
                    out,
                    "tfd: {:8} events: {:8x} data: {:16x}  pos:{} ino:{:x} sdev:{device:x}",
                    look.interest.key.fd,
                    look.events,
                    look.data,
                    file.position(),
                    stat.ino
                )?;
            }
        }
        Ok(())
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[eventpoll]".to_vec()
    }
}
