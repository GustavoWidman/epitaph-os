//! The completion queue: where results go, and who hears of them.
//!
//! A result that finds the ring full is kept until the program has made
//! room, after those that were kept before it, and a submission is refused
//! while too many are. So no request's result is ever lost. What else is
//! posted, for another ring or to say that a file or a buffer is free again,
//! is kept only as long as a submission would be taken.

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    pin::pin,
    sync::atomic::{fence, AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering},
};

use abi::{uring::*, Errno};
use handover::{parts::KeptResult, Why};
use line::{Line, Place};
use uring::setup::{at, unread};
use vfs::PollEvents;

use super::{Result, Ring, Room, User};
use crate::{
    kexec::memory::list_of,
    poll,
    process::{signal::Restart, work},
    sched::{self, Task},
    smp,
    sync::IrqSpinLock,
    time::Instant,
};

const READY: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);

/// A result, as a completion entry holds it.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Completion {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

struct State {
    /// The index of the next entry, which the program gets to see a copy of.
    tail: u32,
    overflow: VecDeque<Completion>,
    /// For what is in `overflow`.
    room: Room,
}

const SIZE: u64 = size_of::<Completion>() as u64;

/// A thread that waits for results, with its place on its stack.
struct Waiter {
    task: Arc<Task>,
    /// The index of the last one it waits for.
    until: u32,
    least: u32,
}

pub(super) struct Completions {
    state: IrqSpinLock<State>,
    tail: AtomicU32,
    /// How many results found a place.
    posted: AtomicU64,
    /// What [`Completions::counted`] was when a submission last began.
    begun: AtomicI64,
    /// How many results said that a timeout ran out, after which nobody
    /// goes on waiting.
    timeouts: AtomicU64,
    is_overflown: AtomicBool,
    waiters: IrqSpinLock<Line<Waiter>>,
    waiting: AtomicU32,
}

impl Completions {
    pub fn new(user: &Arc<User>) -> Completions {
        Completions {
            state: IrqSpinLock::new(State {
                tail: 0,
                overflow: VecDeque::new(),
                room: Room::none(user),
            }),
            tail: AtomicU32::new(0),
            posted: AtomicU64::new(0),
            begun: AtomicI64::new(0),
            timeouts: AtomicU64::new(0),
            is_overflown: AtomicBool::new(false),
            waiters: IrqSpinLock::new(Line::new()),
            waiting: AtomicU32::new(0),
        }
    }

    /// Those of the last kernel, of whose results the next has the index `tail`
    /// and `kept` found no place.
    pub fn arrived(user: &Arc<User>, tail: u32, kept: &[KeptResult]) -> Result<Completions, Why> {
        let mut overflow = VecDeque::new();
        let room = overflow.try_reserve_exact(kept.len());
        room.map_err(|_| Why::NoMemory)?;
        overflow.extend(kept.iter().map(|kept| {
            // Without `..`, as whoever adds a field has to see to it here.
            let KeptResult {
                user_data,
                result,
                flags,
            } = *kept;
            Completion {
                user_data,
                res: result,
                flags,
            }
        }));
        Ok(Completions {
            is_overflown: AtomicBool::new(!overflow.is_empty()),
            tail: AtomicU32::new(tail),
            state: IrqSpinLock::new(State {
                tail,
                room: Room::insisted(user, overflow.len() as u64 * SIZE),
                overflow,
            }),
            ..Completions::new(user)
        })
    }

    /// The index of the next result, and those that found no place. How many
    /// there were counts only for a timeout, or for who waits.
    pub fn recorded(&self) -> Result<(u32, Vec<KeptResult>), Errno> {
        let mut kept = list_of(self.kept())?;
        let state = self.state.lock();
        // Some may have come since.
        if state.overflow.len() > kept.capacity() {
            return Err(Errno::EAGAIN);
        }
        kept.extend(state.overflow.iter().map(|entry| KeptResult {
            user_data: entry.user_data,
            result: entry.res,
            flags: entry.flags,
        }));
        Ok((state.tail, kept))
    }

    /// How many results found no place.
    pub fn kept(&self) -> usize {
        self.state.lock().overflow.len()
    }

    pub fn has_overflown(&self) -> bool {
        self.is_overflown.load(Ordering::Acquire)
    }

    /// How many results there have been, but for those of timeouts. One less
    /// for a moment, when a timeout has been counted as one before its result
    /// is there.
    pub fn counted(&self) -> i64 {
        let posted = self.posted.load(Ordering::Acquire);
        posted as i64 - self.timeouts.load(Ordering::Relaxed) as i64
    }

    /// A submission begins: what it ends at once counts for the timeouts in
    /// it, which may come after what they are to count.
    pub fn begin_batch(&self) {
        self.begun.store(self.counted(), Ordering::Relaxed);
    }

    /// What [`Completions::counted`] was when the submission began.
    pub fn counted_before(&self) -> i64 {
        self.begun.load(Ordering::Relaxed)
    }

    /// How many results there have been.
    pub fn posted(&self) -> u32 {
        self.tail.load(Ordering::Acquire)
    }
}

impl Ring {
    fn cq_head(&self) -> u32 {
        self.rings.word(at::CQ_HEAD).load(Ordering::Acquire)
    }

    /// How many results there are to take.
    pub(super) fn unread(&self) -> u32 {
        let tail = self.completions.tail.load(Ordering::Acquire);
        unread(self.cq_head(), tail, self.layout.cq_entries)
    }

    /// Writes `entry` behind the last, if there is room.
    fn write(&self, state: &mut State, entry: Completion) -> bool {
        if unread(self.cq_head(), state.tail, self.layout.cq_entries) == self.layout.cq_entries {
            return false;
        }
        let Completion {
            user_data,
            res,
            flags,
        } = entry;
        let cqe = Cqe {
            user_data,
            res,
            flags,
        };
        let place = self.layout.cqe(state.tail);
        self.rings.write(place, cqe);
        if self.has(IORING_SETUP_CQE32) {
            self.rings.write(place + 16, [0u64; 2]);
        }
        state.tail = state.tail.wrapping_add(1);
        self.completions.tail.store(state.tail, Ordering::Release);
        // Nobody else writes while this holds the lock.
        let posted = self.completions.posted.load(Ordering::Relaxed);
        self.completions.posted.store(posted + 1, Ordering::Release);
        self.rings
            .word(at::CQ_TAIL)
            .store(state.tail, Ordering::Release);
        true
    }

    /// Posts a result. Whoever does says so afterwards with
    /// [`Ring::announce`], once for all that it posted.
    pub(super) fn post(&self, entry: Completion) {
        let mut state = self.completions.state.lock();
        if state.overflow.is_empty() && self.write(&mut state, entry) {
            return;
        }
        self.keep_for_later(&mut state, entry);
    }

    fn keep_for_later(&self, state: &mut State, entry: Completion) {
        state.room.insist(SIZE);
        state.overflow.push_back(entry);
        self.completions.is_overflown.store(true, Ordering::Release);
        self.raise(IORING_SQ_CQ_OVERFLOW);
    }

    /// Posts what is no request's result, as [`Ring::post`] does. `false` if
    /// the program has left too many untaken: no submission would be refused
    /// for this one.
    pub(super) fn post_extra(&self, entry: Completion) -> bool {
        let mut state = self.completions.state.lock();
        if state.overflow.is_empty() && self.write(&mut state, entry) {
            return true;
        }
        let has_room = !self.is_backlog_full(&state);
        if has_room {
            self.keep_for_later(&mut state, entry);
        }
        has_room
    }

    /// Tells the program that a result found no place at all.
    pub(super) fn count_lost(&self) {
        let lost = self.rings.word(at::CQ_OVERFLOW);
        lost.fetch_add(1, Ordering::Relaxed);
    }

    fn is_backlog_full(&self, state: &State) -> bool {
        let most = (4 * self.layout.cq_entries as usize).max(16384);
        !state.overflow.is_empty() && self.user.is_short() || state.overflow.len() >= most
    }

    /// Posts one of several results of a request, unless the ring is full:
    /// the request then ends with it.
    pub(super) fn post_more(&self, entry: Completion) -> bool {
        let mut state = self.completions.state.lock();
        state.overflow.is_empty() && self.write(&mut state, entry)
    }

    /// Moves what found the ring full to where there is room by now.
    pub(super) fn make_up(&self) {
        if !self.completions.has_overflown() {
            return;
        }
        let mut state = self.completions.state.lock();
        while let Some(&entry) = state.overflow.front() {
            if !self.write(&mut state, entry) {
                return;
            }
            state.overflow.pop_front();
            state.room.shrink(SIZE);
        }
        state.overflow = VecDeque::new();
        self.completions
            .is_overflown
            .store(false, Ordering::Release);
        self.lower(IORING_SQ_CQ_OVERFLOW);
    }

    /// `EBUSY` while the program leaves more results untaken than the kernel
    /// keeps for it.
    pub(super) fn check_backlog(&self) -> Result<()> {
        if !self.completions.has_overflown() {
            return Ok(());
        }
        self.make_up();
        match self.is_backlog_full(&self.completions.state.lock()) {
            false => Ok(()),
            true => Err(Errno::EBUSY),
        }
    }

    /// Tells whoever waits for results that some were posted, in a call that
    /// submits or else `from_elsewhere`.
    pub(super) fn announce(&self, from_elsewhere: bool) {
        // Orders the tail before the look at who waits, against those in
        // `count_for` and `rest`.
        fence(Ordering::SeqCst);
        if self.has_listeners.load(Ordering::Acquire) {
            self.end_counted_timeouts();
            self.signal(from_elsewhere);
        }
        if self.completions.waiting.load(Ordering::Relaxed) > 0 {
            let tail = self.completions.tail.load(Ordering::Relaxed);
            self.rouse(|waiter| tail.wrapping_sub(waiter.until) as i32 >= 0);
        }
        if self.is_watched.load(Ordering::Relaxed) {
            self.head.echo(READY | poll::BY_RING);
        }
    }

    fn rouse(&self, which: impl Fn(&Waiter) -> bool) {
        let _kicks = smp::hold_kicks();
        for waiter in self.completions.waiters.lock().iter() {
            if which(waiter) {
                waiter.task.set_woken();
                sched::wake(&waiter.task);
            }
        }
    }

    /// `count` pieces of work are left for whoever waits, the last of them
    /// for what came of `file`.
    pub(super) fn call_for_work(&self, count: u32, is_urgent: bool, file: Option<usize>) {
        if self.has_listeners.load(Ordering::Acquire) && !self.is_announced_by(file) {
            self.signal(false);
        }
        fence(Ordering::SeqCst);
        if self.completions.waiting.load(Ordering::Relaxed) > 0 {
            let unread = self.unread();
            self.rouse(|waiter| is_urgent || unread + count >= waiter.least);
        }
        if self.is_watched.load(Ordering::Relaxed) {
            self.head.echo(READY | poll::BY_RING);
        }
    }

    /// A timeout ran out: nobody waits for results beyond it.
    pub(super) fn count_timeout(&self) {
        self.completions.timeouts.fetch_add(1, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        if self.completions.waiting.load(Ordering::Relaxed) > 0 {
            self.rouse(|_| true);
        }
    }

    /// How many timeouts ran out.
    pub(super) fn ended_timeouts(&self) -> u64 {
        self.completions.timeouts.load(Ordering::Acquire)
    }

    /// Waits until there are `least` results, or until other than `timeouts`
    /// have run out, doing what is left for the calling thread. `ETIME` after
    /// `deadline`; an error only if there are no results at all.
    pub(super) fn wait(&self, least: u32, deadline: Option<Instant>, timeouts: u64) -> Result<()> {
        let least = least.min(self.layout.cq_entries);
        loop {
            self.do_work();
            self.make_up();
            let enough = || self.unread() >= least || self.ended_timeouts() != timeouts;
            if enough() {
                return Ok(());
            }
            let ready = || (enough() || self.has_work_for(least)).then_some(());
            let until = self.cq_head().wrapping_add(least);
            let rested = self.rest(until, least, deadline, ready);
            if let Ok(Some(())) = rested {
                continue;
            }
            // What is over by now woke nobody if it was less than `least`.
            self.do_work();
            self.make_up();
            return match rested {
                _ if self.unread() > 0 => Ok(()),
                Err(err) => Err(err),
                Ok(_) => Err(Errno::ETIME),
            };
        }
    }

    /// Whether the work left is worth doing for a thread that waits for
    /// `least` results.
    fn has_work_for(&self, least: u32) -> bool {
        let left = self.left.lock();
        let count = left.work.len() as u32;
        left.is_urgent || count > 0 && self.unread() + count >= least
    }

    /// Waits until there are more results than `posted`, or there is work to
    /// do; `None` after `deadline`.
    pub(super) fn wait_for_more(
        &self,
        posted: u32,
        deadline: Option<Instant>,
    ) -> Result<Option<()>> {
        let ready = || (self.completions.posted() != posted || self.has_work_for(0)).then_some(());
        self.rest(posted.wrapping_add(1), 0, deadline, ready)
    }

    /// Waits for `ready`, which is worth another look once the result before
    /// index `until` has come or there is work for whoever wants `least`.
    fn rest(
        &self,
        until: u32,
        least: u32,
        deadline: Option<Instant>,
        ready: impl Fn() -> Option<()>,
    ) -> Result<Option<()>> {
        let block = || poll::block(deadline, Some(Restart::Never), &ready);
        self.while_waiter(until, least, || work::through(block))
    }

    /// Runs `wait`, and wakes the calling thread meanwhile at each result and
    /// for all work.
    pub(super) fn while_told_of_all(&self, wait: impl FnOnce()) {
        self.while_waiter(self.completions.posted(), 0, wait);
    }

    /// Runs `wait` with the calling thread among those that wait for results.
    fn while_waiter<R>(&self, until: u32, least: u32, wait: impl FnOnce() -> R) -> R {
        let waiter = Waiter {
            task: sched::current(),
            until,
            least,
        };
        let place = pin!(Place::new());
        let place = place.as_ref();
        {
            let mut waiters = self.completions.waiters.lock();
            waiters.push(place, waiter);
            self.completions
                .waiting
                .store(waiters.len() as u32, Ordering::Relaxed);
        }
        fence(Ordering::SeqCst);
        let result = wait();
        let mut waiters = self.completions.waiters.lock();
        waiters.remove(place);
        self.completions
            .waiting
            .store(waiters.len() as u32, Ordering::Relaxed);
        result
    }
}
