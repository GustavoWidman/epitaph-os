//! Every program comes to rest while the kernel makes way for the next one:
//! all threads but the one that asks stand where they are about to go back to
//! user mode, with nothing held and nothing left to do in the kernel. The
//! freezer of a control group has the same way there, and keeps its own mark.
//!
//! A thread that rests is in a list, with what it goes on with. The list says
//! when all of them are there, and the record of the programs is made from it.
//! It exists only from [`Freeze::begin`] until that is dropped. So a machine
//! that never changes its kernel pays nothing: what a thread that waits or goes
//! to user mode looks at is the byte that it looks at for its group.
//!
//! Nobody is missed. Who starts a thread is in the list only once that is in
//! the table of processes, and who leaves the list counts as a change of it. So
//! if a walk over the table finds everybody in the list, and nothing changed in
//! it since before the walk, then no thread runs.
//!
//! Some may rest [after all others](Freeze::begin_before), as those need them to
//! get there. The walk that has them rest as well goes to everybody again, so
//! it finds who came meanwhile.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::{
    iter, mem,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use abi::Errno;

use super::{following, signal, work, Life, Pid, Process, Restart, Thread};
use crate::{
    arch::UserFrame,
    fs::fuse,
    kexec::memory::{make_room, push},
    log,
    sched::{self, Switches, Task, WaitQueue},
    sync::IrqSpinLock,
    time::{self, Instant},
    uring,
};

/// How long threads may take. One that is in the middle of a call finishes
/// what it does with a disk or a device.
const PATIENCE: Duration = Duration::from_secs(5);

/// How long all that are missing may sleep in the kernel without a switch.
/// Nothing ends such a wait soon, and everybody else stands still for them.
const STUCK: Duration = Duration::from_secs(1);
/// The same while a server of FUSE has something to do. It rests, so whoever
/// waits for it does not come.
const STUCK_AT_SERVER: Duration = Duration::from_millis(100);

/// The time between two walks over all threads, unless the last one comes in
/// before.
const BETWEEN_WALKS: Duration = Duration::from_millis(1);

/// Why a process has not ended that [waits](Process::waits_for_others).
pub(super) const NEEDS_A_WAIT: &str = "a process ends only once others have waited";

/// How many that are missing the log names.
const NAMED: usize = 10;

/// What a thread that rests goes on with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoesOn {
    /// The way to user mode, and the call that was interrupted there.
    ToUser(Option<Restart>),
    /// The wait for the child that it made with `vfork`.
    WithChild(Pid),
    /// Its call, which returns this under another kernel.
    InCall(u64),
}

#[derive(Clone, Copy, Debug)]
pub struct AtRest {
    pub tid: Pid,
    pub goes_on: GoesOn,
}

struct List {
    /// In the order of their numbers.
    threads: Vec<AtRest>,
    /// How often one came or left.
    changes: u64,
    /// How many there have to be for the one who waits to look again.
    wanted: usize,
    /// The number of the freeze, while there is one.
    round: Option<u64>,
    lacks_memory: bool,
}

static LIST: IrqSpinLock<List> = IrqSpinLock::new(List {
    threads: Vec::new(),
    changes: 0,
    wanted: 0,
    round: None,
    lacks_memory: false,
});

/// The number of the last freeze, for those that rest to see that there is
/// another one.
static ROUND: AtomicU64 = AtomicU64::new(0);

/// When that began, in ns.
static BEGAN: AtomicU64 = AtomicU64::new(0);

/// Where the thread that asks waits for the others.
static NEWS: WaitQueue = WaitQueue::new();

impl List {
    fn place_of(&self, tid: Pid) -> Result<usize, usize> {
        self.threads.binary_search_by_key(&tid, |one| one.tid)
    }

    fn has(&self, tid: Pid) -> bool {
        self.place_of(tid).is_ok()
    }
}

/// A place in the list of the freeze that it was made in.
struct Entry {
    tid: Pid,
    round: u64,
}

impl Entry {
    /// Enters thread `tid`, which is the caller. It has nothing left to do
    /// before it `goes_on`.
    fn new(tid: Pid, goes_on: GoesOn) -> Entry {
        let (round, is_news) = {
            let mut list = LIST.lock();
            let round = ROUND.load(Ordering::Relaxed);
            let mut is_news = false;
            if list.round == Some(round) {
                match list.place_of(tid) {
                    Ok(place) => list.threads[place].goes_on = goes_on,
                    Err(place) => match make_room(&mut list.threads, 1) {
                        Ok(()) => list.threads.insert(place, AtRest { tid, goes_on }),
                        Err(_) => list.lacks_memory = true,
                    },
                }
                list.changes += 1;
                is_news = list.threads.len() >= list.wanted || list.lacks_memory;
            }
            (round, is_news)
        };
        if is_news {
            NEWS.wake_all();
        }
        Entry { tid, round }
    }

    /// Whether there was no other freeze since.
    fn is_of_now(&self) -> bool {
        ROUND.load(Ordering::Acquire) == self.round
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        let mut list = LIST.lock();
        if list.round != Some(self.round) {
            return;
        }
        if let Ok(place) = list.place_of(self.tid) {
            list.threads.remove(place);
            list.changes += 1;
        }
    }
}

/// Whether the calling `thread` is to [`stand`] as soon as it can. A wait for
/// another program ends with that, which rests as well. A helper of a process
/// never is, as it would stand for the first thread, whose number it has: those
/// that it works for do not rest before it is done.
pub fn is_due(thread: &Thread) -> bool {
    !thread.is_helper && thread.process().membership().is_held()
}

/// When the last rest of all programs began.
pub(super) fn began() -> Instant {
    Instant::from_nanos(BEGAN.load(Ordering::Acquire))
}

/// Has the calling `thread` rest for as long as its process is held, after
/// which it `goes_on`. It holds nothing. The end of the process goes before
/// that, and signals wait.
pub fn stand(thread: &Thread, goes_on: GoesOn) {
    let process = thread.process();
    // A disk may still write to its program, or needs it to say that it is done.
    if !finish_transfers(thread, &|| !is_due(thread)) {
        return;
    }
    let entry = Entry::new(thread.tid(), goes_on);
    let is_over = || {
        let ends = matches!(process.life(), Life::Exiting(_)) || signal::is_to_end(thread);
        (ends || !is_due(thread) || !entry.is_of_now()).then_some(())
    };
    process.resumed.wait_until(is_over);
}

/// Waits until no disk needs the calling `thread` or writes to its program.
/// Returns whether that is so: a server of files may take long, and the thread
/// waits for one no longer than until it `is_over` or the process ends.
pub fn finish_transfers(thread: &Thread, is_over: &dyn Fn() -> bool) -> bool {
    let process = thread.process();
    // Its requests are no part of the call that it may be in.
    let _no_way = thread.gives_no_way();
    let ends = || matches!(process.life(), Life::Exiting(_)) || signal::is_to_end(thread);
    let is_over = || ends() || is_over();
    uring::finish_transfers(&is_over, &|ready| process.resumed.wait_until(ready));
    if is_over() {
        return false;
    }
    work::finish_transfers();
    true
}

/// Runs `wait`, which waits for as long as the calling `thread` has no use for
/// user mode and its process is not held. In the latter case the thread rests
/// and then waits on. Its control group counts it as one that stands still all
/// the time. The end of the process stops that.
pub(super) fn wait_apart(thread: &Thread, goes_on: GoesOn, wait: impl Fn()) {
    let ends = || matches!(thread.process().life(), Life::Exiting(_)) || signal::is_to_end(thread);
    thread.while_resting(|| loop {
        wait();
        if !is_due(thread) || ends() {
            break;
        }
        stand(thread, goes_on);
    });
}

/// Has the calling thread rest where it waited, if that is all that interrupted
/// the wait, and reports whether the wait goes on. For a call that cannot be
/// made again: under another kernel it returns `result`.
pub fn stand_here(thread: &Thread, result: u64) -> bool {
    match thread.take_restart() {
        Some(Restart::Rested(_)) => {
            stand(thread, GoesOn::InCall(result));
            true
        }
        other => {
            other.into_iter().for_each(|call| thread.set_restart(call));
            false
        }
    }
}

/// There is a process in the table that no thread of a program made.
pub(super) fn came() {
    LIST.lock().changes += 1;
}

/// Programs come that rested under the last kernel.
pub(super) fn arrive() {
    ROUND.fetch_max(1, Ordering::Relaxed);
}

/// While it is there, open files come to programs that go on from the last
/// kernel, whose tables have none of them yet.
pub(super) struct Opening(());

static OPENING: AtomicBool = AtomicBool::new(false);

impl Opening {
    pub(super) fn begin() -> Self {
        OPENING.store(true, Ordering::Relaxed);
        Self(())
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        OPENING.store(false, Ordering::Relaxed);
    }
}

/// Whether there is an [`Opening`].
pub fn is_opening() -> bool {
    OPENING.load(Ordering::Relaxed)
}

/// Whether programs ever came to rest under this kernel, or go on from the
/// last one.
#[inline]
pub(super) fn has_been() -> bool {
    ROUND.load(Ordering::Relaxed) != 0
}

/// All programs rest until it is dropped, but for the thread that made it, and
/// for those that rest later until [`Freeze::have_all_rest`].
pub struct Freeze {
    began: Instant,
    /// [`List::changes`] once all were there.
    changes: u64,
    /// The work of threads that have ended rests as well.
    orphans: Option<work::Held>,
}

/// What a walk over all threads found.
struct Walk {
    missing: usize,
    /// Changes if one of the missing ran meanwhile, or is another one.
    sign: u64,
    all_sleep: bool,
    /// How many of the missing end only once somebody else has waited.
    waiting: usize,
}

impl Freeze {
    /// Has all threads rest but for the calling `task`. `EBUSY` if one does
    /// not come, which the log names, or `EAGAIN` if all that do not come stand
    /// still for a tracer, which may rest itself. `EDEADLK` if they wait for a
    /// server of FUSE, which may rest as well. `ENOMEM` if there is no
    /// memory for the list, and `EINTR` if the caller is killed. Then all go
    /// on.
    ///
    /// Only one thread at a time may ask.
    pub fn begin(task: &Arc<Task>) -> Result<Freeze, Errno> {
        Self::begin_before(&[], task)
    }

    /// The same, but the processes in `later` go on for now, and so does
    /// whoever they start from the time that all others rest.
    pub fn begin_before(later: &[Arc<Process>], task: &Arc<Task>) -> Result<Freeze, Errno> {
        {
            let mut list = LIST.lock();
            assert!(list.round.is_none(), "two freeze all programs at once");
            debug_assert!(list.threads.is_empty(), "a list of another freeze");
            list.round = Some(ROUND.fetch_add(1, Ordering::AcqRel) + 1);
            list.lacks_memory = false;
        }
        let began = time::now();
        // Before anybody is to rest.
        BEGAN.store(began.as_nanos(), Ordering::Release);
        let mut freeze = Freeze {
            began,
            changes: 0,
            orphans: None,
        };
        freeze.wait_for_all_but(later, task)?;
        Ok(freeze)
    }

    /// Has those rest as well that went on after [`Freeze::begin_before`], which
    /// had the same `task`. Fails as [`Freeze::begin`] does.
    pub fn have_all_rest(&mut self, task: &Arc<Task>) -> Result<(), Errno> {
        // Theirs may be left by now.
        self.orphans = None;
        self.wait_for_all_but(&[], task)
    }

    fn wait_for_all_but(&mut self, later: &[Arc<Process>], task: &Arc<Task>) -> Result<(), Errno> {
        let caller = task.user().ok_or(Errno::ESRCH)?;
        let from = time::now();
        let mut quiet = (0, from);
        loop {
            let changes = LIST.lock().changes;
            let walk = walk(later, task);
            if LIST.lock().lacks_memory {
                self.give_up(&"no memory for the list of those that rest");
                return Err(Errno::ENOMEM);
            }
            if walk.missing == 0 && LIST.lock().changes == changes {
                self.changes = changes;
                self.orphans = work::hold_orphans(from + PATIENCE);
                if self.orphans.is_none() {
                    self.give_up(&"the work of a thread that has ended is not over");
                    return Err(Errno::EBUSY);
                }
                return Ok(());
            }
            if signal::is_killed(caller) {
                self.give_up(&"the thread that asked ends");
                return Err(Errno::EINTR);
            }
            // Whoever is to wait rests, and all rest until this is over.
            let is_hopeless = walk.missing != 0 && walk.missing == walk.waiting;
            if is_hopeless && LIST.lock().changes == changes {
                name_missing(later, task)?;
                self.give_up(&NEEDS_A_WAIT);
                return Err(Errno::EBUSY);
            }
            let now = time::now();
            if !walk.all_sleep || walk.missing == 0 || walk.sign != quiet.0 {
                quiet = (walk.sign, now);
            }
            let is_quiet_for = now.saturating_duration_since(quiet.1);
            let is_late = now.saturating_duration_since(from) >= PATIENCE;
            if (is_quiet_for >= STUCK_AT_SERVER || is_late) && !fuse::gate::are_done() {
                self.give_up(&"a thread waits for a server that rests");
                return Err(Errno::EDEADLK);
            }
            if is_quiet_for >= STUCK || is_late {
                let are_traced = name_missing(later, task)?;
                self.give_up(&"a thread does not come to rest");
                return Err(match are_traced {
                    true => Errno::EAGAIN,
                    false => Errno::EBUSY,
                });
            }
            let is_news = || {
                let list = LIST.lock();
                let is_news = list.threads.len() >= list.wanted || list.lacks_memory;
                (is_news && list.changes != changes).then_some(())
            };
            {
                let mut list = LIST.lock();
                list.wanted = list.threads.len() + walk.missing.max(1);
            }
            NEWS.wait_until_deadline(Some(now + BETWEEN_WALKS), is_news);
        }
    }

    /// How long programs rest already.
    pub fn lasts(&self) -> Duration {
        time::now().saturating_duration_since(self.began)
    }

    /// Whether everybody still rests who did when it began. One may have been
    /// killed since.
    pub fn is_whole(&self) -> bool {
        LIST.lock().changes == self.changes
    }

    /// Says `why` programs go on under this kernel.
    pub fn give_up(&self, why: &dyn core::fmt::Display) {
        log!(
            Error,
            "Epitaph cannot leave its programs: {why}; they rested for {} ms",
            self.lasts().as_millis()
        );
    }

    /// What the thread `tid` goes on with, or `None` for one that does not
    /// rest.
    pub fn goes_on(&self, tid: Pid) -> Option<GoesOn> {
        let list = LIST.lock();
        let place = list.place_of(tid).ok()?;
        Some(list.threads[place].goes_on)
    }
}

impl Drop for Freeze {
    fn drop(&mut self) {
        let threads = {
            let mut list = LIST.lock();
            list.round = None;
            mem::take(&mut list.threads)
        };
        drop(threads);
        let mut last = 0;
        while let Some(process) = following(last) {
            last = process.pid();
            process.membership().let_go();
            process.regroup();
            process.with_threads(|threads| threads.iter().for_each(sched::wake));
            sched::reschedule_if_needed();
        }
    }
}

impl Process {
    /// Whether nobody in the list stands for it: its last thread has left the
    /// table and it is no zombie yet, or its parent has yet to hear of its end,
    /// or it is about to go as no wait finds it.
    fn is_between(&self) -> bool {
        let has_threads = !self.with_threads(|threads| threads.is_empty());
        let state = self.state.lock();
        match state.life {
            Life::Zombie(_) => state.alone || self.is_untold(),
            _ => !has_threads,
        }
    }
}

/// All processes but those that rest `later`.
fn all_but(later: &[Arc<Process>]) -> impl Iterator<Item = Arc<Process>> + '_ {
    let mut last = 0;
    let all = iter::from_fn(move || {
        let process = following(last)?;
        last = process.pid();
        Some(process)
    });
    all.filter(|process| !later.iter().any(|other| Arc::ptr_eq(other, process)))
}

/// Goes to every process but those that rest `later`, marks those that have no
/// mark yet and wakes their threads, and looks who is not in the list but for
/// the calling `task`.
fn walk(later: &[Arc<Process>], task: &Arc<Task>) -> Walk {
    let mut found = Walk {
        missing: 0,
        sign: 0,
        all_sleep: true,
        waiting: 0,
    };
    for process in all_but(later) {
        let is_new = process.membership().hold();
        process.with_threads(|threads| {
            for other in threads.iter().filter(|other| !Arc::ptr_eq(other, task)) {
                if is_new {
                    signal::wake(other);
                }
                let tid = other.user().map_or(0, Thread::tid);
                if !LIST.lock().has(tid) {
                    let Switches {
                        voluntary,
                        involuntary,
                    } = other.switches();
                    found.missing += 1;
                    found.sign = (found.sign.rotate_left(5) ^ tid as u64)
                        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                        .wrapping_add(voluntary + involuntary);
                    found.all_sleep &= other.sleeps();
                }
            }
        });
        if process.is_between() {
            found.missing += 1;
            // Who sees to it is in no table.
            found.all_sleep = false;
            found.waiting += usize::from(process.waits_for_others());
        }
        sched::reschedule_if_needed();
    }
    found
}

/// Has the log name those that are not in the list, but for the calling `task`
/// and those that rest `later`, and reports whether each of them stands still
/// for a tracer.
fn name_missing(later: &[Arc<Process>], task: &Arc<Task>) -> Result<bool, Errno> {
    let mut missing = Vec::new();
    let mut are_traced = true;
    for process in all_but(later) {
        if process.is_between() {
            are_traced = false;
            log!(Error, "Epitaph waits for the end of {}", process.pid());
        }
        process.with_threads(|threads| {
            for other in threads.iter().filter(|other| !Arc::ptr_eq(other, task)) {
                let tid = other.user().map_or(0, Thread::tid);
                if LIST.lock().has(tid) {
                    continue;
                }
                are_traced &= other.user().is_some_and(|it| it.trace().is_standing());
                if missing.len() < NAMED {
                    push(&mut missing, (process.clone(), other.clone()))?;
                }
            }
            Ok(())
        })?;
    }
    for (process, other) in missing {
        let Some(thread) = other.user() else {
            continue;
        };
        let name = thread.comm();
        let name = String::from_utf8_lossy(&name);
        let name = name.escape_debug();
        let tid = thread.tid();
        if thread.trace().is_standing() {
            log!(
                Error,
                "Epitaph waits for {tid} {name}, which stands still for its tracer"
            );
            continue;
        }
        match process.frame_of_sleeping(&other) {
            Some(frame) => {
                let call = frame.syscall_number();
                log!(
                    Error,
                    "Epitaph waits for {tid} {name}, asleep in call {call}"
                );
            }
            None => log!(Error, "Epitaph waits for {tid} {name}, which runs"),
        }
    }
    Ok(are_traced)
}
