//! The table that finds a thread by its number, while threads come and go,
//! fail to come, and take the number of their process.

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering},
    time::Duration,
};

use abi::{Errno, Signal};

use super::{
    check,
    process::{Gone, Lone},
    sched::Join,
    Test, TestResult,
};
use crate::{
    percpu::{self, CpuSet},
    process::{
        current, exec, init,
        membership::Birthplace,
        pid::{self, NewPid},
        signal::{self, SI_KERNEL},
        table, Pid,
    },
    sched::{self, State, Task},
    sync::IrqSpinLock,
    time,
};

pub(super) const TESTS: &[Test] = &[
    ("found_while_others_come", found_while_others_come),
    ("gone_unless_it_came", gone_unless_it_came),
    ("second_takes_number", second_takes_number),
    ("second_is_killed", second_is_killed),
    ("loser_leaves_heir", loser_leaves_heir),
];

/// Another thread of a [`Lone`] process.
struct Sibling {
    task: Arc<Task>,
    number: NewPid,
}

impl Sibling {
    /// One that nobody finds yet and that runs `body` once it is woken.
    fn new(of: &Lone, body: impl FnOnce() + Send + 'static) -> Result<Sibling, &'static str> {
        let number = pid::allocate().map_err(|_| "no id is free")?;
        let task = init::sibling_of(of.thread(), &number, move || {
            body();
            sched::exit
        });
        let task = task.map_err(|_| "no kernel stack")?;
        Ok(Sibling { task, number })
    }

    fn join(&self, of: &Lone) -> TestResult {
        Birthplace::reserve(of.thread(), None, true)
            .map_err(|_| "the clone was refused")?
            .add_thread(of.thread(), &self.task);
        Ok(())
    }

    fn id(&self) -> Pid {
        self.number.get()
    }

    /// Takes it out of the process as its end does. One that was woken to end
    /// still has its places, and the scheduler, which lets go of a dead task
    /// with interrupts masked, must not be the last to have it.
    fn leave(&self, of: &Lone) {
        let thread = self.task.user().expect("a user task");
        of.process.remove_thread(&self.task, thread, false);
        while Arc::strong_count(&self.task) > 1 {
            sched::yield_now();
        }
    }
}

/// Whether the table has just `task` for `id`.
fn names(id: Pid, task: Option<&Arc<Task>>) -> bool {
    match (table::find(id), task) {
        (Some(found), Some(task)) => Arc::ptr_eq(&found, task),
        (None, None) => true,
        _ => false,
    }
}

/// How many threads each CPU makes, and how many of them live at a time.
const COMING: usize = 2000;
const LIVING: usize = 48;
/// How many it makes before those that look for them get the CPU.
const AT_ONCE: usize = 16;

/// On every CPU one thread makes thousands of others and ends them, while a
/// second one looks up whatever number any of them made last. A thread is
/// found from when it joins its process until it leaves it, and whoever is
/// found by a number has that number.
fn found_while_others_come() -> TestResult {
    let online = percpu::online();
    let join = Join::new();
    let made: Arc<Vec<AtomicI32>> = Arc::new(online.iter().map(|_| AtomicI32::new(0)).collect());
    let making = Arc::new(AtomicUsize::new(online.len()));
    let found = Arc::new(AtomicUsize::new(0));
    for (place, cpu) in online.iter().enumerate() {
        let (tell, done) = (made.clone(), making.clone());
        join.spawn_on(CpuSet(1 << cpu), move || {
            let result = come_and_go(&tell[place]);
            done.fetch_sub(1, Ordering::AcqRel);
            result
        })?;
        let (made, making, found) = (made.clone(), making.clone(), found.clone());
        join.spawn_on(CpuSet(1 << cpu), move || {
            let mut wrong = false;
            while making.load(Ordering::Acquire) > 0 {
                for last in made.iter() {
                    let last = last.load(Ordering::Relaxed);
                    for id in (last - LIVING as Pid).max(1)..=last {
                        let Some(task) = table::find(id) else {
                            continue;
                        };
                        found.fetch_add(1, Ordering::Relaxed);
                        wrong |= task.user().is_none_or(|thread| thread.tid() != id);
                    }
                }
                sched::yield_now();
            }
            check(!wrong, "a number led to a thread that has another")
        })?;
    }
    join.wait(2 * online.len())?;
    check(found.load(Ordering::Relaxed) > 0, "no thread was found")
}

fn come_and_go(last: &AtomicI32) -> TestResult {
    let home = Lone::new(&Arc::new(Gone::default()), || {})?;
    home.process.begin_with(&home.task);
    let mut living = VecDeque::new();
    let mut result = Ok(());
    for count in 1..=COMING {
        let new = Sibling::new(&home, || {})?;
        result = result.and(check(names(new.id(), None), "found before it joined"));
        new.join(&home)?;
        last.store(new.id(), Ordering::Relaxed);
        result = result.and(check(names(new.id(), Some(&new.task)), "not found"));
        living.push_back(new);
        if living.len() > LIVING {
            result = result.and(end_one(&mut living, &home));
        }
        if count.is_multiple_of(AT_ONCE) {
            sched::yield_now();
        }
    }
    while !living.is_empty() {
        result = result.and(end_one(&mut living, &home));
    }
    let still = names(home.process.pid(), Some(&home.task));
    home.end();
    result?;
    check(still, "the first thread was lost")
}

/// Ends the first of `living`, or the last at every other call.
fn end_one(living: &mut VecDeque<Sibling>, home: &Lone) -> TestResult {
    let oldest = living.len().is_multiple_of(2);
    let one = match oldest {
        true => living.pop_front(),
        false => living.pop_back(),
    };
    let Some(one) = one else { return Ok(()) };
    let there = names(one.id(), Some(&one.task));
    one.leave(home);
    check(there, "a living thread was lost")?;
    check(names(one.id(), None), "found after it left")
}

/// A clone that fails once it has its number leaves nothing, and one that
/// joins a process that was killed meanwhile is found until it ends, like the
/// others.
fn gone_unless_it_came() -> TestResult {
    let home = Lone::new(&Arc::new(Gone::default()), || {})?;
    home.process.begin_with(&home.task);

    let failed = Sibling::new(&home, || {})?;
    let id = failed.id();
    let known = names(id, None);
    drop(failed);
    let claimed = pid::claim(id);
    let is_free = claimed.is_ok() && names(id, None);
    drop(claimed);

    let late = Sibling::new(&home, || {})?;
    kill(&home);
    late.join(&home)?;
    let joined = names(late.id(), Some(&late.task));
    late.leave(&home);
    let left = names(late.id(), None);
    let first = home.process.pid();
    let still = names(first, Some(&home.task));
    home.end();
    check(known, "a thread was found before it joined")?;
    check(is_free, "a clone that failed left its number in use")?;
    check(
        joined,
        "a thread that joined a killed process was not found",
    )?;
    check(left, "a thread was found after it left")?;
    check(still, "the first thread was lost")?;
    check(names(first, None), "a process that ended left its number")
}

fn kill(home: &Lone) {
    let _ = signal::send_process(&home.process, signal::info(Signal::SIGKILL, SI_KERNEL));
}

/// How long a thread gets to notice what it waits for.
const NOTICING: Duration = Duration::from_secs(2);

fn until(holds: impl Fn() -> bool) -> bool {
    let end = time::now() + NOTICING;
    while !holds() && time::now() < end {
        sched::yield_now();
    }
    holds()
}

/// A process whose second thread waits in `execve` for the end of the others.
struct Execs {
    home: Lone,
    second: Sibling,
    /// A third thread, which can outlive the first.
    third: Sibling,
    /// What the wait came to.
    outcome: Arc<IrqSpinLock<Option<Result<(), Errno>>>>,
    /// Lets the second thread end.
    over: Arc<AtomicBool>,
}

impl Execs {
    fn begin() -> Result<Execs, &'static str> {
        let home = Lone::new(&Arc::new(Gone::default()), || {})?;
        home.process.begin_with(&home.task);
        let outcome = Arc::new(IrqSpinLock::new(None));
        let over = Arc::new(AtomicBool::new(false));
        let (tell, end) = (outcome.clone(), over.clone());
        let second = Sibling::new(&home, move || {
            let current = current();
            let process = current.process();
            let waited = exec::end_other_threads(process, current.task());
            if waited.is_ok() {
                process.inherit_pid(current.task());
            }
            *tell.lock() = Some(waited);
            while !end.load(Ordering::Acquire) {
                sched::yield_now();
            }
        })?;
        let third = Sibling::new(&home, || {})?;
        second.join(&home)?;
        third.join(&home)?;
        sched::wake(&second.task);
        let execs = Execs {
            home,
            second,
            third,
            outcome,
            over,
        };
        let waits = until(|| execs.second.task.state() == State::Blocked);
        check(waits, "execve did not wait for the other threads")?;
        Ok(execs)
    }

    fn first_leaves(&self) {
        let (home, thread) = (&self.home, self.home.thread());
        home.process.remove_thread(&home.task, thread, false);
    }

    /// Whether the number of the process names `first` and that of the
    /// second thread `second`.
    fn has(&self, first: Option<&Arc<Task>>, second: Option<&Arc<Task>>) -> bool {
        names(self.home.process.pid(), first) && names(self.second.id(), second)
    }

    fn comes_to(&self, outcome: Result<(), Errno>) -> bool {
        self.home.process.thread_exited.wake_all();
        until(|| self.outcome.lock().is_some()) && *self.outcome.lock() == Some(outcome)
    }

    /// Ends the second thread, the last one, and then the process, and checks
    /// that their numbers name nobody.
    fn end(self) -> TestResult {
        self.over.store(true, Ordering::Release);
        self.second.leave(&self.home);
        let gone = self.has(None, None) && names(self.third.id(), None);
        self.home.end();
        check(gone, "a thread that ended left a number")
    }
}

/// The number of a process leads to its first thread until that ends, and
/// from the same moment on to the second one, which runs a program and still
/// has to wait for a third.
fn second_takes_number() -> TestResult {
    let execs = Execs::begin()?;
    let second = &execs.second.task;
    let before = execs.has(Some(&execs.home.task), Some(second));
    execs.first_leaves();
    let between = execs.has(Some(second), Some(second));
    execs.third.leave(&execs.home);
    let went_on = execs.comes_to(Ok(()));
    let after = execs.has(Some(second), None);
    execs.end()?;
    check(before, "execve took a number before its thread ended")?;
    check(between, "the number of the process named nobody")?;
    check(went_on, "execve did not go on once it was alone")?;
    check(after, "execve left the thread its old number")
}

/// A thread that is killed while it waits in `execve` for the others gives the
/// number of the process back, whether or not the first thread has ended.
fn second_is_killed() -> TestResult {
    for first_ended in [false, true] {
        let execs = Execs::begin()?;
        let second = &execs.second.task;
        if first_ended {
            execs.first_leaves();
        }
        kill(&execs.home);
        let failed = execs.comes_to(Err(Errno::EAGAIN));
        let first = (!first_ended).then_some(&execs.home.task);
        let after = execs.has(first, Some(second));
        if !first_ended {
            execs.first_leaves();
        }
        let left = execs.has(None, Some(second));
        execs.third.leave(&execs.home);
        execs.end()?;
        check(failed, "execve went on in a killed process")?;
        check(after, "a killed execve changed whom the number names")?;
        check(left, "a killed execve kept the number of the process")?;
    }
    Ok(())
}

/// Of two threads that run programs at once, the one that has to end gives up
/// only its own claim to the number of the process, not that of the other.
fn loser_leaves_heir() -> TestResult {
    let execs = Execs::begin()?;
    let (second, third) = (&execs.second.task, &execs.third.task);
    let lost = exec::end_other_threads(&execs.home.process, third);
    execs.first_leaves();
    let between = execs.has(Some(second), Some(second));
    execs.third.leave(&execs.home);
    let went_on = execs.comes_to(Ok(()));
    let after = execs.has(Some(second), None);
    execs.end()?;
    check(lost == Err(Errno::EAGAIN), "two threads ran programs")?;
    check(between, "the number of the process named nobody")?;
    check(went_on, "execve did not go on once it was alone")?;
    check(after, "execve left the thread its old number")?;

    // One that has the number by then hands it on.
    let home = Lone::new(&Arc::new(Gone::default()), || {})?;
    home.process.begin_with(&home.task);
    let loser = Sibling::new(&home, || {})?;
    let winner = Sibling::new(&home, || {})?;
    loser.join(&home)?;
    winner.join(&home)?;
    let id = home.process.pid();
    table::bequeath(id, &loser.task);
    home.process.remove_thread(&home.task, home.thread(), false);
    let had = names(id, Some(&loser.task));
    table::bequeath(id, &winner.task);
    table::renounce(id, &loser.task);
    let handed_on = names(id, Some(&winner.task));
    table::renounce(id, &winner.task);
    let gone = names(id, None);
    loser.leave(&home);
    winner.leave(&home);
    home.end();
    check(had, "the heir did not get the number")?;
    check(handed_on, "the number did not go to the other thread")?;
    check(gone, "a number that was given up names a thread")
}
