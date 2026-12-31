//! All programs come to rest, or one of them does not and all go on. The
//! programs here are kernel threads with a user side that never leave the
//! kernel, so each does what a test needs at the time that it needs it.

use alloc::{sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use abi::{syscall_return, Errno, KernelSigaction, Signal, Sysno};
use cgroup::cpu::{Limit, Settings};
use cred::Cred;

use super::{
    check,
    last_pages::space_with_a_word,
    process::{Gone, Lone},
    rounds_of_race,
    sched::Join,
    Test, TestResult,
};
use crate::{
    arch::{TrapFrame, UserFrame as _},
    exec::HOST_PERSONALITY,
    fs::{
        fuse::test::Played,
        served::{turns::wait_or_rest, WRITABLE},
    },
    kexec::memory::scarce,
    mm::user::Fault,
    namespace::PidNs,
    poll::Head,
    process::{
        current,
        rest::{self, Freeze, GoesOn},
        signal,
        way::{self, Unread},
        work,
        workers::{Class, Identity, Job},
        FaultFrom, Life, Like, Restart, Rested,
    },
    sched::{self, Group, Place, WaitQueue},
    sync::Mutex,
    syscall,
    time::{self, skip, Instant},
    unix::{Ancillary, Flags, Kind, Socket},
};

pub(super) const TESTS: &[Test] = &[
    ("all_come_and_go_on", all_come_and_go_on),
    ("one_that_does_not_come", one_that_does_not_come),
    ("one_that_ends_is_missed", one_that_ends_is_missed),
    ("one_that_waits_for_a_server", one_that_waits_for_a_server),
    ("one_whose_server_rests", one_whose_server_rests),
    ("one_that_is_stopped", one_that_is_stopped),
    ("one_that_goes_through", one_that_goes_through),
    ("one_whose_peer_closes", one_whose_peer_closes),
    ("one_between_its_end", one_between_its_end),
    ("one_that_others_hold", one_that_others_hold),
    ("one_that_starts_others", one_that_starts_others),
    ("one_with_a_worker", one_with_a_worker),
    ("one_that_rests_later", one_that_rests_later),
    ("one_that_never_rests_later", one_that_never_rests_later),
    ("one_that_gives_way", one_that_gives_way),
    (
        "one_that_moved_a_part_gives_way",
        one_that_moved_a_part_gives_way,
    ),
    (
        "one_that_gives_way_to_a_signal",
        one_that_gives_way_to_a_signal,
    ),
    ("one_in_a_fault_gives_way", one_in_a_fault_gives_way),
    ("one_that_gives_no_way", one_that_gives_no_way),
    ("one_without_time", one_without_time),
    ("no_memory_for_the_list", no_memory_for_the_list),
];

const MOMENT: Duration = Duration::from_millis(1);
/// How long anything here may take.
const PATIENCE: Duration = Duration::from_secs(10);
/// How often a program is stopped, to be let go on at another step each time.
const STOPS: usize = 200;

/// What a test and its programs share.
#[derive(Default)]
struct Shared {
    is_over: AtomicBool,
    /// How often one of them rested and went on.
    rests: AtomicU32,
    /// Tells who waits for a server.
    server: Head,
}

/// Programs that run until the test is over.
struct Programs {
    shared: Arc<Shared>,
    all: Vec<Lone>,
    /// The one that asks the others to rest. It never runs.
    asks: Lone,
}

fn lone(body: impl FnOnce() + Send + 'static) -> Result<Lone, &'static str> {
    // All rest only once the work of threads that have ended is done.
    work::start_orphans();
    Ok(among_all(Lone::new(&Arc::new(Gone::default()), body)?))
}

/// Has `lone` rest with all others.
fn among_all(lone: Lone) -> Lone {
    lone.process.publish();
    lone.process.begin_with(&lone.task);
    lone
}

/// Rests whenever it is to, until the test is over or somebody ends it.
fn rests(shared: &Shared) {
    let current = current();
    while !shared.is_over.load(Ordering::Acquire) && !signal::is_killed(current.thread()) {
        match rest::is_due(current.thread()) {
            true => {
                rest::stand(current.thread(), GoesOn::ToUser(None));
                shared.rests.fetch_add(1, Ordering::AcqRel);
            }
            false => sched::sleep_until(time::now() + MOMENT),
        }
    }
}

impl Programs {
    /// As many that rest when they are to.
    fn new(count: usize) -> Result<Self, &'static str> {
        let mut programs = Self {
            shared: Arc::default(),
            all: Vec::new(),
            asks: lone(|| {})?,
        };
        for _ in 0..count {
            let shared = programs.shared.clone();
            programs.add(move || rests(&shared))?;
        }
        Ok(programs)
    }

    fn add(&mut self, body: impl FnOnce() + Send + 'static) -> TestResult {
        let lone = lone(body)?;
        sched::wake(&lone.task);
        self.all.push(lone);
        Ok(())
    }

    fn freeze(&self) -> Result<Freeze, Errno> {
        Freeze::begin(&self.asks.task)
    }

    /// Whether all but `others` of them went on `times` times.
    fn have_gone_on(&self, times: u32, others: usize) -> TestResult {
        let wanted = times * (self.all.len() - others) as u32;
        soon("not all go on", || {
            self.shared.rests.load(Ordering::Acquire) >= wanted
        })
    }

    fn end(self) {
        self.shared.is_over.store(true, Ordering::Release);
        self.all.into_iter().for_each(Lone::end);
        self.asks.end();
    }
}

fn soon(why: &'static str, is_so: impl Fn() -> bool) -> TestResult {
    let end = time::now() + PATIENCE;
    while !is_so() {
        check(time::now() < end, why)?;
        sched::sleep_until(time::now() + MOMENT);
    }
    Ok(())
}

fn since(start: Instant) -> Duration {
    time::now().saturating_duration_since(start)
}

/// Has `test` run with `count` programs, which end whatever it says.
fn with(count: usize, test: impl FnOnce(&mut Programs) -> TestResult) -> TestResult {
    let mut programs = Programs::new(count)?;
    let result = test(&mut programs);
    programs.end();
    result
}

fn all_come_and_go_on() -> TestResult {
    with(3, |programs| {
        for times in 1..=20 {
            let freeze = programs.freeze().map_err(|_| "they do not rest")?;
            for one in &programs.all {
                let goes_on = freeze.goes_on(one.thread().tid());
                check(goes_on == Some(GoesOn::ToUser(None)), "one is not there")?;
            }
            check(freeze.is_whole(), "one left")?;
            drop(freeze);
            programs.have_gone_on(times, 0)?;
        }
        Ok(())
    })
}

/// It sleeps where nothing but what it waits for ends that. The others go on.
fn one_that_does_not_come() -> TestResult {
    let _skips = skip::idle_time();
    static WAITS: WaitQueue = WaitQueue::new();
    with(2, |programs| {
        let shared = programs.shared.clone();
        programs.add(move || {
            WAITS.wait_until(|| shared.is_over.load(Ordering::Acquire).then_some(()));
        })?;
        let start = time::now();
        let result = programs.freeze().map(drop);
        let took = since(start);
        let gone_on = programs.have_gone_on(1, 1);
        programs.shared.is_over.store(true, Ordering::Release);
        WAITS.wake_all();
        check(result == Err(Errno::EBUSY), "all rest without one")?;
        let is_soon = (Duration::from_secs(1)..PATIENCE).contains(&took);
        check(is_soon, "it is given up at another time")?;
        gone_on
    })
}

/// A worker of a program is at a job that takes no notice of the rest, and does
/// not rest itself.
fn one_with_a_worker() -> TestResult {
    struct Watch(Arc<Shared>, AtomicBool);

    impl Job for Watch {
        fn perform(self: Arc<Self>) {
            while !self.0.is_over.load(Ordering::Acquire) {
                if rest::is_due(current().thread()) {
                    self.1.store(true, Ordering::Release);
                }
                sched::sleep_until(time::now() + MOMENT);
            }
        }

        fn withdrawn(self: Arc<Self>) {}
    }

    with(1, |programs| {
        let job = Arc::new(Watch(programs.shared.clone(), AtomicBool::new(false)));
        let (shared, its) = (programs.shared.clone(), job.clone());
        // A worker takes the memory of its program.
        let (mm, _) = space_with_a_word()?;
        let lone = Lone::in_space(&Arc::new(Gone::default()), mm, move || {
            let current = current();
            let workers = current.process().workers();
            workers.hand_in(Class::Unbounded, Identity::own(), its);
            rests(&shared);
            workers.close();
        })?;
        sched::wake(&lone.task);
        programs.all.push(among_all(lone));
        let process = &programs.all[1].process;
        soon("no worker is at the job", || {
            process.workers().are_at_work()
        })?;
        let freeze = programs.freeze().map_err(|_| "they do not rest")?;
        sched::sleep_until(time::now() + 5 * MOMENT);
        check(!job.1.load(Ordering::Acquire), "a worker is to rest")?;
        drop(freeze);
        programs.have_gone_on(1, 0)
    })
}

/// One in the middle of a call waits for the answer of a server of FUSE. That is
/// not told to give up, as it is for a signal, and the program rests once it
/// has the answer.
fn one_that_waits_for_a_server() -> TestResult {
    with(1, |programs| {
        let server = Arc::new(Played::new()?);
        let is_answered = Arc::new(AtomicBool::new(false));
        let (shared, asked, answered) =
            (programs.shared.clone(), server.clone(), is_answered.clone());
        programs.add(move || {
            answered.store(asked.ask().is_ok(), Ordering::Release);
            rests(&shared);
        })?;
        soon("nobody asks", || server.is_asked())?;
        let unique = server.read()?;
        let asks = programs.all[1].task.clone();
        let join = Join::new();
        let played = server.clone();
        join.spawn(move || {
            let is_held = || asks.user().is_some_and(rest::is_due);
            let held = soon("it does not hear of the rest", is_held);
            sched::sleep(20 * MOMENT);
            let is_told = played.is_asked();
            played.answer(unique)?;
            held?;
            check(!is_told, "the server hears of the rest")
        })?;
        let freeze = programs.freeze().map(drop);
        join.wait(1)?;
        check(freeze.is_ok(), "they do not rest")?;
        soon("the call failed", || is_answered.load(Ordering::Acquire))
    })
}

/// A server that rests answers nobody. Whoever waits for it does not come, and
/// the others do not stand still for long.
fn one_whose_server_rests() -> TestResult {
    with(1, |programs| {
        let server = Arc::new(Played::new()?);
        let (shared, asked) = (programs.shared.clone(), server.clone());
        programs.add(move || {
            let _ = asked.ask();
            rests(&shared);
        })?;
        soon("nobody asks", || server.is_asked())?;
        let start = time::now();
        let freeze = programs.freeze().map(drop);
        let took = since(start);
        server.answer(server.read()?)?;
        check(freeze == Err(Errno::EDEADLK), "another reason")?;
        check(took < Duration::from_millis(500), "all wait for the server")
    })
}

/// `SIGKILL` ends a program that rests, and whoever asked for the rest sees it.
fn one_that_ends_is_missed() -> TestResult {
    with(2, |programs| {
        let freeze = programs.freeze().map_err(|_| "they do not rest")?;
        let killed = &programs.all[0];
        let info = signal::info_from(Signal::SIGKILL, signal::SI_USER, 1, 0);
        signal::send_process(&killed.process, info).map_err(|_| "no signal")?;
        soon("nobody misses one that ended", || !freeze.is_whole())?;
        let goes_on = freeze.goes_on(killed.thread().tid());
        check(goes_on.is_none(), "one that ended rests")
    })
}

/// A stop that comes while a program rests interrupts its call as at any other
/// time, however soon it is over. One that never restarts fails, and the kernel
/// does not make it again.
fn one_that_is_stopped() -> TestResult {
    (0..STOPS).try_for_each(|_| is_stopped())
}

fn is_stopped() -> TestResult {
    let interrupted = syscall_return(Err(Errno::EINTR));
    with(0, |programs| {
        let failed = Arc::new(AtomicU32::new(0));
        let told = failed.clone();
        programs.add(move || {
            while !rest::is_due(current().thread()) {
                sched::sleep_until(time::now() + MOMENT);
            }
            let mut frame = frame_of_wait();
            assert!(syscall::may_make_again(&frame), "another call");
            let call = Restart::Rested(Rested::new(Like::Never));
            let again = signal::deliver(&mut frame, Some(call));
            let has_failed = again.is_none() && frame.return_value() == interrupted;
            told.store(1 + u32::from(has_failed), Ordering::Release);
        })?;
        let process = programs.all[0].process.clone();
        let send = |signal| {
            let info = signal::info_from(signal, signal::SI_USER, 1, 0);
            signal::send_process(&process, info).map_err(|_| "no signal")
        };
        let freeze = programs.freeze().map_err(|_| "it does not rest")?;
        send(Signal::SIGSTOP)?;
        drop(freeze);
        // It goes on the moment that it stops.
        let end = time::now() + PATIENCE;
        while !matches!(process.life(), Life::Stopped(_)) {
            check(time::now() < end, "it does not stop")?;
            sched::yield_now();
        }
        send(Signal::SIGCONT)?;
        soon("it does not go on", || failed.load(Ordering::Acquire) != 0)?;
        check(
            failed.load(Ordering::Acquire) == 2,
            "the kernel makes the call again",
        )
    })
}

/// That of a program in `epoll_pwait`, which never restarts.
fn frame_of_wait() -> TrapFrame {
    frame_of(Sysno::epoll_pwait)
}

/// The registers of a program in `call`.
fn frame_of(call: Sysno) -> TrapFrame {
    let mut frame = TrapFrame::new_user(0x1000, 0x2000);
    let number = HOST_PERSONALITY.syscall_number(call);
    frame.set_syscall_number(number.map_or(0, u64::from));
    frame
}

/// A rest may begin at any step of a thread on its way to user mode, also of
/// one that has just rested. None of them interrupts a call that never
/// restarts.
fn one_that_goes_through() -> TestResult {
    const RESTS: usize = 500;
    with(0, |programs| {
        let failed = Arc::new(AtomicU32::new(0));
        let (told, shared) = (failed.clone(), programs.shared.clone());
        programs.add(move || {
            let mut frame = frame_of_wait();
            while !shared.is_over.load(Ordering::Acquire) {
                let call = Rested::new(Like::Never);
                let again = signal::deliver(&mut frame, Some(Restart::Rested(call)));
                told.fetch_add(u32::from(again != Some(call)), Ordering::Relaxed);
                sched::reschedule_if_needed();
            }
        })?;
        for _ in 0..RESTS {
            drop(programs.freeze().map_err(|_| "it does not rest")?);
        }
        let failed = failed.load(Ordering::Relaxed);
        check(failed == 0, "a rest interrupted the call")
    })
}

/// The other end of a stream closes with bytes unread while the program that
/// waits for room rests. It hears of that as it would have in its wait, and the
/// next write finds the stream closed.
fn one_whose_peer_closes() -> TestResult {
    with(0, |programs| {
        let heard = Arc::new(AtomicU32::new(0));
        let other = Arc::new(Mutex::new(None));
        let (told, given) = (heard.clone(), other.clone());
        programs.add(move || {
            let current = current();
            // They belong to the network of whoever makes them.
            let (stream, end) = Socket::pair(Kind::Stream);
            *given.lock() = Some(end);
            let write = |nonblocking| {
                let flags = Flags {
                    no_signal: true,
                    ..Flags::default()
                };
                stream.send(&[0; 4096], Ancillary::default(), None, flags, nonblocking)
            };
            while write(true).is_ok() {}
            let interrupted = write(false);
            assert_eq!(interrupted, Err(Errno::EINTR), "it did not wait");
            let Some(Restart::Rested(call)) = current.thread().take_restart() else {
                panic!("something else interrupted it");
            };
            rest::stand(current.thread(), GoesOn::ToUser(None));
            current.thread().set_left(Some(call.left));
            let again = write(false);
            current.thread().set_left(None);
            let is_right = again == Err(Errno::ECONNRESET) && write(false) == Err(Errno::EPIPE);
            told.store(1 + u32::from(is_right), Ordering::Release);
        })?;
        let task = programs.all[0].task.clone();
        soon("it does not wait", || task.sleeps())?;
        let freeze = programs.freeze().map_err(|_| "it does not rest")?;
        let other = other.lock().take().ok_or("there is no other end")?;
        other.close(false);
        drop(freeze);
        soon("it does not go on", || heard.load(Ordering::Acquire) != 0)?;
        check(heard.load(Ordering::Acquire) == 2, "it hears of no reset")
    })
}

/// A process that has no thread any more and is no zombie yet is not at rest.
fn one_between_its_end() -> TestResult {
    const LASTS: Duration = Duration::from_millis(100);
    with(1, |programs| {
        let ends = lone(|| {})?;
        let process = ends.process.clone();
        process.remove_thread(&ends.task, ends.thread(), false);
        let start = time::now();
        let end = super::sched::Join::new();
        end.spawn(move || {
            sched::sleep_until(start + LASTS);
            ends.end();
            Ok(())
        })?;
        let result = programs.freeze().map(drop);
        let took = since(start);
        end.wait(1)?;
        result.map_err(|_| "they do not rest")?;
        check(took >= LASTS, "a process that was about to end is at rest")
    })
}

/// The first process of a pid namespace has ended and waits for a zombie in it.
/// If the parent or the tracer of that rests, nobody can have it go on, and all
/// go on at once. If the zombie is its own child, it is waited for.
fn one_that_others_hold() -> TestResult {
    const LASTS: Duration = Duration::from_millis(100);
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum By {
        Parent,
        Tracer,
        Itself,
    }
    for by in [By::Parent, By::Tracer, By::Itself] {
        with(1, |programs| {
            let pids = PidNs::INITIAL.nest(&Cred::root());
            let pids = pids.map_err(|_| "no pid namespace")?;
            let first = Lone::in_pids(&pids, || {})?;
            pids.set_reaper(&first.process);
            let zombie = Lone::in_pids(&pids, || {})?;
            for one in [&zombie, &first] {
                one.process.publish();
                one.process.begin_with(&one.task);
                one.process.remove_thread(&one.task, one.thread(), false);
            }
            pids.close();
            let outside = &programs.all[0].process;
            let (parent, tracer) = match by {
                By::Parent => (outside, None),
                By::Tracer => (&first.process, Some(outside)),
                By::Itself => (&first.process, None),
            };
            zombie.process.end_as_child_of(parent, tracer);
            let start = time::now();
            let end = super::sched::Join::new();
            end.spawn(move || {
                sched::sleep_until(start + LASTS);
                zombie.end();
                first.end();
                Ok(())
            })?;
            let result = programs.freeze().map(drop);
            let took = since(start);
            end.wait(1)?;
            match by {
                By::Itself => {
                    result.map_err(|_| "they do not rest")?;
                    check(took >= LASTS, "a process that was about to end is at rest")
                }
                By::Parent | By::Tracer => {
                    check(result == Err(Errno::EBUSY), "all rest without one")?;
                    check(took < LASTS, "they wait for what nobody does")
                }
            }
        })?;
    }
    Ok(())
}

/// It starts one after the other, and they rest as well.
fn one_that_starts_others() -> TestResult {
    let end = time::now() + PATIENCE;
    // The CPU that has them rest may stand still while all of them start.
    while !rests_while_it_starts(end)? {
        check(time::now() < end, "it started all of them at once")?;
    }
    Ok(())
}

/// Whether it had started some and not all when they rested.
fn rests_while_it_starts(end: Instant) -> Result<bool, &'static str> {
    let wanted = rounds_of_race(50) as u32;
    let mut met = false;
    with(1, |programs| {
        let started = Arc::new(AtomicU32::new(0));
        let (shared, count) = (programs.shared.clone(), started.clone());
        programs.add(move || {
            let current = current();
            let mut children = Vec::new();
            while !shared.is_over.load(Ordering::Acquire) {
                if rest::is_due(current.thread()) {
                    rest::stand(current.thread(), GoesOn::ToUser(None));
                } else if count.load(Ordering::Relaxed) == wanted {
                    sched::sleep_until(time::now() + MOMENT);
                } else {
                    let others = shared.clone();
                    let Ok(child) = lone(move || rests(&others)) else {
                        break;
                    };
                    sched::wake(&child.task);
                    children.push(child);
                    count.fetch_add(1, Ordering::Release);
                    // On one CPU the next rest comes between two of them.
                    sched::yield_now();
                }
            }
            children.into_iter().for_each(Lone::end);
        })?;
        loop {
            let freeze = programs.freeze().map_err(|_| "they do not rest")?;
            let look = || {
                let started = started.load(Ordering::Acquire);
                (started, programs.shared.rests.load(Ordering::Acquire))
            };
            let before = look();
            sched::sleep_until(time::now() + MOMENT);
            check(look() == before, "one runs")?;
            check(freeze.is_whole(), "one came")?;
            drop(freeze);
            met |= (1..wanted).contains(&before.0);
            if before.0 == wanted {
                return Ok(());
            }
            while started.load(Ordering::Acquire) == before.0 {
                check(time::now() < end, "it does not get to start them")?;
                sched::yield_now();
            }
        }
    })?;
    Ok(met)
}

/// It goes on while all others rest, and starts another one then, which goes on
/// as well. Both rest in the end, and not before.
fn one_that_rests_later() -> TestResult {
    with(2, |programs| {
        let started = Arc::new(AtomicU32::new(0));
        let may_start = Arc::new(AtomicBool::new(false));
        let (shared, count) = (programs.shared.clone(), started.clone());
        let asked = may_start.clone();
        programs.add(move || {
            let mut child = None;
            let current = current();
            while !shared.is_over.load(Ordering::Acquire) {
                if rest::is_due(current.thread()) {
                    rest::stand(current.thread(), GoesOn::ToUser(None));
                    shared.rests.fetch_add(1, Ordering::AcqRel);
                } else if asked.swap(false, Ordering::AcqRel) {
                    let others = shared.clone();
                    child = lone(move || rests(&others)).ok();
                    child.iter().for_each(|child| sched::wake(&child.task));
                    count.fetch_add(1, Ordering::Release);
                } else {
                    sched::sleep_until(time::now() + MOMENT);
                }
            }
            child.into_iter().for_each(Lone::end);
        })?;
        let later = [programs.all[2].process.clone()];
        let freeze = Freeze::begin_before(&later, &programs.asks.task);
        let mut freeze = freeze.map_err(|_| "the others do not rest")?;
        let rests = |freeze: &Freeze, at: usize| {
            let tid = programs.all[at].thread().tid();
            freeze.goes_on(tid).is_some()
        };
        let all = [0, 1, 2].map(|at| rests(&freeze, at));
        check(all == [true, true, false], "another one rests")?;
        may_start.store(true, Ordering::Release);
        soon("it stands still", || started.load(Ordering::Acquire) == 1)?;
        let is_due = rest::is_due(programs.all[2].thread());
        check(!is_due, "it is to rest already")?;
        let all_rest = freeze.have_all_rest(&programs.asks.task);
        all_rest.map_err(|_| "they do not rest")?;
        check(rests(&freeze, 2), "one is not there")?;
        sched::sleep_until(time::now() + 5 * MOMENT);
        check(freeze.is_whole(), "one still ran")?;
        drop(freeze);
        // With the one that came.
        soon("not all go on", || {
            programs.shared.rests.load(Ordering::Acquire) >= 4
        })
    })
}

/// It waits for something when all others rest, and all go on.
fn one_that_never_rests_later() -> TestResult {
    let _skips = skip::idle_time();
    static WAITS: WaitQueue = WaitQueue::new();
    with(2, |programs| {
        let shared = programs.shared.clone();
        programs.add(move || {
            WAITS.wait_until(|| shared.is_over.load(Ordering::Acquire).then_some(()));
        })?;
        let later = [programs.all[2].process.clone()];
        let freeze = Freeze::begin_before(&later, &programs.asks.task);
        let result = freeze.map(|mut freeze| freeze.have_all_rest(&programs.asks.task));
        let gone_on = programs.have_gone_on(1, 1);
        programs.shared.is_over.store(true, Ordering::Release);
        WAITS.wake_all();
        check(result.is_ok(), "the others wait for it")?;
        check(result == Ok(Err(Errno::EBUSY)), "all rest without one")?;
        gone_on
    })
}

/// The registers of a program in `call`, whose third argument is a count. The
/// calling thread has come to the kernel with them.
fn comes_with(call: Sysno, count: u64) -> TrapFrame {
    let mut frame = frame_of(call);
    frame.set_syscall_args([0, 0, count, 0, 0, 0]);
    // SAFETY: the thread never was in user mode, so nothing else has its
    // registers there, and only it writes them.
    unsafe { current().task().trap_frame().write_volatile(frame) };
    frame
}

/// Waits for a server that answers once the test is over.
fn waits_for_answer(shared: &Shared) -> Result<(), Errno> {
    let is_over = || shared.is_over.load(Ordering::Acquire).then_some(());
    wait_or_rest(&shared.server, is_over)
}

/// Has a program do `body`, whose result is whether all was as it is to be,
/// while all come to rest. That has to succeed or fail as `rested` says.
fn while_all_rest(
    rested: Result<(), Errno>,
    body: impl FnOnce(&Shared) -> bool + Send + 'static,
) -> TestResult {
    with(1, |programs| {
        let ended = Arc::new(AtomicU32::new(0));
        let (told, shared) = (ended.clone(), programs.shared.clone());
        programs.add(move || {
            let is_right = body(&shared);
            // Nothing is left for its next call.
            let is_clean = current().thread().take_interrupted().is_none();
            told.store(1 + u32::from(is_right && is_clean), Ordering::Release);
            rests(&shared);
        })?;
        let task = programs.all[1].task.clone();
        soon("it does not wait", || task.sleeps())?;
        let result = programs.freeze().map(drop);
        programs.shared.is_over.store(true, Ordering::Release);
        programs.shared.server.notify_all(WRITABLE);
        check(
            result == rested,
            "all rest, or do not, against what is wanted",
        )?;
        soon("it does not go on", || ended.load(Ordering::Acquire) != 0)?;
        check(
            ended.load(Ordering::Acquire) == 2,
            "it goes on in another way",
        )
    })
}

/// Whatever error a call that only reads makes of the end of its wait, the
/// kernel makes it again. If it has its result all the same, that counts.
fn one_that_gives_way() -> TestResult {
    let again = Restart::Rested(Rested::new(Like::Always));
    let results = [
        (Err(Errno::EINTR), Some(again)),
        (Err(Errno::EIO), Some(again)),
        (Ok(0), None),
    ];
    for (result, wanted) in results {
        while_all_rest(Ok(()), move |shared| {
            let mut frame = comes_with(Sysno::statfs, 0);
            let waited = waits_for_answer(shared);
            let restart = syscall::interruption(&mut frame, result);
            let goes_on = signal::deliver(&mut frame, restart).map(Restart::Rested);
            // An error of its next call is its own.
            let own = syscall::interruption(&mut frame, Err(Errno::EIO));
            waited == Err(Errno::EINTR) && (restart, goes_on, own) == (wanted, wanted, None)
        })?;
    }
    Ok(())
}

/// A read goes on behind what it has. One that has all does not go on, and one
/// that sends what it reads has an error of its own.
fn one_that_moved_a_part_gives_way() -> TestResult {
    let calls = [
        (Sysno::read, Ok(30), Some(30)),
        (Sysno::read, Ok(100), None),
        (Sysno::read, Err(Errno::EIO), Some(0)),
        (Sysno::sendfile, Err(Errno::EINTR), Some(0)),
        (Sysno::sendfile, Err(Errno::EPIPE), None),
    ];
    for (call, result, moved) in calls {
        while_all_rest(Ok(()), move |shared| {
            let mut frame = comes_with(call, 100);
            if call == Sysno::sendfile {
                frame.set_syscall_args([0, 0, 0, 100, 0, 0]);
            }
            let waited = waits_for_answer(shared);
            let restart = syscall::interruption(&mut frame, result);
            let left = match signal::deliver(&mut frame, restart) {
                Some(call) if call.like == Like::Always => Some(call.left.done),
                _ => None,
            };
            waited == Err(Errno::EINTR) && left == moved
        })?;
    }
    Ok(())
}

/// The signal came while the call waited, and has a handler. The call that gives
/// way then does not count as one that only the rest interrupted.
fn one_that_gives_way_to_a_signal() -> TestResult {
    while_all_rest(Ok(()), |shared| {
        let current = current();
        let mut frame = comes_with(Sysno::statfs, 0);
        let handlers = current.process().signal_handlers();
        let action = |sa_handler| KernelSigaction {
            sa_handler,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: 0,
        };
        handlers.set_action(Signal::SIGURG, action(0x3000));
        let info = signal::info_from(Signal::SIGURG, signal::SI_USER, 1, 0);
        if signal::send_process(current.process(), info).is_err() {
            return false;
        }
        let waited = waits_for_answer(shared);
        let restart = syscall::interruption(&mut frame, Err(Errno::EIO));
        handlers.set_action(Signal::SIGURG, action(0));
        waited == Err(Errno::EINTR) && restart == Some(Restart::Always)
    })
}

/// The instruction runs again. A page that is there all the same is there.
fn one_in_a_fault_gives_way() -> TestResult {
    for (result, wanted) in [(Err(Fault::Bus), Err(Unread::GaveWay)), (Ok(()), Ok(()))] {
        while_all_rest(Ok(()), move |shared| {
            // What was in the registers before is no call.
            comes_with(Sysno::unlink, 0);
            let mut waited = Ok(());
            let read = way::read_page(FaultFrom::User, || {
                waited = waits_for_answer(shared);
                result
            });
            waited == Err(Errno::EINTR) && read == wanted
        })?;
    }
    Ok(())
}

/// Neither a call that changes something, nor one that only reads while it copies
/// to its program, nor what a thread does after its call. They have their answer
/// first, and no rest comes before that.
fn one_that_gives_no_way() -> TestResult {
    let _skips = skip::idle_time();
    while_all_rest(Err(Errno::EBUSY), |shared| {
        comes_with(Sysno::unlink, 0);
        waits_for_answer(shared).is_ok()
    })?;
    while_all_rest(Err(Errno::EBUSY), |shared| {
        comes_with(Sysno::read, 100);
        let mut waited = Err(Errno::EINTR);
        let read = way::read_page(FaultFrom::Kernel, || {
            waited = waits_for_answer(shared);
            Ok(())
        });
        waited.is_ok() && read.is_ok()
    })?;
    while_all_rest(Err(Errno::EBUSY), |shared| {
        comes_with(Sysno::read, 100);
        let current = current();
        let _no_way = current.thread().gives_no_way();
        waits_for_answer(shared).is_ok()
    })
}

/// Its group has a millisecond in each second, and it is far beyond that. It
/// rests all the same, without a wait for time.
fn one_without_time() -> TestResult {
    const BEYOND: Duration = Duration::from_millis(50);
    let group = Group::new(u64::MAX - 5, None);
    group.configure(Settings {
        limit: Limit {
            quota: Some(1000),
            period: 1_000_000,
        },
        ..Settings::DEFAULT
    });
    with(2, |programs| {
        let shared = programs.shared.clone();
        programs.add(move || {
            let current = current();
            let start = time::now();
            while since(start) < BEYOND {
                core::hint::spin_loop();
            }
            // As on the way back to user mode.
            while !shared.is_over.load(Ordering::Acquire) {
                if sched::is_wanted_back() {
                    sched::before_user_mode();
                } else if rest::is_due(current.thread()) {
                    rest::stand(current.thread(), GoesOn::ToUser(None));
                    shared.rests.fetch_add(1, Ordering::AcqRel);
                }
            }
        })?;
        let place = Place {
            group: group.clone(),
            weighed: Some(group.clone()),
        };
        let task = programs.all[2].task.clone();
        sched::set_place(&task, Some(place));
        let result = (1..=3).try_for_each(|times| {
            soon("it has time", || task.sleeps())?;
            let start = time::now();
            let freeze = programs.freeze().map_err(|_| "they do not rest")?;
            check(
                since(start) < Duration::from_millis(500),
                "it waits for time",
            )?;
            drop(freeze);
            programs.have_gone_on(times, 0)
        });
        sched::set_place(&task, None);
        group.configure(Settings::DEFAULT);
        group.retire();
        result
    })
}

fn no_memory_for_the_list() -> TestResult {
    with(2, |programs| {
        for times in 1..=5 {
            scarce::after(0);
            let result = programs.freeze().map(drop);
            scarce::after(usize::MAX);
            check(result == Err(Errno::ENOMEM), "it needs no memory")?;
            // One may have seen that it is given up before it was to rest.
            soon("one still rests", || {
                let all = programs.all.iter();
                all.map(Lone::thread).all(|thread| !rest::is_due(thread))
            })?;
            let freeze = programs.freeze().map_err(|_| "they do not rest again")?;
            drop(freeze);
            programs.have_gone_on(times, 0)?;
        }
        Ok(())
    })
}
