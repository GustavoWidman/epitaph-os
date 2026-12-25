//! Who runs first: real-time threads before all others and by priority, those
//! of `SCHED_RR` in turns, those of `SCHED_IDLE` last, and each on a CPU that
//! has nothing above it.

use std::hint::spin_loop;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::mpsc::channel;
use std::thread::{self, Scope};
use std::time::Duration;

use cases::cputime::{clock, compute, CLOCK_THREAD};
use cases::identity::must;
use cases::raw::{call, Sys};
use cases::sched::{set, FIFO, IDLE, OTHER, RR};
use cases::{cpu, fail};

/// Longer than a slice of any ordinary thread that competes, and well below
/// the time after which a kernel lets others run next to real-time ones.
const WHILE: Duration = Duration::from_millis(20);

fn wait_for(flag: &AtomicBool) {
    while !flag.load(SeqCst) {
        spin_loop();
    }
}

fn give_way() {
    must(call(Sys::sched_yield, []), "sched_yield");
}

/// Starts a thread on `cpu` that becomes one of `policy` and runs `body` once
/// the function returned is called.
fn poised<'scope, 'env>(
    scope: &'scope Scope<'scope, 'env>,
    cpu: usize,
    (policy, priority): (u32, i32),
    body: impl FnOnce() + Send + 'scope,
) -> impl FnOnce() {
    let (go, gone) = channel();
    let (ready, is_ready) = channel();
    scope.spawn(move || {
        cpu::pin(cpu);
        must(set(0, policy, priority), "sched_setscheduler");
        let _ = ready.send(());
        if gone.recv().is_ok() {
            body();
        }
    });
    if is_ready.recv().is_err() {
        fail("a thread did not start");
    }
    move || {
        let _ = go.send(());
    }
}

/// An ordinary thread that is ready does not run before a real-time one waits.
fn real_time_goes_first(one: usize, policy: u32) {
    let ran = AtomicBool::new(false);
    thread::scope(|scope| {
        let wake = poised(scope, one, (OTHER, 0), || ran.store(true, SeqCst));
        must(set(0, policy, 1), "sched_setscheduler");
        wake();
        compute(WHILE);
        give_way();
        if ran.load(SeqCst) {
            fail("an ordinary thread ran while a real-time one did");
        }
        while !ran.load(SeqCst) {
            thread::sleep(Duration::from_millis(1));
        }
        must(set(0, OTHER, 0), "sched_setscheduler");
    });
}

/// One of a higher priority takes the CPU from one that never waits.
fn higher_priorities_preempt(one: usize) {
    for running in [(FIFO, 10), (RR, 10), (OTHER, 0), (IDLE, 0)] {
        let ran = AtomicBool::new(false);
        thread::scope(|scope| {
            must(set(0, FIFO, 12), "sched_setscheduler");
            let wake = poised(scope, one, (FIFO, 11), || ran.store(true, SeqCst));
            wake();
            must(set(0, running.0, running.1), "sched_setscheduler");
            wait_for(&ran);
            must(set(0, OTHER, 0), "sched_setscheduler");
        });
    }
}

/// Threads of `SCHED_FIFO` and one priority run in the order they came,
/// until each waits or yields.
fn equals_wait_for_their_turn(one: usize) {
    let ran = AtomicBool::new(false);
    thread::scope(|scope| {
        let wake = poised(scope, one, (FIFO, 10), || ran.store(true, SeqCst));
        must(set(0, FIFO, 10), "sched_setscheduler");
        wake();
        compute(Duration::from_millis(120));
        if ran.load(SeqCst) {
            fail("a thread of SCHED_FIFO lost the CPU to one of its priority");
        }
        give_way();
        if !ran.load(SeqCst) {
            fail("a thread that yields kept the CPU from one of its priority");
        }
        must(set(0, OTHER, 0), "sched_setscheduler");
    });
}

/// A thread that waits for the CPU as its priority falls goes before those of
/// the new one, and as it rises, behind them.
fn a_new_priority_has_its_place(one: usize) {
    for (old, expected) in [(12, ["moved", "stayed"]), (8, ["stayed", "moved"])] {
        let (come, came) = channel();
        thread::scope(|scope| {
            // Above both, which run only while this thread waits.
            must(set(0, FIFO, 20), "sched_setscheduler");
            let threads = [("stayed", 10), ("moved", old)].map(|(name, priority)| {
                let (tell, told) = channel();
                let come = come.clone();
                let thread = scope.spawn(move || {
                    cpu::pin(one);
                    must(set(0, FIFO, priority), "sched_setscheduler");
                    let _ = tell.send(must(call(Sys::gettid, []), "gettid") as i32);
                    thread::park();
                    let _ = come.send(name);
                });
                let Ok(tid) = told.recv() else {
                    fail("a thread did not start");
                };
                (thread, tid)
            });
            // Until both are parked.
            thread::sleep(WHILE);
            for (thread, _) in &threads {
                thread.thread().unpark();
            }
            must(set(threads[1].1, FIFO, 10), "sched_setscheduler");
        });
        must(set(0, OTHER, 0), "sched_setscheduler");
        drop(come);
        if came.iter().ne(expected) {
            fail(format!(
                "a thread that waits has the wrong place after its priority went from {old} to 10"
            ));
        }
    }
}

/// Threads of `SCHED_RR` and one priority take turns though none waits.
fn round_robin_rotates(one: usize) {
    let (theirs, ours) = (AtomicBool::new(false), AtomicBool::new(false));
    thread::scope(|scope| {
        let wake = poised(scope, one, (RR, 10), || {
            theirs.store(true, SeqCst);
            wait_for(&ours);
        });
        must(set(0, RR, 10), "sched_setscheduler");
        wake();
        wait_for(&theirs);
        ours.store(true, SeqCst);
        must(set(0, OTHER, 0), "sched_setscheduler");
    });
}

/// A thread of `SCHED_IDLE` runs alone, and next to nothing next to others.
fn idle_threads_give_way(one: usize) {
    let (over, spent) = (AtomicBool::new(false), AtomicU64::new(0));
    thread::scope(|scope| {
        let start = poised(scope, one, (IDLE, 0), || {
            while !over.load(SeqCst) {
                spent.store(clock(CLOCK_THREAD).as_nanos() as u64, SeqCst);
            }
        });
        start();
        while spent.load(SeqCst) == 0 {
            thread::sleep(Duration::from_millis(1));
        }
        let before = spent.load(SeqCst);
        compute(2 * WHILE);
        let got = Duration::from_nanos(spent.load(SeqCst) - before);
        over.store(true, SeqCst);
        if got > WHILE {
            fail(format!(
                "a thread of SCHED_IDLE ran {got:?} next to one that computes"
            ));
        }
    });
}

/// Real-time threads that may run anywhere do not wait for one another while
/// a CPU has something lower to run, or nothing.
fn each_finds_a_cpu(cpus: &[usize]) {
    let met: Vec<AtomicBool> = cpus.iter().map(|_| AtomicBool::new(false)).collect();
    thread::scope(|scope| {
        for (flag, _) in met.iter().zip(1..) {
            let met = &met;
            scope.spawn(move || {
                must(set(0, FIFO, 10), "sched_setscheduler");
                flag.store(true, SeqCst);
                met.iter().for_each(wait_for);
            });
        }
    });
}

fn main() {
    let cpus = cpu::usable();
    let one = cpus[0];
    thread::scope(|scope| {
        scope.spawn(|| {
            cpu::pin(one);
            real_time_goes_first(one, FIFO);
            real_time_goes_first(one, RR);
            higher_priorities_preempt(one);
            equals_wait_for_their_turn(one);
            a_new_priority_has_its_place(one);
            round_robin_rotates(one);
            idle_threads_give_way(one);
        });
    });
    each_finds_a_cpu(&cpus);
}
