//! The owner of a futex runs with the rank of the best real-time thread that
//! waits for it with `FUTEX_LOCK_PI`, for as long as that one waits.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

use cases::cputime::{clock, compute, CLOCK_THREAD};
use cases::groups::{spawn_in, until_out_of_time, Group};
use cases::identity::{expect, isolated, must};
use cases::ipc::{expect_success, until};
use cases::raw::{call, Sys, ETIMEDOUT};
use cases::sched::{set, FIFO, OTHER};
use cases::supervise::shared;
use cases::{cpu, fail};

const LOCK_PI: u64 = 6;
const UNLOCK_PI: u64 = 7;
const LOCK_PI2: u64 = 13;
const PRIVATE: u64 = 128;
/// `CLOCK_MONOTONIC`.
const MONOTONIC: i32 = 1;
const WAITERS: u32 = 0x8000_0000;

/// The most that a thread in between may have run.
const HARDLY: Duration = Duration::from_millis(50);
/// How long it runs if nothing takes the CPU from it.
const LONG: Duration = Duration::from_millis(500);

fn futex(word: &AtomicU32, op: u64) -> Result<u64, i32> {
    call(Sys::futex, [word.as_ptr() as u64, op, 0, 0, 0, 0])
}

fn lock(word: &AtomicU32) {
    must(futex(word, LOCK_PI | PRIVATE), "FUTEX_LOCK_PI");
}

fn unlock(word: &AtomicU32) {
    must(futex(word, UNLOCK_PI | PRIVATE), "FUTEX_UNLOCK_PI");
}

fn is_wanted(word: &AtomicU32) -> bool {
    word.load(SeqCst) & WAITERS != 0
}

/// The priority, the nice value, the real-time priority and the policy that
/// `/proc` shows of thread `tid`.
fn shown(tid: u32) -> [i64; 4] {
    let path = format!("/proc/{tid}/stat");
    let stat = must(std::fs::read_to_string(&path), &path);
    let fields: Vec<&str> = stat.rsplit(") ").next().unwrap_or("").split(' ').collect();
    [18, 19, 40, 41].map(|number: usize| {
        let field = fields.get(number - 3).and_then(|field| field.parse().ok());
        field.unwrap_or_else(|| fail(format!("field {number} of {stat:?}")))
    })
}

fn own() -> u32 {
    must(call(Sys::gettid, []), "gettid") as u32
}

const ORDINARY: [i64; 4] = [25, 5, 0, 0];
const LENT: [i64; 4] = [-11, 5, 0, 0];

/// Has the calling thread, with a priority of 10, wait for `wanted` while one
/// of 5 keeps the CPU from every ordinary thread.
fn wait_past_another(one: usize, wanted: &AtomicU32) {
    let (over, spent) = (AtomicBool::new(false), AtomicU64::new(0));
    thread::scope(|scope| {
        let (go, gone) = channel();
        let (ready, is_ready) = channel();
        let (over, spent) = (&over, &spent);
        scope.spawn(move || {
            cpu::pin(one);
            must(set(0, FIFO, 5), "sched_setscheduler");
            let _ = ready.send(());
            let _ = gone.recv();
            let start = clock(CLOCK_THREAD);
            while !over.load(SeqCst) {
                let ran = clock(CLOCK_THREAD) - start;
                spent.store(ran.as_nanos() as u64, SeqCst);
                if ran > LONG {
                    return;
                }
            }
        });
        let _ = is_ready.recv();
        must(set(0, FIFO, 10), "sched_setscheduler");
        let _ = go.send(());
        lock(wanted);
        let between = Duration::from_nanos(spent.load(SeqCst));
        over.store(true, SeqCst);
        unlock(wanted);
        must(set(0, OTHER, 0), "sched_setscheduler");
        if between > HARDLY {
            fail(format!("a thread in between ran for {between:?}"));
        }
    });
}

fn owner_is_lent_the_rank(one: usize) {
    let word = &AtomicU32::new(0);
    thread::scope(|scope| {
        scope.spawn(move || {
            cpu::pin(one);
            must(call(Sys::setpriority, [0, 0, 5]), "setpriority");
            lock(word);
            while !is_wanted(word) {
                thread::yield_now();
            }
            expect(shown(own()), LENT, "the owner that is waited for");
            unlock(word);
            expect(shown(own()), ORDINARY, "the owner after that");
        });
        until("the owner", || word.load(SeqCst) != 0);
        wait_past_another(one, word);
    });
}

/// It goes on to whom the owner waits for itself.
fn owner_passes_it_on(one: usize) {
    let (first, second) = (&AtomicU32::new(0), &AtomicU32::new(0));
    thread::scope(|scope| {
        scope.spawn(move || {
            cpu::pin(one);
            must(call(Sys::setpriority, [0, 0, 5]), "setpriority");
            lock(first);
            while !is_wanted(second) {
                thread::yield_now();
            }
            expect(shown(own()), LENT, "the last in the chain");
            unlock(first);
        });
        until("the first owner", || first.load(SeqCst) != 0);
        scope.spawn(move || {
            cpu::pin(one);
            lock(second);
            lock(first);
            unlock(first);
            unlock(second);
        });
        until("the second owner", || is_wanted(first));
        wait_past_another(one, second);
    });
}

/// It is taken back from an owner when nobody waits any more.
fn waiter_gives_up() {
    let (word, over) = (&AtomicU32::new(0), &AtomicBool::new(false));
    let was_lent = &AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(move || {
            must(call(Sys::setpriority, [0, 0, 5]), "setpriority");
            lock(word);
            until("the end of the wait", || over.load(SeqCst));
            unlock(word);
        });
        until("the owner", || word.load(SeqCst) != 0);
        let owner = word.load(SeqCst);
        must(set(0, FIFO, 10), "sched_setscheduler");
        scope.spawn(move || {
            until("a rank that is lent", || shown(owner) == LENT);
            was_lent.store(true, SeqCst);
        });
        // The machine may take longer than one wait to let the other look.
        until("a look at the rank", || {
            let end = clock(MONOTONIC) + Duration::from_millis(300);
            let end = [end.as_secs() as i64, end.subsec_nanos().into()];
            let op = LOCK_PI2 | PRIVATE;
            let args = [word.as_ptr() as u64, op, 0, end.as_ptr() as u64, 0, 0];
            expect(call(Sys::futex, args), Err(ETIMEDOUT), "a wait that ends");
            was_lent.load(SeqCst)
        });
        expect(shown(owner), ORDINARY, "the owner after it");
        must(set(0, OTHER, 0), "sched_setscheduler");
        over.store(true, SeqCst);
    });
}

/// An owner whose group has no time left runs nevertheless.
fn owner_without_time() {
    let group = Group::new("spent", "+cpu");
    let [memory] = shared();
    // SAFETY: the first half of a word of 64 bits is one of 32.
    let word = unsafe { AtomicU32::from_ptr(memory.as_ptr().cast()) };
    let owner = spawn_in(&group, || {
        must(futex(word, LOCK_PI), "FUTEX_LOCK_PI");
        while !is_wanted(word) {
            std::hint::spin_loop();
        }
        // More than the group has in many periods.
        compute(Duration::from_millis(10));
        must(futex(word, UNLOCK_PI), "FUTEX_UNLOCK_PI");
        0
    });
    until("the owner", || word.load(SeqCst) != 0);
    // On a slow machine the way to the lock takes the time of many periods.
    group.set("cpu.max", "1000 1000000");
    until_out_of_time(&group);
    must(set(0, FIFO, 10), "sched_setscheduler");
    let start = Instant::now();
    must(futex(word, LOCK_PI), "FUTEX_LOCK_PI");
    let took = start.elapsed();
    must(futex(word, UNLOCK_PI), "FUTEX_UNLOCK_PI");
    must(set(0, OTHER, 0), "sched_setscheduler");
    if took > Duration::from_millis(600) {
        fail(format!("an owner without time took {took:?}"));
    }
    group.set("cpu.max", "max");
    expect_success(owner, "the owner");
}

fn main() {
    let one = cpu::usable()[0];
    isolated(|| {
        cpu::pin(one);
        owner_is_lent_the_rank(one);
        owner_passes_it_on(one);
    });
    isolated(waiter_gives_up);
    owner_without_time();
}
