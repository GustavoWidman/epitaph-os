//! `FUTEX_LOCK_PI`, `FUTEX_TRYLOCK_PI` and `FUTEX_UNLOCK_PI`: futexes whose
//! word names their owner, and which the kernel hands to the best of those
//! that wait, also when the owner ends.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use std::thread;

use cases::identity::{expect, isolated, must};
use cases::ipc::{catch, expect_success, interrupt, until, until_asleep};
use cases::raw::{
    at, call, text, Sys, EAGAIN, EDEADLK, EFAULT, EINVAL, ENOSYS, EPERM, ESRCH, ETIMEDOUT,
};
use cases::sched::{set, FIFO, OTHER};
use cases::supervise::{pause, put_down, shared};
use cases::{cpu, fail, sys};

const WAIT: u32 = 0;
const WAKE: u32 = 1;
const CMP_REQUEUE: u32 = 4;
const LOCK_PI: u32 = 6;
const UNLOCK_PI: u32 = 7;
const TRYLOCK_PI: u32 = 8;
const LOCK_PI2: u32 = 13;
const REALTIME: u32 = 256;

const WAITERS: u32 = 0x8000_0000;
const OWNER_DIED: u32 = 0x4000_0000;
/// More than any thread's.
const NOBODY: u32 = 0x3fff_fffe;

const CLONE_NEWPID: u64 = 0x2000_0000;

fn word(memory: &AtomicU64) -> &AtomicU32 {
    // SAFETY: the first half of a word of 64 bits is one of 32.
    unsafe { AtomicU32::from_ptr(memory.as_ptr().cast()) }
}

fn own() -> u32 {
    must(call(Sys::gettid, []), "gettid") as u32
}

fn futex(word: &AtomicU32, op: u32, value: u32) -> Result<u64, i32> {
    futex_until(word, op, value, None)
}

fn futex_until(
    word: &AtomicU32,
    op: u32,
    value: u32,
    timeout: Option<[i64; 2]>,
) -> Result<u64, i32> {
    let timeout = timeout.as_ref().map_or(0, |time| time.as_ptr() as u64);
    let address = word.as_ptr() as u64;
    let (op, value) = (op.into(), value.into());
    call(Sys::futex, [address, op, value, timeout, 0, 0])
}

fn lock(word: &AtomicU32) {
    must(futex(word, LOCK_PI, 0), "FUTEX_LOCK_PI");
}

fn unlock(word: &AtomicU32) {
    must(futex(word, UNLOCK_PI, 0), "FUTEX_UNLOCK_PI");
}

/// A process that waits for `word`, does `then` with it and gives it back.
fn waiter(word: &AtomicU32, then: impl FnOnce()) -> sys::Pid {
    let child = sys::spawn(|| {
        lock(word);
        then();
        unlock(word);
        0
    });
    until_asleep(child);
    child
}

/// What the word is for the caller once it was handed over.
fn handed() -> u32 {
    own() | WAITERS
}

fn alone() {
    let [memory] = shared();
    let word = word(memory);
    let own = own();
    expect(futex(word, LOCK_PI, 0), Ok(0), "a free one");
    expect(word.load(SeqCst), own, "the word of its owner");
    expect(futex(word, LOCK_PI, 0), Err(EDEADLK), "one's own");
    expect(futex(word, TRYLOCK_PI, 0), Err(EDEADLK), "a try of it");
    expect(futex(word, UNLOCK_PI, 0), Ok(0), "giving it back");
    expect(word.load(SeqCst), 0, "the word of nobody");
    expect(futex(word, UNLOCK_PI, 0), Err(EPERM), "nobody's");
    expect(futex(word, TRYLOCK_PI, 0), Ok(0), "a try of a free one");
    unlock(word);

    word.store(OWNER_DIED, SeqCst);
    lock(word);
    expect(word.load(SeqCst), own | OWNER_DIED, "what an owner left");
    unlock(word);
    expect(word.load(SeqCst), 0, "what is left of that");

    word.store(NOBODY, SeqCst);
    expect(futex(word, LOCK_PI, 0), Err(ESRCH), "one of no thread");
    expect(futex(word, UNLOCK_PI, 0), Err(EPERM), "giving that back");

    let misplaced = word.as_ptr() as u64 + 1;
    for op in [LOCK_PI, TRYLOCK_PI, UNLOCK_PI] {
        let at = |address| call(Sys::futex, [address, op.into(), 0, 0, 0, 0]);
        expect(at(0), Err(EFAULT), &format!("{op} where nothing is"));
        // Whose it is comes first for one that is given back.
        let error = if op == UNLOCK_PI { EPERM } else { EINVAL };
        expect(
            at(misplaced),
            Err(error),
            &format!("{op} between two words"),
        );
    }
    let got = futex(word, LOCK_PI | REALTIME, 0);
    expect(got, Err(ENOSYS), "a clock for FUTEX_LOCK_PI");
}

fn anothers() {
    let [memory] = shared();
    let word = word(memory);
    // SAFETY: plain libc call.
    let parent = unsafe { sys::getppid() } as u32;
    word.store(parent, SeqCst);
    expect(futex(word, TRYLOCK_PI, 0), Err(EAGAIN), "a try");
    expect(word.load(SeqCst), parent | WAITERS, "the word after it");
    expect(futex(word, UNLOCK_PI, 0), Err(EPERM), "giving it back");
    let past = Some([0, 1]);
    for op in [LOCK_PI, LOCK_PI2, LOCK_PI2 | REALTIME] {
        let what = format!("{op} until a time that passed");
        expect(futex_until(word, op, 0, past), Err(ETIMEDOUT), &what);
        let never = futex_until(word, op, 0, Some([0, 1_000_000_000]));
        expect(never, Err(EINVAL), "no such time");
    }
    expect(word.load(SeqCst), parent | WAITERS, "the word in the end");
}

/// A word is waited for in one way at a time.
fn mixed() {
    let [memory, other] = shared().each_ref().map(word);
    let own = own();
    memory.store(own, SeqCst);
    let plain = sys::spawn(|| {
        expect(futex(memory, WAIT, own), Ok(0), "FUTEX_WAIT");
        0
    });
    until_asleep(plain);
    let got = futex(memory, UNLOCK_PI, 0);
    expect(got, Err(EINVAL), "giving it to one that waits for a wake");
    isolated(|| {
        let got = futex(memory, LOCK_PI, 0);
        expect(got, Err(EINVAL), "waiting next to such a one");
    });
    expect(futex(memory, WAKE, 1), Ok(1), "FUTEX_WAKE");
    expect_success(plain, "the one that waits for a wake");

    let child = waiter(memory, || {});
    expect(
        futex(memory, WAKE, 1),
        Err(EINVAL),
        "waking one that is handed it",
    );
    let address = |word: &AtomicU32| word.as_ptr() as u64;
    let value = memory.load(SeqCst);
    let moved = call(
        Sys::futex,
        [
            address(memory),
            CMP_REQUEUE.into(),
            1,
            1,
            address(other),
            value.into(),
        ],
    );
    expect(moved, Err(EINVAL), "moving it");
    unlock(memory);
    expect_success(child, "the one that was handed it");
}

/// Two that wait for each other.
fn deadlock() {
    let [first, second] = shared().each_ref().map(word);
    lock(first);
    let child = sys::spawn(|| {
        lock(second);
        lock(first);
        unlock(first);
        unlock(second);
        0
    });
    until_asleep(child);
    let got = futex(second, LOCK_PI, 0);
    expect(
        got,
        Err(EDEADLK),
        "waiting for one that waits for the caller",
    );
    unlock(first);
    expect_success(child, "the other");
}

/// The best comes first, then the first.
fn order() {
    let [memory, turns, order @ ..] = shared::<8>();
    let word = word(memory);
    lock(word);
    let policies = [
        (FIFO, 3),
        (FIFO, 7),
        (OTHER, 0),
        (OTHER, 0),
        (FIFO, 7),
        (OTHER, 0),
    ];
    let children = policies.map(|(policy, priority)| {
        let child = sys::spawn(|| {
            must(set(0, policy, priority), "sched_setscheduler");
            lock(word);
            expect(word.load(SeqCst) & !WAITERS, own(), "the word");
            let turn = turns.fetch_add(1, SeqCst) as usize;
            order[turn].store(own().into(), SeqCst);
            unlock(word);
            0
        });
        until_asleep(child);
        child
    });
    // The last changes while it waits.
    must(set(children[5], FIFO, 5), "sched_setscheduler");
    unlock(word);
    for child in children {
        expect_success(child, "one of those that wait");
    }
    let place = |pid: sys::Pid| children.iter().position(|child| *child == pid);
    let order = order
        .each_ref()
        .map(|turn| place(turn.load(SeqCst) as sys::Pid));
    expect(order, [1, 4, 5, 0, 2, 3].map(Some), "the order");
    expect(word.load(SeqCst), 0, "the word after all");
}

fn signals() {
    let [memory, had] = shared();
    let word = word(memory);
    lock(word);
    catch(sys::SIGUSR1, 0);
    let child = waiter(word, || {
        had.store(1, SeqCst);
    });
    for _ in 0..3 {
        interrupt(child, sys::SIGUSR1);
    }
    // It is behind whoever waits by the time that it is back.
    until_asleep(child);
    let killed = waiter(word, || {});
    let last = waiter(word, || {
        expect(had.load(SeqCst), 1, "the first had it");
    });
    put_down(killed);
    until_asleep(child);
    expect(had.load(SeqCst), 0, "a signal does not end the wait");
    unlock(word);
    expect_success(child, "one that a signal reached");
    expect_success(last, "the one behind a waiter that was killed");
}

/// `struct robust_list_head` with one entry before it. The futex lies next to
/// the entry, whose lowest bit says that the kernel hands it over.
#[repr(C)]
struct Robust {
    list: u64,
    offset: i64,
    pending: u64,
}

fn keep_on_list(entry: &AtomicU64, futex: &AtomicU64) {
    let address = |word: &AtomicU64| word.as_ptr() as u64;
    let head: &'static mut Robust = Box::leak(Box::new(Robust {
        list: address(entry) | 1,
        offset: address(futex) as i64 - address(entry) as i64,
        pending: 0,
    }));
    let start = head as *const Robust as u64;
    entry.store(start, SeqCst);
    let args = [start, size_of::<Robust>() as u64];
    must(call(Sys::set_robust_list, args), "set_robust_list");
}

/// A process that has the futex until it is killed.
fn owner(entry: &AtomicU64, futex: &AtomicU64, is_robust: bool, runs: impl FnOnce()) -> sys::Pid {
    let child = sys::spawn(|| {
        runs();
        if is_robust {
            keep_on_list(entry, futex);
        }
        lock(word(futex));
        pause()
    });
    until("an owner", || word(futex).load(SeqCst) == child as u32);
    child
}

fn owners_that_end() {
    let [entry, memory] = shared();
    let word = word(memory);
    for is_robust in [true, false] {
        let first = owner(entry, memory, is_robust, || {});
        let child = waiter(word, || {
            let got = word.load(SeqCst);
            expect(got, handed() | OWNER_DIED, "the word from one that ended");
        });
        put_down(first);
        expect_success(child, "one that waits for a process that is killed");
    }
    put_down(owner(entry, memory, true, || {}));
    expect(word.load(SeqCst), OWNER_DIED, "what nobody waits for");
    lock(word);
    unlock(word);
    put_down(owner(entry, memory, false, || {}));
    let got = futex(word, LOCK_PI, 0);
    expect(got, Err(ESRCH), "what an owner left without a word");
    word.store(0, SeqCst);

    // A program that becomes another has what it had no longer.
    let [ready] = shared();
    let program = sys::spawn(|| {
        lock(word);
        until("one that waits", || ready.load(SeqCst) == 1);
        let [path, time] = ["/bin/sleep", "1000"].map(text);
        let args = [at(&path), at(&time), 0];
        let failed = call(Sys::execve, [at(&path), args.as_ptr() as u64, 0]);
        expect(failed, Ok(0), "execve");
        1
    });
    until("the owner", || word.load(SeqCst) != 0);
    let child = waiter(word, || {});
    ready.store(1, SeqCst);
    expect_success(child, "one that waits for a program that ran another");
    put_down(program);
}

/// Between the end of an owner and the moment when the next one runs, nobody
/// else gets the futex.
fn between_owners() {
    cpu::pin(cpu::usable()[0]);
    for is_robust in [true, false] {
        must(set(0, FIFO, 10), "sched_setscheduler");
        let [entry, memory, had] = shared();
        let word = word(memory);
        let runs = |priority| {
            move || {
                must(set(0, FIFO, priority), "sched_setscheduler");
            }
        };
        let first = owner(entry, memory, is_robust, runs(5));
        let next = sys::spawn(|| {
            runs(1)();
            lock(word);
            had.store(1, SeqCst);
            unlock(word);
            0
        });
        until_asleep(next);
        // This one has the CPU as soon as the owner is gone.
        put_down(first);
        let left = match is_robust {
            true => WAITERS | OWNER_DIED,
            false => WAITERS | first as u32,
        };
        expect(word.load(SeqCst), left, "the word of nobody that lives");
        // Linux lets one of a higher priority go before the next owner. An
        // equal one keeps the CPU, and comes behind.
        must(set(0, FIFO, 1), "sched_setscheduler");
        match (futex(word, LOCK_PI, 0), is_robust) {
            (Ok(0), _) => {
                expect(had.load(SeqCst), 1, "the one before had it first");
                unlock(word);
            }
            // Linux does not take a word that names the one that ended.
            (Err(EINVAL), false) => {}
            (got, _) => fail(format!("behind the next owner: {got:?}")),
        }
        expect_success(next, "the next owner");
        expect(word.load(SeqCst), 0, "the word in the end");
    }
    must(set(0, OTHER, 0), "sched_setscheduler");
}

/// One that cannot put its number into the word does not keep the futex.
fn unwritable() {
    let [entry, memory] = shared();
    let word = word(memory);
    let first = owner(entry, memory, false, || {});
    let next = sys::spawn(|| {
        let waiter = own() as sys::Pid;
        let page = word.as_ptr() as u64 & !0xfff;
        thread::spawn(move || {
            until("the wait", || word.load(SeqCst) & WAITERS != 0);
            until_asleep(waiter);
            must(call(Sys::mprotect, [page, 0x1000, 1]), "mprotect");
        });
        let got = futex(word, LOCK_PI, 0);
        expect(got, Err(EFAULT), "a word that cannot be written");
        0
    });
    let maps = format!("/proc/{next}/maps");
    let page = format!("{:x}-", word.as_ptr() as u64 & !0xfff);
    until("a page that cannot be written", || {
        let maps = std::fs::read_to_string(&maps).unwrap_or_default();
        maps.lines()
            .any(|line| line.trim_start_matches('0').starts_with(&page) && line.contains(" r--s "))
    });
    let last = waiter(word, || {});
    put_down(first);
    expect_success(next, "the one that cannot write");
    expect_success(last, "the one behind it");
}

/// The word has the numbers of the caller's pid namespace.
fn namespaces() {
    let [memory] = shared();
    let word = word(memory);
    must(call(Sys::unshare, [CLONE_NEWPID]), "unshare");
    isolated(|| {
        lock(word);
        expect(word.load(SeqCst), 1, "the word of the first process");
        let child = sys::spawn(|| {
            lock(word);
            expect(word.load(SeqCst), handed(), "the word of the second");
            unlock(word);
            0
        });
        until("one that waits", || word.load(SeqCst) == 1 | WAITERS);
        let slept = || futex(word, WAKE, 1) == Err(EINVAL);
        until("its wait", slept);
        unlock(word);
        expect_success(child, "the second");
    });
}

fn main() {
    isolated(alone);
    isolated(anothers);
    isolated(mixed);
    isolated(deadlock);
    isolated(order);
    isolated(signals);
    isolated(owners_that_end);
    isolated(between_owners);
    isolated(unwritable);
    isolated(namespaces);
}
