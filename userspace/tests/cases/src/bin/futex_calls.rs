//! `futex_wait`, `futex_wake`, `futex_requeue` and `futex_waitv`, between
//! processes that share memory, and the robust list, through which a thread
//! that ends lets go of the futexes it holds.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use std::thread;

use cases::identity::{become_user, expect, isolated, must};
use cases::ipc::{catch, expect_success, interrupt, until, until_asleep};
use cases::raw::{call, Sys, EAGAIN, EFAULT, EINTR, EINVAL, ENOSYS, EPERM, ESRCH, ETIMEDOUT};
use cases::supervise::shared;
use cases::sys;

const U32: u32 = 2;
const PRIVATE: u32 = 128;
const ANY: u64 = u32::MAX as u64;
const REALTIME: u64 = 0;
const MONOTONIC: u64 = 1;

/// What the older `futex` takes.
const WAIT: u64 = 0;
const WAIT_BITSET: u64 = 9;
const ON_REALTIME: u64 = 256;

const WAITERS: u32 = 0x8000_0000;
const OWNER_DIED: u32 = 0x4000_0000;

fn word(memory: &AtomicU64) -> &AtomicU32 {
    // SAFETY: the first half of a word of 64 bits is one of 32.
    unsafe { AtomicU32::from_ptr(memory.as_ptr().cast()) }
}

fn at(word: &AtomicU32) -> u64 {
    word.as_ptr() as u64
}

fn wait(word: &AtomicU32, value: u64, mask: u64, flags: u32) -> Result<u64, i32> {
    call(Sys::futex_wait, [at(word), value, mask, flags.into(), 0, 0])
}

fn wake(word: &AtomicU32, mask: u64, count: i32, flags: u32) -> Result<u64, i32> {
    call(
        Sys::futex_wake,
        [at(word), mask, count as u64, flags.into()],
    )
}

/// `struct futex_waitv`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Wanted {
    value: u64,
    address: u64,
    flags: u32,
    reserved: u32,
}

fn wanted(word: &AtomicU32, value: u64) -> Wanted {
    Wanted {
        value,
        address: at(word),
        flags: U32,
        reserved: 0,
    }
}

fn wait_any(words: &[Wanted], timeout: Option<[i64; 2]>, clock: u64) -> Result<u64, i32> {
    let timeout = timeout
        .as_ref()
        .map_or(0, |timeout| timeout.as_ptr() as u64);
    let words = (words.as_ptr() as u64, words.len() as u64);
    call(Sys::futex_waitv, [words.0, words.1, 0, timeout, clock])
}

/// Wakes until a waiter was there to be woken.
fn wake_one(word: &AtomicU32, mask: u64) {
    until("a waiter", || wake(word, mask, 1, U32) == Ok(1));
}

fn one_word() {
    let [memory] = shared();
    let futex = word(memory);
    expect(wait(futex, 1, ANY, U32), Err(EAGAIN), "another value");
    expect(wait(futex, 0, 0, U32), Err(EINVAL), "no bits to wait for");
    expect(
        wait(futex, 1 << 32, ANY, U32),
        Err(EINVAL),
        "more than 32 bits",
    );
    expect(wait(futex, 0, ANY, 0), Err(EINVAL), "a word of 8 bits");
    expect(
        wait(futex, 0, ANY, U32 | 1 << 8),
        Err(EINVAL),
        "no such flag",
    );
    expect(wake(futex, ANY, 1, U32), Ok(0), "nobody to wake");
    expect(wake(futex, 0, 1, U32), Err(EINVAL), "no bits to wake");
    let past = [0i64, 1];
    let timed = |clock: u64| {
        let timeout = past.as_ptr() as u64;
        call(
            Sys::futex_wait,
            [at(futex), 0, ANY, U32.into(), timeout, clock],
        )
    };
    expect(timed(MONOTONIC), Err(ETIMEDOUT), "a time that passed");
    expect(timed(REALTIME), Err(ETIMEDOUT), "one of the wall clock");
    expect(timed(2), Err(EINVAL), "another clock");
    let old = |op: u64| {
        let timeout = past.as_ptr() as u64;
        call(Sys::futex, [at(futex), op, 0, timeout, 0, ANY])
    };
    expect(old(WAIT), Err(ETIMEDOUT), "a wait for a while");
    let clock = "a while has no clock";
    expect(old(WAIT | ON_REALTIME), Err(ENOSYS), clock);
    let wall = "one until a time of the wall clock";
    expect(old(WAIT_BITSET | ON_REALTIME), Err(ETIMEDOUT), wall);

    let waiter = sys::spawn(|| {
        expect(wait(futex, 0, 0b01, U32), Ok(0), "a wait that is woken");
        0
    });
    until_asleep(waiter);
    expect(wake(futex, 0b10, 1, U32), Ok(0), "other bits");
    expect(wake(futex, 0b11, 0, U32), Ok(0), "a wake of none");
    expect(wake(futex, ANY, 1, U32 | PRIVATE), Ok(0), "a private futex");
    wake_one(futex, 0b11);
    expect_success(waiter, "the waiter");
}

fn many_words() {
    let [first, second, third] = shared().each_ref().map(word);
    let all = [first, second, third].map(|futex| wanted(futex, 0));
    let waiter = sys::spawn(|| {
        expect(wait_any(&all, None, 0), Ok(1), "the one that was woken");
        0
    });
    wake_one(second, ANY);
    expect_success(waiter, "the waiter for three");
    expect(wake(first, ANY, 1, U32), Ok(0), "a word it left");

    let mut other = all;
    other[2].value = 5;
    expect(wait_any(&other, None, 0), Err(EAGAIN), "one other value");
    let past = Some([0, 1]);
    expect(
        wait_any(&all, past, MONOTONIC),
        Err(ETIMEDOUT),
        "a time that passed",
    );
    expect(wait_any(&all, past, 2), Err(EINVAL), "another clock");
    expect(wait_any(&[], None, 0), Err(EINVAL), "no words");
    expect(
        wait_any(&[all[0]; 129], None, 0),
        Err(EINVAL),
        "too many words",
    );
    other[2].reserved = 1;
    expect(
        wait_any(&other, None, 0),
        Err(EINVAL),
        "a field that is kept free",
    );
    let nowhere = call(Sys::futex_waitv, [8, 1, 0, 0, 0]);
    expect(nowhere, Err(EFAULT), "words that are not there");

    let waiter = sys::spawn(|| {
        catch(sys::SIGUSR1, 0);
        expect(wait_any(&all, None, 0), Err(EINTR), "a wait a signal ends");
        0
    });
    interrupt(waiter, sys::SIGUSR1);
    expect_success(waiter, "the one with a signal");
}

fn moves() {
    let [from, to] = shared().each_ref().map(word);
    let waiters = [(); 2].map(|()| {
        let pid = sys::spawn(|| {
            expect(wait(from, 0, ANY, U32), Ok(0), "a wait that is moved");
            0
        });
        until_asleep(pid);
        pid
    });
    let requeue = |value, wake: i32, moves: i32| {
        let words = [wanted(from, value), wanted(to, 0)];
        let words = words.as_ptr() as u64;
        call(Sys::futex_requeue, [words, 0, wake as u64, moves as u64])
    };
    expect(requeue(1, 1, 1), Err(EAGAIN), "another value");
    expect(requeue(0, -1, 1), Err(EINVAL), "a negative count");
    expect(requeue(0, 1, 5), Ok(2), "one woken and one moved");
    expect(wake(from, ANY, 5, U32), Ok(0), "where nobody is left");
    expect(wake(to, ANY, 5, U32), Ok(1), "where one was moved to");
    for waiter in waiters {
        expect_success(waiter, "a waiter");
    }
}

/// An entry of a robust list with its futex, as a mutex of the C library has
/// them.
#[repr(C)]
struct Entry {
    next: AtomicU64,
    futex: AtomicU64,
}

/// `struct robust_list_head`.
#[repr(C)]
struct Head {
    list: u64,
    offset: i64,
    pending: u64,
}

const HEAD: u64 = size_of::<Head>() as u64;

fn robust_list(tid: i32) -> Result<(u64, u64), i32> {
    let mut found = [0u64; 2];
    let [head, len] = found.each_mut().map(|value| value as *mut u64 as u64);
    call(Sys::get_robust_list, [tid as u64, head, len])?;
    Ok((found[0], found[1]))
}

fn robust() {
    let memory: &'static [AtomicU64; 8] = shared();
    // SAFETY: an entry is two words, of which there are enough.
    let entries: &'static [Entry; 4] = unsafe { &*memory.as_ptr().cast() };
    let address = |entry: &Entry| entry as *const Entry as u64;
    let futexes = entries.each_ref().map(|entry| word(&entry.futex));

    // The first two are on the list, the third is about to be, and the last
    // is another thread's.
    let hold = move || {
        let tid = must(call(Sys::gettid, []), "gettid") as u32;
        let head: &'static mut Head = Box::leak(Box::new(Head {
            list: address(&entries[0]),
            offset: 8,
            pending: address(&entries[2]),
        }));
        let start = head as *const Head as u64;
        entries[0].next.store(address(&entries[1]), SeqCst);
        entries[1].next.store(address(&entries[3]), SeqCst);
        entries[3].next.store(start, SeqCst);
        futexes[0].store(tid, SeqCst);
        futexes[1].store(tid | WAITERS, SeqCst);
        futexes[2].store(tid, SeqCst);
        let wrong = call(Sys::set_robust_list, [start, HEAD - 1]);
        expect(wrong, Err(EINVAL), "a head of another size");
        must(call(Sys::set_robust_list, [start, HEAD]), "set_robust_list");
        expect(robust_list(0), Ok((start, HEAD)), "the list that was set");
        // Whoever sees it may end this process.
        futexes[3].store(1, SeqCst);
    };
    let left = |what: &str| {
        let values = futexes.map(|futex| futex.load(SeqCst));
        let died = OWNER_DIED;
        expect(values, [died, died | WAITERS, died, 1], what);
    };

    // One that ends with its process lets go and wakes a waiter.
    let (go, gone) = sys::pipe_pair();
    let holder = sys::spawn(|| {
        hold();
        let _ = sys::read_to_end(go);
        0
    });
    until("the holder", || futexes[3].load(SeqCst) == 1);
    let held = futexes[1].load(SeqCst);
    let waiter = sys::spawn(|| {
        cases::supervise::close(gone);
        expect(wait(futexes[1], held.into(), ANY, U32), Ok(0), "the wait");
        0
    });
    until_asleep(waiter);
    must(call(Sys::kill, [holder as u64, 9]), "kill");
    sys::wait(holder);
    expect_success(waiter, "one that waits for the holder");
    left("the futexes of a process that was killed");

    // So does a thread, and a program that becomes another. What the process
    // left looks like what the thread is going to leave.
    for futex in futexes {
        futex.store(0, SeqCst);
    }
    let thread = thread::spawn(move || {
        hold();
        // The C library would set its own list free first.
        call(Sys::exit, [0])
    });
    until("the thread's end", || futexes[0].load(SeqCst) == OWNER_DIED);
    drop(thread);
    until("all of it", || futexes[2].load(SeqCst) == OWNER_DIED);
    left("the futexes of a thread that ended");
    isolated(|| {
        hold();
        let path = cases::raw::text("/bin/true");
        let path = cases::raw::at(&path);
        let args = [path, 0];
        let failed = call(Sys::execve, [path, args.as_ptr() as u64, 0]);
        expect(failed, Ok(0), "execve");
    });
    left("the futexes of a program that ran another");

    expect(robust_list(1 << 22), Err(ESRCH), "the list of no thread");
    must(robust_list(1), "another process's list");
    isolated(|| {
        become_user(1234, 1234, &[]);
        expect(robust_list(1), Err(EPERM), "another user's list");
    });
}

/// One that is woken for a lock and ends before it takes it passes the wake
/// on, whether the owner before let go of the lock or died.
fn passed_on() {
    let [memory] = shared();
    let lock = word(memory);
    for left in [0, WAITERS | OWNER_DIED] {
        lock.store(left, SeqCst);
        let waiter = sys::spawn(|| {
            expect(wait(lock, left.into(), ANY, U32), Ok(0), "the wait");
            0
        });
        until_asleep(waiter);
        let woken = sys::spawn(|| {
            let head: &'static mut Head = Box::leak(Box::new(Head {
                list: 0,
                offset: 0,
                pending: at(lock),
            }));
            let start = head as *const Head as u64;
            // No lock but the one that it was about to take.
            head.list = start;
            must(call(Sys::set_robust_list, [start, HEAD]), "set_robust_list");
            0
        });
        expect_success(woken, "one that ends before it takes the lock");
        let what = format!("those who still wait for a lock of {left:#x}");
        expect(wake(lock, ANY, 1, U32), Ok(0), &what);
        expect(lock.load(SeqCst), left, "the lock that nobody took");
        expect_success(waiter, "the next one");
    }
}

fn main() {
    isolated(one_word);
    isolated(many_words);
    isolated(moves);
    isolated(robust);
    isolated(passed_on);
}
