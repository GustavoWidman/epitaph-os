//! A signal of the process that a thread comes to block just as it arrives, or
//! that comes as the thread ends, goes to another thread that waits for it.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::must;
use cases::raw::{call, Sys};
use cases::sys::{self, SIGUSR1};

const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const ROUNDS: u32 = 3000;

/// How many signals the handler has seen.
static HANDLED: AtomicU32 = AtomicU32::new(0);
/// The round whose signal may come.
static OPEN: AtomicU32 = AtomicU32::new(0);

extern "C" fn handler(_signal: c_int) {
    HANDLED.fetch_add(1, SeqCst);
}

fn change_mask(how: u64) {
    let set = 1u64 << (SIGUSR1 - 1);
    let args = [how, &raw const set as u64, 0, 8];
    must(call(Sys::rt_sigprocmask, args), "rt_sigprocmask");
}

fn linger(turns: u32) {
    for _ in 0..turns {
        std::hint::spin_loop();
    }
}

/// Waits for the `count`th signal to be handled.
fn expect_handled(count: u32, what: &str) {
    let start = Instant::now();
    while HANDLED.load(SeqCst) < count {
        if start.elapsed() > Duration::from_secs(2) {
            fail(format!("{what}: nobody took signal {count}"));
        }
        std::thread::yield_now();
    }
}

fn main() {
    sys::set_handler(SIGUSR1, handler as extern "C" fn(c_int) as usize, 0);
    let this = must(call(Sys::getpid, []), "getpid");
    std::thread::spawn(|| loop {
        let _ = call(Sys::ppoll, [0, 0, 0, 0, 8]);
    });
    change_mask(SIG_BLOCK);

    // The first thread is the one that such a signal goes to if it can.
    let sender = std::thread::spawn(move || {
        for round in 1..=ROUNDS {
            while OPEN.load(SeqCst) != round {
                std::hint::spin_loop();
            }
            linger(round % 61);
            must(call(Sys::kill, [this, SIGUSR1 as u64]), "kill");
            expect_handled(round, "a thread that blocks the signal");
        }
    });
    for round in 1..=ROUNDS {
        change_mask(SIG_UNBLOCK);
        OPEN.store(round, SeqCst);
        linger(round % 67);
        change_mask(SIG_BLOCK);
        expect_handled(round, "the first thread");
    }
    sender.join().unwrap();
}
