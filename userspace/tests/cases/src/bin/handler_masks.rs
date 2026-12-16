//! A handler that runs because a call such as `ppoll` let its signal through
//! has the mask of the call and not that of the program, which comes back when
//! the handler returns.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINTR};
use cases::sys::{self, SIGPIPE, SIGUSR1, SIGUSR2};

const SIG_BLOCK: u64 = 0;
const SIG_SETMASK: u64 = 2;

/// What the handlers found, in the order in which they ran.
static FOUND: [(AtomicU64, AtomicU64); 2] = [const { (AtomicU64::new(0), AtomicU64::new(0)) }; 2];
static COUNT: AtomicUsize = AtomicUsize::new(0);

fn bit(signal: c_int) -> u64 {
    1 << (signal - 1)
}

fn mask() -> u64 {
    let mut mask = 0u64;
    let args = [SIG_BLOCK, 0, &raw mut mask as u64, 8];
    must(call(Sys::rt_sigprocmask, args), "rt_sigprocmask");
    mask
}

type Wait<'a> = &'a dyn Fn() -> Result<u64, i32>;

extern "C" fn handler(signal: c_int) {
    let (signals, masks) = &FOUND[COUNT.fetch_add(1, Ordering::Relaxed)];
    signals.store(signal as u64, Ordering::Relaxed);
    masks.store(mask(), Ordering::Relaxed);
}

fn main() {
    for signal in [SIGUSR1, SIGUSR2] {
        sys::set_handler(signal, handler as extern "C" fn(c_int) as usize, 0);
    }
    let blocked = bit(SIGUSR1) | bit(SIGUSR2) | bit(SIGPIPE);
    let args = [SIG_SETMASK, &raw const blocked as u64, 0, 8];
    must(call(Sys::rt_sigprocmask, args), "rt_sigprocmask");
    let this = must(call(Sys::getpid, []), "getpid");

    let none = 0u64;
    let none = &raw const none as u64;
    let calls: [(&str, Wait); 2] = [
        ("ppoll", &|| call(Sys::ppoll, [0, 0, 0, none, 8])),
        ("rt_sigsuspend", &|| call(Sys::rt_sigsuspend, [none, 8])),
    ];
    for (name, wait) in calls {
        COUNT.store(0, Ordering::Relaxed);
        for signal in [SIGUSR1, SIGUSR2] {
            must(call(Sys::kill, [this, signal as u64]), "kill");
        }
        expect(wait(), Err(EINTR), name);
        expect(COUNT.load(Ordering::Relaxed), 2, "the handlers that ran");
        let found = FOUND
            .each_ref()
            .map(|(signal, mask)| (signal.load(Ordering::Relaxed), mask.load(Ordering::Relaxed)));
        // The second signal interrupts the handler of the first, which has not
        // begun by then.
        let want = [
            (SIGUSR2 as u64, bit(SIGUSR1) | bit(SIGUSR2)),
            (SIGUSR1 as u64, bit(SIGUSR1)),
        ];
        expect(found, want, &format!("the handlers after {name}"));
        expect(mask(), blocked, &format!("the mask after {name}"));
    }
}
