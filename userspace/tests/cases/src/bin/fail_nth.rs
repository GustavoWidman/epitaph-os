//! `/proc/thread-self/fail-nth`, and what a program sees of a request for
//! memory that fails: nothing at a fault of its own, `ENOMEM` from most
//! calls, and `EAGAIN` or a signal that says less from those that send one.

use std::fs::OpenOptions;
use std::io::{Read, Write};

use cases::failing::Countdown;
use cases::memory::{check, Region, MAP_ANONYMOUS, MAP_PRIVATE, PAGE, PROT_RW};
use cases::raw::{call, Sys, EAGAIN, EINVAL, ENOMEM, ERANGE};
use cases::signals::{block, take};
use cases::sys;

/// The first signal that is queued however often it is sent.
const SIGRTMIN: i32 = 35;
const SI_QUEUE: i32 = -1;
const SI_USER: i32 = 0;
const F_SETPIPE_SZ: u64 = 1031;

fn main() {
    let countdown = Countdown::open();
    interface(&countdown);
    own_faults(&countdown);
    calls(&countdown);
    signals(&countdown);
}

fn interface(countdown: &Countdown) {
    check("a thread that asked for nothing", countdown.left(), 0);
    countdown.set(1000);
    let left = countdown.left();
    if !(900..=1000).contains(&left) {
        cases::fail(format!("{left} requests left of 1000"));
    }
    countdown.set(0);
    check("none to fail", countdown.left(), 0);
    check("0x10", countdown.put("0x10\n"), Ok(()));
    countdown.set(0);
    check("a word", countdown.put("one"), Err(EINVAL));
    check("a negative number", countdown.put("-1"), Err(EINVAL));
    check("2^32", countdown.put("4294967296"), Err(ERANGE));

    // The offset stays where it is after a write, so whoever wrote reads the
    // whole text through the same descriptor.
    let path = "/proc/thread-self/fail-nth";
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    file.write_all(b"5000").unwrap();
    let mut text = [0; 16];
    let read = file.read(&mut text).unwrap();
    countdown.set(0);
    let text = std::str::from_utf8(&text[..read]).unwrap();
    let left: u32 = text.trim_end().parse().unwrap();
    if !(4900..=5000).contains(&left) {
        cases::fail(format!("{text:?} after a write of 5000"));
    }

    // A child has a countdown of its own, which is off.
    countdown.set(3000);
    let child = sys::spawn(|| (Countdown::open().left() != 0).into());
    countdown.set(0);
    check("a child's", sys::exit_code(sys::wait(child)), Some(0));

    let mut switch = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/proc/self/make-it-fail")
        .unwrap();
    switch.write_all(b"0").unwrap();
}

/// A thread whose own page fault finds no memory faults again.
fn own_faults(countdown: &Countdown) {
    let failed = countdown.each(
        || {
            let region = Region::map(3, PROT_RW, MAP_PRIVATE | MAP_ANONYMOUS, -1)?;
            region.set(1, 7);
            // In the kernel, on the way out of a call.
            let there = call(Sys::getrandom, [region.page(2) as u64, 1, 0]);
            // The caller unmaps it, with no request to fail.
            Ok((region, there))
        },
        |seen| match seen {
            Ok((region, there)) => {
                check("a page of the program's own", region.get(1), 7);
                check("a page that a call writes to", there, Ok(1));
            }
            Err(errno) => check("a mapping", errno, ENOMEM),
        },
    );
    at_least("faults", failed, 2);

    // A page that two processes share is copied at the first store.
    let region = Region::anonymous(1, MAP_PRIVATE);
    region.set(0, 1);
    let child = sys::spawn(|| {
        let countdown = Countdown::open();
        let ((), failed) = countdown.failing(1, || region.set(0, 2));
        (!failed || region.get(0) != 2).into()
    });
    check("a copy", sys::exit_code(sys::wait(child)), Some(0));
    check("the original", region.get(0), 1);
}

fn calls(countdown: &Countdown) {
    let (read, write) = sys::pipe_pair();
    let size = (64 * PAGE) as u64;
    let fill = vec![5; 3 * PAGE];
    sys::write_all(write, &fill).unwrap();
    let grow = || call(Sys::fcntl, [write as u64, F_SETPIPE_SZ, size]);
    let failed = countdown.each(grow, |grown| match grown {
        Err(errno) => check("a pipe that cannot grow", errno, ENOMEM),
        Ok(got) => {
            check("a pipe's size", got, size);
            let back = [write as u64, F_SETPIPE_SZ, 16 * PAGE as u64];
            call(Sys::fcntl, back).unwrap();
        }
    });
    at_least("requests of F_SETPIPE_SZ", failed, 1);
    let mut got = vec![0; fill.len()];
    let mut at = 0;
    while at < got.len() {
        let into = got[at..].as_mut_ptr().cast();
        // SAFETY: `into` has room for the rest.
        let read = unsafe { sys::read(read, into, got.len() - at) };
        assert!(read > 0, "a read of the pipe returned {read}");
        at += read as usize;
    }
    check("what the pipe held", got == fill, true);
}

fn signals(countdown: &Countdown) {
    #[repr(C)]
    struct Info([i32; 32]);
    let pid = std::process::id() as u64;
    let signal = SIGRTMIN as u64;
    block(&[SIGRTMIN]);
    let mut info = Info([0; 32]);
    (info.0[0], info.0[2]) = (SIGRTMIN, SI_QUEUE);
    let queue = || call(Sys::rt_sigqueueinfo, [pid, signal, &raw const info as u64]);
    let mut refused = 0;
    countdown.each(queue, |sent| match sent {
        Ok(_) => check("a signal with its data", take(SIGRTMIN).code, SI_QUEUE),
        Err(errno) => {
            check("a signal without room", errno, EAGAIN);
            refused += 1;
        }
    });
    at_least("signals refused", refused, 1);
    check("nothing pending", cases::signals::pending(SIGRTMIN), false);

    // One that kill sends arrives all the same.
    let kill = || call(Sys::kill, [pid, signal]);
    let failed = countdown.each(kill, |sent| {
        check("kill", sent, Ok(0));
        check("a bare signal", take(SIGRTMIN).code, SI_USER);
    });
    at_least("requests of kill", failed, 1);
}

fn at_least(what: &str, got: u32, wanted: u32) {
    if got < wanted {
        cases::fail(format!("{got} {what}, wanted {wanted} or more"));
    }
    println!("{what}: {got}");
}
