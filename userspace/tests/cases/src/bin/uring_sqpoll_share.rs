//! The thread that polls a ring has a CPU to itself where nothing else runs.
//! It gets its share of one where a program never rests, and leaves that its
//! own.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::time::Duration;

use cases::groups::{hog, spawn_in, used, Group};
use cases::identity::must;
use cases::pty;
use cases::supervise::{end_with_parent, put_down, until};
use cases::uring::{enter, setup, sq, Params, Ring, Sqe};

/// How many windows of time a busy host may spoil.
const WINDOWS: usize = 5;
const WINDOW: Duration = Duration::from_millis(200);
/// Sends a break, or waits for the output with an argument that is not zero.
const TCSBRK: u64 = 0x5409;

/// Waits until all that was written to the console is sent, the messages of
/// the kernel included: they go out in the order of the output around them, so
/// this writes a line of its own to wait for. A thread of the kernel may send
/// them, which takes a CPU from a poller on it.
fn drain_console() {
    // Not every system the tests run on has one.
    let Ok(mut console) = OpenOptions::new().write(true).open("/dev/console") else {
        return;
    };
    must(console.write_all(b"\n"), "a line for the console");
    // With an argument it sends no break.
    _ = pty::control(console.as_raw_fd(), TCSBRK, 1);
}

fn main() {
    let (polls, computes) = (Group::new("polls", "+cpu"), Group::new("computes", "+cpu"));
    let poller = spawn_in(&polls, || {
        end_with_parent();
        let params = Params {
            sq_thread_cpu: 0,
            sq_thread_idle: 60_000,
            ..Params::flags(setup::SQPOLL | setup::SQ_AFF)
        };
        let ring = must(Ring::create(8, params), "a ring with a poller");
        // On Linux it sleeps until the first entry, and then looks for more.
        ring.push(Sqe::nop(0));
        if ring.flags() & sq::NEED_WAKEUP != 0 {
            must(ring.enter(0, 0, enter::SQ_WAKEUP), "wake the poller");
        }
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    until("the poller polls", || {
        used([&polls], Duration::from_millis(5))[0] > Duration::from_millis(1)
    });
    drain_console();
    // What it had to itself, up to the little that ticks and the program that
    // looks may take, which is most where the CPU is emulated.
    let alone: Vec<_> = (0..WINDOWS).map(|_| used([&polls], WINDOW)[0]).collect();
    if !alone.iter().any(|&time| time * 100 >= WINDOW * 97) {
        cases::fail(format!("the poller had {alone:?} of {WINDOW:?} each"));
    }
    let busy = hog(&computes, true);
    // Both are at work on CPU 0 all the time, so each has half of it. A
    // quarter of what the other has is far from nothing.
    let shares: Vec<_> = (0..WINDOWS)
        .map(|_| used([&polls, &computes], WINDOW))
        .collect();
    let is_fair =
        |[poller, program]: &[Duration; 2]| *poller * 4 >= *program && *program * 4 >= *poller;
    if !shares.iter().any(is_fair) {
        cases::fail(format!("the poller and the program had {shares:?}"));
    }
    put_down(busy);
    put_down(poller);
}
