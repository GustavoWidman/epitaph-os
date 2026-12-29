//! The thread that polls a ring has a CPU to itself where nothing else runs.
//! It gets its share of one where a program never rests, and leaves that its
//! own.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use cases::cputime::stolen;
use cases::groups::{hog, spawn_in, used, Group};
use cases::identity::must;
use cases::pty;
use cases::supervise::{end_with_parent, put_down, until};
use cases::uring::{enter, setup, sq, Params, Ring, Sqe};

/// The CPU that the poller runs on.
const CPU: u32 = 0;
/// How many windows of time to look at. A busy host may spoil some.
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

/// What a group had of [`CPU`] in one window.
#[derive(Debug)]
struct Share {
    had: Duration,
    /// How much the host of the virtual machine took of it at most.
    stolen: Duration,
    /// How long the window was. Whoever measures may wake up late.
    of: Duration,
}

impl Share {
    fn measure(group: &Group) -> Share {
        /// What was stolen is told in whole ones of these.
        const TICK: Duration = Duration::from_millis(10);
        let before = stolen(CPU as usize);
        let start = Instant::now();
        let had = used([group], WINDOW)[0];
        let of = start.elapsed();
        let taken = stolen(CPU as usize).saturating_sub(before);
        let stolen = match taken.is_zero() {
            true => taken,
            false => taken + TICK,
        };
        Share { had, stolen, of }
    }

    /// How many percent of the window it had. What the host took counts as its.
    fn percent(&self) -> u128 {
        (self.had + self.stolen).as_micros() * 100 / self.of.as_micros()
    }
}

fn main() {
    let (polls, computes) = (Group::new("polls", "+cpu"), Group::new("computes", "+cpu"));
    let poller = spawn_in(&polls, || {
        end_with_parent();
        let params = Params {
            sq_thread_cpu: CPU,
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
    // What it had to itself, but for what the host took. Ticks and the test
    // runner, which looks every 5 ms whether the test is over, take little of
    // it. Of an emulated CPU they take 2%, and up to 4% are missing where the
    // host is busy. A poller that rests for a millisecond after each ten of
    // work has 91%. In one window it can seem to have a few percent more or
    // less, as its time is counted at ticks, so the middle one of all decides.
    let least = if cases::emulated() { 93 } else { 97 };
    let alone: Vec<_> = (0..WINDOWS).map(|_| Share::measure(&polls)).collect();
    let mut percents: Vec<_> = alone.iter().map(Share::percent).collect();
    percents.sort_unstable();
    if percents[WINDOWS / 2] < least {
        cases::fail(format!("the poller has no CPU to itself: {alone:?}"));
    }
    let busy = hog(&computes, true);
    // Both are at work on that CPU all the time, so each has half of it. A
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
