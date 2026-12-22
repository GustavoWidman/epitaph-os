//! A call with a timeout that a stop interrupts goes on until the time it was
//! to end, and does not wait all of its timeout again.

use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::ipc::{catch, until_asleep};
use cases::raw::{call, Sys, EINTR, ETIMEDOUT};
use cases::{fail, sys};

const SIGSTOP: i32 = 19;
const SIGCONT: i32 = 18;

const FUTEX_WAIT_PRIVATE: u64 = 128;
const FUTEX2_PRIVATE_U32: u64 = 130;
const ANY: u64 = u32::MAX as u64;
const MONOTONIC: u64 = 1;
const STICKY_TIMEOUTS: u64 = 0x0400_0000;

const TIMEOUT: Duration = Duration::from_millis(1500);
/// From when to when the caller is stopped.
const STOP: Duration = Duration::from_millis(300);
const GO: Duration = Duration::from_millis(1300);

type Answer = Result<u64, i32>;
type Wait = fn() -> Answer;

fn timespec(time: Duration) -> [u64; 2] {
    [time.as_secs(), time.subsec_nanos().into()]
}

fn futex_wait() -> Answer {
    let (word, timeout) = (0u32, timespec(TIMEOUT));
    let at = &raw const word as u64;
    call(
        Sys::futex,
        [at, FUTEX_WAIT_PRIVATE, 0, timeout.as_ptr() as u64],
    )
}

/// Its timeout is a time on the clock.
fn futex_wait_until(handled: bool) -> Answer {
    let word = 0u32;
    let mut now = [0u64; 2];
    let at = now.as_mut_ptr() as u64;
    must(call(Sys::clock_gettime, [MONOTONIC, at]), "the time");
    let timeout = timespec(Duration::new(now[0], now[1] as u32) + TIMEOUT);
    if handled {
        catch(sys::SIGUSR1, sys::SA_RESTART);
    }
    let (word, timeout) = (&raw const word as u64, timeout.as_ptr() as u64);
    let args = [word, 0, ANY, FUTEX2_PRIVATE_U32, timeout, MONOTONIC];
    call(Sys::futex_wait, args)
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

/// The C library's, which is the call of that name where there is one.
fn poll() -> Answer {
    extern "C" {
        fn poll(fds: *mut PollFd, count: u64, timeout: i32) -> i32;
    }
    // SAFETY: there is nothing at `fds` to read.
    let ready = unsafe { poll(std::ptr::null_mut(), 0, TIMEOUT.as_millis() as i32) };
    u64::try_from(ready).map_err(|_| sys::errno())
}

fn ppoll() -> Answer {
    let timeout = timespec(TIMEOUT);
    call(Sys::ppoll, [0, 0, timeout.as_ptr() as u64, 0, 0])
}

fn pselect() -> Answer {
    let timeout = timespec(TIMEOUT);
    call(Sys::pselect6, [0, 0, 0, 0, timeout.as_ptr() as u64, 0])
}

/// The time left does not go where the timeout was.
fn sticky(wait: Wait) -> Answer {
    must(call(Sys::personality, [STICKY_TIMEOUTS]), "personality");
    wait()
}

fn main() {
    // What a call says in the end, and whether that is at its time or as soon
    // as the process goes on.
    let cases: [(&str, Wait, Answer, bool); 8] = [
        ("futex", futex_wait, Err(ETIMEDOUT), true),
        (
            "futex_wait",
            || futex_wait_until(false),
            Err(ETIMEDOUT),
            true,
        ),
        (
            "futex_wait with a handler",
            || futex_wait_until(true),
            Err(ETIMEDOUT),
            true,
        ),
        ("poll", poll, Ok(0), true),
        ("ppoll", ppoll, Ok(0), true),
        ("pselect6", pselect, Ok(0), true),
        ("ppoll, sticky", || sticky(ppoll), Err(EINTR), false),
        ("pselect6, sticky", || sticky(pselect), Err(EINTR), false),
    ];
    let children = cases.map(|(name, wait, wanted, goes_on)| {
        sys::spawn(move || {
            let start = Instant::now();
            expect(wait(), wanted, name);
            let took = start.elapsed();
            let is_early = took < TIMEOUT;
            // One that starts over ends no sooner than this.
            if is_early == goes_on || took >= GO + TIMEOUT {
                fail(format!("{name} took {took:?}"));
            }
            0
        })
    });
    children.into_iter().for_each(until_asleep);
    let kill = |signal: i32| {
        for child in children {
            must(call(Sys::kill, [child as u64, signal as u64]), "kill");
        }
    };
    std::thread::sleep(STOP);
    let handled = children[2] as u64;
    must(call(Sys::kill, [handled, sys::SIGUSR1 as u64]), "kill");
    kill(SIGSTOP);
    std::thread::sleep(GO - STOP);
    kill(SIGCONT);
    for child in children {
        expect(sys::wait(child), 0, "how a caller ended");
    }
}
