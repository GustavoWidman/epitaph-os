//! timerfd: a one-shot timer, a periodic one whose expiration count
//! follows the time that passed, absolute times, gettime, disarming, and
//! epoll readiness.

use std::time::{Duration, Instant};

use cases::ev::*;
use cases::fail;

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const TFD_TIMER_ABSTIME: i32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
struct Itimerspec {
    interval: Timespec,
    value: Timespec,
}

extern "C" {
    fn timerfd_create(clock: i32, flags: i32) -> i32;
    fn timerfd_settime(fd: i32, flags: i32, new: *const Itimerspec, old: *mut Itimerspec) -> i32;
    fn timerfd_gettime(fd: i32, current: *mut Itimerspec) -> i32;
    fn clock_gettime(clock: i32, now: *mut Timespec) -> i32;
}

fn spec(duration: Duration) -> Timespec {
    Timespec {
        sec: duration.as_secs() as i64,
        nsec: i64::from(duration.subsec_nanos()),
    }
}

fn duration(spec: Timespec) -> Duration {
    Duration::new(spec.sec as u64, spec.nsec as u32)
}

fn timer(clock: i32, flags: i32) -> i32 {
    // SAFETY: plain call.
    must(
        unsafe { timerfd_create(clock, flags) } as isize,
        "timerfd_create",
    ) as i32
}

fn set(fd: i32, flags: i32, value: Duration, interval: Duration) {
    let new = Itimerspec {
        interval: spec(interval),
        value: spec(value),
    };
    // SAFETY: `new` is valid; no old value is asked for.
    must(
        unsafe { timerfd_settime(fd, flags, &new, std::ptr::null_mut()) } as isize,
        "timerfd_settime",
    );
}

fn get(fd: i32) -> Itimerspec {
    let mut current = Itimerspec::default();
    // SAFETY: `current` is a valid out pointer.
    must(
        unsafe { timerfd_gettime(fd, &mut current) } as isize,
        "timerfd_gettime",
    );
    current
}

fn expirations(fd: i32) -> u64 {
    let mut buf = [0u8; 8];
    must(read_bytes(fd, &mut buf), "reading the timer");
    u64::from_ne_bytes(buf)
}

fn main() {
    one_shot();
    periodic();
    absolute();
    settings();
    polled();
}

fn one_shot() {
    let fd = timer(CLOCK_MONOTONIC, 0);
    let start = Instant::now();
    set(fd, 0, Duration::from_millis(50), Duration::ZERO);
    let count = expirations(fd);
    let waited = start.elapsed();
    if count != 1 || waited < Duration::from_millis(50) {
        fail(format!(
            "a 50 ms one-shot timer read {count} expirations after {waited:?}"
        ));
    }
    // SAFETY: closes a descriptor this test owns.
    unsafe { close(fd) };
}

/// The count matches the periods that passed, give or take the one in
/// progress at either end of the measurement.
fn periodic() {
    let period = Duration::from_millis(20);
    let fd = timer(CLOCK_MONOTONIC, 0);
    let start = Instant::now();
    set(fd, 0, period, period);
    std::thread::sleep(Duration::from_millis(110));
    let before = start.elapsed();
    let count = expirations(fd);
    let after = start.elapsed();
    let low = (before.as_millis() / period.as_millis()) as u64;
    let high = (after.as_millis() / period.as_millis()) as u64;
    if count + 1 < low || count > high + 1 {
        fail(format!(
            "a 20 ms periodic timer read {count} expirations between {before:?} and {after:?}"
        ));
    }
    // The next read waits for the next period only.
    let start = Instant::now();
    let count = expirations(fd);
    if count != 1 || start.elapsed() > Duration::from_millis(1000) {
        fail(format!(
            "the next period gave {count} expirations after {:?}",
            start.elapsed()
        ));
    }
    // SAFETY: closes a descriptor this test owns.
    unsafe { close(fd) };
}

fn absolute() {
    for clock in [CLOCK_MONOTONIC, CLOCK_REALTIME] {
        let fd = timer(clock, 0);
        let mut now = Timespec::default();
        // SAFETY: `now` is a valid out pointer.
        unsafe { clock_gettime(clock, &mut now) };
        set(
            fd,
            TFD_TIMER_ABSTIME,
            duration(now) + Duration::from_millis(30),
            Duration::ZERO,
        );
        if expirations(fd) != 1 {
            fail(format!("an absolute timer on clock {clock} misfired"));
        }
        // SAFETY: closes a descriptor this test owns.
        unsafe { close(fd) };
    }
}

fn settings() {
    let fd = timer(CLOCK_MONOTONIC, O_NONBLOCK);
    set(fd, 0, Duration::from_secs(10), Duration::from_secs(3));
    let current = get(fd);
    let left = duration(current.value);
    if left > Duration::from_secs(10) || left < Duration::from_secs(9) {
        fail(format!("a 10 s timer has {left:?} left"));
    }
    if duration(current.interval) != Duration::from_secs(3) {
        fail(format!("the interval reads back as {:?}", current.interval));
    }
    set(fd, 0, Duration::ZERO, Duration::ZERO);
    let current = get(fd);
    if duration(current.value) != Duration::ZERO {
        fail(format!("a disarmed timer has {:?} left", current.value));
    }
    let mut buf = [0u8; 8];
    must_fail(read_bytes(fd, &mut buf), EAGAIN, "reading a disarmed timer");
    // SAFETY: closes a descriptor this test owns.
    unsafe { close(fd) };
}

fn polled() {
    let fd = timer(CLOCK_MONOTONIC, 0);
    // SAFETY: plain call.
    let ep = must(unsafe { epoll_create1(0) } as isize, "epoll_create1") as i32;
    epoll_add(ep, fd, EPOLLIN, 9);
    set(fd, 0, Duration::from_millis(20), Duration::ZERO);
    let events = epoll_events(ep, 5000);
    if events != [(EPOLLIN, 9)] {
        fail(format!("epoll on an expired timer gave {events:x?}"));
    }
    expirations(fd);
    if !epoll_events(ep, 0).is_empty() {
        fail("a read timer is still readable");
    }
}
