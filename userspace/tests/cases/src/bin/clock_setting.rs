// standalone: Declares clock_gettime with different Rust types from other tests.
//! Setting and steering the wall clock: who may, what the other clocks and
//! the vDSO make of it, and what it does to everything that waits for a
//! time.

use std::time::Duration;

use cases::ev::{epoll_add, epoll_create1, epoll_events, EPOLLIN};
use cases::identity::{expect, must, takes_capability, CAP_SYS_TIME};
use cases::ipc::{expect_success, until_asleep};
use cases::raw::{
    call, Sys, EAGAIN, ECANCELED, EFAULT, EINVAL, ENOSYS, EOPNOTSUPP, EPERM, ETIMEDOUT,
};
use cases::signals::{self, SI_TIMER};
use cases::supervise::{close, poll, PATIENCE, POLLIN};
use cases::{fail, skip, sys};

const REALTIME: u64 = 0;
const MONOTONIC: u64 = 1;
const PROCESS_CPU: u64 = 2;
/// The same for the calling process by `clock_getcpuclockid`.
const OWN_CPU: u64 = -6i32 as u32 as u64;
const RAW: u64 = 4;
const BOOTTIME: u64 = 7;
const TAI: u64 = 11;
const ABSTIME: u64 = 1;
const CANCEL_ON_SET: u64 = 2;
const NONBLOCK: u64 = 0o4000;

const SECOND: i64 = 1_000_000_000;
const HOUR: i64 = 3600 * SECOND;
/// More than a test takes.
const MINUTE: i64 = 60 * SECOND;

const SIGNAL: i32 = 40;

extern "C" {
    fn clock_gettime(clock: i32, now: *mut [i64; 2]) -> i32;
}

fn spec(nanos: i64) -> [i64; 2] {
    [nanos / SECOND, nanos % SECOND]
}

fn nanos([seconds, nanos]: [i64; 2]) -> i64 {
    seconds * SECOND + nanos
}

/// The clock as the C library reads it, which is through the vDSO.
fn read(clock: u64) -> i64 {
    let mut now = [0; 2];
    // SAFETY: `now` is a valid timespec.
    if unsafe { clock_gettime(clock as i32, &raw mut now) } != 0 {
        fail(format!("clock_gettime({clock}) failed"));
    }
    nanos(now)
}

/// The clock as the kernel reads it.
fn read_by_call(clock: u64) -> i64 {
    let mut now = [0i64; 2];
    let args = [clock, now.as_mut_ptr() as u64];
    must(call(Sys::clock_gettime, args), "clock_gettime");
    nanos(now)
}

fn set(clock: u64, time: i64) -> Result<u64, i32> {
    let time = spec(time);
    call(Sys::clock_settime, [clock, time.as_ptr() as u64])
}

/// Sets the wall clock ahead by `nanos`.
fn step(nanos: i64) {
    must(set(REALTIME, read(REALTIME) + nanos), "clock_settime");
}

/// Fails unless `time` is at `want`, or a little later.
fn near(time: i64, want: i64, what: &str) {
    if !(want..want + MINUTE).contains(&time) {
        fail(format!("{what} is {time}, want {want}"));
    }
}

const ADJ_OFFSET: u32 = 0x1;
const ADJ_FREQUENCY: u32 = 0x2;
const ADJ_MAXERROR: u32 = 0x4;
const ADJ_STATUS: u32 = 0x10;
const ADJ_TAI: u32 = 0x80;
const ADJ_SETOFFSET: u32 = 0x100;
const ADJ_MICRO: u32 = 0x1000;
const ADJ_NANO: u32 = 0x2000;
const ADJ_TICK: u32 = 0x4000;
const ADJTIME: u32 = 0x8001;
const ADJTIME_READ: u32 = 0xa001;
const STA_PLL: i32 = 0x1;
const STA_UNSYNC: i32 = 0x40;
const STA_NANO: i32 = 0x2000;
const TIME_OK: u64 = 0;
const TIME_ERROR: u64 = 5;

/// `struct timex`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Timex {
    modes: u32,
    offset: i64,
    freq: i64,
    maxerror: i64,
    esterror: i64,
    status: i32,
    constant: i64,
    precision: i64,
    tolerance: i64,
    time: [i64; 2],
    tick: i64,
    pps: [i64; 8],
    tai: i32,
    pad: [i32; 11],
}

const _: () = assert!(size_of::<Timex>() == 208);

/// Makes a request and returns the state after it, and what the call said.
fn adjust(modes: u32, change: impl FnOnce(&mut Timex)) -> Result<(Timex, u64), i32> {
    let mut timex = Timex {
        modes,
        ..Timex::default()
    };
    change(&mut timex);
    let stands = call(Sys::adjtimex, [&raw mut timex as u64])?;
    Ok((timex, stands))
}

fn adjusted(modes: u32, change: impl FnOnce(&mut Timex)) -> (Timex, u64) {
    must(adjust(modes, change), "adjtimex")
}

fn who_may() {
    let now = || set(REALTIME, read(REALTIME)).map(|_| 0);
    let day = || {
        let time = [read(REALTIME) / SECOND, 0];
        call(Sys::settimeofday, [time.as_ptr() as u64, 0])
    };
    let steer = || adjust(ADJ_STATUS, |_| {}).map(|_| 0);
    let slew = || adjust(ADJTIME, |_| {}).map(|_| 0);
    let mine = &[CAP_SYS_TIME];
    takes_capability(("clock_settime", mine, EPERM, &now), || {});
    takes_capability(("settimeofday", mine, EPERM, &day), || {});
    takes_capability(("adjtimex", mine, EPERM, &steer), || {});
    takes_capability(("adjtime", mine, EPERM, &slew), || {});
    cases::identity::isolated(|| {
        cases::identity::become_user(1000, 100, &[]);
        adjusted(0, |_| {});
        adjusted(ADJTIME_READ, |_| {});
        // Nonsense is refused before who may is asked.
        expect(set(REALTIME, -SECOND), Err(EINVAL), "a time before 1970");
    });
}

fn wrong_requests() {
    for (clock, errno) in [
        (MONOTONIC, EINVAL),
        (BOOTTIME, EINVAL),
        (TAI, EINVAL),
        (PROCESS_CPU, EINVAL),
        (OWN_CPU, EPERM),
        (77, EINVAL),
    ] {
        let now = read(REALTIME);
        expect(set(clock, now), Err(errno), &format!("setting {clock}"));
    }
    expect(set(REALTIME, 0), Err(EINVAL), "a time before the boot");
    let late = [i64::MAX, 0];
    let args = [REALTIME, late.as_ptr() as u64];
    expect(call(Sys::clock_settime, args), Err(EINVAL), "a late time");
    let part = [read(REALTIME) / SECOND, SECOND];
    let args = [REALTIME, part.as_ptr() as u64];
    expect(call(Sys::clock_settime, args), Err(EINVAL), "1e9 ns");
    let args = [REALTIME, 8];
    expect(call(Sys::clock_settime, args), Err(EFAULT), "no time");
    let part = [read(REALTIME) / SECOND, 1_000_001];
    let args = [part.as_ptr() as u64, 0];
    expect(call(Sys::settimeofday, args), Err(EINVAL), "1e6 us");
    let far = [901i32, 0];
    let args = [0, far.as_ptr() as u64];
    expect(
        call(Sys::settimeofday, args),
        Err(EINVAL),
        "a far time zone",
    );

    let mut timex = Timex::default();
    let buf = &raw mut timex as u64;
    for (clock, errno) in [(MONOTONIC, EOPNOTSUPP), (77, EINVAL)] {
        let made = call(Sys::clock_adjtime, [clock, buf]);
        expect(made, Err(errno), &format!("clock_adjtime of {clock}"));
    }
    must(call(Sys::clock_adjtime, [REALTIME, buf]), "clock_adjtime");
    let tick = adjust(ADJ_TICK, |timex| timex.tick = 11_001).err();
    expect(tick, Some(EINVAL), "a tick that is far off");
    let part = adjust(ADJ_SETOFFSET, |timex| timex.time = [0, 1_000_000]).err();
    expect(part, Some(EINVAL), "an offset of 1e6 us");
}

/// The other clocks go on as they were, and the vDSO follows.
fn steps() {
    let (monotonic, boot) = (read(MONOTONIC), read(BOOTTIME));
    let wall = read(REALTIME);
    step(HOUR);
    near(read(REALTIME), wall + HOUR, "the wall clock in the vDSO");
    near(read_by_call(REALTIME), wall + HOUR, "the wall clock");
    near(read(MONOTONIC), monotonic, "the monotonic clock");
    near(read(BOOTTIME), boot, "the time since boot");
    let mut day = [0i64; 2];
    let mut zone = [-1i32; 2];
    let args = [day.as_mut_ptr() as u64, zone.as_mut_ptr() as u64];
    must(call(Sys::gettimeofday, args), "gettimeofday");
    near(day[0] * SECOND, wall + HOUR - SECOND, "gettimeofday");

    adjusted(ADJ_SETOFFSET | ADJ_NANO, |timex| timex.time = spec(-HOUR));
    near(read(REALTIME), wall, "the wall clock after ADJ_SETOFFSET");
    let (timex, _) = adjusted(0, |_| {});
    near(nanos(timex.time), wall, "the time of adjtimex in ns");
    adjusted(ADJ_MICRO, |_| {});

    // A time zone in settimeofday alone moves nothing but the first time,
    // and only if it is not zero.
    let zone = [0i32, 0];
    let args = [0, zone.as_ptr() as u64];
    must(call(Sys::settimeofday, args), "settimeofday of a zone");
    near(read(REALTIME), wall, "the wall clock after a time zone");
}

fn timerfd(flags: u64, value: i64) -> i32 {
    let timer = must(call(Sys::timerfd_create, [REALTIME, NONBLOCK]), "timerfd");
    let setting = [[0, 0], spec(value)];
    let args = [timer, flags, setting.as_ptr() as u64, 0];
    must(call(Sys::timerfd_settime, args), "timerfd_settime");
    timer as i32
}

fn read_timer(timer: i32) -> Result<u64, i32> {
    let mut count = 0u64;
    // SAFETY: `count` has room for the 8 bytes.
    match unsafe { sys::read(timer, (&raw mut count).cast(), 8) } {
        -1 => Err(sys::errno()),
        _ => Ok(count),
    }
}

/// What a timerfd or a POSIX timer has left.
fn left(sys: Sys, timer: i32) -> i64 {
    let mut setting = [[0i64; 2]; 2];
    let args = [timer as u64, setting.as_mut_ptr() as u64];
    must(call(sys, args), "reading a timer");
    nanos(setting[1])
}

fn waits() {
    let ends = read(REALTIME) + HOUR;
    let time = spec(ends);
    let time = time.as_ptr() as u64;
    let sleeper = sys::spawn(|| {
        let args = [REALTIME, ABSTIME, time, 0];
        must(call(Sys::clock_nanosleep, args), "clock_nanosleep");
        near(read(REALTIME), ends, "the end of a sleep");
        0
    });
    let waiter = sys::spawn(|| {
        // FUTEX_WAIT_BITSET on the wall clock.
        const OP: u64 = 9 | 128 | 256;
        let word = 0u32;
        let args = [&raw const word as u64, OP, 0, time, 0, u32::MAX.into()];
        expect(call(Sys::futex, args), Err(ETIMEDOUT), "a futex wait");
        near(read(REALTIME), ends, "the end of a futex wait");
        0
    });
    let steady = sys::spawn(|| {
        let end = spec(read(MONOTONIC) + HOUR);
        let args = [MONOTONIC, ABSTIME, end.as_ptr() as u64, 0];
        call(Sys::clock_nanosleep, args).is_ok().into()
    });

    signals::block(&[SIGNAL]);
    #[repr(C)]
    struct Event(u64, i32, i32, [i32; 12]);
    let event = Event(7, SIGNAL, 0, [0; 12]);
    let mut posix = 0i32;
    let args = [REALTIME, &raw const event as u64, &raw mut posix as u64];
    must(call(Sys::timer_create, args), "timer_create");
    let setting = [[0, 0], spec(ends)];
    let args = [posix as u64, ABSTIME, setting.as_ptr() as u64, 0];
    must(call(Sys::timer_settime, args), "timer_settime");

    let wall = timerfd(ABSTIME, ends);
    let relative = timerfd(0, HOUR);
    let careful = timerfd(ABSTIME | CANCEL_ON_SET, ends + HOUR);
    // SAFETY: a plain system call.
    let epoll = unsafe { epoll_create1(0) };
    for timer in [wall, relative, careful] {
        epoll_add(epoll, timer, EPOLLIN, timer as u64);
    }
    expect(epoll_events(epoll, 0), vec![], "timers that run");

    // An hour more to wait.
    step(-HOUR);
    near(
        2 * HOUR,
        left(Sys::timerfd_gettime, wall),
        "a timerfd after the clock went back",
    );
    near(
        2 * HOUR,
        left(Sys::timer_gettime, posix),
        "a POSIX timer after the clock went back",
    );
    near(HOUR, left(Sys::timerfd_gettime, relative), "a relative one");
    let canceled = vec![(EPOLLIN, careful as u64)];
    expect(epoll_events(epoll, 0), canceled, "a timerfd to be canceled");
    expect(read_timer(careful), Err(ECANCELED), "reading it");
    expect(read_timer(careful), Err(EAGAIN), "reading it again");
    expect(read_timer(wall), Err(EAGAIN), "one that is not");
    for child in [sleeper, waiter, steady] {
        until_asleep(child);
    }

    step(2 * HOUR);
    expect_success(sleeper, "the sleeper");
    expect_success(waiter, "the futex waiter");
    let taken = signals::take(SIGNAL);
    expect((taken.code, taken.value), (SI_TIMER, 7), "the POSIX timer");
    let ready = epoll_events(epoll, 20_000);
    expect(ready.contains(&(EPOLLIN, wall as u64)), true, "the timerfd");
    expect(read_timer(wall), Ok(1), "its count");
    expect(read_timer(relative), Err(EAGAIN), "the relative one");
    expect(read_timer(careful), Err(ECANCELED), "the careful one");
    near(
        HOUR,
        left(Sys::timerfd_gettime, careful),
        "what it has left",
    );
    until_asleep(steady);
    // SAFETY: the child is this test's own.
    unsafe { sys::kill(steady, 9) };
    sys::wait(steady);
    step(-HOUR);
}

/// A periodic timer whose first tick is unread when the clock goes back to
/// before it: the same tick comes again.
fn unread() {
    let timer = must(call(Sys::timerfd_create, [REALTIME, 0]), "timerfd");
    let setting = [spec(HOUR), spec(read(REALTIME) + SECOND / 100)];
    let args = [timer, ABSTIME, setting.as_ptr() as u64, 0];
    must(call(Sys::timerfd_settime, args), "timerfd_settime");
    let timer = timer as i32;
    expect(poll(timer, POLLIN, PATIENCE), POLLIN, "the first tick");
    step(-HOUR);
    expect(read_timer(timer), Ok(0), "a tick that is yet to come");
    near(HOUR, left(Sys::timerfd_gettime, timer), "the time to it");
    step(HOUR);
    expect(read_timer(timer), Ok(1), "the tick again");
    near(
        HOUR,
        left(Sys::timerfd_gettime, timer),
        "the time to the next",
    );
    close(timer);
}

/// What the monotonic clock and the counter behind it read at one time, to
/// within 20 us.
fn both_clocks() -> (i64, i64) {
    loop {
        let (before, raw, after) = (read(MONOTONIC), read(RAW), read(MONOTONIC));
        if after - before < 20_000 {
            return (before, raw);
        }
    }
}

/// How much faster the monotonic clock runs than the counter behind it, in
/// thousandths.
fn speed() -> i64 {
    let start = both_clocks();
    loop {
        let (monotonic, raw) = both_clocks();
        let passed = raw - start.1;
        if passed >= 20_000_000 {
            return (monotonic - start.0) * 1000 / passed - 1000;
        }
    }
}

fn steering() {
    let (first, stands) = adjusted(0, |_| {});
    expect((first.tick, first.freq), (10_000, 0), "a clock left alone");
    expect(stands, TIME_ERROR, "a clock nobody keeps right");
    expect(first.status & STA_UNSYNC, STA_UNSYNC, "its status");

    for (tick, want) in [(11_000, 100), (9_000, -100), (10_000, 0)] {
        adjusted(ADJ_TICK, |timex| timex.tick = tick);
        let measured = speed();
        if (measured - want).abs() > 5 {
            fail(format!("ticks of {tick} us gain {measured} in 1000"));
        }
        near(read(RAW), read(BOOTTIME) - MINUTE / 2, "the raw clock");
    }

    let (set, stands) = adjusted(ADJ_STATUS | ADJ_MAXERROR | ADJ_FREQUENCY, |timex| {
        (timex.status, timex.freq) = (STA_PLL, -(40 << 16));
    });
    expect(
        (set.status, stands),
        (STA_PLL, TIME_OK),
        "a clock kept right",
    );
    expect(set.freq, -(40 << 16), "the frequency");
    let (set, _) = adjusted(ADJ_FREQUENCY, |timex| timex.freq = 501 << 16);
    expect(set.freq, 500 << 16, "a frequency that is far off");
    adjusted(ADJ_FREQUENCY, |_| {});

    let (set, _) = adjusted(ADJ_NANO | ADJ_OFFSET, |timex| timex.offset = 4096);
    expect(set.status, STA_PLL | STA_NANO, "nanoseconds");
    if !(3000..=4096).contains(&set.offset) {
        fail(format!("an offset of 4096 ns reads {}", set.offset));
    }

    expect(adjusted(ADJTIME_READ, |_| {}).0.offset, 0, "no adjtime");
    adjusted(ADJTIME, |timex| timex.offset = 90_000);
    let (left, _) = adjusted(ADJTIME_READ, |_| {});
    if !(80_000..=90_000).contains(&left.offset) {
        fail(format!("adjtime of 90 ms has {} us left", left.offset));
    }

    let (set, _) = adjusted(ADJ_TAI, |timex| timex.constant = 37);
    expect(set.tai, 37, "the offset of atomic time");
    let wall = read(REALTIME);
    near(read(TAI), wall + 37 * SECOND, "CLOCK_TAI");
    adjusted(ADJ_TAI, |_| {});

    // Setting the clock starts all over.
    step(0);
    let (after, stands) = adjusted(ADJ_MICRO, |_| {});
    expect((after.offset, stands), (0, TIME_ERROR), "after setting it");
    expect(adjusted(ADJTIME_READ, |_| {}).0.offset, 0, "adjtime then");
    adjusted(ADJ_STATUS, |_| {});
}

fn main() {
    if set(MONOTONIC, 0) == Err(ENOSYS) {
        skip("the kernel cannot set the clock");
    }
    let start = (read(REALTIME), read(MONOTONIC));
    wrong_requests();
    who_may();
    steps();
    waits();
    unread();
    steering();
    let passed = Duration::from_nanos((read(MONOTONIC) - start.1) as u64);
    let end = start.0 + passed.as_nanos() as i64;
    must(set(REALTIME, end), "putting the clock back");
}
