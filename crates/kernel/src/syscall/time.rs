//! Clocks and sleeping.

use core::{
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use abi::{timex::Timex, Errno, Timespec, Timeval};
use clock::Steering;
use cred::Capability;

use super::{futex, poll, Result};
use crate::{
    namespace::Clock,
    process::{
        self,
        cputime::CpuClock,
        current,
        signal::{self, Restart, Resume},
        slack,
    },
    time::{
        self,
        wall::{self, Deadline, End},
        Instant,
    },
    uaccess,
};

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const CLOCK_REALTIME_COARSE: i32 = 5;
const CLOCK_MONOTONIC_COARSE: i32 = 6;
const CLOCK_BOOTTIME: i32 = 7;
const CLOCK_REALTIME_ALARM: i32 = 8;
const CLOCK_BOOTTIME_ALARM: i32 = 9;
const CLOCK_TAI: i32 = 11;
const TIMER_ABSTIME: u32 = 1;

/// The clock of time `id` names.
fn clock(id: i32) -> Option<Clock> {
    match id {
        CLOCK_REALTIME => Some(Clock::Realtime),
        CLOCK_MONOTONIC => Some(Clock::Monotonic),
        CLOCK_REALTIME_COARSE => Some(Clock::CoarseRealtime),
        CLOCK_MONOTONIC_COARSE => Some(Clock::CoarseMonotonic),
        CLOCK_MONOTONIC_RAW => Some(Clock::Raw),
        CLOCK_BOOTTIME => Some(Clock::Boottime),
        CLOCK_TAI => Some(Clock::Atomic),
        _ => None,
    }
}

pub(super) fn timespec(duration: Duration) -> Timespec {
    Timespec {
        tv_sec: duration.as_secs() as i64,
        tv_nsec: i64::from(duration.subsec_nanos()),
    }
}

/// A user `timespec` as a duration, `EINVAL` when out of range.
pub(crate) fn read_duration(address: u64) -> Result<Duration> {
    duration(uaccess::read(address)?)
}

/// [`read_duration`] of a `timespec` that is here.
pub(crate) fn duration(spec: Timespec) -> Result<Duration> {
    if spec.tv_sec < 0 || !(0..1_000_000_000).contains(&spec.tv_nsec) {
        return Err(Errno::EINVAL);
    }
    Ok(Duration::new(spec.tv_sec as u64, spec.tv_nsec as u32))
}

/// The clock that `clock_gettime` reads for `id`: one whose timers would
/// wake the machine has the time of the one like it.
fn readable_clock(id: i32) -> Option<Clock> {
    match id {
        CLOCK_REALTIME_ALARM => Some(Clock::Realtime),
        CLOCK_BOOTTIME_ALARM => Some(Clock::Boottime),
        _ => clock(id),
    }
}

pub fn clock_gettime(id: i32, buf: u64) -> Result {
    let now = match readable_clock(id) {
        Some(clock) => clock.now(),
        None => CpuClock::from_id(id)?.now(),
    };
    uaccess::write(buf, &timespec(now))?;
    Ok(0)
}

/// `clock_getres`: every clock reads the same nanosecond counter, so each
/// resolves to a nanosecond, but for the CPU clocks, which count ticks, and
/// the coarse ones. Those go in steps shorter than a tick, but say a tick,
/// as programs take it for how late a timer on CPU time may be.
pub fn clock_getres(id: i32, buf: u64) -> Result {
    let resolution = match readable_clock(id) {
        Some(Clock::CoarseRealtime | Clock::CoarseMonotonic) => crate::sched::TICK,
        Some(_) => Duration::from_nanos(1),
        None => CpuClock::from_id(id)?.resolution(),
    };
    if buf != 0 {
        uaccess::write(buf, &timespec(resolution))?;
    }
    Ok(0)
}

/// `time`, which x86_64 has: the seconds of the realtime clock.
pub fn time(tloc: u64) -> Result {
    let seconds = time::realtime().as_secs();
    if tloc != 0 {
        uaccess::write(tloc, &(seconds as i64))?;
    }
    Ok(seconds)
}

pub fn gettimeofday(tv: u64, tz: u64) -> Result {
    if tv != 0 {
        let now = time::realtime();
        let value = Timeval {
            tv_sec: now.as_secs() as i64,
            tv_usec: i64::from(now.subsec_micros()),
        };
        uaccess::write(tv, &value)?;
    }
    if tz != 0 {
        uaccess::write(tz, &TIMEZONE.load(Ordering::Relaxed))?;
    }
    Ok(0)
}

/// `clock_settime`: only the wall clock can be set. As on Linux, nobody has
/// the permission to set the CPU clock of a process named by its id.
pub fn clock_settime(id: i32, address: u64) -> Result {
    if id != CLOCK_REALTIME {
        if id < 0 {
            CpuClock::from_id(id)?;
            return Err(Errno::EPERM);
        }
        return Err(Errno::EINVAL);
    }
    let wall = read_duration(address)?;
    if !wall::is_settable(wall) {
        return Err(Errno::EINVAL);
    }
    process::require(Capability::SysTime)?;
    wall::set(wall)?;
    Ok(0)
}

/// `struct timezone`, as one word: minutes west of UTC and a type of
/// daylight saving time, which the kernel only keeps.
static TIMEZONE: AtomicU64 = AtomicU64::new(0);
/// Whether the wall clock may still turn out to show local time, which the
/// first `settimeofday` decides.
static MAY_BE_LOCAL: AtomicBool = AtomicBool::new(true);

pub fn settimeofday(tv: u64, tz: u64) -> Result {
    const MOST_WEST: i32 = 15 * 60;
    let wall = match tv {
        0 => None,
        tv => {
            let value: Timeval = uaccess::read(tv)?;
            if !(0..=1_000_000).contains(&value.tv_usec) || value.tv_sec < 0 {
                return Err(Errno::EINVAL);
            }
            let wall = Duration::from_secs(value.tv_sec as u64);
            Some(wall + Duration::from_micros(value.tv_usec as u64))
        }
    };
    let zone: Option<u64> = match tz {
        0 => None,
        tz => Some(uaccess::read(tz)?),
    };
    if wall.is_some_and(|wall| !wall::is_settable(wall)) {
        return Err(Errno::EINVAL);
    }
    process::require(Capability::SysTime)?;
    if let Some(zone) = zone {
        let west = zone as i32;
        if !(-MOST_WEST..=MOST_WEST).contains(&west) {
            return Err(Errno::EINVAL);
        }
        TIMEZONE.store(zone, Ordering::Relaxed);
        // The hardware clock was in local time if only the zone is told. One
        // that goes on from the last kernel is right.
        let first = MAY_BE_LOCAL.swap(false, Ordering::Relaxed) && !time::goes_on();
        if first && wall.is_none() && west != 0 {
            wall::step(i128::from(west) * 60 * 1_000_000_000)?;
        }
    }
    if let Some(wall) = wall {
        wall::set(wall)?;
    }
    Ok(0)
}

pub fn adjtimex(address: u64) -> Result {
    let mut request: Timex = uaccess::read(address)?;
    Steering::check(&request, process::capable(Capability::SysTime))?;
    let stands = wall::adjust(&mut request)?;
    uaccess::write(address, &request)?;
    Ok(stands as u64)
}

/// `clock_adjtime`: `adjtimex` for the one clock that takes it.
pub fn clock_adjtime(id: i32, address: u64) -> Result {
    if id != CLOCK_REALTIME {
        if clock(id).is_none() {
            CpuClock::from_id(id)?;
        }
        return Err(Errno::EOPNOTSUPP);
    }
    adjtimex(address)
}

pub fn nanosleep(request: u64, remaining: u64) -> Result {
    let duration = read_duration(request)?;
    sleep(time::now() + duration, remaining)
}

pub fn clock_nanosleep(id: i32, flags: u32, request: u64, remaining: u64) -> Result {
    let clock = match id {
        CLOCK_THREAD_CPUTIME_ID
        | CLOCK_MONOTONIC_RAW
        | CLOCK_REALTIME_COARSE
        | CLOCK_MONOTONIC_COARSE => return Err(Errno::EOPNOTSUPP),
        id => match clock(id) {
            Some(clock) => clock,
            None => return sleep_on_cpu_clock(id, flags, request, remaining),
        },
    };
    let request = read_duration(request)?;
    if flags & TIMER_ABSTIME == 0 {
        return sleep(time::now() + request, remaining);
    }
    // An absolute sleep restarts as it was, with the same end.
    let end = clock.deadline(request).within(slack::own());
    signal::sleep(end, Restart::NoHandler)?;
    Ok(0)
}

/// `clock_nanosleep` on the clock of the CPU time of a process, or of a thread
/// but the calling one, which spends none while it sleeps.
fn sleep_on_cpu_clock(id: i32, flags: u32, request: u64, remaining: u64) -> Result {
    let clock = CpuClock::from_id(id)?;
    let request = read_duration(request)?;
    if clock.is_own() {
        return Err(Errno::EINVAL);
    }
    if flags & TIMER_ABSTIME == 0 {
        return sleep_until_cpu_time(id, clock.now().saturating_add(request), remaining);
    }
    clock.sleep_until(request, Restart::NoHandler)?;
    Ok(0)
}

/// [`sleep_until`] on the clock of CPU time that `id` names.
fn sleep_until_cpu_time(id: i32, until: Duration, remaining: u64) -> Result {
    let clock = CpuClock::from_id(id)?;
    let restart = Restart::Resume(Resume::CpuSleep {
        clock: id,
        until,
        remaining,
    });
    if let Err(errno) = clock.sleep_until(until, restart) {
        write_remaining(until.saturating_sub(clock.now()), remaining)?;
        return Err(errno);
    }
    Ok(0)
}

/// A relative sleep until `deadline`. A signal with a handler ends it with
/// `EINTR` and the time left in `remaining`; one without, such as a stop
/// and continue, resumes it through `restart_syscall` with the same end. Both
/// count from the latest end that the thread's slack allows, as on Linux.
fn sleep(deadline: Instant, remaining: u64) -> Result {
    let slack = slack::own();
    let until = deadline + slack;
    sleep_until(Deadline::At(deadline).within(slack), until, remaining)
}

/// Sleeps until `end`, or until `until` if a stop interrupts it. If a signal
/// does, the time left goes to `remaining`.
fn sleep_until(end: End, until: Instant, remaining: u64) -> Result {
    let restart = Restart::Resume(Resume::Sleep { until, remaining });
    if let Err(errno) = signal::sleep(end, restart) {
        tell_remaining(until, remaining)?;
        return Err(errno);
    }
    Ok(0)
}

/// Writes the time that is left until `until` to `remaining`, unless that is 0.
pub(crate) fn tell_remaining(until: Instant, remaining: u64) -> Result<()> {
    write_remaining(until.saturating_duration_since(time::now()), remaining)
}

fn write_remaining(left: Duration, remaining: u64) -> Result<()> {
    match remaining {
        0 => Ok(()),
        _ => uaccess::write(remaining, &timespec(left)),
    }
}

/// `restart_syscall`: goes on with the call that a signal without a handler
/// interrupted. With nothing to resume it fails with `EINTR`, as on Linux.
pub fn restart_syscall() -> Result {
    let resume = current().thread().take_resume();
    resume.map_or(Err(Errno::EINTR), go_on)
}

/// Goes on with a call that was interrupted, until the time it was to end.
pub(super) fn go_on(call: Resume) -> Result {
    match call {
        Resume::Sleep { until, remaining } => {
            sleep_until(Deadline::At(until).into(), until, remaining)
        }
        Resume::CpuSleep {
            clock,
            until,
            remaining,
        } => sleep_until_cpu_time(clock, until, remaining),
        Resume::Poll { fds, count, until } => poll::poll_until(fds, count, Some(until)),
        Resume::Futex {
            address,
            is_private,
            expected,
            until,
        } => futex::wait_until(address, is_private, expected, until),
    }
}

/// The monotonic instant a relative timeout ends at.
pub(crate) fn deadline_after(timeout: Duration) -> Instant {
    time::now() + timeout
}
