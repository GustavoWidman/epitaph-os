//! Clocks and sleeping.

use core::time::Duration;

use abi::{Errno, Timespec, Timeval};

use super::Result;
use crate::{
    process::{
        cputime::CpuClock,
        current,
        signal::{self, Restart},
    },
    time::{self, Instant},
    uaccess,
};

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const CLOCK_REALTIME_COARSE: i32 = 5;
const CLOCK_MONOTONIC_COARSE: i32 = 6;
const CLOCK_BOOTTIME: i32 = 7;
const TIMER_ABSTIME: u32 = 1;

/// The clocks a program can read: the wall clock, or time since boot, which
/// never pauses because nothing suspends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Clock {
    Realtime,
    Monotonic,
}

impl Clock {
    pub(super) fn from_id(id: i32) -> Result<Clock> {
        match id {
            CLOCK_REALTIME | CLOCK_REALTIME_COARSE => Ok(Clock::Realtime),
            CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME => {
                Ok(Clock::Monotonic)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    pub(super) fn now(self) -> Duration {
        match self {
            Clock::Realtime => time::realtime(),
            Clock::Monotonic => Duration::from_nanos(time::now().as_nanos()),
        }
    }
}

pub(super) fn timespec(duration: Duration) -> Timespec {
    Timespec {
        tv_sec: duration.as_secs() as i64,
        tv_nsec: i64::from(duration.subsec_nanos()),
    }
}

/// A user `timespec` as a duration, `EINVAL` when out of range.
pub(super) fn read_duration(address: u64) -> Result<Duration> {
    duration(uaccess::read(address)?)
}

/// [`read_duration`] of a `timespec` that is here.
pub(super) fn duration(spec: Timespec) -> Result<Duration> {
    if spec.tv_sec < 0 || !(0..1_000_000_000).contains(&spec.tv_nsec) {
        return Err(Errno::EINVAL);
    }
    Ok(Duration::new(spec.tv_sec as u64, spec.tv_nsec as u32))
}

pub fn clock_gettime(id: i32, buf: u64) -> Result {
    let now = match Clock::from_id(id) {
        Ok(clock) => clock.now(),
        Err(_) => CpuClock::from_id(id)?.now(),
    };
    uaccess::write(buf, &timespec(now))?;
    Ok(0)
}

/// `clock_getres`: every clock reads the same nanosecond counter, coarse
/// ones included, so each resolves to one nanosecond, but for the CPU
/// clocks that count ticks.
pub fn clock_getres(id: i32, buf: u64) -> Result {
    let resolution = match Clock::from_id(id) {
        Ok(_) => Duration::from_nanos(1),
        Err(_) => CpuClock::from_id(id)?.resolution(),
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
        // `struct timezone`: minutes west of UTC and the DST type, both 0.
        uaccess::write(tz, &0u64)?;
    }
    Ok(0)
}

pub fn nanosleep(request: u64, remaining: u64) -> Result {
    let duration = read_duration(request)?;
    sleep(time::now() + duration, remaining)
}

pub fn clock_nanosleep(id: i32, flags: u32, request: u64, remaining: u64) -> Result {
    let clock = Clock::from_id(id)?;
    let request = read_duration(request)?;
    if flags & TIMER_ABSTIME == 0 {
        return sleep(time::now() + request, remaining);
    }
    // An absolute sleep restarts as it was, with the same end.
    let deadline = time::now() + request.saturating_sub(clock.now());
    signal::sleep(deadline, Restart::NoHandler)?;
    Ok(0)
}

/// A relative sleep until `deadline`. A signal with a handler ends it with
/// `EINTR` and the time left in `remaining`; one without, such as a stop
/// and continue, resumes it through `restart_syscall` with the same end.
fn sleep(deadline: Instant, remaining: u64) -> Result {
    match signal::sleep(deadline, Restart::Sleep(deadline)) {
        Ok(()) => Ok(0),
        Err(errno) => {
            if remaining != 0 {
                let left = deadline.saturating_duration_since(time::now());
                uaccess::write(remaining, &timespec(left))?;
            }
            Err(errno)
        }
    }
}

/// `restart_syscall`: resumes the sleep a signal without a handler
/// interrupted. With nothing to resume it fails with `EINTR`, as on Linux.
pub fn restart_syscall() -> Result {
    let Some(deadline) = current().thread().take_restart_deadline() else {
        return Err(Errno::EINTR);
    };
    signal::sleep(deadline, Restart::Sleep(deadline))?;
    Ok(0)
}

/// The monotonic instant a relative timeout ends at.
pub(super) fn deadline_after(timeout: Duration) -> Instant {
    time::now() + timeout
}
