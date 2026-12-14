//! Clocks and sleeping.

use core::time::Duration;

use abi::{Errno, Timespec, Timeval};

use super::Result;
use crate::{
    sched,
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
enum Clock {
    Realtime,
    Monotonic,
}

impl Clock {
    fn from_id(id: i32) -> Result<Clock> {
        match id {
            CLOCK_REALTIME | CLOCK_REALTIME_COARSE => Ok(Clock::Realtime),
            CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME => {
                Ok(Clock::Monotonic)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn now(self) -> Duration {
        match self {
            Clock::Realtime => time::realtime(),
            Clock::Monotonic => Duration::from_nanos(time::now().as_nanos()),
        }
    }
}

fn timespec(duration: Duration) -> Timespec {
    Timespec {
        tv_sec: duration.as_secs() as i64,
        tv_nsec: i64::from(duration.subsec_nanos()),
    }
}

/// A user `timespec` as a duration, `EINVAL` when out of range.
pub(super) fn read_duration(address: u64) -> Result<Duration> {
    let spec: Timespec = uaccess::read(address)?;
    if spec.tv_sec < 0 || !(0..1_000_000_000).contains(&spec.tv_nsec) {
        return Err(Errno::EINVAL);
    }
    Ok(Duration::new(spec.tv_sec as u64, spec.tv_nsec as u32))
}

pub fn clock_gettime(id: i32, buf: u64) -> Result {
    let now = Clock::from_id(id)?.now();
    uaccess::write(buf, &timespec(now))?;
    Ok(0)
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

pub fn nanosleep(request: u64) -> Result {
    let duration = read_duration(request)?;
    sched::sleep_until(time::now() + duration);
    Ok(0)
}

pub fn clock_nanosleep(id: i32, flags: u32, request: u64) -> Result {
    let clock = Clock::from_id(id)?;
    let request = read_duration(request)?;
    let deadline = if flags & TIMER_ABSTIME != 0 {
        let remaining = request.saturating_sub(clock.now());
        time::now() + remaining
    } else {
        time::now() + request
    };
    sched::sleep_until(deadline);
    Ok(0)
}

/// The monotonic instant a relative timeout ends at.
pub(super) fn deadline_after(timeout: Duration) -> Instant {
    time::now() + timeout
}
