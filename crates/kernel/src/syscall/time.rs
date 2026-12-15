//! Clocks and sleeping.

use alloc::sync::Arc;
use core::time::Duration;

use abi::{Errno, Timespec, Timeval};

use super::Result;
use crate::{
    process::{
        self, current,
        signal::{self, Restart},
        Pid, Process,
    },
    sched::{Sample, Split, Task, TICK},
    time::{self, Instant},
    uaccess,
};

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const CLOCK_REALTIME_COARSE: i32 = 5;
const CLOCK_MONOTONIC_COARSE: i32 = 6;
const CLOCK_BOOTTIME: i32 = 7;
const TIMER_ABSTIME: u32 = 1;
/// The bit of a negative clock id that says a thread's.
const CPUCLOCK_PERTHREAD: i32 = 4;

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
    let spec: Timespec = uaccess::read(address)?;
    if spec.tv_sec < 0 || !(0..1_000_000_000).contains(&spec.tv_nsec) {
        return Err(Errno::EINVAL);
    }
    Ok(Duration::new(spec.tv_sec as u64, spec.tv_nsec as u32))
}

/// A clock of the CPU time of a process or a thread.
#[derive(Clone)]
enum CpuClock {
    Process(Arc<Process>),
    Thread(Arc<Task>),
}

/// What of the CPU time a clock shows: both kinds of time or user time, as
/// ticks count them, or all of it to the nanosecond.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Prof,
    Virtual,
    Sched,
}

/// The CPU clock `id` names. The negative ones hold a pid, or a tid when
/// they are of a thread, which must be one of the caller's process.
fn cpu_clock(id: i32) -> Result<(CpuClock, Kind)> {
    let current = current();
    match id {
        CLOCK_PROCESS_CPUTIME_ID => {
            return Ok((CpuClock::Process(current.process().clone()), Kind::Sched))
        }
        CLOCK_THREAD_CPUTIME_ID => {
            return Ok((CpuClock::Thread(current.task().clone()), Kind::Sched))
        }
        id if id >= 0 => return Err(Errno::EINVAL),
        _ => {}
    }
    let kind = match id & 3 {
        0 => Kind::Prof,
        1 => Kind::Virtual,
        2 => Kind::Sched,
        _ => return Err(Errno::EINVAL),
    };
    let pid: Pid = !(id >> 3);
    let own = pid == 0 || pid == current.thread().tid();
    let clock = if id & CPUCLOCK_PERTHREAD != 0 {
        let of_process = |tid: Pid| {
            current.process().with_threads(|threads| {
                let named = |task: &&Arc<Task>| task.user().is_some_and(|it| it.tid() == tid);
                threads.iter().find(named).cloned()
            })
        };
        match own {
            true => Some(CpuClock::Thread(current.task().clone())),
            false => of_process(pid).map(CpuClock::Thread),
        }
    } else {
        match own {
            true => Some(CpuClock::Process(current.process().clone())),
            false => process::find(pid).map(CpuClock::Process),
        }
    };
    Ok((clock.ok_or(Errno::EINVAL)?, kind))
}

impl CpuClock {
    fn now(&self, kind: Kind) -> Duration {
        let ticked = |sample: Sample| Split {
            user: sample.user_ticks * TICK.as_nanos() as u64,
            system: sample.system_ticks * TICK.as_nanos() as u64,
        };
        let (ran, ticked) = match self {
            CpuClock::Process(process) if kind == Kind::Sched => {
                (process.cpu_clock(), Split::default())
            }
            CpuClock::Process(process) => (0, process.ticked()),
            CpuClock::Thread(task) => (task.time().ran, ticked(task.time())),
        };
        Duration::from_nanos(match kind {
            Kind::Prof => ticked.total(),
            Kind::Virtual => ticked.user,
            Kind::Sched => ran,
        })
    }
}

pub fn clock_gettime(id: i32, buf: u64) -> Result {
    let now = match Clock::from_id(id) {
        Ok(clock) => clock.now(),
        Err(_) => {
            let (clock, kind) = cpu_clock(id)?;
            clock.now(kind)
        }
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
        Err(_) => match cpu_clock(id)? {
            (_, Kind::Sched) => Duration::from_nanos(1),
            _ => TICK,
        },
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
