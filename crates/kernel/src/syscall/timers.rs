//! `timer_create` and the calls on the timers it makes.

use alloc::sync::Arc;

use abi::{Errno, Itimerspec, Sigevent, Signal};
use cred::Capability;

use super::{
    time::{duration, timespec},
    Result,
};
use crate::{
    process::{
        self,
        cputime::CpuClock,
        current, signal,
        timers::{Clock, Notify, Setting},
    },
    sched::Task,
    uaccess,
};

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const CLOCK_REALTIME_COARSE: i32 = 5;
const CLOCK_MONOTONIC_COARSE: i32 = 6;
const CLOCK_BOOTTIME: i32 = 7;
const CLOCK_REALTIME_ALARM: i32 = 8;
const CLOCK_BOOTTIME_ALARM: i32 = 9;
const CLOCK_TAI: i32 = 11;

const SIGEV_SIGNAL: i32 = 0;
const SIGEV_NONE: i32 = 1;
const SIGEV_THREAD: i32 = 2;
const SIGEV_THREAD_ID: i32 = 4;

const TIMER_ABSTIME: u32 = 1;

/// The clock a timer runs on. The clocks that would wake the machine from a
/// sleep it never takes ask for the right to all the same.
fn clock(id: i32) -> Result<Clock> {
    match id {
        CLOCK_REALTIME => Ok(Clock::Realtime),
        CLOCK_MONOTONIC | CLOCK_BOOTTIME => Ok(Clock::Monotonic),
        CLOCK_TAI => Ok(Clock::Atomic),
        CLOCK_REALTIME_ALARM | CLOCK_BOOTTIME_ALARM => {
            process::require(Capability::WakeAlarm)?;
            Ok(match id {
                CLOCK_REALTIME_ALARM => Clock::Realtime,
                _ => Clock::Monotonic,
            })
        }
        CLOCK_MONOTONIC_RAW | CLOCK_REALTIME_COARSE | CLOCK_MONOTONIC_COARSE => {
            Err(Errno::EOPNOTSUPP)
        }
        id => CpuClock::from_id(id).map(Clock::Cpu),
    }
}

/// What `event` asks for, or `SIGALRM` for a null one.
fn notification(event: u64) -> Result<Notify> {
    let process_signal = |number, kind, value| Notify {
        signal: Some(Signal(number as u32)),
        thread: None,
        value,
        kind,
        number,
    };
    if event == 0 {
        let alarm = Signal::SIGALRM.0 as i32;
        return Ok(process_signal(alarm, "signal", None));
    }
    let event: Sigevent = uaccess::read(event)?;
    let (number, value) = (event.sigev_signo, Some(event.sigev_value));
    if event.sigev_notify == SIGEV_NONE {
        return Ok(Notify {
            signal: None,
            ..process_signal(number, "none", value)
        });
    }
    let thread = match event.sigev_notify {
        SIGEV_SIGNAL | SIGEV_THREAD => None,
        SIGEV_THREAD_ID => Some(event.sigev_notify_thread_id),
        _ => return Err(Errno::EINVAL),
    };
    let thread = match thread {
        None => None,
        Some(tid) => {
            let task = current().process().with_threads(|threads| {
                let named = |task: &&Arc<Task>| task.user().is_some_and(|it| it.tid() == tid);
                threads.iter().find(named).map(Arc::downgrade)
            });
            Some((tid, task.ok_or(Errno::EINVAL)?))
        }
    };
    if !signal::valid(number as u32) {
        return Err(Errno::EINVAL);
    }
    let kind = match event.sigev_notify {
        SIGEV_THREAD => "thread",
        _ => "signal",
    };
    Ok(Notify {
        thread,
        ..process_signal(number, kind, value)
    })
}

pub fn timer_create(id: i32, event: u64, created: u64) -> Result {
    let clock = clock(id)?;
    let notify = notification(event)?;
    let current = current();
    let timer = current.process().create_timer(clock, id, notify)?;
    if let Err(err) = uaccess::write(created, &timer) {
        current.process().delete_timer(timer)?;
        return Err(err);
    }
    Ok(0)
}

fn write_setting(address: u64, setting: Setting) -> Result<()> {
    let spec = Itimerspec {
        it_interval: timespec(setting.interval),
        it_value: timespec(setting.value),
    };
    uaccess::write(address, &spec)
}

pub fn timer_settime(id: i32, flags: u32, new: u64, old: u64) -> Result {
    if new == 0 {
        return Err(Errno::EINVAL);
    }
    let spec: Itimerspec = uaccess::read(new)?;
    let setting = Setting {
        interval: duration(spec.it_interval)?,
        value: duration(spec.it_value)?,
    };
    let absolute = flags & TIMER_ABSTIME != 0;
    let previous = current().process().set_timer(id, setting, absolute)?;
    if old != 0 {
        write_setting(old, previous)?;
    }
    Ok(0)
}

pub fn timer_gettime(id: i32, setting: u64) -> Result {
    write_setting(setting, current().process().timer_setting(id)?)?;
    Ok(0)
}

pub fn timer_getoverrun(id: i32) -> Result {
    Ok(current().process().timer_overrun(id)? as u64)
}

pub fn timer_delete(id: i32) -> Result {
    current().process().delete_timer(id)?;
    Ok(0)
}
