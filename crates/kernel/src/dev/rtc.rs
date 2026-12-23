//! `/dev/rtc0`: the firmware's clock, on a machine without one that the
//! kernel reads itself.

use core::sync::atomic::{AtomicBool, Ordering};

use abi::rtc::{
    RtcTime, AIE_OFF, AIE_ON, ALM_READ, ALM_SET, RD_TIME, SET_TIME, UIE_OFF, UIE_ON, WKALM_RD,
    WKALM_SET,
};
use alloc::{format, string::String, sync::Arc};
use cred::Capability;
use efi::Time;
use vfs::{Dev, Errno, FileOps, OpenFile, PollEvents, Result};

use crate::{
    device::{self, What},
    firmware, log,
    poll::Head,
    process::{capable, Restart},
    time::{self, wall},
    uaccess,
};

pub const DEV: Dev = Dev::new(253, 0);
/// The device that the clock is a part of, and its driver.
pub const PLATFORM: &str = "rtc-efi.0";
pub const DRIVER: &str = "rtc-efi";

/// Whether the firmware set the wall clock, under this kernel or the first.
static IS_USED: AtomicBool = AtomicBool::new(false);
/// One program at a time has the clock.
static IS_OPEN: AtomicBool = AtomicBool::new(false);

/// Sets the wall clock by the firmware's, if nothing else has.
pub fn set_wall_clock() {
    if time::has_clock() {
        return;
    }
    let start = time::now();
    let Ok(now) = read() else {
        log!(
            Warning,
            "rtc-efi: can't read time{}",
            if time::goes_on() {
                ""
            } else {
                ", so the clock starts in 1970"
            }
        );
        return;
    };
    if time::goes_on() {
        // The last kernel's clock knows it better.
        IS_USED.store(true, Ordering::Relaxed);
        return;
    }
    let seconds = now.unix_seconds().unwrap_or(0);
    if wall::set(core::time::Duration::from_secs(seconds)).is_ok() {
        let took = time::now().saturating_duration_since(start);
        log!(
            Info,
            "Epitaph rtc-efi realtime_s={seconds} read_us={}",
            took.as_micros()
        );
        IS_USED.store(true, Ordering::Relaxed);
    }
}

/// Adds the clock, if the firmware's is the one in use.
pub fn add() {
    if !IS_USED.load(Ordering::Relaxed) {
        return;
    }
    let modalias = "platform:rtc-efi";
    let on = device::add(None, PLATFORM, What::Platform { modalias });
    on.bind(DRIVER);
    device::add(Some(&on), "rtc0", What::Clock);
}

fn read() -> Result<Time> {
    let time = firmware::time().map_err(|_| Errno::EINVAL)?;
    time.unix_seconds().map(|_| time).ok_or(Errno::EIO)
}

/// The date, the time of day and the seconds since 1970, as sysfs tells them.
pub fn date() -> Result<String> {
    let time = read()?;
    Ok(format!(
        "{:04}-{:02}-{:02}\n",
        time.year, time.month, time.day
    ))
}

pub fn time_of_day() -> Result<String> {
    let time = read()?;
    Ok(format!(
        "{:02}:{:02}:{:02}\n",
        time.hour, time.minute, time.second
    ))
}

pub fn since_epoch() -> Result<String> {
    Ok(format!("{}\n", read()?.unix_seconds().unwrap_or(0)))
}

pub struct Rtc {
    /// Nothing is ever announced here, as the firmware's clock has no
    /// interrupt.
    head: Arc<Head>,
}

pub fn open() -> Result<Rtc> {
    if device::character(DEV).is_none() {
        return Err(Errno::ENXIO);
    }
    if IS_OPEN.swap(true, Ordering::Acquire) {
        return Err(Errno::EBUSY);
    }
    Ok(Rtc {
        head: Arc::new(Head::new()),
    })
}

impl Drop for Rtc {
    fn drop(&mut self) {
        IS_OPEN.store(false, Ordering::Release);
    }
}

impl FileOps for Rtc {
    /// Waits for an interrupt that never comes.
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        if buf.len() != 4 && buf.len() < 8 {
            return Err(Errno::EINVAL);
        }
        if file.nonblocking() {
            return Err(Errno::EAGAIN);
        }
        self.head
            .wait(PollEvents::IN, None, Restart::Sys, || None::<usize>)
            .map(Option::unwrap_or_default)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> Result<u64> {
        match cmd {
            RD_TIME => uaccess::write(arg, &shown(&read()?))?,
            SET_TIME => {
                if !capable(Capability::SysTime) {
                    return Err(Errno::EACCES);
                }
                let time = taken(&uaccess::read(arg)?).ok_or(Errno::EINVAL)?;
                firmware::set_time(&time).map_err(|_| Errno::EINVAL)?;
            }
            UIE_OFF => {}
            AIE_ON | AIE_OFF | UIE_ON | ALM_SET | ALM_READ | WKALM_SET | WKALM_RD => {
                return Err(Errno::EINVAL)
            }
            _ => return Err(Errno::ENOTTY),
        }
        Ok(0)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents(0)
    }

    fn poll_head(&self) -> Option<Arc<dyn vfs::PollHead>> {
        Some(self.head.clone())
    }
}

fn shown(time: &Time) -> RtcTime {
    RtcTime {
        sec: time.second.into(),
        min: time.minute.into(),
        hour: time.hour.into(),
        mday: time.day.into(),
        mon: i32::from(time.month) - 1,
        year: i32::from(time.year) - 1900,
        wday: time.weekday().into(),
        yday: time.day_of_year().into(),
        isdst: time.is_summer().map_or(-1, i32::from),
    }
}

/// `None` for what is no time.
fn taken(time: &RtcTime) -> Option<Time> {
    let day = [time.mday, time.mon.checked_add(1)?].map(|part| u8::try_from(part).ok());
    let clock = [time.hour, time.min, time.sec].map(|part| u8::try_from(part).ok());
    let [Some(day), Some(month)] = day else {
        return None;
    };
    let [Some(hour), Some(minute), Some(second)] = clock else {
        return None;
    };
    let year = u16::try_from(time.year.checked_add(1900)?).ok()?;
    Time::new(year, [month, day], [hour, minute, second])
}
