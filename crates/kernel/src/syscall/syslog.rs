//! `syslog`: the kernel's log, and how much of it the console shows.

use core::sync::atomic::{AtomicU32, Ordering};

use abi::Errno;
use cred::Capability;

use super::Result;
use crate::{
    log::{self, syslog, LEVELS},
    process,
    procfs::settings,
    uaccess,
};

const SYSLOG_ACTION_CLOSE: i32 = 0;
const SYSLOG_ACTION_OPEN: i32 = 1;
const SYSLOG_ACTION_READ: i32 = 2;
const SYSLOG_ACTION_READ_ALL: i32 = 3;
const SYSLOG_ACTION_READ_CLEAR: i32 = 4;
const SYSLOG_ACTION_CLEAR: i32 = 5;
const SYSLOG_ACTION_CONSOLE_OFF: i32 = 6;
const SYSLOG_ACTION_CONSOLE_ON: i32 = 7;
const SYSLOG_ACTION_CONSOLE_LEVEL: i32 = 8;
const SYSLOG_ACTION_SIZE_UNREAD: i32 = 9;
const SYSLOG_ACTION_SIZE_BUFFER: i32 = 10;

/// No level.
const NONE: u32 = u32::MAX;
/// The level of the console from before `SYSLOG_ACTION_CONSOLE_OFF`, while
/// that holds.
static LEVEL_BEFORE: AtomicU32 = AtomicU32::new(NONE);

pub fn syslog(action: i32, buf: u64, len: i32) -> Result {
    match action {
        SYSLOG_ACTION_READ_ALL | SYSLOG_ACTION_SIZE_BUFFER => syslog::check_reader()?,
        _ => process::require(Capability::Syslog)?,
    }
    let relaxed = Ordering::Relaxed;
    if let SYSLOG_ACTION_CONSOLE_OFF | SYSLOG_ACTION_CONSOLE_ON | SYSLOG_ACTION_CONSOLE_LEVEL =
        action
    {
        settings::keep("kernel/printk");
    }
    match action {
        SYSLOG_ACTION_CLOSE | SYSLOG_ACTION_OPEN => {}
        SYSLOG_ACTION_READ | SYSLOG_ACTION_READ_ALL | SYSLOG_ACTION_READ_CLEAR => {
            let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
            if buf == 0 {
                return Err(Errno::EINVAL);
            }
            if len == 0 {
                return Ok(0);
            }
            if action == SYSLOG_ACTION_READ {
                let text = syslog::read(len)?;
                uaccess::copy_to_user(buf, &text)?;
                return Ok(text.len() as u64);
            }
            let (text, end) = syslog::last(len)?;
            uaccess::copy_to_user(buf, &text)?;
            if action == SYSLOG_ACTION_READ_CLEAR {
                syslog::clear(end);
            }
            return Ok(text.len() as u64);
        }
        SYSLOG_ACTION_CLEAR => syslog::clear_all(),
        SYSLOG_ACTION_CONSOLE_OFF => {
            let before = LEVELS.console.load(relaxed);
            let _ = LEVEL_BEFORE.compare_exchange(NONE, before, relaxed, relaxed);
            LEVELS.console.store(LEVELS.least.load(relaxed), relaxed);
        }
        SYSLOG_ACTION_CONSOLE_ON => match LEVEL_BEFORE.swap(NONE, relaxed) {
            NONE => {}
            before => LEVELS.console.store(before, relaxed),
        },
        SYSLOG_ACTION_CONSOLE_LEVEL => {
            let level = u32::try_from(len).map_err(|_| Errno::EINVAL)?;
            if !(1..=8).contains(&level) {
                return Err(Errno::EINVAL);
            }
            LEVEL_BEFORE.store(NONE, relaxed);
            let least = LEVELS.least.load(relaxed);
            LEVELS.console.store(level.max(least), relaxed);
        }
        SYSLOG_ACTION_SIZE_UNREAD => return Ok(syslog::unread() as u64),
        SYSLOG_ACTION_SIZE_BUFFER => return Ok(log::SIZE as u64),
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}
