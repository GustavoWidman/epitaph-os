//! What the system is and has.

use alloc::vec;
use core::{
    sync::atomic::{AtomicU64, AtomicU8, Ordering},
    time::Duration,
};

use abi::{Errno, Personality, Pod, Sysinfo, Utsname};

use ::cred::Capability;

use super::{
    fs::{to_user, MAX_COUNT},
    Result,
};
use crate::{
    console::{CONSOLE_LEVEL, LOG, LOG_SIZE},
    mm,
    namespace::{Clock, Name, UtsNs, NAME_MAX},
    process::{
        self,
        signal::{self, Restart},
    },
    procfs, random,
    time::{self, wall::Deadline},
    uaccess,
};

const GRND_NONBLOCK: u32 = 1;
const GRND_RANDOM: u32 = 2;
const GRND_INSECURE: u32 = 4;

fn field(text: &[u8]) -> [u8; 65] {
    let mut field = [0u8; 65];
    field[..text.len()].copy_from_slice(text);
    field
}

pub fn uname(personality: Personality, buf: u64) -> Result {
    let machine: &[u8] = match personality {
        Personality::LinuxX86_64 => b"x86_64",
        Personality::LinuxAarch64 => b"aarch64",
    };
    let uts = UtsNs::current();
    let name = Utsname {
        sysname: field(b"Linux"),
        nodename: field(&uts.host.get()),
        release: field(procfs::RELEASE.as_bytes()),
        version: field(procfs::VERSION.as_bytes()),
        machine: field(machine),
        domainname: field(&uts.domain.get()),
    };
    uaccess::write(buf, &name)?;
    Ok(0)
}

/// `sethostname` and `setdomainname`, with `CAP_SYS_ADMIN` over the
/// namespace that has the name.
pub fn set_name(which: fn(&UtsNs) -> &Name, text: u64, len: i32) -> Result {
    let uts = UtsNs::current();
    process::cred().require_in(&uts.origin.owner, Capability::SysAdmin)?;
    let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
    if len > NAME_MAX {
        return Err(Errno::EINVAL);
    }
    which(&uts).set(&uaccess::read_vec(text, len)?)?;
    Ok(0)
}

pub fn sysinfo(buf: u64) -> Result {
    let stats = mm::stats();
    let mut info = Sysinfo::zeroed();
    info.uptime = Clock::Boottime.now().as_nanos().div_ceil(1_000_000_000) as i64;
    info.totalram = stats.total_bytes;
    info.freeram = stats.free_bytes;
    info.procs = process::count() as u16;
    info.mem_unit = 1;
    uaccess::write(buf, &info)?;
    Ok(0)
}

pub fn getrandom(buf: u64, len: u64, flags: u32) -> Result {
    if flags & !(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE) != 0
        || flags & (GRND_RANDOM | GRND_INSECURE) == GRND_RANDOM | GRND_INSECURE
    {
        return Err(Errno::EINVAL);
    }
    if flags & GRND_INSECURE == 0 && !random::seeded() {
        if flags & GRND_NONBLOCK != 0 {
            return Err(Errno::EAGAIN);
        }
        random::wait_until_seeded()?;
    }
    let len = (len as usize).min(MAX_COUNT);
    Ok(random::give(len, &mut to_user(buf))? as u64)
}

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

/// How often `SYSLOG_ACTION_READ` looks for a message. One may come from
/// where the kernel can wake nobody.
const LOG_POLL: Duration = Duration::from_millis(100);

/// Where `SYSLOG_ACTION_READ` goes on, and what `SYSLOG_ACTION_CLEAR` hides.
static READ: AtomicU64 = AtomicU64::new(0);
static CLEARED: AtomicU64 = AtomicU64::new(0);
/// The level of the console while `SYSLOG_ACTION_CONSOLE_OFF` has it at the
/// lowest, else 0.
static LEVEL_BEFORE: AtomicU8 = AtomicU8::new(0);

/// Reads the kernel's log, which takes `CAP_SYSLOG`, as on a Linux with
/// `dmesg_restrict`.
pub fn syslog(action: i32, buf: u64, len: i32) -> Result {
    process::require(Capability::Syslog)?;
    let reads = [
        SYSLOG_ACTION_READ,
        SYSLOG_ACTION_READ_ALL,
        SYSLOG_ACTION_READ_CLEAR,
    ];
    let len = match usize::try_from(len) {
        Ok(_) if reads.contains(&action) && buf == 0 => return Err(Errno::EINVAL),
        Ok(0) if reads.contains(&action) => return Ok(0),
        Ok(len) => len,
        Err(_) if reads.contains(&action) => return Err(Errno::EINVAL),
        Err(_) => 0,
    };
    let relaxed = Ordering::Relaxed;
    match action {
        SYSLOG_ACTION_CLOSE | SYSLOG_ACTION_OPEN => {}
        SYSLOG_ACTION_READ => return read_log(buf, len),
        SYSLOG_ACTION_READ_ALL | SYSLOG_ACTION_READ_CLEAR => {
            let mut text = vec![0; len.min(LOG_SIZE)];
            let (read, end) = {
                let log = LOG.lock();
                let from = log.last(CLEARED.load(relaxed), text.len());
                (log.read(from, &mut text), log.end())
            };
            uaccess::copy_to_user(buf, &text[..read])?;
            if action == SYSLOG_ACTION_READ_CLEAR {
                CLEARED.store(end, relaxed);
            }
            return Ok(read as u64);
        }
        SYSLOG_ACTION_CLEAR => CLEARED.store(LOG.lock().end(), relaxed),
        SYSLOG_ACTION_CONSOLE_OFF => {
            let before = CONSOLE_LEVEL.swap(1, relaxed);
            let _ = LEVEL_BEFORE.compare_exchange(0, before, relaxed, relaxed);
        }
        SYSLOG_ACTION_CONSOLE_ON => match LEVEL_BEFORE.swap(0, relaxed) {
            0 => {}
            before => CONSOLE_LEVEL.store(before, relaxed),
        },
        SYSLOG_ACTION_CONSOLE_LEVEL => {
            if !(1..=8).contains(&len) {
                return Err(Errno::EINVAL);
            }
            LEVEL_BEFORE.store(0, relaxed);
            CONSOLE_LEVEL.store(len as u8, relaxed);
        }
        SYSLOG_ACTION_SIZE_UNREAD => {
            let log = LOG.lock();
            return Ok(log.end() - log.valid(READ.load(relaxed)));
        }
        SYSLOG_ACTION_SIZE_BUFFER => return Ok(LOG_SIZE as u64),
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}

/// Waits for messages that nobody has read and takes as many of them as fit
/// `len` bytes at `buf`.
fn read_log(buf: u64, len: usize) -> Result {
    let mut text = vec![0; len.min(LOG_SIZE)];
    let read = loop {
        let read = {
            let log = LOG.lock();
            let from = log.valid(READ.load(Ordering::Relaxed));
            let read = log.read(from, &mut text);
            READ.store(from + read as u64, Ordering::Relaxed);
            read
        };
        if read > 0 {
            break read;
        }
        signal::sleep(Deadline::At(time::now() + LOG_POLL), Restart::Sys)?;
    };
    uaccess::copy_to_user(buf, &text[..read])?;
    Ok(read as u64)
}
