//! What the system is and has.

use alloc::{format, string::String};

use abi::{Errno, Personality, Pod, Sysinfo, Utsname};

use ::cred::Capability;

use super::{
    rw::{to_user, MAX_COUNT},
    Result,
};
use crate::{
    mm,
    namespace::{Clock, Name, UtsNs, NAME_MAX},
    process::{self, persona},
    procfs, random, sched, uaccess,
};

const GRND_NONBLOCK: u32 = 1;
const GRND_RANDOM: u32 = 2;
const GRND_INSECURE: u32 = 4;

fn field(text: &[u8]) -> [u8; 65] {
    let mut field = [0u8; 65];
    field[..text.len()].copy_from_slice(text);
    field
}

/// The release for a program that only knows versions that start with 2:
/// 7.1 is 2.6.61.
fn release_26() -> String {
    let release = crate::release();
    let minor = release.split('.').nth(1).and_then(|it| it.parse().ok());
    let suffix = release.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    format!("2.6.{}{suffix}", 60 + minor.unwrap_or(0u32))
}

pub fn uname(personality: Personality, buf: u64) -> Result {
    let current = process::current();
    let thread = current.thread();
    let machine: &[u8] = match personality {
        Personality::LinuxX86_64 if thread.is_linux32() => b"i686",
        Personality::LinuxX86_64 => b"x86_64",
        Personality::LinuxAarch64 => b"aarch64",
    };
    let uts = UtsNs::current();
    let release = match thread.has_persona(persona::UNAME26) {
        true => field(release_26().as_bytes()),
        false => field(crate::release().as_bytes()),
    };
    let name = Utsname {
        sysname: field(b"Linux"),
        nodename: field(&uts.host.get()),
        release,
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

/// The security modules that enforce policy here, by Linux's numbers.
pub fn lsm_list_modules(ids: u64, size: u64, flags: u32) -> Result {
    const CAPABILITY: u64 = 100;
    const YAMA: u64 = 105;
    const LANDLOCK: u64 = 110;
    let modules = [CAPABILITY, LANDLOCK, YAMA];
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    let room: u32 = uaccess::read(size)?;
    let bytes = size_of_val(&modules) as u32;
    uaccess::write(size, &bytes)?;
    if room < bytes {
        return Err(Errno::E2BIG);
    }
    uaccess::write(ids, &modules)?;
    Ok(modules.len() as u64)
}

pub fn sysinfo(buf: u64) -> Result {
    let stats = mm::stats();
    let mut info = Sysinfo::zeroed();
    info.uptime = Clock::Boottime.now().as_nanos().div_ceil(1_000_000_000) as i64;
    info.totalram = stats.total_bytes;
    info.freeram = stats.free_bytes;
    info.loads = sched::load::averages().sysinfo();
    info.procs = sched::load::threads() as u16;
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
