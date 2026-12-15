//! What the system is and has.

use abi::{Errno, Personality, Pod, Sysinfo, Utsname};

use ::cred::Capability;

use super::Result;
use crate::{
    mm, process, procfs, random, time, uaccess,
    uts::{self, Name},
};

const GRND_NONBLOCK: u32 = 1;
const GRND_RANDOM: u32 = 2;
const GRND_INSECURE: u32 = 4;
/// The most one `getrandom` returns, as on Linux.
const GETRANDOM_MAX: u64 = 32 << 20;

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
    let name = Utsname {
        sysname: field(b"Linux"),
        nodename: field(&uts::HOST.get()),
        release: field(procfs::RELEASE.as_bytes()),
        version: field(procfs::VERSION.as_bytes()),
        machine: field(machine),
        domainname: field(&uts::DOMAIN.get()),
    };
    uaccess::write(buf, &name)?;
    Ok(0)
}

/// `sethostname` and `setdomainname`, with `CAP_SYS_ADMIN`.
pub fn set_name(name: &Name, text: u64, len: i32) -> Result {
    process::require(Capability::SysAdmin)?;
    let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
    if len > uts::NAME_MAX {
        return Err(Errno::EINVAL);
    }
    name.set(&uaccess::read_vec(text, len)?)?;
    Ok(0)
}

pub fn sysinfo(buf: u64) -> Result {
    let stats = mm::stats();
    let mut info = Sysinfo::zeroed();
    info.uptime = time::now().as_nanos().div_ceil(1_000_000_000) as i64;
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
    let len = len.min(GETRANDOM_MAX);
    let mut chunk = [0u8; 256];
    let mut done = 0;
    while done < len {
        let take = (len - done).min(chunk.len() as u64) as usize;
        random::fill(&mut chunk[..take]);
        uaccess::copy_to_user(buf + done, &chunk[..take])?;
        done += take as u64;
    }
    Ok(len)
}
