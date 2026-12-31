//! The file of an event.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use abi::Errno;
use vfs::{FileOps, OpenFile, PollEvents, PollHead};

use super::Event;
use crate::{
    mm::{user::KernelPages, PAGE_SIZE},
    poll::Head,
    process, uaccess,
};

const ENABLE: u32 = 0x2400;
const DISABLE: u32 = 0x2401;
const REFRESH: u32 = 0x2402;
const RESET: u32 = 0x2403;
const PERIOD: u32 = 0x4008_2404;
const SET_OUTPUT: u32 = 0x2405;
const SET_FILTER: u32 = 0x4008_2406;
const ID: u32 = 0x8008_2407;
const SET_BPF: u32 = 0x4004_2408;
const PAUSE_OUTPUT: u32 = 0x4004_2409;
const QUERY_BPF: u32 = 0xc008_240a;
const MODIFY_ATTRIBUTES: u32 = 0x4008_240b;

/// What the argument of the first ones says: the whole group.
const GROUP: u64 = 1;

/// An open event. Its last descriptor closes the event.
pub struct EventFile(pub Arc<Event>);

impl Drop for EventFile {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl EventFile {
    /// The descriptor of an event leads here.
    pub fn event(file: &OpenFile) -> Option<Arc<Event>> {
        Some(file.ops_as::<EventFile>()?.0.clone())
    }

    /// Hears of every sample, rather than of so many that a program is to read
    /// them.
    pub fn signals(file: &OpenFile) -> Option<Arc<Head>> {
        Some(file.ops_as::<EventFile>()?.0.signals.clone())
    }
}

/// The ring of the event that `file` is, for a mapping of `len` bytes at
/// `offset` that the program may write to if `is_written`; `None` if it is no
/// event.
pub fn map(
    file: &OpenFile,
    offset: u64,
    len: usize,
    is_written: bool,
) -> Result<Option<Arc<KernelPages>>, Errno> {
    let Some(file) = file.ops_as::<EventFile>() else {
        return Ok(None);
    };
    // The first page, and those for records.
    let pages = len.div_ceil(PAGE_SIZE) - 1;
    if offset != 0 || pages != 0 && !pages.is_power_of_two() {
        return Err(Errno::EINVAL);
    }
    // Nothing takes the pages away while they are mapped. Each ring may have so
    // many, and more only from who may lock memory. The group pays for all.
    let is_small = len <= super::RING_KIB.load(Ordering::Relaxed) as usize * 1024;
    let may_have = || {
        let locked = process::with_mm(|mm| mm.with(|space| space.locked()));
        super::is_privileged() || process::may_lock_more(locked, len as u64)
    };
    if !is_small && !may_have() {
        return Err(Errno::EPERM);
    }
    let output = file.0.ring(pages, is_written)?;
    Ok(Some(output.pages().clone()))
}

impl FileOps for EventFile {
    fn copies(&self) -> bool {
        true
    }

    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let read = self.0.read(buf.len())?;
        buf[..read.len()].copy_from_slice(&read);
        Ok(read.len())
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        let event = &self.0;
        let is_for_group = arg & GROUP != 0;
        match (cmd, is_for_group) {
            (ENABLE | DISABLE, true) => event.set_group_on(cmd == ENABLE),
            (ENABLE | DISABLE, false) => event.set_on(cmd == ENABLE),
            (RESET, true) => event.reset_group(),
            (RESET, false) => event.reset(),
            (ID, _) => uaccess::write(arg, &event.id())?,
            (REFRESH, _) => event.refresh(arg as u32)?,
            (PERIOD, _) => event.set_period(uaccess::read(arg)?)?,
            (SET_OUTPUT, _) => {
                let other = match arg {
                    u64::MAX => None,
                    fd => {
                        let file = process::file(fd as i32)?;
                        Some(EventFile::event(&file).ok_or(Errno::EINVAL)?)
                    }
                };
                event.follow_output(other.as_deref())?;
            }
            (PAUSE_OUTPUT, _) => event.output().ok_or(Errno::EINVAL)?.pause(arg as u32 != 0),
            // There is no tracepoint to filter, no program to run with a sample
            // and no breakpoint to move.
            (SET_FILTER | SET_BPF | QUERY_BPF, _) => return Err(Errno::EINVAL),
            (MODIFY_ATTRIBUTES, _) => return Err(Errno::EOPNOTSUPP),
            _ => return Err(Errno::ENOTTY),
        }
        Ok(0)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        self.0.ready()
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.0.readers.clone())
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[perf_event]".to_vec()
    }
}
