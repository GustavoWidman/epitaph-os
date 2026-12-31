//! The file of an event.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use vfs::{FileOps, OpenFile, PollEvents};

use super::Event;
use crate::uaccess;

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
            // There are no samples to write, filter or count, no program to run
            // with them and no breakpoint to move.
            (
                REFRESH | PERIOD | SET_OUTPUT | SET_FILTER | SET_BPF | PAUSE_OUTPUT | QUERY_BPF,
                _,
            ) => return Err(Errno::EINVAL),
            (MODIFY_ATTRIBUTES, _) => return Err(Errno::EOPNOTSUPP),
            _ => return Err(Errno::ENOTTY),
        }
        Ok(0)
    }

    /// Without a ring for samples nothing is ever ready.
    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents::HUP
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[perf_event]".to_vec()
    }
}
