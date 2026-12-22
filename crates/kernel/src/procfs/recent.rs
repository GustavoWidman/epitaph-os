//! `/proc/net/xt_recent`: the lists of the match `recent`, whose files are
//! read a piece at a time and take addresses to add or remove.

use alloc::{
    string::String,
    sync::{Arc, Weak},
};

use abi::Errno;
use filter::recent::{List, Reader};
use vfs::{FileOps, OpenFile, PollEvents, Result};

use super::pid;
use crate::{inet::now, process::Pid, sync::Mutex};

/// A file that somebody opened. The list goes with its rules all the same.
struct Opened {
    list: Weak<List>,
    reading: Mutex<Reading>,
}

/// The last piece that was read of it, and where that starts.
#[derive(Default)]
struct Reading {
    reader: Reader,
    text: String,
    start: u64,
}

pub fn open(pid: Pid, number: u64) -> Result<Arc<dyn FileOps>> {
    let list = pid::net(pid)?.netfilter.recent.numbered(number);
    Ok(Arc::new(Opened {
        list: Arc::downgrade(&list.ok_or(Errno::ENOENT)?),
        reading: Mutex::default(),
    }))
}

impl Opened {
    fn list(&self) -> Result<Arc<List>> {
        self.list.upgrade().ok_or(Errno::EIO)
    }
}

impl FileOps for Opened {
    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.read_at(0, buf)
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> Result<usize> {
        self.write_at(0, buf)
    }

    fn size(&self) -> Option<u64> {
        Some(0)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let list = self.list()?;
        let mut reading = self.reading.lock();
        if offset < reading.start || offset == 0 {
            *reading = Reading::default();
        }
        let Reading {
            reader,
            text,
            start,
        } = &mut *reading;
        let mut read = 0;
        while read < buf.len() {
            let within = (offset + read as u64 - *start) as usize;
            let Some(rest) = text
                .as_bytes()
                .get(within..)
                .filter(|rest| !rest.is_empty())
            else {
                *start += text.len() as u64;
                text.clear();
                if !reader.read(&list, text) {
                    break;
                }
                continue;
            };
            let len = rest.len().min(buf.len() - read);
            buf[read..][..len].copy_from_slice(&rest[..len]);
            read += len;
        }
        Ok(read)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        match offset {
            _ if buf.is_empty() => Ok(0),
            0 => self.list()?.command(buf, now()),
            _ => Err(Errno::ESPIPE),
        }
    }

    fn poll(&self, _: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM
    }
}
