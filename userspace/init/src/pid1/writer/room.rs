//! Programs wait for a writer that is behind: nothing is read from what they
//! log to until there is room for it. The manager goes on meanwhile.
use std::os::fd::AsRawFd;

use super::{Init, Source, Supervisor};
use crate::sys;

impl Supervisor {
    pub fn is_full(&mut self) -> bool {
        self.enabled && self.gate.full(&self.queue)
    }
}

impl Source {
    /// The descriptor, if programs log to it.
    fn logged_to(&self) -> Option<&dyn AsRawFd> {
        match self {
            Source::Syslog(fd) | Source::Native(fd) => Some(fd),
            Source::Kernel(file) => Some(file),
            Source::Stream(stream) => Some(&stream.socket),
            _ => None,
        }
    }
}

impl Init {
    /// Leaves a source alone while the writer is behind. Returns whether it
    /// does.
    pub(in crate::pid1) fn hold(&mut self, token: u64, source: &Source) -> bool {
        let Some(fd) = source.logged_to().filter(|_| self.log.is_full()) else {
            return false;
        };
        // One that is only left out of what to wait for can still hang up,
        // and would then be ready all the time.
        if self.held.insert(token) {
            self.epoll.remove(&fd.as_raw_fd());
        }
        true
    }

    /// Reads what was held once there is room. The one that filled the queue
    /// comes last, so that each gets its turn.
    pub(in crate::pid1) fn read_held(&mut self) {
        let Some(writer) = self.log.writer.as_mut() else {
            return;
        };
        writer.gate.look(&writer.queue, sys::clock().monotonic);
        if self.held.is_empty() || self.log.is_full() {
            return;
        }
        let mut before = std::mem::take(&mut self.held);
        let after = before.split_off(&(self.last_heard + 1));
        for token in after.into_iter().chain(before) {
            // It may have been closed since.
            let Some(source) = self.sources.get(&token) else {
                continue;
            };
            let fd = source.logged_to().map(|fd| fd.as_raw_fd());
            let watched = || self.epoll.add(&fd?, libc::EPOLLIN, token).ok();
            if self.log.is_full() || watched().is_none() {
                self.held.insert(token);
                continue;
            }
            self.ready(token, libc::EPOLLIN as u32);
        }
    }
}
