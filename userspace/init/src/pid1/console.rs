//! The manager's messages on the console. A serial port sends a few KiB a
//! second and its terminal holds no more than that, so what does not fit waits
//! here while the manager goes on.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

use unit::journal::Backlog;

use super::Init;
use crate::sys::Epoll;

pub struct Console {
    file: File,
    backlog: Backlog,
    /// Its place in the event loop, which has it while messages wait.
    pub token: u64,
    watched: bool,
}

impl Console {
    pub fn open() -> Option<Console> {
        let file = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open("/dev/console");
        Some(Console {
            file: file.ok()?,
            backlog: Backlog::default(),
            token: 0,
            watched: false,
        })
    }

    /// Shows a message after those that already wait.
    pub fn show(&mut self, message: &str) {
        let first = self.backlog.is_empty();
        self.backlog.push(message);
        if first {
            self.write();
        }
    }

    /// Writes what the console takes now.
    pub fn write(&mut self) {
        while !self.backlog.is_empty()
            && self.has_room(Duration::ZERO)
            && self.backlog.write_to(&mut self.file)
        {}
    }

    /// Whether the console takes several messages at once, now or within
    /// `patience`. To write no more than that keeps what others write from
    /// ending up within a message.
    fn has_room(&self, patience: Duration) -> bool {
        let mut poll = libc::pollfd {
            fd: self.file.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `poll` is one entry and outlives the call.
        unsafe { libc::poll(&mut poll, 1, patience.as_millis() as i32) > 0 }
    }

    /// Has the event loop tell when the console takes more, if messages
    /// wait for that.
    fn watch(&mut self, epoll: &Epoll) {
        let waits = !self.backlog.is_empty();
        if waits && !self.watched {
            // A file that cannot be watched takes everything at once.
            self.watched = epoll.add(&self.file, libc::EPOLLOUT, self.token).is_ok();
        } else if !waits && self.watched {
            epoll.remove(&self.file);
            self.watched = false;
        }
    }

    /// Gives the messages that wait up to `patience` to go out. Somebody may
    /// have stopped the console.
    pub fn finish(&mut self, patience: Duration) {
        let deadline = Instant::now() + patience;
        while !self.backlog.is_empty()
            && self.has_room(deadline.saturating_duration_since(Instant::now()))
        {
            self.write();
        }
    }
}

impl Init {
    pub(super) fn watch_console(&mut self) {
        if let Some(console) = &mut self.log.console {
            console.watch(&self.epoll);
        }
    }
}
