//! The manager's messages on the console. A serial port sends a few KiB a
//! second and its terminal holds no more than that, so what does not fit waits
//! here while the manager goes on. The same goes for the terminal that the
//! journal is forwarded to.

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
    /// Whether the event loop has it, as it does while messages wait.
    watched: bool,
}

impl Console {
    pub fn open(path: &str) -> Option<Console> {
        let file = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open(path);
        Some(Console {
            file: file.ok()?,
            backlog: Backlog::default(),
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
        self.poll(patience) != 0
    }

    /// Whether the terminal hung up, as it does when a login starts there.
    /// The file takes nothing from then on.
    fn is_gone(&self) -> bool {
        self.poll(Duration::ZERO) & libc::POLLHUP != 0
    }

    fn poll(&self, patience: Duration) -> i16 {
        let mut poll = libc::pollfd {
            fd: self.file.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `poll` is one entry and outlives the call.
        unsafe { libc::poll(&mut poll, 1, patience.as_millis() as i32) };
        poll.revents
    }

    /// Has the event loop tell when the console takes more, if messages
    /// wait for that.
    fn watch(&mut self, epoll: &Epoll, token: u64) {
        let waits = !self.backlog.is_empty();
        if waits && !self.watched {
            // A file that cannot be watched takes everything at once.
            self.watched = epoll.add(&self.file, libc::EPOLLOUT, token).is_ok();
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

/// The terminal that `TTYPath=` has the journal forwarded to.
pub struct Terminal {
    path: String,
    /// Opened when there is a message: its device may come late in the boot,
    /// and another file is needed after a hangup.
    console: Option<Console>,
}

impl Terminal {
    /// The one at `path`, unless that is the console, which the manager has.
    pub fn new(path: String) -> Option<Terminal> {
        (path != journal::config::CONSOLE).then_some(Terminal {
            path,
            console: None,
        })
    }

    pub fn is_at(&self, path: &str) -> bool {
        self.path == path
    }

    pub fn show(&mut self, message: &str) {
        if self.console.as_ref().is_none_or(Console::is_gone) {
            self.console = Console::open(&self.path);
        }
        if let Some(console) = &mut self.console {
            console.show(message);
        }
    }

    pub fn console(&mut self) -> Option<&mut Console> {
        self.console.as_mut()
    }
}

impl Init {
    pub(super) fn watch_console(&mut self) {
        let token = self.log.console_token;
        for console in self.log.consoles() {
            console.watch(&self.epoll, token);
        }
    }
}
