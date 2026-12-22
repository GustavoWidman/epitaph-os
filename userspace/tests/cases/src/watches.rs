//! inotify, for the tests of it: instances, watches, and the events they
//! give, written one to a line.

use std::ffi::c_int;

use super::identity::must;
use super::raw::{at, call, text, Sys};
use super::supervise::{close, poll, ready, POLLIN};
use super::{fail, sys};

pub const IN_ACCESS: u32 = 0x1;
pub const IN_MODIFY: u32 = 0x2;
pub const IN_ATTRIB: u32 = 0x4;
pub const IN_CLOSE_WRITE: u32 = 0x8;
pub const IN_CLOSE_NOWRITE: u32 = 0x10;
pub const IN_OPEN: u32 = 0x20;
pub const IN_MOVED_FROM: u32 = 0x40;
pub const IN_MOVED_TO: u32 = 0x80;
pub const IN_CREATE: u32 = 0x100;
pub const IN_DELETE: u32 = 0x200;
pub const IN_DELETE_SELF: u32 = 0x400;
pub const IN_MOVE_SELF: u32 = 0x800;
pub const IN_ALL_EVENTS: u32 = 0xfff;
pub const IN_UNMOUNT: u32 = 0x2000;
pub const IN_IGNORED: u32 = 0x8000;
pub const IN_ONLYDIR: u32 = 0x100_0000;
pub const IN_DONT_FOLLOW: u32 = 0x200_0000;
pub const IN_EXCL_UNLINK: u32 = 0x400_0000;
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
pub const IN_MASK_ADD: u32 = 0x2000_0000;
pub const IN_ONESHOT: u32 = 0x8000_0000;

const NAMES: [(u32, &str); 16] = [
    (IN_ACCESS, "ACCESS"),
    (IN_MODIFY, "MODIFY"),
    (IN_ATTRIB, "ATTRIB"),
    (IN_CLOSE_WRITE, "CLOSE_WRITE"),
    (IN_CLOSE_NOWRITE, "CLOSE_NOWRITE"),
    (IN_OPEN, "OPEN"),
    (IN_MOVED_FROM, "MOVED_FROM"),
    (IN_MOVED_TO, "MOVED_TO"),
    (IN_CREATE, "CREATE"),
    (IN_DELETE, "DELETE"),
    (IN_DELETE_SELF, "DELETE_SELF"),
    (IN_MOVE_SELF, "MOVE_SELF"),
    (0x2000, "UNMOUNT"),
    (0x4000, "Q_OVERFLOW"),
    (0x8000, "IGNORED"),
    (0x4000_0000, "ISDIR"),
];

/// One `struct inotify_event`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub wd: c_int,
    pub mask: u32,
    pub cookie: u32,
    pub name: String,
}

/// An inotify instance, which does not block.
pub struct Inotify {
    pub fd: i32,
}

impl Inotify {
    pub fn open() -> Inotify {
        const IN_NONBLOCK: u64 = 0o4000;
        let fd = must(call(Sys::inotify_init1, [IN_NONBLOCK]), "inotify_init1");
        Inotify { fd: fd as i32 }
    }

    pub fn try_add(&self, path: &str, mask: u32) -> Result<c_int, i32> {
        let path = text(path);
        let args = [self.fd as u64, at(&path), mask.into()];
        call(Sys::inotify_add_watch, args).map(|wd| wd as c_int)
    }

    pub fn add(&self, path: &str, mask: u32) -> c_int {
        must(self.try_add(path, mask), &format!("a watch on {path}"))
    }

    pub fn remove(&self, wd: c_int) -> Result<(), i32> {
        call(Sys::inotify_rm_watch, [self.fd as u64, wd as u64]).map(|_| ())
    }

    /// What one read into a buffer of `size` bytes gives.
    pub fn read(&self, size: usize) -> Result<Vec<Event>, i32> {
        let mut buffer = vec![0u8; size];
        // SAFETY: the buffer has that many bytes.
        let len = unsafe { sys::read(self.fd, buffer.as_mut_ptr().cast(), size) };
        if len < 0 {
            return Err(sys::errno());
        }
        let mut rest = &buffer[..len as usize];
        let mut events = Vec::new();
        while !rest.is_empty() {
            let word = |at: usize| u32::from_ne_bytes([0, 1, 2, 3].map(|byte| rest[at + byte]));
            let len = word(12) as usize;
            if !len.is_multiple_of(16) || rest.len() < 16 + len {
                fail(format!("an event with a name of {len} bytes"));
            }
            let name = rest[16..16 + len].split(|&byte| byte == 0).next();
            events.push(Event {
                wd: word(0) as c_int,
                mask: word(4),
                cookie: word(8),
                name: String::from_utf8_lossy(name.unwrap_or_default()).into_owned(),
            });
            rest = &rest[16 + len..];
        }
        Ok(events)
    }

    /// Every event there is now.
    pub fn events(&self) -> Vec<Event> {
        let mut events = Vec::new();
        while ready(self.fd, POLLIN) != 0 {
            events.extend(must(self.read(1 << 16), "read the events"));
        }
        events
    }

    /// Every event there is once some have come.
    pub fn wait(&self) -> Vec<Event> {
        if poll(self.fd, POLLIN, super::supervise::PATIENCE) & POLLIN == 0 {
            fail("no event came");
        }
        self.events()
    }
}

impl Drop for Inotify {
    fn drop(&mut self) {
        close(self.fd);
    }
}

/// The events, one to a line: the watch by its name in `watches`, what
/// happened, and to which name. Two that share a cookie show it as `#1`,
/// the next two as `#2`.
pub fn shown(events: &[Event], watches: &[(c_int, &str)]) -> String {
    let mut cookies: Vec<u32> = Vec::new();
    let mut lines = Vec::new();
    for event in events {
        let watch = watches
            .iter()
            .find(|(wd, _)| *wd == event.wd)
            .map_or("?", |(_, name)| name);
        let mut line = format!("{watch}:");
        for (bit, name) in NAMES {
            if event.mask & bit != 0 {
                line += &format!(" {name}");
            }
        }
        if !event.name.is_empty() {
            line += &format!(" {}", event.name);
        }
        if event.cookie != 0 {
            let known = cookies.iter().position(|&cookie| cookie == event.cookie);
            let number = known.unwrap_or_else(|| {
                cookies.push(event.cookie);
                cookies.len() - 1
            });
            line += &format!(" #{}", number + 1);
        }
        lines.push(line);
    }
    lines.join("\n")
}
