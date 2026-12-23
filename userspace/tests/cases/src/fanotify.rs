//! fanotify, for the tests of it: groups, their marks, and the events they
//! give, written one to a line.

use std::ffi::c_int;
use std::fs::File;
use std::os::fd::FromRawFd;

use super::handles::{path_of, Handle};
use super::identity::must;
use super::raw::{at, call, text, Sys, CWD};
use super::supervise::{close, fdinfo_pid, ready, POLLIN};
use super::{fail, sys};

pub const FAN_CLOEXEC: u32 = 0x1;
pub const FAN_NONBLOCK: u32 = 0x2;
pub const FAN_CLASS_CONTENT: u32 = 0x4;
pub const FAN_UNLIMITED_QUEUE: u32 = 0x10;
pub const FAN_UNLIMITED_MARKS: u32 = 0x20;
pub const FAN_REPORT_PIDFD: u32 = 0x80;
pub const FAN_REPORT_TID: u32 = 0x100;
pub const FAN_REPORT_FID: u32 = 0x200;
pub const FAN_REPORT_DIR_FID: u32 = 0x400;
pub const FAN_REPORT_NAME: u32 = 0x800;
pub const FAN_REPORT_TARGET_FID: u32 = 0x1000;
pub const FAN_REPORT_FD_ERROR: u32 = 0x2000;
/// `FAN_REPORT_DFID_NAME`.
pub const BY_NAME: u32 = FAN_REPORT_DIR_FID | FAN_REPORT_NAME;
/// `FAN_REPORT_DFID_NAME_TARGET`.
pub const BY_ALL: u32 = BY_NAME | FAN_REPORT_FID | FAN_REPORT_TARGET_FID;

pub const FAN_MARK_ADD: u32 = 0x1;
pub const FAN_MARK_REMOVE: u32 = 0x2;
pub const FAN_MARK_DONT_FOLLOW: u32 = 0x4;
pub const FAN_MARK_ONLYDIR: u32 = 0x8;
pub const FAN_MARK_MOUNT: u32 = 0x10;
pub const FAN_MARK_IGNORED_MASK: u32 = 0x20;
pub const FAN_MARK_IGNORED_SURV_MODIFY: u32 = 0x40;
pub const FAN_MARK_FLUSH: u32 = 0x80;
pub const FAN_MARK_FILESYSTEM: u32 = 0x100;
pub const FAN_MARK_EVICTABLE: u32 = 0x200;
pub const FAN_MARK_IGNORE: u32 = 0x400;

pub const FAN_ACCESS: u64 = 0x1;
pub const FAN_MODIFY: u64 = 0x2;
pub const FAN_ATTRIB: u64 = 0x4;
pub const FAN_CLOSE_WRITE: u64 = 0x8;
pub const FAN_CLOSE_NOWRITE: u64 = 0x10;
pub const FAN_OPEN: u64 = 0x20;
pub const FAN_MOVED_FROM: u64 = 0x40;
pub const FAN_MOVED_TO: u64 = 0x80;
pub const FAN_CREATE: u64 = 0x100;
pub const FAN_DELETE: u64 = 0x200;
pub const FAN_DELETE_SELF: u64 = 0x400;
pub const FAN_MOVE_SELF: u64 = 0x800;
pub const FAN_OPEN_EXEC: u64 = 0x1000;
pub const FAN_Q_OVERFLOW: u64 = 0x4000;
pub const FAN_OPEN_PERM: u64 = 0x1_0000;
pub const FAN_EVENT_ON_CHILD: u64 = 0x800_0000;
pub const FAN_RENAME: u64 = 0x1000_0000;
pub const FAN_ONDIR: u64 = 0x4000_0000;

const NAMES: [(u64, &str); 16] = [
    (FAN_ACCESS, "ACCESS"),
    (FAN_MODIFY, "MODIFY"),
    (FAN_ATTRIB, "ATTRIB"),
    (FAN_CLOSE_WRITE, "CLOSE_WRITE"),
    (FAN_CLOSE_NOWRITE, "CLOSE_NOWRITE"),
    (FAN_OPEN, "OPEN"),
    (FAN_OPEN_EXEC, "OPEN_EXEC"),
    (FAN_MOVED_FROM, "MOVED_FROM"),
    (FAN_MOVED_TO, "MOVED_TO"),
    (FAN_CREATE, "CREATE"),
    (FAN_DELETE, "DELETE"),
    (FAN_DELETE_SELF, "DELETE_SELF"),
    (FAN_MOVE_SELF, "MOVE_SELF"),
    (FAN_Q_OVERFLOW, "Q_OVERFLOW"),
    (FAN_RENAME, "RENAME"),
    (FAN_ONDIR, "ONDIR"),
];

/// `FAN_NOFD`.
pub const NO_FILE: c_int = -1;

/// The bytes of a `struct fanotify_event_metadata`.
const HEAD: usize = 24;

/// A record behind an event that says which file or directory it is of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub kind: u8,
    pub fsid: [i32; 2],
    pub handle: Handle,
    pub name: String,
}

/// One event, whose descriptors are closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub mask: u64,
    pub fd: c_int,
    pub pid: c_int,
    /// The path of what `fd` was of.
    pub path: Option<String>,
    pub records: Vec<Record>,
    /// The descriptor of the process, and whose it was.
    pub pidfd: Option<(c_int, i32)>,
}

/// A fanotify group, which does not block.
pub struct Fanotify {
    pub fd: i32,
}

impl Fanotify {
    pub fn try_open(flags: u32, file_flags: u64) -> Result<Fanotify, i32> {
        let flags = flags | FAN_NONBLOCK | FAN_CLOEXEC;
        let fd = call(Sys::fanotify_init, [flags.into(), file_flags])?;
        Ok(Fanotify { fd: fd as i32 })
    }

    pub fn open(flags: u32) -> Fanotify {
        let group = Fanotify::try_open(flags, 0);
        must(group, &format!("a group with the flags {flags:#x}"))
    }

    pub fn try_mark(&self, flags: u32, mask: u64, path: &str) -> Result<(), i32> {
        let path = text(path);
        let args = [self.fd as u64, flags.into(), mask, CWD, at(&path)];
        call(Sys::fanotify_mark, args).map(|_| ())
    }

    pub fn mark(&self, flags: u32, mask: u64, path: &str) {
        let what = format!("a mark {flags:#x} on {path} for {mask:#x}");
        must(self.try_mark(flags | FAN_MARK_ADD, mask, path), &what);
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
            let len = word(rest, 0) as usize;
            if len < HEAD || len > rest.len() || rest[4] != 3 || rest[6] != HEAD as u8 {
                fail(format!("no event: {:02x?}", &rest[..rest.len().min(HEAD)]));
            }
            let (event, others) = rest.split_at(len);
            events.push(Event::parse(event));
            rest = others;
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
}

impl Drop for Fanotify {
    fn drop(&mut self) {
        close(self.fd);
    }
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([0, 1, 2, 3].map(|byte| bytes[at + byte]))
}

/// Takes over the descriptor `fd` that came with an event.
fn taken(fd: c_int) -> File {
    // SAFETY: the kernel made it for the reader of the event.
    unsafe { File::from_raw_fd(fd) }
}

impl Event {
    fn parse(bytes: &[u8]) -> Event {
        let fd = word(bytes, 16) as c_int;
        let mut event = Event {
            mask: u64::from(word(bytes, 8)) | u64::from(word(bytes, 12)) << 32,
            fd,
            pid: word(bytes, 20) as c_int,
            path: (fd >= 0).then(|| path_of(&taken(fd))),
            records: Vec::new(),
            pidfd: None,
        };
        let mut rest = &bytes[HEAD..];
        while !rest.is_empty() {
            let len = usize::from(u16::from_ne_bytes([rest[2], rest[3]]));
            if len < 8 || len > rest.len() || !len.is_multiple_of(4) || rest[1] != 0 {
                fail(format!("a record of {len} bytes in {}", rest.len()));
            }
            let (record, others) = rest.split_at(len);
            const PIDFD: u8 = 4;
            if record[0] == PIDFD {
                let pidfd = word(record, 4) as c_int;
                event.pidfd = Some((pidfd, if pidfd < 0 { 0 } else { fdinfo_pid(pidfd) }));
                if pidfd >= 0 {
                    close(pidfd);
                }
            } else {
                event.records.push(Record::parse(record));
            }
            rest = others;
        }
        event
    }

    /// The event without who did it: what happened, the path of its
    /// descriptor, and each record with the name that `known` has for the
    /// handle in it.
    pub fn shown(&self, known: &[(&str, Handle)]) -> String {
        let mut masks = Vec::new();
        for (bit, name) in NAMES {
            if self.mask & bit != 0 {
                masks.push(name);
            }
        }
        let mut line = masks.join(" ");
        if let Some(path) = &self.path {
            line += &format!(" {path}");
        }
        for record in &self.records {
            let kind = match record.kind {
                1 => "file",
                2 | 3 => "in",
                10 => "from",
                12 => "to",
                _ => "?",
            };
            let of = known.iter().find(|(_, handle)| *handle == record.handle);
            line += &format!(" {kind}:{}", of.map_or("?", |(name, _)| name));
            if !record.name.is_empty() {
                line += &format!("/{}", record.name);
            }
        }
        line
    }
}

impl Record {
    fn parse(bytes: &[u8]) -> Record {
        const HANDLE: usize = 20;
        let len = word(bytes, 12) as usize;
        let mut handle = Handle::with_room(len as u32);
        handle.kind = word(bytes, 16) as i32;
        handle.bytes[..len].copy_from_slice(&bytes[HANDLE..HANDLE + len]);
        let name = bytes[HANDLE + len..].split(|&byte| byte == 0).next();
        Record {
            kind: bytes[0],
            fsid: [word(bytes, 4) as i32, word(bytes, 8) as i32],
            handle,
            name: String::from_utf8_lossy(name.unwrap_or_default()).into_owned(),
        }
    }
}

/// The events, one to a line, as [`Event::shown`] writes them.
pub fn shown(events: &[Event], known: &[(&str, Handle)]) -> String {
    let lines: Vec<String> = events.iter().map(|event| event.shown(known)).collect();
    lines.join("\n")
}

/// `f_fsid` of the filesystem that `path` is in.
pub fn fsid(path: &str) -> [i32; 2] {
    let mut out = [0u32; 32];
    let path = text(path);
    let args = [at(&path), out.as_mut_ptr() as u64];
    must(call(Sys::statfs, args), "statfs");
    [out[14] as i32, out[15] as i32]
}
