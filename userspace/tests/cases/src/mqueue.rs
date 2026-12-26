//! The calls for POSIX message queues, and what goes in and out of them.

use super::raw::{at, call, text, Sys};

pub const RDONLY: u64 = 0;
pub const WRONLY: u64 = 1;
pub const RDWR: u64 = 2;
pub const CREAT: u64 = 0o100;
pub const EXCL: u64 = 0o200;
pub const NONBLOCK: u64 = 0o4000;

/// `struct mq_attr`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attr {
    pub flags: i64,
    pub messages: i64,
    pub size: i64,
    pub held: i64,
    pub reserved: [i64; 4],
}

pub fn attr(messages: i64, size: i64) -> Attr {
    Attr {
        messages,
        size,
        ..Attr::default()
    }
}

pub fn open_with(name: &str, flags: u64, mode: u64, attr: Option<Attr>) -> Result<i32, i32> {
    let name = text(name);
    let attr = attr.as_ref().map_or(0, |attr| &raw const *attr as u64);
    call(Sys::mq_open, [at(&name), flags, mode, attr]).map(|fd| fd as i32)
}

pub fn unlink(name: &str) -> Result<u64, i32> {
    let name = text(name);
    call(Sys::mq_unlink, [at(&name)])
}

pub fn send_by(queue: i32, data: &[u8], priority: u64, time: Option<[i64; 2]>) -> Result<u64, i32> {
    let time = time.as_ref().map_or(0, |time| time.as_ptr() as u64);
    let data = [data.as_ptr() as u64, data.len() as u64];
    let args = [queue as u64, data[0], data[1], priority, time];
    call(Sys::mq_timedsend, args)
}

pub fn receive_by(queue: i32, time: Option<[i64; 2]>) -> Result<(String, u32), i32> {
    let mut data = [0u8; 8192];
    let mut priority = u32::MAX;
    let time = time.as_ref().map_or(0, |time| time.as_ptr() as u64);
    let args = [
        queue as u64,
        data.as_mut_ptr() as u64,
        data.len() as u64,
        &raw mut priority as u64,
        time,
    ];
    let len = call(Sys::mq_timedreceive, args)?;
    let data = String::from_utf8_lossy(&data[..len as usize]);
    Ok((data.into_owned(), priority))
}

pub fn change(queue: i32, new: Option<Attr>) -> Result<Attr, i32> {
    let mut old = Attr::default();
    let new = new.as_ref().map_or(0, |new| &raw const *new as u64);
    let args = [queue as u64, new, &raw mut old as u64];
    call(Sys::mq_getsetattr, args).map(|_| old)
}

/// `struct sigevent`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub value: u64,
    pub signal: i32,
    pub kind: i32,
    pub function: Option<extern "C" fn(u64)>,
    pub attributes: u64,
    pub pad: [u64; 4],
}

pub const SIGNAL: i32 = 0;
pub const NONE: i32 = 1;
pub const THREAD: i32 = 2;

pub fn event(kind: i32, signal: i32) -> Event {
    Event {
        value: 0x1234_5678_9abc,
        signal,
        kind,
        function: None,
        attributes: 0,
        pad: [0; 4],
    }
}

pub fn notify(queue: i32, event: Option<Event>) -> Result<u64, i32> {
    let event = event.as_ref().map_or(0, |event| &raw const *event as u64);
    call(Sys::mq_notify, [queue as u64, event])
}
