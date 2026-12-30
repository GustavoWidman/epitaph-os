//! `/dev/fuse`, through which a server reads requests and writes answers.
//!
//! One that is opened serves nothing until it is given to a mount. Servers
//! with many threads open more and connect them to the same filesystem.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    fmt,
    sync::atomic::{AtomicBool, Ordering},
};

use ::fuse::{
    proto::{OutHeader, Wire},
    queue::{Answer, Failure, Taken},
};
use abi::Errno;
use buffer::Bytes;
use cred::UserNs;
use spin::Once;
use vfs::{Dev, FileOps, Gather, OpenFile, PollEvents, PollHead};

use super::{
    connection::{Call, Connection},
    notify::{self, gathered},
    Shared, READABLE, WRITABLE,
};
use crate::{
    poll::Head,
    process::{self, signal::Restart},
    uaccess,
};

type Result<T> = core::result::Result<T, Errno>;

pub const DEV: Dev = Dev::new(10, 229);

const IOC_CLONE: u32 = 0x8004_e500;
const IOC_BACKING_OPEN: u32 = 0x4010_e501;
const IOC_BACKING_CLOSE: u32 = 0x4004_e502;
const IOC_SYNC_INIT: u32 = 0xe503;

/// The most that one message takes, with room to spare.
const LONGEST: usize = 2 << 20;

/// One opened `/dev/fuse`.
pub struct Device {
    link: Once<Link>,
    /// Tells of requests, and of the mount before there are any. The first
    /// device of a connection lends it its own.
    head: Arc<Head>,
    /// The user namespace it was opened in.
    pub opener: UserNs,
    /// The mount is to wait until the server has started.
    starts_first: AtomicBool,
}

/// What a device is connected to.
#[derive(Clone)]
pub struct Link {
    pub connection: Arc<Connection>,
    /// What the connection knows the device by.
    pub device: u32,
    pub shared: Weak<Shared>,
}

impl Device {
    pub fn open() -> Device {
        Device::of(process::cred().user_ns.clone())
    }

    pub(super) fn of(opener: UserNs) -> Device {
        Device {
            link: Once::new(),
            head: Arc::new(Head::new()),
            opener,
            starts_first: AtomicBool::new(false),
        }
    }

    /// One that somebody within `opener` opened under the last kernel, and what
    /// it is connected to.
    pub fn arrived(opener: UserNs, starts_first: bool, link: Option<Link>) -> Device {
        let device = Device::of(opener);
        device.starts_first.store(starts_first, Ordering::Relaxed);
        if let Some(link) = link {
            device.link.call_once(|| link);
        }
        device
    }

    pub fn link(&self) -> Option<&Link> {
        self.link.get()
    }

    pub fn head(&self) -> &Arc<Head> {
        &self.head
    }

    pub fn starts_first(&self) -> bool {
        self.starts_first.load(Ordering::Acquire)
    }

    /// Connects the device, which is not connected. The caller holds the lock
    /// for that.
    pub fn connect(&self, link: Link) {
        self.link.call_once(|| link);
        self.head.notify_all(READABLE | WRITABLE);
    }

    /// The link to use. A device that no mount has yet has none: `EPERM`,
    /// unless the server said that it starts before the mount is there.
    fn linked(&self) -> Result<&Link> {
        if let Some(link) = self.link.get() {
            return Ok(link);
        }
        if !self.starts_first() {
            return Err(Errno::EPERM);
        }
        let events = READABLE | WRITABLE;
        let linked = || self.link.get();
        let link = self.head.wait(events, None, Restart::Sys, linked)?;
        link.ok_or(Errno::EPERM)
    }

    /// `FUSE_DEV_IOC_CLONE`: connects the device to what the device with the
    /// descriptor `source` is connected to.
    fn clone_from(&self, source: u32) -> Result<()> {
        let file = process::file(source as i32).map_err(|_| Errno::EINVAL)?;
        let source = file.ops_as::<Device>().ok_or(Errno::EINVAL)?;
        let _one = super::MOUNTING.lock();
        let link = source.link.get().ok_or(Errno::EINVAL)?;
        if self.link.get().is_some() {
            return Err(Errno::EINVAL);
        }
        self.connect(Link {
            device: link.connection.with(|queue| queue.open_device()),
            ..link.clone()
        });
        Ok(())
    }

    pub(super) fn write_message(&self, len: usize, gather: Gather<'_>) -> Result<usize> {
        let Link {
            connection, device, ..
        } = self.linked()?;
        let body_len = len.checked_sub(OutHeader::SIZE).ok_or(Errno::EINVAL)?;
        let header = gathered(OutHeader::SIZE, gather)?;
        let header = OutHeader::read(&header).ok_or(Errno::EINVAL)?;
        if header.is_notification() {
            if header.len as usize != len {
                return Err(Errno::EINVAL);
            }
            return notify::take(connection, header.error, body_len, gather).map(|()| len);
        }
        match connection.change(|queue| queue.answer(*device, &header, len))? {
            Answer::Interrupt => Ok(len),
            Answer::Ended { ended, written } => {
                connection.end(ended, Bytes::default());
                written.map(|()| len)
            }
            Answer::Body { key, .. } => {
                // The body goes to memory of its own: whoever waits for it
                // may be gone before all of it is there.
                let body = gathered(body_len, gather);
                let (body, err) = match body {
                    Ok(body) => (body, None),
                    Err(err) => (Bytes::default(), Some(err)),
                };
                let outcome = match err {
                    None => Ok(()),
                    Some(Errno::ENOMEM) => Err(Failure::Unstored),
                    // That the server gave a bad address is not the caller's.
                    Some(_) => Err(Failure::Error(Errno::EIO)),
                };
                let ended = connection.change(|queue| queue.finish(key, outcome));
                connection.end(ended?, body);
                err.map_or(Ok(len), Err)
            }
        }
    }
}

type Sink<'a> = &'a mut dyn FnMut(&[u8]) -> Result<usize>;

/// Copies `parts` to the server, all or it fails.
fn hand_over(parts: &[&[u8]], sink: Sink<'_>) -> Result<usize> {
    let mut len = 0;
    for part in parts.iter().filter(|part| !part.is_empty()) {
        if sink(part)? < part.len() {
            return Err(Errno::EFAULT);
        }
        len += part.len();
    }
    Ok(len)
}

/// Hands the request of `call` over, which the server then has.
fn hand_over_request(
    link: &Link,
    key: u64,
    header: &[u8],
    call: &Call,
    sink: Sink<'_>,
) -> Result<usize> {
    let start = hand_over(&[header, &call.request.args], sink);
    let handed = start.and_then(|mut len| {
        let mut part = |part: &[u8]| {
            len += hand_over(&[part], sink)?;
            Ok(())
        };
        call.body.each(&mut part)?;
        Ok(len)
    });
    let Link {
        connection, device, ..
    } = link;
    let over = connection.change(|queue| queue.copied(key, *device, handed.is_ok()));
    if let Some(ended) = over? {
        connection.end(ended, Bytes::default());
    }
    handed
}

impl FileOps for Device {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        let mut done = 0;
        let len = buf.len();
        self.read_to(file, len, &mut |part| {
            buf[done..done + part.len()].copy_from_slice(part);
            done += part.len();
            Ok(part.len())
        })
    }

    /// One message for each read.
    fn read_to(&self, file: &OpenFile, len: usize, sink: Sink<'_>) -> Result<usize> {
        let link = self.linked()?;
        let connection = &link.connection;
        let readers = connection.readers();
        let is_readable = || connection.with(|queue| queue.is_readable());
        let mut waited = false;
        loop {
            let taken = connection.change(|queue| queue.take(len));
            if waited && is_readable() {
                readers.pass_on(READABLE, false);
            }
            match taken? {
                Some(Taken::Message(message)) => return hand_over(&[&message], sink),
                Some(Taken::Request { key, header, what }) => {
                    return hand_over_request(link, key, &header, &what, sink);
                }
                Some(Taken::TooLarge(ended)) => {
                    connection.end(ended, Bytes::default());
                    continue;
                }
                None if file.nonblocking() => return Err(Errno::EAGAIN),
                None => {}
            }
            let ready = || is_readable().then_some(());
            readers.wait(READABLE | PollEvents::SHARED, None, Restart::Sys, ready)?;
            waited = true;
        }
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> Result<usize> {
        let mut rest = buf;
        self.write_message(buf.len(), &mut |buffer, len| {
            let (now, later) = rest.split_at(len.min(rest.len()));
            buffer.extend(now);
            rest = later;
            now.len()
        })
    }

    fn write_with(&self, _file: &OpenFile, len: usize, gather: Gather<'_>) -> Result<usize> {
        self.write_message(len, gather)
    }

    fn longest_message(&self) -> usize {
        LONGEST
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> Result<u64> {
        match cmd {
            IOC_CLONE => self.clone_from(uaccess::read(arg)?)?,
            IOC_SYNC_INIT if self.link.get().is_some() => return Err(Errno::EINVAL),
            IOC_SYNC_INIT => self.starts_first.store(true, Ordering::Release),
            // Files that the kernel reads past the server, which none can.
            IOC_BACKING_OPEN | IOC_BACKING_CLOSE => {
                self.linked()?;
                return Err(Errno::EOPNOTSUPP);
            }
            _ => return Err(Errno::ENOTTY),
        }
        Ok(0)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let Some(link) = self.link.get() else {
            return PollEvents::ERR;
        };
        let (is_dead, is_readable) = link
            .connection
            .with(|queue| (queue.is_dead(), queue.is_readable()));
        match (is_dead, is_readable) {
            (true, _) => PollEvents::ERR,
            (_, true) => READABLE | WRITABLE,
            _ => WRITABLE,
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        let head = match self.link.get() {
            Some(link) => link.connection.readers(),
            None => &self.head,
        };
        Some(head.clone())
    }

    fn release(&self, _file: &OpenFile) {
        if let Some(link) = self.link.get() {
            link.connection.close_device(link.device);
        }
    }

    fn name(&self) -> Vec<u8> {
        b"/dev/fuse".to_vec()
    }

    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        let shared = self.link.get().and_then(|link| link.shared.upgrade());
        shared.map_or(Ok(()), |shared| {
            writeln!(out, "fuse_connection:\t{}", shared.number())
        })
    }
}
