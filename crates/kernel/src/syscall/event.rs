//! `epoll`, and the descriptors that turn events into files.

use alloc::sync::Arc;
use core::time::Duration;

use abi::{EpollCtl, EpollEvent, Errno, EventFlags, OpenFlags, Personality};
use vfs::{FileOps, OpenFile, PollEvents};

use super::{
    poll::with_sigmask,
    time::{deadline_after, read_duration},
    Result,
};
use crate::{
    epoll::{Control, Epoll},
    process::{current, signal::Restart},
    time::Instant,
    uaccess,
};

/// Opens `ops` read-write with the status flags in `flags` and installs
/// it at the lowest free descriptor.
pub(super) fn install(ops: Arc<dyn FileOps>, nonblocking: bool, cloexec: bool) -> Result {
    let mut flags = OpenFlags::O_RDWR;
    if nonblocking {
        flags |= OpenFlags::O_NONBLOCK;
    }
    let file = OpenFile::anonymous(ops, flags)?;
    Ok(current().thread().files().insert(file, cloexec)? as u64)
}

fn epoll(fd: i32) -> Result<(Arc<OpenFile>, Arc<Epoll>)> {
    let file = current().thread().files().get(fd)?;
    let epoll = file.ops_as::<Epoll>().ok_or(Errno::EINVAL)?;
    Ok((file, epoll))
}

pub fn epoll_create1(flags: u32) -> Result {
    if flags & !EventFlags::EPOLL_CLOEXEC.0 != 0 {
        return Err(Errno::EINVAL);
    }
    install(Epoll::new(), false, flags != 0)
}

pub fn epoll_ctl(personality: Personality, epfd: i32, op: u32, fd: i32, event: u64) -> Result {
    let (me, epoll) = epoll(epfd)?;
    let file = current().thread().files().get(fd)?;
    let read_event = || -> Result<EpollEvent> {
        let mut bytes = [0u8; 16];
        let size = EpollEvent::size(personality);
        uaccess::copy_from_user(event, &mut bytes[..size])?;
        Ok(EpollEvent::decode(personality, &bytes).expect("a whole event"))
    };
    let control = match EpollCtl(op) {
        EpollCtl::EPOLL_CTL_ADD => Control::Add(read_event()?),
        EpollCtl::EPOLL_CTL_MOD => Control::Modify(read_event()?),
        EpollCtl::EPOLL_CTL_DEL => Control::Delete,
        _ => return Err(Errno::EINVAL),
    };
    epoll.control(&me, fd, &file, control)?;
    Ok(0)
}

pub fn epoll_wait(
    personality: Personality,
    epfd: i32,
    events: u64,
    max: i32,
    timeout: i32,
) -> Result {
    let deadline = (timeout >= 0).then(|| deadline_after(Duration::from_millis(timeout as u64)));
    wait(personality, epfd, events, max, deadline)
}

pub fn epoll_pwait(
    personality: Personality,
    epfd: i32,
    events: u64,
    max: i32,
    timeout: i32,
    sigmask: u64,
    set_size: u64,
) -> Result {
    with_sigmask(sigmask, set_size, || {
        epoll_wait(personality, epfd, events, max, timeout)
    })
}

/// `epoll_pwait` with a `timespec` timeout; none waits forever.
pub fn epoll_pwait2(
    personality: Personality,
    epfd: i32,
    events: u64,
    max: i32,
    timeout: u64,
    sigmask: u64,
    set_size: u64,
) -> Result {
    let deadline = match timeout {
        0 => None,
        address => Some(deadline_after(read_duration(address)?)),
    };
    with_sigmask(sigmask, set_size, || {
        wait(personality, epfd, events, max, deadline)
    })
}

/// Events on their way to the user's array, encoded in the caller's
/// layout and copied out a batch at a time.
struct Batch {
    personality: Personality,
    address: u64,
    buffer: [u8; Batch::EVENTS * 16],
    buffered: usize,
    copied: usize,
}

impl Batch {
    const EVENTS: usize = 32;

    fn push(&mut self, event: EpollEvent) -> Result<()> {
        if self.buffered == Batch::EVENTS {
            self.flush()?;
        }
        let size = EpollEvent::size(self.personality);
        event.encode(self.personality, &mut self.buffer[self.buffered * size..]);
        self.buffered += 1;
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        let size = EpollEvent::size(self.personality);
        let at = self.address + (self.copied * size) as u64;
        uaccess::copy_to_user(at, &self.buffer[..self.buffered * size])?;
        self.copied += self.buffered;
        self.buffered = 0;
        Ok(())
    }
}

fn wait(
    personality: Personality,
    epfd: i32,
    address: u64,
    max: i32,
    deadline: Option<Instant>,
) -> Result {
    if max <= 0 || max as usize > i32::MAX as usize / EpollEvent::size(personality) {
        return Err(Errno::EINVAL);
    }
    let (_, epoll) = epoll(epfd)?;
    let harvest = || {
        let mut batch = Batch {
            personality,
            address,
            buffer: [0; Batch::EVENTS * 16],
            buffered: 0,
            copied: 0,
        };
        let result = epoll
            .collect(max as usize, |event| batch.push(event))
            .and_then(|count| batch.flush().map(|()| count as u64));
        match result {
            Ok(0) => None,
            other => Some(other),
        }
    };
    let ready = epoll
        .head()
        .wait(PollEvents::IN, deadline, Restart::Never, harvest)?;
    ready.unwrap_or(Ok(0))
}
