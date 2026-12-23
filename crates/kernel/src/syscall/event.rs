//! `epoll`, and the descriptors that turn events into files, `inotify`'s
//! among them.

use alloc::sync::Arc;
use core::time::Duration;

use abi::{
    AtFlags, EpollCtl, EpollEvent, EpollFlags, Errno, EventFlags, Itimerspec, OpenFlags,
    Personality, WatchMask, AT_FDCWD,
};
use cred::Capability;
use vfs::{Access, FileOps, OpenFile, PollEvents};

use super::{
    poll::with_sigmask,
    read_path,
    time::{deadline_after, duration, read_duration, timespec},
    with_caller, Result,
};
use crate::{
    epoll::{Control, Epoll},
    eventfd::EventFd,
    fs::vfs,
    inotify::Inotify,
    namespace::Clock,
    process::{self, signal::Restart, slack, work},
    signalfd::SignalFd,
    time::wall::Deadline,
    timerfd::{Setting, TimerFd},
    uaccess,
};

/// Opens `ops` read-write, without giving it a descriptor.
pub(crate) fn open(ops: Arc<dyn FileOps>, nonblocking: bool) -> Result<Arc<OpenFile>> {
    let mut flags = OpenFlags::O_RDWR;
    if nonblocking {
        flags |= OpenFlags::O_NONBLOCK;
    }
    if let Some(inode) = ops.owned() {
        let cred = process::cred();
        inode.set_owner(cred.fsuid, cred.fsgid);
    }
    OpenFile::anonymous(ops, flags)
}

/// Opens `ops` as [`open`] does and installs it at the lowest free
/// descriptor.
pub(super) fn install(ops: Arc<dyn FileOps>, nonblocking: bool, cloexec: bool) -> Result {
    let file = open(ops, nonblocking)?;
    Ok(process::install(file, cloexec)? as u64)
}

fn epoll(fd: i32) -> Result<(Arc<OpenFile>, Arc<Epoll>)> {
    let file = super::fs::opened(fd)?;
    let epoll = file.ops_as::<Epoll>().ok_or(Errno::EINVAL)?;
    Ok((file, epoll))
}

pub fn epoll_create1(flags: u32) -> Result {
    if flags & !EventFlags::EPOLL_CLOEXEC.0 != 0 {
        return Err(Errno::EINVAL);
    }
    install(Epoll::new(process::cred().uid), false, flags != 0)
}

pub fn epoll_ctl(personality: Personality, epfd: i32, op: u32, fd: i32, event: u64) -> Result {
    let control = read_control(personality, op, event)?;
    let (me, epoll) = epoll(epfd)?;
    let file = super::fs::opened(fd)?;
    epoll.control(&me, fd, &file, control)?;
    Ok(0)
}

/// What an `epoll_ctl` with `op` and the event at `event` asks for.
pub(crate) fn read_control(personality: Personality, op: u32, event: u64) -> Result<Control> {
    let read_event = || -> Result<EpollEvent> {
        let mut bytes = [0u8; 16];
        let size = EpollEvent::size(personality);
        uaccess::copy_from_user(event, &mut bytes[..size])?;
        let mut event = EpollEvent::decode(personality, &bytes).expect("a whole event");
        // Who may not keep the machine awake does not get to ask for it.
        if !process::capable(Capability::BlockSuspend) {
            event.events &= !EpollFlags::EPOLLWAKEUP.0;
        }
        Ok(event)
    };
    Ok(match EpollCtl(op) {
        EpollCtl::EPOLL_CTL_ADD => Control::Add(read_event()?),
        EpollCtl::EPOLL_CTL_MOD => Control::Modify(read_event()?),
        EpollCtl::EPOLL_CTL_DEL => Control::Delete,
        _ => return Err(Errno::EINVAL),
    })
}

pub fn epoll_wait(
    personality: Personality,
    epfd: i32,
    events: u64,
    max: i32,
    timeout: i32,
) -> Result {
    let timeout = u64::try_from(timeout).ok().map(Duration::from_millis);
    wait(personality, epfd, events, max, timeout)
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
    let timeout = match timeout {
        0 => None,
        address => Some(read_duration(address)?),
    };
    with_sigmask(sigmask, set_size, || {
        wait(personality, epfd, events, max, timeout)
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

/// Copies the events that are ready, up to `max`, to `address`, and returns
/// how many.
pub(crate) fn collect(epoll: &Epoll, personality: Personality, address: u64, max: usize) -> Result {
    let mut batch = Batch {
        personality,
        address,
        buffer: [0; Batch::EVENTS * 16],
        buffered: 0,
        copied: 0,
    };
    let count = epoll.collect(max, |event| batch.push(event))?;
    batch.flush()?;
    Ok(count as u64)
}

/// Waits for events for as long as `timeout` says. With one of zero it looks
/// once, and whether a signal is there makes no difference, as on Linux.
fn wait(
    personality: Personality,
    epfd: i32,
    address: u64,
    max: i32,
    timeout: Option<Duration>,
) -> Result {
    if max <= 0 || max as usize > i32::MAX as usize / EpollEvent::size(personality) {
        return Err(Errno::EINVAL);
    }
    let (_, epoll) = epoll(epfd)?;
    let harvest = || match collect(&epoll, personality, address, max as usize) {
        Ok(0) => None,
        other => Some(other),
    };
    if timeout == Some(Duration::ZERO) {
        return collect(&epoll, personality, address, max as usize);
    }
    let deadline = timeout.map(deadline_after);
    let end = Deadline::from(deadline).within(slack::of_poll(deadline));
    let ready = work::through(|| {
        epoll
            .head()
            .wait_until(PollEvents::IN, end, Restart::Never, harvest)
    })?;
    ready.unwrap_or(Ok(0))
}

/// The descriptor flags of an event file, `EINVAL` for any other bit than
/// `extra` allows.
fn descriptor_flags(flags: u32, extra: u32) -> Result<(bool, bool)> {
    let cloexec = OpenFlags::O_CLOEXEC.0;
    let nonblock = OpenFlags::O_NONBLOCK.0;
    if flags & !(cloexec | nonblock | extra) != 0 {
        return Err(Errno::EINVAL);
    }
    Ok((flags & nonblock != 0, flags & cloexec != 0))
}

pub fn eventfd2(initial: u32, flags: u32) -> Result {
    let (nonblocking, cloexec) = descriptor_flags(flags, EventFlags::EFD_SEMAPHORE.0)?;
    let semaphore = flags & EventFlags::EFD_SEMAPHORE.0 != 0;
    install(
        EventFd::new(u64::from(initial), semaphore),
        nonblocking,
        cloexec,
    )
}

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_BOOTTIME: i32 = 7;
const CLOCK_REALTIME_ALARM: i32 = 8;
const CLOCK_BOOTTIME_ALARM: i32 = 9;

pub fn timerfd_create(clock: i32, flags: u32) -> Result {
    if matches!(clock, CLOCK_REALTIME_ALARM | CLOCK_BOOTTIME_ALARM) {
        process::require(Capability::WakeAlarm)?;
    }
    let base = match clock {
        CLOCK_REALTIME | CLOCK_REALTIME_ALARM => Clock::Realtime,
        CLOCK_MONOTONIC => Clock::Monotonic,
        CLOCK_BOOTTIME | CLOCK_BOOTTIME_ALARM => Clock::Boottime,
        _ => return Err(Errno::EINVAL),
    };
    let (nonblocking, cloexec) = descriptor_flags(flags, 0)?;
    install(TimerFd::new(base, clock), nonblocking, cloexec)
}

fn timerfd(fd: i32) -> Result<Arc<TimerFd>> {
    let file = process::file(fd)?;
    file.ops_as::<TimerFd>().ok_or(Errno::EINVAL)
}

fn write_setting(address: u64, setting: Setting) -> Result<()> {
    let spec = Itimerspec {
        it_interval: timespec(setting.interval),
        it_value: timespec(setting.value),
    };
    uaccess::write(address, &spec)
}

pub fn timerfd_settime(fd: i32, flags: u32, new: u64, old: u64) -> Result {
    let known = EventFlags::TFD_TIMER_ABSTIME.0 | EventFlags::TFD_TIMER_CANCEL_ON_SET.0;
    if flags & !known != 0 {
        return Err(Errno::EINVAL);
    }
    let timer = timerfd(fd)?;
    let spec: Itimerspec = uaccess::read(new)?;
    let setting = Setting {
        value: duration(spec.it_value)?,
        interval: duration(spec.it_interval)?,
    };
    let previous = timer.set(setting, EventFlags(flags));
    if old != 0 {
        write_setting(old, previous)?;
    }
    Ok(0)
}

pub fn timerfd_gettime(fd: i32, current_value: u64) -> Result {
    write_setting(current_value, timerfd(fd)?.get())?;
    Ok(0)
}

/// `signalfd4`: a new signalfd for the signals at `mask`, or a new mask
/// for the one at `fd`.
pub fn signalfd4(fd: i32, mask: u64, set_size: u64, flags: u32) -> Result {
    if set_size != 8 {
        return Err(Errno::EINVAL);
    }
    let (nonblocking, cloexec) = descriptor_flags(flags, 0)?;
    let set: u64 = uaccess::read(mask)?;
    if fd == -1 {
        return install(SignalFd::new(set), nonblocking, cloexec);
    }
    let file = process::file(fd)?;
    file.ops_as::<SignalFd>()
        .ok_or(Errno::EINVAL)?
        .set_mask(set);
    Ok(fd as u64)
}

/// `inotify_init1`: counts for the caller's effective user.
pub fn inotify_init1(flags: u32) -> Result {
    let (nonblocking, cloexec) = descriptor_flags(flags, 0)?;
    let mut flags = OpenFlags::O_RDONLY;
    if nonblocking {
        flags |= OpenFlags::O_NONBLOCK;
    }
    let file = OpenFile::anonymous(Inotify::new(process::cred().euid)?, flags)?;
    Ok(process::install(file, cloexec)? as u64)
}

/// `inotify_add_watch`: whoever may read a file may watch it.
pub fn inotify_add_watch(fd: i32, path: u64, mask: u32) -> Result {
    let known = WatchMask::ALL
        .iter()
        .fold(WatchMask::empty(), |all, &(_, mask)| all | mask);
    let mask = WatchMask(mask);
    if mask == WatchMask::empty() || mask.0 & !known.0 != 0 {
        return Err(Errno::EINVAL);
    }
    let file = process::file(fd)?;
    if mask.contains(WatchMask::IN_MASK_ADD | WatchMask::IN_MASK_CREATE) {
        return Err(Errno::EINVAL);
    }
    let inotify = file.ops_as::<Inotify>().ok_or(Errno::EINVAL)?;
    let path = read_path(path)?;
    let mut flags = match mask.contains(WatchMask::IN_DONT_FOLLOW) {
        true => AtFlags::AT_SYMLINK_NOFOLLOW,
        false => AtFlags::empty(),
    };
    if !mask.contains(WatchMask::IN_ONLYDIR) {
        flags |= AtFlags::AT_NO_AUTOMOUNT;
    }
    with_caller(|caller| {
        let location = vfs().visit(caller, AT_FDCWD, &path, flags)?;
        if mask.contains(WatchMask::IN_ONLYDIR) && !location.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        location.access(caller.cred, Access::READ)?;
        Ok(inotify.watch(&location, mask)? as u64)
    })
}

pub fn inotify_rm_watch(fd: i32, wd: i32) -> Result {
    let file = process::file(fd)?;
    let inotify = file.ops_as::<Inotify>().ok_or(Errno::EINVAL)?;
    inotify.unwatch(wd)?;
    Ok(0)
}
