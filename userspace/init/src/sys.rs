//! The system calls the program makes, with errors as `io::Error`.

pub use service_script::sys::{
    c_string, check, dup_above, execve, exit, exit_of, kill, owned, pipe, retry, set_cloexec,
    write_all,
};
use std::ffi::{CStr, CString};
use std::io;
use std::mem::{self, MaybeUninit};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use unit::journal::SourceTime;
use unit::manager::{Clock, InheritedLimits, Pid};
use unit::value::{Exit, Usec, SEC};

pub fn ids() -> (u32, u32) {
    // SAFETY: neither call takes pointers or can fail.
    unsafe { (libc::getuid(), libc::getgid()) }
}

pub fn namespace_owner(namespace: &impl AsRawFd) -> io::Result<u32> {
    let mut uid: libc::uid_t = 0;
    // SAFETY: NS_GET_OWNER_UID writes one uid_t to the supplied pointer.
    check(unsafe { libc::ioctl(namespace.as_raw_fd(), libc::NS_GET_OWNER_UID, &mut uid) })?;
    Ok(uid)
}

pub fn parent_user_namespace(namespace: &impl AsRawFd) -> io::Result<OwnedFd> {
    // SAFETY: NS_GET_USERNS takes no pointer and returns a new descriptor.
    owned(unsafe { libc::ioctl(namespace.as_raw_fd(), libc::NS_GET_USERNS) })
}

/// Renames a file, unless there is one with the new name.
pub fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    rename_at(from, to, libc::RENAME_NOREPLACE)
}

/// Puts each of two files in the place of the other, at once.
pub fn exchange(one: &str, other: &str) -> io::Result<()> {
    rename_at(one.as_ref(), other.as_ref(), libc::RENAME_EXCHANGE)
}

fn rename_at(from: &Path, to: &Path, flags: libc::c_uint) -> io::Result<()> {
    let [from, to] = [from, to].map(|path| CString::new(path.as_os_str().as_bytes()));
    let (from, to) = (from?, to?);
    // The system call itself: older musl has no wrapper for it.
    // SAFETY: both strings live through the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            flags,
        )
    };
    match result {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Hold a process identity while the manager starts its dependencies.
pub fn pidfd_open(pid: Pid) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes a numeric PID and flags, with no pointers.
    owned(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) } as libc::c_int)
}

/// Whether the process has ended, be it reaped or not.
pub fn has_ended(process: &OwnedFd) -> bool {
    is_readable(process)
}

/// Waits until one of `fds` has something to read, or `timeout` is over.
pub fn wait_readable(fds: &[RawFd], timeout: Duration) {
    let mut polls: Vec<_> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    // Up to the next millisecond, so that a wait that is nearly over still is
    // one.
    let milliseconds = timeout.as_micros().div_ceil(1000);
    let milliseconds = i32::try_from(milliseconds).unwrap_or(i32::MAX);
    // SAFETY: the array outlives the call and has the length given.
    unsafe {
        libc::poll(
            polls.as_mut_ptr(),
            polls.len() as libc::nfds_t,
            milliseconds,
        )
    };
}

pub fn is_readable(fd: &OwnedFd) -> bool {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `poll` outlives the call.
    unsafe { libc::poll(&mut poll, 1, 0) > 0 }
}

/// Whether the process is a child that is still to be reaped.
pub fn is_child(process: &OwnedFd) -> bool {
    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    let mut info = MaybeUninit::<libc::siginfo_t>::zeroed();
    // SAFETY: `info` outlives the call.
    unsafe {
        libc::waitid(
            libc::P_PIDFD,
            process.as_raw_fd() as libc::id_t,
            info.as_mut_ptr(),
            flags,
        ) == 0
    }
}

/// Signals the process, and never another that has its number since.
pub fn signal_process(process: &OwnedFd, signal: i32) -> io::Result<()> {
    let none = std::ptr::null::<libc::siginfo_t>();
    // SAFETY: without a `siginfo` there are no pointers.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            process.as_raw_fd(),
            signal,
            none,
            0u32,
        )
    };
    check(result as libc::c_int).map(drop)
}

/// The kernel's `siginfo_t` for a queued signal, which `libc` gives no way
/// to fill in.
#[repr(C)]
struct Queued {
    signal: i32,
    errno: i32,
    code: i32,
    pad: i32,
    sender: libc::pid_t,
    uid: libc::uid_t,
    /// The `sigval`, of which an `int` is the low half.
    value: u64,
    rest: [u64; 12],
}

const _: () = assert!(size_of::<Queued>() == size_of::<libc::siginfo_t>());

fn queued(signal: i32, value: i32) -> Queued {
    Queued {
        signal,
        errno: 0,
        code: libc::SI_QUEUE,
        pad: 0,
        // SAFETY: no pointers.
        sender: unsafe { libc::getpid() },
        uid: 0,
        value: u64::from(value as u32),
        rest: [0; 12],
    }
}

/// `sigqueue`, for a child that has not been waited for.
pub fn queue(pid: libc::pid_t, signal: i32, value: i32) -> io::Result<()> {
    let info = queued(signal, value);
    // SAFETY: the kernel reads a whole `siginfo_t` from `info`.
    let result = unsafe { libc::syscall(libc::SYS_rt_sigqueueinfo, pid, signal, &raw const info) };
    check(result as libc::c_int).map(drop)
}

/// The same for a process that is watched, and never another that has its
/// number since.
pub fn queue_to_process(process: &OwnedFd, signal: i32, value: i32) -> io::Result<()> {
    let info = queued(signal, value);
    // SAFETY: the kernel reads a whole `siginfo_t` from `info`.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            process.as_raw_fd(),
            signal,
            &raw const info,
            0u32,
        )
    };
    check(result as libc::c_int).map(drop)
}

/// Tells the kernel a time zone. If it is the first one since boot, the kernel
/// takes the clock for one of that zone and sets it to UTC.
pub fn set_kernel_zone(minutes_west: i32) -> io::Result<()> {
    // `struct timezone`, without a kind of summer time.
    let zone = [minutes_west, 0];
    let no_time = std::ptr::null::<libc::timeval>();
    // SAFETY: `zone` outlives the call. The C library's function leaves the
    // zone out.
    let result = unsafe { libc::syscall(libc::SYS_settimeofday, no_time, &raw const zone) };
    check(result as libc::c_int).map(drop)
}

pub fn clock() -> Clock {
    let read = |id| {
        let mut time = MaybeUninit::<libc::timespec>::zeroed();
        // SAFETY: the kernel fills in `time`, and zeroes are a valid one.
        let time = unsafe {
            libc::clock_gettime(id, time.as_mut_ptr());
            time.assume_init()
        };
        time.tv_sec as Usec * SEC + time.tv_nsec as Usec / 1000
    };
    Clock {
        monotonic: read(libc::CLOCK_MONOTONIC),
        realtime: read(libc::CLOCK_REALTIME),
    }
}

/// A descriptor that can be read whenever somebody sets the wall clock.
pub fn clock_watch() -> io::Result<OwnedFd> {
    let flags = libc::TFD_NONBLOCK | libc::TFD_CLOEXEC;
    // SAFETY: no pointers.
    let timer = owned(unsafe { libc::timerfd_create(libc::CLOCK_REALTIME, flags) })?;
    // SAFETY: zeroes are a valid one.
    let mut far: libc::itimerspec = unsafe { mem::zeroed() };
    // Some time in the 23rd century.
    far.it_value.tv_sec = 1 << 33;
    let flags = libc::TFD_TIMER_ABSTIME | libc::TFD_TIMER_CANCEL_ON_SET;
    let fd = timer.as_raw_fd();
    // SAFETY: `far` outlives the call.
    check(unsafe { libc::timerfd_settime(fd, flags, &far, std::ptr::null_mut()) })?;
    Ok(timer)
}

/// Whether the clock was set since the last call.
pub fn clock_was_set(watch: &OwnedFd) -> bool {
    let mut count = 0u64;
    // SAFETY: the kernel writes at most eight bytes.
    let read = unsafe { libc::read(watch.as_raw_fd(), (&raw mut count).cast(), 8) };
    read < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECANCELED)
}

pub struct Epoll(OwnedFd);

impl Epoll {
    pub fn new() -> io::Result<Epoll> {
        // SAFETY: no pointers.
        owned(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) }).map(Epoll)
    }

    fn control(&self, operation: i32, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        let mut event = libc::epoll_event { events, u64: token };
        // SAFETY: `event` outlives the call.
        check(unsafe { libc::epoll_ctl(self.0.as_raw_fd(), operation, fd, &mut event) }).map(drop)
    }

    pub fn add(&self, fd: &impl AsRawFd, events: i32, token: u64) -> io::Result<()> {
        self.control(libc::EPOLL_CTL_ADD, fd.as_raw_fd(), events as u32, token)
    }

    pub fn modify(&self, fd: &impl AsRawFd, events: i32, token: u64) -> io::Result<()> {
        self.control(libc::EPOLL_CTL_MOD, fd.as_raw_fd(), events as u32, token)
    }

    pub fn remove(&self, fd: &impl AsRawFd) {
        // It fails only for a descriptor that is not there.
        let _ = self.control(libc::EPOLL_CTL_DEL, fd.as_raw_fd(), 0, 0);
    }

    /// Waits for events, or until `timeout` milliseconds have passed if it is
    /// not negative. Gives `(token, events)`.
    pub fn wait(&self, timeout: i32) -> Vec<(u64, u32)> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
        // SAFETY: the kernel writes at most as many events as there is room
        // for.
        let count = unsafe {
            libc::epoll_wait(
                self.0.as_raw_fd(),
                events.as_mut_ptr(),
                events.len() as i32,
                timeout,
            )
        };
        events[..usize::try_from(count).unwrap_or(0)]
            .iter()
            .map(|event| (event.u64, event.events))
            .collect()
    }
}

fn signal_set(signals: &[i32]) -> libc::sigset_t {
    let mut set = MaybeUninit::<libc::sigset_t>::zeroed();
    // SAFETY: `sigemptyset` makes `set` valid, and adding keeps it so.
    unsafe {
        libc::sigemptyset(set.as_mut_ptr());
        for signal in signals {
            libc::sigaddset(set.as_mut_ptr(), *signal);
        }
        set.assume_init()
    }
}

/// Blocks `signals` and returns a descriptor that reads them.
pub fn signal_descriptor(signals: &[i32]) -> io::Result<OwnedFd> {
    let set = signal_set(signals);
    let flags = libc::SFD_CLOEXEC | libc::SFD_NONBLOCK;
    // SAFETY: `set` outlives the calls.
    unsafe {
        check(libc::sigprocmask(
            libc::SIG_BLOCK,
            &set,
            std::ptr::null_mut(),
        ))?;
        owned(libc::signalfd(-1, &set, flags))
    }
}

/// Whether whoever started this program ignores SIGPIPE, as services do by
/// default. The standard library ignores it before `main`.
static IGNORES_PIPE: AtomicBool = AtomicBool::new(false);

// What is in this section runs before the standard library starts.
#[used]
#[link_section = ".init_array"]
static NOTE_PIPE: extern "C" fn() = note_pipe;

extern "C" fn note_pipe() {
    let mut action = MaybeUninit::<libc::sigaction>::zeroed();
    // SAFETY: with no new action the call only writes the present one, and
    // all zeros are a valid one too.
    let action = unsafe {
        libc::sigaction(libc::SIGPIPE, std::ptr::null(), action.as_mut_ptr());
        action.assume_init()
    };
    IGNORES_PIPE.store(action.sa_sigaction == libc::SIG_IGN, Ordering::Relaxed);
}

/// Has `command` handle SIGPIPE as whoever started this program does. The
/// standard library gives it the default.
pub fn pass_on_pipe(command: &mut Command) -> &mut Command {
    if IGNORES_PIPE.load(Ordering::Relaxed) {
        // SAFETY: `signal` may be called between fork and exec.
        unsafe {
            command.pre_exec(|| {
                libc::signal(libc::SIGPIPE, libc::SIG_IGN);
                Ok(())
            });
        }
    }
    command
}

/// Gives every signal its default handling and unblocks all, as a program
/// expects them to be.
pub fn reset_signals(ignore_pipe: bool) {
    for signal in 1..=64 {
        let ignored = ignore_pipe && signal == libc::SIGPIPE;
        let action = if ignored {
            libc::SIG_IGN
        } else {
            libc::SIG_DFL
        };
        // SAFETY: neither action runs code. Signals that cannot be set, such
        // as SIGKILL, have the default already.
        unsafe { libc::signal(signal, action) };
    }
    let none = signal_set(&[]);
    // SAFETY: `none` outlives the call.
    unsafe { libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut()) };
}

/// The signals waiting on a descriptor of [`signal_descriptor`].
pub fn read_signals(fd: &OwnedFd) -> Vec<i32> {
    let mut signals = Vec::new();
    let mut info = MaybeUninit::<libc::signalfd_siginfo>::zeroed();
    let size = mem::size_of::<libc::signalfd_siginfo>();
    // SAFETY: the kernel writes no more than `size` bytes, and a `siginfo`
    // holds only numbers.
    while unsafe { libc::read(fd.as_raw_fd(), info.as_mut_ptr().cast(), size) } == size as isize {
        signals.push(unsafe { info.assume_init() }.ssi_signo as i32);
    }
    signals
}

/// A child that has ended, if there is one.
pub fn reap() -> Option<(Pid, Exit)> {
    let mut status = 0;
    // SAFETY: `status` outlives the call.
    let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
    (pid > 0).then(|| (pid, exit_of(status)))
}

pub fn mount(
    what: &str,
    place: &str,
    kind: &str,
    flags: libc::c_ulong,
    data: &str,
) -> io::Result<()> {
    let [what, place, kind, data] = [what, place, kind, data].map(c_string);
    // SAFETY: the strings outlive the call.
    check(unsafe {
        libc::mount(
            what.as_ptr(),
            place.as_ptr(),
            kind.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    })
    .map(drop)
}

pub fn swapon(what: &str, flags: u32) -> io::Result<()> {
    let what = c_string(what);
    // SAFETY: the path outlives the call.
    check(unsafe { libc::swapon(what.as_ptr(), flags as i32) }).map(drop)
}

pub fn swapoff(what: &str) -> io::Result<()> {
    let what = c_string(what);
    // SAFETY: the path outlives the call.
    check(unsafe { libc::swapoff(what.as_ptr()) }).map(drop)
}

pub fn unmount(place: &str, flags: i32) -> io::Result<()> {
    let place = c_string(place);
    // SAFETY: `place` outlives the call.
    check(unsafe { libc::umount2(place.as_ptr(), flags) }).map(drop)
}

/// Closes everything above the standard streams but `kept`. The manager can
/// have more open than the process may, which could then open nothing.
///
/// # Safety
/// The caller must never use or drop the Rust owners of other descriptors.
pub unsafe fn close_others(mut kept: Vec<RawFd>) -> io::Result<()> {
    kept.retain(|&fd| fd > 2);
    kept.sort_unstable();
    kept.dedup();
    let mut first = 3;
    let ends = kept.iter().map(|&fd| fd as u32).chain([u32::MAX]);
    for end in ends {
        // The last descriptor to close, which is none next to a kept one.
        let last = if end == u32::MAX { end } else { end - 1 };
        if first <= last {
            // SAFETY: the caller gives these up.
            check(unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) as i32 })?;
        }
        first = end.saturating_add(1);
    }
    Ok(())
}

/// Does `work` in a child, for what this process must not wait for. The child
/// has the standard streams and `kept`. A copy of any other descriptor would
/// keep its file open, and in the epoll set, once this process closes it.
///
/// # Safety
/// This process must have one thread, and `work` must neither use nor drop
/// the owner of a descriptor that is not in `kept`.
pub unsafe fn aside(kept: Vec<RawFd>, work: impl FnOnce()) -> io::Result<Pid> {
    // SAFETY: the caller has one thread, so the child may do anything.
    let pid = check(unsafe { libc::fork() })?;
    if pid != 0 {
        return Ok(pid);
    }
    // The manager's own hook never returns.
    // SAFETY: ends the child without running what its parent registered.
    std::panic::set_hook(Box::new(|_| unsafe { libc::_exit(1) }));
    // SAFETY: the caller gives the others up.
    let closed = unsafe { close_others(kept) }.is_ok();
    if closed {
        work();
    }
    // SAFETY: as above.
    unsafe { libc::_exit(i32::from(!closed)) }
}

/// Two connected Unix sockets, closed on exec.
pub fn socket_pair(kind: i32) -> io::Result<(OwnedFd, OwnedFd)> {
    let mut pair = [-1; 2];
    // SAFETY: the kernel writes two descriptors, which nobody else owns.
    unsafe {
        check(libc::socketpair(
            libc::AF_UNIX,
            kind | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        ))?;
        Ok((OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])))
    }
}

/// Whether a byte comes out of a pipe before its end.
pub fn receive_byte(pipe: &OwnedFd) -> bool {
    let mut byte = 0u8;
    // SAFETY: the kernel writes at most the one byte.
    unsafe { libc::read(pipe.as_raw_fd(), (&raw mut byte).cast(), 1) == 1 }
}

pub fn set_option(fd: &impl AsRawFd, level: i32, option: i32, value: i32) -> io::Result<()> {
    // SAFETY: `value` outlives the call, and its size is the one given.
    check(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            option,
            (&raw const value).cast(),
            mem::size_of::<i32>() as libc::socklen_t,
        )
    })
    .map(drop)
}

/// Has a socket send and receive through one network interface only.
pub fn bind_to_interface(fd: &impl AsRawFd, name: &str) -> io::Result<()> {
    // SAFETY: `name` outlives the call, and its size is the one given.
    check(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.len() as libc::socklen_t,
        )
    })
    .map(drop)
}

fn status_flags(fd: RawFd) -> io::Result<i32> {
    // SAFETY: F_GETFL takes only the descriptor.
    check(unsafe { libc::fcntl(fd, libc::F_GETFL) })
}

pub fn stream_access(fd: &OwnedFd, write: bool) -> bool {
    let Ok(flags) = status_flags(fd.as_raw_fd()) else {
        return false;
    };
    let mode = flags & libc::O_ACCMODE;
    let wanted = if write {
        libc::O_WRONLY
    } else {
        libc::O_RDONLY
    };
    flags & libc::O_PATH == 0
        && (flags & libc::O_DIRECTORY == 0 || flags & libc::O_TMPFILE == libc::O_TMPFILE)
        && (mode == libc::O_RDWR || mode == wanted)
}

/// Whether both descriptors are of one open file, as `dup` makes them.
pub fn is_same_file(one: &impl AsRawFd, other: &impl AsRawFd) -> bool {
    // Not among the constants of `libc`.
    const F_DUPFD_QUERY: i32 = 1027;
    // SAFETY: it only compares what the descriptors stand for.
    unsafe { libc::fcntl(one.as_raw_fd(), F_DUPFD_QUERY, other.as_raw_fd()) == 1 }
}

pub fn set_non_blocking(fd: RawFd, on: bool) -> io::Result<()> {
    let flags = status_flags(fd)?;
    let wanted = match on {
        true => flags | libc::O_NONBLOCK,
        false => flags & !libc::O_NONBLOCK,
    };
    // SAFETY: F_SETFL takes an integer argument.
    check(unsafe { libc::fcntl(fd, libc::F_SETFL, wanted) }).map(drop)
}

pub use unit::journal::Sender;

pub struct Message {
    pub length: usize,
    pub truncated: bool,
    pub source: SourceTime,
    pub sender: Option<Sender>,
    pub descriptors: Vec<OwnedFd>,
}

/// Room for the credentials and the descriptors of a message.
const CONTROL: usize = 1280;

#[repr(C, align(8))]
struct Control([u8; CONTROL]);

/// Receives a message without waiting. The socket has `SO_PASSCRED` set for
/// the sender to be known.
pub fn receive(socket: &impl AsRawFd, buffer: &mut [u8]) -> io::Result<Message> {
    let mut control = Control([0; CONTROL]);
    let mut part = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    // SAFETY: zeroes are a valid `msghdr`.
    let mut header: libc::msghdr = unsafe { mem::zeroed() };
    header.msg_iov = &mut part;
    header.msg_iovlen = 1;
    header.msg_control = control.0.as_mut_ptr().cast();
    header.msg_controllen = CONTROL as _;
    let flags = libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC;
    // SAFETY: the header points at buffers of the sizes it gives.
    let length = retry(|| {
        let length = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut header, flags) };
        usize::try_from(length).map_err(|_| io::Error::last_os_error())
    })?;
    let mut message = Message {
        length,
        source: SourceTime::Unknown,
        truncated: header.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0,
        sender: None,
        descriptors: Vec::new(),
    };
    // SAFETY: the kernel wrote the control messages, and the macros stay
    // within the length it gave. Descriptors among them are new and ours.
    unsafe {
        let mut next = libc::CMSG_FIRSTHDR(&header);
        while !next.is_null() {
            let data = libc::CMSG_DATA(next);
            match ((*next).cmsg_level, (*next).cmsg_type) {
                (libc::SOL_SOCKET, libc::SCM_TIMESTAMP)
                    if (*next).cmsg_len as usize
                        >= libc::CMSG_LEN(mem::size_of::<libc::timeval>() as _) as usize =>
                {
                    let time = data.cast::<libc::timeval>().read_unaligned();
                    if (0..1_000_000).contains(&time.tv_usec) {
                        let stamp = (time.tv_sec as i128) * i128::from(SEC) + time.tv_usec as i128;
                        if (1..1 << 55).contains(&stamp) {
                            message.source = SourceTime::Socket(stamp as Usec);
                        }
                    }
                }
                (libc::SOL_SOCKET, libc::SCM_CREDENTIALS) => {
                    let sender = data.cast::<libc::ucred>().read_unaligned();
                    message.sender = Some(Sender {
                        pid: sender.pid,
                        uid: sender.uid,
                        gid: sender.gid,
                    });
                }
                (libc::SOL_SOCKET, libc::SCM_RIGHTS) => {
                    let bytes = (*next).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    for index in 0..bytes / mem::size_of::<RawFd>() {
                        let fd = data.cast::<RawFd>().add(index).read_unaligned();
                        message.descriptors.push(OwnedFd::from_raw_fd(fd));
                    }
                }
                _ => {}
            }
            next = libc::CMSG_NXTHDR(&header, next);
        }
    }
    Ok(message)
}

/// Who is at the other end of a connection.
pub fn peer(socket: &impl AsRawFd) -> io::Result<Sender> {
    let mut sender = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the kernel writes at most `size` bytes of a structure of
    // numbers.
    check(unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut sender).cast(),
            &mut size,
        )
    })?;
    Ok(Sender {
        pid: sender.pid,
        uid: sender.uid,
        gid: sender.gid,
    })
}

/// Supplementary groups held when the peer connected. The peer may have
/// exited or changed credentials by the time the request arrives.
pub fn peer_groups(socket: &impl AsRawFd) -> io::Result<Vec<libc::gid_t>> {
    let mut groups = vec![0; 16];
    loop {
        let mut size = mem::size_of_val(groups.as_slice()) as libc::socklen_t;
        // SAFETY: the buffer holds `size` bytes of group IDs.
        let result = check(unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERGROUPS,
                groups.as_mut_ptr().cast(),
                &mut size,
            )
        });
        let count = size as usize / mem::size_of::<libc::gid_t>();
        match result {
            Err(error) if error.raw_os_error() == Some(libc::ERANGE) && count > groups.len() => {
                groups.resize(count, 0);
            }
            Err(error) => return Err(error),
            Ok(_) => {
                groups.truncate(count);
                return Ok(groups);
            }
        }
    }
}

/// Accepts a connection that does not block, if one is there.
pub fn accept(socket: &impl AsRawFd, flags: i32) -> io::Result<OwnedFd> {
    retry(|| {
        // SAFETY: no address is asked for.
        owned(unsafe {
            libc::accept4(
                socket.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                flags | libc::SOCK_CLOEXEC,
            )
        })
    })
}

/// Whether a connection was not taken for want of descriptors or memory. It
/// waits on, and its listener stays ready.
pub fn is_exhausted(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

/// How many descriptors the manager may have. What users make it open has
/// limits of its own.
const FILES: libc::rlim_t = 512 << 10;

/// The descriptor limits that the manager began with, once they are raised.
static GIVEN_FILES: OnceLock<libc::rlimit> = OnceLock::new();

fn set_file_limit(limit: &libc::rlimit) -> io::Result<()> {
    // SAFETY: `limit` outlives the call.
    check(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, limit) }).map(drop)
}

/// Lets the manager have more descriptors than a program gets.
pub fn raise_file_limit() -> io::Result<()> {
    let mut given = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `given` outlives the call.
    check(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut given) })?;
    let given = *GIVEN_FILES.get_or_init(|| given);
    let most = given.rlim_max.max(FILES);
    let all = |most| libc::rlimit {
        rlim_cur: most,
        rlim_max: most,
    };
    set_file_limit(&all(most)).or_else(|_| set_file_limit(&all(given.rlim_max)))
}

/// The soft and hard value of each resource limit of this process.
pub fn limits() -> InheritedLimits {
    std::array::from_fn(|resource| {
        let mut limit = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        // SAFETY: `limit` outlives the call.
        unsafe { libc::getrlimit(resource as _, &mut limit) };
        (limit.rlim_cur, limit.rlim_max)
    })
}

/// Gives a child the descriptor limits that systemd's generators have: at most
/// 1024 open files, with room up to what the manager takes for itself. It is
/// the same before and after the manager takes that.
pub fn lower_file_limit() -> io::Result<()> {
    raise_file_limit()?;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` outlives the call.
    check(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) })?;
    limit.rlim_cur = limit.rlim_cur.min(1024);
    set_file_limit(&limit)
}

/// Has the programs that this process becomes keep none of the descriptors
/// but the three standard ones.
pub fn keep_standard_descriptors() -> io::Result<()> {
    // SAFETY: no pointers.
    let result = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    check(result as i32).map(drop)
}

/// Gives a child the limits that the manager began with.
pub fn restore_file_limit() -> io::Result<()> {
    GIVEN_FILES.get().map_or(Ok(()), set_file_limit)
}

/// The number of the mount that `path` leads into.
pub fn mount_id(path: &CStr) -> Option<u64> {
    const MOUNT: u32 = 0x1000;
    let mut stat = MaybeUninit::<abi::Statx>::zeroed();
    // SAFETY: statx writes a complete fixed-size struct on success.
    unsafe {
        if libc::syscall(
            libc::SYS_statx,
            libc::AT_FDCWD,
            path.as_ptr(),
            0,
            MOUNT,
            stat.as_mut_ptr(),
        ) != 0
        {
            return None;
        }
        let stat = stat.assume_init();
        (stat.stx_mask & MOUNT != 0).then_some(stat.stx_mnt_id)
    }
}

/// The shell pattern's matches in the filesystem, sorted.
pub fn glob(pattern: &str) -> Vec<String> {
    let pattern = c_string(pattern);
    let mut found = MaybeUninit::<libc::glob_t>::zeroed();
    // SAFETY: `glob` fills in `found`, whose paths are C strings until
    // `globfree`.
    unsafe {
        let result = libc::glob(pattern.as_ptr(), 0, None, found.as_mut_ptr());
        let mut found = found.assume_init();
        let count = if result == 0 { found.gl_pathc } else { 0 };
        let paths = (0..count)
            .map(|index| {
                let path = CStr::from_ptr(*found.gl_pathv.add(index));
                path.to_string_lossy().into_owned()
            })
            .collect();
        libc::globfree(&mut found);
        paths
    }
}

pub fn hostname() -> String {
    let mut name = [0u8; 256];
    // SAFETY: the length is that of `name`, whose last byte stays NUL.
    unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len() - 1) };
    let end = name.iter().position(|byte| *byte == 0).unwrap_or(0);
    String::from_utf8_lossy(&name[..end]).into_owned()
}

/// Keep the private socket owner-only from the moment it is bound. PID 1
/// runs on one thread, so no other creation can see this mask.
pub fn private_listener(bind: impl FnOnce() -> io::Result<OwnedFd>) -> io::Result<OwnedFd> {
    listener_with_umask(0o177, bind)
}

/// Bind a world-accessible stream socket (mode 0666) before listening so
/// unprivileged daemons such as `systemd-oomd` can connect immediately.
pub fn public_listener(bind: impl FnOnce() -> io::Result<OwnedFd>) -> io::Result<OwnedFd> {
    listener_with_umask(0o111, bind)
}

fn listener_with_umask(
    mask: libc::mode_t,
    bind: impl FnOnce() -> io::Result<OwnedFd>,
) -> io::Result<OwnedFd> {
    // SAFETY: umask takes only permission bits.
    let old = unsafe { libc::umask(mask) };
    let socket = bind();
    // SAFETY: restore the previous mask even if bind failed.
    unsafe { libc::umask(old) };
    let socket = socket?;
    // SAFETY: the descriptor belongs to the bound socket.
    check(unsafe { libc::listen(socket.as_raw_fd(), libc::SOMAXCONN) })?;
    Ok(socket)
}

pub fn set_xattr(path: &str, name: &str, value: &[u8]) -> io::Result<()> {
    let path = c_string(path);
    let name = c_string(name);
    // SAFETY: path and name are NUL-terminated C strings, and value is valid for value.len() bytes.
    check(unsafe {
        libc::lsetxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    })
    .map(drop)
}

/// The value of an attribute of up to 32 bytes, `None` if there is none.
pub fn get_xattr(path: &str, name: &str) -> io::Result<Option<Vec<u8>>> {
    let path = c_string(path);
    let name = c_string(name);
    let mut value = [0u8; 32];
    // SAFETY: path and name are NUL-terminated C strings, and value takes value.len() bytes.
    let size = unsafe {
        libc::lgetxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    match usize::try_from(size) {
        Ok(size) => Ok(Some(value[..size.min(value.len())].to_vec())),
        Err(_) => match io::Error::last_os_error() {
            error if error.raw_os_error() == Some(libc::ENODATA) => Ok(None),
            error => Err(error),
        },
    }
}

pub fn remove_xattr(path: &str, name: &str) -> io::Result<()> {
    let path = c_string(path);
    let name = c_string(name);
    // SAFETY: path and name are NUL-terminated C strings.
    check(unsafe { libc::lremovexattr(path.as_ptr(), name.as_ptr()) }).map(drop)
}

/// Open one directory component without following a link. Keep its
/// descriptor through the next lookup, even if the directory is renamed.
pub fn directory_at(parent: &impl AsRawFd, name: &str, create: bool) -> io::Result<OwnedFd> {
    let fd = parent.as_raw_fd();
    let name = c_string(name);
    if create {
        // SAFETY: name is a live C string and parent owns fd.
        let result = check(unsafe { libc::mkdirat(fd, name.as_ptr(), 0o755) });
        if let Err(e) = result {
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
    }
    let flags = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: name and fd remain live and no mode is needed without O_CREAT.
    owned(unsafe { libc::openat(fd, name.as_ptr(), flags) })
}

/// Replace a file in a pinned directory. Never open the destination for
/// writing, since even a regular file might be linked elsewhere.
pub fn replace_at(parent: &impl AsRawFd, name: &str, text: &str) -> io::Result<()> {
    use std::io::Write;
    let fd = parent.as_raw_fd();
    let name = c_string(name);
    let temp = c_string(&format!(".#unit-{}", clock().monotonic));
    let flags = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC;
    // SAFETY: temp is a live C string, fd is borrowed, and O_CREAT has a mode.
    let file = owned(unsafe { libc::openat(fd, temp.as_ptr(), flags, 0o644) })?;
    let result = std::fs::File::from(file)
        .write_all(text.as_bytes())
        .and_then(|()| {
            // SAFETY: both names and the directory descriptor live through renameat.
            check(unsafe { libc::renameat(fd, temp.as_ptr(), fd, name.as_ptr()) }).map(drop)
        });
    if result.is_err() {
        // SAFETY: temp is a live C string and fd is still borrowed.
        unsafe { libc::unlinkat(fd, temp.as_ptr(), 0) };
    }
    result
}

pub fn remove_at(parent: &impl AsRawFd, name: &str, directory: bool) -> io::Result<()> {
    let name = c_string(name);
    let flags = if directory { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: name and the borrowed directory stay live for unlinkat.
    check(unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) }).map(drop)
}

/// The daemon may have gone away while its socket is still listening.
/// Never wait for a place on the accept queue.
pub fn system_bus() -> io::Result<std::os::unix::net::UnixStream> {
    let flags = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    // SAFETY: socket takes no pointers.
    let fd = owned(unsafe { libc::socket(libc::AF_UNIX, flags, 0) })?;
    // SAFETY: zeroes initialize the unused part and terminate the path.
    let mut address: libc::sockaddr_un = unsafe { mem::zeroed() };
    address.sun_family = libc::AF_UNIX as _;
    let path = b"/run/dbus/system_bus_socket";
    for (slot, &byte) in address.sun_path.iter_mut().zip(path) {
        *slot = byte as _;
    }
    let len = mem::offset_of!(libc::sockaddr_un, sun_path) + path.len() + 1;
    // SAFETY: the initialized address covers len bytes and lives through connect.
    let result = unsafe { libc::connect(fd.as_raw_fd(), (&raw const address).cast(), len as _) };
    if let Err(error) = check(result) {
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
    }
    Ok(fd.into())
}

/// Claims ownership of a descriptor inherited across `execve` and restores
/// `FD_CLOEXEC` on it. Fails with `EBADF` if `fd` is not open.
pub fn inherited_fd(fd: RawFd) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    set_cloexec(fd, true)?;
    // SAFETY: `set_cloexec` confirmed `fd` is open, and this process inherited
    // sole ownership of the descriptor from the handoff.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Creates an anonymous in-memory file with `MFD_CLOEXEC`.
pub fn memfd(name: &str) -> io::Result<OwnedFd> {
    let name = c_string(name);
    // SAFETY: `name` is a live NUL-terminated string.
    owned(unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) })
}

/// Returns the calling process's current supplementary group IDs.
pub fn getgroups() -> io::Result<Vec<u32>> {
    loop {
        // SAFETY: passing size 0 queries the group count without dereferencing
        // the pointer.
        let count = check(unsafe { libc::getgroups(0, std::ptr::null_mut()) })? as usize;
        if count == 0 {
            return Ok(Vec::new());
        }
        let mut groups = vec![0u32; count];
        // SAFETY: `groups` holds room for `count` `gid_t` values.
        match check(unsafe { libc::getgroups(count as libc::c_int, groups.as_mut_ptr()) }) {
            Ok(read) => {
                groups.truncate(read as usize);
                return Ok(groups);
            }
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => continue,
            Err(error) => return Err(error),
        }
    }
}

/// Returns the bitmask of ambient capabilities currently raised on this process.
pub fn ambient_capabilities() -> u64 {
    let mut mask = 0u64;
    for bit in 0..64u64 {
        // SAFETY: `PR_CAP_AMBIENT_IS_SET` takes only integer capability arguments.
        let raised = unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_IS_SET as libc::c_ulong,
                bit as libc::c_ulong,
                0u64,
                0u64,
            )
        };
        if raised == 1 {
            mask |= 1u64 << bit;
        }
    }
    mask
}

/// Has the kernel send this process `SIGINT` for Ctrl-Alt-Del, or restart the
/// machine at once, as it does unless told.
pub fn hear_ctrl_alt_del(hear: bool) -> io::Result<()> {
    let command = match hear {
        true => libc::RB_DISABLE_CAD,
        false => libc::RB_ENABLE_CAD,
    };
    // SAFETY: no pointers.
    check(unsafe { libc::reboot(command) }).map(drop)
}

/// Where `reboot ARG` and `systemctl --reboot-argument=` leave the word for
/// the kernel, as systemd's do.
pub const REBOOT_PARAMETER: &str = "/run/systemd/reboot-param";

/// Starts the machine again, with the word left for the kernel if there is
/// one. Returns if the kernel refuses.
pub fn restart() {
    let text = std::fs::read_to_string(REBOOT_PARAMETER).unwrap_or_default();
    let parameter = text.lines().next().filter(|line| !line.is_empty());
    if let Some(parameter) = parameter.and_then(|line| CString::new(line).ok()) {
        // SAFETY: the pointer is of a string that outlives the call.
        unsafe {
            libc::syscall(
                libc::SYS_reboot,
                libc::LINUX_REBOOT_MAGIC1,
                libc::LINUX_REBOOT_MAGIC2,
                libc::LINUX_REBOOT_CMD_RESTART2,
                parameter.as_ptr(),
            )
        };
    }
    // SAFETY: no pointers.
    unsafe { libc::reboot(libc::RB_AUTOBOOT) };
}
