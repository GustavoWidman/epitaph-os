//! The only process that opens the stores. It inherits the two IDs and
//! the private socket, and no descriptors belonging to a service.
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use abi::{LandlockCreate, LandlockFs as Fs, LandlockRule};
use journal::access::Access;
use journal::config::{Config, Mode};
use journal::handoff::{Ack, Admission, Decoder, Passed, Response, FRAME};
use journal::store::{Location, Settings, Store};
use journal::WriteError;
use unit::journal::{Id, Identity};
use unit::manager::Pid;

use super::{input::Decoded, send, wait};
use crate::sys;

pub(super) fn spawn(identity: &Identity, enabled: bool) -> io::Result<(Pid, OwnedFd)> {
    let (parent, child) = sys::socket_pair(libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK)?;
    for fd in [&parent, &child] {
        sys::set_option(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, 2 * FRAME as i32)?;
        sys::set_option(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, 2 * FRAME as i32)?;
    }
    // SAFETY: the service manager is single-threaded. The child never
    // unwinds into the manager or runs destructors for inherited objects.
    let pid = sys::check(unsafe { libc::fork() })?;
    if pid != 0 {
        return Ok((pid, parent));
    }
    // Do not inherit PID 1's panic hook, which intentionally never exits.
    std::panic::set_hook(Box::new(|_| unsafe { libc::_exit(127) }));
    sys::reset_signals(false);
    let result = detach(child.as_raw_fd()).and_then(|fd| {
        let result = run(&fd, identity, enabled);
        if let Err(error) = &result {
            let code = error.raw_os_error().unwrap_or(libc::EIO);
            let _ = send(&fd, &Response::Closed(code).encode());
        }
        result
    });
    // SAFETY: end the child without returning through the parent's stack.
    unsafe {
        libc::_exit(match result {
            Ok(()) => 0,
            Err(error) => error.raw_os_error().unwrap_or(1),
        })
    }
}

fn detach(socket: i32) -> io::Result<OwnedFd> {
    // Without a console the socket may be in a standard descriptor.
    // SAFETY: F_DUPFD_CLOEXEC takes an integer lower bound.
    let socket = sys::check(unsafe { libc::fcntl(socket, libc::F_DUPFD_CLOEXEC, 3) })?;
    let null = File::options().read(true).write(true).open("/dev/null")?;
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the socket survives at fd 3. Every other inherited fd is
    // closed or replaced. Their Rust owners never run in this process.
    unsafe {
        sys::check(libc::setsid())?;
        sys::check(libc::setrlimit(libc::RLIMIT_CORE, &core))?;
        sys::check(libc::prctl(
            libc::PR_SET_NAME,
            c"journal-writer".as_ptr(),
            0,
            0,
            0,
        ))?;
        for n in 0..3 {
            sys::check(libc::dup2(null.as_raw_fd(), n))?;
        }
        std::mem::forget(null);
        if socket != 3 {
            sys::check(libc::dup3(socket, 3, libc::O_CLOEXEC))?;
        }
        sys::check(libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 0u32) as i32)?;
        Ok(OwnedFd::from_raw_fd(3))
    }
}

/// Once config and the store are open, confine further file access to the
/// active machine directory and the kernel's UUID generator.
fn confine(machine: Id, enabled: bool) -> io::Result<()> {
    // SAFETY: keep no_new_privs even when Landlock is unavailable.
    sys::check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })?;
    match restrict_files(machine, enabled) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) => Ok(()),
        other => other,
    }
}

fn restrict_files(machine: Id, enabled: bool) -> io::Result<()> {
    // SAFETY: the version query takes no ruleset attribute.
    let version = sys::check(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u64>(),
            0usize,
            LandlockCreate::LANDLOCK_CREATE_RULESET_VERSION.0,
        ) as i32
    })?;
    let handled = Fs::v3_mask(version as u32);
    // SAFETY: version 1 of the ruleset struct consists of one u64.
    let rules = sys::owned(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &handled.0,
            std::mem::size_of::<u64>(),
            0u32,
        )
    } as i32)?;
    let allow = |path: &str, rights: Fs| -> io::Result<()> {
        let file = File::open(path)?;
        let attr = abi::LandlockPathBeneathAttr {
            allowed_access: (rights & handled).0,
            parent_fd: file.as_raw_fd(),
        };
        // SAFETY: the packed ABI struct and both descriptors remain live.
        sys::check(unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                rules.as_raw_fd(),
                LandlockRule::LANDLOCK_RULE_PATH_BENEATH.0,
                &attr,
                0u32,
            )
        } as i32)?;
        Ok(())
    };
    if enabled {
        // Read/write, enumerate, remove and create regular files, truncate.
        allow(
            &format!("/run/log/journal/{machine}"),
            Fs::LANDLOCK_ACCESS_FS_READ_FILE
                | Fs::LANDLOCK_ACCESS_FS_WRITE_FILE
                | Fs::LANDLOCK_ACCESS_FS_READ_DIR
                | Fs::LANDLOCK_ACCESS_FS_REMOVE_FILE
                | Fs::LANDLOCK_ACCESS_FS_MAKE_REG
                | Fs::LANDLOCK_ACCESS_FS_TRUNCATE,
        )?;
        allow(
            "/proc/sys/kernel/random/uuid",
            Fs::LANDLOCK_ACCESS_FS_READ_FILE,
        )?;
    }
    // SAFETY: the calling child irreversibly restricts itself.
    unsafe {
        sys::check(
            libc::syscall(libc::SYS_landlock_restrict_self, rules.as_raw_fd(), 0u32) as i32,
        )?;
    }
    Ok(())
}

fn respond(fd: &OwnedFd, result: Response) -> io::Result<()> {
    send_wait(fd, &result.encode())
}
fn send_wait(fd: &OwnedFd, data: &[u8]) -> io::Result<()> {
    loop {
        match send(fd, data) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait(fd, libc::POLLOUT, -1)?,
            other => return other,
        }
    }
}

fn errno(error: io::Error) -> i32 {
    error.raw_os_error().unwrap_or(libc::EIO)
}

fn run(fd: &OwnedFd, identity: &Identity, enabled: bool) -> io::Result<()> {
    let root = Path::new("/");
    let (config, warnings) = if enabled {
        Config::read(root, true)
    } else {
        (Config::default(), Vec::new())
    };
    respond(
        fd,
        Response::Ready(Admission {
            store: config.storage != Mode::None,
            read_kmsg: config.read_kmsg,
            console: config.forward_console,
            level: config.max_level_store,
            console_level: config.max_level_console,
            rate: config.rate,
            warnings: warnings.len() as u32,
        }),
    )?;
    for warning in warnings {
        respond(fd, Response::Warning(warning))?;
    }
    let settings = Settings {
        config,
        access: Access::read(root),
        machine: identity.machine,
        boot: identity.boot,
    };
    let mut store = if enabled {
        Store::open(
            &File::open(root)?,
            Location::Runtime,
            settings,
            sys::clock().realtime,
        )?
    } else {
        None
    };
    confine(identity.machine, store.is_some())?;
    let mut decoded: Option<Decoded> = None;
    let mut decoder = Decoder::default();
    let mut buf = vec![0; FRAME];
    loop {
        let now = sys::clock();
        let mut timeout = -1;
        if let Some(store) = &mut store {
            store.poll(now)?;
            if let Some(left) = store.wait(now) {
                timeout = left.div_ceil(1000).min(i32::MAX as u64) as i32;
            }
        }
        wait(fd, libc::POLLIN, timeout)?;
        let message = sys::receive(fd, &mut buf)?;
        if message.truncated || message.length == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let packet = &buf[..message.length];
        let side = Passed::parse(packet)?;
        if let Some(decode @ Passed::Decode { token, .. }) = side {
            if decoded.is_some() || message.descriptors.len() != 1 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let response =
                match Decoded::request(decode, message.descriptors.into_iter().next().unwrap()) {
                    Ok(input) => {
                        let next = input.projection();
                        decoded = Some(input);
                        next
                    }
                    Err(e) => Passed::Release {
                        token,
                        error: errno(e),
                    },
                };
            if matches!(response, Passed::Release { .. }) {
                decoded = None
            }
            send_wait(fd, &response.encode())?;
            continue;
        }
        if !message.descriptors.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut acks = Vec::new();
        let mut urgent = false;
        let append = |record: journal::handoff::Message<'_>| {
            let mut ack = Ack {
                sequence: record.sequence,
                published: false,
                synced: false,
                errno: 0,
            };
            if let Some(store) = &mut store {
                match store.append(
                    record.sequence,
                    record.clock,
                    record.priority,
                    record.origin,
                    record.fields.iter().copied(),
                ) {
                    Ok(done) => {
                        ack.published = true;
                        urgent |= record.priority <= 2;
                        if let Err(e) = done.maintenance {
                            ack.errno = errno(e);
                        }
                    }
                    Err(WriteError::Format(_)) => ack.errno = libc::E2BIG,
                    Err(WriteError::Io(e)) => ack.errno = errno(e),
                }
            } else {
                ack.errno = libc::ENODEV
            }
            acks.push(ack);
        };
        let closed = if let Some(decision) = side {
            let input = decoded.as_mut().ok_or(io::ErrorKind::InvalidData)?;
            input.decide(decision, identity, append)?;
            let next = input.projection();
            if matches!(next, Passed::Release { .. }) {
                decoded = None
            }
            send_wait(fd, &next.encode())?;
            false
        } else {
            decoder.receive(packet, append)?
        };
        if closed {
            let result = store
                .as_mut()
                .map_or(Ok(()), |s| s.sync(sys::clock().realtime));
            return respond(fd, Response::Closed(result.err().map_or(0, errno)));
        }
        if let Some(last) = acks.last_mut() {
            if let Some(store) = &mut store {
                let now = sys::clock().realtime;
                let result = if urgent {
                    store.sync(now)
                } else {
                    store.post_change(now)
                };
                match result {
                    Ok(()) => last.synced = urgent && last.published,
                    Err(e) => last.errno = errno(e),
                }
            }
            respond(fd, Response::Batch(acks))?;
        }
    }
}
