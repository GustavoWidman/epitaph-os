//! The only process that opens the stores. It inherits the two IDs and
//! the private socket, and no descriptors belonging to a service.
use std::cell::Cell;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use super::storage::Stores;
use abi::{LandlockCreate, LandlockFs as Fs, LandlockRule};
use journal::access::Access;
use journal::config::{Config, Mode};
use journal::handoff::{Ack, Admission, Decoder, Passed, Response, FRAME};
use journal::handoff::{Control, Operation};
use journal::store::Settings;
use journal::WriteError;
use unit::journal::{Id, Identity};
use unit::manager::Pid;

use super::{input::Decoded, send, wait};
use crate::sys;

pub(super) fn spawn(
    identity: &Identity,
    enabled: bool,
    transition: u64,
) -> io::Result<(Pid, OwnedFd)> {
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
        let result = run(&fd, identity, enabled, transition);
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
    sys::restore_file_limit()?;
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
/// active machine directory.
fn confine(machine: Id, enabled: bool, persistent: bool) -> io::Result<()> {
    // SAFETY: keep no_new_privs even when Landlock is unavailable.
    sys::check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })?;
    match restrict_files(machine, enabled, persistent) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) => Ok(()),
        other => other,
    }
}

fn restrict_files(machine: Id, enabled: bool, persistent: bool) -> io::Result<()> {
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
        let files = Fs::LANDLOCK_ACCESS_FS_READ_FILE
            | Fs::LANDLOCK_ACCESS_FS_WRITE_FILE
            | Fs::LANDLOCK_ACCESS_FS_READ_DIR
            | Fs::LANDLOCK_ACCESS_FS_REMOVE_FILE
            | Fs::LANDLOCK_ACCESS_FS_MAKE_REG
            | Fs::LANDLOCK_ACCESS_FS_TRUNCATE;
        allow(&format!("/run/log/journal/{machine}"), files)?;
        if persistent {
            allow(&format!("/var/log/journal/{machine}"), files)?;
            allow("/run/systemd/journal", Fs::LANDLOCK_ACCESS_FS_REMOVE_FILE)?;
        }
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
pub(super) fn send_wait(fd: &OwnedFd, data: &[u8]) -> io::Result<()> {
    loop {
        match send(fd, data) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait(fd, libc::POLLOUT, -1)?,
            other => return other,
        }
    }
}

pub(super) fn errno(error: io::Error) -> i32 {
    error.raw_os_error().unwrap_or(libc::EIO)
}

fn run(fd: &OwnedFd, identity: &Identity, enabled: bool, transition: u64) -> io::Result<()> {
    let root = Path::new("/");
    let (config, warnings) = if enabled {
        let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        Config::for_boot(root, &cmdline)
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
    let (mut stores, error, retained) =
        Stores::open(settings, enabled, identity.stable, transition)?;
    confine(identity.machine, stores.active.is_some(), stores.persistent)?;
    if error != 0 {
        respond(
            fd,
            Response::Warning(format!(
                "journal flush incomplete, retaining runtime history: {}",
                io::Error::from_raw_os_error(error)
            )),
        )?;
    } else if !retained.is_empty() {
        respond(
            fd,
            Response::Warning(format!(
                "journal flush left {} files in /run/log/journal/{}: {:?}",
                retained.len(),
                identity.machine,
                retained
            )),
        )?;
    }
    if stores.active.as_ref().is_some_and(|s| s.sealing_keys) {
        respond(
            fd,
            Response::Warning("journal sealing keys present, new files are unsealed".into()),
        )?;
    }
    send_wait(
        fd,
        &Control {
            stats: Default::default(),
            id: transition,
            op: Operation::Opened,
            error,
            persistent: stores.persistent,
        }
        .encode(),
    )?;
    let mut decoded: Option<Decoded> = None;
    let mut decoder = Decoder::default();
    let mut buf = vec![0; FRAME];
    let mut pending = None;
    let mut check_idle = false;
    loop {
        let now = sys::clock();
        let mut timeout = -1;
        if let Some(store) = &mut stores.active {
            if let Err(e) = store.poll(now) {
                if !stores.persistent {
                    return Err(e);
                }
                stores.fallback()?;
                send_wait(
                    fd,
                    &Control {
                        stats: Default::default(),
                        id: 0,
                        op: Operation::Opened,
                        error: errno(e),
                        persistent: false,
                    }
                    .encode(),
                )?;
            } else if let Some(left) = store.wait(now) {
                timeout = left.div_ceil(1000).min(i32::MAX as u64) as i32;
            }
        }
        let message = if let Some(message) = pending.take() {
            message
        } else {
            // Give queued input and controls precedence. One quiet
            // millisecond after traffic is enough to try preparation,
            // without a recurring timer while the writer sleeps.
            let idle = check_idle && stores.persistent && timeout != 0;
            wait(fd, libc::POLLIN, if idle { 1 } else { timeout })?;
            match sys::receive(fd, &mut buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if idle {
                        check_idle = false;
                        if let Some(store) = &mut stores.active {
                            store.idle(sys::clock().realtime);
                        }
                    }
                    continue;
                }
                other => other?,
            }
        };
        check_idle = true;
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
        if let Some(request) = Control::parse(packet)? {
            let reply = stores.control(request)?;
            send_wait(fd, &reply.encode())?;
            if reply.op == Operation::Switch && reply.error == 0 {
                // Do not let SIGCHLD overtake the switch result. The parent
                // releases the link as soon as it sees the acknowledgement.
                wait(fd, libc::POLLIN, 5000)?;
                return Ok(());
            }
            continue;
        }
        let mut acks = Vec::new();
        let mut urgent = false;
        let persistent = stores.persistent;
        // The error for which no file took a record. Those after it wait for
        // the next writer too, to stay in order.
        let unstored = Cell::new(0);
        let mut append =
            |record: journal::handoff::Message<'_>, urgent: &mut bool, acks: &mut Vec<Ack>| {
                if unstored.get() != 0 {
                    return;
                }
                let mut ack = Ack {
                    sequence: record.sequence,
                    published: false,
                    synced: false,
                    errno: 0,
                };
                let mut retry = stores.persistent;
                while let Some(store) = &mut stores.active {
                    match store.append_in_batch(
                        record.sequence,
                        record.clock,
                        record.priority,
                        record.origin,
                        record.fields.iter().copied(),
                    ) {
                        Ok(done) => {
                            ack.published = true;
                            *urgent |= record.priority <= 2;
                            if let Err(e) = done.maintenance {
                                ack.errno = errno(e);
                            }
                        }
                        Err(WriteError::Format(_)) => ack.errno = libc::E2BIG,
                        Err(WriteError::Io(e)) if retry => {
                            retry = false;
                            ack.errno = errno(e);
                            if stores.fallback().is_ok() {
                                continue;
                            }
                            return unstored.set(ack.errno);
                        }
                        Err(WriteError::Io(e)) => return unstored.set(errno(e)),
                    }
                    break;
                }
                if stores.active.is_none() {
                    ack.errno = libc::ENODEV
                }
                acks.push(ack);
            };
        let data = side.is_none();
        let closed = if let Some(decision) = side {
            let input = decoded.as_mut().ok_or(io::ErrorKind::InvalidData)?;
            input.decide(decision, identity, |r| append(r, &mut urgent, &mut acks))?;
            let next = input.projection();
            if matches!(next, Passed::Release { .. }) {
                decoded = None
            }
            send_wait(fd, &next.encode())?;
            false
        } else {
            decoder.receive(packet, |r| append(r, &mut urgent, &mut acks))?
        };
        if closed {
            let result = stores
                .active
                .as_mut()
                .map_or(Ok(()), |s| s.sync(sys::clock().realtime));
            return respond(fd, Response::Closed(result.err().map_or(0, errno)));
        }
        // Never wait for another frame. If a sync immediately follows
        // these records, one reply can carry both results. Other controls,
        // fragments and descriptors retain their place on the next turn.
        let mut sync = None;
        let mut bytes = packet.len();
        while (data || urgent)
            && unstored.get() == 0
            && !acks.is_empty()
            && acks.iter().all(|a| a.errno == 0)
        {
            let next = match sys::receive(fd, &mut buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                other => other?,
            };
            if next.truncated || next.length == 0 || !next.descriptors.is_empty() {
                pending = Some(next);
                break;
            }
            let frame = &buf[..next.length];
            if !journal::handoff::fits_batch(frame, bytes, acks.len())? {
                sync = Control::parse(frame)?.filter(|c| c.op == Operation::Sync);
                if sync.is_none() {
                    pending = Some(next);
                }
                break;
            }
            bytes += next.length;
            decoder.receive(&buf[..next.length], |r| append(r, &mut urgent, &mut acks))?;
        }
        // A maintenance error after publication must not replay the entry.
        if acks.iter().any(|a| a.published && a.errno != 0) {
            urgent = false;
            stores.fallback()?;
        }
        if let Some(last) = acks.last_mut() {
            if let Some(store) = &mut stores.active {
                let now = sys::clock().realtime;
                let result = if urgent {
                    store.sync(now)
                } else {
                    store.post_change(now)
                };
                match result {
                    Ok(()) => {
                        last.synced = urgent && last.published && persistent == stores.persistent
                    }
                    Err(e) => {
                        last.errno = errno(e);
                        stores.fallback()?;
                    }
                }
            }
            if let Some(error) = stores.active.as_mut().and_then(|s| s.take_acl_warning()) {
                respond(
                    fd,
                    Response::Warning(format!("journal ACL fallback: {error}")),
                )?;
            }
            if persistent && !stores.persistent {
                send_wait(
                    fd,
                    &Control {
                        stats: Default::default(),
                        id: 0,
                        op: Operation::Opened,
                        error: libc::EIO,
                        persistent: false,
                    }
                    .encode(),
                )?;
            }
            let sync = sync.map(|request| stores.control(request)).transpose()?;
            let now = sys::clock().monotonic;
            let room = stores.active.as_mut().map_or(0, |store| store.room(now));
            respond(fd, Response::Batch { acks, sync, room })?;
        }
        if unstored.get() != 0 {
            respond(fd, Response::Unstored(unstored.get()))?;
            // PID 1 kills this process once it has read that. The link has to
            // last until then: with anything unread in it as it closes, Linux
            // gives the other end ECONNRESET before what is in its queue.
            loop {
                match sys::receive(fd, &mut buf) {
                    Ok(message) if message.length == 0 => {
                        return Err(io::Error::from_raw_os_error(unstored.get()))
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait(fd, libc::POLLIN, -1)?,
                    other => drop(other?),
                }
            }
        }
    }
}
