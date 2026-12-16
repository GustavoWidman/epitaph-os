//! `mq_open` and the calls on POSIX message queues.

use alloc::sync::Arc;

use abi::{AtFlags, Errno, MqAttr, OpenFlags, Sigevent, Signal, AT_FDCWD};
use cred::Cred;
use vfs::{Access, AccessMode, Caller, FsContext, OpenFile};

use super::{time::read_duration, with_caller, Result};
use crate::{
    fs::vfs,
    ipc::{
        mqueue::{How, Letter, Queue, Told, COOKIE},
        Namespace,
    },
    netdev::netlink::NetlinkSocket,
    process::{current, signal},
    time::wall::Deadline,
    uaccess,
};

const SIGEV_SIGNAL: i32 = 0;
const SIGEV_NONE: i32 = 1;
const SIGEV_THREAD: i32 = 2;

/// The `si_code` of a signal that tells of a message.
const SI_MESGQ: i32 = -3;

/// Runs `f` for a caller who is in the directory of the queues of
/// `namespace`.
fn in_queues<R>(namespace: &Namespace, f: impl FnOnce(&Caller) -> Result<R>) -> Result<R> {
    with_caller(|caller| {
        let fs = FsContext::new(namespace.queues_root().clone());
        f(&Caller { fs: &fs, ..*caller })
    })
}

/// The name of a queue: that of a file in the one directory.
fn read_name(address: u64) -> Result<alloc::vec::Vec<u8>> {
    let name = super::read_path(address)?;
    match &name[..] {
        b"" => Err(Errno::ENOENT),
        b"." | b".." => Err(Errno::EACCES),
        name if name.contains(&b'/') => Err(Errno::EACCES),
        _ => Ok(name.into()),
    }
}

pub fn mq_open(name: u64, flags: u32, mode: u32, attr: u64) -> Result {
    let attr: Option<MqAttr> = match attr {
        0 => None,
        attr => Some(uaccess::read(attr)?),
    };
    let name = read_name(name)?;
    let flags = OpenFlags(flags);
    let namespace = Namespace::current();
    let umask = current().thread().fs().umask();
    let fd = in_queues(&namespace, |caller| {
        caller.files.check_room()?;
        let creates = flags.contains(OpenFlags::O_CREAT);
        let at = loop {
            match vfs().lookup(caller, AT_FDCWD, &name, AtFlags::empty()) {
                Ok(_) if creates && flags.contains(OpenFlags::O_EXCL) => {
                    return Err(Errno::EEXIST);
                }
                Ok(at) => {
                    at.access(caller.cred, wanted(flags)?)?;
                    break at;
                }
                Err(Errno::ENOENT) if creates => {}
                Err(err) => return Err(err),
            }
            let root = namespace.queues_root();
            root.access(caller.cred, Access::WRITE | Access::EXEC)?;
            let perm = mode & 0o7777 & !umask;
            let queues = &namespace.mqueue;
            match queues.create(&name, perm, caller.cred, attr.as_ref()) {
                Ok(_) => queues.created(&name),
                // Somebody else made it since, unless it was to be new.
                Err(Errno::EEXIST) if !flags.contains(OpenFlags::O_EXCL) => continue,
                Err(err) => return Err(err),
            }
            match vfs().lookup(caller, AT_FDCWD, &name, AtFlags::empty()) {
                Ok(at) => break at,
                Err(Errno::ENOENT) => {}
                Err(err) => return Err(err),
            }
        };
        caller
            .files
            .insert(OpenFile::of_kernel(at, caller.cred, flags)?, true)
    })?;
    Ok(fd as u64)
}

/// The access to a queue that `flags` ask for.
fn wanted(flags: OpenFlags) -> Result<Access> {
    Ok(match AccessMode::from_flags(flags)? {
        AccessMode::Read => Access::READ,
        AccessMode::Write => Access::WRITE,
        AccessMode::ReadWrite => Access::READ | Access::WRITE,
    })
}

pub fn mq_unlink(name: u64) -> Result {
    let name = read_name(name)?;
    let namespace = Namespace::current();
    in_queues(&namespace, |caller| {
        // No Landlock domain keeps a program from removing a queue by its
        // name.
        let cred = Cred {
            domain: None,
            ..Cred::clone(caller.cred)
        };
        let caller = Caller {
            cred: &Arc::new(cred),
            ..*caller
        };
        vfs().unlinkat(&caller, AT_FDCWD, &name, AtFlags::empty())
    })?;
    Ok(0)
}

/// The time on the wall clock that a wait ends at, for which `address` may
/// have none.
fn deadline(address: u64) -> Result<Deadline> {
    match address {
        0 => Ok(Deadline::Never),
        address => Ok(Deadline::Wall(read_duration(address)?)),
    }
}

fn file(fd: i32) -> Result<Arc<OpenFile>> {
    current().thread().files().get(fd)
}

pub fn mq_timedsend(fd: i32, data: u64, len: u64, priority: u32, timeout: u64) -> Result {
    let deadline = deadline(timeout)?;
    if priority >= ::ipc::mq::PRIORITIES {
        return Err(Errno::EINVAL);
    }
    let file = file(fd)?;
    let queue = Queue::of(&file)?;
    if !file.access().is_some_and(AccessMode::writable) {
        return Err(Errno::EBADF);
    }
    if len > queue.room().size {
        return Err(Errno::EMSGSIZE);
    }
    let data = uaccess::read_vec(data, len as usize)?;
    queue.send(&file, Letter { priority, data }, deadline)?;
    Ok(0)
}

pub fn mq_timedreceive(fd: i32, buf: u64, len: u64, priority: u64, timeout: u64) -> Result {
    let deadline = deadline(timeout)?;
    let file = file(fd)?;
    let queue = Queue::of(&file)?;
    if !file.access().is_some_and(AccessMode::readable) {
        return Err(Errno::EBADF);
    }
    if len < queue.room().size {
        return Err(Errno::EMSGSIZE);
    }
    let letter = queue.receive(&file, deadline)?;
    if priority != 0 {
        uaccess::write(priority, &letter.priority)?;
    }
    uaccess::copy_to_user(buf, &letter.data)?;
    Ok(letter.data.len() as u64)
}

/// What `event` asks for.
fn notification(event: &Sigevent) -> Result<How> {
    match event.sigev_notify {
        SIGEV_NONE => Ok(How::Nothing),
        SIGEV_SIGNAL => {
            let number = event.sigev_signo as u32;
            if number != 0 && !signal::valid(number) {
                return Err(Errno::EINVAL);
            }
            let mut info = signal::info(Signal(number), SI_MESGQ);
            info._sifields[1] = event.sigev_value;
            Ok(How::Signal(info))
        }
        SIGEV_THREAD => {
            let mut cookie = [0; COOKIE];
            uaccess::copy_from_user(event.sigev_value, &mut cookie)?;
            let socket = file(event.sigev_signo)?;
            let socket = socket.ops_as::<NetlinkSocket>().ok_or(Errno::EINVAL)?;
            Ok(How::Cookie(socket, cookie))
        }
        _ => Err(Errno::EINVAL),
    }
}

pub fn mq_notify(fd: i32, event: u64) -> Result {
    let how = match event {
        0 => None,
        event => Some(notification(&uaccess::read(event)?)?),
    };
    let file = file(fd)?;
    let queue = Queue::of(&file)?;
    let Some(how) = how else {
        queue.unwatch();
        return Ok(0);
    };
    let files = current().thread().files();
    crate::fs::watch_closes(&files);
    queue.watch(Told::new(how))?;
    // Another thread may have closed the descriptor meanwhile, before there
    // was anything to give up with it.
    let still_open = files.get(fd).is_ok_and(|now| Arc::ptr_eq(&now, &file));
    if !still_open {
        queue.unwatch();
        return Err(Errno::EBADF);
    }
    Ok(0)
}

pub fn mq_getsetattr(fd: i32, new: u64, old: u64) -> Result {
    let new: Option<MqAttr> = match new {
        0 => None,
        new => Some(uaccess::read(new)?),
    };
    let allowed = i64::from(OpenFlags::O_NONBLOCK.0);
    if new.is_some_and(|new| new.mq_flags & !allowed != 0) {
        return Err(Errno::EINVAL);
    }
    let file = file(fd)?;
    let was = Queue::of(&file)?.attr(&file);
    if let Some(new) = new {
        let kept = file.flags().0 & !OpenFlags::O_NONBLOCK.0;
        file.set_status_flags(OpenFlags(kept | new.mq_flags as u32));
    }
    if old != 0 {
        uaccess::write(old, &was)?;
    }
    Ok(0)
}
