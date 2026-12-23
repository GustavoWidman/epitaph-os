//! `/dev/autofs`: how a daemon answers, takes over from another and looks
//! after its mounts.

use ::autofs::{
    control::{Command, Control as Header, SIZE},
    PROTOCOL, SUBPROTOCOL,
};
use abi::{AtFlags, Errno, OpenFlags, AT_FDCWD};
use cred::Capability;
use vfs::{FileOps, OpenFile, Path, PollEvents, Result};

use super::{autofs, Shared, ROOT};
use crate::{
    dev::mem,
    fs::vfs,
    process::{self, current, with_files},
    syscall::{attr::magic_of, with_caller},
    uaccess,
};

/// The character device.
pub struct Control;

impl FileOps for Control {
    fn read(&self, _: &OpenFile, _: &mut [u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _: &OpenFile, _: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _: &OpenFile) -> PollEvents {
        mem::ALWAYS_READY
    }

    fn ioctl(&self, _: &OpenFile, cmd: u32, arg: u64) -> Result<u64> {
        let command = Command::of(cmd)?;
        if !command.is_harmless() {
            process::require(Capability::SysAdmin)?;
        }
        let bytes: [u8; SIZE] = uaccess::read(arg)?;
        let mut header = Header::decode(&bytes);
        let len = header.path_len()?;
        let path = uaccess::read_vec(arg + SIZE as u64, len)?;
        let path = header.check(command, &path)?;
        let result = serve(command, &mut header, path)?;
        uaccess::write(arg, &header.encode())?;
        Ok(result)
    }
}

fn serve(command: Command, header: &mut Header, path: &[u8]) -> Result<u64> {
    match command {
        Command::Version => return Ok(0),
        Command::OpenMount => {
            header.fd = open(path, header.word(0))?;
            return Ok(0);
        }
        Command::CloseMount => return with_files(|files| files.close(header.fd)).map(|()| 0),
        _ => {}
    }
    let file = match process::file(header.fd) {
        Err(_) if command == Command::IsMountPoint => return is_mount_point(header, path),
        file => file?,
    };
    let at = file.path().ok_or(Errno::EINVAL)?;
    let autofs = autofs(at).ok_or(Errno::EINVAL)?;
    if command != Command::Catatonic && !autofs.obeys_caller() {
        return Err(Errno::EACCES);
    }
    match command {
        Command::ProtocolVersion => header.set_word(PROTOCOL),
        Command::ProtocolSubversion => header.set_word(SUBPROTOCOL),
        Command::Ready => autofs.answer(header.word(0), Ok(()))?,
        Command::Fail => autofs.answer(header.word(0), Err(header.failure()))?,
        Command::SetPipe => autofs.take_over(header.word(0) as i32)?,
        Command::Catatonic => autofs.lose(None),
        Command::Timeout => {
            let before = autofs.set_timeout(path, header.number())?;
            header.set_number(before);
        }
        Command::Requester => {
            find(path, |other| other.dev().encode() == autofs.dev.encode())?;
            let (uid, gid) = autofs.root.place.lock().owner();
            let users = &process::cred().user_ns;
            header.set_words([users.shown_uid(uid), users.shown_gid(gid)]);
        }
        Command::Expire => autofs.expire(at, header.word(0))?,
        Command::AskUnmount => header.set_word((!at.is_used_by_others()).into()),
        Command::IsMountPoint => return is_covered(header, path, autofs),
        Command::Version | Command::OpenMount | Command::CloseMount => {}
    }
    Ok(0)
}

impl Shared {
    /// Has what is at `name`, or all if that is empty, idle after `seconds`,
    /// and returns what it was.
    fn set_timeout(&self, name: &[u8], seconds: u64) -> Result<u64> {
        let mut now = self.now.lock();
        if name.is_empty() {
            return Ok(now.state.set_timeout(seconds));
        }
        if !self.shown.is_indirect() {
            return Err(Errno::EINVAL);
        }
        let names = self.names.lock();
        let entry = names.find(ROOT, name).ok_or(Errno::ENOENT)?;
        let mut place = entry.0.own().place.lock();
        Ok(place.set_timeout(seconds, now.state.timeout()))
    }

    /// Whether the caller is of the daemon, or there is none.
    fn obeys_caller(&self) -> bool {
        let now = self.now.lock();
        !now.state.has_daemon() || now.is_of_daemon(current().process())
    }
}

/// The file at `path`, whose last name may be that of a symlink. Nothing is
/// mounted for this.
fn look_up(path: &[u8], follow: bool) -> Result<Path> {
    let flags = match follow {
        true => AtFlags::empty(),
        false => AtFlags::AT_SYMLINK_NOFOLLOW,
    };
    with_caller(|caller| vfs().lookup(caller, AT_FDCWD, path, flags))
}

/// The root of the topmost autofs that is mounted at `path` and that `suits`.
fn find(path: &[u8], suits: impl Fn(&Path) -> bool) -> Result<Path> {
    let mut at = look_up(path, false)?;
    while at.is_mount_root() {
        if autofs(&at).is_some() && suits(&at) {
            return Ok(at);
        }
        at = at.beneath().ok_or(Errno::ENOENT)?;
    }
    Err(Errno::ENOENT)
}

/// Opens the root of the autofs with the device number `dev` at `path`.
fn open(path: &[u8], dev: u32) -> Result<i32> {
    if dev == 0 {
        return Err(Errno::EINVAL);
    }
    let found = find(path, |at| at.dev().encode() == u64::from(dev))?;
    let file = with_caller(|caller| vfs().open_at(caller, found, OpenFlags::O_RDONLY))?;
    process::install(file, true)
}

/// Whether `path` is the root of a mount: of an autofs of the wanted type,
/// or of any filesystem if none is.
fn is_mount_point(header: &mut Header, path: &[u8]) -> Result<u64> {
    let wanted = header.word(0);
    header.set_words([0, 0]);
    let suits = |at: &Path| autofs(at).is_some_and(|it| it.shown.kind() & wanted != 0);
    let at = match wanted {
        0 => look_up(path, true)?,
        _ => find(path, suits)?,
    };
    let is_root = at.is_mount_root();
    let magic = if is_root { magic_of(&at) as u32 } else { 0 };
    header.set_words([at.dev().encode() as u32, magic]);
    Ok(is_root.into())
}

/// Whether something is mounted in `autofs` where it is at `path`.
fn is_covered(header: &mut Header, path: &[u8], autofs: &Shared) -> Result<u64> {
    header.set_words([0, 0]);
    let at = find(path, |at| at.dev().encode() == autofs.dev.encode())?;
    let above = at.above();
    let magic = above.as_ref().map_or(0, |above| magic_of(above) as u32);
    header.set_words([at.dev().encode() as u32, magic]);
    Ok(at.has_mounts().into())
}
