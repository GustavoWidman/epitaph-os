//! The calls on files and names, which a worker makes if they may have to
//! wait for the disk.

use abi::{uring::*, AtFlags, Errno, OpenFlags, OpenHow};
use vfs::Path;

use super::{call, plain, Action, Context, How, Outcome};
use crate::{
    process::{current, workers::Class},
    syscall::{
        advice, attr,
        fs::{self, How as Opening},
        read_path, splice, UserPath,
    },
    uaccess,
    uring::{resources::Place, Result},
};

const AWAY: How = How::Away(Class::Bounded);
const TRY: How = How::Try(Class::Bounded);
/// `POSIX_FADV_DONTNEED`
const FADV_DONTNEED: u32 = 4;

pub(super) fn read(op: Op, sqe: &Sqe) -> Result<Action> {
    let names = matches!(
        op,
        Op::OPENAT
            | Op::OPENAT2
            | Op::CLOSE
            | Op::STATX
            | Op::RENAMEAT
            | Op::UNLINKAT
            | Op::MKDIRAT
            | Op::SYMLINKAT
            | Op::LINKAT
            | Op::GETXATTR
            | Op::SETXATTR
            | Op::MADVISE
            | Op::PIPE
    );
    if names && sqe.flags & IOSQE_FIXED_FILE != 0 {
        return Err(Errno::EBADF);
    }
    let Sqe {
        fd,
        off,
        addr,
        len,
        op_flags: flags,
        file_index,
        addr3,
        ..
    } = *sqe;
    match op {
        Op::FSYNC => {
            if flags & !IORING_FSYNC_DATASYNC != 0 {
                return Err(Errno::EINVAL);
            }
            let datasync = flags & IORING_FSYNC_DATASYNC != 0;
            plain(AWAY, move |context| {
                attr::sync_file(context.file(), datasync)
            })
        }
        Op::SYNC_FILE_RANGE => plain(AWAY, move |context| {
            attr::sync_range(context.file(), off as i64, len.into(), flags)
        }),
        Op::FALLOCATE => plain(AWAY, move |context| {
            attr::allocate(context.file(), len, off as i64, addr as i64)
        }),
        Op::FTRUNCATE => plain(AWAY, move |context| {
            attr::truncate_file(context.file(), off as i64)
        }),
        Op::FADVISE => {
            let how = match flags {
                FADV_DONTNEED => AWAY,
                _ => How::Here,
            };
            let length = if addr != 0 { addr } else { len.into() };
            plain(how, move |context| {
                attr::advise_file(context.file(), off as i64, length as i64, flags)
            })
        }
        Op::MADVISE => {
            let length = if off != 0 { off } else { len.into() };
            plain(AWAY, move |_| advice::madvise(addr, length, flags))
        }
        Op::OPENAT => {
            let personality = current().process().personality();
            open(
                fd,
                addr,
                Opening::loose(personality, flags, len),
                file_index,
            )
        }
        Op::OPENAT2 => {
            let personality = current().process().personality();
            let how: OpenHow = Opening::read(off, len.into())?;
            open(fd, addr, Opening::strict(personality, how)?, file_index)
        }
        Op::CLOSE => close(fd, file_index),
        Op::STATX => {
            let flags = fs::statx_flags(flags)?;
            let path = read_path(addr)?;
            plain(TRY, move |_| fs::stat_path(fd, &path, flags, len, off))
        }
        Op::RENAMEAT => {
            let (old, new) = (read_path(addr)?, read_path(off)?);
            plain(AWAY, move |_| {
                attr::rename((fd, &old), (len as i32, &new), flags)
            })
        }
        Op::LINKAT => {
            let (old, new) = (read_path(addr)?, read_path(off)?);
            plain(AWAY, move |_| {
                attr::link((fd, &old), (len as i32, &new), flags)
            })
        }
        Op::SYMLINKAT => {
            let (target, path) = (read_path(addr)?, read_path(off)?);
            plain(AWAY, move |_| attr::symlink(&target, fd, &path))
        }
        Op::UNLINKAT => {
            if flags & !AtFlags::AT_REMOVEDIR.0 != 0 {
                return Err(Errno::EINVAL);
            }
            let path = read_path(addr)?;
            plain(AWAY, move |_| fs::unlink(fd, &path, flags))
        }
        Op::MKDIRAT => {
            let path = read_path(addr)?;
            plain(AWAY, move |_| fs::make_directory(fd, &path, len))
        }
        Op::FGETXATTR | Op::GETXATTR => {
            if flags != 0 {
                return Err(Errno::EINVAL);
            }
            let name = attr::xattr_name(addr)?;
            let target = Target::read(op == Op::GETXATTR, addr3)?;
            plain(AWAY, move |context| {
                let location = target.locate(context)?;
                attr::read_attribute(location.as_ref(), &name, off, len.into())
            })
        }
        Op::FSETXATTR | Op::SETXATTR => {
            let name = attr::xattr_name(addr)?;
            let value = attr::xattr_value(off, len.into(), flags)?;
            let target = Target::read(op == Op::SETXATTR, addr3)?;
            plain(AWAY, move |context| {
                let location = target.locate(context)?.ok_or(Errno::EOPNOTSUPP)?;
                attr::write_attribute(&location, &name, &value, flags)
            })
        }
        Op::PIPE if fd != 0 => Err(Errno::EINVAL),
        Op::PIPE => pipe(addr, flags, file_index),
        Op::SPLICE | Op::TEE => splice(op, sqe),
        _ => Err(Errno::EINVAL),
    }
}

/// Which file an extended attribute is of: the one at a path, or that of the
/// request.
struct Target(Option<UserPath>);

impl Target {
    fn read(has_path: bool, path: u64) -> Result<Target> {
        let path = has_path.then(|| read_path(path)).transpose()?;
        Ok(Target(path))
    }

    fn locate(&self, context: &Context) -> Result<Option<Path>> {
        match &self.0 {
            Some(path) => attr::locate(path, AtFlags::empty()).map(Some),
            None => Ok(context.file().path().cloned()),
        }
    }
}

fn open(dirfd: i32, path: u64, how: Opening, file_index: u32) -> Result<Action> {
    let place = Place::from_raw(file_index);
    if place != Place::Descriptor && how.closes_on_exec() {
        return Err(Errno::EINVAL);
    }
    let path = read_path(path)?;
    let changes = [
        OpenFlags::O_CREAT,
        OpenFlags::O_TRUNC,
        OpenFlags::__O_TMPFILE,
    ];
    let where_ = match changes.iter().any(|&flag| how.flags.contains(flag)) {
        true => AWAY,
        false => TRY,
    };
    plain(where_, move |context| {
        let open = || how.open(dirfd, &path);
        let closes_on_exec = how.closes_on_exec();
        context.ring.install_with(place, closes_on_exec, open)
    })
}

fn close(fd: i32, file_index: u32) -> Result<Action> {
    if file_index != 0 && fd != 0 {
        return Err(Errno::EINVAL);
    }
    plain(How::Here, move |context| {
        if file_index != 0 {
            return context.ring.close_registered(file_index - 1);
        }
        let files = current().thread().files();
        if crate::uring::is_ring(&*files.get(fd)?) {
            return Err(Errno::EBADF);
        }
        files.close(fd)?;
        Ok(0)
    })
}

/// `PIPE`, whose ends go to two registered slots in a row if it is to
/// register them.
fn pipe(address: u64, flags: u32, file_index: u32) -> Result<Action> {
    let place = Place::from_raw(file_index);
    let flags = OpenFlags::decode(current().process().personality(), flags);
    let closes_on_exec = flags.contains(OpenFlags::O_CLOEXEC);
    if place != Place::Descriptor && closes_on_exec {
        return Err(Errno::EINVAL);
    }
    plain(How::Here, move |context| {
        let ring = context.ring;
        let (reader, writer) = fs::open_pipe(flags)?;
        let undo = |at: i32| {
            let _ = match place {
                Place::Descriptor => current().thread().files().close(at),
                _ => ring.close_registered(at as u32).map(drop),
            };
        };
        let second = match place {
            Place::At(at) => Place::At(at + 1),
            place => place,
        };
        // What the program chose is not told it again.
        let told = |got: u64, place: Place| match place {
            Place::At(at) => at as i32,
            _ => got as i32,
        };
        let first = told(ring.install(reader, place, closes_on_exec)?, place);
        let second = match ring.install(writer, second, closes_on_exec) {
            Ok(got) => told(got, second),
            Err(err) => {
                undo(first);
                return Err(err);
            }
        };
        if let Err(err) = uaccess::write(address, &[first, second]) {
            undo(first);
            undo(second);
            return Err(err);
        }
        Ok(0)
    })
}

/// `SPLICE` and `TEE`, from the file that `file_index` names to that of the
/// request.
fn splice(op: Op, sqe: &Sqe) -> Result<Action> {
    let &Sqe {
        off,
        addr,
        len,
        op_flags,
        file_index,
        ..
    } = sqe;
    if op == Op::TEE && (off != 0 || addr != 0) {
        return Err(Errno::EINVAL);
    }
    let is_fixed = op_flags & SPLICE_F_FD_IN_FIXED != 0;
    let flags = op_flags & !SPLICE_F_FD_IN_FIXED;
    call(How::Away(Class::Unbounded), move |context| {
        let make = || {
            let output = context.file();
            let input = context.ring.file(file_index as i32, is_fixed)?;
            if op == Op::TEE {
                return splice::tee_files(&input, output, len.into(), flags);
            }
            // -1 is no offset.
            let (mut from, mut to) = (addr as i64, off as i64);
            splice::splice_files(
                (&input, (from != -1).then_some(&mut from)),
                (output, (to != -1).then_some(&mut to)),
                len.into(),
                flags,
            )
        };
        let outcome = Outcome::from(make());
        Outcome {
            has_failed: outcome.res != len as i32,
            ..outcome
        }
    })
}
