//! `/sys/fs/fuse/connections`: a directory for each filesystem that a server
//! has mounted, named by the number of its device. The files in it say how
//! much the server is behind with and end a connection whose server hangs.

use alloc::{format, string::String, sync::Arc};

use ::fuse::{init::Limits, CONTROL_MAGIC};
use abi::{Errno, Timespec};
use cred::Capability;
use spin::Once;
use vfs::{
    Dev, DirEntry, FileSystem, FileType, FsStats, Inode, Metadata, NameLock, Result, SetAttr,
    WriteAt, NAME_MAX, PAGE_SIZE,
};

use super::{connection::Connection, connections};
use crate::{mm, process, time};

/// The most that the limits can be set to.
const MOST: u32 = u16::MAX as u32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Waiting,
    Abort,
    MaxBackground,
    Threshold,
}

/// The files of a connection, each with its permissions.
const FILES: [(&str, Kind, u32); 4] = [
    ("waiting", Kind::Waiting, 0o400),
    ("abort", Kind::Abort, 0o200),
    ("max_background", Kind::MaxBackground, 0o600),
    ("congestion_threshold", Kind::Threshold, 0o600),
];

struct Control {
    dev: Dev,
}

/// The filesystem, of which there is one. It gets the number of `dev` if nobody
/// has mounted it.
pub fn filesystem(dev: impl FnOnce() -> Dev) -> Arc<dyn FileSystem> {
    static ONE: Once<Arc<Control>> = Once::new();
    ONE.call_once(|| Arc::new(Control { dev: dev() })).clone()
}

/// The connections with a mount after `last`, as [`connections`] has them:
/// each with its place there, and with its number.
fn mounted(last: u64) -> impl Iterator<Item = (u64, u64, Arc<Connection>)> {
    connections(last).filter_map(|(place, it)| Some((place, it.number()?, it)))
}

impl FileSystem for Control {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(Root)
    }

    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn dev(&self) -> Dev {
        self.dev
    }

    fn name(&self) -> &'static str {
        "fusectl"
    }

    fn stats(&self) -> Option<FsStats> {
        Some(FsStats {
            magic: CONTROL_MAGIC,
            block_size: PAGE_SIZE as u64,
            name_max: NAME_MAX as u64,
            ..FsStats::default()
        })
    }
}

fn metadata(ino: u64, file_type: FileType, perm: u32, owner: (u32, u32)) -> Metadata {
    static SINCE: Once<Timespec> = Once::new();
    let since = *SINCE.call_once(|| {
        let now = time::timestamp();
        Timespec {
            tv_sec: now.as_secs() as i64,
            tv_nsec: i64::from(now.subsec_nanos()),
        }
    });
    Metadata {
        ino,
        file_type,
        perm,
        nlink: if file_type == FileType::Directory {
            2
        } else {
            1
        },
        uid: owner.0,
        gid: owner.1,
        may_have_acl: false,
        is_decided_elsewhere: false,
        rdev: Dev::new(0, 0),
        size: 0,
        blocks: 0,
        atime: since,
        mtime: since,
        ctime: since,
    }
}

struct Root;

impl Inode for Root {
    fn metadata(&self) -> Metadata {
        metadata(1, FileType::Directory, 0o755, (0, 0))
    }

    fn setattr(&self, _: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let of_name = |(_, number, connection)| {
            let is_it = format!("{number}").as_bytes() == name;
            is_it.then_some(Directory { number, connection })
        };
        let directory = mounted(0).find_map(of_name);
        Ok(Arc::new(directory.ok_or(Errno::ENOENT)?))
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        // An entry has its place as the cookie, which stays while others come
        // and go.
        for (place, number, _) in mounted(cookie) {
            let name = format!("{number}");
            let entry = DirEntry {
                ino: ino_of(number, 0),
                file_type: Some(FileType::Directory),
                name: name.as_bytes(),
                next: place,
            };
            if !emit(entry) {
                break;
            }
        }
        Ok(())
    }
}

/// The number of the inode of file `at` of the connection `number`, 0 for the
/// directory.
fn ino_of(number: u64, at: u64) -> u64 {
    number * 8 + 8 + at
}

struct Directory {
    number: u64,
    connection: Arc<Connection>,
}

impl Directory {
    fn owner(&self) -> (u32, u32) {
        let rules = &self.connection.rules;
        (rules.user, rules.group)
    }
}

impl Inode for Directory {
    fn metadata(&self) -> Metadata {
        let ino = ino_of(self.number, 0);
        metadata(ino, FileType::Directory, 0o500, self.owner())
    }

    fn setattr(&self, _: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let at = FILES.iter().position(|file| file.0.as_bytes() == name);
        let at = at.ok_or(Errno::ENOENT)?;
        Ok(Arc::new(File {
            ino: ino_of(self.number, at as u64 + 1),
            kind: FILES[at].1,
            perm: FILES[at].2,
            owner: self.owner(),
            connection: self.connection.clone(),
        }))
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        for (at, (name, ..)) in FILES.iter().enumerate().skip(cookie as usize) {
            let entry = DirEntry {
                ino: ino_of(self.number, at as u64 + 1),
                file_type: Some(FileType::Regular),
                name: name.as_bytes(),
                next: at as u64 + 1,
            };
            if !emit(entry) {
                break;
            }
        }
        Ok(())
    }
}

struct File {
    ino: u64,
    kind: Kind,
    perm: u32,
    owner: (u32, u32),
    connection: Arc<Connection>,
}

impl File {
    fn text(&self) -> Result<String> {
        let value = self.connection.with(|queue| match self.kind {
            Kind::Waiting => Some(queue.waiting()),
            Kind::Abort => None,
            Kind::MaxBackground => Some(queue.max_background()),
            Kind::Threshold => Some(queue.congestion_threshold()),
        });
        Ok(format!("{}\n", value.ok_or(Errno::EINVAL)?))
    }

    fn set(&self, text: &[u8]) -> Result<()> {
        let text = str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
        let value = ::cgroup::number::integer(text.trim_end_matches('\n'));
        let value = value.map_err(|_| Errno::EINVAL)?;
        let value = u32::try_from(value).map_err(|_| Errno::EINVAL)?;
        let is_trusted = process::cred().capable(Capability::SysAdmin);
        let most = match is_trusted {
            true => MOST,
            false => Limits::of(mm::stats().total_bytes).max_background,
        };
        if value > most {
            return Err(Errno::EINVAL);
        }
        self.connection.change(|queue| match self.kind {
            Kind::MaxBackground => queue.set_max_background(value),
            _ => queue.set_congestion_threshold(value),
        });
        Ok(())
    }
}

impl Inode for File {
    fn metadata(&self) -> Metadata {
        metadata(self.ino, FileType::Regular, self.perm, self.owner)
    }

    /// Only a program that empties the file to write to it changes anything.
    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        match attr.changes_rights() {
            true => Err(Errno::EPERM),
            false => Ok(()),
        }
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let text = self.text()?;
        let rest = text.as_bytes().get(offset as usize..).unwrap_or_default();
        let len = rest.len().min(buf.len());
        buf[..len].copy_from_slice(&rest[..len]);
        Ok(len)
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        let offset = match at {
            WriteAt::Offset(offset) => offset,
            WriteAt::End => 0,
        };
        match self.kind {
            Kind::Waiting => return Err(Errno::EINVAL),
            Kind::Abort => self.connection.abort(true),
            _ if offset != 0 => return Err(Errno::EINVAL),
            _ => self.set(buf)?,
        }
        Ok((buf.len(), offset + buf.len() as u64))
    }
}
