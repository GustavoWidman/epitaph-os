//! What [Landlock](landlock) leaves a thread of what it may do with files.
//!
//! A domain knows files by what tells their inodes apart, which is the same
//! through every mount and name. It looks at a file and at the directories
//! from there to the root of the tree, out of every mount on the way.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use core::any::Any;

use cred::Cred;
use landlock::{Anchor, Domain, Fs, Moved, Object, Pin, Refer};
use lock::Mutex;

use crate::dentry::Dentry;
use crate::mount::Mounted;
use crate::notify::Identity;
use crate::path::Path;
use crate::{AccessMode, Errno, FileType, Inode, RenameMode, Result};

/// What it takes to have a name go from a directory, that of a directory if
/// `is_dir`.
pub(crate) fn removing(is_dir: bool) -> Fs {
    match is_dir {
        true => Fs::LANDLOCK_ACCESS_FS_REMOVE_DIR,
        false => Fs::LANDLOCK_ACCESS_FS_REMOVE_FILE,
    }
}

/// What it takes to have a directory name a file of that type.
pub(crate) fn making(file_type: FileType) -> Fs {
    match file_type {
        FileType::Regular => Fs::LANDLOCK_ACCESS_FS_MAKE_REG,
        FileType::Directory => Fs::LANDLOCK_ACCESS_FS_MAKE_DIR,
        FileType::Symlink => Fs::LANDLOCK_ACCESS_FS_MAKE_SYM,
        FileType::CharDevice => Fs::LANDLOCK_ACCESS_FS_MAKE_CHAR,
        FileType::BlockDevice => Fs::LANDLOCK_ACCESS_FS_MAKE_BLOCK,
        FileType::Fifo => Fs::LANDLOCK_ACCESS_FS_MAKE_FIFO,
        FileType::Socket => Fs::LANDLOCK_ACCESS_FS_MAKE_SOCK,
    }
}

fn object(inode: &dyn Inode) -> Object {
    let Identity(object, part) = inode.identity();
    Object(object, part)
}

/// The files that rules on a filesystem are about, by numbers of their own.
/// They stay, and with them what the rules know them by, until the rules go
/// or the filesystem is unmounted.
#[derive(Default)]
pub(crate) struct Ruled(Mutex<BTreeMap<u64, Arc<Dentry>>>);

impl Ruled {
    pub(crate) fn unmounted(&self) {
        let files = core::mem::take(&mut *self.0.lock());
        drop(files);
    }
}

/// What a rule has of its file.
struct Rooted {
    filesystem: Arc<Ruled>,
    /// Where that is mounted.
    mounted: Weak<Mounted>,
    number: u64,
    /// Keeps the address of the inode from becoming that of another after the
    /// inode is gone.
    inode: Weak<dyn Inode>,
}

/// The file at `dentry`, as a rule names it, and what keeps it for as long as
/// its filesystem is mounted.
pub(crate) fn rule_on(mounted: &Arc<Mounted>, dentry: &Arc<Dentry>) -> (Object, Pin) {
    let filesystem = mounted.ruled.clone();
    let inode = dentry.inode();
    let number = {
        let mut files = filesystem.0.lock();
        let number = files.last_key_value().map_or(0, |(last, _)| last + 1);
        files.insert(number, dentry.clone());
        number
    };
    let pin = Rooted {
        filesystem,
        mounted: Arc::downgrade(mounted),
        number,
        inode: Arc::downgrade(inode),
    };
    (object(&**inode), Arc::new(pin))
}

/// The file of a rule, if that is on one which is still mounted.
pub(crate) fn file_of(pin: &Pin) -> Option<(Arc<Mounted>, Arc<Dentry>)> {
    let pin: &dyn Any = &**pin;
    let rooted: &Rooted = pin.downcast_ref()?;
    let dentry = rooted.filesystem.0.lock().get(&rooted.number).cloned();
    Some((rooted.mounted.upgrade()?, dentry?))
}

impl Anchor for Rooted {
    fn stands(&self) -> bool {
        self.inode.strong_count() > 0
    }
}

impl Drop for Rooted {
    fn drop(&mut self) {
        let file = self.filesystem.0.lock().remove(&self.number);
        drop(file);
    }
}

/// A file and the directories it is in, one after the other.
struct Up {
    next: Option<Path>,
    /// Whether the root of the mount is the last.
    stays: bool,
}

impl Iterator for Up {
    type Item = Object;

    fn next(&mut self) -> Option<Object> {
        let here = self.next.take()?;
        let object = object(&**here.inode());
        self.next = match (self.stays, here.is_mount_root()) {
            (true, true) => None,
            _ => above(here),
        };
        Some(object)
    }
}

/// The directory `path` is in. Of a mount on another, what it covers has no
/// say.
fn above(path: Path) -> Option<Path> {
    let mut at = path;
    while at.is_mount_root() {
        at = at.mount.mountpoint()?;
    }
    Some(match at.dentry.parent() {
        Some(dentry) => Path {
            mount: at.mount,
            dentry,
        },
        // The file was moved out of the part that the mount shows.
        None => at.mount.root_path(),
    })
}

/// A rename or a link of `file` from one directory into another, in place of
/// `replaced` if that is there.
pub(crate) struct Move<'a> {
    pub(crate) file: &'a Path,
    pub(crate) from: &'a Path,
    pub(crate) to: &'a Path,
    pub(crate) replaced: Option<&'a Path>,
    /// How a rename goes about it; a link has none.
    pub(crate) rename: Option<RenameMode>,
}

impl Move<'_> {
    /// Whether the domain of `cred` lets it happen.
    pub(crate) fn check(&self, cred: &Cred) -> Result<()> {
        let Some(domain) = &cred.domain else {
            return Ok(());
        };
        let back = self
            .replaced
            .filter(|_| self.rename == Some(RenameMode::Exchange));
        let create = |path: &Path| match path.file_type() {
            FileType::CharDevice if path.metadata().rdev == crate::Dev::default() => {
                Fs::LANDLOCK_ACCESS_FS_MAKE_REG
            }
            kind => making(kind),
        };
        let mut takes = back.map_or(Fs(0), create);
        if matches!(self.rename, Some(RenameMode::Whiteout { .. })) {
            takes |= Fs::LANDLOCK_ACCESS_FS_MAKE_REG;
        }
        let mut gives = create(self.file);
        if self.rename.is_some() {
            takes |= removing(self.file.is_dir());
            gives |= self
                .replaced
                .map_or(Fs(0), |replaced| removing(replaced.is_dir()));
        }
        if Arc::ptr_eq(&self.from.dentry, &self.to.dentry) {
            return self.to.confine(cred, takes | gives);
        }
        let moved = |path: &Path| Moved {
            object: object(&**path.inode()),
            is_dir: path.is_dir(),
        };
        let within = |dir: &Path| Up {
            next: Some(dir.clone()),
            stays: true,
        };
        domain.may_refer(Refer {
            moved: moved(self.file),
            back: back.map(moved),
            from: within(self.from),
            to: within(self.to),
            above: self.to.mount.root_path().up(),
            takes,
            gives,
        })
    }
}

impl Path {
    fn up(&self) -> Up {
        Up {
            next: Some(self.clone()),
            stays: false,
        }
    }

    /// The part of `rights` on the file that `cred` has within its domain.
    /// A file that the kernel made without a name, such as a pipe, is
    /// nobody's to limit. A message queue has one, in a directory that a rule
    /// can be on where it is mounted.
    fn within(&self, domain: Option<&Domain>, rights: Fs) -> Fs {
        let nameless = self.mount.internal && !self.dentry.is_entry();
        match domain {
            Some(domain) if !nameless => domain.allowed(rights, self.up()),
            _ => rights,
        }
    }

    /// `EACCES` if the domain of `cred` withholds any of `rights` on the
    /// file.
    pub(crate) fn confine(&self, cred: &Cred, rights: Fs) -> Result<()> {
        match self.within(cred.domain.as_ref(), rights) == rights {
            true => Ok(()),
            false => Err(Errno::EACCES),
        }
    }

    /// Checks the pathname against the layers the socket creator
    /// does not share with the caller.
    pub fn resolve_unix(&self, cred: &Cred, server: Option<&Domain>) -> Result<()> {
        if let Some(client) = &cred.domain {
            if !client.resolves_unix(server, self.up()) {
                return Err(Errno::EACCES);
            }
        }
        Ok(())
    }

    /// What `cred` may do with a description of the file that it opens for
    /// `access`, or to run it. `EACCES` if that is not even what it opens it
    /// for. The rest is for later, whoever has the description then.
    pub(crate) fn confine_opening(
        &self,
        cred: &Cred,
        access: AccessMode,
        runs: bool,
    ) -> Result<Fs> {
        let mut wanted = Fs(0);
        if cred.domain.is_none() {
            return Ok(!wanted);
        }
        if access.readable() {
            wanted |= match self.is_dir() {
                true => Fs::LANDLOCK_ACCESS_FS_READ_DIR,
                false => Fs::LANDLOCK_ACCESS_FS_READ_FILE,
            };
        }
        if access.writable() {
            wanted |= Fs::LANDLOCK_ACCESS_FS_WRITE_FILE;
        }
        if runs {
            wanted |= Fs::LANDLOCK_ACCESS_FS_EXECUTE;
        }
        let later = Fs::LANDLOCK_ACCESS_FS_TRUNCATE | Fs::LANDLOCK_ACCESS_FS_IOCTL_DEV;
        let allowed = self.within(cred.domain.as_ref(), wanted | later);
        match allowed.contains(wanted) {
            true => Ok(allowed),
            false => Err(Errno::EACCES),
        }
    }

    /// What a rule on the file names it by, and what keeps it for as long as
    /// its filesystem is mounted.
    pub fn object(&self) -> (Object, Pin) {
        rule_on(&self.mount.fs, &self.dentry)
    }

    /// Whether a rule may be on the file: not on one that the kernel keeps
    /// out of the tree.
    pub fn is_in_tree(&self) -> bool {
        !self.mount.internal
    }
}
