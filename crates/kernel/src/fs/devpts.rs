//! devpts: the names of pseudo-terminals. Every mount is an instance of its
//! own, with a `ptmx` that makes terminals and a numbered node for each one
//! whose master is open.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    sync::atomic::{AtomicU32, Ordering},
};

use abi::{Errno, Timespec};
use vfs::{
    Clock, Dev, DirEntry, FileSystem, FileType, Inode, Metadata, NewNode, NodeKind, Path,
    RenameMode, Result, SetAttr, TimeSet,
};

use super::WallClock;
use crate::{
    process,
    sync::IrqSpinLock,
    terminal::{pty::PTMX, Terminal},
};

/// The most pseudo-terminals there are at once, in all instances:
/// `/proc/sys/kernel/pty/max`.
pub const MAX: u32 = 4096;
static COUNT: AtomicU32 = AtomicU32::new(0);

const ROOT_INO: u64 = 1;
const PTMX_INO: u64 = 2;
/// The inode number of terminal 0.
const FIRST_INO: u64 = 3;

/// How many pseudo-terminals there are.
pub fn count() -> u32 {
    COUNT.load(Ordering::Relaxed)
}

/// The mount options.
#[derive(Clone, Copy)]
struct Options {
    /// The owner and group of new terminals; whoever makes one without.
    uid: Option<u32>,
    gid: Option<u32>,
    mode: u32,
    ptmx_mode: u32,
    max: u32,
}

impl Options {
    /// `EINVAL` for an option devpts does not have.
    fn parse(text: &[u8]) -> Result<Options> {
        let mut options = Options {
            uid: None,
            gid: None,
            mode: 0o600,
            ptmx_mode: 0,
            max: MAX,
        };
        let text = core::str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
        for option in text.split(',').filter(|option| !option.is_empty()) {
            let (name, value) = option.split_once('=').unwrap_or((option, ""));
            let number = |radix| u32::from_str_radix(value, radix).map_err(|_| Errno::EINVAL);
            match name {
                "uid" => options.uid = Some(number(10)?),
                "gid" => options.gid = Some(number(10)?),
                "mode" => options.mode = number(8)? & 0o7777,
                "ptmxmode" => options.ptmx_mode = number(8)? & 0o7777,
                "max" => options.max = number(10)?.min(MAX),
                // Every mount is a new instance.
                "newinstance" if value.is_empty() => {}
                _ => return Err(Errno::EINVAL),
            }
        }
        Ok(options)
    }
}

pub struct DevPts {
    dev: Dev,
    options: IrqSpinLock<Options>,
    root: Arc<Root>,
    ptmx: Arc<Node>,
    /// The terminals that have a name, by number.
    terminals: IrqSpinLock<BTreeMap<u32, Arc<Node>>>,
    /// The numbers taken, which a terminal keeps until it is gone.
    numbers: IrqSpinLock<BTreeSet<u32>>,
}

impl DevPts {
    /// A new instance, for `mount` with `options`.
    pub fn new(dev: Dev, options: &[u8]) -> Result<Arc<DevPts>> {
        let options = Options::parse(options)?;
        let cred = process::cred();
        Ok(Arc::new_cyclic(|this| DevPts {
            dev,
            options: IrqSpinLock::new(options),
            root: Arc::new(Root {
                instance: this.clone(),
                attributes: Attributes::new(0o755, 0, 0),
            }),
            ptmx: Arc::new(Node {
                ino: PTMX_INO,
                rdev: PTMX,
                attributes: Attributes::new(options.ptmx_mode, cred.fsuid, cred.fsgid),
                terminal: Weak::new(),
                instance: this.clone(),
            }),
            terminals: IrqSpinLock::new(BTreeMap::new()),
            numbers: IrqSpinLock::new(BTreeSet::new()),
        }))
    }

    /// The instance `path` is in.
    pub fn of(path: &Path) -> Option<Arc<DevPts>> {
        let inode: &dyn Any = &**path.inode();
        match inode.downcast_ref::<Root>() {
            Some(root) => root.instance.upgrade(),
            None => inode.downcast_ref::<Node>()?.instance.upgrade(),
        }
    }

    /// The terminal `path` names. A device node with the same number
    /// elsewhere names none.
    pub fn terminal(path: &Path) -> Option<Arc<Terminal>> {
        let inode: &dyn Any = &**path.inode();
        inode.downcast_ref::<Node>()?.terminal.upgrade()
    }

    /// Takes the lowest free number. `ENOSPC` when there are too many.
    pub fn number(self: &Arc<Self>) -> Result<Number> {
        let max = self.options.lock().max;
        let mut numbers = self.numbers.lock();
        let free = (0..max)
            .find(|number| !numbers.contains(number))
            .filter(|_| COUNT.load(Ordering::Relaxed) < MAX)
            .ok_or(Errno::ENOSPC)?;
        numbers.insert(free);
        COUNT.fetch_add(1, Ordering::Relaxed);
        Ok(Number {
            number: free,
            instance: self.clone(),
        })
    }

    /// Names `terminal`, whose device number holds its [`Number`], after
    /// it. The caller owns it unless the mount says who does.
    pub fn add(self: &Arc<Self>, dev: Dev, terminal: &Arc<Terminal>) {
        let options = *self.options.lock();
        let cred = process::cred();
        let uid = options.uid.unwrap_or(cred.fsuid);
        let gid = options.gid.unwrap_or(cred.fsgid);
        let node = Arc::new(Node {
            ino: FIRST_INO + u64::from(dev.minor),
            rdev: dev,
            attributes: Attributes::new(options.mode, uid, gid),
            terminal: Arc::downgrade(terminal),
            instance: Arc::downgrade(self),
        });
        self.terminals.lock().insert(dev.minor, node);
    }
}

/// The number of a terminal in its instance.
pub struct Number {
    number: u32,
    instance: Arc<DevPts>,
}

impl Number {
    pub fn get(&self) -> u32 {
        self.number
    }

    /// Takes the terminal's name away. The number stays taken.
    pub fn forget(&self) {
        let node = self.instance.terminals.lock().remove(&self.number);
        drop(node);
    }
}

impl Drop for Number {
    fn drop(&mut self) {
        self.instance.numbers.lock().remove(&self.number);
        COUNT.fetch_sub(1, Ordering::Relaxed);
    }
}

impl FileSystem for DevPts {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn dev(&self) -> Dev {
        self.dev
    }

    fn name(&self) -> &'static str {
        "devpts"
    }

    fn options(&self) -> String {
        let options = *self.options.lock();
        let mut text = String::new();
        for (name, id) in [("uid", options.uid), ("gid", options.gid)] {
            if let Some(id) = id {
                text += &format!(",{name}={id}");
            }
        }
        text += &format!(
            ",mode={:03o},ptmxmode={:03o}",
            options.mode, options.ptmx_mode
        );
        if options.max < MAX {
            text += &format!(",max={}", options.max);
        }
        text
    }

    fn reconfigure(&self, options: &[u8]) -> Result<()> {
        let options = Options::parse(options)?;
        *self.options.lock() = options;
        self.ptmx.attributes.0.lock().perm = options.ptmx_mode;
        Ok(())
    }
}

/// What `chmod`, `chown` and `utimensat` change.
struct Attributes(IrqSpinLock<Changeable>);

#[derive(Clone, Copy)]
struct Changeable {
    perm: u32,
    uid: u32,
    gid: u32,
    atime: Timespec,
    mtime: Timespec,
    ctime: Timespec,
}

impl Attributes {
    fn new(perm: u32, uid: u32, gid: u32) -> Attributes {
        let now = WallClock.now();
        Attributes(IrqSpinLock::new(Changeable {
            perm,
            uid,
            gid,
            atime: now,
            mtime: now,
            ctime: now,
        }))
    }

    fn metadata(&self, ino: u64, file_type: FileType, rdev: Dev) -> Metadata {
        let now = *self.0.lock();
        Metadata {
            ino,
            file_type,
            perm: now.perm,
            nlink: if file_type == FileType::Directory {
                2
            } else {
                1
            },
            uid: now.uid,
            gid: now.gid,
            rdev,
            size: 0,
            blocks: 0,
            atime: now.atime,
            mtime: now.mtime,
            ctime: now.ctime,
        }
    }

    fn set(&self, attr: &SetAttr) -> Result<()> {
        if attr.size.is_some() {
            return Err(Errno::EINVAL);
        }
        let now = WallClock.now();
        let time = |set: Option<TimeSet>, old: Timespec| match set {
            None => old,
            Some(TimeSet::Now) => now,
            Some(TimeSet::At(time)) => time,
        };
        let mut own = self.0.lock();
        *own = Changeable {
            perm: attr.perm.unwrap_or(own.perm),
            uid: attr.uid.unwrap_or(own.uid),
            gid: attr.gid.unwrap_or(own.gid),
            atime: time(attr.atime, own.atime),
            mtime: time(attr.mtime, own.mtime),
            ctime: now,
        };
        Ok(())
    }
}

/// `ptmx`, or a terminal.
struct Node {
    ino: u64,
    rdev: Dev,
    attributes: Attributes,
    terminal: Weak<Terminal>,
    instance: Weak<DevPts>,
}

impl Inode for Node {
    fn metadata(&self) -> Metadata {
        self.attributes
            .metadata(self.ino, FileType::CharDevice, self.rdev)
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.attributes.set(attr)
    }
}

/// The directory. Only opening `ptmx` and closing masters changes it.
struct Root {
    instance: Weak<DevPts>,
    attributes: Attributes,
}

impl Root {
    fn instance(&self) -> Result<Arc<DevPts>> {
        self.instance.upgrade().ok_or(Errno::ENOENT)
    }
}

impl Inode for Root {
    fn metadata(&self) -> Metadata {
        self.attributes
            .metadata(ROOT_INO, FileType::Directory, Dev::default())
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.attributes.set(attr)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let instance = self.instance()?;
        if name == b"ptmx" {
            return Ok(instance.ptmx.clone());
        }
        let number = core::str::from_utf8(name)
            .ok()
            .and_then(|name| Some((name, name.parse::<u32>().ok()?)))
            // Only the name a listing shows: not `00` nor `+0`.
            .filter(|(name, number)| *name == format!("{number}"))
            .ok_or(Errno::ENOENT)?
            .1;
        let node = instance.terminals.lock().get(&number).cloned();
        Ok(node.ok_or(Errno::ENOENT)?)
    }

    fn create(&self, _name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        Err(match node.kind {
            NodeKind::Regular => Errno::EACCES,
            _ => Errno::EPERM,
        })
    }

    fn link(&self, _name: &[u8], _inode: &Arc<dyn Inode>) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn unlink(&self, _name: &[u8]) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn rmdir(&self, _name: &[u8]) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn rename(
        &self,
        _old_name: &[u8],
        _new_dir: &Arc<dyn Inode>,
        _new_name: &[u8],
        _mode: RenameMode,
    ) -> Result<()> {
        Err(Errno::EPERM)
    }

    /// Cookie 1 comes after `ptmx`, and `n + 2` after terminal `n`.
    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        let mut entry = |ino: u64, name: &[u8], next: u64| {
            emit(DirEntry {
                ino,
                file_type: FileType::CharDevice,
                name,
                next,
            })
        };
        if cookie == 0 && !entry(PTMX_INO, b"ptmx", 1) {
            return Ok(());
        }
        let first = cookie.saturating_sub(1) as u32;
        let numbers: Vec<u32> = {
            let instance = self.instance()?;
            let terminals = instance.terminals.lock();
            terminals
                .range(first..)
                .map(|(&number, _)| number)
                .collect()
        };
        for number in numbers {
            let name = format!("{number}");
            let number = u64::from(number);
            if !entry(FIRST_INO + number, name.as_bytes(), number + 2) {
                break;
            }
        }
        Ok(())
    }
}
