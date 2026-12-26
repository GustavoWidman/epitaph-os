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
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
};

use abi::{Errno, WatchMask};
use vfs::{
    notify::{self, Happened},
    Cred, Dev, DirEntry, FileSystem, FileType, Inode, Metadata, NameLock, NewNode, NodeKind, Path,
    RenameMode, Result, SetAttr, Tag,
};

use super::{attributes::Attributes, vfs};
use crate::{
    process,
    sync::IrqSpinLock,
    terminal::{pty::PTMX, Terminal},
};

/// The most pseudo-terminals there are at once, in all instances:
/// `/proc/sys/kernel/pty/max`.
pub const MAX: u32 = 4096;
/// How many of them only the instances mounted in the first mount namespace
/// may take, so that a container leaves some to who manages the machine:
/// `/proc/sys/kernel/pty/reserve`.
pub const RESERVE: u32 = 1024;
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
    /// Those that `cred` mounts with, whose ids are those of its user
    /// namespace. `EINVAL` for an option devpts does not have.
    fn parse(text: &[u8], cred: &Cred) -> Result<Options> {
        let names = &cred.user_ns;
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
                "uid" => options.uid = Some(names.global_uid(number(10)?).ok_or(Errno::EINVAL)?),
                "gid" => options.gid = Some(names.global_gid(number(10)?).ok_or(Errno::EINVAL)?),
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
    /// How many terminals there may be in all when it makes another.
    most: u32,
    root: Arc<Root>,
    ptmx: Arc<Node>,
    /// The terminals that have a name, by number.
    terminals: IrqSpinLock<BTreeMap<u32, Arc<Node>>>,
    /// The numbers taken, which a terminal keeps until it is gone.
    numbers: IrqSpinLock<BTreeSet<u32>>,
}

impl DevPts {
    pub fn check_options(text: &[u8]) -> Result<()> {
        Options::parse(text, &process::cred()).map(drop)
    }

    /// A new instance, for `mount` with `options`.
    pub fn new(dev: Dev, options: &[u8]) -> Result<Arc<DevPts>> {
        let mounts = process::current().thread().namespaces().mounts.clone();
        let most = match Arc::ptr_eq(&mounts, vfs().mounts()) {
            true => MAX,
            false => MAX - RESERVE,
        };
        Self::with(dev, options, &process::cred(), most)
    }

    /// The one that [`DevPts::why_not_left`] had nothing against, under the
    /// next kernel.
    pub fn arrived(dev: Dev, options: &[u8]) -> Result<Arc<DevPts>> {
        Self::with(dev, options, &Cred::root(), MAX)
    }

    /// Why the next kernel cannot make it again from its options, if it cannot.
    pub fn why_not_left(&self) -> Option<&'static str> {
        if !self.numbers.lock().is_empty() {
            return Some("devpts with terminals");
        }
        if self.most != MAX {
            return Some("devpts of another mount namespace");
        }
        let ptmx_mode = self.options.lock().ptmx_mode;
        let is_new = self.root.attributes.are_new(0o755, 0, 0)
            && self.ptmx.attributes.are_new(ptmx_mode, 0, 0);
        (!is_new).then_some("devpts with other owners or permissions")
    }

    fn with(dev: Dev, options: &[u8], cred: &Cred, most: u32) -> Result<Arc<DevPts>> {
        let options = Options::parse(options, cred)?;
        Ok(Arc::new_cyclic(|this| DevPts {
            dev,
            options: IrqSpinLock::new(options),
            most,
            root: Arc::new(Root {
                instance: this.clone(),
                attributes: Attributes::new(0o755, cred.fsuid, cred.fsgid),
            }),
            ptmx: Arc::new(Node {
                ino: PTMX_INO,
                rdev: PTMX,
                attributes: Attributes::new(options.ptmx_mode, cred.fsuid, cred.fsgid),
                terminal: Weak::new(),
                instance: this.clone(),
                forgotten: AtomicBool::new(false),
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
            .filter(|_| COUNT.load(Ordering::Relaxed) < self.most)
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
            forgotten: AtomicBool::new(false),
        });
        self.terminals.lock().insert(dev.minor, node);
        self.tell(WatchMask::IN_CREATE, dev.minor);
    }

    /// Tells the watches on the directory that terminal `number` came or
    /// went.
    fn tell(&self, event: WatchMask, number: u32) {
        notify::tell(event, || {
            Happened::in_directory(&*self.root, format!("{number}").into_bytes())
        });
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
        if let Some(node) = node {
            node.forgotten.store(true, Ordering::Relaxed);
            self.instance.tell(WatchMask::IN_DELETE, self.number);
            notify::forgotten(node);
        }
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

    fn name_lock(&self) -> Option<&NameLock> {
        None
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

    fn reconfigure(&self, options: &[u8], cred: &Cred) -> Result<()> {
        let options = Options::parse(options, cred)?;
        *self.options.lock() = options;
        self.ptmx.attributes.set_perm(options.ptmx_mode);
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
    /// Whether the terminal lost its name.
    forgotten: AtomicBool,
}

impl Inode for Node {
    fn tag(&self) -> Option<&Tag> {
        Some(self.attributes.tag())
    }

    fn metadata(&self) -> Metadata {
        let nlink = match self.forgotten.load(Ordering::Relaxed) {
            true => 0,
            false => 1,
        };
        Metadata {
            nlink,
            ..self
                .attributes
                .metadata(self.ino, FileType::CharDevice, self.rdev)
        }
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
    fn tag(&self) -> Option<&Tag> {
        Some(self.attributes.tag())
    }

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
                file_type: Some(FileType::CharDevice),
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
