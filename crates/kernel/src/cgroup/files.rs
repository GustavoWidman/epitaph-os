//! cgroup2: the hierarchy as a filesystem, with a directory for each group
//! and in it the group's files. Every mount shows the same one, and it
//! outlives them all.

use alloc::{
    collections::BTreeMap,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    pin::Pin,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

use abi::{Errno, WatchMask};
use cgroup::{Controllers, File, Id, ROOT};
use cred::Cred;
use handover::{
    parts::{Attribute, GroupFile, GroupInode},
    sort_by_key, Bytes, Why,
};
use spin::Once;
use vfs::{
    notify::{self, Happened},
    Dev, DirEntry, FileOps, FileSystem, FileType, FsStats, Handle, Inode, Metadata, NameLock,
    NewNode, NodeKind, OpenFile, Path, PollEvents, PollHead, RenameMode, Result, SetAttr, Tag,
    WatchPlace, Watcher, Xattrs, PAGE_SIZE,
};

use super::{
    io,
    memory::{self, Account},
    with_tree, Doer, MOVE,
};
use crate::{
    fs::{
        attributes::Attributes,
        text::Text,
        written::{Arriving, Left, OfGroup, Written},
    },
    kexec::memory::{bytes_of, gather, list_of, push},
    mm::shared_size,
    namespace::CgroupNs,
    poll::Head,
    sched,
    sync::{IrqSpinLock, Mutex},
};

/// The mount options, each with its bit in [`CHOSEN`]. They are taken and
/// shown, and those that set apart what the kernel does not have change
/// nothing.
const OPTIONS: [&str; 6] = [
    "nsdelegate",
    "favordynmods",
    "memory_localevents",
    "memory_recursiveprot",
    "memory_hugetlb_accounting",
    "pids_localevents",
];

/// The bits of `nsdelegate` and `memory_recursiveprot`.
const NSDELEGATE: u32 = 1;
const MEMORY_RECURSIVEPROT: u32 = 8;

/// The options in force, for every mount.
static CHOSEN: AtomicU32 = AtomicU32::new(0);

/// That of the one tree of groups, wherever it is shown from.
static NAME_LOCK: NameLock = NameLock::new();

const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

/// `FILEID_KERNFS`: an inode number, which is also what programs call the id
/// of a group.
const KERNFS: i32 = 0xfe;

/// How many inode numbers each group takes: its own, and one for each file
/// it can have.
const INO_STRIDE: u64 = 64;

pub fn inode_number(group: Id) -> u64 {
    group * INO_STRIDE
}

fn file_number(group: Id, file: File) -> u64 {
    inode_number(group) + file as u64 + 1
}

/// The file with the number `ino`, or one of a group that is gone, which nobody
/// finds any more but who watched it.
pub fn with_number(ino: u64) -> Option<Arc<dyn Inode>> {
    let (group, file) = (ino / INO_STRIDE, ino % INO_STRIDE);
    if file == 0 {
        // Also that of one which is removed, as long as something holds it.
        let dir = with_tree(|tree| tree.has_group(group).then(|| tree.handle(group)));
        return dir.map(|dir| dir as _);
    }
    let dir = with_tree(|tree| tree.find(group));
    let file = File::all().find(|&own| file_number(group, own) == ino)?;
    let node = dir.map(|dir| dir.file(file));
    Some(node.unwrap_or_else(|| Node::new(group, file, (0, 0))))
}

/// What `/proc/mounts` calls it.
pub const NAME: &str = "cgroup2";

struct Filesystem {
    dev: Dev,
    root: Arc<Dir>,
}

/// The hierarchy from its root on.
static HOST: Once<Arc<Filesystem>> = Once::new();

/// The one cgroup2, to mount from `ns` with `options`, which are the
/// host's to choose. It shows the groups from the one the namespace starts
/// at. `dev` gives its device number the first time.
pub fn filesystem(
    dev: impl FnOnce() -> Dev,
    options: &[u8],
    ns: &CgroupNs,
) -> Result<Arc<dyn FileSystem>> {
    let options = parse(options)?;
    let made = from_group(dev, ns.root());
    choose(options, ns);
    Ok(made)
}

/// The one that the last kernel had with these `options` and the number `dev`,
/// which shows the groups from `group` on.
pub fn arrived(dev: Dev, options: &[u8], group: Id) -> Result<Arc<dyn FileSystem>> {
    let options = parse(options)?;
    if !with_tree(|tree| tree.has_group(group)) {
        return Err(Errno::ENOENT);
    }
    CHOSEN.store(options, Ordering::Relaxed);
    Ok(from_group(|| dev, group))
}

fn from_group(dev: impl FnOnce() -> Dev, group: Id) -> Arc<dyn FileSystem> {
    let host = HOST.call_once(|| {
        Arc::new(Filesystem {
            dev: dev(),
            root: with_tree(|tree| tree.handle(ROOT)),
        })
    });
    match group {
        ROOT => host.clone(),
        from => Arc::new(Filesystem {
            dev: host.dev,
            root: with_tree(|tree| tree.handle(from)),
        }),
    }
}

/// The group from which `filesystem` shows the others, if it is one of these.
pub fn first_of(filesystem: &dyn FileSystem) -> Option<Id> {
    let any: &dyn Any = filesystem;
    Some(any.downcast_ref::<Filesystem>()?.root.id)
}

/// Why the next kernel cannot make `filesystem`, which is one of these, if it
/// cannot. A mount does not hold its group.
pub fn why_not_left(filesystem: &dyn FileSystem) -> Option<&'static str> {
    let is_known = first_of(filesystem).is_some_and(|own| with_tree(|tree| tree.has_group(own)));
    (!is_known).then_some("the control groups below one that is gone")
}

pub(crate) fn parse(text: &[u8]) -> Result<u32> {
    let mut options = 0;
    for option in text.split(|&byte| byte == b',') {
        if option.is_empty() {
            continue;
        }
        let known = OPTIONS.iter().position(|name| name.as_bytes() == option);
        options |= 1 << known.ok_or(Errno::EINVAL)?;
    }
    Ok(options)
}

fn choose(options: u32, by: &CgroupNs) {
    if by.is_initial() {
        CHOSEN.store(options, Ordering::Relaxed);
    }
}

/// Whether a cgroup namespace is handed the group it starts at: its members
/// change neither the limits of that nor who is in it.
pub(super) fn delegates() -> bool {
    CHOSEN.load(Ordering::Relaxed) & NSDELEGATE != 0
}

/// Whether what `memory.min` and `memory.low` protect in a group is for those
/// below it that claim nothing, too.
pub(super) fn is_recursive() -> bool {
    CHOSEN.load(Ordering::Relaxed) & MEMORY_RECURSIVEPROT != 0
}

/// The name of the file or directory at `path`, from the group `from`, if it
/// is one of cgroup2. A mount keeps showing a group that is forgotten.
pub fn name_of(path: &Path, from: Id) -> Option<Vec<u8>> {
    let path_of = |group| with_tree(|tree| tree.path(group, from));
    let name = |group| path_of(group).unwrap_or_else(|| b"/ (deleted)".to_vec());
    if let Some(dir) = Dir::of(path) {
        return Some(name(dir.id));
    }
    let inode: &dyn Any = &**path.inode();
    let node = inode.downcast_ref::<Node>()?;
    let mut name = name(node.group);
    if name != b"/" {
        name.push(b'/');
    }
    name.extend(node.file.name().as_bytes());
    Some(name)
}

impl FileSystem for Filesystem {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&NAME_LOCK)
    }

    fn dev(&self) -> Dev {
        self.dev
    }

    fn name(&self) -> &'static str {
        NAME
    }

    fn finds_by_handle(&self, _connectable: bool) -> bool {
        true
    }

    fn by_handle(&self, handle: &Handle) -> Result<Arc<dyn Inode>> {
        let bytes = <[u8; 8]>::try_from(&handle.bytes[..]).map_err(|_| Errno::ESTALE)?;
        let ino = u64::from_ne_bytes(bytes);
        if handle.kind != KERNFS || !ino.is_multiple_of(INO_STRIDE) {
            return Err(Errno::ESTALE);
        }
        let dir = with_tree(|tree| tree.find(ino / INO_STRIDE));
        Ok(dir.ok_or(Errno::ESTALE)?)
    }

    fn stats(&self) -> Option<FsStats> {
        let dev = self.dev.encode();
        Some(FsStats {
            magic: CGROUP2_SUPER_MAGIC,
            fsid: [dev as i32, (dev >> 32) as i32],
            block_size: PAGE_SIZE as u64,
            name_max: vfs::NAME_MAX as u64,
            ..FsStats::default()
        })
    }

    fn options(&self) -> String {
        let options = CHOSEN.load(Ordering::Relaxed);
        let mut text = String::new();
        for (bit, name) in OPTIONS.iter().enumerate() {
            if options & 1 << bit != 0 {
                text.push(',');
                text.push_str(name);
            }
        }
        text
    }

    fn reconfigure(&self, options: &[u8], _cred: &Cred) -> Result<()> {
        choose(parse(options)?, &CgroupNs::current());
        Ok(())
    }
}

/// The directory of a group, which is also its handle in the hierarchy.
pub struct Dir {
    pub(super) packets: Once<Arc<super::PacketFilters>>,
    id: Id,
    /// The group as the scheduler has it.
    cpu: Arc<sched::Group>,
    pub(super) pressure: Option<Arc<crate::psi::Monitor>>,
    /// What its memory is charged to while that is counted.
    memory: IrqSpinLock<Option<Arc<Account>>>,
    attributes: Attributes,
    xattrs: IrqSpinLock<Xattrs>,
    /// How many groups are directly below.
    children: AtomicU32,
    /// Whose its files are at first.
    owner: Owner,
    /// Those of its files that somebody looked for, see [`Dir::file`].
    files: IrqSpinLock<Vec<Arc<Node>>>,
}

/// A user and a group.
type Owner = (u32, u32);

impl Dir {
    /// The directory of group `id` in that of `above`, whose files belong to
    /// `uid` and `gid` as it does.
    pub fn new(id: Id, perm: u32, uid: u32, gid: u32, above: Option<&Dir>) -> Arc<Dir> {
        let above = above.filter(|above| above.id != ROOT);
        let cpu = sched::Group::new(id, above.map(|above| above.cpu.clone()));
        let pressure = sched::pressure::kept().then(|| {
            if id == ROOT {
                crate::psi::machine().clone()
            } else {
                crate::psi::Monitor::new(id, Some(cpu.clone()))
            }
        });
        Arc::new(Dir {
            packets: Once::new(),
            id,
            cpu,
            pressure,
            memory: IrqSpinLock::new(None),
            attributes: Attributes::new(perm, uid, gid),
            xattrs: IrqSpinLock::new(Xattrs::new()),
            children: AtomicU32::new(0),
            owner: (uid, gid),
            files: IrqSpinLock::new(Vec::new()),
        })
    }

    /// The user and the group that the files are of at first, and what programs
    /// changed of the directory.
    pub fn recorded(&self) -> core::result::Result<([u32; 2], GroupInode), Errno> {
        let (user, group) = self.owner;
        Ok(([user, group], inode(&self.attributes, &self.xattrs)?))
    }

    /// Has the directory be as the last kernel left it.
    pub fn go_on_as(&self, left: &GroupInode) -> core::result::Result<(), Why> {
        go_on_as(&self.attributes, &self.xattrs, left)
    }

    /// Adds those of the files that programs changed to `all`.
    pub fn leave_files(&self, all: &mut Vec<GroupFile>) -> core::result::Result<(), Errno> {
        let mut files = Vec::new();
        gather(&mut files, |take| self.files.lock().iter().for_each(take))?;
        sort_by_key(&mut files, |node| node.file.name());
        for node in files.iter().filter(|node| !node.is_new(self.owner)) {
            let file = GroupFile {
                group: self.id,
                name: bytes_of(node.file.name().as_bytes())?,
                inode: inode(&node.attributes, &node.xattrs)?,
            };
            push(all, file)?;
        }
        Ok(())
    }

    /// Has the file `name` be as the last kernel left it. Reports whether there
    /// is such a file.
    pub fn go_on_with_file(
        &self,
        name: &[u8],
        left: &GroupInode,
    ) -> core::result::Result<bool, Why> {
        let Some(file) = File::named(name) else {
            return Ok(false);
        };
        let node = self.file(file);
        go_on_as(&node.attributes, &node.xattrs, left)?;
        Ok(true)
    }

    /// Counts one more group directly below.
    pub fn has_another(&self) {
        self.children.fetch_add(1, Ordering::Relaxed);
    }

    /// The group whose directory is at `path`.
    pub fn of(path: &Path) -> Option<&Dir> {
        let inode: &dyn Any = &**path.inode();
        inode.downcast_ref()
    }

    pub fn id(&self) -> Id {
        self.id
    }

    pub fn cpu(&self) -> &Arc<sched::Group> {
        &self.cpu
    }

    pub fn memory(&self) -> Option<Arc<Account>> {
        self.memory.lock().clone()
    }

    /// Begins to count the memory of the group, below what `above` counts,
    /// or stops. Returns the account that it had, to be closed once no
    /// process pays into it.
    pub fn count_memory(&self, count: bool, above: Option<Arc<Account>>) -> Option<Arc<Account>> {
        let account = count.then(|| memory::open(self.id, above)).flatten();
        core::mem::replace(&mut *self.memory.lock(), account)
    }

    fn visible(&self, file: File) -> bool {
        match file {
            File::Pressure => self.pressure.is_some(),
            _ if resource(file).is_some() => self.pressure.as_ref().is_some_and(|p| p.enabled()),
            _ => true,
        }
    }

    /// The file `file` of the group. It is made for whoever looks for it
    /// first, and is the same one for as long as the directory is there. Most
    /// files of most groups are never looked for.
    fn file(&self, file: File) -> Arc<Node> {
        if let Some(node) = self.made(file) {
            return node;
        }
        let node = Node::new(self.id, file, self.owner);
        let mut files = self.files.lock();
        if let Some(earlier) = files.iter().find(|node| node.file == file) {
            return earlier.clone();
        }
        files.push(node.clone());
        node
    }

    /// [`Dir::file`], if somebody looked for it.
    fn made(&self, file: File) -> Option<Arc<Node>> {
        let files = self.files.lock();
        files.iter().find(|node| node.file == file).cloned()
    }

    /// Whether whoever has `cred` may move processes through the group.
    pub fn permits_move(&self, cred: &Cred) -> Result<()> {
        self.file(File::Procs).metadata().permits(cred, MOVE)
    }

    /// Gives the files of `controllers`, which the group comes to have, to
    /// whoever has `cred`.
    pub fn enabled(&self, controllers: Controllers, cred: &Cred) {
        let owner = (cred.fsuid, cred.fsgid);
        for file in File::all() {
            let controller = file.controller();
            if controller.is_empty() || !controllers.contains(controller) {
                continue;
            }
            // One that nobody looked for is made as `self.owner`'s.
            let node = match owner == self.owner {
                true => self.made(file),
                false => Some(self.file(file)),
            };
            if let Some(node) = node {
                node.attributes.reset(file.mode(), owner.0, owner.1);
                *node.xattrs.lock() = Xattrs::new();
            }
        }
    }

    /// Tells whoever waits on `file` that it says something else.
    pub fn changed(&self, file: File) {
        let node = self.made(file);
        if let Some(node) = &node {
            node.changes.fetch_add(1, Ordering::Release);
            node.head.notify(PollEvents::PRI | PollEvents::ERR);
        }
        notify::tell(WatchMask::IN_MODIFY, || {
            let node = node.as_ref().map(|node| &**node as &dyn Inode);
            Happened::in_directory(self, file.name().as_bytes()).and_to(node)
        });
    }
}

fn inode(
    attributes: &Attributes,
    xattrs: &IrqSpinLock<Xattrs>,
) -> core::result::Result<GroupInode, Errno> {
    Ok(GroupInode {
        own: attributes.recorded(),
        attributes: recorded_xattrs(xattrs)?,
    })
}

/// Asks for memory without the lock, as others wait for that.
fn recorded_xattrs(xattrs: &IrqSpinLock<Xattrs>) -> core::result::Result<Vec<Attribute>, Errno> {
    let mut all = Vec::new();
    let mut sizes = (0, 0);
    loop {
        let (mut name, mut value) = (list_of(sizes.0)?, list_of(sizes.1)?);
        {
            let xattrs = xattrs.lock();
            let Some((its, has)) = xattrs.iter().nth(all.len()) else {
                return Ok(all);
            };
            if (its.len(), has.len()) != sizes {
                sizes = (its.len(), has.len());
                continue;
            }
            name.extend_from_slice(its);
            value.extend_from_slice(has);
        }
        let (name, value) = (Bytes(name), Bytes(value));
        push(&mut all, Attribute { name, value })?;
    }
}

/// Whether `left` is what a directory or a file of a group can have. This takes
/// no memory.
pub fn check(left: &GroupInode) -> core::result::Result<(), Why> {
    let all = left.attributes.iter();
    let all = all.map(|Attribute { name, value }| (&name.0[..], &value.0[..]));
    Xattrs::check(all).map_err(|_| NO_ATTRIBUTE)
}

const NO_ATTRIBUTE: Why = Why::Value("an attribute that no file has");

fn go_on_as(
    own: &Attributes,
    xattrs: &IrqSpinLock<Xattrs>,
    left: &GroupInode,
) -> core::result::Result<(), Why> {
    // Without `..`, as whoever adds a field has to see to it here.
    let GroupInode {
        own: left,
        attributes,
    } = left;
    own.go_on_as(left);
    let mut new = Xattrs::new();
    for Attribute { name, value } in attributes {
        let set = new.set(&name.0, &value.0, 0);
        set.map_err(|_| NO_ATTRIBUTE)?;
    }
    *xattrs.lock() = new;
    Ok(())
}

impl Inode for Dir {
    fn tag(&self) -> Option<&Tag> {
        Some(self.attributes.tag())
    }

    fn filesystem(&self) -> Option<Dev> {
        HOST.get().map(|host| host.dev)
    }

    fn handle(&self) -> Option<Handle> {
        Some(Handle {
            kind: KERNFS,
            bytes: inode_number(self.id).to_ne_bytes().to_vec(),
        })
    }

    fn above(&self) -> Result<Arc<dyn Inode>> {
        let above = with_tree(|tree| tree.above(self.id).map(|id| tree.handle(id)));
        Ok(above.ok_or(Errno::ESTALE)?)
    }

    fn metadata(&self) -> Metadata {
        let ino = inode_number(self.id);
        Metadata {
            nlink: 2 + self.children.load(Ordering::Relaxed),
            ..self
                .attributes
                .metadata(ino, FileType::Directory, Dev::default())
        }
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.attributes.set(attr)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let file = File::named(name);
        with_tree(|tree| {
            if let Some(file) = file.filter(|&file| self.visible(file) && tree.has(self.id, file)) {
                return Ok(self.file(file) as Arc<dyn Inode>);
            }
            let child = tree.child(self.id, name).ok_or(Errno::ENOENT)?;
            Ok(child as Arc<dyn Inode>)
        })
    }

    fn create(&self, name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        match node.kind {
            NodeKind::Directory => {}
            NodeKind::Regular => return Err(Errno::EACCES),
            _ => return Err(Errno::EPERM),
        }
        let file = File::named(name);
        let child = with_tree(|tree| {
            // Keep names reserved while cgroup.pressure temporarily
            // hides the resource files.
            if file.is_some_and(|file| {
                (self.visible(file) || self.pressure.is_some()) && tree.has(self.id, file)
            }) {
                return Err(Errno::EEXIST);
            }
            let child = tree.create(self.id, name, |id| {
                Dir::new(id, node.perm, node.uid, node.gid, Some(self))
            })?;
            if tree.has(child.id, File::MemoryCurrent) {
                child.count_memory(true, super::account(tree, self.id));
                super::io::charge(tree, child.id);
            }
            self.children.fetch_add(1, Ordering::Relaxed);
            Ok(child)
        })?;
        self.attributes.modified();
        Ok(child)
    }

    fn link(&self, _name: &[u8], _inode: &Arc<dyn Inode>) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn unlink(&self, _name: &[u8]) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn rmdir(&self, name: &[u8]) -> Result<()> {
        let still = io::hold_still();
        let mut counted = None;
        let removed = with_tree(|tree| {
            let child = tree.child(self.id, name);
            let has_io = |child: &Id| tree.controllers(*child).contains(Controllers::IO);
            counted = child.as_ref().map(|child| child.id).filter(has_io);
            tree.remove(self.id, name)?;
            if let Some(child) = &child {
                child.cpu.retire();
                if let Some(account) = child.count_memory(false, None) {
                    memory::close(&account);
                }
            }
            self.children.fetch_sub(1, Ordering::Relaxed);
            Ok::<_, Errno>(child)
        })?;
        io::fold(counted.as_slice(), self.id);
        drop(still);
        if let Some(child) = removed {
            if let Some(pressure) = &child.pressure {
                pressure.remove(child.id);
            }
        }
        self.attributes.modified();
        Ok(())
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

    /// Cookie `n + 1` comes after the file numbered `n`, and
    /// `INO_STRIDE + id` after group `id`.
    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        let (files, children) = with_tree(|tree| {
            let files: Vec<File> = File::all()
                .filter(|&file| self.visible(file) && tree.has(self.id, file))
                .collect();
            let children: BTreeMap<Id, Vec<u8>> = tree
                .children(self.id)
                .into_iter()
                .map(|(name, dir)| (dir.id, name))
                .collect();
            (files, children)
        });
        for file in files {
            let number = file as u64;
            let entry = DirEntry {
                ino: file_number(self.id, file),
                file_type: Some(FileType::Regular),
                name: file.name().as_bytes(),
                next: number + 1,
            };
            if number >= cookie && !emit(entry) {
                return Ok(());
            }
        }
        for (id, name) in children {
            let next = INO_STRIDE + id;
            let entry = DirEntry {
                ino: inode_number(id),
                file_type: Some(FileType::Directory),
                name: &name,
                next,
            };
            if next > cookie && !emit(entry) {
                return Ok(());
            }
        }
        Ok(())
    }

    fn getxattr(&self, name: &[u8]) -> Result<Vec<u8>> {
        self.xattrs.lock().get(name)
    }

    fn listxattr(&self) -> Result<Vec<u8>> {
        Ok(self.xattrs.lock().list())
    }

    fn setxattr(&self, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        self.xattrs.lock().set(name, value, flags)
    }

    fn removexattr(&self, name: &[u8]) -> Result<()> {
        self.xattrs.lock().remove(name)
    }
}

fn resource(file: File) -> Option<pressure::Resource> {
    match file {
        File::CpuPressure => Some(pressure::Resource::Cpu),
        File::IoPressure => Some(pressure::Resource::Io),
        File::MemoryPressure => Some(pressure::Resource::Memory),
        _ => None,
    }
}

/// A file of a group.
pub struct Node {
    group: Id,
    file: File,
    attributes: Attributes,
    xattrs: IrqSpinLock<Xattrs>,
    /// Counts what [`Dir::changed`] told.
    changes: AtomicU32,
    head: Head,
    this: Weak<Node>,
}

const _: () = assert!(shared_size::<Node>() <= 256);

impl Node {
    fn new(group: Id, file: File, (uid, gid): Owner) -> Arc<Node> {
        Arc::new_cyclic(|this| Node {
            group,
            file,
            attributes: Attributes::new(file.mode(), uid, gid),
            xattrs: IrqSpinLock::new(Xattrs::new()),
            changes: AtomicU32::new(1),
            head: Head::new(),
            this: this.clone(),
        })
    }

    fn own_peak(&self) -> Option<Arc<OwnPeak>> {
        (self.file == File::MemoryPeak).then(|| {
            Arc::new(OwnPeak {
                group: self.group,
                pages: AtomicU64::new(NOT_WRITTEN),
            })
        })
    }

    /// Whether nobody changed it since it was made for `owner`, but for its
    /// times.
    fn is_new(&self, (uid, gid): Owner) -> bool {
        let is_new = self.attributes.are_new(self.file.mode(), uid, gid);
        is_new && self.xattrs.lock().is_empty()
    }
}

impl Inode for Node {
    fn tag(&self) -> Option<&Tag> {
        Some(self.attributes.tag())
    }

    fn filesystem(&self) -> Option<Dev> {
        HOST.get().map(|host| host.dev)
    }

    fn metadata(&self) -> Metadata {
        self.attributes.metadata(
            file_number(self.group, self.file),
            FileType::Regular,
            Dev::default(),
        )
    }

    /// Takes the truncation of an opening to write, which changes nothing.
    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.attributes.set(&SetAttr {
            size: None,
            ..*attr
        })
    }

    fn open(&self, cred: &Cred) -> Result<Option<Arc<dyn FileOps>>> {
        if let Some(resource) = resource(self.file) {
            let monitor = super::pressure(self.group)?;
            let delegated =
                self.group != ROOT && delegates() && CgroupNs::current().root() == self.group;
            return monitor
                .open(
                    resource,
                    cred,
                    crate::psi::Interface::Cgroup { delegated },
                    Text::new(cred),
                )
                .map(Some);
        }
        Ok(Some(Arc::new(Opened {
            node: self.this.upgrade().expect("somebody opens it"),
            cred: cred.clone(),
            ns: sched::current()
                .user()
                .map(|thread| thread.namespaces().cgroup.clone()),
            text: Text::new(cred),
            seen: AtomicU32::new(0),
            peak: self.own_peak(),
        })))
    }

    fn getxattr(&self, name: &[u8]) -> Result<Vec<u8>> {
        self.xattrs.lock().get(name)
    }

    fn listxattr(&self) -> Result<Vec<u8>> {
        Ok(self.xattrs.lock().list())
    }

    fn setxattr(&self, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        self.xattrs.lock().set(name, value, flags)
    }

    fn removexattr(&self, name: &[u8]) -> Result<()> {
        self.xattrs.lock().remove(name)
    }
}

impl PollHead for Node {
    fn watch(&self, place: Pin<&WatchPlace>, watcher: Arc<dyn Watcher>, events: PollEvents) {
        self.head.watch(place, watcher, events);
    }

    fn unwatch(&self, place: Pin<&WatchPlace>) {
        self.head.unwatch(place);
    }
}

/// A file of a group that somebody opened.
struct Opened {
    node: Arc<Node>,
    /// The opener's, in whose name everything written through it is done.
    cred: Cred,
    /// The opener's too, unless that is the kernel.
    ns: Option<Arc<CgroupNs>>,
    text: Text,
    /// [`Node::changes`] when `text` was last written.
    seen: AtomicU32,
    /// What it has of its own if it is of `memory.peak`.
    peak: Option<Arc<OwnPeak>>,
}

/// The peak that an opening of `memory.peak` shows once it was written to.
struct OwnPeak {
    group: Id,
    /// The most pages in use from the write to this opening to the last one
    /// to any of the group, or [`NOT_WRITTEN`]. The account of the group
    /// counts from there.
    pages: AtomicU64,
}

const NOT_WRITTEN: u64 = u64::MAX;

/// Those that were written to.
static OWN_PEAKS: Mutex<Vec<Weak<OwnPeak>>> = Mutex::new(Vec::new());

impl OwnPeak {
    fn get(&self) -> Option<u64> {
        let pages = self.pages.load(Ordering::Relaxed);
        (pages != NOT_WRITTEN).then_some(pages)
    }

    /// Goes on from `pages`, and has the account tell of its writes.
    fn set(self: &Arc<OwnPeak>, all: &mut Vec<Weak<OwnPeak>>, pages: u64) -> Result<()> {
        all.retain(|peak| peak.strong_count() > 0);
        if self.get().is_none() {
            push(all, Arc::downgrade(self))?;
        }
        self.pages.store(pages, Ordering::Relaxed);
        Ok(())
    }

    /// Starts afresh, as the account does. What it has counted since the last
    /// start goes to the others of the group.
    fn restart(self: &Arc<OwnPeak>, account: &Account) -> Result<()> {
        let mut all = OWN_PEAKS.lock();
        self.set(&mut all, 0)?;
        let (pages, before) = account.restart_peak();
        for other in all.iter().filter_map(Weak::upgrade) {
            if other.group == self.group {
                other.pages.fetch_max(before, Ordering::Relaxed);
            }
        }
        self.pages.store(pages, Ordering::Relaxed);
        Ok(())
    }
}

impl Opened {
    fn account(&self) -> Option<Arc<Account>> {
        with_tree(|tree| tree.find(self.node.group))?.memory()
    }

    /// The most pages in use since `memory.peak` was written to through this
    /// opening, once it was.
    fn peak(&self) -> Option<u64> {
        let peak = self.peak.as_ref().filter(|peak| peak.get().is_some())?;
        let _no_restart = OWN_PEAKS.lock();
        let pages = peak.get()?;
        let recent = self.account().map_or(0, |account| account.recent_peak());
        Some(pages.max(recent))
    }
}

/// The control group namespace of who opened `file`, if it is a file here that
/// has one.
pub fn namespace_of(file: &OpenFile) -> Option<Arc<CgroupNs>> {
    file.ops_as::<Opened>()?.ns.clone()
}

/// What `file` is an opening of, if it is a file here.
pub fn written(file: &OpenFile) -> Option<Arc<dyn Written>> {
    file.ops_as::<Opened>().map(|it| it as _)
}

/// The file at `inode`, if it is one here.
pub fn node(inode: &Arc<dyn Inode>) -> Option<&Node> {
    let inode: &(dyn Any + Send + Sync) = &**inode;
    inode.downcast_ref()
}

impl Node {
    /// An opening of the file as it was under the last kernel.
    pub fn go_on(&self, arriving: Arriving<'_>) -> core::result::Result<Arc<dyn FileOps>, Why> {
        let Arriving {
            left,
            unread,
            opener,
            namespaces: _,
            groups,
            net: _,
            takes_none,
        } = arriving;
        let text = Text::arrived(opener, left, unread);
        if let Some(resource) = resource(self.file) {
            let monitor = super::pressure(self.group);
            let interface = crate::psi::Interface::Cgroup {
                delegated: takes_none,
            };
            let opened = monitor.and_then(|own| own.open(resource, opener, interface, text));
            return opened.map_err(|_| Why::Value("pressure that nobody measures"));
        }
        let changes = self.changes.load(Ordering::Acquire);
        Ok(Arc::new(Opened {
            node: self.this.upgrade().expect("somebody opens it"),
            cred: (**opener).clone(),
            ns: Some(groups),
            text,
            seen: changes.wrapping_sub(left.has_news.into()).into(),
            peak: self.own_peak(),
        }))
    }
}

/// Has `file` go on with its own peak, of so many `pages`.
pub fn go_on_with_peak(file: &OpenFile, pages: u64) -> core::result::Result<(), Why> {
    let opened = file.ops_as::<Opened>();
    let peak = opened.and_then(|opened| opened.peak.clone());
    let peak = peak.ok_or(Why::Value("a file without a peak"))?;
    let set = peak.set(&mut OWN_PEAKS.lock(), pages);
    set.map_err(|_| Why::NoMemory)
}

impl Written for Opened {
    fn why_not_left(&self) -> Option<&'static str> {
        None
    }

    fn leave(&self) -> Result<Left> {
        let changes = self.node.changes.load(Ordering::Acquire);
        let of_group = OfGroup {
            opener: self.ns.clone().filter(|ns| !ns.is_initial()),
            peak: self.peak.as_ref().and_then(|peak| peak.get()),
            trigger: None,
            takes_none: false,
        };
        Ok(Left {
            reading: self.text.leave()?,
            net: None,
            has_news: self.seen.load(Ordering::Relaxed) != changes,
            memory: None,
            of_group: (of_group.opener.is_some() || of_group.peak.is_some()).then_some(of_group),
        })
    }
}

impl FileOps for Opened {
    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.read_at(0, buf)
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> Result<usize> {
        self.write_at(0, buf)
    }

    fn size(&self) -> Option<u64> {
        Some(0)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let node = &self.node;
        self.text.read_at(offset, buf, || {
            let changes = node.changes.load(Ordering::Acquire);
            let mut text = super::read(node.group, node.file)?;
            if let Some(pages) = self.peak() {
                text = super::bytes_line(pages).into_bytes();
            }
            self.seen.store(changes, Ordering::Relaxed);
            Ok(text)
        })
    }

    fn write_at(&self, _offset: u64, buf: &[u8]) -> Result<usize> {
        let doer = Doer {
            cred: &self.cred,
            from: self.ns.as_ref().map_or(ROOT, |ns| ns.root()),
        };
        super::write(self.node.group, self.node.file, buf, &doer)?;
        if let (Some(peak), Some(account)) = (&self.peak, self.account()) {
            peak.restart(&account)?;
        }
        Ok(buf.len())
    }

    /// Always ready to read and write, and `PRI` while the file says
    /// something this opening has not read.
    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let ready = PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM;
        let unseen = self.node.changes.load(Ordering::Acquire) != self.seen.load(Ordering::Relaxed);
        if unseen || with_tree(|tree| tree.is_removed(self.node.group)) {
            ready | PollEvents::PRI | PollEvents::ERR
        } else {
            ready
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.node.clone())
    }
}
