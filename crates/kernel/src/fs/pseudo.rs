//! The kernel's configuration, debugging and tracing directories, the one of
//! programs that help the client of NFS, and hugetlbfs on a machine with one
//! huge page size but no reserved pages.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::{any::Any, fmt::Write};

use abi::Errno;
use spin::Once;
use vfs::{
    tmpfs::{self, Tmpfs, HUGE_PAGE_SIZE},
    Cred, Dev, DirEntry, FileSystem, FileType, FsStats, Inode, Metadata, NameLock, NewNode, Result,
    SetAttr,
};

use super::{
    attributes::Attributes,
    next_dev,
    nfsd::{
        list,
        nodes::{Directory, Id},
    },
    Kernel,
};
use crate::lkdtm;

#[derive(Default)]
struct Options {
    root: SetAttr,
    inodes: Option<u64>,
    // In huge pages. Percentages of the pool are always zero.
    size: Option<u64>,
    minimum: Option<u64>,
}

/// Linux memparse takes a numeric prefix and an optional binary suffix.
pub(crate) fn size(value: &str) -> Result<(u64, &str)> {
    if !value.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return Err(Errno::EINVAL);
    }
    let (radix, digits) = if value.starts_with("0x") || value.starts_with("0X") {
        (16, &value[2..])
    } else if value.starts_with('0') {
        (8, value)
    } else {
        (10, value)
    };
    let n = digits.chars().take_while(|c| c.is_digit(radix)).count();
    let (number, rest) = digits.split_at(n);
    let value = u64::from_str_radix(number, radix).map_err(|_| Errno::EINVAL)?;
    let suffix = rest.as_bytes().first().map(u8::to_ascii_uppercase);
    match b"KMGTPE".iter().position(|&c| Some(c) == suffix) {
        Some(i) => Ok((value << (10 * (i + 1)), &rest[1..])),
        None => Ok((value, rest)),
    }
}

fn pages(value: &str) -> Result<u64> {
    let (bytes, rest) = size(value)?;
    Ok(if rest.starts_with('%') {
        0
    } else {
        bytes / HUGE_PAGE_SIZE
    })
}

/// The directories of rpc_pipefs that `rpc.idmapd` and `nfsdcld` watch for the
/// pipe that each talks to the kernel through. They end without them. There is
/// never one for the first, so that rests.
const WATCHED: [&[u8]; 2] = [b"nfs", b"nfsd"];

/// Whether a filesystem of `kind` has options.
fn has_options(kind: &[u8]) -> bool {
    !matches!(kind, b"configfs" | b"rpc_pipefs")
}

impl Options {
    fn parse(kind: &[u8], options: &[u8], cred: &Cred) -> Result<Self> {
        let mut out = Self::default();
        let huge = kind == b"hugetlbfs";
        let text = core::str::from_utf8(options).map_err(|_| Errno::EINVAL)?;
        for item in text.split(',').filter(|item| !item.is_empty()) {
            let (key, value) = item.split_once('=').unwrap_or((item, ""));
            let id = || {
                let id = ::cgroup::number::integer(value).map_err(|_| Errno::EINVAL)?;
                u32::try_from(id).map_err(|_| Errno::EINVAL)
            };
            match key {
                _ if !has_options(kind) => return Err(Errno::EINVAL),
                "mode" => {
                    let mode = u32::from_str_radix(value, 8).map_err(|_| Errno::EINVAL)?;
                    out.root.perm = Some(mode & if huge { 0o1777 } else { 0o7777 });
                }
                "uid" => out.root.uid = Some(cred.user_ns.global_uid(id()?).ok_or(Errno::EINVAL)?),
                "gid" => out.root.gid = Some(cred.user_ns.global_gid(id()?).ok_or(Errno::EINVAL)?),
                "pagesize" if huge && size(value)?.0 == HUGE_PAGE_SIZE => {}
                "size" if huge => out.size = Some(pages(value)?),
                "min_size" if huge => out.minimum = Some(pages(value)?),
                "nr_inodes" if huge => out.inodes = Some(size(value)?.0),
                // debugfs has traditionally ignored unknown options.
                _ if kind == b"debugfs" && key != "source" => {}
                _ => return Err(Errno::EINVAL),
            }
        }
        Ok(out)
    }
}

pub fn check(kind: &[u8], options: &[u8], cred: &Cred) -> Result<()> {
    Options::parse(kind, options, cred).map(drop)
}

pub fn mount(kind: &[u8], text: &[u8], cred: &Cred) -> Result<Arc<dyn FileSystem>> {
    match kind {
        b"hugetlbfs" => Huge::mount(Options::parse(kind, text, cred)?, cred),
        _ => single(kind, text, cred, next_dev),
    }
}

/// The one of `kind` that the last kernel had with the number `dev`.
pub fn arrived(kind: &str, text: &[u8], dev: Dev) -> Result<Arc<dyn FileSystem>> {
    single(kind.as_bytes(), text, &Cred::root(), || dev)
}

/// Why the next kernel cannot make `filesystem` again from its options, if it
/// cannot.
pub fn why_not_left(filesystem: &dyn FileSystem) -> Option<&'static str> {
    let filesystem: Option<&Empty> = (filesystem as &dyn Any).downcast_ref();
    let Some(filesystem) = filesystem else {
        return Some("a filesystem that the next kernel cannot make again");
    };
    // The options of the others say it of their roots.
    let is_said = has_options(filesystem.name.as_bytes());
    if !is_said && !filesystem.root.own.are_new(filesystem.perm, 0, 0) {
        return Some("a filesystem whose owner or permissions were changed");
    }
    let are_new = filesystem.root.debugs.as_ref().is_none_or(Debugs::are_new);
    (!are_new).then_some("files of debugfs with other owners or permissions")
}

/// The file with this number of `filesystem`, which is an rpc_pipefs. Only its
/// directories have the same ones under each kernel.
pub fn directory(filesystem: &dyn FileSystem, inode: u64) -> Option<Arc<dyn Inode>> {
    let root = filesystem.root();
    let Some(place) = inode.checked_sub(2) else {
        return Some(root);
    };
    let name = WATCHED.get(usize::try_from(place).ok()?)?;
    root.lookup(name).ok()
}

/// The one filesystem of `kind`, which gets the number of `dev` if nobody has
/// mounted it.
fn single(
    kind: &[u8],
    text: &[u8],
    cred: &Cred,
    dev: impl FnOnce() -> Dev,
) -> Result<Arc<dyn FileSystem>> {
    // Mounting one again changes only the attributes explicitly supplied.
    static CONFIG: Once<Arc<Empty>> = Once::new();
    static DEBUG: Once<Arc<Empty>> = Once::new();
    static TRACE: Once<Arc<Empty>> = Once::new();
    static PIPES: Once<Arc<Empty>> = Once::new();
    let options = Options::parse(kind, text, cred)?;
    let (slot, name, magic, perm) = match kind {
        b"configfs" => (&CONFIG, "configfs", 0x62656570, 0o755),
        b"debugfs" => (&DEBUG, "debugfs", 0x64626720, 0o700),
        b"tracefs" => (&TRACE, "tracefs", 0x74726163, 0o700),
        b"rpc_pipefs" => (&PIPES, "rpc_pipefs", 0x67596969, 0o555),
        _ => return Err(Errno::ENODEV),
    };
    let fs = slot.call_once(|| {
        Arc::new(Empty {
            dev: dev(),
            name,
            magic,
            perm,
            root: Arc::new(Root {
                own: Attributes::new(perm, 0, 0),
                debugs: (name == "debugfs").then(Debugs::default),
                watched: if name == "rpc_pipefs" { &WATCHED } else { &[] },
            }),
        })
    });
    if options.root.changes_rights() {
        fs.root.setattr(&options.root)?;
    }
    Ok(fs.clone())
}

struct Root {
    own: Attributes,
    /// Only of debugfs.
    debugs: Option<Debugs>,
    /// The names of the empty directories in it, whose numbers follow its own.
    watched: &'static [&'static [u8]],
}

/// The files of debugfs, each of which is the same one at every lookup.
#[derive(Default)]
struct Debugs {
    crashes: Arc<lkdtm::Directory>,
    #[cfg(all(feature = "kcov", target_arch = "x86_64"))]
    coverage: Arc<crate::kcov::Node>,
}

impl Debugs {
    /// Whether nobody changed who may do what with them.
    fn are_new(&self) -> bool {
        #[cfg(all(feature = "kcov", target_arch = "x86_64"))]
        if !self.coverage.is_new() {
            return false;
        }
        self.crashes.is_new()
    }
}

impl Root {
    fn debugs(&self) -> Result<&Debugs> {
        self.debugs.as_ref().ok_or(Errno::ENOENT)
    }
}

impl Inode for Root {
    fn metadata(&self) -> Metadata {
        self.own.metadata(1, FileType::Directory, Dev::new(0, 0))
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.own.set(attr)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        match name {
            lkdtm::NAME => Ok(self.debugs()?.crashes.clone()),
            #[cfg(all(feature = "kcov", target_arch = "x86_64"))]
            crate::kcov::NAME => Ok(self.debugs()?.coverage.clone()),
            _ => {
                let place = self.watched.iter().position(|watched| *watched == name);
                match place.ok_or(Errno::ENOENT)? {
                    0 => Ok(Arc::new(Directory::new(
                        Id::new(self, 2),
                        || Ok(Vec::new()),
                    ))),
                    _ => Ok(list::directory()),
                }
            }
        }
    }

    fn create(&self, _: &[u8], _: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        Err(Errno::EPERM)
    }

    fn readdir(&self, pos: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        if self.debugs.is_some() && pos == 0 {
            emit(DirEntry {
                ino: lkdtm::INO,
                file_type: Some(FileType::Directory),
                name: lkdtm::NAME,
                next: 1,
            });
        }
        for (name, place) in self.watched.iter().zip(1..) {
            let is_new = place > pos;
            let entry = DirEntry {
                ino: place + 1,
                file_type: Some(FileType::Directory),
                name,
                next: place,
            };
            if is_new && !emit(entry) {
                break;
            }
        }
        Ok(())
    }
}

struct Empty {
    dev: Dev,
    name: &'static str,
    magic: i64,
    /// The permissions of its root when it is new.
    perm: u32,
    root: Arc<Root>,
}

fn ownership(root: Metadata, default: u32) -> String {
    let mut text = String::new();
    if root.uid != 0 {
        let _ = write!(text, ",uid={}", root.uid);
    }
    if root.gid != 0 {
        let _ = write!(text, ",gid={}", root.gid);
    }
    if root.perm != default {
        let _ = write!(text, ",mode={:o}", root.perm);
    }
    text
}

impl FileSystem for Empty {
    fn name(&self) -> &'static str {
        self.name
    }
    fn dev(&self) -> Dev {
        self.dev
    }
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn stats(&self) -> Option<FsStats> {
        Some(FsStats {
            magic: self.magic,
            block_size: vfs::PAGE_SIZE as u64,
            name_max: vfs::NAME_MAX as u64,
            ..FsStats::default()
        })
    }

    fn options(&self) -> String {
        if has_options(self.name.as_bytes()) {
            ownership(self.root.metadata(), self.perm)
        } else {
            String::new()
        }
    }

    fn reconfigure(&self, options: &[u8], cred: &Cred) -> Result<()> {
        let options = Options::parse(self.name.as_bytes(), options, cred)?;
        self.root.setattr(&options.root)
    }
}

/// A hugetlbfs, whose files are in a tree like that of a tmpfs.
pub struct Huge {
    tree: Arc<Tmpfs>,
}

impl Huge {
    /// `tree` as what it is mounted as.
    pub fn of(tree: Arc<Tmpfs>) -> Arc<dyn FileSystem> {
        match tree.huge() {
            Some(_) => Arc::new(Self { tree }),
            None => tree,
        }
    }

    pub fn tree(&self) -> &Arc<Tmpfs> {
        &self.tree
    }

    fn size(&self) -> tmpfs::Huge {
        self.tree.huge().unwrap_or_default()
    }

    fn mount(options: Options, cred: &Cred) -> Result<Arc<dyn FileSystem>> {
        let min = options.minimum.unwrap_or(0);
        if options.size.is_some_and(|max| min > max) {
            return Err(Errno::EINVAL);
        }
        if min != 0 {
            return Err(Errno::ENOMEM);
        }
        let tree = Tmpfs::hugetlbfs(
            next_dev(),
            Arc::new(Kernel),
            &options.root,
            cred,
            options.inodes,
            tmpfs::Huge {
                most: options.size,
                least: options.minimum,
            },
        )?;
        Ok(Self::of(tree))
    }
}

impl FileSystem for Huge {
    fn name(&self) -> &'static str {
        "hugetlbfs"
    }
    fn dev(&self) -> Dev {
        self.tree.dev()
    }
    fn root(&self) -> Arc<dyn Inode> {
        self.tree.root()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        self.tree.name_lock()
    }

    fn stats(&self) -> Option<FsStats> {
        let mut stats = self.tree.stats()?;
        stats.magic = 0x958458f6;
        stats.block_size = HUGE_PAGE_SIZE;
        let tmpfs::Huge { most, least } = self.size();
        if most.is_some() || least.is_some() {
            let blocks = most.unwrap_or(u64::MAX);
            stats.blocks = blocks;
            stats.free_blocks = blocks;
            stats.available_blocks = blocks;
            if self.tree.most_inodes().is_none() {
                stats.files = u64::MAX;
                stats.free_files = u64::MAX;
            }
        } else {
            stats.files = 0;
            stats.free_files = 0;
        }
        Some(stats)
    }

    fn options(&self) -> String {
        let mut text = ownership(self.tree.root().metadata(), 0o755);
        if let Some(limit) = self.tree.most_inodes() {
            let _ = write!(text, ",nr_inodes={limit}");
        }
        text += ",pagesize=2M";
        let tmpfs::Huge { most, least } = self.size();
        for (name, count) in [("size", most), ("min_size", least)] {
            if let Some(n) = count {
                let _ = write!(text, ",{name}={}", n * HUGE_PAGE_SIZE);
            }
        }
        text
    }
}
