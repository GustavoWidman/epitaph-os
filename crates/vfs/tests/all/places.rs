//! Mounts and the places of files that another kernel makes again from what
//! this one wrote of them are the same to every program.

use crate::common;
use crate::record;

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread;

use abi::{OpenFlags, Seals};
use common::*;
use cred::record::{Arrived as Users, Leaving as LeavingUsers};
use cred::{IdKind, NsKind, UserNs};
use handover::parts::{
    ApartTree, KernelFilesystem, Kind, NamedFile, Namespace, Node, Place, Shows, INITIAL,
};
use handover::section::Sink;
use handover::{Bytes, Record, Why};
use record::empty_record;
use vfs::notify::Identity;
use vfs::places::{
    self, rule_in_the_way, Arrived, Files, Gone, Known, Leaving, LookAhead, Mounts, Trees,
    WithTree, NO_FILESYSTEM,
};
use vfs::tmpfs::{self, Keeper, Tmpfs, Tree};
use vfs::{
    Access, Caller, Dev, Errno, FileSystem, FileType, FsContext, Inode, Metadata, MountFlags,
    MountNs, NameLock, NewMount, OpenFile, Page, Path, PeerGroups, Propagation, RenameMode,
    SetAttr, Told, Vfs, Whence, WriteErrors, NOTHING,
};

/// The numbers that the record has the filesystem at the bottom of the tree
/// with, and the one that is in none. Any other has its minor number.
const BOTTOM: u32 = 99;
const INTERNAL: u32 = 50;
/// That of one whose files the kernel makes itself.
const MADE: u32 = 60;
/// That of the one with the files of namespaces.
const NAMESPACES: u32 = 61;

/// What the kernel makes itself: the directories `on` and `on/42`, which is of
/// a process, and files in each of them.
struct Making {
    /// Paths that are not there, or [`A_FILE`].
    without: Mutex<Vec<&'static str>>,
}

struct Made {
    of: Arc<Making>,
    path: String,
}

const DIRECTORIES: [&str; 5] = ["", "on", "on/42", "on/42/fd", "other"];
/// Has `other` be a file.
const A_FILE: &str = "no directory";
const FILES: [&str; 4] = ["on/file", "on/42/status", "on/42/fd/0", "other/file"];

impl Making {
    fn new(without: &[&'static str]) -> Arc<Making> {
        let without = Mutex::new(without.into());
        Arc::new(Making { without })
    }

    fn remove(&self, path: &'static str) {
        self.without.lock().unwrap().push(path);
    }
}

/// Has the files of namespaces.
struct OfNamespaces;

struct OfNamespace {
    inode: u64,
    /// The one of mounts, if it is one.
    mounts: Option<Arc<MountNs>>,
}

impl FileSystem for OfNamespaces {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(OfNamespace {
            inode: 1,
            mounts: None,
        })
    }
    fn name_lock(&self) -> Option<&NameLock> {
        None
    }
    fn dev(&self) -> Dev {
        Dev::new(0, NAMESPACES)
    }
    fn name(&self) -> &'static str {
        "nsfs"
    }
}

impl Inode for OfNamespace {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(self.inode, FileType::Regular, 0o444)
    }
    fn setattr(&self, _: &SetAttr) -> vfs::Result<()> {
        Err(Errno::EPERM)
    }
    fn pins_mounts(&self) -> Option<&Arc<MountNs>> {
        self.mounts.as_ref()
    }
}

/// A mount of it.
struct Mounted(Arc<Making>);

impl FileSystem for Mounted {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(Made {
            of: self.0.clone(),
            path: String::new(),
        })
    }
    fn name_lock(&self) -> Option<&NameLock> {
        None
    }
    fn dev(&self) -> Dev {
        Dev::new(0, MADE)
    }
    fn name(&self) -> &'static str {
        "made"
    }
}

impl Made {
    fn is_directory(&self) -> bool {
        let is_file = self.of.without.lock().unwrap().contains(&A_FILE);
        DIRECTORIES.contains(&&*self.path) && !(is_file && self.path == "other")
    }
}

impl Inode for Made {
    fn metadata(&self) -> Metadata {
        let all = DIRECTORIES.iter().chain(&FILES);
        let place = all.zip(1..).find(|(path, _)| **path == self.path);
        let (kind, rdev) = match &*self.path {
            _ if self.is_directory() => (FileType::Directory, Dev::default()),
            "on/file" => (FileType::CharDevice, Dev::new(136, 3)),
            _ => (FileType::Regular, Dev::default()),
        };
        Metadata {
            uid: 1000,
            gid: 100,
            rdev,
            ..Metadata::kept_by_kernel(place.unwrap().1, kind, 0o555)
        }
    }
    fn identity(&self) -> Identity {
        Identity(MADE.into(), self.metadata().ino)
    }
    fn is_of_process(&self) -> bool {
        self.path.starts_with("on/42")
    }
    fn setattr(&self, _attr: &SetAttr) -> vfs::Result<()> {
        Err(Errno::EPERM)
    }
    fn lookup(&self, name: &[u8]) -> vfs::Result<Arc<dyn Inode>> {
        if !self.is_directory() {
            return Err(Errno::ENOTDIR);
        }
        let name = str::from_utf8(name).unwrap();
        let path = format!("{}/{name}", self.path);
        let path = path.trim_start_matches('/');
        let is_there = DIRECTORIES.contains(&path) || FILES.contains(&path);
        if !is_there || self.of.without.lock().unwrap().contains(&path) {
            return Err(Errno::ENOENT);
        }
        Ok(Arc::new(Made {
            of: self.of.clone(),
            path: path.into(),
        }))
    }
    fn unlink(&self, name: &[u8]) -> vfs::Result<()> {
        let path = format!("{}/{}", self.path, str::from_utf8(name).unwrap());
        let file = FILES.iter().find(|file| **file == path);
        self.of.remove(file.ok_or(Errno::ENOENT)?);
        Ok(())
    }
}

/// A kernel with filesystems in memory.
struct Kernel {
    world: World,
    /// The namespaces that were made from the first one.
    others: Vec<Arc<MountNs>>,
    /// Trees that are in none.
    apart: Vec<Arc<MountNs>>,
    made: Arc<Making>,
    filesystems: Vec<Arc<Tmpfs>>,
    internal: Path,
}

impl Kernel {
    fn new() -> Kernel {
        let World { clock, .. } = World::new();
        let root = Tmpfs::new(Dev::new(0, 1), clock.clone(), 0o755);
        let special = Arc::new(Special::default());
        let vfs = Vfs::new(root.clone(), Arc::new(SpecialHandle(special.clone())));
        let internal = Tmpfs::new(Dev::new(0, INTERNAL), clock.clone(), 0o777);
        Kernel {
            made: Making::new(&[]),
            filesystems: vec![root, internal.clone()],
            internal: Vfs::detached(internal),
            others: Vec::new(),
            apart: Vec::new(),
            world: World {
                clock,
                special,
                mounts: vfs.mounts().clone(),
                fs: FsContext::new(vfs.root()),
                vfs,
                files: vfs::FdTable::new(vfs::DEFAULT_NOFILE),
                cred: Arc::new(vfs::Cred::root()),
            },
        }
    }

    /// One with this filesystem at `/disk`.
    fn on(filesystem: Arc<dyn FileSystem>) -> Kernel {
        let kernel = Kernel::new();
        kernel.directories(&["/disk"]);
        let (at, flags) = (kernel.at("/disk"), MountFlags::default());
        let mounts = &kernel.world.mounts;
        mounts.mount(&at, filesystem, flags).unwrap();
        kernel
    }

    fn open_directory(&self, path: &str) -> Arc<OpenFile> {
        let flags = RDONLY | OpenFlags::O_DIRECTORY;
        self.world.file(self.world.open(path, flags, 0).unwrap())
    }

    fn at(&self, path: &str) -> Path {
        self.world.lookup(path).unwrap()
    }

    fn directories(&self, paths: &[&str]) {
        paths
            .iter()
            .for_each(|path| self.world.mkdir(path).unwrap());
    }

    /// Mounts a new filesystem with the number `minor`.
    fn mount(&mut self, path: &str, minor: u32, with: impl Into<NewMount>) {
        let filesystem = self.world.tmpfs(minor);
        self.filesystems.push(filesystem.clone());
        let at = self.at(path);
        self.world.mounts.mount(&at, filesystem, with).unwrap();
    }

    /// Mounts what the kernel makes itself.
    fn mount_made(&self, path: &str) {
        let filesystem = Arc::new(Mounted(self.made.clone()));
        let (at, flags) = (self.at(path), MountFlags::default());
        self.world.mounts.mount(&at, filesystem, flags).unwrap();
    }

    fn bind(&self, from: &str, to: &str) {
        let (from, to) = (self.at(from), self.at(to));
        self.world.mounts.bind(&from, &to, true).unwrap();
    }

    fn set(&self, path: &str, to: Propagation) {
        let at = self.at(path);
        self.world.mounts.set_propagation(&at, to, false).unwrap();
    }

    /// The file at `path`, which is made if there is none.
    fn open(&self, path: &str) -> Path {
        let fd = self.world.open(path, RDWR | CREAT, 0o644).unwrap();
        self.world.file(fd).path().unwrap().clone()
    }

    /// The record of all mounts and of these `paths`, as the next kernel
    /// reads it, and where they are in it.
    fn leave(&self, paths: &[&Path]) -> Result<(Record, Vec<Place>), Why> {
        let mut know = |filesystem: &Arc<dyn FileSystem>, is_internal: bool| {
            let number = match filesystem.name() {
                NOTHING => BOTTOM,
                _ => filesystem.dev().minor,
            };
            let is_made = [BOTTOM, MADE, NAMESPACES].contains(&number);
            match is_internal == (number == INTERNAL) {
                true => Ok(Known {
                    number,
                    is_made,
                    keeps_numbers: !is_made,
                    is_elsewhere: false,
                }),
                false => Err(Why::Value("no filesystem of a program")),
            }
        };
        let mut leaving = Leaving::new(&mut know);
        leaving.add_tree(&self.world.mounts, INITIAL)?;
        for (number, tree) in (1..).zip(self.others.iter().chain(&self.apart)) {
            leaving.add_tree(tree, number)?;
        }
        let places = paths.iter().map(|path| leaving.place(path));
        let places = places.collect::<Result<Vec<_>, _>>()?;
        for (path, place) in paths.iter().zip(&places) {
            // A rule is on the same file.
            if path.is_in_tree() && !path.inode().is_of_process() {
                assert_eq!(leaving.ruled(&path.object().1), Ok(Some(place.file)));
            }
        }
        let mut record = empty();
        let mut users = LeavingUsers::default();
        let held = leaving.finish(&mut record, &mut users, 77)?;
        for (number, other) in (1..).zip(&self.others) {
            record.namespaces.push(Namespace {
                number,
                inode: other.inode(),
                owner: users.number_of(other.owner()).unwrap(),
                maker: other.maker(),
                kind: Kind::Mounts,
            });
        }
        for (number, tree) in (self.others.len() as u32 + 1..).zip(&self.apart) {
            let owner = users.number_of(tree.owner()).unwrap();
            record.apart_trees.push(ApartTree { number, owner });
        }
        record.user_namespaces = users.record().unwrap();
        record.machine.next_namespace = u64::MAX;
        assert!(held.nameless.iter().all(|(of, _)| *of != MADE));
        let mut tree = Tree::default();
        let mut filesystems = self.filesystems.clone();
        filesystems.sort_by_key(|filesystem| filesystem.dev().minor);
        for filesystem in filesystems {
            let number = filesystem.dev().minor;
            let own = held.nameless.iter().filter(|(of, _)| *of == number);
            let own: Vec<_> = own.map(|(_, inode)| inode.clone()).collect();
            let left = filesystem.leave(number, &own, &mut tree, &mut Empty);
            record.memory_filesystems.push(left.unwrap());
        }
        record.memory_inodes = tree.inodes;
        record.memory_names = tree.names;
        record.memory_attributes = tree.attributes;
        let mut bytes = Vec::new();
        let (_, sum) = record.write(Buffer(&mut bytes)).unwrap();
        let record = Record::read(std::iter::once(&bytes[..]), sum).unwrap();
        if self.others.is_empty() && self.apart.is_empty() {
            assert_eq!(record.check_without_programs(&mut |_| true), Ok(()));
        }
        Ok((record, places))
    }

    /// The kernel after this one, and where it finds what was at `paths`.
    fn next(&self, paths: &[&Path]) -> (Kernel, Vec<Path>) {
        let (record, places) = self.leave(paths).unwrap();
        self.next_from(record, &places)
    }

    /// The same for a record of this kernel.
    fn next_from(&self, record: Record, places: &[Place]) -> (Kernel, Vec<Path>) {
        let (next, places, let_go) = self.next_without(record, places, &[]).unwrap();
        assert!(let_go.is_empty());
        (next, places)
    }

    /// The same for a kernel that does not make the files at the paths
    /// `without`, and where it let mounts go.
    fn next_without(
        &self,
        mut record: Record,
        places: &[Place],
        without: &[&'static str],
    ) -> Result<(Kernel, Vec<Path>, Vec<String>), Why> {
        let tree = Tree {
            inodes: std::mem::take(&mut record.memory_inodes),
            names: std::mem::take(&mut record.memory_names),
            attributes: std::mem::take(&mut record.memory_attributes),
        };
        let clock = &self.world.clock;
        let filesystems = record.memory_filesystems.iter();
        let filesystems =
            filesystems.map(|at| tmpfs::Arrived::build(at, &tree, clock.clone()).unwrap());
        let filesystems: Vec<_> = filesystems.collect();
        let internal = filesystems.iter().map(|at| at.filesystem());
        let mut internal = internal.filter(|at| at.dev().minor == INTERNAL);
        let internal = internal.next().unwrap().clone();
        let mut mounted = record.mounted_filesystems.iter();
        let kept = mounted.find_map(|own| Some((own.filesystem, own.internal?)));
        let mut next = Next {
            internal: match kept {
                Some((_, id)) => Vfs::detached_as(id, internal),
                None => Vfs::detached(internal),
            },
            made: Making::new(without),
            filesystems,
        };
        let users = Users::of(&record.user_namespaces)?;
        let mut arrived = Arrived::build(&mut record, &mut next, &users)?;
        let with_number = |number| arrived.with_number(number).unwrap().clone();
        let others = record.namespaces.iter();
        let others = others.map(|left| with_number(left.number)).collect();
        let apart = record.apart_trees.iter();
        let apart = apart.map(|left| with_number(left.number)).collect();
        if let Some((number, id)) = kept {
            assert_eq!(arrived.internal_mount(number), Some(id));
            assert_eq!(arrived.internal_mount(u32::MAX), None);
        }
        let let_go = arrived.let_go().iter();
        let let_go = let_go.map(|name| String::from_utf8(name.clone()).unwrap());
        let let_go = let_go.collect();
        let special = Arc::new(Special::default());
        let vfs = Vfs::arrived(
            arrived.namespace().clone(),
            Arc::new(SpecialHandle(special.clone())),
        );
        let paths = places.iter().map(|place| arrived.path(place, &mut next));
        let paths = paths.collect::<Result<Vec<_>, _>>()?;
        for (path, place) in paths.iter().zip(places) {
            if path.is_in_tree() {
                let (object, pin, is_directory) = arrived.ruled(place.file, &mut next).unwrap();
                assert!(object == path.object().0 && pin.stands());
                assert_eq!(is_directory, path.is_dir());
            }
        }
        let filesystems = next.filesystems.iter().map(|at| at.filesystem().clone());
        let kernel = Kernel {
            filesystems: filesystems.collect(),
            made: next.made.clone(),
            internal: next.internal.clone(),
            others,
            apart,
            world: World {
                clock: clock.clone(),
                special,
                mounts: vfs.mounts().clone(),
                fs: FsContext::new(vfs.root()),
                vfs,
                files: vfs::FdTable::new(vfs::DEFAULT_NOFILE),
                cred: Arc::new(vfs::Cred::root()),
            },
        };
        Ok((kernel, paths, let_go))
    }

    fn mounts(&self) -> Vec<Seen> {
        seen_in(&self.world.mounts)
    }

    /// Makes a namespace like the first one for a user of `owner`.
    fn copy(&mut self, owner: &UserNs, inode: u64) -> Arc<MountNs> {
        let counted = owner.count(NsKind::Mount, 7).unwrap().named(inode);
        let fs = self.world.fs.fork();
        let mounts = &self.world.mounts;
        let other = mounts.copy(owner.clone(), inode, counted, &fs).unwrap();
        self.others.push(other.clone());
        other
    }
}

fn seen_in(mounts: &MountNs) -> Vec<Seen> {
    let root = mounts.root();
    let roots = mounts.mount_roots();
    roots.iter().map(|mount| Seen::of(mount, &root)).collect()
}

/// The user namespace of a user of the first one.
fn lesser() -> UserNs {
    let root = vfs::Cred::root();
    let lesser = root.enter_new_user_ns(9).unwrap().user_ns;
    for kind in [IdKind::User, IdKind::Group] {
        lesser.set_map(kind, b"0 5000 10", &root, &root).unwrap();
    }
    lesser
}

/// What the next kernel has before there are mounts.
struct Next {
    made: Arc<Making>,
    filesystems: Vec<tmpfs::Arrived>,
    internal: Path,
}

impl Next {
    fn find(&self, number: u32) -> Option<&tmpfs::Arrived> {
        let mut all = self.filesystems.iter();
        all.find(|at| at.filesystem().dev().minor == number)
    }
}

impl Files for Next {
    fn filesystem(&mut self, number: u32, _: &Mounts<'_>) -> Result<Arc<dyn FileSystem>, Why> {
        let found = match number {
            BOTTOM => Some(vfs::nothing()),
            MADE => Some(Arc::new(Mounted(self.made.clone())) as _),
            NAMESPACES => Some(Arc::new(OfNamespaces) as _),
            _ => self.find(number).map(|at| at.filesystem().clone() as _),
        };
        found.ok_or(Why::Value(NO_FILESYSTEM))
    }

    fn internal(&self, filesystem: u32) -> Option<Path> {
        (filesystem == INTERNAL).then(|| self.internal.clone())
    }

    fn inode(&self, filesystem: u32, inode: u64) -> Option<Arc<dyn Inode>> {
        self.find(filesystem)?.inode(inode)
    }
    fn knows_numbers(&self, _: u32) -> bool {
        false
    }

    /// Those of mounts have the numbers from 1 and the inodes from 1001 on.
    fn namespace(&self, inode: u64, trees: &Trees) -> Option<Arc<dyn Inode>> {
        let number = inode.checked_sub(1000).filter(|number| *number < 1000);
        let mounts = number.and_then(|number| trees.with_number(number as u32).cloned());
        Some(Arc::new(OfNamespace { inode, mounts }))
    }
}

struct Buffer<'a>(&'a mut Vec<u8>);

impl Sink for Buffer<'_> {
    fn add(&mut self, bytes: &[u8]) -> Result<(), Why> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// Files without pages.
struct Empty;

impl Keeper for Empty {
    fn object_of(&mut self, _: &Arc<dyn Inode>, has_pages: bool) -> vfs::Result<u32> {
        assert!(!has_pages);
        Ok(0)
    }

    fn keep(&mut self, _: u32, _: u64, _: &Arc<Page>) -> vfs::Result<()> {
        unreachable!("no file has pages")
    }
}

/// A record of the filesystems whose files the kernel makes itself.
fn empty() -> Record {
    let mut record = empty_record();
    let made = [(MADE, "made"), (NAMESPACES, "nsfs"), (BOTTOM, NOTHING)];
    for (number, kind) in made {
        record.kernel_filesystems.push(KernelFilesystem {
            number,
            kind: Bytes(kind.into()),
            device: 0,
            options: Bytes(Vec::new()),
            shows: Shows::All,
        });
    }
    record
}

/// What programs see of a mount.
#[derive(Debug, PartialEq)]
struct Seen {
    id: u64,
    below: u64,
    at: Vec<u8>,
    part: Vec<u8>,
    flags: MountFlags,
    source: Vec<u8>,
    is_read_only: bool,
    groups: PeerGroups,
    dev: Dev,
}

impl Seen {
    fn of(mount: &Path, root: &Path) -> Seen {
        Seen {
            id: mount.mount_id(),
            below: mount.parent_mount_id(),
            at: mount.name_from(root),
            part: mount.mounted_part(),
            flags: mount.mount_flags(),
            source: mount.filesystem_source(),
            is_read_only: mount.filesystem_read_only(),
            groups: mount.peer_groups(root),
            dev: mount.dev(),
        }
    }
}

/// What a program sees of a file that it has.
#[derive(Debug, PartialEq)]
struct Had {
    name: Vec<u8>,
    is_unlinked: bool,
    mount: u64,
    /// The inodes of the file and of the directories that it is in.
    lineage: Vec<u64>,
}

impl Had {
    fn of(path: &Path, root: &Path) -> Had {
        let lineage = path.lineage();
        Had {
            name: path.name_from(root),
            is_unlinked: path.is_unlinked(),
            mount: path.mount_id(),
            lineage: lineage.iter().map(|inode| inode.metadata().ino).collect(),
        }
    }
}

/// Whether the next kernel has all mounts and what was at `paths`.
fn go_on(kernel: &Kernel, paths: &[&Path]) -> (Kernel, Vec<Path>) {
    let (next, places) = kernel.next(paths);
    assert_eq!(next.mounts(), kernel.mounts());
    let had = |paths: &[&Path], root: &Path| -> Vec<Had> {
        paths.iter().map(|path| Had::of(path, root)).collect()
    };
    let there: Vec<&Path> = places.iter().collect();
    assert_eq!(
        had(&there, &next.world.mounts.root()),
        had(paths, &kernel.world.mounts.root())
    );
    (next, places)
}

/// A root with something mounted on it, over that, and on a file.
fn a_few_mounts() -> Kernel {
    let mut kernel = Kernel::new();
    kernel.directories(&["/a", "/b", "/c", "/c/d"]);
    kernel.open("/file");
    let with = NewMount {
        flags: MountFlags::NOSUID | MountFlags::NODEV | MountFlags::RELATIME,
        source: Some(b"some where".into()),
        ..NewMount::default()
    };
    kernel.mount("/a", 20, with);
    kernel.directories(&["/a/x", "/a/x/y"]);
    kernel.mount("/a/x", 21, MountFlags::RDONLY);
    kernel.mount("/a/x", 22, MountFlags::NOEXEC);
    kernel.open("/a/x/one");
    kernel.bind("/a/x/one", "/file");
    kernel.bind("/c/d", "/b");
    kernel
}

#[test]
fn mounts_are_where_they_were() {
    let kernel = a_few_mounts();
    let at = kernel.at("/a");
    let flags = MountFlags::NOSUID | MountFlags::RDONLY;
    let mounts = &kernel.world.mounts;
    mounts.set_flags(&at, false, None, |_| flags).unwrap();
    let (next, _) = go_on(&kernel, &[]);
    assert_eq!(next.world.mounts.changes(), 0);
    // One more kernel finds the same, and no new mount has the id of another.
    let (mut last, _) = go_on(&next, &[]);
    let ids: Vec<u64> = last.mounts().iter().map(|mount| mount.id).collect();
    last.mount("/c", 23, MountFlags::default());
    assert!(!ids.contains(&last.at("/c").mount_id()));
}

/// A record of the next kernel says the same as the one that it came from, also
/// of what no program sees.
#[test]
fn nothing_of_a_mount_is_left_out() {
    let mut kernel = a_few_mounts();
    let with = NewMount {
        read_only: true,
        ..NewMount::default()
    };
    kernel.mount("/c", 30, with);
    let path = kernel.open("/a/x/one");
    let expired = kernel.world.mounts.expire(kernel.at("/b"));
    assert_eq!(expired, Err(vfs::Errno::EAGAIN));
    let (mut record, places) = kernel.leave(&[&path]).unwrap();
    assert!(record.mounts.iter().any(|mount| mount.is_expiring));
    // As in a copy for a less privileged user.
    record.mounts[2].is_locked = true;
    record.mounts[2].kept_flags = MountFlags::NODEV.0;
    let numbers = record.next_numbers.as_mut().unwrap();
    numbers.mount += 1_000_000;
    numbers.group += 1_000_000;
    let numbers = numbers.clone();

    let (mut next, paths) = kernel.next_from(record.clone(), &places);
    let (again, there) = next.leave(&[&paths[0]]).unwrap();
    assert_eq!(there, places);
    assert_eq!(again.mounts, record.mounts);
    assert_eq!(again.mounted_filesystems, record.mounted_filesystems);
    assert_eq!(again.named_files, record.named_files);

    next.directories(&["/new"]);
    next.mount("/new", 31, MountFlags::default());
    next.set("/new", Propagation::Shared);
    let new = next.at("/new");
    assert!(new.mount_id() >= numbers.mount);
    let groups = new.peer_groups(&next.world.mounts.root());
    assert!(groups.shared >= Some(numbers.group));
}

#[test]
fn files_are_where_they_were() {
    let kernel = a_few_mounts();
    let world = &kernel.world;
    let named = kernel.open("/c/d/named");
    let through_bind = kernel.open("/b/named");
    let on_top = kernel.open("/a/x/one");
    let on_file = kernel.at("/file");
    let gone = kernel.open("/c/gone");
    world.unlink("/c/gone").unwrap();
    // Another file has the name.
    let replaced = kernel.open("/c/new");
    world.unlink("/c/new").unwrap();
    let new = kernel.open("/c/new");
    // A file that was gone before its directory.
    kernel.directories(&["/c/old", "/c/old/older"]);
    let lost = kernel.open("/c/old/older/lost");
    world.unlink("/c/old/older/lost").unwrap();
    let older = kernel.at("/c/old/older");
    for path in ["/c/old/older", "/c/old"] {
        world.rmdir(path).unwrap();
    }
    let fd = world
        .open("/c", RDWR | OpenFlags::O_TMPFILE, 0o600)
        .unwrap();
    let never_named = world.file(fd).path().unwrap().clone();
    // One whose name went without a word to those who have it.
    let removed = kernel.open("/c/removed");
    kernel.at("/c").inode().unlink(b"removed").unwrap();
    let all = [
        &named,
        &through_bind,
        &on_top,
        &on_file,
        &gone,
        &replaced,
        &new,
        &lost,
        &older,
        &never_named,
        &kernel.at("/a/x"),
        &kernel.at("/"),
    ];
    let (next, places) = go_on(&kernel, &all);
    // Two have the same file, which a third one finds by its name.
    assert!(next.at("/c/d/named").same(&places[0]));
    assert!(Arc::ptr_eq(places[0].inode(), places[1].inode()));
    assert!(next.at("/c/new").same(&places[6]));
    // The two that are in one directory that is gone.
    assert!(Arc::ptr_eq(&places[7].lineage()[1], places[8].inode()));

    // One that got the name of its file back, by way of another one.
    let linked = kernel.open("/c/linked");
    world.link("/c/linked", "/c/other").unwrap();
    world.unlink("/c/linked").unwrap();
    world.link("/c/other", "/c/linked").unwrap();
    go_on(&kernel, &[&linked]);

    let (_, places) = kernel.next(&[&removed]);
    let root = kernel.world.mounts.root();
    let had = Had {
        is_unlinked: true,
        ..Had::of(&removed, &root)
    };
    assert_eq!(Had::of(&places[0], &root), had);

    // The same for a directory, with a file that still has its name in it.
    kernel.directories(&["/c/moved"]);
    let inside = kernel.open("/c/moved/inside");
    let directory = kernel.at("/c").inode().clone();
    let to = kernel.at("/c/d").inode().clone();
    directory
        .rename(b"moved", &to, b"other", RenameMode::Replace)
        .unwrap();
    let (_, places) = kernel.next(&[&inside]);
    assert_eq!(places[0].metadata().ino, inside.metadata().ino);
    assert!(places[0].is_unlinked());
}

#[test]
fn files_of_the_kernel_are_in_no_tree() {
    let kernel = a_few_mounts();
    let files = &kernel.filesystems[1];
    let inode = files
        .unnamed_file(0o777, 0, 0, true, Seals::empty())
        .unwrap();
    let path = kernel.internal.unnamed(b"memfd:a/b", inode);
    let (next, places) = go_on(&kernel, &[&path]);
    let root = next.world.mounts.root();
    assert_eq!(places[0].name_from(&root), b"/memfd:a/b");
    assert_eq!(places[0].mount_id(), next.internal.mount_id());
    assert!(places[0].is_unlinked());
}

/// A group, those that hear from it and from each other, and one mount that
/// nobody may bind.
#[test]
fn only_files_with_the_same_numbers_are_found_by_them() {
    let filesystem = Tmpfs::new(Dev::new(0, 7), World::new().clock, 0o755);
    let filesystem: Arc<dyn FileSystem> = filesystem;
    for (is_made, keeps_numbers) in [(false, true), (true, true), (true, false)] {
        let mut know = |_: &Arc<dyn FileSystem>, _: bool| {
            Ok(Known {
                number: 7,
                is_made,
                keeps_numbers,
                is_elsewhere: false,
            })
        };
        let number = Leaving::new(&mut know).number_of(&filesystem, &filesystem.root());
        let expected = match keeps_numbers {
            true => Ok(7),
            false => Err(Why::Value(vfs::places::MADE)),
        };
        assert_eq!(number, expected);
    }
}

/// A machine that has files, and what it is asked.
#[derive(Default)]
struct Machine {
    is_silent: AtomicBool,
    has_removed: AtomicBool,
    looked: Mutex<Vec<Vec<u8>>>,
    /// Runs during the next look at a name.
    during: Mutex<Option<During>>,
}

type During = Box<dyn FnOnce() + Send>;

/// The directory 1 has the directory 2, and that the files 3 and 4.
struct Remote {
    at: Arc<Machine>,
    number: u64,
}

impl FileSystem for Remote {
    fn root(&self) -> Arc<dyn Inode> {
        self.file(1)
    }
    fn name_lock(&self) -> Option<&NameLock> {
        None
    }
    fn dev(&self) -> Dev {
        Dev::new(0, 1)
    }
    fn name(&self) -> &'static str {
        "remote"
    }
}

impl Remote {
    fn file(&self, number: u64) -> Arc<Remote> {
        let at = self.at.clone();
        Arc::new(Remote { at, number })
    }
}

impl Inode for Remote {
    fn metadata(&self) -> Metadata {
        let kind = match self.number {
            1 | 2 => FileType::Directory,
            _ => FileType::Regular,
        };
        // Not what the record has for a number.
        Metadata::kept_by_kernel(self.number + 100, kind, 0o755)
    }
    fn kept_number(&self) -> u64 {
        self.number
    }
    fn identity(&self) -> Identity {
        Identity(1, self.number)
    }
    fn setattr(&self, _: &SetAttr) -> vfs::Result<()> {
        Err(Errno::EPERM)
    }
    fn lookup(&self, name: &[u8]) -> vfs::Result<Arc<dyn Inode>> {
        assert!(!self.at.is_silent.load(Relaxed), "nobody answers");
        self.at.looked.lock().unwrap().push(name.to_vec());
        let during = self.at.during.lock().unwrap().take();
        if let Some(during) = during {
            during();
        }
        match (self.number, name) {
            (1, b"d") => Ok(self.file(2)),
            (2, b"kept") => Ok(self.file(3)),
            (2, b"gone") if !self.at.has_removed.load(Relaxed) => Ok(self.file(4)),
            _ => Err(Errno::ENOENT),
        }
    }
    fn unlink(&self, _: &[u8]) -> vfs::Result<()> {
        self.at.has_removed.store(true, Relaxed);
        Ok(())
    }
}

/// Both kernels have what is there with other means than its name.
impl Files for Remote {
    fn filesystem(&mut self, number: u32, _: &Mounts<'_>) -> Result<Arc<dyn FileSystem>, Why> {
        Ok(match number {
            BOTTOM => vfs::nothing(),
            _ => self.file(1),
        })
    }
    fn internal(&self, _: u32) -> Option<Path> {
        None
    }
    fn inode(&self, _: u32, inode: u64) -> Option<Arc<dyn Inode>> {
        Some(self.file(inode))
    }
    fn knows_numbers(&self, filesystem: u32) -> bool {
        filesystem != BOTTOM
    }
    fn namespace(&self, _: u64, _: &Trees) -> Option<Arc<dyn Inode>> {
        None
    }
}

/// All files that have a place are held, with a name or not, and one that
/// somebody only watches. Those of a machine that says nothing are there again.
#[test]
fn files_of_another_machine_go_on_without_a_question_to_it() {
    let machine = Arc::new(Machine::default());
    let at = machine.clone();
    let mut remote = Remote { at, number: 1 };
    let vfs = Vfs::new(remote.file(1), Arc::new(SpecialHandle(Arc::default())));
    let mounts = vfs.mounts();
    let [kept, gone] = [&b"/d/kept"[..], b"/d/gone"].map(|path| within(&vfs, mounts, path));
    let (fs, files) = (
        FsContext::new(mounts.root()),
        vfs::FdTable::new(vfs::DEFAULT_NOFILE),
    );
    let caller = Caller {
        fs: &fs,
        files: &files,
        cred: &Arc::new(vfs::Cred::root()),
    };
    let flags = abi::AtFlags::empty();
    vfs.unlinkat(&caller, abi::AT_FDCWD, b"/d/gone", flags)
        .unwrap();
    machine.is_silent.store(true, Relaxed);

    let mut know = |filesystem: &Arc<dyn FileSystem>, _: bool| {
        let is_bottom = filesystem.name() == NOTHING;
        Ok(Known {
            number: if is_bottom { BOTTOM } else { 1 },
            is_made: is_bottom,
            keeps_numbers: false,
            is_elsewhere: !is_bottom,
        })
    };
    let mut leaving = Leaving::new(&mut know);
    leaving.add_tree(mounts, INITIAL).unwrap();
    let places = [&kept, &gone].map(|path| leaving.place(path).unwrap());
    let watched: Arc<dyn Inode> = Remote {
        at: machine.clone(),
        number: 1,
    }
    .file(5);
    assert_eq!(leaving.number_of(kept.filesystem(), &watched), Ok(1));
    let mut record = empty_record();
    let mut users = LeavingUsers::default();
    let held = leaving.finish(&mut record, &mut users, 77).unwrap();
    assert!(held.nameless.is_empty());
    let held = held.elsewhere.iter();
    let held: Vec<_> = held.map(|(of, file)| (*of, file.kept_number())).collect();
    assert_eq!(held, [(1, 5), (1, 1), (1, 2), (1, 3), (1, 4)]);

    record.user_namespaces = users.record().unwrap();
    let users = Users::of(&record.user_namespaces).unwrap();
    let mut arrived = Arrived::build(&mut record, &mut remote, &users).unwrap();
    let again = places.map(|place| arrived.path(&place, &mut remote).unwrap());
    assert_eq!(
        again.each_ref().map(|path| path.inode().kept_number()),
        [3, 4]
    );
    assert_eq!(again.each_ref().map(Path::is_unlinked), [false, true]);
    let root = arrived.namespace().root();
    assert_eq!(again[0].name_from(&root), b"/d/kept");
    // Who looks the name up finds the same place.
    machine.is_silent.store(false, Relaxed);
    let vfs = Vfs::arrived(
        arrived.namespace().clone(),
        Arc::new(SpecialHandle(Arc::default())),
    );
    let found = within(&vfs, vfs.mounts(), b"/d/kept");
    assert_eq!(found.object().0, again[0].object().0);
}

/// A filesystem that is made of others, with its own files in memory.
struct Layers {
    root: Arc<Tmpfs>,
    layers: Vec<Path>,
}

impl FileSystem for Layers {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.root()
    }
    fn name_lock(&self) -> Option<&NameLock> {
        self.root.name_lock()
    }
    fn dev(&self) -> Dev {
        self.root.dev()
    }
    fn name(&self) -> &'static str {
        "layers"
    }
    fn layer(&self, at: usize) -> Option<&Path> {
        self.layers.get(at)
    }
}

/// Gives the same filesystems again, and the one that is made of others with
/// the mounts that the record has for it.
struct SameAgain {
    all: Vec<Arc<dyn FileSystem>>,
    root: Arc<Tmpfs>,
    layers: Vec<u32>,
    made: Option<Arc<Layers>>,
}

impl Files for SameAgain {
    fn filesystem(&mut self, number: u32, mounts: &Mounts<'_>) -> Result<Arc<dyn FileSystem>, Why> {
        if number as usize <= self.all.len() {
            return Ok(self.all[number as usize - 1].clone());
        }
        let layers = self.layers.iter().map(|&layer| mounts.root(layer).unwrap());
        let made = Arc::new(Layers {
            root: self.root.clone(),
            layers: layers.collect(),
        });
        self.made = Some(made.clone());
        Ok(made)
    }

    fn internal(&self, _: u32) -> Option<Path> {
        None
    }

    fn inode(&self, _: u32, _: u64) -> Option<Arc<dyn Inode>> {
        None
    }
    fn knows_numbers(&self, _: u32) -> bool {
        false
    }

    fn namespace(&self, _: u64, _: &Trees) -> Option<Arc<dyn Inode>> {
        None
    }
}

/// The files of a filesystem that has a layer on another machine are found by
/// their numbers, and the machine is asked for no name.
#[test]
fn a_layer_of_another_machine_is_not_asked_for_names() {
    let kernel = Kernel::new();
    kernel.directories(&["/a", "/b"]);
    let machine = Arc::new(Machine::default());
    let remote = |number| Remote {
        at: machine.clone(),
        number,
    };
    let (mounts, flags) = (&kernel.world.mounts, MountFlags::default());
    let own: Arc<dyn FileSystem> = Arc::new(remote(1));
    mounts.mount(&kernel.at("/a"), own, flags).unwrap();
    let layer = mounts.layer(&kernel.at("/a"), &vfs::Cred::root());
    let filesystem: Arc<dyn FileSystem> = Arc::new(OnRemote {
        own: remote(1),
        layer: layer.unwrap(),
    });
    let above = filesystem.clone();
    mounts.mount(&kernel.at("/b"), above, flags).unwrap();
    let kept = kernel.at("/b/d/kept");
    machine.is_silent.store(true, Relaxed);

    let mut know = |filesystem: &Arc<dyn FileSystem>, _: bool| {
        let (number, is_elsewhere) = match filesystem.name() {
            "remote" => (1, true),
            "on remote" => (2, true),
            _ => (3, false),
        };
        Ok(Known {
            number,
            is_made: false,
            keeps_numbers: number != 1,
            is_elsewhere,
        })
    };
    let mut leaving = Leaving::new(&mut know);
    leaving.add_tree(mounts, INITIAL).unwrap();
    leaving.place(&kept).unwrap();
    assert_eq!(leaving.number_of(&filesystem, kept.inode()), Ok(2));
    let mut record = empty_record();
    let mut users = LeavingUsers::default();
    let held = leaving.finish(&mut record, &mut users, 77).unwrap();
    let numbers = |files: &places::HeldFiles| -> Vec<_> {
        let all = files.iter().map(|(of, file)| (*of, file.kept_number()));
        all.collect()
    };
    // The root of the layer, which the other files are on.
    assert_eq!(numbers(&held.elsewhere), [(1, 1)]);
    assert_eq!(numbers(&held.in_layers), [(2, 3), (2, 1), (2, 2), (2, 3)]);
}

/// A filesystem on a layer that another machine has, with the same files.
struct OnRemote {
    own: Remote,
    layer: Path,
}

impl FileSystem for OnRemote {
    fn root(&self) -> Arc<dyn Inode> {
        self.own.root()
    }
    fn name_lock(&self) -> Option<&NameLock> {
        None
    }
    fn dev(&self) -> Dev {
        Dev::new(0, 2)
    }
    fn name(&self) -> &'static str {
        "on remote"
    }
    fn layer(&self, at: usize) -> Option<&Path> {
        (at == 0).then_some(&self.layer)
    }
}

/// Each name that a record asks for is looked up once ahead of it: those of
/// open files, of the places of mounts and of what layers show. Nobody looks for
/// one in a filesystem that may have others wait.
#[test]
fn names_are_looked_up_once_ahead_of_a_record() {
    let kernel = Kernel::new();
    kernel.directories(&["/a", "/b"]);
    let machine = Arc::new(Machine::default());
    let remote = |number| Remote {
        at: machine.clone(),
        number,
    };
    let (mounts, flags) = (&kernel.world.mounts, MountFlags::default());
    mounts
        .mount(&kernel.at("/a"), Arc::new(remote(1)), flags)
        .unwrap();
    let layer = mounts.layer(&kernel.at("/a/d"), &vfs::Cred::root());
    let above = Arc::new(OnRemote {
        own: remote(1),
        layer: layer.unwrap(),
    });
    mounts.mount(&kernel.at("/b"), above, flags).unwrap();
    let on_it = kernel.world.tmpfs(7);
    mounts.mount(&kernel.at("/a/d"), on_it, flags).unwrap();
    let (kept, other) = (kernel.at("/b/d/kept"), kernel.at("/a/d"));
    let looked = || std::mem::take(&mut *machine.looked.lock().unwrap());
    looked();

    let is_on_disk = |filesystem: &Arc<dyn FileSystem>| filesystem.name() == "remote";
    let mut ahead = LookAhead::new(&is_on_disk);
    assert!(ahead.note(&kept));
    ahead.look().unwrap();
    // What its layer shows, and not the file itself.
    assert_eq!(looked(), [b"d"]);
    assert_eq!(ahead.names(), 1);
    let tree: &WithTree<'_> = &|look| look(mounts);
    ahead.tree(tree).unwrap();
    assert_eq!(looked(), [b""; 0]);

    let mut ahead = LookAhead::new(&is_on_disk);
    ahead.tree(tree).unwrap();
    // The place of the third mount, which the layer shows as well.
    assert_eq!(looked(), [b"d"]);

    let all = |_: &Arc<dyn FileSystem>| true;
    let mut ahead = LookAhead::new(&all);
    assert!(ahead.note(&kept));
    assert!(!ahead.note(&other), "one is noted already");
    ahead.look().unwrap();
    assert_eq!(looked(), [&b"kept"[..], b"d", b"d"]);
    assert!(!ahead.note(&kept), "it had its turn");
    assert!(!ahead.note(&kernel.internal), "its mount is in no tree");
    ahead.look().unwrap();
    assert_eq!(looked(), [b""; 0]);
}

/// Programs run while names are looked up. A file that nobody has any more is
/// gone at once, and the mount that it was on can be unmounted, which waits for
/// the look.
#[test]
fn a_look_ahead_of_a_record_holds_nothing_of_a_program() {
    let kernel = Kernel::new();
    kernel.directories(&["/a"]);
    let machine = Arc::new(Machine::default());
    let at = machine.clone();
    let mounts = kernel.world.mounts.clone();
    let remote = Arc::new(Remote { at, number: 1 });
    mounts
        .mount(&kernel.at("/a"), remote, MountFlags::default())
        .unwrap();
    let (top, kept) = (kernel.at("/a"), kernel.at("/a/d/kept"));

    let all = |_: &Arc<dyn FileSystem>| true;
    let mut ahead = LookAhead::new(&all);
    assert!(ahead.note(&kept));
    let (send, unmounted) = channel();
    *machine.during.lock().unwrap() = Some(Box::new(move || {
        let file = Arc::downgrade(kept.inode());
        drop(kept);
        assert!(file.upgrade().is_none(), "the look has the file");
        let unmount = thread::spawn(move || mounts.unmount(top, false));
        send.send(unmount).unwrap();
    }));
    ahead.look().unwrap();
    let unmount = unmounted.recv().unwrap();
    assert_eq!(unmount.join().unwrap(), Ok(()));
    let looked = machine.looked.lock().unwrap();
    assert_eq!(looked[looked.len() - 2..], [&b"kept"[..], b"d"]);
}

/// Each mount is looked at once, also if the program ends by which the look came
/// to the namespace and another one leads there again.
#[test]
fn a_look_ahead_of_a_record_goes_on_in_a_namespace() {
    let mut kernel = Kernel::new();
    kernel.directories(&["/a", "/b"]);
    kernel.mount("/a", 7, MountFlags::default());
    kernel.mount("/b", 8, MountFlags::default());
    let mounts = &kernel.world.mounts;
    // For its number, the two mounts at the bottom and the one on `/a`.
    let left = Cell::new(4);
    let all = |_: &Arc<dyn FileSystem>| true;
    let mut ahead = LookAhead::new(&all);
    let of_one_that_ends: &WithTree<'_> = &|look| {
        if left.replace(left.get() - 1) > 0 {
            look(mounts);
        }
    };
    ahead.tree(of_one_that_ends).unwrap();
    assert_eq!((left.get(), ahead.names()), (-1, 1));
    ahead.tree(&|look| look(mounts)).unwrap();
    assert_eq!(ahead.names(), 2);
}

/// Those below come first, and what somebody has of the filesystem on them is
/// not for those that have files without a name. The mounts of its layers are
/// in no tree under either kernel.
#[test]
fn a_filesystem_on_others_comes_after_those() {
    let mut kernel = Kernel::new();
    kernel.directories(&["/a", "/b", "/c"]);
    kernel.mount("/a", 7, MountFlags::default());
    kernel.mount("/b", 8, MountFlags::default());
    let (mounts, root) = (&kernel.world.mounts, vfs::Cred::root());
    let layer = |path: &str| mounts.layer(&kernel.at(path), &root).unwrap();
    let above = Arc::new(Layers {
        root: kernel.world.tmpfs(9),
        layers: ["/a", "/b", "/a"].map(layer).to_vec(),
    });
    let filesystem: Arc<dyn FileSystem> = above.clone();
    let flags = MountFlags::default();
    mounts
        .mount(&kernel.at("/c"), above.clone(), flags)
        .unwrap();
    let mut seen: Vec<Arc<dyn FileSystem>> = Vec::new();
    let mut know = |filesystem: &Arc<dyn FileSystem>, _: bool| {
        let at = seen.iter().position(|own| Arc::ptr_eq(own, filesystem));
        let at = at.unwrap_or_else(|| {
            seen.push(filesystem.clone());
            seen.len() - 1
        });
        Ok(Known {
            number: at as u32 + 1,
            is_made: false,
            keeps_numbers: true,
            is_elsewhere: false,
        })
    };
    let mut leaving = Leaving::new(&mut know);
    leaving.add_tree(mounts, INITIAL).unwrap();
    let place = leaving.place(&kernel.at("/c")).unwrap();
    let number = leaving.number_of(&filesystem, &filesystem.root()).unwrap();
    let mut record = empty_record();
    let mut users = LeavingUsers::default();
    let held = leaving.finish(&mut record, &mut users, 77).unwrap();
    let below = seen.iter().position(|own| Arc::ptr_eq(own, &filesystem));
    assert_eq!(below, Some(seen.len() - 1));
    assert_eq!(number as usize, seen.len());
    let layers = &held.layered[0].1;
    assert_eq!(held.layered, [(number, layers.clone())]);
    let of = |mount: u32| &record.mounts[mount as usize - 1];
    assert!(layers.iter().all(|&layer| {
        let mount = of(layer);
        layer < place.mount && mount.is_internal && mount.tree.is_none()
    }));
    let ids = layers.iter().map(|&layer| of(layer).id);
    assert!(ids.eq(above.layers.iter().map(Path::mount_id)));
    assert!(!of(place.mount).is_internal);
    let numbers: Vec<_> = held.in_layers.iter().map(|(of, _)| *of).collect();
    assert_eq!(numbers, [number, number]);
    assert!(held.nameless.is_empty());

    let mut next = SameAgain {
        root: above.root.clone(),
        layers: layers.clone(),
        made: None,
        all: seen[..seen.len() - 1].to_vec(),
    };
    record.user_namespaces = users.record().unwrap();
    let users = Users::of(&record.user_namespaces).unwrap();
    let mut arrived = Arrived::build(&mut record, &mut next, &users).unwrap();
    let again = next.made.clone().unwrap();
    for (own, last) in again.layers.iter().zip(&above.layers) {
        assert_eq!(own.mount_id(), last.mount_id());
        assert!(!own.is_in_tree() && !last.is_in_tree());
    }
    assert_eq!(seen_in(arrived.namespace()), seen_in(mounts));
    arrived.path(&place, &mut next).unwrap();
}

#[test]
fn mounts_hear_of_the_same_changes() {
    let mut kernel = Kernel::new();
    let places = ["/a", "/b", "/c", "/d", "/e"];
    kernel.directories(&places);
    kernel.mount("/a", 20, MountFlags::default());
    kernel.directories(&["/a/x"]);
    kernel.set("/a", Propagation::Shared);
    for path in &places[1..4] {
        kernel.bind("/a", path);
    }
    kernel.set("/c", Propagation::Slave);
    kernel.set("/d", Propagation::Slave);
    kernel.set("/d", Propagation::Shared);
    kernel.mount("/e", 21, MountFlags::default());
    kernel.set("/e", Propagation::Unbindable);

    let (mut next, _) = go_on(&kernel, &[]);
    next.mount("/b/x", 22, MountFlags::default());
    for path in ["/a/x", "/b/x", "/c/x", "/d/x"] {
        assert_eq!(next.at(path).dev().minor, 22, "{path}");
    }
    next.directories(&["/x"]);
    let unbindable = next.at("/e");
    let mounts = &next.world.mounts;
    assert!(mounts.bind(&unbindable, &next.at("/x"), false).is_err());
    // A new group is none of these.
    let groups = |kernel: &Kernel| -> Vec<Option<u32>> {
        kernel
            .mounts()
            .iter()
            .map(|mount| mount.groups.shared)
            .collect()
    };
    let before = groups(&mut next);
    next.set("/e", Propagation::Shared);
    let new = next.at("/e").peer_groups(&next.world.mounts.root());
    assert!(new.shared.is_some() && !before.contains(&new.shared));
}

/// Shows the file of a namespace at `path` in `mounts`.
fn show(vfs: &Vfs, mounts: &MountNs, path: &[u8], inode: u64, of: Option<&Arc<MountNs>>) {
    let own = OfNamespace {
        inode,
        mounts: of.cloned(),
    };
    let name = format!("ns:[{inode}]");
    let internal = Vfs::detached(Arc::new(OfNamespaces));
    let file = internal.standing_alone(name.as_bytes(), Arc::new(own));
    let at = within(vfs, mounts, path);
    mounts.bind(&file, &at, false).unwrap();
}

/// What is at `path` in `mounts`.
fn within(vfs: &Vfs, mounts: &MountNs, path: &[u8]) -> Path {
    let fs = FsContext::new(mounts.root());
    let caller = Caller {
        fs: &fs,
        files: &vfs::FdTable::new(vfs::DEFAULT_NOFILE),
        cred: &Arc::new(vfs::Cred::root()),
    };
    let found = vfs.lookup(&caller, abi::AT_FDCWD, path, abi::AtFlags::empty());
    found.unwrap()
}

/// A mount keeps the namespace whose file it shows, also one of mounts that is
/// made after the one that the mount is in, and that may show the next.
#[test]
fn a_mount_shows_the_file_of_a_namespace() {
    let mut kernel = a_few_mounts();
    for path in ["/one", "/two"] {
        kernel.open(path);
    }
    let second = kernel.copy(&UserNs::INITIAL, 1001);
    let third = kernel.copy(&lesser(), 1002);
    let vfs = &kernel.world.vfs;
    show(vfs, &kernel.world.mounts, b"/one", 1001, Some(&second));
    show(vfs, &kernel.world.mounts, b"/two", 5, None);
    show(vfs, &second, b"/one", 1002, Some(&third));
    let shown = kernel.at("/two");
    let (next, paths) = kernel.next(&[&shown]);
    assert_eq!(paths[0].metadata().ino, 5);
    assert_eq!(
        Had::of(&paths[0], &next.at("/")),
        Had::of(&shown, &kernel.at("/"))
    );
    assert_eq!(next.mounts(), kernel.mounts());
    let trees =
        |kernel: &Kernel| -> Vec<_> { kernel.others.iter().map(|own| seen_in(own)).collect() };
    assert_eq!(trees(&next), trees(&kernel));
    let vfs = &next.world.vfs;
    let kept = |mounts: &MountNs| within(vfs, mounts, b"/one").inode().pins_mounts().cloned();
    let found = kept(&next.world.mounts).unwrap();
    assert!(Arc::ptr_eq(&found, &next.others[0]));
    let last = kept(&found).unwrap();
    assert!(Arc::ptr_eq(&last, &next.others[1]));
    // They are only kept there, and end with the mount.
    let ends = Arc::downgrade(&last);
    let mut next = next;
    next.others.clear();
    drop((found, last, paths));
    assert!(ends.upgrade().is_some());
    let at = next.at("/one");
    next.world.mounts.unmount(at, false).unwrap();
    assert!(ends.upgrade().is_none());
}

/// Each namespace has its tree again, and hears of the changes in others that it
/// heard of before.
#[test]
fn every_namespace_has_its_tree() {
    let mut kernel = a_few_mounts();
    let lesser = lesser();
    kernel.set("/", Propagation::Shared);
    kernel.set("/a", Propagation::Shared);
    kernel.copy(&UserNs::INITIAL, 1001);
    let slave = kernel.copy(&lesser, 1002);
    let alone = kernel.copy(&UserNs::INITIAL, 1003);
    let (vfs, files, cred) = {
        let World {
            vfs, files, cred, ..
        } = World::new();
        (vfs, files, cred)
    };
    let within = |mounts: &MountNs, path: &str| {
        let fs = FsContext::new(mounts.root());
        let caller = Caller {
            fs: &fs,
            files: &files,
            cred: &cred,
        };
        let found = vfs.lookup(
            &caller,
            abi::AT_FDCWD,
            path.as_bytes(),
            abi::AtFlags::empty(),
        );
        found.unwrap()
    };
    for path in ["/", "/a"] {
        let at = within(&alone, path);
        alone
            .set_propagation(&at, Propagation::Private, false)
            .unwrap();
    }
    // One that a user of the other namespace mounted there.
    let own = kernel.world.tmpfs(31);
    kernel.filesystems.push(own.clone());
    let with = NewMount {
        owner: lesser.clone(),
        ..NewMount::default()
    };
    slave.mount(&within(&slave, "/c"), own, with).unwrap();
    let file = within(&slave, "/a/x/one");
    let (record, places) = kernel.leave(&[&file]).unwrap();
    let all = |kernel: &Kernel| -> Vec<Vec<Seen>> {
        let others = kernel.others.iter().map(|other| seen_in(other));
        std::iter::once(kernel.mounts()).chain(others).collect()
    };

    let (mut next, paths) = kernel.next_from(record.clone(), &places);
    assert_eq!(all(&mut next), all(&kernel));
    assert_eq!(Had::of(&paths[0], &next.others[1].root()), {
        Had::of(&file, &slave.root())
    });
    let about = |other: &Arc<MountNs>| (other.inode(), other.maker(), other.owner().inode());
    let before: Vec<_> = kernel.others.iter().map(about).collect();
    assert_eq!(next.others.iter().map(about).collect::<Vec<_>>(), before);
    assert!(next.others.iter().all(|other| other.changes() == 0));
    let first = std::iter::once(&next.world.mounts);
    assert!(first
        .chain(&next.others)
        .is_sorted_by(|one, other| one.serial() < other.serial()));
    let (again, _) = next.leave(&[&paths[0]]).unwrap();
    assert_eq!(again.mounts, record.mounts);
    assert_eq!(again.mounted_filesystems, record.mounted_filesystems);
    assert_eq!(again.namespaces, record.namespaces);
    assert_eq!(again.user_namespaces, record.user_namespaces);

    let [peer_after, slave_after, alone_after] = [0, 1, 2].map(|at| next.others[at].clone());
    next.directories(&["/a/new"]);
    next.mount("/a/new", 32, MountFlags::default());
    let minor = |mounts: &MountNs| within(mounts, "/a/new").dev().minor;
    assert_eq!([&peer_after, &slave_after].map(|own| minor(own)), [32; 2]);
    assert_eq!(minor(&alone_after), 20);
    // What the lesser user got to see is not theirs to uncover.
    let covered = within(&slave_after, "/a/x");
    assert_eq!(slave_after.unmount(covered, true), Err(Errno::EINVAL));
    slave_after
        .unmount(within(&slave_after, "/c"), true)
        .unwrap();
    assert_eq!(next.at("/a/new").dev().minor, 32);

    // Each counts for its user until nobody has it any more.
    let owner = slave_after.owner().clone();
    owner.set_limit(NsKind::Mount, 1);
    assert!(owner.count(NsKind::Mount, 7).is_err());
    drop((slave, slave_after, paths));
    next.others.remove(1);
    owner.count(NsKind::Mount, 7).unwrap();
}

/// A tree that only a descriptor holds, and whose descriptor nobody has told of.
#[test]
fn a_tree_of_nobody_is_refused() {
    let kernel = a_few_mounts();
    let (root, _apart) = kernel
        .world
        .mounts
        .copy_apart(&kernel.at("/a"), true)
        .unwrap();
    let wanted = Why::Value("a mount of a namespace that nobody is in");
    assert_eq!(kernel.leave(&[&root]).unwrap_err(), wanted);
}

/// The trees that `open_tree` with `OPEN_TREE_CLONE` and `fsmount` make go with
/// their descriptors. They still hear of the same changes once `move_mount` puts
/// them somewhere, and not before.
#[test]
fn a_tree_goes_with_its_descriptor() {
    let mut kernel = a_few_mounts();
    kernel.directories(&["/a/new", "/e", "/f", "/g"]);
    kernel.set("/a", Propagation::Shared);
    kernel.bind("/a", "/e");
    kernel.set("/e", Propagation::Slave);
    let made = kernel.world.tmpfs(31);
    kernel.filesystems.push(made.clone());
    let with = NewMount {
        flags: MountFlags::NOSUID,
        owner: lesser(),
        ..NewMount::default()
    };
    let mounts = &kernel.world.mounts;
    let trees = [
        mounts.copy_apart(&kernel.at("/a"), true).unwrap(),
        mounts.copy_apart(&kernel.at("/e"), false).unwrap(),
        mounts.mount_apart(made, with),
        mounts.copy_apart(&kernel.at("/a"), true).unwrap(),
    ];
    let files = trees.map(|(path, tree)| OpenFile::naming(path, Some(tree)));
    // This one is in the first namespace by now.
    let moved = files[3].path().unwrap();
    assert!(files[3].tree().is_some());
    mounts.move_mount(moved, &kernel.at("/f")).unwrap();
    assert!(files[3].tree().is_none());
    kernel.apart = files
        .iter()
        .filter_map(|file| file.tree().cloned())
        .collect();
    assert_eq!(kernel.apart.len(), 3);
    let all = |kernel: &Kernel| -> Vec<Vec<Seen>> {
        let apart = kernel.apart.iter().map(|tree| seen_in(tree));
        std::iter::once(kernel.mounts()).chain(apart).collect()
    };

    let paths = files.each_ref().map(|file| file.path().unwrap());
    let (record, places) = kernel.leave(&paths).unwrap();
    let (mut next, paths) = kernel.next_from(record.clone(), &places);
    assert_eq!(all(&next), all(&kernel));
    let (again, _) = next.leave(&paths.iter().collect::<Vec<_>>()).unwrap();
    assert_eq!(again.mounts, record.mounts);
    assert_eq!(again.apart_trees, record.apart_trees);
    let mut trees = std::mem::take(&mut next.apart).into_iter();
    let there = [0, 1, 2, 3].map(|at| {
        let left = files[at].recorded(places[at].clone(), 0).unwrap();
        let flags = files[at].flags();
        let there = OpenFile::go_on(paths[at].clone(), None, flags, None, &left).unwrap();
        match trees.next() {
            Some(tree) => there.with_tree(tree).unwrap(),
            None => there,
        }
    });
    drop(paths);

    next.mount("/a/new", 32, MountFlags::default());
    let is_new = |path: &str| next.at(path).dev().minor == 32;
    assert!(is_new("/a/new") && is_new("/e/new") && is_new("/f/new"));
    let mounts = &next.world.mounts;
    for (file, to) in there.iter().zip(["/b", "/c", "/g"]) {
        let at = file.path().unwrap();
        assert_eq!(at.mount_id(), at.parent_mount_id());
        assert!(!file
            .tree()
            .unwrap()
            .mount_roots()
            .iter()
            .any(|root| root.dev().minor == 32));
        mounts.move_mount(at, &next.at(to)).unwrap();
        assert!(file.tree().is_none());
    }
    // The second only hears of the first, wherever that is.
    next.directories(&["/a/later"]);
    next.mount("/b/later", 33, MountFlags::default());
    let minor = |path: &str| next.at(path).dev().minor;
    let all = ["/a/later", "/b/later", "/c/later", "/e/later", "/f/later"];
    assert_eq!(all.map(minor), [33; 5]);
}

/// Once its descriptor is closed nobody has a tree any more, but for who is in
/// one of its mounts.
#[test]
fn a_tree_ends_with_its_descriptor() {
    let mut kernel = a_few_mounts();
    let (root, tree) = kernel
        .world
        .mounts
        .copy_apart(&kernel.at("/a"), true)
        .unwrap();
    kernel.apart.push(tree);
    let (mut next, mut paths) = kernel.next(&[&root]);
    let (path, tree) = (paths.remove(0), next.apart.remove(0));
    let left = OpenFile::naming(path.clone(), None);
    let left = left.recorded(Place { mount: 1, file: 1 }, 0).unwrap();
    let again = || OpenFile::go_on(path.clone(), None, OpenFlags::O_PATH, None, &left);
    let file = again().unwrap().with_tree(tree.clone()).unwrap();
    let ends = Arc::downgrade(&tree);
    let reads = OpenFile::go_on(next.at("/c"), None, RDONLY, None, &left).unwrap();
    assert_eq!(reads.with_tree(tree).err(), Some(Errno::EINVAL));
    drop(file);
    assert!(ends.upgrade().is_none());
    // As under any kernel it goes on alone.
    go_on(&next, &[&path]);
}

/// `..` from a directory that was moved out of what a mount shows leads
/// nowhere.
#[test]
fn nothing_leads_out_of_a_part() {
    let kernel = Kernel::new();
    kernel.directories(&["/a", "/a/part", "/a/part/x", "/b"]);
    kernel.bind("/a/part", "/b");
    let inside = kernel.at("/b/x");
    kernel.world.rename("/a/part/x", "/a/x", 0).unwrap();
    let (next, places) = go_on(&kernel, &[&inside]);
    for (kernel, at) in [(&kernel, &inside), (&next, &places[0])] {
        let World { fs, cred, .. } = &kernel.world;
        fs.chdir(cred, at.clone()).unwrap();
        assert_eq!(kernel.world.lookup("..").err(), Some(vfs::Errno::ENOENT));
    }
}

#[test]
fn a_mount_that_was_let_go_stays_with_its_files() {
    let kernel = a_few_mounts();
    let root = kernel.world.mounts.root();
    let below = kernel.open("/a/x/one");
    let on = kernel.at("/a");
    kernel.world.mounts.unmount(kernel.at("/a"), true).unwrap();
    kernel.world.mounts.unmount(kernel.at("/b"), false).unwrap();
    let (next, places) = go_on(&kernel, &[&below, &on]);
    assert_eq!(places[0].name_from(&root), b"/one");
    assert!(places.iter().all(|path| path.namespace().is_none()));
    // The one on the file is as it was, and shows the same file.
    assert!(Arc::ptr_eq(next.at("/file").inode(), places[0].inode()));
}

/// The files of a mount belong to the users of the same namespace, which nothing
/// but the mounts may have any more.
#[test]
fn a_mount_shows_the_same_owners() {
    let kernel = a_few_mounts();
    let root = vfs::Cred::root();
    let owners = root.enter_new_user_ns(7).unwrap().user_ns;
    for kind in [IdKind::User, IdKind::Group] {
        owners.set_map(kind, b"0 5000 10", &root, &root).unwrap();
    }
    let show = |from: &str, to: &str| {
        let mounts = &kernel.world.mounts;
        let (root, apart) = mounts.copy_apart(&kernel.at(from), false).unwrap();
        let owners = Some((&owners, &*kernel.world.cred));
        apart
            .set_flags(&root, false, owners, |flags| flags)
            .unwrap();
        mounts.move_mount(&root, &kernel.at(to)).unwrap();
    };
    show("/a", "/c");
    show("/a/x", "/b");
    drop(owners);
    let shown = |kernel: &Kernel| {
        ["/a", "/b", "/b/one", "/c", "/c/x"].map(|path| {
            let seen = kernel.at(path).metadata();
            (seen.uid, seen.gid)
        })
    };
    let (own, other) = ((0, 0), (5000, 5000));
    assert_eq!(shown(&kernel), [own, other, other, other, other]);

    let file = kernel.at("/b/one");
    let (record, places) = kernel.leave(&[&file]).unwrap();
    let named: Vec<u32> = record.mounts.iter().map(|mount| mount.owners).collect();
    assert_eq!(named.iter().filter(|owners| **owners == 1).count(), 2);
    assert_eq!(record.user_namespaces.len(), 1);
    let (next, paths) = kernel.next_from(record.clone(), &places);
    assert_eq!(shown(&next), shown(&kernel));
    assert_eq!(paths[0].metadata().uid, 5000);
    // Whoever is no user there gets no file, as before.
    let refused = paths[0].chown(&next.world.cred, Some(5010), None);
    assert_eq!(refused, Err(Errno::EOVERFLOW));
    paths[0].chown(&next.world.cred, Some(5003), None).unwrap();
    assert_eq!(next.at("/a/x/one").metadata().uid, 3);

    let (again, _) = next.leave(&[&paths[0]]).unwrap();
    assert_eq!(again.mounts, record.mounts);
    assert_eq!(again.user_namespaces, record.user_namespaces);
}

#[test]
fn some_mounts_are_refused() {
    let why = |kernel: &Kernel, paths: &[&Path]| kernel.leave(paths).unwrap_err();
    let kernel = a_few_mounts();
    let being_made = kernel.at("/a").apart();
    let wanted = Why::Value("a mount that is being made");
    assert_eq!(why(&kernel, &[&being_made]), wanted);

    let counted = UserNs::INITIAL.count(NsKind::Mount, 0).unwrap();
    let fs = kernel.world.fs.fork();
    let other = kernel
        .world
        .mounts
        .copy(UserNs::INITIAL, 2, counted, &fs)
        .unwrap();
    let wanted = Why::Value("a mount of a namespace that nobody is in");
    assert_eq!(why(&kernel, &[&other.root()]), wanted);

    // What others may not uncover stays covered after the end of the tree.
    let lesser = vfs::Cred::root().enter_new_user_ns(9).unwrap().user_ns;
    let counted = lesser.count(NsKind::Mount, 0).unwrap();
    let copy = kernel.world.mounts.copy(lesser, 3, counted, &fs).unwrap();
    let covered = copy.root();
    drop(copy);
    let wanted = Why::Value("a mount that covers one out of the tree");
    assert_eq!(why(&kernel, &[&covered]), wanted);

    // The next kernel has the mounts before the processes.
    let wanted = Why::Value("a mount in the directory of a process");
    for (from, to) in [("/b", "/c/on/42/fd"), ("/c/on/42", "/b")] {
        let kernel = a_few_mounts();
        kernel.mount_made("/c");
        kernel.bind(from, to);
        assert_eq!(why(&kernel, &[]), wanted);
        // One that has ended is in the way of nothing.
        kernel.made.remove("on/42");
        kernel.leave(&[]).unwrap();
    }
}

/// What is left of a file that the kernel does not make any more says what it
/// was, also to the kernels after the next.
#[test]
fn files_that_were_made_may_be_gone() {
    let kernel = a_few_mounts();
    kernel.mount_made("/c");
    let paths = ["/c/on/42/fd", "/c/on/42/status", "/c/on/file", "/c/other"];
    let there = paths.map(|path| kernel.at(path));
    let there = there.each_ref();
    let (_, places) = go_on(&kernel, &there);
    assert!(places.iter().all(|path| Gone::at(path.inode()).is_none()));

    kernel.made.remove("on/42");
    kernel.world.unlink("/c/on/file").unwrap();
    let (record, places) = kernel.leave(&there).unwrap();
    // One of the others is something else under the next kernel.
    let gone = ["on/42", "on/file", A_FILE];
    let (next, found, _) = kernel.next_without(record, &places, &gone).unwrap();
    let errors = [Errno::ESRCH, Errno::ESRCH, Errno::ENODEV, Errno::ENODEV];
    let check = |found: &[Path]| {
        for ((had, path), error) in there.into_iter().zip(found).zip(errors) {
            // Only what somebody removed says so.
            assert_eq!(path.is_unlinked(), had.name() == b"file");
            assert_eq!(path.is_unlinked(), had.is_unlinked());
            assert_eq!(path.name(), had.name());
            assert_eq!(path.metadata(), had.metadata());
            assert_eq!(Gone::at(path.inode()).unwrap().error(), error);
            let is_of_process = error == Errno::ESRCH;
            assert_eq!(path.inode().is_of_process(), is_of_process);
            let opens = path.inode().check_open(Access::READ);
            assert_eq!(opens.err(), is_of_process.then_some(error));
            let below = match path.metadata().is_dir() {
                true => Errno::ENOENT,
                false => Errno::ENOTDIR,
            };
            assert_eq!(path.inode().lookup(b"0").err(), Some(below));
        }
        // Both are in one directory that is gone as well.
        let above = |path: &Path| path.lineage()[1].clone();
        assert!(Arc::ptr_eq(&above(&found[1]), &found[0].lineage()[1]));
        let process = above(&found[1]);
        assert!(Gone::at(&process).is_some());
        assert_eq!(process.lookup(b"status").err(), Some(Errno::ESRCH));
        assert!(Gone::at(&above(&found[2])).is_none());
    };
    check(&found);
    // They stay gone, whatever has their names under a later kernel.
    next.made.without.lock().unwrap().clear();
    let found: Vec<&Path> = found.iter().collect();
    let (_, found) = next.next(&found);
    check(&found);
}

/// A process that goes on has its files, or something is wrong.
#[test]
fn files_of_a_process_are_there() {
    let kernel = a_few_mounts();
    kernel.mount_made("/c");
    let (record, places) = kernel.leave(&[&kernel.at("/c/on/42/status")]).unwrap();
    for without in ["on/42", "on/42/status"] {
        let next = kernel.next_without(record.clone(), &places, &[without]);
        let wanted = Why::Value("a name that leads nowhere");
        assert_eq!(next.err(), Some(wanted));
    }
}

/// A name in the directory of a process may come back, as that of a descriptor
/// does. A thread is another one then.
#[test]
fn a_file_of_a_process_may_come_back() {
    let kernel = a_few_mounts();
    kernel.mount_made("/c");
    let paths = ["/c/on/42/status", "/c/on/42/fd"].map(|path| kernel.at(path));
    kernel.made.remove("on/42/status");
    kernel.made.remove("on/42/fd");
    let (record, places) = kernel.leave(&paths.each_ref()).unwrap();
    let next = |without| {
        kernel
            .next_without(record.clone(), &places, without)
            .unwrap()
    };
    let is_gone = |path: &Path| Gone::at(path.inode()).is_some();
    let (_, found, _) = next(&[]);
    assert!(!is_gone(&found[0]) && is_gone(&found[1]));
    let (_, found, _) = next(&["on/42/status"]);
    assert!(is_gone(&found[0]) && is_gone(&found[1]));
}

/// A rule on a file that nobody reaches any more says nothing. One on the
/// directory of a process has no place in a record, and neither has one that
/// still counts but was made at a mount that is gone.
#[test]
fn rules_have_their_files() {
    let mut kernel = Kernel::new();
    kernel.directories(&["/disk", "/made"]);
    kernel.mount("/disk", 7, MountFlags::default());
    kernel.mount_made("/made");
    let pin = |path: Path| path.object().1;
    let of_process = pin(kernel.at("/made/on/42/status"));
    let of_kernel = pin(kernel.at("/made/on/file"));
    let world = &kernel.world;
    let [kept, lost] = ["/kept", "/disk/lost"].map(|path| {
        world.write_file(path, b"");
        pin(kernel.at(path))
    });

    let ruled = |pin| {
        let mut know = |filesystem: &Arc<dyn FileSystem>, _| {
            let number = filesystem.dev().minor;
            let is_made = number == MADE;
            Ok(Known {
                number,
                is_made,
                keeps_numbers: !is_made,
                is_elsewhere: false,
            })
        };
        Leaving::new(&mut know).ruled(pin)
    };
    let why = "the directory of a process";
    assert_eq!(ruled(&of_process), Err(Why::Value(why)));
    let in_the_way = |pin| rule_in_the_way(pin, |_| None);
    let name = b"/on/42/status".to_vec();
    assert_eq!(in_the_way(&of_process), Some((name, why)));
    kernel.made.remove("on/42");
    assert_eq!(in_the_way(&of_process), None);
    for pin in [&of_kernel, &kept, &lost] {
        assert!(matches!(ruled(pin), Ok(Some(_))));
        assert_eq!(in_the_way(pin), None);
    }
    let on_disk = |filesystem: &Arc<dyn FileSystem>| {
        let is_disk = filesystem.dev().minor == 7;
        is_disk.then_some("a disk")
    };
    let found = rule_in_the_way(&lost, on_disk);
    assert_eq!(found, Some((b"/lost".to_vec(), "a disk")));
    assert_eq!(rule_in_the_way(&kept, on_disk), None);

    world.mounts.unmount(kernel.at("/disk"), false).unwrap();
    kernel.filesystems.retain(|own| own.dev().minor != 7);
    assert_eq!(ruled(&lost), Ok(None));
    assert_eq!(rule_in_the_way(&lost, on_disk), None);

    let _kept = kernel.at("/made/on/file").inode().clone();
    world.mounts.unmount(kernel.at("/made"), false).unwrap();
    let why = "a filesystem that is not mounted there any more";
    assert_eq!(ruled(&of_kernel), Err(Why::Value(why)));
    assert_eq!(in_the_way(&of_kernel), Some((b"a file".to_vec(), why)));
}

/// A mount on a file that the next kernel does not make goes, with all that is
/// on it, and its files stay with those who have them.
#[test]
fn mounts_on_files_that_are_gone_go() {
    let mut kernel = a_few_mounts();
    kernel.mount_made("/c");
    kernel.mount("/c/other", 40, MountFlags::default());
    kernel.directories(&["/c/other/x"]);
    kernel.mount("/c/other/x", 41, MountFlags::default());
    kernel.bind("/c/on", "/b");
    let inside = kernel.open("/c/other/x/inside");
    let (record, places) = kernel.leave(&[&inside]).unwrap();
    let next = kernel.next_without(record, &places, &["other"]);
    let (next, found, let_go) = next.unwrap();
    assert_eq!(let_go, ["/c/other"]);
    assert_eq!(found[0].metadata().ino, inside.metadata().ino);
    assert!(found[0].namespace().is_none());
    let mut wanted = kernel.mounts();
    wanted.retain(|mount| !mount.at.starts_with(b"/c/other"));
    assert_eq!(next.mounts(), wanted);
    go_on(&next, &[&next.at("/c/on/file"), &next.at("/b/file")]);
}

/// Whoever keeps a filesystem has the one that is mounted, as another handle to
/// it may be gone at once.
#[test]
fn a_filesystem_is_the_one_that_is_mounted() {
    struct Handle(Arc<dyn FileSystem>);
    impl FileSystem for Handle {
        fn root(&self) -> Arc<dyn Inode> {
            self.0.root()
        }
        fn name_lock(&self) -> Option<&NameLock> {
            self.0.name_lock()
        }
        fn dev(&self) -> Dev {
            self.0.dev()
        }
        fn name(&self) -> &'static str {
            self.0.name()
        }
    }
    /// The filesystems of a kernel, with another handle each time.
    struct Handles<'a>(&'a Kernel);
    impl Files for Handles<'_> {
        fn filesystem(&mut self, number: u32, _: &Mounts<'_>) -> Result<Arc<dyn FileSystem>, Why> {
            let mut all = self.0.filesystems.iter();
            let found = all.find(|at| at.dev().minor == number);
            let found = match number {
                BOTTOM => Some(vfs::nothing()),
                _ => found.map(|at| Arc::new(Handle(at.clone())) as _),
            };
            found.ok_or(Why::Value(NO_FILESYSTEM))
        }
        fn internal(&self, _: u32) -> Option<Path> {
            None
        }
        fn inode(&self, _: u32, _: u64) -> Option<Arc<dyn Inode>> {
            None
        }
        fn knows_numbers(&self, _: u32) -> bool {
            false
        }
        fn namespace(&self, _: u64, _: &Trees) -> Option<Arc<dyn Inode>> {
            None
        }
    }
    let kernel = a_few_mounts();
    let path = kernel.open("/c/d/named");
    let number = path.filesystem().dev().minor;
    let (mut record, places) = kernel.leave(&[&path]).unwrap();
    let mut handles = Handles(&kernel);
    let mut arrived = Arrived::build(&mut record, &mut handles, &Users::default()).unwrap();
    let path = arrived.path(&places[0], &mut handles).unwrap();
    let there = arrived.filesystem(number).unwrap();
    assert!(Arc::ptr_eq(there, path.filesystem()));
    assert!(arrived.filesystem(98).is_none());
}

/// A file that is not where the record says stops the next kernel.
#[test]
fn a_place_has_the_file_that_it_had() {
    let kernel = a_few_mounts();
    let path = kernel.open("/c/d/named");
    let (record, places) = kernel.leave(&[&path]).unwrap();
    let mut next = Next {
        made: Making::new(&[]),
        filesystems: vec![],
        internal: kernel.internal.clone(),
    };
    let nobody = Users::default();
    let mut without = record.clone();
    let why = Arrived::build(&mut without, &mut next, &nobody)
        .err()
        .unwrap();
    assert_eq!(why, Why::Value("no such filesystem"));

    /// The filesystems of the first kernel, which go on changing.
    struct Same<'a>(&'a Kernel);
    impl Files for Same<'_> {
        fn filesystem(&mut self, number: u32, _: &Mounts<'_>) -> Result<Arc<dyn FileSystem>, Why> {
            let mut all = self.0.filesystems.iter();
            let found = all.find(|at| at.dev().minor == number);
            let found = match number {
                BOTTOM => Some(vfs::nothing()),
                _ => found.map(|at| at.clone() as _),
            };
            found.ok_or(Why::Value(NO_FILESYSTEM))
        }
        fn internal(&self, _: u32) -> Option<Path> {
            None
        }
        fn inode(&self, _: u32, _: u64) -> Option<Arc<dyn Inode>> {
            None
        }
        fn knows_numbers(&self, _: u32) -> bool {
            false
        }
        fn namespace(&self, _: u64, _: &Trees) -> Option<Arc<dyn Inode>> {
            None
        }
    }
    let place = |record: &Record| {
        let mut arrived = Arrived::build(&mut record.clone(), &mut Same(&kernel), &nobody).unwrap();
        arrived
            .path(&places[0], &mut Same(&kernel))
            .map(|path| path.name())
    };
    assert_eq!(place(&record), Ok(b"named".to_vec()));
    // One name with two numbers, and a mount on each.
    let mut doubled = record.clone();
    let on = doubled.mounts[2].place.clone().unwrap();
    let file = doubled.named_files.iter().find(|at| at.number == on.file);
    let number = doubled.named_files.len() as u32 + 1;
    let again = NamedFile {
        number,
        ..file.unwrap().clone()
    };
    doubled.named_files.push(again);
    doubled.mounts[3].place = Some(Place { file: number, ..on });
    let why = Arrived::build(&mut doubled, &mut Same(&kernel), &nobody).err();
    assert_eq!(why, Some(Why::Value("two mounts in one place")));

    kernel.world.unlink("/c/d/named").unwrap();
    let wanted = Why::Value("a name that leads nowhere");
    assert_eq!(place(&record), Err(wanted));
    kernel.open("/c/d/named");
    let wanted = Why::Value("a name that leads to another file");
    assert_eq!(place(&record), Err(wanted));
}

/// `file` under the next kernel, and what the record has of it after `change`.
fn go_on_open(
    kernel: &Kernel,
    file: &OpenFile,
    change: impl FnOnce(&mut Node),
) -> (Kernel, OpenFile, Node) {
    let (next, mut paths) = kernel.next(&[file.path().unwrap()]);
    let mut left = file
        .recorded(
            Place { mount: 1, file: 1 },
            u32::from(file.opener().is_some()),
        )
        .unwrap();
    change(&mut left);
    let opener = (left.opener != 0).then(|| next.world.cred.clone());
    let path = paths.pop().unwrap();
    let there = OpenFile::go_on(path, None, file.flags(), opener, &left).unwrap();
    (next, there, left)
}

#[test]
fn an_open_file_goes_on() {
    let kernel = a_few_mounts();
    let fd = kernel
        .world
        .open("/c/file", RDWR | CREAT | OpenFlags::O_APPEND, 0o600);
    let file = kernel.world.file(fd.unwrap());
    file.truncate(5000).unwrap();
    file.seek(4999, Whence::Set).unwrap();
    let (_, there, left) = go_on_open(&kernel, &file, |_| ());
    assert_eq!(there.flags(), file.flags());
    assert_eq!(there.position(), 4999);
    assert!(there.opener().is_some());
    assert!(there.created());
    let mut last = [1; 4];
    assert_eq!(there.read(&mut last), Ok(1));
    assert_eq!(last, [0, 1, 1, 1]);
    assert_eq!(there.write(b"end"), Ok(3));
    assert_eq!(there.stat().size, 5003);

    // Whatever else it may have is there as well.
    let (_, there, changed) = go_on_open(&kernel, &file, |left| {
        left.opener = 0;
        left.rights = 5;
        left.is_unheard = true;
    });
    assert_ne!(changed, left);
    assert!(there.opener().is_none());
    assert_eq!(there.recorded(changed.place.clone(), 0), Ok(changed));
}

/// Who writes a file keeps it from running, and its mount from being for
/// reading only, until its last use ends.
#[test]
fn a_writer_goes_on_as_one() {
    let kernel = a_few_mounts();
    for (flags, is_writer) in [(RDWR, true), (RDONLY, false), (OpenFlags::O_PATH, false)] {
        kernel.open("/a/file");
        let file = kernel
            .world
            .file(kernel.world.open("/a/file", flags, 0).unwrap());
        let (next, there, left) = go_on_open(&kernel, &file, |_| ());
        assert_eq!(left.is_writer, is_writer);
        assert_eq!(there.is_path_only(), flags == OpenFlags::O_PATH);
        let path = next.at("/a/file");
        let runs = || path.run().err();
        let protects = || {
            let done = next
                .world
                .mounts
                .set_flags(&next.at("/a"), false, None, |flags| {
                    flags | MountFlags::RDONLY
                });
            done.err()
        };
        let wanted = |errno| is_writer.then_some(errno);
        assert_eq!(runs(), wanted(Errno::ETXTBSY));
        assert_eq!(protects(), wanted(Errno::EBUSY));
        drop(there);
        assert_eq!(runs(), None);
        assert_eq!(protects(), None);
    }
    // As a `memfd` that is open to write may.
    let (_, there, left) = {
        let path = kernel.open("/a/file");
        let file = OpenFile::regular(path, RDWR).unwrap();
        go_on_open(&kernel, &file, |_| ())
    };
    assert!(!left.is_writer);
    there.path().unwrap().run().unwrap();
}

#[test]
fn a_file_without_a_name_goes_on() {
    let kernel = a_few_mounts();
    let unnamed = RDWR | OpenFlags::O_TMPFILE;
    let new = kernel.world.open("/c", unnamed, 0o600).unwrap();
    let removed = kernel.world.open("/c/file", RDWR | CREAT, 0o600).unwrap();
    kernel.world.unlink("/c/file").unwrap();
    for (fd, is_linkable) in [(new, true), (removed, false)] {
        let file = kernel.world.file(fd);
        file.truncate(77).unwrap();
        let (next, there, _) = go_on_open(&kernel, &file, |_| ());
        assert_eq!(there.stat().size, 77);
        assert_eq!(there.stat().nlink, 0);
        let (vfs, path) = (&next.world.vfs, there.path().unwrap().clone());
        let fd = next.world.files.insert(Arc::new(there), false).unwrap();
        let named = vfs.linkat(
            &next.world.caller(),
            fd,
            b"",
            abi::AT_FDCWD,
            b"/c/again",
            abi::AtFlags::AT_EMPTY_PATH,
        );
        assert_eq!(named.is_ok(), is_linkable);
        assert_eq!(path.stat().nlink, u32::from(is_linkable));
    }
}

/// No name is there twice, and none is left out.
#[test]
fn a_listing_goes_on_where_it_was() {
    let kernel = a_few_mounts();
    let mut wanted = vec![String::from("."), String::from("..")];
    for at in 0..20 {
        let name = format!("entry-{at}");
        kernel.open(&format!("/c/{name}"));
        wanted.push(name);
    }
    let all = kernel.world.list("/c").len();
    let directory = RDONLY | OpenFlags::O_DIRECTORY;
    for before in [0, 1, 2, 3, 9] {
        let file = kernel
            .world
            .file(kernel.world.open("/c", directory, 0).unwrap());
        let mut seen = Vec::new();
        for _ in 0..before {
            let some = getdents(&file, 40).unwrap();
            seen.extend(some.into_iter().map(|entry| entry.name));
        }
        let (_, there, left) = go_on_open(&kernel, &file, |_| ());
        assert_eq!(left.listed.0.is_empty(), before < 3);
        assert_eq!(there.recorded(left.place.clone(), 1), Ok(left));
        loop {
            let some = getdents(&there, 100).unwrap();
            if some.is_empty() {
                break;
            }
            seen.extend(some.into_iter().map(|entry| entry.name));
        }
        assert!(wanted.iter().all(|name| seen.contains(name)));
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), all.max(wanted.len()));
    }
}

/// A directory that lost data, on a disk that did.
#[derive(Default)]
struct Lossy {
    own: Arc<WriteErrors>,
    all: WriteErrors,
    /// Whether each description has its data from elsewhere.
    has_views: bool,
}

struct LossyRoot {
    lost: Arc<WriteErrors>,
    has_views: bool,
}

impl FileSystem for Lossy {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(LossyRoot {
            lost: self.own.clone(),
            has_views: self.has_views,
        })
    }
    fn name_lock(&self) -> Option<&NameLock> {
        None
    }
    fn dev(&self) -> Dev {
        Dev::new(0, 70)
    }
    fn name(&self) -> &'static str {
        "lossy"
    }
    fn lost(&self) -> Option<&WriteErrors> {
        Some(&self.all)
    }
}

impl Inode for LossyRoot {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, FileType::Directory, 0o755)
    }
    fn setattr(&self, _: &vfs::SetAttr) -> vfs::Result<()> {
        Err(Errno::EPERM)
    }
    fn lookup(&self, _: &[u8]) -> vfs::Result<Arc<dyn Inode>> {
        Err(Errno::ENOENT)
    }
    fn lost(&self) -> Option<&WriteErrors> {
        Some(&self.lost)
    }
    fn told(&self) -> Told {
        self.lost.told()
    }
    fn open_view(&self, _: OpenFlags) -> vfs::Result<Option<Arc<dyn Inode>>> {
        let (lost, has_views) = (self.lost.clone(), false);
        let view = || Arc::new(LossyRoot { lost, has_views }) as _;
        Ok(self.has_views.then(view))
    }
}

/// Whoever did not ask before hears of the lost data under the next kernel, and
/// nobody hears twice.
#[test]
fn an_open_file_hears_of_lost_data_once() {
    let place = || Place { mount: 1, file: 1 };
    let disk = Arc::new(Lossy::default());
    let kernel = Kernel::on(disk.clone());
    let (early, asked) = (
        kernel.open_directory("/disk"),
        kernel.open_directory("/disk"),
    );
    disk.own.record(Errno::EIO);
    disk.all.record(Errno::ENOSPC);
    let left = |file: &OpenFile| file.recorded(place(), 0).unwrap();
    let lost = [Errno::EIO as u32, Errno::ENOSPC as u32];
    assert_eq!(left(&asked).errors, lost);
    assert_eq!(asked.sync_filesystem(), Err(Errno::ENOSPC));
    let (early, asked) = (left(&early), left(&asked));
    assert_eq!(early.errors, lost);
    assert_eq!(asked.errors, [Errno::EIO as u32, 0]);

    let kernel = Kernel::on(Arc::new(Lossy::default()));
    let heard = Node {
        errors: [0; 2],
        ..asked.clone()
    };
    let all = [early, asked, heard];
    let there = all.each_ref().map(|left| {
        let flags = RDONLY | OpenFlags::O_DIRECTORY;
        OpenFile::go_on(kernel.at("/disk"), None, flags, None, left).unwrap()
    });
    for (file, left) in there.iter().zip(&all) {
        file.lose(left).unwrap();
    }
    for (file, left) in there.iter().zip(&all) {
        file.hear(left);
        assert_eq!(file.recorded(place(), 0).as_ref(), Ok(left));
    }
    let no_error = Node {
        errors: [70_000, 0],
        ..all[0].clone()
    };
    assert_eq!(there[0].lose(&no_error), Err(Errno::EINVAL));
}

/// What the kernel only found itself, and what another has the bytes of.
#[test]
fn some_open_files_are_refused() {
    let kernel = a_few_mounts();
    let whole = OpenFile::naming(kernel.at("/c"), None);
    assert_eq!(whole.why_not_left(), None);

    let elsewhere = Kernel::on(Arc::new(Lossy {
        has_views: true,
        ..Lossy::default()
    }));
    let file = elsewhere.open_directory("/disk");
    let wanted = "a file whose data is elsewhere";
    assert_eq!(file.why_not_left(), Some(wanted));
    let place = Place { mount: 1, file: 1 };
    assert_eq!(file.recorded(place, 0), Err(Why::Value(wanted)));
}
