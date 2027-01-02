//! A tmpfs that another kernel builds again from what this one left of it is
//! the same to every program.

#[path = "all/record/mod.rs"]
mod record;
#[path = "../../asked/tests/scarce/mod.rs"]
mod scarce;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use abi::{FallocFlags, Seals, Timespec};
use handover::parts::{
    Contents, MemoryAttributes, MemoryFile, MemoryFilesystem, MemoryInode, MemoryNode, Object,
};
use handover::{Bytes, Record, Why};
use record::empty_record;
use vfs::tmpfs::{self, Arrived, Huge, Keeper, Tmpfs, Tree, HUGE_PAGE_SIZE};
use vfs::{
    flags, Acl, AclKind, Acls, Cred, Dev, Errno, FileSystem, FileType, Host, Inode, Metadata,
    NewNode, NodeKind, Page, RenameMode, Result, SetAttr, WriteAt, PAGE_SIZE,
};

const PAGE: u64 = PAGE_SIZE as u64;

/// A machine with this many pages, whose clock goes on with each look.
struct Machinery {
    pages: u64,
    now: AtomicI64,
}

impl Host for Machinery {
    fn now(&self) -> Timespec {
        let now = self.now.fetch_add(1, Ordering::Relaxed);
        Timespec {
            tv_sec: now,
            tv_nsec: now % 1000,
        }
    }

    fn total_pages(&self) -> u64 {
        self.pages
    }

    fn uuid(&self) -> [u8; 16] {
        let now = self.now.fetch_add(1, Ordering::Relaxed);
        (now as u128 * 0x1_0001_0001).to_le_bytes()
    }
}

fn host(pages: u64) -> Arc<Machinery> {
    let now = AtomicI64::new(5);
    Arc::new(Machinery { pages, now })
}

fn mounted(options: &str) -> Arc<Tmpfs> {
    let options = options.as_bytes();
    Tmpfs::mounted(Dev::new(0, 300), host(1000), options, &Cred::root()).unwrap()
}

type Node = Arc<dyn Inode>;

fn new_node(kind: NodeKind<'_>) -> NewNode<'_> {
    NewNode {
        kind,
        perm: 0o640,
        uid: 1000,
        gid: 100,
        acls: Acls::default(),
    }
}

fn make(above: &Node, name: &[u8], kind: NodeKind<'_>) -> Node {
    above.create(name, new_node(kind)).unwrap()
}

fn file(above: &Node, name: &[u8]) -> Node {
    make(above, name, NodeKind::Regular)
}

fn write(file: &Node, offset: u64, bytes: &[u8]) {
    let written = file.write_at(WriteAt::Offset(offset), bytes).unwrap();
    assert_eq!(written.0, bytes.len());
}

fn read(file: &Node) -> Vec<u8> {
    let mut bytes = vec![0; file.metadata().size as usize];
    assert_eq!(file.read_at(0, &mut bytes), Ok(bytes.len()));
    bytes
}

/// The files with pages, and the bytes of those.
#[derive(Default)]
struct Kept {
    inodes: Vec<u64>,
    pages: BTreeMap<(u32, u64), Vec<u8>>,
}

impl Keeper for Kept {
    fn object_of(&mut self, file: &Node, has_pages: bool) -> Result<u32> {
        if !has_pages {
            return Ok(0);
        }
        self.inodes.push(file.metadata().ino);
        Ok(self.inodes.len() as u32)
    }

    fn keep(&mut self, object: u32, index: u64, page: &Arc<Page>) -> Result<()> {
        let mut bytes = vec![0; PAGE_SIZE];
        page.read(0, &mut bytes);
        assert!(self.pages.insert((object, index), bytes).is_none());
        Ok(())
    }
}

struct Left {
    filesystem: MemoryFilesystem,
    tree: Tree,
    kept: Kept,
}

const NUMBER: u32 = 3;

/// Leaves `fs`, of which `held` are in use, as a record that passes the
/// checks.
fn leave(fs: &Tmpfs, held: &[Node]) -> Left {
    let mut tree = Tree::default();
    let mut kept = Kept::default();
    let filesystem = fs.leave(NUMBER, held, &mut tree, &mut kept).unwrap();
    let left = Left {
        filesystem,
        tree,
        kept,
    };
    assert_eq!(left.check(), Ok(()));
    left
}

impl Left {
    fn check(&self) -> std::result::Result<(), handover::Error> {
        let objects = (1..).zip(&self.kept.inodes).map(|(number, _)| Object {
            number,
            contents: Contents::Memory(true),
            len: 0,
        });
        let record = Record {
            objects: objects.collect(),
            memory_filesystems: vec![self.filesystem.clone()],
            memory_inodes: self.tree.inodes.clone(),
            memory_names: self.tree.names.clone(),
            memory_attributes: self.tree.attributes.clone(),
            ..empty_record()
        };
        record.check_filesystems()
    }

    /// The filesystem under a kernel that finds `pages` pages of memory.
    fn arrive_with(&self, pages: u64) -> Arrived {
        let arrived = Arrived::build(&self.filesystem, &self.tree, host(pages)).unwrap();
        for ((object, index), bytes) in &self.kept.pages {
            let page = Page::new().unwrap();
            // SAFETY: a new page, which has as many bytes.
            unsafe { page.as_ptr().copy_from(bytes.as_ptr(), PAGE_SIZE) };
            let ino = self.kept.inodes[*object as usize - 1];
            assert!(arrived.give(ino, *index, page));
        }
        arrived
    }

    fn arrive(&self) -> Arrived {
        self.arrive_with(1000)
    }
}

/// Leaves `arrived` as the kernel before it was left.
fn assert_same(left: &Left, arrived: &Arrived, held: &[Node]) {
    let again = leave(arrived.filesystem(), held);
    assert_eq!(again.filesystem, left.filesystem);
    assert_eq!(again.tree.inodes, left.tree.inodes);
    assert_eq!(again.tree.names, left.tree.names);
    assert_eq!(again.tree.attributes, left.tree.attributes);
    assert_eq!(again.kept.inodes, left.kept.inodes);
    assert_eq!(again.kept.pages, left.kept.pages);
}

/// All that a program finds out about a file by its name.
#[derive(Debug, PartialEq)]
struct Shown {
    path: Vec<u8>,
    metadata: Metadata,
    born: (i64, u32),
    flags: Option<u32>,
    seals: Result<Seals>,
    lists: [Result<Option<Arc<Acl>>>; 2],
    attributes: Vec<(Vec<u8>, Vec<u8>)>,
    contents: Vec<u8>,
    above: u64,
}

fn show(fs: &dyn FileSystem) -> Vec<Shown> {
    let mut all = Vec::new();
    let mut left = vec![(Vec::new(), fs.root())];
    while let Some((path, node)) = left.pop() {
        let names = node.listxattr().unwrap();
        let names = names
            .split(|byte| *byte == 0)
            .filter(|name| !name.is_empty());
        let own = names.filter(|name| !name.starts_with(b"system."));
        let attributes = own.map(|name| (name.to_vec(), node.getxattr(name).unwrap()));
        let metadata = node.metadata();
        let contents = match metadata.file_type {
            FileType::Regular => read(&node),
            FileType::Symlink => node.readlink().unwrap(),
            _ => Vec::new(),
        };
        if metadata.file_type == FileType::Directory {
            for (name, _) in list(&node, 0) {
                let child = node.lookup(&name).unwrap();
                left.push(([&path[..], b"/", &name].concat(), child));
            }
        }
        let mut more = <abi::Statx as abi::Pod>::zeroed();
        node.statx_fields(flags::STATX_BTIME, &mut more);
        all.push(Shown {
            attributes: attributes.collect(),
            born: (more.stx_btime.tv_sec, more.stx_btime.tv_nsec),
            contents,
            metadata,
            flags: node.file_flags(),
            seals: node.seals(),
            lists: [AclKind::Access, AclKind::Default].map(|kind| node.acl(kind)),
            above: node.above().unwrap().metadata().ino,
            path,
        });
    }
    all
}

/// The names from `cookie` on, each with the cookie after it.
fn list(directory: &Node, cookie: u64) -> Vec<(Vec<u8>, u64)> {
    let mut names = Vec::new();
    let mut emit = |entry: vfs::DirEntry<'_>| {
        names.push((entry.name.to_vec(), entry.next));
        true
    };
    directory.readdir(cookie, &mut emit).unwrap();
    names
}

fn list_of_access() -> Arc<Acl> {
    Arc::new(Acl::from_xattr(&value_of_list()).unwrap().unwrap())
}

fn value_of_list() -> Vec<u8> {
    let entries: [(u16, u16, u32); 5] = [
        (1, 6, u32::MAX),
        (2, 7, 1234),
        (4, 4, u32::MAX),
        (16, 7, u32::MAX),
        (32, 0, u32::MAX),
    ];
    let mut value = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        value.extend(tag.to_le_bytes());
        value.extend(perm.to_le_bytes());
        value.extend(id.to_le_bytes());
    }
    value
}

#[test]
fn all_that_a_program_sees_is_there_again() {
    let fs = mounted("size=200k,nr_inodes=200,mode=711,uid=7,gid=8,noswap");
    fs.synchrony().unwrap().mounted(flags::DIRSYNC);
    let root = fs.root();
    let some = file(&root, b"some");
    write(&some, 3 * PAGE + 5, b"after a hole");
    write(&some, 1, b"early");
    root.link(b"other name", &some).unwrap();
    some.setxattr(b"user.empty", b"", 0).unwrap();
    some.setxattr(b"security.what", &[0, 1, 255], 0).unwrap();
    some.set_acl(AclKind::Access, Some(list_of_access()), true)
        .unwrap();
    some.set_file_flags(flags::IMMUTABLE | flags::NOATIME)
        .unwrap();

    let gone = file(&root, b"gone");
    root.unlink(b"gone").unwrap();
    drop(gone);
    let deep = make(&root, b"deep", NodeKind::Directory);
    let deeper = make(&deep, b"deeper", NodeKind::Directory);
    deep.set_acl(AclKind::Default, Some(list_of_access()), true)
        .unwrap();
    deeper.setxattr(b"trusted.overlay.opaque", b"y", 0).unwrap();
    deeper.link(b"\xff\n\x01", &some).unwrap();
    let (short, long) = (b"../some", [b'x'; 4000]);
    make(&deeper, b"short", NodeKind::Symlink { target: short });
    make(&deeper, b"long", NodeKind::Symlink { target: &long });
    let dev = Dev::new(0x12345, 0xabcde);
    make(&deeper, b"char", NodeKind::CharDevice(dev));
    make(&deeper, b"block", NodeKind::BlockDevice(dev));
    make(&deeper, b"pipe", NodeKind::Fifo);
    make(&deeper, b"socket", NodeKind::Socket);
    file(&deeper, &[b'n'; 255]);
    let attr = SetAttr {
        perm: Some(0o6755),
        uid: Some(u32::MAX - 1),
        atime: Some(vfs::TimeSet::At(Timespec {
            tv_sec: -9_000_000_000,
            tv_nsec: 999_999_999,
        })),
        ..SetAttr::default()
    };
    deeper.lookup(b"pipe").unwrap().setattr(&attr).unwrap();

    let left = leave(&fs, &[]);
    let arrived = left.arrive();
    let next = arrived.filesystem();
    assert_eq!(show(&**next), show(&*fs));
    assert_eq!(next.options(), fs.options());
    assert_eq!(next.stats(), fs.stats());
    assert_eq!(next.uuid(), fs.uuid());
    assert_eq!((next.dev(), next.name()), (fs.dev(), fs.name()));
    assert_eq!(next.synchrony().unwrap().get(), flags::DIRSYNC);
    assert_same(&left, &arrived, &[]);

    // Each goes its own way, with the same numbers.
    let new = [&**next, &*fs].map(|fs| file(&fs.root(), b"new").metadata().ino);
    assert_eq!(new[0], new[1]);
}

#[test]
fn a_listing_goes_on_where_it_was() {
    let fs = mounted("");
    let root = fs.root();
    for number in 0..200 {
        file(&root, format!("file {number}").as_bytes());
    }
    for number in (0..200).step_by(3) {
        root.unlink(format!("file {number}").as_bytes()).unwrap();
    }
    root.unlink(b"file 199").unwrap();
    let names = list(&root, 0);
    let next = leave(&fs, &[]).arrive();
    let again = next.filesystem().root();
    assert_eq!(list(&again, names[70].1), names[71..]);
    file(&again, b"file 199");
    assert_eq!(list(&again, names.last().unwrap().1).len(), 1);
}

#[test]
fn a_handle_leads_to_the_same_file() {
    let fs = mounted("");
    let root = fs.root();
    let [told, gone, quiet] = [&b"told"[..], b"gone", b"quiet"].map(|name| file(&root, name));
    let [of_told, of_gone] = [&told, &gone].map(|file| file.handle().unwrap());
    root.unlink(b"gone").unwrap();
    drop(gone);
    let next = leave(&fs, &[]).arrive();
    let next = next.filesystem();
    let found = next.by_handle(&of_told).unwrap();
    assert_eq!(found.metadata(), told.metadata());
    assert_eq!(next.by_handle(&of_gone).err(), Some(Errno::ESTALE));
    // Nobody asked this kernel for one of it.
    let of_quiet = quiet.handle().unwrap();
    assert_eq!(next.by_handle(&of_quiet).err(), Some(Errno::ESTALE));
}

#[test]
fn files_without_a_name_go_on_while_they_are_held() {
    let fs = mounted("size=64k,nr_inodes=20");
    let root = fs.root();
    let above = make(&root, b"above", NodeKind::Directory);
    let below = make(&above, b"below", NodeKind::Directory);
    let deleted = file(&below, b"deleted");
    write(&deleted, 0, b"still here");
    below.unlink(b"deleted").unwrap();
    let handle = deleted.handle().unwrap();
    let new = root.unnamed(new_node(NodeKind::Regular), true).unwrap();
    write(&new, 0, b"to be named");
    let bare = root.unnamed(new_node(NodeKind::Regular), false).unwrap();
    // Nobody holds the directory between the two.
    above.rmdir(b"below").unwrap();
    root.rmdir(b"above").unwrap();
    let forgotten = root.unnamed(new_node(NodeKind::Regular), true).unwrap();
    write(&forgotten, 0, b"nobody has it");
    drop(above);

    let held = [deleted, new, bare, below];
    let left = leave(&fs, &held);
    drop(forgotten);
    let arrived = left.arrive();
    let next = arrived.filesystem().clone();
    let inode = |of: &Node| arrived.inode(of.metadata().ino).unwrap();
    let again = held.each_ref().map(inode);
    assert_same(&left, &arrived, &again);
    drop(arrived);
    for (old, new) in held.iter().zip(&again) {
        assert_eq!(old.metadata(), new.metadata());
    }
    assert_eq!(next.stats(), fs.stats());

    let [deleted, new, bare, below] = again;
    assert_eq!(read(&deleted), b"still here");
    let found = next.by_handle(&handle).unwrap();
    assert_eq!(found.metadata().ino, deleted.metadata().ino);
    drop(found);
    let root = next.root();
    assert_eq!(root.link(b"a", &deleted), Err(Errno::ENOENT));
    assert_eq!(root.link(b"a", &bare), Err(Errno::ENOENT));
    assert_eq!(root.link(b"a", &new), Ok(()));
    assert_eq!(read(&root.lookup(b"a").unwrap()), b"to be named");
    let refused = below.create(b"b", new_node(NodeKind::Regular));
    assert_eq!(refused.err(), Some(Errno::ENOENT));

    // All that they took is free again, but for the file with a name.
    drop((deleted, new, bare, below));
    let stats = next.stats().unwrap();
    assert_eq!((stats.free_blocks, stats.free_files), (15, 18));
    assert_eq!(next.by_handle(&handle).err(), Some(Errno::ESTALE));
}

/// The directory of the last name is removed, but not gone.
#[test]
fn a_file_with_a_removed_directory_above() {
    let fs = mounted("");
    let root = fs.root();
    let file = file(&root, b"file");
    let removed = make(&root, b"removed", NodeKind::Directory);
    removed.link(b"file", &file).unwrap();
    removed.unlink(b"file").unwrap();
    root.rmdir(b"removed").unwrap();
    let above = |fs: &Tmpfs| fs.root().lookup(b"file").unwrap().above();
    let left = leave(&fs, &[]);
    let next = left.arrive();
    let inode = above(next.filesystem()).unwrap().metadata();
    assert_eq!(inode, removed.metadata());
    assert_same(&left, &next, &[]);
    drop(removed);
    let next = leave(&fs, &[]).arrive();
    assert_eq!(above(next.filesystem()).err(), Some(Errno::ESTALE));
}

#[test]
fn a_file_keeps_its_seals_and_all_its_pages() {
    let fs = Tmpfs::unlimited(Dev::new(0, 1), host(1000), 0o1777);
    let sealed = fs
        .unnamed_file(0o777, 1, 2, true, Seals::F_SEAL_EXEC)
        .unwrap();
    write(&sealed, 0, &[7; 3 * PAGE_SIZE]);
    sealed
        .add_seals(Seals::F_SEAL_WRITE | Seals::F_SEAL_GROW)
        .unwrap();
    // Room that `fallocate` takes after the end is no part of the length.
    let roomy = fs.unnamed_file(0o600, 1, 2, false, Seals::empty()).unwrap();
    let after_the_end = FallocFlags::FALLOC_FL_KEEP_SIZE;
    roomy.fallocate(after_the_end, PAGE, 2 * PAGE).unwrap();
    let empty = fs.unnamed_file(0o600, 1, 2, true, Seals::empty()).unwrap();

    let held = [sealed, roomy, empty];
    let left = leave(&fs, &held);
    assert_eq!(left.kept.pages.len(), 5);
    let arrived = left.arrive();
    let again = held
        .each_ref()
        .map(|of| arrived.inode(of.metadata().ino).unwrap());
    for (old, new) in held.iter().zip(&again) {
        assert_eq!(old.metadata(), new.metadata());
        assert_eq!(old.seals(), new.seals());
        assert_eq!(read(old), read(new));
    }
    let [sealed, roomy, empty] = again;
    let refused = sealed.write_at(WriteAt::Offset(0), b"x");
    assert_eq!(refused, Err(Errno::EPERM));
    assert_eq!(roomy.metadata().blocks, 16);
    assert_eq!(roomy.add_seals(Seals::F_SEAL_WRITE), Err(Errno::EPERM));
    assert_eq!(empty.add_seals(Seals::F_SEAL_WRITE), Ok(()));
}

#[test]
fn a_limit_holds_for_what_is_there() {
    let fs = mounted("size=16k,nr_inodes=4");
    let root = fs.root();
    let first = file(&root, b"first");
    write(&first, 0, &[1; 3 * PAGE_SIZE]);
    root.link(b"second", &first).unwrap();
    let next = leave(&fs, &[]).arrive();
    let next = next.filesystem();
    let root = next.root();
    let first = root.lookup(b"first").unwrap();
    let written = first.write_at(WriteAt::End, &[2; 2 * PAGE_SIZE]);
    assert_eq!(written, Ok((PAGE_SIZE, 4 * PAGE)));
    root.unlink(b"second").unwrap();
    file(&root, b"third");
    file(&root, b"fourth");
    let fifth = root.create(b"fifth", new_node(NodeKind::Regular));
    assert_eq!(fifth.err(), Some(Errno::ENOSPC));
    assert_eq!(
        next.reconfigure(b"size=12k", &Cred::root()),
        Err(Errno::EINVAL)
    );
}

/// A limit that nobody asked for is not in `/proc/mounts`, and stays as it was
/// where the memory has another size.
#[test]
fn the_usual_limit_stays() {
    let fs = mounted("");
    write(&file(&fs.root(), b"file"), 0, &[1; 5 * PAGE_SIZE]);
    let left = leave(&fs, &[]);
    let limits = |fs: &Tmpfs| {
        let stats = fs.stats().unwrap();
        (
            stats.blocks,
            stats.free_blocks,
            stats.files,
            stats.free_files,
        )
    };
    assert_eq!(limits(&fs), (500, 495, 500, 498));
    for pages in [1400, 8] {
        let next = left.arrive_with(pages);
        assert_eq!(next.filesystem().options(), "");
        assert_eq!(limits(next.filesystem()), limits(&fs));
        // The kernel after that one has it as well.
        let last = leave(next.filesystem(), &[]).arrive_with(3000);
        assert_eq!(last.filesystem().options(), "");
        assert_eq!(limits(last.filesystem()), limits(&fs));
    }
}

#[test]
fn a_change_under_way_refuses() {
    let fs = mounted("");
    let file = file(&fs.root(), b"file");
    let mut seen = None;
    let mut fill = |_, bytes: &mut [u8]| {
        let mut tree = Tree::default();
        let left = fs.leave(NUMBER, &[], &mut tree, &mut Kept::default());
        seen = Some(left.err());
        Ok(bytes.len())
    };
    file.write_from(WriteAt::Offset(0), 1, &mut fill).unwrap();
    assert_eq!(seen, Some(Some(Errno::EBUSY)));
    let root = fs.root();
    let names = root.entries().unwrap().lock();
    let left = fs.leave(NUMBER, &[], &mut Tree::default(), &mut Kept::default());
    assert_eq!(left.err(), Some(Errno::EBUSY));
    drop(names);
    leave(&fs, &[]);
}

/// It has the names and lengths of files, and what it was mounted with.
#[test]
fn a_tree_of_huge_pages_goes_on() {
    let dev = Dev::new(0, 1);
    for (inodes, most, least) in [(None, None, None), (Some(9), Some(0), Some(0))] {
        let root = SetAttr {
            perm: Some(0o1770),
            uid: Some(5),
            ..SetAttr::default()
        };
        let huge = Huge { most, least };
        let fs = Tmpfs::hugetlbfs(dev, host(1000), &root, &Cred::root(), inodes, huge).unwrap();
        file(&fs.root(), b"file")
            .setattr(&SetAttr {
                size: Some(2 * HUGE_PAGE_SIZE),
                ..SetAttr::default()
            })
            .unwrap();
        let left = leave(&fs, &[]);
        let next = Arrived::build(&left.filesystem, &left.tree, host(77)).unwrap();
        let next = next.filesystem();
        let found = next.huge().map(|huge| (huge.most, huge.least));
        assert_eq!(found, Some((most, least)));
        assert_eq!(next.most_inodes(), inodes);
        assert_eq!(next.name(), "hugetlbfs");
        let len = next.root().lookup(b"file").unwrap().metadata().size;
        assert_eq!(len, 2 * HUGE_PAGE_SIZE);
        let root = next.root().metadata();
        assert_eq!((root.perm, root.uid), (0o1770, 5));
    }
}

#[test]
fn what_is_no_tmpfs_is_refused() {
    let mut left = leave(&mounted(""), &[]);
    left.filesystem.kind = Bytes(b"another".to_vec());
    let next = Arrived::build(&left.filesystem, &left.tree, host(1000));
    let why = Some(Why::Value("no such kind of filesystem"));
    assert_eq!(next.err(), why);
    assert_eq!(tmpfs::check(&left.filesystem).err(), why);
}

/// What of a file no kernel has is refused by the one that leaves it as well as
/// by the one that it is for.
#[test]
fn what_no_file_has_is_refused() {
    let fs = mounted("");
    let own = file(&fs.root(), b"file");
    own.setxattr(b"user.one", &[1; 60_000], 0).unwrap();
    own.setxattr(b"user.two", &[2; 60_000], 0).unwrap();
    let ino = own.metadata().ino;
    let left = leave(&fs, &[]);
    let refused = |change: &dyn Fn(&mut MemoryInode, &mut MemoryAttributes)| {
        let mut tree = Tree {
            inodes: left.tree.inodes.clone(),
            names: left.tree.names.clone(),
            attributes: left.tree.attributes.clone(),
        };
        let mut inodes = tree.inodes.iter_mut().flat_map(|some| &mut some.inodes);
        let inode = inodes.find(|inode| inode.inode == ino).unwrap();
        change(inode, &mut tree.attributes[0]);
        let mut inodes = tree.inodes.iter().flat_map(|some| &some.inodes);
        let checked = inodes.try_for_each(tmpfs::check_inode);
        let checked = checked.and_then(|()| tmpfs::check_attributes(&tree.attributes));
        let built = Arrived::build(&left.filesystem, &tree, host(1000));
        assert_eq!(built.err(), checked.err());
        checked.err()
    };
    assert_eq!(refused(&|_, _| {}), None);
    let Some(Why::Value(_)) = refused(&|inode, _| {
        inode.node = MemoryNode::File(MemoryFile {
            len: 1 << 63,
            seals: 0,
            object: 0,
        })
    }) else {
        panic!("a file that is too long");
    };
    let none = Some(Why::Value("an access list that is none"));
    for value in [&[2, 0, 0][..], &[2, 0, 0, 0], &[3, 0, 0, 0, 1, 0, 6, 0]] {
        let list = Bytes(value.to_vec());
        assert_eq!(refused(&|inode, _| inode.access = list.clone()), none);
        assert_eq!(
            refused(&|inode, _| inode.default_access = list.clone()),
            none
        );
    }
    let none = Some(Why::Value("an attribute that no file has"));
    let name = |all: &mut MemoryAttributes| all.attributes[1].name = Bytes(b"what.two".to_vec());
    assert_eq!(refused(&|_, all| name(all)), none);
    let more = |all: &mut MemoryAttributes| all.attributes[1].value = Bytes(vec![0; 80_000]);
    assert_eq!(refused(&|_, all| more(all)), none);
}

/// All programs rest while a kernel looks at what it leaves, and no memory for
/// that is no reason to stop.
#[test]
fn no_memory_for_a_look_is_no_end() {
    let fs = mounted("");
    file(&fs.root(), b"file");
    let mut left = leave(&fs, &[]);
    let mut inodes = left
        .tree
        .inodes
        .iter_mut()
        .flat_map(|some| &mut some.inodes);
    let inode = inodes.next().unwrap();
    inode.access = Bytes(value_of_list());
    inode.default_access = Bytes(value_of_list());
    let look = || tmpfs::check_inode(inode);
    let requests = scarce::each_request_fails(look, |why| *why == Err(Why::NoMemory));
    // The entries and the users of each list.
    assert_eq!(requests, 4);
}

/// Names and attributes of more than one section, of two filesystems at once.
#[test]
fn many_files_of_two_filesystems() {
    let both = [mounted("nr_inodes=0"), mounted("nr_inodes=0")];
    for (index, fs) in both.iter().enumerate() {
        for number in 0..6000 + index {
            let file = file(&fs.root(), format!("{number:0200}").as_bytes());
            if number % 100 == 0 {
                file.setxattr(b"user.large", &[index as u8; 60_000], 0)
                    .unwrap();
            }
        }
    }
    let mut tree = Tree::default();
    let mut kept = Kept::default();
    let left = [1, 2].map(|number| {
        let fs = &both[number as usize - 1];
        fs.leave(number, &[], &mut tree, &mut kept).unwrap()
    });
    assert!(tree.inodes.len() > 2 && tree.names.len() > 2 && tree.attributes.len() > 2);
    for (filesystem, fs) in left.iter().zip(&both) {
        let next = Arrived::build(filesystem, &tree, host(1000)).unwrap();
        assert_eq!(show(&**next.filesystem()), show(&**fs));
    }
}

struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((mixed ^ (mixed >> 31)) % end as u64) as usize
    }
}

/// Does something to the filesystem. Whatever it cannot do it leaves.
fn change(fs: &Tmpfs, held: &mut Vec<Node>, random: &mut Random) {
    let mut directories = vec![fs.root()];
    for depth in 0.. {
        let Some(at) = directories.get(depth).cloned() else {
            break;
        };
        for (name, _) in list(&at, 0) {
            let child = at.lookup(&name).unwrap();
            if child.metadata().file_type == FileType::Directory {
                directories.push(child);
            }
        }
    }
    let mut name = || vec![b'a' + random.below(8) as u8];
    let (one, other) = (name(), name());
    let from = directories[random.below(directories.len())].clone();
    let to = directories[random.below(directories.len())].clone();
    let named = from.lookup(&one);
    match (random.below(13), named) {
        (0, _) => drop(from.create(&one, new_node(NodeKind::Directory))),
        (1, _) => drop(from.create(&one, new_node(NodeKind::Regular))),
        (2, _) => {
            let target = vec![b't'; 1 + random.below(300)];
            let link = NodeKind::Symlink { target: &target };
            drop(from.create(&one, new_node(link)));
        }
        (3, Ok(node)) if node.metadata().file_type == FileType::Regular => {
            let (at, len) = (random.below(9 * PAGE_SIZE), random.below(2 * PAGE_SIZE));
            let bytes = vec![random.below(255) as u8 + 1; len];
            let _ = node.write_at(WriteAt::Offset(at as u64), &bytes);
        }
        (4, Ok(node)) if node.metadata().file_type == FileType::Regular => {
            let size = Some(random.below(9 * PAGE_SIZE) as u64);
            let attr = SetAttr {
                size,
                ..SetAttr::default()
            };
            node.setattr(&attr).unwrap();
        }
        (5, Ok(node)) => drop(to.link(&other, &node)),
        (6 | 7, _) => {
            let modes = [RenameMode::Exchange, RenameMode::Replace];
            let _ = from.rename(&one, &to, &other, modes[random.below(2)]);
        }
        (8, _) => drop(from.unlink(&one)),
        (9, _) => drop(from.rmdir(&one)),
        (10, Ok(node)) => {
            let value = vec![1; random.below(900)];
            let _ = node.setxattr(&[b"user.", &other[..]].concat(), &value, 0);
        }
        (11, Ok(node)) => held.push(node),
        (12, _) => {
            if let Ok(file) = from.unnamed(new_node(NodeKind::Regular), true) {
                let _ = file.write_at(WriteAt::Offset(0), b"unnamed");
                held.push(file);
            }
        }
        _ => {}
    }
    if held.len() > 5 {
        held.swap_remove(random.below(held.len()));
    }
}

/// Many kernels one after the other, each of which changes what it finds.
#[test]
fn any_tree_goes_on_again_and_again() {
    for seed in 0..40 {
        let mut random = Random(seed);
        let mut fs = mounted("size=160k,nr_inodes=40");
        let mut held = Vec::new();
        for _kernel in 0..10 {
            for _ in 0..random.below(120) {
                change(&fs, &mut held, &mut random);
            }
            let left = leave(&fs, &held);
            let arrived = left.arrive();
            let again: Vec<Node> = held
                .iter()
                .map(|of| arrived.inode(of.metadata().ino).unwrap())
                .collect();
            assert_same(&left, &arrived, &again);
            let next = arrived.filesystem().clone();
            drop(arrived);
            assert_eq!(show(&*next), show(&*fs), "seed {seed}");
            assert_eq!(next.stats(), fs.stats(), "seed {seed}");
            (fs, held) = (next, again);
        }
        // What was counted is what there is.
        held.clear();
        let root = fs.root();
        empty(&root);
        let stats = fs.stats().unwrap();
        assert_eq!((stats.free_blocks, stats.free_files), (40, 39));
    }
}

fn empty(directory: &Node) {
    for (name, _) in list(directory, 0) {
        let child = directory.lookup(&name).unwrap();
        if child.metadata().file_type == FileType::Directory {
            empty(&child);
            directory.rmdir(&name).unwrap();
        } else {
            directory.unlink(&name).unwrap();
        }
    }
}
