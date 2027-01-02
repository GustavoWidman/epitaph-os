//! A tmpfs holds as many pages and inodes as its mount options say.

use std::sync::Arc;

use abi::{FallocFlags, Timespec};
use vfs::{
    tmpfs::Tmpfs, Acls, Cred, Dev, Errno, FileSystem, Host, Inode, NewNode, NodeKind, RenameMode,
    Result, SetAttr, WriteAt, PAGE_SIZE,
};

const PAGE: u64 = PAGE_SIZE as u64;

/// A machine of 1000 pages.
struct Small;

impl Host for Small {
    fn now(&self) -> Timespec {
        Timespec::default()
    }

    fn total_pages(&self) -> u64 {
        1000
    }
}

fn mounted(options: &str) -> Arc<Tmpfs> {
    Tmpfs::mounted(
        Dev::new(0, 9),
        Arc::new(Small),
        options.as_bytes(),
        &Cred::root(),
    )
    .unwrap()
}

fn make(fs: &Tmpfs, name: &str, kind: NodeKind<'_>) -> Result<Arc<dyn Inode>> {
    let node = NewNode {
        kind,
        perm: 0o644,
        uid: 0,
        gid: 0,
        acls: Acls::default(),
    };
    fs.root().create(name.as_bytes(), node)
}

fn file(fs: &Tmpfs, name: &str) -> Arc<dyn Inode> {
    make(fs, name, NodeKind::Regular).unwrap()
}

fn write(file: &Arc<dyn Inode>, offset: u64, len: u64) -> Result<u64> {
    let written = file.write_at(WriteAt::Offset(offset), &vec![7; len as usize])?;
    assert_eq!(written.1, offset + written.0 as u64);
    Ok(written.0 as u64)
}

fn resize(file: &Arc<dyn Inode>, size: u64) {
    let attr = SetAttr {
        size: Some(size),
        ..SetAttr::default()
    };
    file.setattr(&attr).unwrap();
}

/// The pages and the inodes that are left.
fn left(fs: &Tmpfs) -> (u64, u64) {
    let stats = fs.stats().unwrap();
    assert_eq!(stats.available_blocks, stats.free_blocks);
    (stats.free_blocks, stats.free_files)
}

#[test]
fn a_mount_without_limits_gets_half_the_memory() {
    let fs = mounted("");
    let stats = fs.stats().unwrap();
    assert_eq!((stats.blocks, stats.files), (500, 500));
    assert_eq!(left(&fs), (500, 499), "the root is an inode");
    assert_eq!(fs.options(), "");
    let fs = mounted("size=10%,nr_inodes=1k,mode=0755");
    assert_eq!(fs.options(), ",size=400k,nr_inodes=1024,mode=755");
    assert_eq!(left(&fs), (100, 1023));
    let fs = mounted("nr_blocks=7");
    assert_eq!(fs.options(), ",size=28k");
}

#[test]
fn a_write_past_the_limit_is_cut_short() {
    let fs = mounted("size=16k");
    let first = file(&fs, "first");
    assert_eq!(write(&first, 100, PAGE), Ok(PAGE), "takes two pages");
    let second = file(&fs, "second");
    assert_eq!(write(&second, 10, 4 * PAGE), Ok(2 * PAGE - 10));
    assert_eq!(second.metadata().size, 2 * PAGE);
    assert_eq!(write(&second, 2 * PAGE, 1), Err(Errno::ENOSPC));
    assert_eq!(second.metadata().size, 2 * PAGE);
    assert_eq!(write(&second, 0, 2 * PAGE), Ok(2 * PAGE), "over its pages");
    assert_eq!(left(&fs).0, 0);

    resize(&second, 1);
    assert_eq!(left(&fs).0, 1);
    let hole = FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE;
    assert_eq!(first.fallocate(hole, 0, PAGE), Ok(()));
    assert_eq!(left(&fs).0, 2);
    let more = FallocFlags::empty();
    assert_eq!(second.fallocate(more, 0, 4 * PAGE), Err(Errno::ENOSPC));
    assert_eq!(left(&fs).0, 2);
    assert_eq!(second.fallocate(more, 0, 3 * PAGE), Ok(()));
    assert_eq!(left(&fs).0, 0);
    let fault = |index| first.with_page(index, true, &mut |_| {});
    assert_eq!(fault(0), Err(Errno::ENOSPC), "a store to a mapping");
    assert_eq!(fault(1), Ok(()), "a store to a page it has");

    fs.root().unlink(b"second").unwrap();
    assert_eq!(left(&fs).0, 0, "an open file keeps its pages");
    drop(second);
    assert_eq!(left(&fs).0, 3);
}

#[test]
fn every_inode_and_every_further_name_counts() {
    let fs = mounted("nr_inodes=4");
    let first = file(&fs, "first");
    make(&fs, "dir", NodeKind::Directory).unwrap();
    let root = fs.root();
    root.link(b"again", &first).unwrap();
    assert_eq!(left(&fs).1, 0);
    let fifo = make(&fs, "fifo", NodeKind::Fifo).err();
    assert_eq!(fifo, Some(Errno::ENOSPC));
    assert_eq!(root.lookup(b"fifo").err(), Some(Errno::ENOENT));
    assert_eq!(root.link(b"third", &first), Err(Errno::ENOSPC));
    drop(first);

    root.unlink(b"first").unwrap();
    assert_eq!(left(&fs).1, 1);
    root.unlink(b"again").unwrap();
    assert_eq!(left(&fs).1, 2, "the last name goes with the inode");
    root.rmdir(b"dir").unwrap();
    assert_eq!(left(&fs).1, 3);

    // A name that another one replaces.
    let target = file(&fs, "target");
    root.link(b"other", &target).unwrap();
    file(&fs, "source");
    assert_eq!(left(&fs).1, 0);
    let replace = RenameMode::Replace;
    root.rename(b"source", &root, b"target", replace).unwrap();
    assert_eq!(left(&fs).1, 1);
    root.rename(b"target", &root, b"other", replace).unwrap();
    assert_eq!(left(&fs).1, 1, "the caller has the inode");
    drop(target);
    assert_eq!(left(&fs).1, 2);
}

#[test]
fn attributes_count_as_inodes_do() {
    let fs = mounted("nr_inodes=4");
    let first = file(&fs, "first");
    // As on Linux an inode counts for 1024 bytes, and an attribute for 40
    // bytes besides its name and value.
    let value = [7; 1024 - 40 - 6];
    let (create, replace) = (vfs::XATTR_CREATE, vfs::XATTR_REPLACE);
    assert_eq!(first.setxattr(b"user.a", &value, 0), Ok(()));
    assert_eq!(left(&fs).1, 1);
    assert_eq!(
        first.setxattr(b"user.a", &value, create),
        Err(Errno::EEXIST)
    );
    let missing = first.setxattr(b"user.b", b"", replace);
    assert_eq!(missing, Err(Errno::ENODATA));
    assert_eq!(left(&fs).1, 1, "what fails takes nothing");
    assert_eq!(first.setxattr(b"user.a", &value, replace), Ok(()));
    assert_eq!(first.setxattr(b"user.b", &value, 0), Ok(()));
    assert_eq!(left(&fs).1, 0);

    assert_eq!(first.setxattr(b"user.c", b"", 0), Err(Errno::ENOSPC));
    let over = first.setxattr(b"user.a", b"", 0);
    assert_eq!(over, Err(Errno::ENOSPC), "beside the value it replaces");
    assert_eq!(first.getxattr(b"user.a").unwrap(), value);
    let other = first.setxattr(b"system.c", b"", 0);
    assert_eq!(other, Err(Errno::EOPNOTSUPP));
    let fifo = make(&fs, "fifo", NodeKind::Fifo).err();
    assert_eq!(fifo, Some(Errno::ENOSPC));

    assert_eq!(first.removexattr(b"user.a"), Ok(()));
    assert_eq!(left(&fs).1, 1);
    assert_eq!(first.setxattr(b"user.b", b"", 0), Ok(()));
    assert_eq!(left(&fs).1, 1, "46 bytes of the next are taken");
    fs.root().unlink(b"first").unwrap();
    drop(first);
    assert_eq!(left(&fs).1, 3);
}

#[test]
fn a_long_target_of_a_link_takes_a_page() {
    let fs = mounted("size=4k");
    let link = |name, len| {
        let target = vec![b'x'; len];
        make(&fs, name, NodeKind::Symlink { target: &target })
    };
    let short = link("short", 127).unwrap();
    assert_eq!((left(&fs).0, short.metadata().blocks), (1, 0));
    let long = link("long", 128).unwrap();
    assert_eq!((left(&fs).0, long.metadata().blocks), (0, 8));
    assert_eq!(link("longer", 4095).err(), Some(Errno::ENOSPC));
    assert_eq!(long.readlink().unwrap(), [b'x'; 128]);
    fs.root().unlink(b"long").unwrap();
    drop(long);
    assert_eq!(left(&fs).0, 1);
}

#[test]
fn a_remount_moves_the_limits() {
    let fs = mounted("size=16k,nr_inodes=3");
    let first = file(&fs, "first");
    write(&first, 0, 3 * PAGE).unwrap();
    let remount = |options: &str| fs.reconfigure(options.as_bytes(), &Cred::root());
    assert_eq!(remount("size=8k"), Err(Errno::EINVAL));
    assert_eq!(remount("size=64k,nr_inodes=1"), Err(Errno::EINVAL));
    assert_eq!(left(&fs), (1, 1), "neither limit moved");
    assert_eq!(remount("size=12k"), Ok(()));
    assert_eq!(left(&fs), (0, 1));
    assert_eq!(remount("mode=0700"), Ok(()));
    assert_eq!(fs.options(), ",size=12k,nr_inodes=3");
    assert_eq!(remount("size=0"), Ok(()));
    assert_eq!(fs.options(), ",size=0k,nr_inodes=3");
    assert_eq!(fs.stats().unwrap().blocks, 0);
    assert_eq!(write(&first, 0, 100 * PAGE), Ok(100 * PAGE));
    assert_eq!(remount("size=1g"), Err(Errno::EINVAL), "nothing counted");
}

#[test]
fn noswap_is_set_only_at_mount() {
    let root = Cred::root();
    let fs = mounted("noswap,mode=0700,uid=1,gid=2");
    assert_eq!(fs.options(), ",mode=700,uid=1,gid=2,noswap");
    assert_eq!(fs.reconfigure(b"noswap", &root), Ok(()));
    assert_eq!(fs.reconfigure(b"size=8k", &root), Ok(()));
    assert_eq!(fs.reconfigure(b"swap", &root), Err(Errno::EINVAL));
    assert_eq!(fs.options(), ",size=8k,mode=700,uid=1,gid=2,noswap");

    let fs = mounted("");
    assert_eq!(fs.reconfigure(b"size=8k,noswap", &root), Err(Errno::EINVAL));
    assert_eq!(fs.options(), "");
    let check = |option, cred| Tmpfs::check_options(option, cred, &Small);
    assert_eq!(check(b"noswap=0", &root), Err(Errno::EINVAL));
    assert_eq!(check(b"noswap", &Cred::user(1, 2)), Err(Errno::EINVAL));
}

#[test]
fn ramfs_shows_only_a_nondefault_mode() {
    let dev = Dev::new(0, 9);
    let cred = Cred::user(10, 20);
    let fs = Tmpfs::ramfs(dev, Arc::new(Small), &cred);
    assert_eq!(fs.options(), "");
    let fs = Tmpfs::ramfs_with_mode(dev, Arc::new(Small), 0o7, &cred);
    assert_eq!(fs.options(), ",mode=7");
    assert_eq!(fs.reconfigure(b"uid=bad,mode=755", &cred), Ok(()));
    assert_eq!(fs.root().metadata().perm, 0o7);
    assert_eq!(fs.reconfigure(b"mode=8", &cred), Err(Errno::EINVAL));
}

#[test]
fn files_of_memory_and_a_ramfs_have_no_limit() {
    let memory = Tmpfs::unlimited(Dev::new(0, 9), Arc::new(Small), 0o1777);
    let ram = Tmpfs::ramfs(Dev::new(0, 9), Arc::new(Small), &Cred::root());
    for fs in [memory, ram] {
        let file = file(&fs, "file");
        assert_eq!(write(&file, 0, 1001 * PAGE), Ok(1001 * PAGE));
        assert_eq!(left(&fs), (0, 0));
        let stats = fs.stats().unwrap();
        assert_eq!((stats.blocks, stats.files), (0, 0));
    }
}
