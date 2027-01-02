//! Changes that fail partway: with each allocation and each read of an
//! operation failing in turn, the filesystem must be as it was before the
//! operation, and take it once nothing fails. Only a bitmap that did not read
//! is not tried again before the next mount.

use crate::common;
use crate::rw;

use std::collections::BTreeSet;
use std::rc::Rc;

use ext4::{
    BlockDevice, Error, FileType, Filesystem, Inode, NewNode, NodeKind, Rename, Time, Xattr,
    XattrSet,
};
use rw::{assert_clean, at, debugfs_script, mkfs, Image, Mem};

type Fs = Filesystem<Mem>;

const ROOT: u32 = 2;
const MIB: u64 = 1 << 20;

/// What a directory looks like before the operations change it.
#[derive(Clone, Copy, Debug)]
enum Layout {
    /// One block, with room for one more long name.
    Block,
    /// One block, without that room.
    FullBlock,
    /// An index, most of whose leaves are full.
    Indexed,
    /// In the inode, with room for a short name only.
    Inline,
    /// One full block that direct pointers map, as they and indirect blocks
    /// map every other directory and file.
    BlockMap,
}

/// What fails.
#[derive(Clone, Copy, Debug)]
enum Fault {
    Allocation(u32),
    Read(usize),
    /// A write of the operation itself, not of a commit.
    Write(usize),
    /// A read of the operation or of the commit after it would have to
    /// wait, for a caller that must not.
    Wait(usize),
}

impl Fault {
    fn error(self) -> Error {
        match self {
            Fault::Allocation(_) => Error::NoSpace,
            Fault::Read(_) | Fault::Write(_) => Error::Io,
            Fault::Wait(_) => Error::WouldWait,
        }
    }
}

/// The names of the inodes that an operation works on.
struct Names {
    /// Two directories with the same entries: files `f` and `g`, a file
    /// `big` with many extents, and an empty directory `s`.
    d: u32,
    e: u32,
    /// Files that no directory names, the first in the middle of the
    /// orphan list.
    unnamed: [u32; 3],
}

fn node(kind: NodeKind<'_>) -> NewNode<'_> {
    NewNode {
        kind,
        perm: 0o640,
        uid: 1000,
        gid: 100,
        xattrs: &[],
    }
}

fn long(tag: u8) -> Vec<u8> {
    vec![tag; 200]
}

/// An image with the directories of [`Names`].
fn image(layout: Layout) -> Vec<u8> {
    if let Layout::BlockMap | Layout::Inline = layout {
        return made_by_mke2fs(layout);
    }
    let features = format!("none,{}", rw::EXT4);
    let args = ["-b", "1024", "-I", "256", "-J", "size=1", "-O", &features];
    let mut fs = Filesystem::mount(Mem::new(mkfs(8 * MIB, &args)), at(1)).unwrap();
    for name in [b"d", b"e"] {
        let dir = fs
            .create(ROOT, name, node(NodeKind::Directory), at(2))
            .unwrap()
            .inode
            .ino;
        for name in [&b"f"[..], b"g", b"big"] {
            let file = fs
                .create(dir, name, node(NodeKind::Regular), at(3))
                .unwrap()
                .inode;
            if name == b"big" {
                uninline(&mut fs, file.ino, at(3)).unwrap();
                // Enough extents, none next to another, for a tree with
                // more than one leaf.
                for i in 0..100 {
                    fs.fallocate(file.ino, i * 2048, 1024, false, at(3))
                        .unwrap();
                }
            }
        }
        fs.create(dir, b"s", node(NodeKind::Directory), at(3))
            .unwrap();
        let fillers = match layout {
            Layout::FullBlock => 3,
            Layout::Indexed => 90,
            _ => 0,
        };
        for i in 0..fillers {
            let name = format!("{i:0>255}");
            fs.create(dir, name.as_bytes(), node(NodeKind::Fifo), at(3))
                .unwrap();
        }
    }
    fs.unmount().unwrap();
    let image = fs.source().bytes();
    assert_clean(&image);
    image
}

/// The same with what only mke2fs makes: block maps, without `extent`, or
/// directories in their inodes.
fn made_by_mke2fs(layout: Layout) -> Vec<u8> {
    let inline = matches!(layout, Layout::Inline);
    let mut big = rw::pattern(1, 200 * 1024);
    for hole in big.chunks_mut(2048) {
        hole[..1024].fill(0);
    }
    let fillers = match inline {
        true => Vec::new(),
        false => (0..3).map(|i| format!("{i:0>255}")).collect(),
    };
    let mut tree: Vec<(String, &[u8])> = Vec::new();
    for dir in ["d", "e"] {
        for name in ["f", "g"] {
            tree.push((format!("{dir}/{name}"), b"small"));
        }
        tree.push((format!("{dir}/big"), &big));
        tree.push((format!("{dir}/s/"), b""));
        tree.extend(
            fillers
                .iter()
                .map(|name| (format!("{dir}/{name}"), &b""[..])),
        );
    }
    let tree: Vec<_> = tree.iter().map(|(name, data)| (&name[..], *data)).collect();
    let features = match inline {
        true => format!("none,{},inline_data", rw::EXT4),
        false => "none,has_journal,ext_attr,dir_index,filetype,sparse_super,metadata_csum".into(),
    };
    let args = ["-b", "1024", "-I", "256", "-J", "size=1", "-O", &features];
    let mut image = rw::mkfs_tree(8 * MIB, &args, &tree);
    if inline {
        let fs = Filesystem::mount(Mem::new(image.clone()), at(1)).unwrap();
        for dir in [b"d", b"e"] {
            assert!(fs.inode(find(&fs, ROOT, dir)).unwrap().is_inline());
        }
    } else {
        // Files made from now on have extents.
        common::patch_superblock(&mut image, |sb| sb[0x60] |= 0x40);
    }
    assert_clean(&image);
    image
}

/// Everything a program can see of the tree and its inodes, by path, and
/// how much is free.
fn describe(fs: &Fs) -> String {
    fn walk(fs: &Fs, path: &str, inode: &Inode, text: &mut String) {
        let mut xattrs: Vec<_> = fs
            .xattrs(inode)
            .unwrap()
            .into_iter()
            .map(|attr| (attr.name, attr.value))
            .collect();
        xattrs.sort();
        let content = match inode.file_type() {
            FileType::Symlink => fs.read_link(inode).unwrap(),
            FileType::Regular if inode.size <= 4096 => {
                let mut data = vec![0; inode.size as usize];
                fs.read(inode, 0, &mut data).unwrap();
                data
            }
            FileType::Regular => {
                let mapped = (0..inode.size.div_ceil(1024))
                    .filter(|&block| fs.map(inode, block).unwrap().physical.is_some());
                format!("{:?}", mapped.collect::<Vec<_>>()).into_bytes()
            }
            _ => Vec::new(),
        };
        *text += &format!(
            "{path}: {:o} {} {} {} {} {:?} {:?} {:?} {:x} {:?} {xattrs:?} {}\n",
            inode.mode,
            inode.uid,
            inode.links,
            inode.size,
            inode.blocks,
            inode.atime,
            inode.mtime,
            inode.ctime,
            inode.flags,
            inode.rdev,
            String::from_utf8_lossy(&content),
        );
        if inode.file_type() != FileType::Directory {
            return;
        }
        let mut entries = Vec::new();
        fs.read_dir(inode, 0, &mut |entry| {
            entries.push((entry.name.to_vec(), entry.ino));
            true
        })
        .unwrap();
        entries.sort();
        for (name, ino) in entries {
            let found = fs.lookup(inode, &name).unwrap().map(|entry| entry.ino);
            assert_eq!(found, Some(ino));
            let path = format!("{path}/{}", String::from_utf8_lossy(&name));
            walk(fs, &path, &fs.inode(ino).unwrap(), text);
        }
        let parent = fs.lookup(inode, b"..").unwrap().unwrap().ino;
        *text += &format!("{path}/.. links {}\n", fs.inode(parent).unwrap().links);
    }
    let stats = fs.stats();
    let mut text = format!("{} {}\n", stats.free_blocks, stats.free_inodes);
    walk(fs, "", &fs.root().unwrap(), &mut text);
    text
}

/// Mounts `image` and prepares it for an operation.
fn mount(image: &Image, prepare: &dyn Fn(&mut Fs, &Names)) -> (Fs, Names) {
    let mut fs = Filesystem::mount(Mem::new(image.clone()), at(10)).unwrap();
    let root = fs.root().unwrap();
    let [d, e] = [b"d", b"e"].map(|name| fs.lookup(&root, name).unwrap().unwrap().ino);
    let [first, second, third] = [0; 3].map(|_| {
        fs.create_unnamed(ROOT, node(NodeKind::Regular), at(11))
            .unwrap()
            .ino
    });
    let names = Names {
        d,
        e,
        unnamed: [second, first, third],
    };
    prepare(&mut fs, &names);
    // Out of the transaction, so that the operation reads it all again.
    fs.commit().unwrap();
    fs.checkpoint().unwrap();
    (fs, names)
}

fn uninline(fs: &mut Fs, ino: u32, now: Time) -> Result<(), Error> {
    let dev = fs.source().clone();
    let bs = fs.block_size() as u64;
    fs.uninline(ino, now, |block, data| dev.write(&[(block * bs, data)]))
}

fn find(fs: &Fs, dir: u32, name: &[u8]) -> u32 {
    let dir = fs.inode(dir).unwrap();
    fs.lookup(&dir, name).unwrap().unwrap().ino
}

/// The images that e2fsck was run on.
struct Checked {
    /// What all of them were at first.
    base: Image,
    /// What each has in place of that.
    seen: BTreeSet<Vec<(usize, Rc<[u8]>)>>,
}

impl Checked {
    fn new(base: Image) -> Self {
        Self {
            base,
            seen: BTreeSet::new(),
        }
    }

    /// Unmounts `fs`, and runs e2fsck on the image unless it was run on one
    /// with the same bytes.
    fn finish(&mut self, mut fs: Fs, what: &str) {
        fs.unmount().unwrap();
        // The files that no directory names are freed by the next mount.
        let mut fs = Filesystem::mount(Mem::new(fs.source().image()), at(30)).unwrap();
        fs.unmount().unwrap();
        let image = fs.source().image();
        if self.seen.insert(image.changes(&self.base)) {
            let (clean, text) = rw::fsck_image(&image);
            assert!(clean, "{what}:\n{text}");
        }
    }
}

/// The part of what [`describe`] says that is not about what is free.
fn tree(seen: &str) -> &str {
    seen.split_once('\n').expect("a line of what is free").1
}

type Operation<'a> = &'a dyn Fn(&mut Fs, &Names) -> Result<(), Error>;

/// What to do with the filesystem that a failure left, and the result.
type Outcome<'a> = &'a mut dyn FnMut(Fs, &Names, Fault, Result<(), Error>);

struct Check {
    image: Image,
    layout: Layout,
    checked: Checked,
    /// How many failures were checked.
    failures: usize,
}

impl Check {
    fn new(layout: Layout) -> Self {
        Self::of(image(layout), layout)
    }

    fn of(image: Vec<u8>, layout: Layout) -> Self {
        let image = Image::from(image);
        Self {
            checked: Checked::new(image.clone()),
            image,
            layout,
            failures: 0,
        }
    }

    /// Runs `operation` once for each allocation and each read it makes,
    /// which fails. It must change nothing, and then work.
    fn atomic(&mut self, name: &str, operation: Operation<'_>) {
        self.atomic_after(name, &|_, _| {}, operation);
    }

    fn atomic_after(
        &mut self,
        name: &str,
        prepare: &dyn Fn(&mut Fs, &Names),
        operation: Operation<'_>,
    ) {
        let (mut fs, names) = mount(&self.image, prepare);
        let before = describe(&fs);
        operation(&mut fs, &names).unwrap();
        let after = describe(&fs);
        self.checked.finish(fs, name);
        each_fault(
            &self.image,
            prepare,
            operation,
            &mut |mut fs, names, fault, result| {
                let what = format!("{name}, {:?}, {fault:?}", self.layout);
                self.failures += 1;
                if left_out(&mut fs, result, [&before, &after], &what) {
                    return;
                }
                if result != Err(fault.error()) {
                    // A failure that the operation can do without.
                    assert_eq!(result, Ok(()), "{what}");
                    same(&describe(&fs), &after, &what);
                } else {
                    same(&describe(&fs), &before, &what);
                    fs.commit().unwrap();
                    self.checked.finish(remount(&fs), &what);
                    operation(&mut fs, names).unwrap();
                    same(&describe(&fs), &after, &what);
                }
                self.checked.finish(fs, &what);
            },
        );
    }

    /// Runs `operation`, which frees what nothing names, once for each
    /// failure. It must free the same once it is tried again, or at the
    /// next mount if it is not.
    fn frees(&mut self, name: &str, prepare: &dyn Fn(&mut Fs, &Names), operation: Operation<'_>) {
        let (mut fs, names) = mount(&self.image, prepare);
        operation(&mut fs, &names).unwrap();
        let after = describe(&fs);
        fs.unmount().unwrap();
        let remounted = describe(&remount(&fs));
        each_fault(
            &self.image,
            prepare,
            operation,
            &mut |mut fs, names, fault, result| {
                let what = format!("{name}, {:?}, {fault:?}", self.layout);
                self.failures += 1;
                if left_out(&mut fs, result, [&after, &after], &what) {
                    return;
                }
                fs.commit().unwrap();
                let next = remount(&fs);
                same(&describe(&next), &remounted, &what);
                self.checked.finish(next, &what);
                if result.is_err() {
                    operation(&mut fs, names).unwrap();
                }
                same(&describe(&fs), &after, &what);
                self.checked.finish(fs, &what);
            },
        );
    }
}

/// Calls `check` for each failure of `operation`, with the filesystem
/// it left and its result. A commit that has to wait must keep the
/// transaction for the next one.
fn each_fault(
    image: &Image,
    prepare: &dyn Fn(&mut Fs, &Names),
    operation: Operation<'_>,
    check: Outcome<'_>,
) {
    let faults: [fn(usize) -> Fault; 4] = [
        |after| Fault::Allocation(after as u32),
        Fault::Read,
        Fault::Write,
        Fault::Wait,
    ];
    for fault in faults {
        for after in 0.. {
            let (mut fs, names) = mount(image, prepare);
            let fault = fault(after);
            match fault {
                Fault::Allocation(after) => {
                    fs.fail_allocation(Some(after));
                }
                Fault::Read(after) | Fault::Wait(after) => {
                    fs.source().read_error.set(fault.error());
                    fs.source().fail_read.set(Some(after));
                }
                Fault::Write(after) => {
                    let done = fs.source().events.borrow().len();
                    *fs.source().fail_at.borrow_mut() = Some(done + after);
                }
            }
            let result = operation(&mut fs, &names);
            if matches!(fault, Fault::Wait(_)) && result.is_ok() {
                if let Err(err) = fs.commit() {
                    assert_eq!(err, Error::WouldWait);
                    fs.commit().unwrap_or_else(|err| {
                        panic!("{fault:?}: the commit after one that had to wait: {err}")
                    });
                }
            }
            let last = fs.source().fail_at.take();
            let to_come = fs.fail_allocation(None)
                || fs.source().fail_read.take().is_some()
                || last.is_some_and(|at| fs.source().events.borrow().len() <= at && result.is_ok());
            if to_come {
                result.unwrap();
                break;
            }
            check(fs, &names, fault, result);
        }
    }
}

/// Whether `fs` did not get to read a bitmap of its only group, which it then
/// leaves out: `result` is that of a full disk, or none if nothing was to be
/// taken. The tree must be the first of `trees` or the second, and stay so
/// when e2fsck gets back what is still in use.
fn left_out(fs: &mut Fs, result: Result<(), Error>, trees: [&str; 2], what: &str) -> bool {
    let Some(damage) = fs.take_damage() else {
        return false;
    };
    assert_eq!(damage, (0, Error::Io), "{what}");
    let wanted = match result {
        Ok(()) => trees[1],
        Err(err) => {
            assert_eq!(err, Error::NoSpace, "{what}");
            trees[0]
        }
    };
    same(tree(&describe(fs)), tree(wanted), what);
    fs.unmount().unwrap();
    let image = rw::repaired(&fs.source().bytes());
    let fs = Filesystem::mount(Mem::new(image), at(20)).unwrap();
    same(tree(&describe(&fs)), tree(wanted), what);
    true
}

fn remount(fs: &Fs) -> Fs {
    Filesystem::mount(Mem::new(fs.source().image()), at(20)).unwrap()
}

#[track_caller]
fn same(seen: &str, expected: &str, what: &str) {
    if seen == expected {
        return;
    }
    let differ: Vec<_> = seen
        .lines()
        .filter(|line| !expected.lines().any(|other| other == *line))
        .map(|line| format!("  has   {line}"))
        .chain(
            expected
                .lines()
                .filter(|line| !seen.lines().any(|other| other == *line))
                .map(|line| format!("  wants {line}")),
        )
        .collect();
    panic!("{what}:\n{}", differ.join("\n"));
}

/// Every operation on names, on directories of `layout`.
fn names(layout: Layout) {
    let mut check = Check::new(layout);
    let xattrs = [
        Xattr {
            name: b"user.small".to_vec(),
            value: b"in the inode".to_vec(),
        },
        Xattr {
            name: b"user.large".to_vec(),
            value: vec![7; 400],
        },
    ];
    let target = [b't'; 100];
    let whiteout = Rename::Whiteout {
        replace: true,
        uid: 5,
        gid: 6,
    };
    for new in [b"n".to_vec(), long(b'n'), long(b'm')] {
        let new = &new[..];
        for kind in [
            NodeKind::Regular,
            NodeKind::Directory,
            NodeKind::Symlink(b"short"),
            NodeKind::Symlink(&target),
            NodeKind::CharDevice(3, 4),
        ] {
            check.atomic(&format!("create {kind:?}"), &|fs, at_| {
                fs.create(at_.d, new, node(kind), at(12)).map(drop)
            });
        }
        for kind in [NodeKind::Regular, NodeKind::Directory] {
            check.atomic(&format!("create {kind:?} with attributes"), &|fs, at_| {
                let node = NewNode {
                    xattrs: &xattrs,
                    ..node(kind)
                };
                fs.create(at_.d, new, node, at(12)).map(drop)
            });
        }
        check.atomic("link", &|fs, at_| {
            let file = find_or_io(fs, at_.d, b"f")?;
            fs.link(at_.e, new, file, at(12)).map(drop)
        });
        for i in 0..3 {
            check.atomic("link of an unnamed file", &|fs, at_| {
                fs.link(at_.d, new, at_.unnamed[i], at(12)).map(drop)
            });
        }
        for old in [&b"f"[..], b"s"] {
            for mode in [Rename::Replace, whiteout] {
                check.atomic("rename in a directory", &|fs, at_| {
                    fs.rename(at_.d, old, at_.d, new, mode, at(12)).map(drop)
                });
                check.atomic("rename across directories", &|fs, at_| {
                    fs.rename(at_.d, old, at_.e, new, mode, at(12)).map(drop)
                });
            }
        }
    }
    for (old, new) in [(b"f", b"g"), (b"s", b"s"), (b"f", b"s"), (b"s", b"f")] {
        check.atomic("exchange across directories", &|fs, at_| {
            fs.rename(at_.d, old, at_.e, new, Rename::Exchange, at(12))
                .map(drop)
        });
        if old != new {
            check.atomic("exchange in a directory", &|fs, at_| {
                fs.rename(at_.d, old, at_.d, new, Rename::Exchange, at(12))
                    .map(drop)
            });
        }
    }
    // A victim with another name, so that nothing is left to release.
    let second_name = |fs: &mut Fs, at_: &Names| {
        let file = find(fs, at_.e, b"g");
        fs.link(ROOT, b"other", file, at(11)).unwrap();
    };
    for mode in [Rename::Replace, whiteout] {
        check.atomic_after("replacing rename", &second_name, &|fs, at_| {
            fs.rename(at_.d, b"f", at_.e, b"g", mode, at(12)).map(drop)
        });
    }
    check.atomic_after("unlink", &second_name, &|fs, at_| {
        fs.unlink(at_.e, b"g", at(12)).map(drop)
    });
    assert!(check.failures > 400, "only {} failures", check.failures);
}

/// The inode of an entry, with a failed read passed on.
fn find_or_io(fs: &Fs, dir: u32, name: &[u8]) -> Result<u32, Error> {
    let dir = fs.inode(dir)?;
    Ok(fs.lookup(&dir, name)?.unwrap().ino)
}

#[test]
fn names_in_a_block() {
    names(Layout::Block);
}

#[test]
fn names_in_a_full_block() {
    names(Layout::FullBlock);
}

#[test]
fn names_in_an_index() {
    names(Layout::Indexed);
}

#[test]
fn names_in_an_inode() {
    names(Layout::Inline);
}

#[test]
fn names_in_a_block_map() {
    names(Layout::BlockMap);
}

#[test]
fn the_last_name_and_what_it_frees() {
    for layout in [
        Layout::Block,
        Layout::Indexed,
        Layout::Inline,
        Layout::BlockMap,
    ] {
        let mut check = Check::new(layout);
        for name in [&b"f"[..], b"big"] {
            check.atomic("remove", &|fs, at_| {
                let ino = find_or_io(fs, at_.d, name)?;
                fs.unlink(at_.d, name, at(12))?;
                // On the orphan list, as a file that is still open, or
                // e2fsck and the next mount do not know it.
                fs.orphan(ino).unwrap();
                Ok(())
            });
            let unlinked = |fs: &mut Fs, at_: &Names| {
                let ino = fs.unlink(at_.d, name, at(11)).unwrap().inode.ino;
                fs.set_xattr(ino, b"user.a", &[1; 400], XattrSet::Any, at(11))
                    .unwrap();
                fs.orphan(ino).unwrap();
                fs.link(ROOT, b"mark", at_.unnamed[0], at(11)).unwrap();
            };
            // The inode is the head of the orphan list then.
            let ino = {
                let (fs, at_) = mount(&check.image, &|_, _| {});
                find(&fs, at_.d, name)
            };
            check.frees("release", &unlinked, &|fs, _| fs.release(ino, at(12)));
        }
        for i in 0..3 {
            let with_blocks = |fs: &mut Fs, at_: &Names| {
                fs.allocate_unwritten(at_.unnamed[i], 0, 3).unwrap();
            };
            check.frees("release of an orphan", &with_blocks, &|fs, at_| {
                fs.release(at_.unnamed[i], at(12))
            });
        }
        let ino = {
            let (fs, at_) = mount(&check.image, &|_, _| {});
            find(&fs, at_.d, b"s")
        };
        check.atomic("rmdir", &|fs, at_| {
            fs.rmdir(at_.d, b"s", at(12))?;
            fs.orphan(ino).unwrap();
            Ok(())
        });
        let removed = |fs: &mut Fs, at_: &Names| {
            fs.rmdir(at_.d, b"s", at(11)).unwrap();
            fs.orphan(ino).unwrap();
        };
        check.frees("release of a directory", &removed, &|fs, _| {
            fs.release(ino, at(12))
        });
    }
}

#[test]
fn attributes_and_contents() {
    for layout in [Layout::Block, Layout::Inline, Layout::BlockMap] {
        let mut check = Check::new(layout);
        for len in [10, 400] {
            for name in [&b"f"[..], b"s"] {
                let set = |fs: &mut Fs, dir: u32, how, value: u8| {
                    let ino = find_or_io(fs, dir, name)?;
                    fs.set_xattr(ino, b"user.a", &vec![value; len], how, at(12))
                        .map(drop)
                };
                let has = |fs: &mut Fs, at_: &Names| {
                    set(fs, at_.d, XattrSet::Create, 1).unwrap();
                };
                check.atomic("set an attribute", &|fs, at_| {
                    set(fs, at_.d, XattrSet::Create, 1)
                });
                check.atomic_after("change an attribute", &has, &|fs, at_| {
                    set(fs, at_.d, XattrSet::Replace, 2)
                });
                check.atomic_after("remove an attribute", &has, &|fs, at_| {
                    let ino = find_or_io(fs, at_.d, name)?;
                    fs.remove_xattr(ino, b"user.a", at(12)).map(drop)
                });
            }
        }
        check.atomic("uninline", &|fs, at_| {
            let ino = find_or_io(fs, at_.d, b"f")?;
            uninline(fs, ino, at(12))
        });
        for size in [0, 1024, 150 * 1024] {
            check.atomic("truncate", &|fs, at_| {
                let ino = find_or_io(fs, at_.d, b"big")?;
                fs.truncate(ino, size, at(12)).map(drop)
            });
        }
        check.atomic("punch", &|fs, at_| {
            let ino = find_or_io(fs, at_.d, b"big")?;
            fs.punch(ino, 10 * 1024, 100 * 1024, at(12)).map(drop)
        });
        check.atomic("allocate", &|fs, at_| {
            let ino = find_or_io(fs, at_.d, b"big")?;
            fs.fallocate(ino, 300 * 1024, 1024, false, at(12)).map(drop)
        });
        for (offset, len) in [(10 * 1024, 100 * 1024), (150 * 1024 + 7, 90 * 1024)] {
            check.atomic("zero", &|fs, at_| {
                let ino = find_or_io(fs, at_.d, b"big")?;
                fs.zero(ino, offset, len, false, at(12)).map(drop)
            });
        }
    }
}

/// Two files that share an attribute block, as Linux leaves them.
#[test]
fn a_shared_attribute_block() {
    let features = "none,has_journal,ext_attr,filetype,extent,sparse_super";
    let args = ["-b", "1024", "-I", "128", "-J", "size=1", "-O", features];
    let mut fs = Filesystem::mount(Mem::new(mkfs(8 * MIB, &args)), at(1)).unwrap();
    for name in [b"d", b"e"] {
        let dir = fs
            .create(ROOT, name, node(NodeKind::Directory), at(2))
            .unwrap()
            .inode
            .ino;
        for name in [b"f", b"g"] {
            fs.create(dir, name, node(NodeKind::Regular), at(3))
                .unwrap();
        }
    }
    let d = find(&fs, ROOT, b"d");
    let f = find(&fs, d, b"f");
    fs.set_xattr(f, b"user.a", &[9; 300], XattrSet::Any, at(3))
        .unwrap();
    fs.unmount().unwrap();
    let image = fs.source().bytes();
    let block: usize = rw::debugfs(&image, "stat /d/f")
        .split("File ACL: ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
        .expect("an attribute block");
    let script = format!("set_inode_field /d/g file_acl {block}\nset_inode_field /d/g blocks 2\n");
    let mut image = debugfs_script(&image, &script, &[]);
    image[block * 1024 + 4] = 2;
    assert_clean(&image);

    let mut check = Check::of(image, Layout::Block);
    check.atomic("change a shared attribute", &|fs, at_| {
        let ino = find_or_io(fs, at_.d, b"g")?;
        fs.set_xattr(ino, b"user.b", b"own", XattrSet::Create, at(12))
            .map(drop)
    });
    check.atomic("remove a shared attribute", &|fs, at_| {
        let ino = find_or_io(fs, at_.d, b"g")?;
        fs.remove_xattr(ino, b"user.a", at(12)).map(drop)
    });
    assert!(check.failures > 5);
}
