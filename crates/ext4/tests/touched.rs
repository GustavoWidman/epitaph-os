//! A change of names brings no more blocks into the transaction than it asked
//! room for before it began, and its commit writes few more than those.
//!
//! The filesystems here have a free block or two in each group, so that every
//! block a call takes brings another bitmap along.

mod common;
mod rw;

use common::patch_superblock;
use ext4::craft::{Builder, DirFormat, Options};
use ext4::{Error, FileType, Filesystem, Inode, NewNode, NodeKind, Rename, Time, Xattr};
use rw::churn::Rng;
use rw::{assert_clean, at, debugfs, debugfs_script, mkfs, Event, Mem, EXT4};

const ROOT: u32 = 2;
const BS: u64 = 1024;
const MIB: u64 = 1 << 20;
/// What a commit writes beside the blocks that a change touched: the
/// superblock, one block that names those of the log, one of blocks that are
/// free again, and the end.
const BESIDE: usize = 4;
const NOW: Time = Time {
    sec: 1_800_000_000,
    nsec: 0,
};

/// The shape of a filesystem.
#[derive(Clone, Copy)]
struct Shape {
    blocks_per_group: u64,
    groups: u64,
}

/// A filesystem on which free blocks are hard to find.
struct Crowded {
    fs: Filesystem<Mem>,
    device: Mem,
    /// Files of one block, by the group of that block.
    spares: Vec<Vec<(u32, Vec<u8>)>>,
    /// The blocks of the journal but for its first, if extents map them.
    log: Vec<u64>,
}

impl Crowded {
    /// Fills `image` but for `spares` blocks, which come back one by one.
    fn new(image: Vec<u8>, shape: Shape, spares: usize) -> Crowded {
        let mut log = match debugfs(&image, "stat <8>").contains("EXTENTS:") {
            true => rw::journal_blocks(&image).split_off(1),
            false => Vec::new(),
        };
        log.sort_unstable();
        let device = Mem::new(image);
        let fs = Filesystem::mount(device.clone(), NOW).unwrap();
        let spare_groups = vec![Vec::new(); shape.groups as usize];
        let mut crowded = Crowded {
            fs,
            device,
            spares: spare_groups,
            log,
        };
        if spares == 0 {
            return crowded;
        }
        // Directories spread over the groups, and what is in them follows.
        let dirs: Vec<u32> = (0..shape.groups)
            .map(|i| crowded.make(ROOT, format!("spares{i}").as_bytes(), NodeKind::Directory))
            .collect();
        for i in 0..spares {
            let (dir, name) = (dirs[i % dirs.len()], format!("{i}").into_bytes());
            let file = crowded.make(dir, &name, NodeKind::Regular);
            let run = crowded.fs.allocate_unwritten(file, 0, 1).unwrap()[0];
            let group = (run.physical - 1) / shape.blocks_per_group;
            crowded.spares[group as usize].push((dir, name));
            crowded.commit_if_full();
        }
        let files: Vec<u32> = (0..32)
            .map(|i| crowded.make(ROOT, format!("full{i}").as_bytes(), NodeKind::Regular))
            .collect();
        let mut count = 1 << 13;
        for file in files {
            crowded.fs.commit().unwrap();
            let mut first = 0;
            while crowded.fs.allocate_unwritten(file, first, count).is_ok() {
                first += count;
                crowded.commit_if_full();
            }
            // The extents of the file may have found no room themselves.
            count = (count / 2).max(1);
        }
        crowded.fs.commit().unwrap();
        assert_eq!(crowded.fs.stats().free_blocks, 0);
        crowded
    }

    fn make(&mut self, dir: u32, name: &[u8], kind: NodeKind<'_>) -> u32 {
        let made = self.fs.create(dir, name, new_node(kind, &[]), NOW);
        made.unwrap().inode.ino
    }

    fn commit_if_full(&mut self) {
        if self.fs.pending_blocks() > self.fs.transaction_limit() {
            self.fs.commit().unwrap();
        }
    }

    /// Gives each group with no free block one, if it has a spare one, and
    /// commits.
    fn scatter(&mut self) {
        self.fs.commit().unwrap();
        if self.spares.iter().all(Vec::is_empty) {
            return;
        }
        let runs = self.fs.longest_runs().unwrap();
        for (spares, _) in self
            .spares
            .iter_mut()
            .zip(runs)
            .filter(|(_, run)| run.1 == 0)
        {
            if let Some((dir, name)) = spares.pop() {
                let gone = self.fs.unlink(dir, &name, NOW).unwrap();
                self.fs.release(gone.inode.ino, NOW).unwrap();
            }
        }
        self.fs.commit().unwrap();
    }

    /// Does `change` in an empty transaction and checks that it touches no
    /// more blocks than it asked room for. One that touches none may have
    /// failed before it asked.
    #[track_caller]
    fn count<T>(
        &mut self,
        change: impl FnOnce(&mut Filesystem<Mem>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.scatter();
        self.fs.limit_transaction(true);
        let done = change(&mut self.fs);
        let (touched, most) = (self.fs.pending_blocks(), self.fs.room_asked());
        self.fs.limit_transaction(false);
        if touched == 0 {
            return done;
        }
        let error = done.as_ref().err();
        assert!(touched <= most, "{touched} blocks, not {most}: {error:?}");
        let logged = self.commit_and_count();
        assert!(logged <= most + BESIDE, "{logged} in the log, not {most}");
        done
    }

    /// Commits, and returns how many blocks of the log that wrote.
    fn commit_and_count(&mut self) -> usize {
        let before = self.device.events.borrow().len();
        self.fs.commit().unwrap();
        let events = self.device.events.borrow();
        let blocks = events[before..].iter().flat_map(|event| match event {
            Event::Write(offset, bytes) => offset / BS..(offset + bytes.len() as u64) / BS,
            Event::Flush => 0..0,
        });
        blocks
            .filter(|block| self.log.binary_search(block).is_ok())
            .count()
    }

    fn finish(mut self) {
        self.fs.unmount().unwrap();
        assert_clean(&self.device.bytes());
    }
}

/// Puts `inode`, which lost a name, on the orphan list if that was the last.
/// The call that took it brought all that this needs into the transaction, so
/// it may come after the end of the room.
fn lost_name(fs: &mut Filesystem<Mem>, inode: &Inode) -> Result<(), Error> {
    if inode.links == 0 {
        let before = fs.pending_blocks();
        fs.orphan(inode.ino)?;
        assert_eq!(fs.pending_blocks(), before);
    }
    Ok(())
}

fn new_node<'a>(kind: NodeKind<'a>, xattrs: &'a [Xattr]) -> NewNode<'a> {
    NewNode {
        kind,
        perm: 0o600,
        uid: 0,
        gid: 0,
        xattrs,
    }
}

/// An attribute that finds no room in an inode.
fn large_xattr() -> Xattr {
    Xattr {
        name: b"user.large".to_vec(),
        value: vec![7; 500],
    }
}

/// New files in a directory whose index gets a third level, and is full on
/// the way to many names.
#[test]
fn a_new_file_touches_no_more_than_it_may() {
    let mut builder = Builder::new(Options {
        block_size: BS as u32,
        blocks: 80_000,
        inodes_per_group: 2048,
        ..Options::default()
    });
    builder.dir(ROOT, b"full", DirFormat::FullHtree { levels: 1 });
    let mut image = builder.finish();
    patch_superblock(&mut image, |sb| sb[0x61] |= 0x40);
    let shape = Shape {
        blocks_per_group: 8192,
        groups: 10,
    };
    let mut crowded = Crowded::new(image, shape, 14_000);
    // The new inodes are in groups with no free block.
    crowded.spares[..2].fill(Vec::new());
    let root = crowded.fs.root().unwrap();
    let dir = crowded.fs.lookup(&root, b"full").unwrap().unwrap().ino;
    let (xattrs, target) = ([large_xattr()], [b't'; 300]);
    for i in 0..3500 {
        let name = format!("{i:0>255}");
        let node = new_node(NodeKind::Symlink(&target), &xattrs);
        let made = crowded.count(|fs| fs.create(dir, name.as_bytes(), node, NOW));
        made.unwrap();
    }
    crowded.finish();
}

/// A directory that a map of blocks has as ext3 made it, each block apart from
/// the one before, turns into one with extents when it grows. An extent takes
/// more than a pointer.
#[test]
fn a_new_file_touches_no_more_than_it_may_in_a_directory_of_ext3() {
    const BLOCKS: usize = 3000;
    const ENTRY: usize = 264;
    #[rustfmt::skip]
    let args = [
        "-b", "1024", "-I", "256", "-J", "size=4", "-N", "4000",
        "-O", "none,has_journal,ext_attr,filetype,sparse_super",
    ];
    let tree: [(&str, &[u8]); 2] = [("one/f", b""), ("two/f", b"")];
    let image = rw::mkfs_tree(64 * MIB, &args, &tree);
    let script = "expand_dir one\nexpand_dir two\n".repeat(BLOCKS);
    let mut image = debugfs_script(&image, &script, &[]);
    // Files made from here on have extents.
    patch_superblock(&mut image, |sb| sb[0x60] |= 0x40);
    let fs = Filesystem::mount(Mem::new(image.clone()), NOW).unwrap();
    let find = |dir: &Inode, name: &[u8]| {
        let entry = fs.lookup(dir, name).unwrap().unwrap();
        fs.inode(entry.ino).unwrap()
    };
    let dir = find(&fs.root().unwrap(), b"one");
    let file = find(&dir, b"f").ino;
    let blocks = dir.size / BS;
    let places: Vec<u64> = (0..blocks)
        .map(|block| fs.map(&dir, block).unwrap().physical.unwrap())
        .collect();
    let runs = places.windows(2).filter(|two| two[1] != two[0] + 1).count();
    assert!(runs > BLOCKS / 2);

    // All blocks but the first are full of names of the one file.
    let mut names = 0;
    for &place in &places[1..] {
        let block = &mut image[(place * BS) as usize..][..BS as usize];
        for at in (0..block.len() - ENTRY).step_by(ENTRY) {
            let len = match at + 2 * ENTRY > block.len() {
                true => block.len() - at,
                false => ENTRY,
            };
            let name = format!("{names:0>width$}", width = (len - 8).min(255));
            let entry = &mut block[at..];
            entry[..4].copy_from_slice(&file.to_le_bytes());
            entry[4..6].copy_from_slice(&(len as u16).to_le_bytes());
            entry[6..8].copy_from_slice(&[name.len() as u8, 1]);
            entry[8..8 + name.len()].copy_from_slice(name.as_bytes());
            names += 1;
        }
    }
    let links = format!("set_inode_field <{file}> links_count {}\n", names + 1);
    let image = debugfs_script(&image, &links, &[]);
    assert_clean(&image);

    let shape = Shape {
        blocks_per_group: 8192,
        groups: 8,
    };
    let mut crowded = Crowded::new(image, shape, 0);
    for i in 0..6 {
        let name = format!("new{i:0>250}");
        let node = new_node(NodeKind::Fifo, &[]);
        let made = crowded.count(|fs| fs.create(dir.ino, name.as_bytes(), node, NOW));
        made.unwrap();
    }
    assert!(crowded.fs.inode(dir.ino).unwrap().size / BS > blocks);
    crowded.finish();
}

/// Calls at random, some of which find no room halfway.
fn churn(image: Vec<u8>, shape: Shape, spares: usize, seed: u64) {
    const NAMES: u64 = 40;
    let mut rng = Rng((seed + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let mut crowded = Crowded::new(image, shape, spares);
    let mut dirs: Vec<u32> = (0..6)
        .map(|i| {
            crowded.scatter();
            crowded.make(ROOT, format!("dir{i}").as_bytes(), NodeKind::Directory)
        })
        .collect();
    let mut unnamed: Vec<u32> = Vec::new();
    let (xattrs, target) = ([large_xattr()], [b't'; 300]);
    for _ in 0..3000 {
        let name = |rng: &mut Rng| {
            let i = rng.below(NAMES);
            format!("{i:0>width$}", width = [3, 60, 255][i as usize % 3]).into_bytes()
        };
        let (dir, old, new) = (rng.pick(&dirs).unwrap(), name(&mut rng), name(&mut rng));
        let inode = crowded.fs.unlinked_inode(dir).unwrap();
        let xattrs = &xattrs[..rng.below(2) as usize];
        if rng.below(4) == 0 {
            crowded.fs.commit().unwrap();
            crowded.fs.fail_allocation(Some(rng.below(5) as u32));
        }
        let mut gone = None;
        let done = match rng.below(16) {
            0..=5 => {
                let kind = match rng.below(4) {
                    0 => NodeKind::Directory,
                    1 => NodeKind::Symlink(&target),
                    _ => NodeKind::Regular,
                };
                let node = new_node(kind, xattrs);
                let made = crowded.count(|fs| fs.create(dir, &new, node, NOW));
                if let (Ok(made), NodeKind::Directory) = (&made, kind) {
                    dirs.push(made.inode.ino);
                }
                made.map(drop)
            }
            6 => {
                let node = new_node(NodeKind::Regular, xattrs);
                let made = crowded.count(|fs| fs.create_unnamed(dir, node, NOW));
                made.map(|inode| unnamed.push(inode.ino))
            }
            7 | 8 => {
                let file = match rng.pick(&unnamed) {
                    Some(ino) if rng.below(2) == 0 => ino,
                    _ => match crowded.fs.lookup(&inode, &old) {
                        Ok(Some(entry)) => entry.ino,
                        _ => continue,
                    },
                };
                let linked = crowded.count(|fs| fs.link(dir, &new, file, NOW));
                if linked.is_ok() {
                    unnamed.retain(|&ino| ino != file);
                }
                linked.map(drop)
            }
            9 | 10 => {
                let is_dir = rng.below(3) == 0;
                let removed = crowded.count(|fs| {
                    let removed = match is_dir {
                        true => fs.rmdir(dir, &old, NOW),
                        false => fs.unlink(dir, &old, NOW),
                    }?;
                    lost_name(fs, &removed.inode).map(|()| removed)
                });
                removed.map(|removed| gone = Some(removed.inode))
            }
            _ => {
                let how = match rng.below(4) {
                    0 => Rename::Exchange,
                    1 => Rename::Whiteout {
                        replace: true,
                        uid: 0,
                        gid: 0,
                    },
                    _ => Rename::Replace,
                };
                let to = rng.pick(&dirs).unwrap();
                let renamed = crowded.count(|fs| {
                    let renamed = fs.rename(dir, &old, to, &new, how, NOW)?;
                    let other = renamed.and_then(|renamed| renamed.other);
                    let lost = other.as_ref().map(|other| lost_name(fs, other));
                    lost.transpose().map(|_| other)
                });
                let other = |other| gone = other;
                renamed.map(other)
            }
        };
        crowded.fs.fail_allocation(None);
        match done {
            Ok(()) => {}
            Err(
                Error::Exists
                | Error::NotFound
                | Error::NotDir
                | Error::IsDir
                | Error::NotEmpty
                | Error::Invalid
                | Error::NoSpace,
            ) => {}
            Err(err) => panic!("{err}"),
        }
        if let Some(gone) = gone.filter(|inode| inode.links == 0) {
            if gone.file_type() == FileType::Directory {
                dirs.retain(|&dir| dir != gone.ino);
            }
            unnamed.push(gone.ino);
        }
        // From the middle of the list, too.
        if unnamed.len() > 5 || dirs.is_empty() {
            let ino = unnamed.swap_remove(rng.below(unnamed.len() as u64) as usize);
            let inode = crowded.fs.unlinked_inode(ino).unwrap();
            let done = crowded.count(|fs| {
                let _room = fs.room_to_release(&inode)?;
                fs.release(ino, NOW)
            });
            done.unwrap();
        }
    }
    for ino in unnamed {
        crowded.fs.release(ino, at(1_800_000_001)).unwrap();
    }
    crowded.finish();
}

/// A filesystem of many small groups, whose descriptors take four blocks.
const SMALL: Shape = Shape {
    blocks_per_group: 256,
    groups: 64,
};

fn small_image() -> Vec<u8> {
    let features = format!("none,{EXT4},^resize_inode");
    #[rustfmt::skip]
    let args = ["-b", "1024", "-I", "256", "-g", "256", "-N", "8192", "-J", "size=1", "-O", &features];
    mkfs(16 * MIB, &args)
}

#[test]
fn no_call_touches_more_than_it_may_where_blocks_are_few() {
    (0..4).for_each(|seed| churn(small_image(), SMALL, 2500, seed));
}

#[test]
fn no_call_touches_more_than_it_may_in_new_groups() {
    (4..8).for_each(|seed| churn(small_image(), SMALL, 0, seed));
}
