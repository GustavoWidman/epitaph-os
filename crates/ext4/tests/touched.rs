//! How many blocks a change of names brings into the transaction, at the
//! most: what it has to find room for in the journal before it begins.
//!
//! Most of it does not depend on the directory. The rest is the extent tree
//! of one in many pieces, which is written anew when its last leaf is full.
//!
//! The filesystems here have a free block or two in each group, so that every
//! block a call takes brings another bitmap along.

mod common;
mod rw;

use common::patch_superblock;
use ext4::craft::{Builder, DirFormat, Options};
use ext4::{Error, FileType, Filesystem, Inode, NewNode, NodeKind, Rename, Time, Xattr};
use rw::churn::Rng;
use rw::{assert_clean, at, mkfs, Mem, EXT4};

const ROOT: u32 = 2;
const BS: u64 = 1024;
const SECTORS: u64 = BS / 512;
/// The extents that a block of a tree holds.
const EXTENTS: u64 = (BS - 12) / 12;
const MIB: u64 = 1 << 20;
const NOW: Time = Time {
    sec: 1_800_000_000,
    nsec: 0,
};

/// What a call may change.
#[derive(Clone, Copy, Debug, Default)]
struct Most {
    /// The blocks it changes in place.
    fixed: u64,
    /// The blocks it takes from the free ones or gives back, each of which
    /// may be in another group.
    new: u64,
    /// The groups it changes besides.
    groups: u64,
}

impl Most {
    fn and(self, other: Most) -> Most {
        Most {
            fixed: self.fixed + other.fixed,
            new: self.new + other.new,
            groups: self.groups + other.groups,
        }
    }

    fn fixed(fixed: u64) -> Most {
        Most {
            fixed,
            ..Most::default()
        }
    }

    /// A new inode: its bitmap and its place in the table, and perhaps a
    /// block of attributes.
    const INODE: Most = Most {
        fixed: 2,
        new: 1,
        groups: 1,
    };
}

/// The shape of a filesystem.
#[derive(Clone, Copy)]
struct Shape {
    blocks_per_group: u64,
    groups: u64,
    /// How many levels the index of a directory may have, the root included.
    levels: u64,
}

impl Shape {
    /// The blocks that `most` comes to: those of the calls, a bitmap for
    /// each group and the block its descriptor is in.
    fn blocks(&self, most: Most) -> u64 {
        const DESCRIPTORS: u64 = BS / 64;
        let groups = most.new + most.groups;
        most.fixed
            + most.new
            + groups.min(self.groups)
            + groups.min(self.groups.div_ceil(DESCRIPTORS))
    }

    /// A new name in directory `dir`. Either a leaf splits, with an index
    /// block for each level that changes and one for each below the root
    /// that is full, or the only block becomes the root of an index with
    /// three leaves. An extent tree gets at most one block more at each
    /// level, and one level.
    fn name(&self, dir: &Inode) -> Most {
        let nodes = (dir.blocks / SECTORS).saturating_sub(dir.size / BS);
        let depth = match nodes {
            0 => 0,
            1..=4 => 1,
            _ => 2,
        };
        assert!(nodes <= 4 * EXTENTS + 4, "a deeper tree");
        Most {
            fixed: 1 + self.levels + nodes,
            new: 3 + depth + 1,
            groups: 0,
        }
    }

    /// `create` in `dir`: its inode, the new one, the name, and a block for
    /// a directory or a symlink.
    fn create(&self, dir: &Inode) -> Most {
        let contents = Most {
            fixed: 1,
            new: 1,
            groups: 0,
        };
        self.name(dir).and(Most::INODE).and(contents)
    }

    /// `create_unnamed`: the new inode, and the superblock for the list.
    fn create_unnamed(&self) -> Most {
        Most::INODE.and(Most::fixed(1))
    }

    /// `link` in `dir`: two inodes, the name, and what was before the inode
    /// on the orphan list.
    fn link(&self, dir: &Inode) -> Most {
        self.name(dir).and(Most::fixed(3))
    }

    /// `unlink` and `rmdir`: two inodes, the leaf and the superblock.
    const REMOVE: Most = Most {
        fixed: 4,
        new: 0,
        groups: 0,
    };

    /// `rename` to directory `to`: four inodes, the superblock, the leaf of
    /// the old name, `..` of what moves, the new name and a whiteout. An
    /// exchange changes a leaf and another `..` in place of the last two.
    fn rename(&self, to: &Inode, how: Rename) -> Most {
        let both = Most::fixed(7);
        match how {
            Rename::Exchange => both.and(Most::fixed(2)),
            Rename::Whiteout { .. } => both.and(self.name(to)).and(Most {
                new: 0,
                ..Most::INODE
            }),
            _ => both.and(self.name(to)),
        }
    }

    /// `orphan`: the inode and the superblock.
    const ORPHAN: Most = Most {
        fixed: 2,
        new: 0,
        groups: 0,
    };

    /// `release`: the inode, its bitmap, what is before it on the orphan
    /// list, and the groups of its blocks, which leave the transaction.
    fn release(&self, inode: &Inode) -> u64 {
        let given = Most {
            fixed: 3,
            new: inode.blocks / SECTORS,
            groups: 1,
        };
        self.blocks(given) - given.new
    }
}

/// A filesystem on which free blocks are hard to find.
struct Crowded {
    fs: Filesystem<Mem>,
    device: Mem,
    /// Files of one block, by the group of that block.
    spares: Vec<Vec<(u32, Vec<u8>)>>,
}

impl Crowded {
    /// Fills `image` but for `spares` blocks, which come back one by one.
    fn new(image: Vec<u8>, shape: Shape, spares: usize) -> Crowded {
        let device = Mem::new(image);
        let fs = Filesystem::mount(device.clone(), NOW).unwrap();
        let spare_groups = vec![Vec::new(); shape.groups as usize];
        let mut crowded = Crowded {
            fs,
            device,
            spares: spare_groups,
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
    /// more than `most` blocks.
    #[track_caller]
    fn count<T>(
        &mut self,
        most: u64,
        change: impl FnOnce(&mut Filesystem<Mem>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.scatter();
        let done = change(&mut self.fs);
        let touched = self.fs.pending_blocks() as u64;
        let error = done.as_ref().err();
        assert!(touched <= most, "{touched} blocks, not {most}: {error:?}");
        done
    }

    fn finish(mut self) {
        self.fs.unmount().unwrap();
        assert_clean(&self.device.bytes());
    }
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
        levels: 3,
    };
    let mut crowded = Crowded::new(image, shape, 14_000);
    // The new inodes are in groups with no free block.
    crowded.spares[..2].fill(Vec::new());
    let root = crowded.fs.root().unwrap();
    let dir = crowded.fs.lookup(&root, b"full").unwrap().unwrap().ino;
    let (xattrs, target) = ([large_xattr()], [b't'; 300]);
    for i in 0..3500 {
        let most = shape.blocks(shape.create(&crowded.fs.inode(dir).unwrap()));
        let name = format!("{i:0>255}");
        let node = new_node(NodeKind::Symlink(&target), &xattrs);
        let made = crowded.count(most, |fs| fs.create(dir, name.as_bytes(), node, NOW));
        made.unwrap();
    }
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
                let most = shape.blocks(shape.create(&inode));
                let node = new_node(kind, xattrs);
                let made = crowded.count(most, |fs| fs.create(dir, &new, node, NOW));
                if let (Ok(made), NodeKind::Directory) = (&made, kind) {
                    dirs.push(made.inode.ino);
                }
                made.map(drop)
            }
            6 => {
                let most = shape.blocks(shape.create_unnamed());
                let node = new_node(NodeKind::Regular, xattrs);
                let made = crowded.count(most, |fs| fs.create_unnamed(dir, node, NOW));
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
                let most = shape.blocks(shape.link(&inode));
                let linked = crowded.count(most, |fs| fs.link(dir, &new, file, NOW));
                if linked.is_ok() {
                    unnamed.retain(|&ino| ino != file);
                }
                linked.map(drop)
            }
            9 | 10 => {
                let most = shape.blocks(Shape::REMOVE);
                let is_dir = rng.below(3) == 0;
                let removed = crowded.count(most, |fs| match is_dir {
                    true => fs.rmdir(dir, &old, NOW),
                    false => fs.unlink(dir, &old, NOW),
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
                let into = crowded.fs.unlinked_inode(to).unwrap();
                let most = shape.blocks(shape.rename(&into, how));
                let renamed = crowded.count(most, |fs| fs.rename(dir, &old, to, &new, how, NOW));
                let other = |renamed: Option<ext4::Renamed>| gone = renamed.and_then(|r| r.other);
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
            let most = shape.blocks(Shape::ORPHAN);
            let done = crowded.count(most, |fs| fs.orphan(gone.ino));
            done.unwrap();
            unnamed.push(gone.ino);
        }
        // From the middle of the list, too.
        if unnamed.len() > 5 || dirs.is_empty() {
            let ino = unnamed.swap_remove(rng.below(unnamed.len() as u64) as usize);
            let inode = crowded.fs.unlinked_inode(ino).unwrap();
            let done = crowded.count(shape.release(&inode), |fs| fs.release(ino, NOW));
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
    levels: 2,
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
