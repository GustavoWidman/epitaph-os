//! Damaged images. Nothing may panic, overflow or read forever, and damage
//! to checksummed metadata must come back as an error, never as different
//! data.

use crate::common;
use crate::rw;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use common::*;
use ext4::craft::{self, Builder, Piece};
use ext4::{Error, FileType, Filesystem, Options};

/// Far more reads than any walk of the sample images makes; a reader that
/// loops runs into it and panics.
const READ_BUDGET: u64 = 100_000;
const RO_COMPAT_METADATA_CSUM: u32 = 0x400;
const EXTENTS_FL: u32 = 0x80000;

/// A small sample, with every kind of inode, for fast walks.
fn fuzz_sample(block_size: u32) -> Vec<u8> {
    sample_with(block_size, false, 60).image
}

fn without_metadata_csum(mut image: Vec<u8>) -> Vec<u8> {
    patch_superblock(&mut image, |sb| {
        set32(sb, 0x64, le32(sb, 0x64) & !RO_COMPAT_METADATA_CSUM)
    });
    image
}

fn disk(image: &[u8], log: bool) -> Disk<'_> {
    Disk {
        bytes: image,
        reads: Cell::new(0),
        budget: READ_BUDGET,
        log: log.then(|| RefCell::new(Vec::new())),
    }
}

fn walk_image(image: &[u8]) -> Result<Vec<String>, Error> {
    let fs = Filesystem::open(disk(image, false), Options { read_only: true })?;
    walk(&fs)
}

fn expected_error(error: Error) -> bool {
    matches!(
        error,
        Error::Corrupt(_) | Error::Checksum(_) | Error::Unsupported(_)
    )
}

/// xorshift64*: deterministic damage.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// The byte offsets of the 1024-byte chunks a walk of `image` reads, split
/// into checksummed metadata and the rest: file data, symlink targets and
/// indirect blocks, which carry no checksum.
fn chunks(image: &[u8]) -> (Vec<usize>, Vec<usize>) {
    let fs = Filesystem::open(disk(image, true), Options { read_only: true }).unwrap();
    walk(&fs).unwrap();
    let logged = |fs: &Filesystem<Disk<'_>>| -> BTreeSet<usize> {
        let log = fs.source().log.as_ref().unwrap().borrow();
        log.iter()
            .flat_map(|&(offset, len)| (offset as usize..offset as usize + len).step_by(1024))
            .collect()
    };
    let all = logged(&fs);

    let bs = fs.block_size() as usize;
    let mut unchecked = BTreeSet::new();
    for ino in 1..=fs.stats().inodes {
        let Ok(inode) = fs.inode(ino) else { continue };
        if !matches!(inode.file_type(), FileType::Regular | FileType::Symlink) {
            continue;
        }
        fs.source().log.as_ref().unwrap().borrow_mut().clear();
        let Ok(runs) = mappings(&fs, &inode) else {
            continue;
        };
        if inode.flags & EXTENTS_FL == 0 {
            unchecked.extend(logged(&fs));
        }
        let end = inode.size.div_ceil(bs as u64);
        let mut block = 0;
        for run in runs {
            if let Some(physical) = run.physical {
                for k in 0..run.len.min(end - block) {
                    let at = (physical + k) as usize * bs;
                    unchecked.extend((at..at + bs).step_by(1024));
                }
            }
            block += run.len;
        }
    }
    let metadata = all.difference(&unchecked).copied().collect();
    (metadata, all.into_iter().collect())
}

#[test]
fn every_flip_in_checksummed_metadata_is_caught() {
    for block_size in [1024, 4096] {
        let image = fuzz_sample(block_size);
        let clean = walk_image(&image).unwrap();
        let (metadata, _) = chunks(&image);
        let mut rng = Rng(0x5EED_0000 + block_size as u64);
        let (mut caught, mut unseen) = (0, 0);
        for _ in 0..1000 {
            let at = metadata[rng.below(metadata.len())] + rng.below(1024);
            let mut damaged = image.clone();
            damaged[at] ^= 1 << rng.below(8);
            match walk_image(&damaged) {
                Ok(transcript) => {
                    assert!(transcript == clean, "flip at {at} read as different data");
                    unseen += 1;
                }
                Err(error) => {
                    assert!(expected_error(error), "flip at {at}: {error:?}");
                    caught += 1;
                }
            }
        }
        // The rest landed in bytes nothing reads, such as free inodes
        // sharing a chunk with used ones.
        assert!(
            caught > unseen,
            "{block_size}: {caught} caught, {unseen} unseen"
        );
    }
}

/// Up to eight random edits per image: bit flips, zeroed runs, and extreme
/// 16- and 32-bit values where lengths and counts live.
fn damage(image: &[u8], chunks: &[usize], rng: &mut Rng) -> Vec<u8> {
    let mut damaged = image.to_vec();
    for _ in 0..1 + rng.below(8) {
        let at = chunks[rng.below(chunks.len())] + rng.below(1024);
        match rng.below(4) {
            0 => damaged[at] ^= 1 << rng.below(8),
            1 => {
                let end = (at + 1 + rng.below(64)).min(damaged.len());
                damaged[at..end].fill(0);
            }
            2 => {
                let at = at & !1;
                let value = [0u16, 1, 0x7FFF, 0x8000, 0xFFFF][rng.below(5)];
                damaged[at..at + 2].copy_from_slice(&value.to_le_bytes());
            }
            _ => {
                let at = (at & !3).min(damaged.len() - 4);
                let value = [0u32, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF][rng.below(5)];
                damaged[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
    }
    damaged
}

fn survive_damage(image: Vec<u8>, variants: usize, seed: u64) {
    let (_, all) = chunks(&image);
    let mut rng = Rng(seed);
    let mut opened = 0;
    for variant in 0..variants {
        let damaged = damage(&image, &all, &mut rng);
        match walk_image(&damaged) {
            Ok(_) => opened += 1,
            Err(error) => assert!(expected_error(error), "variant {variant}: {error:?}"),
        }
    }
    assert!(opened < variants);
}

#[test]
fn random_damage_with_checksums() {
    survive_damage(fuzz_sample(1024), 1000, 1);
    survive_damage(fuzz_sample(4096), 500, 2);
}

/// Without checksums every edit reaches the parsers.
#[test]
fn random_damage_without_checksums() {
    survive_damage(without_metadata_csum(fuzz_sample(1024)), 1000, 3);
    survive_damage(without_metadata_csum(fuzz_sample(4096)), 500, 4);
}

/// Extents of one to three blocks, every fifth unwritten, with holes between
/// them, in two blocks of a tree: every block of the file is found where it
/// is. With two entries of a block out of order or over each other, no block
/// that it covers is, and those of the other block are.
#[test]
fn entries_out_of_order_fail_their_block_of_the_tree() {
    const EXTENTS: u32 = 160;
    /// Entries in a block of 1024 bytes, and the size of one.
    const LEAF: (u32, usize) = (84, 12);
    let len = |i: u32| 1 + i % 3;
    let data = vec![7; 3 * 1024];
    let pieces: Vec<_> = (0..EXTENTS)
        .map(|i| Piece {
            block: 2 + 5 * i,
            data: &data[..len(i) as usize * 1024],
            unwritten: i % 5 == 0,
        })
        .collect();
    let mut builder = Builder::new(craft::Options {
        block_size: 1024,
        blocks: 8000,
        ..craft::Options::default()
    });
    let size = u64::from(5 * EXTENTS + 9) * 1024;
    let ino = builder.extent_file(2, b"file", size, &pieces);
    let image = without_metadata_csum(builder.finish());
    fn open(image: &[u8]) -> Filesystem<Disk<'_>> {
        Filesystem::open(disk(image, false), Options { read_only: true }).unwrap()
    }

    let fs = open(&image);
    let inode = fs.inode(ino).unwrap();
    for block in 0..5 * EXTENTS + 9 {
        let mapping = fs.map(&inode, block.into()).unwrap();
        // The extent at the block or the next one after it.
        let i = (0..EXTENTS).find(|&i| block < 2 + 5 * i + len(i));
        let into = i.and_then(|i| block.checked_sub(2 + 5 * i));
        match (i, into) {
            (Some(i), Some(into)) => {
                assert_eq!(mapping.physical.is_some(), i % 5 != 0, "{block}");
                assert_eq!(mapping.len, u64::from(len(i) - into), "{block}");
            }
            (Some(i), None) => {
                assert_eq!(mapping.physical, None, "{block}");
                assert_eq!(mapping.len, u64::from(2 + 5 * i - block), "{block}");
            }
            (None, _) => assert_eq!(mapping.physical, None, "{block}"),
        }
    }

    let first = image
        .chunks(1024)
        .position(|block| block[..4] == [0x0A, 0xF3, LEAF.0 as u8, 0] && block[6] == 0)
        .expect("a full block of extents");
    let swap = |entries: &mut [u8]| {
        let (one, other) = entries[..2 * LEAF.1].split_at_mut(LEAF.1);
        one.swap_with_slice(other);
    };
    // The next extent starts five blocks after this one.
    let overlap = |entries: &mut [u8]| entries[4] = 6;
    for damage in [&swap as &dyn Fn(&mut [u8]), &overlap] {
        let mut damaged = image.clone();
        damage(&mut damaged[first * 1024 + 41 * LEAF.1..]);
        let fs = open(&damaged);
        let inode = fs.inode(ino).unwrap();
        for i in 0..EXTENTS {
            let found = fs.map(&inode, u64::from(2 + 5 * i));
            match i < LEAF.0 {
                true => assert_eq!(found, Err(Error::Corrupt("extent order")), "{i}"),
                false => assert!(found.is_ok(), "{i}: {found:?}"),
            }
        }
    }
}

/// An extent tree whose index entries all name the same block would come to
/// tens of thousands of blocks of extents, and more with every level. The
/// writer, which reads a whole tree, stops at the first repetition.
#[test]
fn a_tree_that_repeats_a_block_is_an_error() {
    let args = ["-b", "1024", "-O", "none,ext_attr,filetype,extent"];
    let image = rw::mkfs(16 << 20, &args);
    let mut fs = Filesystem::mount(rw::Mem::new(image), rw::at(1)).unwrap();
    let node = rw::Rig::new_node(ext4::NodeKind::Regular);
    let ino = fs.create(2, b"file", node, rw::at(2)).unwrap().inode.ino;
    for i in 0..200 {
        fs.fallocate(ino, i * 2048, 1024, false, rw::at(2)).unwrap();
    }
    fs.unmount().unwrap();
    let mut image = fs.source().bytes();

    let word = |bytes: &[u8]| u32::from_le_bytes(bytes[..4].try_into().unwrap());
    let stat = rw::debugfs(&image, "stat /file");
    let leaf = stat.split("(ETB0):").nth(1).expect("a tree block");
    let leaf: u32 = leaf.split([',', '\n']).next().unwrap().parse().unwrap();
    assert_eq!(word(&image[leaf as usize * 1024..]) & 0xFFFF, 0xF30A);
    let index = |depth: u16, entries: u16, child: u32| {
        let mut node = Vec::new();
        for half in [0xF30A, entries, entries, depth, 0, 0] {
            node.extend_from_slice(&half.to_le_bytes());
        }
        for i in 0..u32::from(entries) {
            node.extend_from_slice(&(i * 1000).to_le_bytes());
            node.extend_from_slice(&child.to_le_bytes());
            node.extend_from_slice(&[0; 4]);
        }
        node
    };
    // Blocks that nothing uses hold the levels between.
    let (lower, upper) = (15_000u32, 15_001u32);
    for (at, node) in [(lower, index(1, 84, leaf)), (upper, index(2, 84, lower))] {
        image[at as usize * 1024..][..node.len()].copy_from_slice(&node);
    }
    let root = index(3, 4, upper);
    let script: String = root
        .chunks(4)
        .enumerate()
        .map(|(i, bytes)| format!("sif /file block[{i}] {}\n", word(bytes)))
        .collect();
    let image = rw::debugfs_script(&image, &script, &[]);

    let mut fs = Filesystem::mount(rw::Mem::new(image), rw::at(3)).unwrap();
    fs.source().fail_read.set(Some(100));
    let cut = fs.truncate(ino, 5000, rw::at(4)).map(drop);
    assert!(matches!(cut, Err(Error::Corrupt(_))), "{cut:?}");
}

/// The entries of a directory in its inode are no block pointers, though
/// they look like some: `..` in the root and the free space after it read
/// as blocks 2 and 56. An entry that cannot move them to a block leaves
/// both alone.
#[test]
fn entries_in_an_inode_are_not_taken_for_blocks() {
    let features = "none,ext_attr,filetype,extent,inline_data";
    let args = ["-b", "1024", "-I", "256", "-O", features];
    let image = rw::mkfs_tree(8 << 20, &args, &[("dir/", b"")]);
    let mut fs = Filesystem::mount(rw::Mem::new(image), rw::at(1)).unwrap();
    let root = fs.root().unwrap();
    let dir = fs.lookup(&root, b"dir").unwrap().unwrap().ino;
    for (name, value) in [(&b"user.a"[..], &[7; 28][..]), (b"user.b", b"")] {
        fs.set_xattr(dir, name, value, ext4::XattrSet::Any, rw::at(2))
            .unwrap();
    }
    let inode = fs.inode(dir).unwrap();
    assert!(inode.is_inline());
    let (area, len, _) = fs.resident_extent(&inode, true).unwrap().unwrap();
    fs.unmount().unwrap();
    let mut image = fs.source().bytes();

    // Both attributes share a value, so that they need more room than the
    // inode has once they are laid out again.
    let area = &mut image[area as usize..][..len as usize];
    let entry = |area: &[u8], name: u8| {
        let mut words = (0..area.len() - 16).step_by(4);
        words
            .find(|&at| area[at..at + 2] == [1, 1] && area[at + 16] == name)
            .expect("the entry of an attribute")
    };
    let (a, b) = (entry(area, b'a'), entry(area, b'b'));
    area.copy_within(a + 2..a + 12, b + 2);

    let mut fs = Filesystem::mount(rw::Mem::new(image), rw::at(3)).unwrap();
    let free = fs.stats().free_blocks;
    let node = rw::Rig::new_node(ext4::NodeKind::Regular);
    let made = fs.create(dir, b"file", node, rw::at(4)).map(drop);
    assert_eq!(made, Err(Error::NoSpace));
    assert_eq!(fs.stats().free_blocks, free);
    let inode = fs.inode(dir).unwrap();
    assert!(inode.is_inline());
    assert!(fs.lookup(&inode, b"file").unwrap().is_none());
}

/// The root of a tree has room for four entries. One that claims more, or
/// more than it says it has room for, is damage to every call.
#[test]
fn a_root_with_too_many_entries_is_an_error() {
    let args = ["-b", "1024", "-O", "none,ext_attr,filetype,extent"];
    let image = rw::mkfs(16 << 20, &args);
    let mut fs = Filesystem::mount(rw::Mem::new(image), rw::at(1)).unwrap();
    let node = rw::Rig::new_node(ext4::NodeKind::Regular);
    let ino = fs.create(2, b"file", node, rw::at(2)).unwrap().inode.ino;
    for i in 0..4 {
        fs.fallocate(ino, i * 2048, 1024, false, rw::at(2)).unwrap();
    }
    fs.unmount().unwrap();
    let image = fs.source().bytes();

    type Change = fn(&mut Filesystem<rw::Mem>, u32) -> Result<(), Error>;
    let changes: [Change; 4] = [
        |fs, ino| fs.fallocate(ino, 8192, 1024, false, rw::at(4)).map(drop),
        |fs, ino| fs.allocate_unwritten(ino, 8, 1).map(drop),
        |fs, ino| fs.truncate(ino, 1000, rw::at(4)).map(drop),
        |fs, ino| fs.release(ino, rw::at(4)),
    ];
    // The entries, the room for them and the levels below.
    for (entries, max, depth) in [(4u32, 5u32, 0u32), (5, 5, 0), (4, 3, 0), (9, 9, 1)] {
        let script = format!(
            "sif /file block[0] {}\nsif /file block[1] {}\n",
            0xF30A | entries << 16,
            max | depth << 16
        );
        let damaged = rw::debugfs_script(&image, &script, &[]);
        for (at, change) in changes.iter().enumerate() {
            let mut fs = Filesystem::mount(rw::Mem::new(damaged.clone()), rw::at(3)).unwrap();
            if at == 3 {
                fs.unlink(2, b"file", rw::at(4)).unwrap();
            }
            let changed = change(&mut fs, ino);
            assert!(
                matches!(changed, Err(Error::Corrupt(_))),
                "{entries} of {max}, {depth} deep, change {at}: {changed:?}"
            );
        }
    }
}
