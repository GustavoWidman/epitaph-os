//! Damaged images. Nothing may panic, overflow or read forever, and damage
//! to checksummed metadata must come back as an error, never as different
//! data.

mod common;
mod rw;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use common::*;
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

/// An extent tree whose index entries all name the same block would come to
/// tens of thousands of blocks of extents, and more with every level. The
/// writer, which reads a whole tree, stops at the first repetition.
#[test]
fn a_tree_that_repeats_a_block_is_an_error() {
    let args = ["-b", "1024", "-O", "none,ext_attr,filetype,extent"];
    let image = rw::mkfs(16 << 20, &args);
    let mut fs = Filesystem::mount(rw::Mem::new(image), rw::at(1)).unwrap();
    let node = rw::Rig::new_node(ext4::NodeKind::Regular);
    let ino = fs.create(2, b"file", node, rw::at(2)).unwrap().ino;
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
