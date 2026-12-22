//! Freeing more unlinked files than one transaction has room for.

mod common;
mod rw;

use common::{crc32c, patch_superblock};
use ext4::{Filesystem, NewNode, NodeKind};
use rw::{assert_clean, at, debugfs, ext4_image, Mem};

const ROOT: u32 = 2;
const MIB: u64 = 1 << 20;
const INODES_PER_BLOCK: u32 = 4096 / 256;

/// Fills the inode tables with files, and removes the name of one in each
/// block of them, more than the journal has blocks. They go on the orphan
/// list if they are to be `orphans`.
fn unlinked(fs: &mut Filesystem<Mem>, orphans: bool) -> Vec<u32> {
    let mut unlinked = Vec::new();
    for i in 0..1200 * INODES_PER_BLOCK {
        let name = format!("{i}");
        let node = NewNode {
            kind: NodeKind::Regular,
            perm: 0o644,
            uid: 0,
            gid: 0,
            xattrs: &[],
        };
        let inode = fs.create(ROOT, name.as_bytes(), node, at(2)).unwrap();
        if inode.ino.is_multiple_of(INODES_PER_BLOCK) {
            fs.unlink(ROOT, name.as_bytes(), at(3)).unwrap();
            if orphans {
                fs.orphan(inode.ino).unwrap();
            }
            unlinked.push(inode.ino);
        }
        if fs.pending_blocks() > fs.transaction_limit() {
            fs.commit().unwrap();
        }
    }
    fs.commit().unwrap();
    unlinked
}

fn image() -> Vec<u8> {
    let image = ext4_image(128 * MIB, &["-J", "size=4", "-N", "24000"]);
    assert_eq!(rw::journal_blocks(&image).len(), 1024);
    image
}

/// A mount of `image` frees its `orphans` files, which had left
/// `free_inodes`.
fn assert_freed(image: Vec<u8>, orphans: usize, free_inodes: u32) {
    let mut fs = Filesystem::mount(Mem::new(image), at(10)).expect("mount");
    assert_eq!(fs.stats().free_inodes, free_inodes + orphans as u32);
    fs.unmount().unwrap();
    assert_clean(&fs.source().bytes());
}

#[test]
fn more_orphans_than_the_journal_has_blocks() {
    let mut fs = Filesystem::mount(Mem::new(image()), at(1)).unwrap();
    let orphans = unlinked(&mut fs, true);
    assert!(orphans.len() > 1024);
    assert_freed(fs.source().bytes(), orphans.len(), fs.stats().free_inodes);
}

/// The same in the file where Linux keeps its orphans, and with the power
/// going while the mount frees them.
#[test]
fn an_orphan_file_with_more_than_the_journal_has_blocks() {
    let mut fs = Filesystem::mount(Mem::new(image()), at(1)).unwrap();
    let orphans = unlinked(&mut fs, false);
    fs.unmount().unwrap();
    let free_inodes = fs.stats().free_inodes;
    let mut image = fs.source().bytes();
    let file = u32::from_le_bytes(image[1024 + 0x280..1024 + 0x284].try_into().unwrap());
    let blocks: Vec<usize> = debugfs(&image, &format!("blocks <{file}>"))
        .split_whitespace()
        .map(|block| block.parse().unwrap())
        .collect();
    let seed = u32::from_le_bytes(image[1024 + 0x270..1024 + 0x274].try_into().unwrap());
    let raw = Filesystem::open(Mem::new(image.clone()), ext4::Options { read_only: true })
        .unwrap()
        .unlinked_inode(file)
        .unwrap();
    let seed = crc32c(seed, &file.to_le_bytes());
    let seed = crc32c(seed, &raw.generation.to_le_bytes());
    for (block, orphans) in blocks.iter().zip(orphans.chunks(1022)) {
        let at = block * 4096;
        for (slot, ino) in orphans.iter().enumerate() {
            image[at + slot * 4..][..4].copy_from_slice(&ino.to_le_bytes());
        }
        let sum = crc32c(seed, &(*block as u64).to_le_bytes());
        let sum = crc32c(sum, &image[at..at + 1022 * 4]);
        image[at + 4092..at + 4096].copy_from_slice(&sum.to_le_bytes());
    }
    patch_superblock(&mut image, |sb| sb[0x66] |= 1);
    assert_freed(image.clone(), orphans.len(), free_inodes);

    let dev = Mem::new(image.clone());
    Filesystem::mount(dev.clone(), at(10)).unwrap();
    let writes = dev.events.borrow().len();
    for part in 1..8 {
        let dev = Mem::new(image.clone());
        *dev.fail_at.borrow_mut() = Some(writes * part / 8);
        assert!(Filesystem::mount(dev.clone(), at(10)).is_err());
        assert_freed(dev.bytes(), orphans.len(), free_inodes);
    }
}
