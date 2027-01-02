//! Freeing more unlinked files than one transaction has room for.

use crate::common;
use crate::rw;

use common::{crc32c, patch_superblock};
use ext4::{Filesystem, NewNode, NodeKind, Options};
use rw::{assert_clean, at, debugfs, debugfs_script, ext4_image, Mem};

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
        let inode = fs.create(ROOT, name.as_bytes(), node, at(2)).unwrap().inode;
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
    let raw = Filesystem::open(Mem::new(image.clone()), Options { read_only: true })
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

/// Runs `request` of debugfs on `image`.
fn edited(image: &[u8], request: &str) -> Vec<u8> {
    debugfs_script(image, &format!("{request}\n"), &[])
}

/// Mounts `image`, whose orphan list names what cannot be on it: the mount
/// frees `orphans` files, ends the list and asks for `e2fsck`.
fn assert_cut(image: Vec<u8>, orphans: u32, what: &str) {
    let is_bad = |image: &[u8]| image[1024 + 0x3A] & 2 != 0;
    let free_inodes = Filesystem::open(Mem::new(image.clone()), Options { read_only: true });
    let free_inodes = free_inodes.unwrap().stats().free_inodes;
    assert!(!is_bad(&image), "{what}");
    let mounted = Filesystem::mount(Mem::new(image), at(10));
    let mut fs = mounted.unwrap_or_else(|err| panic!("{what}: {err:?}"));
    assert_eq!(fs.stats().free_inodes, free_inodes + orphans, "{what}");
    fs.unmount().unwrap();
    let image = fs.source().bytes();
    assert_eq!(image[1024 + 0xE8..1024 + 0xEC], [0; 4], "{what}");
    assert!(is_bad(&image), "{what}");
    assert_clean(&image);
}

#[test]
fn an_orphan_list_ends_at_what_cannot_be_on_it() {
    let mut fs = Filesystem::mount(Mem::new(ext4_image(16 * MIB, &[])), at(1)).unwrap();
    let node = |kind| NewNode {
        kind,
        perm: 0o644,
        uid: 0,
        gid: 0,
        xattrs: &[],
    };
    let fifo = fs.create(ROOT, b"fifo", node(NodeKind::Fifo), at(2));
    let fifo = fifo.unwrap().inode.ino;
    fs.commit().unwrap();
    let mut orphans = Vec::new();
    for name in [b"first", b"other"] {
        let ino = fs.create(ROOT, name, node(NodeKind::Regular), at(2));
        let ino = ino.unwrap().inode.ino;
        fs.unlink(ROOT, name, at(3)).unwrap();
        orphans.push(ino);
    }
    // The last of them is the head of the list.
    let without = {
        let mut fs = Filesystem::mount(Mem::new(ext4_image(16 * MIB, &[])), at(1)).unwrap();
        fs.create(ROOT, b"fifo", node(NodeKind::Fifo), at(2))
            .unwrap();
        fs.unmount().unwrap();
        fs.source().bytes()
    };
    let past = fs.stats().inodes + 1;
    let free = orphans[1] + 100;
    for bad in (1..=10).chain([past, free, fifo]) {
        let image = edited(&without, &format!("ssv last_orphan {bad}"));
        assert_cut(image, 0, &format!("{bad} as the first"));
    }
    for &ino in &orphans {
        fs.orphan(ino).unwrap();
    }
    fs.unmount().unwrap();
    let image = fs.source().bytes();
    for bad in [7, past, free, fifo, orphans[1]] {
        let request = format!("sif <{}> dtime {bad}", orphans[0]);
        assert_cut(edited(&image, &request), 2, &format!("{bad} as the last"));
    }
}

/// An orphan whose blocks cannot be freed keeps them. The filesystem mounts,
/// as it may have the system on it, and the others on the list are freed.
#[test]
fn an_orphan_that_cannot_be_freed_is_left_for_e2fsck() {
    let mut fs = Filesystem::mount(Mem::new(ext4_image(16 * MIB, &[])), at(1)).unwrap();
    let mut orphans = Vec::new();
    for name in [b"one", b"two", b"six"] {
        let node = rw::Rig::new_node(NodeKind::Regular);
        let ino = fs.create(ROOT, name, node, at(2)).unwrap().inode.ino;
        fs.fallocate(ino, 0, 20_000, false, at(2)).unwrap();
        fs.unlink(ROOT, name, at(3)).unwrap();
        fs.orphan(ino).unwrap();
        orphans.push(ino);
    }
    fs.unmount().unwrap();
    let free_inodes = fs.stats().free_inodes;
    let image = fs.source().bytes();
    // The extent starts past the end of the filesystem.
    let damaged = edited(&image, &format!("sif <{}> block[5] 99999999", orphans[1]));

    let mut fs = Filesystem::mount(Mem::new(damaged), at(10)).expect("mount");
    assert_eq!(fs.stats().free_inodes, free_inodes + 2);
    assert_eq!(fs.orphans(), []);
    let node = rw::Rig::new_node(NodeKind::Regular);
    let new = fs.create(ROOT, b"new", node, at(11)).unwrap().inode.ino;
    assert_ne!(new, orphans[1]);
    fs.unmount().unwrap();
    let image = fs.source().bytes();
    assert_eq!(image[1024 + 0x3A] & 2, 2);
    assert_eq!(image[1024 + 0xE8..1024 + 0xEC], [0; 4]);
    // The next one has nothing left to stumble over.
    Filesystem::mount(Mem::new(image), at(12)).expect("mount");
}
