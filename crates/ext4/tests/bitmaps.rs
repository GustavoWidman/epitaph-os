//! Groups whose bitmaps the disk has damaged: what a bitmap calls free may
//! belong to a file, so nothing is taken from it.

mod rw;

use ext4::{Error, NodeKind};
use rw::{debugfs, ext4_image, fsck, pattern, Rig};

const MIB: u64 = 1 << 20;
const BLOCK: usize = 4096;
/// Where `s_state` is on the disk, and its bit for a filesystem with errors.
const STATE_AT: usize = 1024 + 0x3A;
const ERROR_FS: u8 = 2;

/// The block of the first group's bitmap of `what`.
fn bitmap_of(image: &[u8], what: &str) -> usize {
    let stats = debugfs(image, "stats");
    let after = stats.split(&format!("{what} bitmap at ")).nth(1);
    after
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|number| number.parse().ok())
        .expect("where the bitmap is")
}

/// Three groups, with a file in the first whose blocks and inode the bitmap
/// of `what` calls free.
fn damaged(what: &str) -> Rig {
    let mut rig = Rig::mount(ext4_image(300 * MIB, &[]));
    let kept = rig.create(2, b"kept", NodeKind::Regular).unwrap();
    rig.write(kept, 0, &pattern(1, MIB as usize)).unwrap();
    let mut image = rig.finish();
    let bitmap = bitmap_of(&image, what);
    image[bitmap * BLOCK..][..BLOCK].fill(0);
    let mut rig = Rig::mount(image);
    assert_eq!(rig.model_lookup(2, b"kept"), kept);
    assert_eq!(rig.fs.take_damage(), None);
    rig.clock += 1;
    rig
}

/// Unmounts, and checks that `e2fsck` is told to look and that it repairs
/// what it finds without a loss.
fn left_for_e2fsck(mut rig: Rig) {
    rig.check_live();
    rig.fs.unmount().unwrap();
    let image = rig.dev.bytes();
    assert_eq!(image[STATE_AT] & ERROR_FS, ERROR_FS);
    assert!(!fsck(&image).0);
    let rig = Rig::mount(image);
    rig.check_live();
}

#[test]
fn a_damaged_block_bitmap_gives_no_blocks() {
    let mut rig = damaged("block");
    let free = rig.fs.stats().free_blocks;
    for n in 0..40 {
        let name = format!("new{n}");
        let ino = rig.create(2, name.as_bytes(), NodeKind::Regular).unwrap();
        rig.write(ino, 0, &pattern(n + 2, 200_000)).unwrap();
        rig.check_live();
    }
    // What nobody can take is not free.
    assert!(rig.fs.stats().free_blocks < free - 20_000);
    assert_eq!(
        rig.fs.take_damage(),
        Some((0, Error::Checksum("block bitmap")))
    );
    assert_eq!(rig.fs.take_damage(), None);
    left_for_e2fsck(rig);
}

/// Its blocks stay in use, which `e2fsck` puts right.
#[test]
fn a_file_in_a_group_with_a_damaged_block_bitmap_goes() {
    let mut rig = damaged("block");
    rig.unlink(2, b"kept").unwrap();
    let taken = rig.fs.stats().free_blocks;
    rig.commit();
    assert_eq!(rig.fs.stats().free_blocks, taken);
    let ino = rig.create(2, b"new", NodeKind::Regular).unwrap();
    rig.write(ino, 0, &pattern(9, 3 * MIB as usize)).unwrap();
    rig.truncate(ino, 5000).unwrap();
    left_for_e2fsck(rig);
}

#[test]
fn a_damaged_inode_bitmap_gives_no_inodes() {
    let mut rig = damaged("inode");
    let kept = rig.model_lookup(2, b"kept");
    let per_group = rig.fs.stats().inodes / 3;
    for n in 0..40 {
        let name = format!("new{n}");
        let ino = rig.create(2, name.as_bytes(), NodeKind::Regular).unwrap();
        assert!(ino > per_group, "{ino} is in the damaged group");
    }
    assert_eq!(
        rig.fs.take_damage(),
        Some((0, Error::Checksum("inode bitmap")))
    );
    rig.unlink(2, b"kept").unwrap();
    rig.commit();
    let next = rig.create(2, b"next", NodeKind::Directory).unwrap();
    assert_ne!(next, kept);
    left_for_e2fsck(rig);
}
