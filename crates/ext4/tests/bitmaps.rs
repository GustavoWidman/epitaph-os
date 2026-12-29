//! Groups whose bitmaps the disk has damaged or does not read: what is free
//! there nobody can tell, so nothing is taken from them.

mod rw;

use ext4::{Error, Filesystem, NodeKind};
use rw::{assert_clean, at, debugfs, ext4_image, fsck, pattern, repaired, Mem, Rig};

const MIB: u64 = 1 << 20;
const BLOCK: usize = 4096;
/// Where `s_state` is on the disk, and its bit for a filesystem with errors.
const STATE_AT: usize = 1024 + 0x3A;
const ERROR_FS: u8 = 2;
/// Where `s_error_count` is on the disk.
const COUNT_AT: usize = 1024 + 0x194;

/// The block of the first group's bitmap of `what`.
fn bitmap_of(image: &[u8], what: &str) -> usize {
    let stats = debugfs(image, "stats");
    let after = stats.split(&format!("{what} bitmap at ")).nth(1);
    after
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|number| number.parse().ok())
        .expect("where the bitmap is")
}

/// Three groups, with a file in the first, and where the bitmap of `what`
/// for that group is.
fn with_a_file(what: &str) -> (Vec<u8>, usize) {
    let mut rig = Rig::mount(ext4_image(300 * MIB, &[]));
    let kept = rig.create(2, b"kept", NodeKind::Regular).unwrap();
    rig.write(kept, 0, &pattern(1, MIB as usize)).unwrap();
    let image = rig.finish();
    let bitmap = bitmap_of(&image, what) * BLOCK;
    (image, bitmap)
}

/// [`with_a_file`], whose blocks and inode the bitmap of `what` calls free.
fn damaged(what: &str) -> Rig {
    let (mut image, bitmap) = with_a_file(what);
    image[bitmap..][..BLOCK].fill(0);
    let mut rig = Rig::mount(image);
    assert_eq!(rig.fs.take_damage(), None);
    rig.clock += 1;
    rig
}

/// Unmounts, and checks that `e2fsck` is told of one fault and that it repairs
/// what it finds without a loss. Returns the next mount without that.
fn left_for_e2fsck(mut rig: Rig) -> Rig {
    rig.check_live();
    rig.fs.unmount().unwrap();
    let image = rig.dev.bytes();
    assert_eq!(image[STATE_AT] & ERROR_FS, ERROR_FS);
    assert_eq!(image[COUNT_AT..][..4], [1, 0, 0, 0]);
    assert!(!fsck(&image).0);
    Rig::mount(repaired(&image)).check_live();
    let rig = Rig::mount(image);
    rig.check_live();
    rig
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

/// [`with_a_file`] on a disk that does not read the bitmap of `what`.
fn unread(what: &str) -> Rig {
    let (image, bitmap) = with_a_file(what);
    let mut rig = Rig::mount(image);
    rig.dev.bad.borrow_mut().insert(bitmap as u64);
    rig.clock += 1;
    rig
}

/// Checks that the disk of `rig` did not read a bitmap of the first group,
/// and has it read from now on.
fn reads_again(rig: &mut Rig) {
    assert_eq!(rig.fs.take_damage(), Some((0, Error::Io)));
    rig.dev.bad.borrow_mut().clear();
}

#[test]
fn a_block_bitmap_that_does_not_read_gives_no_blocks_until_the_next_mount() {
    let mut rig = unread("block");
    let free = rig.fs.stats().free_blocks;
    for n in 0..40 {
        let name = format!("new{n}");
        let ino = rig.create(2, name.as_bytes(), NodeKind::Regular).unwrap();
        rig.write(ino, 0, &pattern(n + 2, 200_000)).unwrap();
        if n == 20 {
            reads_again(&mut rig);
        }
    }
    rig.unlink(2, b"kept").unwrap();
    rig.commit();
    assert!(rig.fs.stats().free_blocks < free - 20_000);
    let rig = left_for_e2fsck(rig);
    assert!(rig.fs.stats().free_blocks > free - 20_000);
}

#[test]
fn an_inode_bitmap_that_does_not_read_gives_no_inodes_until_the_next_mount() {
    let mut rig = unread("inode");
    let kept = rig.model_lookup(2, b"kept");
    let per_group = rig.fs.stats().inodes / 3;
    for n in 0..40 {
        let name = format!("new{n}");
        let ino = rig.create(2, name.as_bytes(), NodeKind::Regular).unwrap();
        assert!(ino > per_group, "{ino} is in the group");
        if n == 20 {
            reads_again(&mut rig);
        }
    }
    rig.unlink(2, b"kept").unwrap();
    rig.commit();
    let mut rig = left_for_e2fsck(rig);
    let next = rig.create(2, b"next", NodeKind::Regular).unwrap();
    assert!(next <= per_group && next != kept);
}

/// Without the bitmap nobody can tell whether an inode on the orphan list is in
/// use. As on Linux, the list ends before it and the filesystem mounts.
#[test]
fn an_orphan_list_ends_at_an_inode_bitmap_that_does_not_read() {
    let (image, bitmap) = with_a_file("inode");
    let mut fs = Filesystem::mount(Mem::new(image), at(1)).unwrap();
    let ino = fs.unlink(2, b"kept", at(2)).unwrap().inode.ino;
    fs.orphan(ino).unwrap();
    fs.unmount().unwrap();
    let dev = Mem::new(fs.source().bytes());
    dev.bad.borrow_mut().insert(bitmap as u64);
    let mut fs = Filesystem::mount(dev, at(3)).expect("mount");
    assert_eq!(fs.orphans(), []);
    fs.unmount().unwrap();
    let image = fs.source().bytes();
    assert_eq!(image[STATE_AT] & ERROR_FS, ERROR_FS);
    assert_eq!(image[1024 + 0xE8..][..4], [0; 4]);
    assert_clean(&repaired(&image));
}
