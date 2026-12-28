//! What the superblock says of the filesystem's state, by which `e2fsck`
//! knows whether to look at all of it.

mod common;
mod rw;

use common::{le32, patch_superblock};
use ext4::{Filesystem, NodeKind};
use rw::{at, debugfs, fsck, mkfs, Mem, Rig};

const MIB: u64 = 1 << 20;
/// Where `s_state` is on the disk, its bit for a filesystem that was unmounted
/// and the one for errors.
const STATE_AT: usize = 1024 + 0x3A;
const VALID_FS: u8 = 1;
const ERROR_FS: u8 = 2;

fn is_whole(rig: &Rig) -> bool {
    rig.dev.image.borrow()[STATE_AT] & VALID_FS != 0
}

/// Without a journal nothing else tells that a crash left the filesystem in
/// the middle of a change.
#[test]
fn a_filesystem_without_a_journal_is_not_whole_while_it_is_used() {
    let features = "none,ext_attr,filetype,extent,flex_bg,sparse_super,metadata_csum";
    let image = mkfs(16 * MIB, &["-b", "4096", "-O", features]);
    let mut rig = Rig::mount(image);
    assert!(!is_whole(&rig));
    rig.create(2, b"one", NodeKind::Regular).unwrap();
    rig.commit();
    assert!(!is_whole(&rig));
    let crashed = rig.dev.bytes();
    let state = debugfs(&crashed, "stats");
    assert!(state.contains("not clean"), "{state}");

    // As at rest, where it is on the disk as if it were unmounted.
    rig.fs.unmount().unwrap();
    assert!(is_whole(&rig));
    rw::assert_clean(&rig.dev.bytes());
    let events = rig.dev.events.borrow().len();
    rig.create(2, b"two", NodeKind::Regular).unwrap();
    rig.commit();
    // It says so before anything else changes on the disk.
    let first = rig.dev.events.borrow()[events].clone();
    let rw::Event::Write(0, block) = first else {
        panic!("the first write is not of the superblock");
    };
    assert_eq!(block[STATE_AT] & VALID_FS, 0);
    assert!(!is_whole(&rig));

    // Only `e2fsck` knows whether one that crashed is whole.
    let mut rig = Rig::mount(crashed);
    rig.fs.unmount().unwrap();
    assert!(!is_whole(&rig));
}

/// With one the filesystem is whole once the log is replayed.
#[test]
fn a_filesystem_with_a_journal_stays_whole() {
    let mut rig = Rig::mount(rw::ext4_image(16 * MIB, &[]));
    rig.create(2, b"one", NodeKind::Regular).unwrap();
    rig.commit();
    assert!(is_whole(&rig));
    rig.finish();
}

/// Linux writes into the journal why it stopped, for the next mount to put
/// into the superblock.
#[test]
fn an_error_in_the_journal_is_for_e2fsck() {
    let mut image = rw::ext4_image(16 * MIB, &[]);
    let journal = rw::journal_blocks(&image)[0] as usize * 4096;
    let error = journal + 0x20..journal + 0x24;
    let sum = journal + 0xFC..journal + 0x100;
    image[error.clone()].copy_from_slice(&5i32.to_be_bytes());
    if le32(&image, journal + 0x28) != 0 {
        image[sum.clone()].fill(0);
        let crc = common::crc32c(!0, &image[journal..journal + 1024]);
        image[sum].copy_from_slice(&crc.to_be_bytes());
    }
    let dev = Mem::new(image);
    let mut fs = Filesystem::mount(dev.clone(), at(1_800_000_000)).unwrap();
    fs.unmount().unwrap();
    let mut image = dev.bytes();
    assert_eq!(image[STATE_AT] & ERROR_FS, ERROR_FS);
    assert_eq!(image[error], [0; 4]);

    // It is told once.
    patch_superblock(&mut image, |sb| sb[STATE_AT - 1024] &= !ERROR_FS);
    let mut rig = Rig::mount(image);
    rig.fs.unmount().unwrap();
    let image = rig.dev.bytes();
    assert_eq!(image[STATE_AT] & ERROR_FS, 0);
    assert!(fsck(&image).0);
}
