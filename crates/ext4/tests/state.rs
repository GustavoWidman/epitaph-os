//! What the superblock says of the filesystem's state, by which `e2fsck`
//! knows whether to look at all of it.

mod rw;

use ext4::NodeKind;
use rw::{debugfs, mkfs, Rig};

const MIB: u64 = 1 << 20;
/// Where `s_state` is on the disk, and its bit for a filesystem that was
/// unmounted.
const STATE_AT: usize = 1024 + 0x3A;
const VALID_FS: u8 = 1;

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
