//! Labels, in the superblock and in its backups.

mod rw;

use ext4::{Error, Filesystem};
use rw::{assert_clean, ext4_image, Mem, Rig};

const MIB: u64 = 1 << 20;
const LABEL: &[u8; 16] = b"sixteen letters!";
/// Where the superblocks of a filesystem with four groups of 8 MiB are that
/// have one.
const SUPERBLOCKS: [usize; 3] = [1024, 1024 + (8 << 20), 1024 + (24 << 20)];

/// A filesystem whose groups are as small as they get, with `extra` options.
fn image(extra: &[&str]) -> Vec<u8> {
    ext4_image(32 * MIB, &[&["-b", "1024"], extra].concat())
}

/// The label of each superblock of `image`.
fn names(image: &[u8]) -> [&[u8]; 3] {
    SUPERBLOCKS.map(|at| &image[at + 0x78..][..16])
}

#[test]
fn every_superblock_gets_the_label() {
    let mut rig = Rig::mount(image(&["-L", "old"]));
    assert_eq!(rig.fs.stats().label, *b"old\0\0\0\0\0\0\0\0\0\0\0\0\0");
    rig.fs.set_label(*LABEL).unwrap();
    assert_eq!(rig.fs.stats().label, *LABEL);
    rig.fs.commit().unwrap();
    rig.fs.checkpoint().unwrap();
    let image = rig.dev.bytes();
    assert!(names(&image).iter().all(|label| label == LABEL));
    // A backup takes the next one only if its checksum is right.
    rig.fs.set_label(*b"the one after it").unwrap();
    rig.fs.commit().unwrap();
    rig.fs.checkpoint().unwrap();
    let image = rig.dev.bytes();
    let all = names(&image)
        .iter()
        .all(|label| *label == b"the one after it");
    assert!(all, "a backup has a wrong checksum");
    let image = rig.finish();
    assert_clean(&image);
    let again = Filesystem::mount(Mem::new(image), rw::at(9)).unwrap();
    assert_eq!(again.stats().label, *b"the one after it");
}

#[test]
fn a_damaged_backup_stays_as_it_is() {
    let mut image = image(&["-L", "old"]);
    image[SUPERBLOCKS[1] + 0x200] ^= 1;
    let mut rig = Rig::mount(image);
    rig.fs.set_label(*LABEL).unwrap();
    rig.fs.commit().unwrap();
    rig.fs.checkpoint().unwrap();
    let image = rig.dev.bytes();
    let has_it = names(&image).map(|label| label == LABEL);
    assert_eq!(has_it, [true, false, true]);
}

#[test]
fn nothing_changes_if_a_backup_cannot_be_read() {
    let mut rig = Rig::mount(image(&["-L", "old"]));
    rig.dev.fail_read.set(Some(1));
    assert_eq!(rig.fs.set_label(*LABEL), Err(Error::Io));
    assert_eq!(&rig.fs.stats().label[..4], b"old\0");
    rig.fs.commit().unwrap();
    rig.fs.checkpoint().unwrap();
    let image = rig.dev.bytes();
    assert!(names(&image).iter().all(|label| &label[..4] == b"old\0"));
    assert_clean(&rig.finish());
}
