//! Labels and UUIDs, in the superblock and in its backups.

use crate::rw;

use ext4::{Error, Filesystem};
use rw::{assert_clean, e2fsck_replay, ext4_image, Mem, Rig};

const MIB: u64 = 1 << 20;
const LABEL: &[u8; 16] = b"sixteen letters!";
const UUID: &[u8; 16] = b"another UUID now";
/// Where the superblocks of a filesystem with four groups of 8 MiB are that
/// have one.
const SUPERBLOCKS: [usize; 3] = [1024, 1024 + (8 << 20), 1024 + (24 << 20)];

/// A filesystem whose groups are as small as they get, with `extra` options.
fn image(extra: &[&str]) -> Vec<u8> {
    ext4_image(32 * MIB, &[&["-b", "1024"], extra].concat())
}

/// The label and the UUID of each superblock of `image`.
fn names(image: &[u8]) -> [(&[u8], &[u8]); 3] {
    SUPERBLOCKS.map(|at| (&image[at + 0x78..][..16], &image[at + 0x68..][..16]))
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
    assert!(names(&image).iter().all(|(label, _)| label == LABEL));
    // A backup takes the next one only if its checksum is right.
    rig.fs.set_label(*b"the one after it").unwrap();
    rig.fs.commit().unwrap();
    rig.fs.checkpoint().unwrap();
    let image = rig.dev.bytes();
    let all = names(&image)
        .iter()
        .all(|(label, _)| *label == b"the one after it");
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
    let has_it = names(&image).map(|(label, _)| label == LABEL);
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
    assert!(names(&image)
        .iter()
        .all(|(label, _)| &label[..4] == b"old\0"));
    assert_clean(&rig.finish());
}

/// Wherever the device begins to fail, the next mount has one label in all of
/// the superblocks, and it is the new one once the log has it.
#[test]
fn a_label_is_in_the_log_before_a_device_fails_or_not_at_all() {
    let old = image(&["-L", "old"]);
    let mut seen = [0; 3];
    for writes in 0.. {
        let mut rig = Rig::mount(old.clone());
        rig.fs.set_label(*LABEL).unwrap();
        let done = rig.dev.events.borrow().len();
        *rig.dev.fail_at.borrow_mut() = Some(done + writes);
        let committed = rig.fs.commit();
        let result = committed.and_then(|()| rig.fs.checkpoint());
        assert_eq!(rig.fs.stats().label, *LABEL);
        let image = rig.dev.bytes();
        let replayed = e2fsck_replay(&image);
        assert_clean(&replayed);
        let label = Filesystem::mount(Mem::new(image), rw::at(9))
            .unwrap()
            .stats()
            .label;
        assert!(names(&replayed).iter().all(|(name, _)| *name == label));
        if committed.is_ok() {
            assert_eq!(label, *LABEL, "{writes} writes");
        }
        seen[usize::from(committed.is_ok()) + usize::from(result.is_ok())] += 1;
        if result.is_ok() {
            break;
        }
        // Nothing goes to a device that has failed.
        assert_eq!(result, Err(Error::Io));
        assert_eq!(rig.fs.commit(), Err(Error::Io));
    }
    assert!(seen.iter().all(|&times| times > 0), "{seen:?}");
}

#[test]
fn a_uuid_changes_where_no_checksum_starts_from_it() {
    for (features, takes) in [
        ("metadata_csum,^metadata_csum_seed", false),
        ("^metadata_csum,^metadata_csum_seed,uninit_bg", false),
        ("metadata_csum,metadata_csum_seed", true),
        ("^metadata_csum,^metadata_csum_seed", true),
        ("metadata_csum,metadata_csum_seed,stable_inodes", false),
    ] {
        let mut rig = Rig::mount(image(&["-O", features]));
        let old = rig.fs.stats().uuid;
        assert_eq!(rig.fs.takes_uuid(), takes, "{features}");
        let set = rig.fs.set_uuid(*UUID);
        assert_eq!(set.is_ok(), takes, "{features}: {set:?}");
        let want = if takes { *UUID } else { old };
        assert_eq!(rig.fs.stats().uuid, want, "{features}");
        rig.fs.commit().unwrap();
        rig.fs.checkpoint().unwrap();
        let image = rig.dev.bytes();
        let all = names(&image).iter().all(|(_, uuid)| *uuid == want);
        assert!(all, "{features}");
        let image = rig.finish();
        assert_clean(&image);
        let again = Filesystem::mount(Mem::new(image), rw::at(9)).unwrap();
        assert_eq!(again.stats().uuid, want, "{features}");
    }
}
