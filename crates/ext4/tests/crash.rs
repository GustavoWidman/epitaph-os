//! Power cuts: a workload runs on a device that records every write and
//! flush; each test rebuilds what the disk would hold had the power gone
//! at many points, writes since the last flush kept or lost at random,
//! and checks that both this writer's replay and e2fsck's leave a clean
//! filesystem holding what the last finished commit made durable.

mod rw;

use ext4::{Filesystem, NodeKind};
use rw::churn::{churn, Rng};
use rw::cut::cut_everywhere;
use rw::{e2fsck_replay, ext4_image, Mem, Rig};

const MIB: u64 = 1 << 20;

#[test]
fn power_cuts_during_random_operations() {
    for seed in 1..=2 {
        let base = ext4_image(32 * MIB, &[]);
        let mut rig = Rig::mount(base.clone());
        churn(&mut rig, seed, 600, 30_000);
        rig.fs.unmount().unwrap();
        rig.commits
            .push((rig.dev.events.borrow().len(), rig.model.clone()));
        let mut rng = Rng(seed * 7919 + 1);
        cut_everywhere(&base, &rig, &mut rng, 25);
    }
}

#[test]
fn power_cuts_on_1k_blocks() {
    let features = format!("none,{}", rw::EXT4);
    let base = rw::mkfs(16 * MIB, &["-b", "1024", "-I", "256", "-O", &features]);
    let mut rig = Rig::mount(base.clone());
    churn(&mut rig, 11, 600, 10_000);
    rig.fs.unmount().unwrap();
    rig.commits
        .push((rig.dev.events.borrow().len(), rig.model.clone()));
    cut_everywhere(&base, &rig, &mut Rng(99), 25);
}

#[test]
fn a_cut_frees_unlinked_inodes_still_open() {
    let base = ext4_image(16 * MIB, &[]);
    let mut rig = Rig::mount(base.clone());
    let ino = rig.create(2, b"open", NodeKind::Regular).unwrap();
    rig.write(ino, 0, &rw::pattern(3, 300_000)).unwrap();
    rig.commit();
    let now = rig.now();
    let inode = rig.fs.unlink(2, b"open", now).unwrap();
    assert_eq!(inode.links, 0);
    rig.fs.orphan(ino).unwrap();
    rig.commit();
    let image = rig.dev.bytes();
    // The orphan list is in the log; debugfs sees it once it is in place.
    rig.fs.checkpoint().unwrap();
    let orphans = rw::debugfs(&rig.dev.bytes(), "stats");
    assert!(
        orphans.contains("First orphan inode"),
        "no orphan list:\n{orphans}"
    );

    let dev = Mem::new(image.clone());
    let mut fs = Filesystem::mount(dev.clone(), rw::at(1_800_000_000)).unwrap();
    assert!(fs.inode(ino).is_err(), "the orphan survived the mount");
    fs.unmount().unwrap();
    rw::assert_clean(&dev.bytes());
    let replayed = e2fsck_replay(&image);
    let (_, text) = rw::fsck(&replayed);
    // e2fsck frees the orphan itself; what is left must be consistent.
    let fixed = {
        let file = rw::TempFile::new("orphan");
        std::fs::write(&file.0, &replayed).unwrap();
        std::process::Command::new("e2fsck")
            .arg("-fy")
            .arg(&file.0)
            .output()
            .unwrap();
        std::fs::read(&file.0).unwrap()
    };
    let (clean, again) = rw::fsck(&fixed);
    assert!(clean, "{text}\n{again}");
}
