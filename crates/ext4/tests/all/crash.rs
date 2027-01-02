//! Power cuts: a workload runs on a device that records every write and
//! flush; each test rebuilds what the disk would hold had the power gone
//! at many points, writes since the last flush kept or lost at random,
//! and checks that both this writer's replay and e2fsck's leave a clean
//! filesystem holding what the last finished commit made durable.

use crate::rw;

use ext4::{Error, Filesystem, NodeKind};
use rw::churn::{churn, Rng};
use rw::cut::{cut_at, cut_everywhere};
use rw::{e2fsck_replay, ext4_image, Mem, Node, Rig};

const MIB: u64 = 1 << 20;

#[test]
#[ignore = "takes long"]
fn long_power_cuts_during_random_operations() {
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
    let inode = rig.fs.unlink(2, b"open", now).unwrap().inode;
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

/// The disk keeps what is in freed blocks until the transaction that freed
/// them is durable: a cut before that brings the directories back whole.
#[test]
fn a_cut_finds_what_was_not_freed_yet() {
    let base = ext4_image(16 * MIB, &[]);
    let mut rig = Rig::mount(base.clone());
    let names: Vec<Vec<u8>> = (0..8).map(|n| format!("dir{n}").into_bytes()).collect();
    for name in &names {
        rig.create(2, name, NodeKind::Directory).unwrap();
    }
    rig.commit();
    // The directories' blocks are in their places, not in the log.
    rig.fs.checkpoint().unwrap();
    let before = rig.dev.events.borrow().len();
    for name in &names {
        rig.rmdir(2, name).unwrap();
    }
    rig.commit();
    let after = rig.dev.events.borrow().len();
    let mut rng = Rng(5);
    for upto in before..=after {
        cut_at(&base, &rig, upto, &mut rng);
    }
}

/// What is written while a commit is on its way keeps clear of the blocks
/// that the commit frees, which the disk is about to discard.
#[test]
fn a_commit_discards_nothing_written_since() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    let data = rw::pattern(7, 4 * MIB as usize);
    let old = rig.create(2, b"old", NodeKind::Regular).unwrap();
    rig.write(old, 0, &data).unwrap();
    rig.commit();
    rig.unlink(2, b"old").unwrap();
    let commit = rig.fs.prepare_commit().unwrap().unwrap();
    let new = rig.create(2, b"new", NodeKind::Regular).unwrap();
    rig.write(new, 0, &data).unwrap();
    let written = commit.write(&rig.dev);
    rig.fs.finish_commit(commit, written).unwrap();
    rig.check_live();
    rig.finish();
}

/// Of files that no directory names a cut leaves nothing, and of one that
/// got its name in a commit, that file whole.
#[test]
fn a_cut_frees_files_without_a_name() {
    let base = ext4_image(16 * MIB, &[]);
    let mut rig = Rig::mount(base);
    let data = rw::pattern(5, 200_000);
    let files = [(); 3].map(|()| {
        let now = rig.now();
        let inode = rig
            .fs
            .create_unnamed(2, Rig::new_node(NodeKind::Regular), now)
            .unwrap();
        assert_eq!(inode.links, 0);
        rig.model.nodes.insert(inode.ino, Node::File(Vec::new()));
        rig.write(inode.ino, 0, &data).unwrap();
        inode.ino
    });
    rig.fs.commit().unwrap();
    let without = rig.dev.bytes();
    let now = rig.now();
    let named = rig.fs.link(2, b"named", files[1], now).unwrap().inode;
    assert_eq!(named.links, 1);
    rig.fs.commit().unwrap();
    let with = rig.dev.bytes();

    for (image, left) in [(without, None), (with, Some(files[1]))] {
        let dev = Mem::new(image);
        let mut fs = Filesystem::mount(dev.clone(), rw::at(1_800_000_000)).unwrap();
        for ino in files {
            assert_eq!(fs.inode(ino).is_ok(), left == Some(ino), "inode {ino}");
        }
        let root = fs.root().unwrap();
        let entry = fs.lookup(&root, b"named").unwrap();
        assert_eq!(entry.map(|entry| entry.ino), left);
        if let Some(ino) = left {
            let mut read = vec![0; data.len()];
            let inode = fs.inode(ino).unwrap();
            assert_eq!(fs.read(&inode, 0, &mut read).unwrap(), data.len());
            assert!(read == data, "the file lost its contents");
        }
        fs.unmount().unwrap();
        rw::assert_clean(&dev.bytes());
    }
}

/// A name goes to a file that was unlinked only while it is an orphan.
#[test]
fn a_freed_inode_takes_no_name() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    let now = rig.now();
    let inode = rig
        .fs
        .create_unnamed(2, Rig::new_node(NodeKind::Regular), now)
        .unwrap();
    rig.fs.release(inode.ino, now).unwrap();
    let linked = rig.fs.link(2, b"late", inode.ino, now);
    assert!(matches!(linked, Err(Error::NotFound)), "{linked:?}");
    rig.finish();
}

/// Releasing a file and giving one a name can each splice the list in
/// the middle. Recovery must find every remaining file after both.
#[test]
fn orphan_removals_out_of_order_survive_replay() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    let now = rig.now();
    let files = [(); 64].map(|()| {
        rig.fs
            .create_unnamed(2, Rig::new_node(NodeKind::Regular), now)
            .unwrap()
            .ino
    });
    rig.fs.commit().unwrap();
    for i in [0, 31, 63, 32, 62, 1] {
        rig.fs.orphan(files[i]).unwrap();
        rig.fs.release(files[i], now).unwrap();
    }
    let kept = [2, 30, 33, 61];
    for i in kept {
        let name = format!("kept-{i}");
        rig.fs.link(2, name.as_bytes(), files[i], now).unwrap();
    }
    rig.fs.commit().unwrap();

    let dev = Mem::new(rig.dev.bytes());
    let mut fs = Filesystem::mount(dev.clone(), rw::at(1_800_000_000)).unwrap();
    let root = fs.root().unwrap();
    for (i, ino) in files.into_iter().enumerate() {
        assert_eq!(fs.inode(ino).is_ok(), kept.contains(&i), "inode {ino}");
        if kept.contains(&i) {
            let name = format!("kept-{i}");
            let entry = fs.lookup(&root, name.as_bytes()).unwrap().unwrap();
            assert_eq!(entry.ino, ino);
        }
    }
    fs.unmount().unwrap();
    rw::assert_clean(&dev.bytes());
}
