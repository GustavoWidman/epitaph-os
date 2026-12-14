//! Power cuts: a workload runs on a device that records every write and
//! flush; each test rebuilds what the disk would hold had the power gone
//! at many points, writes since the last flush kept or lost at random,
//! and checks that both this writer's replay and e2fsck's leave a clean
//! filesystem holding what the last finished commit made durable.

mod rw;

use ext4::{Filesystem, NodeKind, Options};
use rw::churn::{churn, Rng};
use rw::{crashed, e2fsck_replay, ext4_image, Mem, Model, Node, Rig};

const MIB: u64 = 1 << 20;

/// Whether `seen` is `durable`, or `next` (a commit that may have made
/// it), but for the contents of files either may hold: those a commit
/// changed, whose blocks ordered mode writes before it.
fn matches(seen: &Model, durable: &Model, next: Option<&Model>) -> bool {
    let same = |want: &Model| {
        seen.nodes.len() == want.nodes.len()
            && seen
                .nodes
                .iter()
                .all(|(ino, node)| match (node, want.nodes.get(ino)) {
                    (Node::File(have), Some(Node::File(want_bytes))) => {
                        have.len() == want_bytes.len()
                            && (have == want_bytes || changed(*ino, durable, next))
                    }
                    (have, Some(want)) => have == want,
                    (_, None) => false,
                })
    };
    same(durable) || next.is_some_and(same)
}

fn changed(ino: u32, durable: &Model, next: Option<&Model>) -> bool {
    next.is_none_or(|next| durable.nodes.get(&ino) != next.nodes.get(&ino))
}

/// The durable model at event `upto`, and the one after it.
fn window(commits: &[(usize, Model)], upto: usize) -> (&Model, Option<&Model>) {
    let at = commits
        .iter()
        .rposition(|(end, _)| *end <= upto)
        .expect("the mount commits first");
    (&commits[at].1, commits.get(at + 1).map(|(_, m)| m))
}

/// Cuts the power at `cuts` points of the run `rig` recorded, from `base`.
fn cut_everywhere(base: &[u8], rig: &Rig, rng: &mut Rng, cuts: usize) {
    let events = rig.dev.events.borrow();
    for _ in 0..cuts {
        let upto = rng.below(events.len() as u64 + 1) as usize;
        let keep_odds = rng.below(4);
        let image = crashed(base, &events, upto, &mut || rng.below(4) < keep_odds);
        let (durable, next) = window(&rig.commits, upto);

        // This writer's replay.
        let dev = Mem::new(image.clone());
        let mut fs = Filesystem::mount(dev.clone(), rw::at(1_800_000_000))
            .unwrap_or_else(|e| panic!("mount after a cut at event {upto}: {e}"));
        let seen = Model::read(&fs);
        assert!(
            matches(&seen, durable, next),
            "after a cut at event {upto} of {} the tree is no commit's",
            events.len()
        );
        fs.unmount().unwrap();
        let (clean, text) = rw::fsck(&dev.bytes());
        assert!(
            clean,
            "after a cut at event {upto} and replay here, e2fsck found:\n{text}"
        );

        // e2fsck's replay, as Linux's.
        let replayed = e2fsck_replay(&image);
        let (clean, text) = rw::fsck(&replayed);
        assert!(
            clean,
            "after a cut at event {upto} and replay by e2fsck, e2fsck found:\n{text}"
        );
        let fs = Filesystem::open(Mem::new(replayed), Options { read_only: true }).unwrap();
        let seen = Model::read(&fs);
        assert!(
            matches(&seen, durable, next),
            "after a cut at event {upto} and e2fsck's replay the tree is no commit's"
        );
    }
}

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
