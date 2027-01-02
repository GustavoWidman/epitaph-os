//! The log as this writer keeps it: many committed transactions at once,
//! wrapping around a small journal between checkpoints, revoke records for
//! freed blocks the log holds copies of, and commits split around their
//! I/O, each under power cuts that this writer's replay and e2fsck's must
//! both recover from.

use crate::rw;

use std::collections::BTreeSet;

use ext4::{Error, Filesystem, NodeKind, Options};
use rw::churn::Rng;
use rw::cut::{cut_at, cut_everywhere};
use rw::{crashed, e2fsck_replay, ext4_image, pattern, Event, Mem, Model, Rig};

const MIB: u64 = 1 << 20;
const ROOT: u32 = 2;
const MAGIC: u32 = 0xC03B_3998;
const DESCRIPTOR: u32 = 1;
const COMMIT: u32 = 2;
const REVOKE: u32 = 5;

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// A journal block as the log holds it: its index in the log, its type and
/// its sequence.
struct Record {
    index: usize,
    kind: u32,
    sequence: u32,
}

/// The journal of an image: where its blocks are, and its block size.
struct Log {
    blocks: Vec<u64>,
    bs: usize,
}

impl Log {
    fn of(image: &[u8], bs: usize) -> Self {
        Self {
            blocks: rw::journal_blocks(image),
            bs,
        }
    }

    fn block<'a>(&self, image: &'a [u8], index: usize) -> &'a [u8] {
        let at = self.blocks[index] as usize * self.bs;
        &image[at..at + self.bs]
    }

    /// The journal superblock's log start and sequence.
    fn tail(&self, image: &[u8]) -> (u32, u32) {
        let sb = self.block(image, 0);
        (be32(sb, 0x1C), be32(sb, 0x18))
    }

    /// Every log block that starts with the journal magic.
    fn records(&self, image: &[u8]) -> Vec<Record> {
        (1..self.blocks.len())
            .filter_map(|index| {
                let block = self.block(image, index);
                (be32(block, 0) == MAGIC).then(|| Record {
                    index,
                    kind: be32(block, 4),
                    sequence: be32(block, 8),
                })
            })
            .collect()
    }

    /// The log index of byte `offset` of the device, if it is in the log.
    fn index_of(&self, offset: u64) -> Option<usize> {
        let block = offset / self.bs as u64;
        self.blocks.iter().position(|&b| b == block)
    }
}

/// Mounts `base` and makes `count` commits, each creating a file with a
/// little data and, from the third on, removing one, with no checkpoint
/// between them: the log holds them all.
fn many_commits(base: Vec<u8>, count: u32) -> Rig {
    let mut rig = Rig::mount(base);
    let dir = rig.create(ROOT, b"many", NodeKind::Directory).unwrap();
    for i in 0..count {
        let name = format!("f{i}");
        let ino = rig.create(dir, name.as_bytes(), NodeKind::Regular).unwrap();
        rig.write(ino, 0, &pattern(i, 5000 + i as usize * 300))
            .unwrap();
        if i >= 2 && i % 2 == 0 {
            rig.unlink(dir, format!("f{}", i - 2).as_bytes()).unwrap();
        }
        rig.commit();
    }
    rig
}

/// Fails unless the log of `image` holds every transaction from its start
/// to `committed`, at least `count` of them, each with its commit block.
#[track_caller]
fn assert_log_holds(log: &Log, image: &[u8], committed: u32, count: u32) {
    let (start, first) = log.tail(image);
    assert_ne!(start, 0, "the log is empty");
    let held = committed.wrapping_sub(first) + 1;
    assert!(held >= count, "the log holds {held} transactions");
    let commits: BTreeSet<u32> = log
        .records(image)
        .into_iter()
        .filter(|r| r.kind == COMMIT)
        .map(|r| r.sequence)
        .collect();
    for sequence in first..=committed {
        assert!(
            commits.contains(&sequence),
            "no commit block for {sequence}"
        );
    }
}

#[test]
fn many_transactions_in_the_log_survive_power_cuts() {
    let base = ext4_image(32 * MIB, &[]);
    let rig = many_commits(base.clone(), 30);
    let image = rig.dev.bytes();
    let log = Log::of(&image, 4096);
    assert_log_holds(&log, &image, rig.fs.committed_sequence().unwrap(), 30);
    assert!(
        Filesystem::open(Mem::new(image), Options { read_only: true })
            .unwrap()
            .needs_recovery(),
        "the superblock in place does not say the log needs replay"
    );

    let mut rng = Rng(17);
    cut_everywhere(&base, &rig, &mut rng, 20);
    // Every cut inside the last commit, which tears it.
    let ends: Vec<usize> = rig.commits.iter().map(|(end, _)| *end).collect();
    let last = ends[ends.len() - 2]..=ends[ends.len() - 1];
    for upto in last {
        cut_at(&base, &rig, upto, &mut rng);
    }
}

/// Replays `image` here and with e2fsck and checks both against `want`,
/// exactly: the torn transaction wrote no file data.
#[track_caller]
fn assert_replays_to(image: &[u8], want: &Model) {
    let dev = Mem::new(image.to_vec());
    let mut fs = Filesystem::mount(dev.clone(), rw::at(1_800_000_000)).unwrap();
    assert_eq!(Model::read(&fs).nodes, want.nodes, "replay here");
    fs.unmount().unwrap();
    rw::assert_clean(&dev.bytes());
    let replayed = e2fsck_replay(image);
    rw::assert_clean(&replayed);
    let fs = Filesystem::open(Mem::new(replayed), Options { read_only: true }).unwrap();
    assert_eq!(Model::read(&fs).nodes, want.nodes, "replay by e2fsck");
}

#[test]
fn replays_many_transactions_and_ignores_a_torn_one() {
    let base = ext4_image(32 * MIB, &[]);
    let mut rig = many_commits(base.clone(), 12);
    let durable = rig.model.clone();
    let committed = rig.fs.committed_sequence().unwrap();
    // A last transaction of new names only, written but for its end.
    let dir = rig.create(ROOT, b"torn", NodeKind::Directory).unwrap();
    for i in 0..20 {
        rig.create(dir, format!("t{i}").as_bytes(), NodeKind::Regular)
            .unwrap();
    }
    let from = rig.dev.events.borrow().len();
    let commit = rig.fs.prepare_commit().unwrap().unwrap();
    commit.write(&rig.dev).unwrap();
    rig.fs.finish_commit(commit, Ok(())).unwrap();
    let events = rig.dev.events.borrow().clone();
    let torn = committed + 1;
    let log = Log::of(&base, 4096);

    // Its commit block lost: the last two events are its write and flush.
    let image = crashed(&base, &events, events.len() - 2, &mut || true);
    assert_log_holds(&log, &image, committed, 12);
    let records = log.records(&image);
    assert!(records
        .iter()
        .any(|r| r.kind == DESCRIPTOR && r.sequence == torn));
    assert!(!records
        .iter()
        .any(|r| r.kind == COMMIT && r.sequence == torn));
    assert_replays_to(&image, &durable);

    // Some of its log blocks lost too, before their flush.
    let flush = from
        + events[from..]
            .iter()
            .position(|e| matches!(e, Event::Flush))
            .unwrap();
    let mut keep = false;
    let image = crashed(&base, &events, flush, &mut || {
        keep = !keep;
        keep
    });
    assert_replays_to(&image, &durable);
}

#[test]
fn the_log_wraps_around_a_small_journal() {
    let features = format!("none,{}", rw::EXT4);
    let base = rw::mkfs(
        16 * MIB,
        &["-b", "1024", "-I", "256", "-J", "size=1", "-O", &features],
    );
    let log = Log::of(&base, 1024);
    assert_eq!(log.blocks.len(), 1024, "a journal of 1024 blocks");
    let mut rig = Rig::mount(base.clone());
    let dir = rig.create(ROOT, b"d", NodeKind::Directory).unwrap();
    for i in 0..400u32 {
        let name = format!("f{i}");
        let ino = rig.create(dir, name.as_bytes(), NodeKind::Regular).unwrap();
        rig.write(ino, 0, &pattern(i, 1500 + (i as usize % 7) * 400))
            .unwrap();
        if i >= 5 {
            rig.unlink(dir, format!("f{}", i - 5).as_bytes()).unwrap();
        }
        rig.commit();
    }

    // Where each commit block went, and each emptying of the log.
    let mut wraps = 0;
    let mut checkpoints = 0;
    let mut last = 0;
    for event in rig.dev.events.borrow().iter() {
        let Event::Write(offset, bytes) = event else {
            continue;
        };
        let Some(index) = log.index_of(*offset) else {
            continue;
        };
        if index == 0 && be32(bytes, 0x1C) == 0 {
            checkpoints += 1;
        } else if be32(bytes, 0) == MAGIC && be32(bytes, 4) == COMMIT {
            if index < last {
                wraps += 1;
            }
            last = index;
        }
    }
    assert!(wraps >= 3, "the log wrapped {wraps} times");
    // The mount empties the log once too.
    assert!(checkpoints > 3, "{checkpoints} superblocks of an empty log");

    cut_everywhere(&base, &rig, &mut Rng(23), 25);
    rig.finish();
}

/// The blocks of `ino`'s data, or of its directory entries.
fn blocks_of(fs: &Filesystem<Mem>, ino: u32) -> BTreeSet<u64> {
    let inode = fs.inode(ino).unwrap();
    let bs = fs.block_size() as u64;
    (0..inode.size.div_ceil(bs))
        .filter_map(|logical| fs.map(&inode, logical).unwrap().physical)
        .collect()
}

#[test]
fn a_same_second_rename_does_not_log_an_unchanged_superblock() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    rig.create(ROOT, b"a", NodeKind::Regular).unwrap();
    rig.commit();
    let mut rename = |from: &[u8], to: &[u8], same_second: bool| {
        if same_second {
            rig.clock -= 1;
        }
        rig.rename(ROOT, from, ROOT, to, ext4::Rename::Replace)
            .unwrap();
        let start = rig.dev.events.borrow().len();
        rig.commit();
        rig.dev.events.borrow()[start..]
            .iter()
            .filter(|event| matches!(event, Event::Write(..)))
            .count()
    };
    let repeated = rename(b"a", b"b", true);
    let later = rename(b"b", b"a", false);
    assert_eq!(repeated + 1, later);
    rig.finish();
}

#[test]
fn a_revoke_keeps_old_metadata_off_reused_blocks() {
    let base = ext4_image(32 * MIB, &[]);
    let mut rig = Rig::mount(base.clone());
    let dir = rig.create(ROOT, b"d", NodeKind::Directory).unwrap();
    let names: Vec<String> = (0..300).map(|i| format!("{i:0>100}")).collect();
    for name in &names {
        rig.create(dir, name.as_bytes(), NodeKind::Regular).unwrap();
    }
    rig.commit();
    let dir_blocks = blocks_of(&rig.fs, dir);
    assert!(dir_blocks.len() >= 4, "the directory has {dir_blocks:?}");

    for name in &names {
        rig.unlink(dir, name.as_bytes()).unwrap();
    }
    rig.rmdir(ROOT, b"d").unwrap();
    let freeing = rig.fs.running_sequence().unwrap();
    rig.commit();

    let file = rig.create(ROOT, b"f", NodeKind::Regular).unwrap();
    rig.write(file, 0, &pattern(9, 2 * MIB as usize)).unwrap();
    rig.commit();
    let reused: Vec<u64> = blocks_of(&rig.fs, file)
        .intersection(&dir_blocks)
        .copied()
        .collect();
    assert!(!reused.is_empty(), "the file reused none of {dir_blocks:?}");

    // The freeing transaction revoked the directory's blocks.
    let image = rig.dev.bytes();
    let log = Log::of(&image, 4096);
    let mut revoked = BTreeSet::new();
    for record in log.records(&image) {
        if record.kind == REVOKE && record.sequence == freeing {
            let block = log.block(&image, record.index);
            let used = be32(block, 12) as usize;
            for at in (16..used).step_by(8) {
                revoked.insert((be32(block, at) as u64) << 32 | be32(block, at + 4) as u64);
            }
        }
    }
    assert!(
        dir_blocks.is_subset(&revoked),
        "revoked {revoked:?}, not all of {dir_blocks:?}"
    );

    // The log still holds the directory's copies: the cut after the last
    // commit replays them all but for the revoked.
    let upto = rig.dev.events.borrow().len();
    let mut rng = Rng(31);
    cut_at(&base, &rig, upto, &mut rng);
    let replayed = e2fsck_replay(&image);
    let fs = Filesystem::open(Mem::new(replayed), Options { read_only: true }).unwrap();
    assert_eq!(Model::read(&fs).nodes, rig.model.nodes);
    let dev = Mem::new(image);
    let fs = Filesystem::mount(dev, rw::at(1_800_000_000)).unwrap();
    assert_eq!(Model::read(&fs).nodes, rig.model.nodes);
    cut_everywhere(&base, &rig, &mut rng, 15);
    // Unmount checkpoints: it must not write the copies either.
    rig.finish();
}

#[test]
fn changes_go_on_while_a_commit_is_written() {
    let base = ext4_image(32 * MIB, &[]);
    let mut rig = Rig::mount(base.clone());
    let a = rig.create(ROOT, b"a", NodeKind::Regular).unwrap();
    rig.write(a, 0, &pattern(1, 200_000)).unwrap();
    rig.create(ROOT, b"b", NodeKind::Regular).unwrap();
    rig.commit();
    let a_blocks = blocks_of(&rig.fs, a);

    // The first transaction frees a's blocks and makes c.
    rig.unlink(ROOT, b"a").unwrap();
    let c = rig.create(ROOT, b"c", NodeKind::Regular).unwrap();
    rig.write(c, 0, &pattern(2, 100_000)).unwrap();
    let before = rig.fs.committed_sequence().unwrap();
    let first = rig.fs.running_sequence().unwrap();
    let commit = rig.fs.prepare_commit().unwrap().unwrap();
    let first_model = rig.model.clone();
    assert_eq!(rig.fs.running_sequence(), Some(first + 1));
    assert_eq!(rig.fs.committed_sequence(), Some(before));
    assert!(
        matches!(rig.fs.prepare_commit(), Ok(None)),
        "a new running transaction holds nothing yet"
    );

    // The second goes on meanwhile, and reads see both.
    let d = rig.create(ROOT, b"d", NodeKind::Regular).unwrap();
    rig.write(d, 0, &pattern(3, 300_000)).unwrap();
    rig.rename(ROOT, b"b", ROOT, b"e", ext4::Rename::Replace)
        .unwrap();
    rig.check_live();
    assert!(
        blocks_of(&rig.fs, d).is_disjoint(&a_blocks),
        "blocks freed by the committing transaction went to d"
    );
    assert_eq!(rig.fs.prepare_commit().err(), Some(Error::Invalid));
    assert_eq!(rig.fs.prepare_checkpoint().err(), Some(Error::Invalid));

    commit.write(&rig.dev).unwrap();
    rig.commits
        .push((rig.dev.events.borrow().len(), first_model));
    rig.fs.finish_commit(commit, Ok(())).unwrap();
    assert_eq!(rig.fs.committed_sequence(), Some(first));
    rig.check_live();
    rig.commit();

    // A checkpoint split the same way, with a change made during it.
    let checkpoint = rig.fs.prepare_checkpoint().unwrap().unwrap();
    rig.create(ROOT, b"h", NodeKind::Directory).unwrap();
    rig.check_live();
    checkpoint.write(&rig.dev).unwrap();
    rig.fs.finish_checkpoint(checkpoint, Ok(())).unwrap();
    assert_eq!(rig.fs.checkpoint_blocks(), 0);
    rig.check_live();
    rig.commit();

    let events = rig.dev.events.borrow().len();
    let mut rng = Rng(41);
    for upto in (0..=events).step_by(events / 30 + 1) {
        cut_at(&base, &rig, upto, &mut rng);
    }
    rig.finish();
}

/// A mount that replayed the log has nothing left to recover, though the disk
/// says so until the unmount.
#[test]
fn a_mount_after_a_crash_needs_no_recovery() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    rig.create(ROOT, b"file", NodeKind::Regular).unwrap();
    rig.commit();
    let image = rig.dev.bytes();
    let open = Filesystem::open(Mem::new(image.clone()), Options { read_only: true });
    assert!(open.unwrap().needs_recovery());
    let mut fs = Filesystem::mount(Mem::new(image), rig.now()).unwrap();
    assert!(!fs.needs_recovery());
    fs.unmount().unwrap();
    assert!(!fs.needs_recovery());
    rig.finish();
}

/// The first commit after an unmount marks the superblock in place as
/// needing recovery before the log holds it: Linux throws away a log
/// whose filesystem does not say so.
#[test]
fn a_commit_after_unmount_marks_the_disk_in_use() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    rig.fs.unmount().unwrap();
    let open = |image: Vec<u8>| Filesystem::open(Mem::new(image), Options { read_only: true });
    assert!(!open(rig.dev.bytes()).unwrap().needs_recovery());
    rig.create(ROOT, b"later", NodeKind::Regular).unwrap();
    rig.commit();
    assert!(open(rig.dev.bytes()).unwrap().needs_recovery());
    rig.finish();
}
