//! Where the blocks of a file go when the free ones are in pieces.

use crate::rw;

use std::collections::{BTreeMap, BTreeSet};

use ext4::{Error, NodeKind, Run};
use rw::churn::Rng;
use rw::{ext4_image, mkfs, Rig, EXT4};

const MIB: u64 = 1 << 20;

fn file(rig: &mut Rig, name: &str) -> u32 {
    rig.create(2, name.as_bytes(), NodeKind::Regular).unwrap()
}

/// How many pieces `runs` are in.
fn pieces(runs: &[Run]) -> usize {
    let gaps = runs
        .windows(2)
        .filter(|pair| pair[0].physical + pair[0].len != pair[1].physical);
    gaps.count() + !runs.is_empty() as usize
}

/// Fills the filesystem but for `spare` blocks with one file.
fn fill(rig: &mut Rig, spare: u64) -> u32 {
    let ino = file(rig, "filler");
    let mut at = 0;
    while let Some(count) = rig.fs.stats().free_blocks.checked_sub(spare + 8) {
        if count == 0 {
            break;
        }
        rig.fs.allocate_unwritten(ino, at, count).unwrap();
        at += count;
    }
    ino
}

/// Frees `len` blocks of `ino` from logical block `first` on.
fn punch(rig: &mut Rig, ino: u32, first: u64, len: u64) {
    let block = u64::from(rig.fs.block_size());
    let now = rig.now();
    rig.fs.punch(ino, first * block, len * block, now).unwrap();
}

/// Frees `len` blocks of every `step` of `ino` up to logical block `end`. The
/// commits give its extent tree blocks to grow with.
fn punch_every(rig: &mut Rig, ino: u32, end: u64, step: u64, len: u64) {
    for (count, at) in (0..end).step_by(step as usize).enumerate() {
        punch(rig, ino, at, len);
        if count % 100 == 0 {
            rig.commit();
        }
    }
}

/// Fills the disk and frees one block of every two in its first half, and
/// one run of `run` blocks at three quarters.
fn in_pieces(rig: &mut Rig, run: u64) {
    let filler = fill(rig, 0);
    let blocks = rig.fs.stats().blocks;
    punch_every(rig, filler, blocks / 2, 2, 1);
    punch(rig, filler, blocks / 4 * 3, run);
    rig.commit();
}

#[test]
fn a_file_goes_where_it_fits() {
    let mut rig = Rig::mount(ext4_image(300 * MIB, &[]));
    in_pieces(&mut rig, 100);
    let ino = file(&mut rig, "file");
    let runs = rig.fs.allocate_unwritten(ino, 0, 64).unwrap();
    assert_eq!(pieces(&runs), 1, "{runs:?}");
    // The rest of the run does not hold it, but nothing is longer.
    let runs = rig.fs.allocate_unwritten(ino, 100, 64).unwrap();
    assert_eq!(runs[0].len, 36, "{runs:?}");
    rig.commit();
    rw::assert_clean(&rig.dev.bytes());
}

/// The run has room for what the caller asks for next, which stays free.
#[test]
fn blocks_ahead_count_but_stay_free() {
    let mut rig = Rig::mount(ext4_image(300 * MIB, &[]));
    let filler = fill(&mut rig, 0);
    punch(&mut rig, filler, 100, 20);
    punch(&mut rig, filler, 200, 200);
    rig.commit();
    let free = rig.fs.stats().free_blocks;
    let ino = file(&mut rig, "file");
    let first = rig
        .fs
        .allocate_ranges(ino, std::slice::from_ref(&(0..16)), 100)
        .unwrap();
    assert_eq!((pieces(&first), first[0].len), (1, 16));
    assert_eq!(rig.fs.stats().free_blocks, free - 16);
    let next = rig.fs.allocate_unwritten(ino, 16, 100).unwrap();
    assert_eq!((pieces(&next), next[0].len), (1, 100));
    assert_eq!(first[0].physical + 16, next[0].physical);
}

/// A file that grows by a block at a time goes on where it has room to.
#[test]
fn a_growing_file_goes_on_where_there_is_room() {
    let mut rig = Rig::mount(ext4_image(300 * MIB, &[]));
    in_pieces(&mut rig, 40);
    let ino = file(&mut rig, "file");
    let mut runs = Vec::new();
    for at in 0..17 {
        let free = rig.fs.stats().free_blocks;
        runs.extend(rig.fs.allocate_unwritten(ino, at, 1).unwrap());
        // The block, and at most one for the file's extent tree.
        assert!(free - rig.fs.stats().free_blocks <= 2, "block {at}");
        rig.commit();
    }
    assert_eq!(pieces(&runs), 2, "{runs:?}");
    // The first block of a file fills a gap.
    assert_ne!(runs[0].physical + 1, runs[1].physical);
    rw::assert_clean(&rig.dev.bytes());
}

/// Where the blocks of files are, and those freed that no file may get
/// before a commit has finished.
#[derive(Default)]
struct Blocks {
    mapped: BTreeMap<(u32, u64), u64>,
    /// Freed since the last commit began, and by that commit.
    freed: BTreeSet<u64>,
    committing: BTreeSet<u64>,
}

impl Blocks {
    fn take(&mut self, ino: u32, runs: &[Run]) {
        for run in runs {
            for at in 0..run.len {
                let block = run.physical + at;
                let early = self.freed.contains(&block) || self.committing.contains(&block);
                assert!(!run.fresh || !early, "{block} was free before its commit");
                self.mapped.insert((ino, run.logical + at), block);
            }
        }
    }

    fn free(&mut self, ino: u32, first: u64, len: u64) {
        for at in first..first + len {
            self.freed.extend(self.mapped.remove(&(ino, at)));
        }
    }

    fn begin(&mut self) {
        self.committing = std::mem::take(&mut self.freed);
    }
}

/// What the filesystem takes a group's longest run to be is never too low,
/// whatever took blocks and gave them back, and nobody gets blocks whose
/// release has not committed.
#[test]
fn the_search_knows_what_is_free() {
    let small = format!("none,{EXT4}");
    let small = ["-b", "1024", "-g", "1024", "-O", &small];
    let journaled = mkfs(24 * MIB, &small);
    let plain = mkfs(
        24 * MIB,
        &[&small[..], &["-O", "^has_journal,^orphan_file"]].concat(),
    );
    let mut known = 0;
    for (seed, image) in [(1, &journaled), (2, &journaled), (3, &plain)] {
        let mut rig = Rig::mount(image.clone());
        let mut rng = Rng(seed);
        let files: Vec<u32> = (0..12).map(|n| file(&mut rig, &format!("f{n}"))).collect();
        let mut commit = None;
        let mut trimming = None;
        let mut blocks = Blocks::default();
        for step in 0..3000 {
            let ino = files[rng.below(12) as usize];
            match rng.below(16) {
                0..=7 => {
                    let ranges = rng.below(3000);
                    let range = ranges..ranges + 1 + rng.below(400);
                    let ahead = rng.below(2) * rng.below(600);
                    match rig.fs.allocate_ranges(ino, &[range], ahead) {
                        Ok(runs) => blocks.take(ino, &runs),
                        Err(Error::NoSpace) => {
                            let runs = rig.fs.longest_runs().unwrap();
                            let left = runs.iter().any(|&(_, longest)| longest > 0);
                            assert!(!left, "step {step}: no space, but {runs:?}");
                        }
                        Err(err) => panic!("step {step}: {err}"),
                    }
                }
                8..=11 => {
                    let (first, len) = (rng.below(3000), 1 + rng.below(300));
                    punch(&mut rig, ino, first, len);
                    blocks.free(ino, first, len);
                }
                12 | 13 if commit.is_none() && trimming.is_none() => {
                    commit = rig.fs.prepare_commit().unwrap();
                    blocks.begin();
                }
                14 if commit.is_none() && trimming.is_none() => {
                    let from = rng.below(24) * MIB;
                    if let Some(mut steps) = rig.fs.trim(from, MIB, 0, 512).unwrap() {
                        let trim = rig.fs.prepare_trim(&mut steps).unwrap();
                        trimming = trim.map(|trim| (steps, trim));
                    }
                }
                _ => {
                    if let Some(commit) = commit.take() {
                        let written = commit.write(&rig.dev);
                        rig.fs.finish_commit(commit, written).unwrap();
                        blocks.committing.clear();
                    }
                    if let Some((mut steps, trim)) = trimming.take() {
                        let written = trim.write(&rig.dev);
                        rig.fs.finish_trim(&mut steps, trim, written).unwrap();
                    }
                }
            }
            if rig.fs.pending_blocks() > rig.fs.transaction_limit() && commit.is_none() {
                if let Some((mut steps, trim)) = trimming.take() {
                    rig.fs.finish_trim(&mut steps, trim, Ok(())).unwrap();
                }
                rig.fs.commit().unwrap();
                blocks.freed.clear();
            }
            for (group, (bound, longest)) in rig.fs.longest_runs().unwrap().iter().enumerate() {
                assert!(
                    bound >= longest,
                    "step {step}: group {group} has a run of {longest}, not {bound}"
                );
                known += (*bound != u32::MAX) as usize;
            }
        }
        if let Some(commit) = commit.take() {
            let written = commit.write(&rig.dev);
            rig.fs.finish_commit(commit, written).unwrap();
        }
        if let Some((mut steps, trim)) = trimming.take() {
            rig.fs.finish_trim(&mut steps, trim, Ok(())).unwrap();
        }
        rig.fs.commit().unwrap();
        rig.fs.unmount().unwrap();
        rw::assert_clean(&rig.dev.bytes());
    }
    assert!(known > 10_000, "the search learned of {known} groups");
}

/// One search reads a few bitmaps from the disk, not all of them.
#[test]
fn a_search_reads_few_bitmaps() {
    let apart = format!("none,{EXT4},^flex_bg");
    let image = mkfs(64 * MIB, &["-b", "1024", "-g", "1024", "-O", &apart]);
    let mut rig = Rig::mount(image);
    let filler = fill(&mut rig, 0);
    let blocks = rig.fs.stats().blocks;
    punch_every(&mut rig, filler, blocks / 8 * 7, 8, 5);
    let ino = file(&mut rig, "file");
    rig.commit();
    rig.fs.unmount().unwrap();
    let mut rig = Rig::mount(rig.dev.bytes());
    let pages = rig.dev.bytes().len() as u64 / 4096;
    rig.dev.cold.borrow_mut().extend(0..pages);
    // No run has more than 5 blocks. A block alone takes no search.
    let runs = rig.fs.allocate_unwritten(ino, 0, 6).unwrap();
    assert_eq!(runs.len(), 2, "{runs:?}");
    // The file's inode and the descriptors are on a few pages of their own.
    let read = pages as usize - rig.dev.cold.borrow().len();
    assert!((4..=10).contains(&read), "the search read {read} pages");
}

/// The extents in an inode say the same as the tree that they are the root
/// of, until the tree is deeper than the inode.
#[test]
fn an_inode_knows_its_first_extents() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    let ino = file(&mut rig, "file");
    for (extents, at) in (0..5).map(|i| (i + 1, 10 * i)) {
        rig.fs.allocate_unwritten(ino, at, 4).unwrap();
        if at == 10 {
            let now = rig.now();
            let bs = u64::from(rig.fs.block_size());
            rig.fs
                .written(ino, at, 2, (at + 2) * bs, Some(now))
                .unwrap();
        }
        let inode = rig.fs.inode(ino).unwrap();
        let mut known = 0;
        for block in 0..60 {
            let (mapping, unwritten) = rig.fs.allocation(&inode, block).unwrap();
            let holds = |run: &Run| (run.logical..run.logical + run.len).contains(&block);
            let all = inode.extents(&rig.fs.data_blocks());
            let Some(run) = all.and_then(|mut all| all.find(holds)) else {
                assert!(mapping.physical.is_none() || extents >= 4, "{block}");
                continue;
            };
            known += 1;
            assert_eq!(Some(run.physical + block - run.logical), mapping.physical);
            assert_eq!(run.logical + run.len - block, mapping.len, "{block}");
            assert_eq!(run.unwritten, unwritten, "{block}");
        }
        // The second is in two halves, only one of them written.
        let fits = extents <= 3;
        assert_eq!(known, if fits { 4 * extents } else { 0 }, "{extents}");
    }
}
