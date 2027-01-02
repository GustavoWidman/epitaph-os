//! Discarding free blocks. The device leaves junk in what it discards, so
//! a block that still matters shows.

use crate::rw;

use ext4::{Error, Filesystem, NodeKind, Options, Trimming};
use rw::churn::{churn, Rng};
use rw::cut::cut_everywhere;
use rw::{ext4_image, pattern, Mem, Node, Rig};

const MIB: u64 = 1 << 20;
const BLOCK: u64 = 4096;

/// Trims all of the filesystem and returns the bytes discarded.
fn trim(rig: &mut Rig, shortest: u64) -> u64 {
    let trimming = rig.fs.trim(0, u64::MAX, shortest, 512).unwrap();
    go_on(rig, trimming.expect("a range to trim"))
}

fn go_on(rig: &mut Rig, mut trimming: Trimming) -> u64 {
    while step(rig, &mut trimming) {}
    trimming.trimmed() * u64::from(rig.fs.block_size())
}

fn step(rig: &mut Rig, trimming: &mut Trimming) -> bool {
    let Some(trim) = rig.fs.prepare_trim(trimming).unwrap() else {
        return false;
    };
    let written = trim.write(&rig.dev);
    rig.fs.finish_trim(trimming, trim, written).unwrap();
    true
}

fn file(rig: &mut Rig, name: &str, len: u64) -> u32 {
    let ino = rig.create(2, name.as_bytes(), NodeKind::Regular).unwrap();
    rig.write(ino, 0, &pattern(ino, len as usize)).unwrap();
    ino
}

/// Every free block goes, in groups whose bitmap was never written too, and
/// nothing else does.
#[test]
fn trims_every_free_block_once() {
    let mut rig = Rig::mount(ext4_image(300 * MIB, &[]));
    for n in 0..20 {
        file(&mut rig, &format!("f{n}"), 100_000);
    }
    for n in (0..20).step_by(2) {
        rig.unlink(2, format!("f{n}").as_bytes()).unwrap();
    }
    rig.commit();
    let free = rig.fs.stats().free_blocks * BLOCK;
    assert_eq!(trim(&mut rig, 0), free);
    assert_eq!(rig.fs.stats().free_blocks * BLOCK, free);
    rig.check_live();
    assert_eq!(trim(&mut rig, 0), 0, "nothing was freed since");

    let one = file(&mut rig, "one", 5 * BLOCK);
    rig.commit();
    assert_eq!(trim(&mut rig, 0), 0, "taking blocks leaves none to trim");
    rig.unlink(2, b"one").unwrap();
    rig.commit();
    assert!(!rig.model.nodes.contains_key(&one));
    let again = trim(&mut rig, 0);
    assert!((5 * BLOCK..=128 * MIB).contains(&again), "{again}");
    rig.finish();
}

/// A shorter minimum looks at a group again, a longer one does not.
#[test]
fn remembers_the_shortest_run_it_looked_for() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    for n in 0..64 {
        file(&mut rig, &format!("f{n}"), BLOCK);
    }
    rig.commit();
    for n in (0..64).step_by(2) {
        rig.unlink(2, format!("f{n}").as_bytes()).unwrap();
    }
    rig.commit();
    let free = rig.fs.stats().free_blocks * BLOCK;
    let long = trim(&mut rig, 4 * BLOCK);
    assert!(long < free, "{long} of {free}");
    assert_eq!(trim(&mut rig, 8 * BLOCK), 0);
    assert_eq!(trim(&mut rig, 0), free);
    assert_eq!(trim(&mut rig, 4 * BLOCK), 0);
    rig.finish();
}

/// What a transaction freed stays as it is until it has committed.
#[test]
fn leaves_what_is_not_committed() {
    let base = ext4_image(16 * MIB, &[]);
    let mut rig = Rig::mount(base.clone());
    file(&mut rig, "old", MIB);
    rig.commit();
    let before = rig.fs.stats().free_blocks;
    rig.unlink(2, b"old").unwrap();
    assert_eq!(trim(&mut rig, 0), before * BLOCK);
    rig.dev.events.borrow_mut().push(rw::Event::Flush);
    cut_everywhere(&base, &rig, &mut Rng(3), 10);
    let end = rig.dev.events.borrow().len();
    rw::cut::cut_at(&base, &rig, end, &mut Rng(3));
    rig.commit();
    assert!(trim(&mut rig, 0) >= MIB);
    rig.finish();
}

/// Changes go on while the device discards, and take none of those blocks.
#[test]
fn nobody_takes_blocks_on_their_way() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    let free = rig.fs.stats().free_blocks;
    let mut trimming = rig.fs.trim(0, u64::MAX, 0, 0).unwrap().unwrap();
    let trim = rig.fs.prepare_trim(&mut trimming).unwrap().unwrap();
    assert_eq!(trim.blocks(), free);
    let stats = rig.fs.stats();
    assert_eq!((stats.free_blocks, stats.uncommitted_blocks), (free, free));
    let ino = rig.create(2, b"new", NodeKind::Regular).unwrap();
    let full = rig.fs.allocate_unwritten(ino, 0, 1);
    assert!(matches!(full, Err(Error::NoSpace)), "{full:?}");
    assert!(matches!(rig.fs.prepare_commit(), Err(Error::Invalid)));
    assert!(matches!(rig.fs.prepare_checkpoint(), Err(Error::Invalid)));

    let written = trim.write(&rig.dev);
    rig.fs.finish_trim(&mut trimming, trim, written).unwrap();
    assert_eq!(rig.fs.stats().uncommitted_blocks, 0);
    rig.write(ino, 0, &pattern(1, 50_000)).unwrap();
    rig.check_live();
    rig.finish();
}

/// A group that lost blocks to a commit in the middle of its trim is worth
/// another, and so is one whose discards failed.
#[test]
fn a_group_changed_or_failed_meanwhile_goes_again() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let names: Vec<String> = (0..1200).map(|n| format!("f{n}")).collect();
    for name in &names {
        file(&mut rig, name, BLOCK);
        rig.maybe_commit();
    }
    for name in names.iter().step_by(2) {
        rig.unlink(2, name.as_bytes()).unwrap();
        rig.maybe_commit();
    }
    rig.commit();
    let mut trimming = rig.fs.trim(0, u64::MAX, 0, 0).unwrap().unwrap();
    assert!(step(&mut rig, &mut trimming));
    assert!(trimming.trimmed() < rig.fs.stats().free_blocks);
    rig.unlink(2, names[1].as_bytes()).unwrap();
    rig.commit();
    go_on(&mut rig, trimming);
    let free = rig.fs.stats().free_blocks * BLOCK;
    assert_eq!(trim(&mut rig, 0), free);

    rig.unlink(2, names[3].as_bytes()).unwrap();
    rig.commit();
    let now = rig.dev.events.borrow().len();
    *rig.dev.fail_at.borrow_mut() = Some(now);
    assert_eq!(trim(&mut rig, 0), 0, "a failed discard does not count");
    *rig.dev.fail_at.borrow_mut() = None;
    assert_eq!(trim(&mut rig, 0), free + BLOCK);
    rig.finish();
}

/// The range is in bytes of the filesystem and counts whole blocks.
#[test]
fn takes_a_range() {
    let mut rig = Rig::mount(ext4_image(300 * MIB, &[]));
    let size = 300 * MIB;
    let group = 128 * MIB;
    let range = |rig: &mut Rig, start, len, shortest, granularity| {
        let trimming = rig.fs.trim(start, len, shortest, granularity)?;
        Ok(trimming.map(|trimming| go_on(rig, trimming)))
    };
    for (start, len, shortest) in [
        (size, MIB, 0),
        (0, BLOCK - 1, 0),
        (0, u64::MAX, group + BLOCK),
        (u64::MAX, u64::MAX, 0),
    ] {
        let got: Result<_, Error> = range(&mut rig, start, len, shortest, 0);
        assert_eq!(got, Err(Error::Invalid), "{start} {len} {shortest}");
    }
    assert_eq!(range(&mut rig, 0, size, 0, 2 * group), Ok(None));
    assert_eq!(range(&mut rig, 0, BLOCK, 0, 0), Ok(None));
    // A run counts whole, past the end of the range too.
    let end = range(&mut rig, 2 * group + 8 * MIB, MIB, 0, 0).unwrap();
    assert_eq!(end, Some(size - 2 * group - 8 * MIB));
    // Only part of a group is not remembered as all of it.
    let last = range(&mut rig, 2 * group, u64::MAX, 0, 0).unwrap().unwrap();
    assert!(last > size - 2 * group - 8 * MIB, "{last}");
    assert_eq!(range(&mut rig, 2 * group, u64::MAX, 0, 0), Ok(Some(0)));
    rig.finish();
}

/// A damaged bitmap may call blocks free that a file has.
#[test]
fn a_damaged_bitmap_trims_nothing() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    file(&mut rig, "kept", MIB);
    let mut image = rig.finish();
    let stats = rw::debugfs(&image, "stats");
    let block: usize = stats
        .split("block bitmap at ")
        .nth(1)
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|number| number.parse().ok())
        .expect("where the bitmap is");
    image[block * BLOCK as usize..][..512].fill(0);
    let dev = Mem::new(image);
    let fs = Filesystem::open(dev, Options { read_only: true }).unwrap();
    let trimming = fs.trim(0, u64::MAX, 0, 0).unwrap().unwrap();
    let trim = fs.next_trim(&trimming);
    assert!(matches!(trim, Err(Error::Checksum(_))), "{trim:?}");
}

/// A filesystem that is only read has the same free blocks.
#[test]
fn a_reader_finds_the_same_blocks() {
    let mut rig = Rig::mount(ext4_image(300 * MIB, &[]));
    file(&mut rig, "kept", MIB);
    let image = rig.finish();
    let dev = Mem::new(image);
    let fs = Filesystem::open(dev.clone(), Options { read_only: true }).unwrap();
    let mut trimming = fs.trim(0, u64::MAX, 0, 0).unwrap().unwrap();
    while let Some(trim) = fs.next_trim(&trimming).unwrap() {
        trim.write(&dev).unwrap();
        trimming.pass(&trim, true);
    }
    assert_eq!(trimming.trimmed(), fs.stats().free_blocks);
    drop(fs);
    rw::assert_clean(&dev.bytes());
}

/// The power goes at any point of trims among random changes.
#[test]
#[ignore = "takes long"]
fn long_power_cuts_during_trims() {
    let features = format!("none,{}", rw::EXT4);
    let small = rw::mkfs(16 * MIB, &["-b", "1024", "-I", "256", "-O", &features]);
    for (seed, base) in [(1, ext4_image(32 * MIB, &[])), (2, small)] {
        let mut rig = Rig::mount(base.clone());
        let mut rng = Rng(seed + 40);
        for round in 0..20 {
            churn(&mut rig, seed * 100 + round, 25, 30_000);
            let mut trimming = rig.fs.trim(0, u64::MAX, 0, 0).unwrap().unwrap();
            while step(&mut rig, &mut trimming) {
                if rng.below(3) == 0 {
                    churn(&mut rig, rng.next(), 5, 10_000);
                }
            }
            rig.check_live();
        }
        rig.fs.unmount().unwrap();
        rig.commits
            .push((rig.dev.events.borrow().len(), rig.model.clone()));
        cut_everywhere(&base, &rig, &mut rng, 25);
        assert!(matches!(rig.model.nodes[&2], Node::Dir(_)));
    }
}
