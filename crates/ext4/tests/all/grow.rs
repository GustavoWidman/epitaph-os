//! Growing a mounted filesystem, against `e2fsck` and against what `resize2fs`
//! makes of the same image. The disk past the end of the filesystem holds
//! junk, which nothing may take for more than that.

use crate::rw;

use std::collections::BTreeSet;

use ext4::{Error, Filesystem, NodeKind, Options};
use rw::churn::{churn, Rng};
use rw::cut::matches;
use rw::{assert_clean, crashed, e2fsck_replay, mkfs, Mem, Rig};

const ROOT: u32 = 2;
const MIB: u64 = 1 << 20;

/// `image` on a disk of `size` bytes.
fn on_larger_disk(mut image: Vec<u8>, size: u64) -> Vec<u8> {
    image.resize(size as usize, 0xff);
    image
}

/// Takes the next step to `blocks` blocks, if there is one.
fn step(rig: &mut Rig, blocks: u64) -> Result<bool, Error> {
    let Some(step) = rig.fs.next_growth(blocks)? else {
        return Ok(false);
    };
    step.write(&rig.dev)?;
    rig.fs.grow(&step)?;
    assert_eq!(rig.fs.stats().blocks, step.size());
    Ok(true)
}

fn write_backups(rig: &mut Rig, since: u64) {
    let mut backups = rig.fs.backups_since(since);
    while rig.fs.update_backups(&mut backups).unwrap() {
        rig.maybe_commit();
    }
}

/// Grows the filesystem to `size` bytes and calls `between` after each step.
fn grow(rig: &mut Rig, size: u64, mut between: impl FnMut(&mut Rig, usize)) -> usize {
    let blocks = size / u64::from(rig.fs.block_size());
    let since = rig.fs.stats().blocks;
    let mut steps = 0;
    while step(rig, blocks).unwrap() {
        steps += 1;
        between(rig, steps);
        rig.maybe_commit();
    }
    write_backups(rig, since);
    steps
}

/// The lines of `dumpe2fs -h` about sizes.
fn sizes(image: &[u8]) -> Vec<String> {
    const ABOUT: [&str; 7] = [
        "Filesystem features",
        "Inode count",
        "Block count",
        "Free blocks",
        "Free inodes",
        "Reserved GDT blocks",
        "First meta block group",
    ];
    let said = rw::debugfs(image, "show_super_stats -h");
    let is_about = |line: &&str| ABOUT.iter().any(|about| line.starts_with(about));
    said.lines().filter(is_about).map(str::to_owned).collect()
}

/// An image of `from` bytes with `args`, and the features `extra` beside those
/// of [`rw::EXT4`].
fn image_of(from: u64, args: &[&str], extra: &str) -> Vec<u8> {
    let features = format!("none,{}{extra}", rw::EXT4);
    let mut all = vec!["-O", &features];
    all.extend(args);
    mkfs(from, &all)
}

/// Grows an image in two calls while files come and go, and compares it with
/// what `resize2fs` makes of the image.
fn grows_like_resize2fs(image: Vec<u8>, sizes_to: [u64; 2]) {
    let [first, last] = sizes_to;
    let linux_image = rw::grow(&rw::grow(&image, first), last);
    let mut rig = Rig::mount(on_larger_disk(image, last));
    churn(&mut rig, 1, 200, 20_000);
    let mut seed = 2;
    for size in sizes_to {
        let steps = grow(&mut rig, size, |rig, _| {
            churn(rig, seed, 40, 20_000);
            seed += 1;
        });
        assert_ne!(steps, 0);
        churn(&mut rig, seed, 200, 20_000);
        rig.check_live();
        rig.commit();
    }
    let blocks = last / u64::from(rig.fs.block_size());
    assert!(!step(&mut rig, blocks).unwrap());
    let image = rig.finish();
    // Files took some of them.
    let is_free = |line: &String| line.starts_with("Free");
    let (mut own, mut linux) = (sizes(&image), sizes(&linux_image));
    own.retain(|line| !is_free(line));
    linux.retain(|line| !is_free(line));
    assert_eq!(own, linux);
    let stats = |image: &[u8]| {
        let fs = Filesystem::open(Mem::new(image.to_vec()), Options { read_only: true });
        fs.unwrap().stats()
    };
    let grown = stats(&image);
    // Each step rounds up.
    let reserved = stats(&linux_image).reserved_blocks;
    assert!((reserved..reserved + 20).contains(&grown.reserved_blocks));
    let overhead = u32::from_le_bytes(image[1024 + 0x248..][..4].try_into().unwrap());
    assert_eq!(grown.own_blocks, u64::from(overhead));
    // It is a filesystem like any other.
    let mut rig = Rig::mount(image);
    churn(&mut rig, seed + 1, 300, 20_000);
    rig.finish();
}

#[test]
fn the_defaults_of_mke2fs() {
    let image = image_of(100 * MIB, &["-b", "4096", "-I", "256"], "");
    grows_like_resize2fs(image, [150 * MIB, 700 * MIB]);
}

/// 1 KiB blocks and groups of 1024 of them: 16 to a descriptor block, which
/// are used up again and again.
const SMALL: [&str; 6] = ["-b", "1024", "-g", "1024", "-N", "1024"];

#[test]
fn many_small_groups_take_reserved_descriptor_blocks() {
    let image = image_of(16 * MIB - 300 * 1024, &SMALL, "");
    grows_like_resize2fs(image, [40 * MIB + 77 * 1024, 100 * MIB]);
}

#[test]
fn descriptors_in_their_meta_groups() {
    let image = image_of(20 * MIB, &SMALL, ",meta_bg,^resize_inode");
    grows_like_resize2fs(image, [36 * MIB, 90 * MIB]);
}

#[test]
fn groups_that_have_their_own_tables() {
    let image = image_of(20 * MIB, &SMALL, ",^flex_bg");
    grows_like_resize2fs(image, [31 * MIB, 90 * MIB]);
}

#[test]
fn descriptors_of_32_bytes_with_other_checksums() {
    let features = "none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,flex_bg,\
                    sparse_super,large_file,uninit_bg";
    let mut args = SMALL.to_vec();
    args.extend(["-O", features]);
    grows_like_resize2fs(mkfs(20 * MIB, &args), [31 * MIB, 90 * MIB]);
}

#[test]
fn without_checksums_the_new_tables_are_zeroed() {
    let features = "none,has_journal,resize_inode,filetype,extent,flex_bg,sparse_super";
    let mut args = SMALL.to_vec();
    args.extend(["-O", features]);
    grows_like_resize2fs(mkfs(20 * MIB, &args), [31 * MIB, 90 * MIB]);
}

#[test]
fn a_superblock_in_each_group() {
    let image = image_of(10 * MIB, &SMALL, ",^sparse_super,^resize_inode");
    // A block describes 16 groups, and there is none for more.
    grows_like_resize2fs(image, [12 * MIB, 16 * MIB]);
}

/// The block of a table that gets its first inode has nothing but zeros behind
/// it, for others that take what they find there for inodes.
#[test]
fn a_new_block_of_inodes_holds_no_junk() {
    let image = image_of(16 * MIB, &SMALL, "");
    let mut rig = Rig::mount(on_larger_disk(image, 24 * MIB));
    let old = rig.fs.stats().inodes;
    grow(&mut rig, 24 * MIB, |_, _| ());
    let mut new = 0;
    for name in 0.. {
        new = rig
            .create(ROOT, format!("{name}").as_bytes(), NodeKind::Regular)
            .unwrap();
        rig.maybe_commit();
        if new > old {
            break;
        }
    }
    let image = rig.finish();
    let said = rw::debugfs(&image, &format!("imap <{}>", new + 1));
    let place = said.split_once("located at block ");
    let place = place.and_then(|(_, at)| at.trim().split_once(", offset 0x"));
    let (block, offset) = place.unwrap_or_else(|| panic!("no place of an inode: {said}"));
    let at = block.parse::<usize>().unwrap() * 1024 + usize::from_str_radix(offset, 16).unwrap();
    let rest = &image[at..at.next_multiple_of(1024)];
    assert!(!rest.is_empty() && rest.iter().all(|&byte| byte == 0));
}

/// Every inode of the new groups serves, though their tables hold junk, and
/// nothing finds one that was never made.
#[test]
fn new_inodes_in_tables_nobody_wrote() {
    let image = image_of(16 * MIB, &SMALL, "");
    let mut rig = Rig::mount(on_larger_disk(image, 24 * MIB));
    let old = rig.fs.stats().inodes;
    grow(&mut rig, 24 * MIB, |_, _| ());
    let inodes = rig.fs.stats().inodes;
    assert!(inodes > old);
    for ino in old + 1..=inodes {
        assert_eq!(rig.fs.inode_made_with(ino, u32::MAX), Ok(None), "{ino}");
        assert!(rig.fs.unlinked_inode(ino).is_err());
    }
    for name in 0.. {
        match rig.create(ROOT, format!("{name}").as_bytes(), NodeKind::Regular) {
            Ok(ino) if ino > old && ino < inodes => {
                // The one behind it in the same block.
                assert_eq!(rig.fs.inode_made_with(ino + 1, u32::MAX), Ok(None));
            }
            Ok(_) => {}
            Err(Error::NoSpace) => break,
            Err(err) => panic!("{err}"),
        }
        rig.maybe_commit();
    }
    assert_eq!(rig.fs.stats().free_inodes, 0);
    rig.check_live();
    rig.finish();
}

/// The power goes at `cuts` points of the growth of `image` to `last` bytes,
/// beside which files are written. A filesystem of one of the sizes in between
/// is there afterwards, and grows the rest of the way.
fn cut_everywhere(image: Vec<u8>, last: u64, cuts: usize) {
    let base = on_larger_disk(image, last);
    let mut rig = Rig::mount(base.clone());
    let blocks = last / u64::from(rig.fs.block_size());
    let mut seen = vec![rig.fs.stats().blocks];
    grow(&mut rig, last, |rig, steps| {
        churn(rig, steps as u64, 10, 10_000);
        rig.commit();
        seen.push(rig.fs.stats().blocks);
    });
    rig.fs.unmount().unwrap();
    let events = rig.dev.events.borrow();
    rig.commits.push((events.len(), rig.model.clone()));
    let mut rng = Rng(5);
    let mut found = BTreeSet::new();
    for upto in (0..=events.len()).step_by(events.len() / cuts) {
        let odds = rng.below(4);
        let image = crashed(&base, &events, upto, &mut || rng.below(4) < odds);
        assert_clean(&e2fsck_replay(&image));
        let mut after = Rig::mount(image);
        let (durable, next) = rw::cut::window(&rig.commits, upto);
        assert!(matches(&after.model, durable, next), "after event {upto}");
        let size = after.fs.stats().blocks;
        assert!(seen.contains(&size), "{size} blocks after event {upto}");
        found.insert(size);
        grow(&mut after, last, |_, _| ());
        assert_eq!(after.fs.stats().blocks, blocks);
        after.finish();
    }
    assert!(found.len() >= seen.len().min(4), "{found:?} of {seen:?}");
}

#[test]
#[ignore = "takes long"]
fn long_power_cuts_between_reserved_descriptor_blocks() {
    let image = image_of(15 * MIB - 100 * 1024, &SMALL, "");
    cut_everywhere(image, 40 * MIB, 40);
}

#[test]
#[ignore = "takes long"]
fn long_power_cuts_between_meta_groups() {
    let image = image_of(15 * MIB - 100 * 1024, &SMALL, ",meta_bg,^resize_inode");
    cut_everywhere(image, 40 * MIB, 40);
}

/// The last group gets more free blocks than the old size leaves room for, so
/// the counts do not fit together before a replay.
#[test]
#[ignore = "takes long"]
fn long_power_cuts_while_the_last_group_grows() {
    let image = image_of(30 * MIB, &["-b", "4096", "-I", "256"], "");
    cut_everywhere(image, 120 * MIB, 25);
}

/// What cannot be done is refused before the first step.
#[test]
fn refusals() {
    let blocks = |mib: u64| mib * 1024;
    let refused = |args: &[&str], extra: &str, to: u64| {
        let mut all = SMALL.to_vec();
        all.extend(args);
        let image = image_of(16 * MIB, &all, extra);
        let mut rig = Rig::mount(image);
        let step = step(&mut rig, to);
        rig.finish();
        step.unwrap_err()
    };
    assert_eq!(refused(&[], "", blocks(15)), Error::Invalid);
    let kept = ["-E", "resize=33000"];
    for (args, extra, to) in [
        (&[][..], ",sparse_super2,^resize_inode", blocks(20)),
        (&[], ",^resize_inode", blocks(20)),
        (&kept, "", blocks(1024)),
    ] {
        let err = refused(args, extra, to);
        assert!(matches!(err, Error::Unsupported(_)), "{extra}: {err}");
    }
    // Up to the last descriptor there is room for.
    let mut args = SMALL.to_vec();
    args.extend(kept);
    let mut rig = Rig::mount(on_larger_disk(image_of(16 * MIB, &args, ""), 80 * MIB));
    let far = (17..80)
        .rev()
        .find(|&mib| rig.fs.next_growth(blocks(mib)).is_ok());
    let far = far.unwrap();
    assert!(far < 79);
    grow(&mut rig, far * MIB, |_, _| ());
    rig.finish();
}

/// A last group that has no room for its own tables is left out.
#[test]
fn a_short_last_group_is_left_out() {
    let image = image_of(16 * MIB, &SMALL, "");
    let mut rig = Rig::mount(on_larger_disk(image, 20 * MIB));
    let full = 1 + 18 * 1024;
    grow(&mut rig, (full + 5) * 1024, |_, _| ());
    assert_eq!(rig.fs.stats().blocks, full);
    let image = rig.finish();
    let fs = Filesystem::open(Mem::new(image), Options { read_only: true }).unwrap();
    assert_eq!(fs.stats().blocks, full);
}
