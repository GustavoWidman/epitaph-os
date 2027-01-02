//! What the superblock says of the filesystem's state, by which `e2fsck`
//! knows whether to look at all of it.

use crate::common;
use crate::rw;

use std::process::Command;

use common::{le32, patch_superblock};
use ext4::{Error, Fault, Faults, Filesystem, NodeKind, OnError};
use rw::{at, debugfs, fsck, mkfs, Mem, Rig, TempFile};

const MIB: u64 = 1 << 20;
/// Where `s_state` is on the disk, its bit for a filesystem that was unmounted
/// and the one for errors.
const STATE_AT: usize = 1024 + 0x3A;
const VALID_FS: u8 = 1;
const ERROR_FS: u8 = 2;

fn is_whole(rig: &Rig) -> bool {
    rig.dev.bytes()[STATE_AT] & VALID_FS != 0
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

/// Linux writes into the journal why it stopped, for the next mount to put
/// into the superblock.
#[test]
fn an_error_in_the_journal_is_for_e2fsck() {
    let mut image = rw::ext4_image(16 * MIB, &[]);
    let journal = rw::journal_blocks(&image)[0] as usize * 4096;
    let error = journal + 0x20..journal + 0x24;
    let sum = journal + 0xFC..journal + 0x100;
    image[error.clone()].copy_from_slice(&5i32.to_be_bytes());
    if le32(&image, journal + 0x28) != 0 {
        image[sum.clone()].fill(0);
        let crc = common::crc32c(!0, &image[journal..journal + 1024]);
        image[sum].copy_from_slice(&crc.to_be_bytes());
    }
    let dev = Mem::new(image);
    let mut fs = Filesystem::mount(dev.clone(), at(1_800_000_000)).unwrap();
    fs.unmount().unwrap();
    let mut image = dev.bytes();
    assert_eq!(image[STATE_AT] & ERROR_FS, ERROR_FS);
    assert_eq!(image[error], [0; 4]);

    // It is told once.
    patch_superblock(&mut image, |sb| sb[STATE_AT - 1024] &= !ERROR_FS);
    let mut rig = Rig::mount(image);
    rig.fs.unmount().unwrap();
    let image = rig.dev.bytes();
    assert_eq!(image[STATE_AT] & ERROR_FS, 0);
    assert!(fsck(&image).0);
}

/// Where the superblock counts the faults that were found.
const COUNT_AT: usize = 0x194;

/// Runs `tool` on a copy of `image`, and returns it with what the tool said.
fn run(tool: &str, args: &[&str], image: &[u8]) -> (Vec<u8>, String) {
    let file = TempFile::new(tool);
    std::fs::write(&file.0, image).expect("write the image");
    let out = Command::new(tool).args(args).arg(&file.0).output();
    let out = out.expect("the tool runs (it ships in the dev shell)");
    let image = std::fs::read(&file.0).expect("read the image");
    (image, String::from_utf8_lossy(&out.stdout).into_owned())
}

/// What `dumpe2fs` says of the superblock's `field`.
fn told(image: &[u8], field: &str) -> Option<String> {
    let (_, about) = run("dumpe2fs", &["-h"], image);
    let mut lines = about.lines().filter_map(|line| line.split_once(':'));
    let line = lines.find(|(name, _)| *name == field);
    line.map(|(_, what)| what.trim().to_string())
}

fn faults(found: &[Fault]) -> Faults {
    let mut faults = Faults::new();
    found.iter().for_each(|&fault| faults.add(fault));
    faults
}

fn fault(err: Error, ino: u32, sec: i64) -> Fault {
    Fault {
        ino,
        ..Fault::new(err, at(sec))
    }
}

/// Damage that was found goes with a commit that has nothing else, and
/// `e2fsck` looks at a filesystem that it would pass over.
#[test]
fn the_superblock_tells_of_damage_that_was_found() {
    let mut rig = Rig::mount(rw::ext4_image(16 * MIB, &[]));
    rig.commit();
    let before = rig.dev.events.borrow().len();
    rig.fs.tell_faults(&Faults::new()).unwrap();
    rig.commit();
    assert_eq!(rig.dev.events.borrow().len(), before);

    let extents = fault(Error::Corrupt("extent header"), 12, 1_700_000_300);
    let inode = fault(Error::Checksum("inode"), 13, (1 << 32) + 5);
    rig.fs.tell_faults(&faults(&[extents, inode])).unwrap();
    rig.commit();
    rig.fs.unmount().unwrap();
    let image = rig.dev.bytes();
    let field = |name: &str| told(&image, name);
    assert_eq!(
        field("Filesystem state").as_deref(),
        Some("clean with errors")
    );
    assert_eq!(field("FS Error count").as_deref(), Some("2"));
    assert_eq!(
        field("First error function").as_deref(),
        Some("extent header")
    );
    assert_eq!(field("First error inode #").as_deref(), Some("12"));
    assert_eq!(field("First error err").as_deref(), Some("EFSCORRUPTED"));
    assert_eq!(le32(&image, 1024 + 0x198), 1_700_000_300);
    assert_eq!(field("Last error function").as_deref(), Some("inode"));
    assert_eq!(field("Last error inode #").as_deref(), Some("13"));
    assert_eq!(field("Last error err").as_deref(), Some("EFSBADCRC"));
    assert_eq!((le32(&image, 1024 + 0x1CC), image[1024 + 0x279]), (5, 1));

    // The first stays, for as long as `e2fsck` has not looked.
    let mut rig = Rig::mount(image);
    let read = fault(Error::Io, 14, 1_700_000_400);
    rig.fs.tell_faults(&faults(&[read])).unwrap();
    rig.fs.unmount().unwrap();
    let image = rig.dev.bytes();
    let field = |name: &str| told(&image, name);
    assert_eq!(field("FS Error count").as_deref(), Some("3"));
    assert_eq!(field("First error inode #").as_deref(), Some("12"));
    assert_eq!(field("Last error inode #").as_deref(), Some("14"));
    assert_eq!(field("Last error function").as_deref(), Some("read"));
    assert_eq!(field("Last error err").as_deref(), Some("EIO"));

    let (image, text) = run("e2fsck", &["-p"], &image);
    assert!(text.contains("check forced"), "{text}");
    assert_eq!(told(&image, "Filesystem state").as_deref(), Some("clean"));
    assert_eq!(told(&image, "FS Error count"), None);
    let (_, text) = run("e2fsck", &["-p"], &image);
    assert!(text.contains("clean"), "{text}");
    assert!(!text.contains("check forced"), "{text}");
}

/// Whenever the power goes after the commit, the superblock has what it told.
#[test]
fn a_power_cut_leaves_what_the_superblock_tells() {
    let base = rw::ext4_image(16 * MIB, &[]);
    let mut rig = Rig::mount(base.clone());
    let found = fault(Error::Checksum("inode"), 12, 1_700_000_300);
    rig.fs.tell_faults(&faults(&[found])).unwrap();
    rig.commit();
    let durable = rig.dev.events.borrow().len();
    rig.create(2, b"next", NodeKind::Regular).unwrap();
    rig.commit();
    rig.fs.unmount().unwrap();
    let events = rig.dev.events.borrow().clone();
    let mut rng = rw::churn::Rng(5);
    for upto in durable..=events.len() {
        let crashed = rw::crashed(&base, &events, upto, &mut || rng.below(2) == 0);
        let dev = Mem::new(crashed);
        let mut fs = Filesystem::mount(dev.clone(), at(1_800_000_000)).unwrap();
        fs.unmount().unwrap();
        let image = dev.bytes();
        assert_eq!(image[STATE_AT] & ERROR_FS, ERROR_FS, "cut at {upto}");
        assert_eq!(le32(&image, 1024 + COUNT_AT), 1, "cut at {upto}");
        assert_eq!(le32(&image, 1024 + 0x19C), 12, "cut at {upto}");
    }
}

/// Linux writes what it found into the superblock in its place, while the log
/// has a copy from before.
#[test]
fn a_replay_leaves_what_the_superblock_tells() {
    let mut rig = Rig::mount(rw::ext4_image(16 * MIB, &[]));
    rig.create(2, b"one", NodeKind::Regular).unwrap();
    rig.commit();
    let crashed = rig.dev.bytes();
    let found = |count: u32, ino: u32| {
        let mut image = crashed.clone();
        patch_superblock(&mut image, |sb| {
            sb[STATE_AT - 1024] |= ERROR_FS;
            common::set32(sb, COUNT_AT, count);
            for (time, inode, code) in [(0x198, 0x19C, 0x27A), (0x1CC, 0x1D0, 0x27B)] {
                common::set32(sb, time, 1_700_000_300);
                common::set32(sb, inode, ino);
                sb[code] = 5;
            }
        });
        let mut rig = Rig::mount(image);
        assert!(rig.model_lookup(2, b"one") > 0);
        rig.fs.unmount().unwrap();
        rig.dev.bytes()
    };
    let image = found(7, 12);
    assert_eq!(image[STATE_AT] & ERROR_FS, ERROR_FS);
    let field = |name: &str| told(&image, name);
    assert_eq!(field("FS Error count").as_deref(), Some("7"));
    assert_eq!(field("First error inode #").as_deref(), Some("12"));
    assert_eq!(field("Last error err").as_deref(), Some("EFSCORRUPTED"));
    // Marked by a kernel that does not count.
    assert_eq!(found(0, 0)[STATE_AT] & ERROR_FS, ERROR_FS);
}

#[test]
fn the_superblock_says_what_is_to_come_of_damage() {
    for (stored, on_error) in [
        (0, OnError::RemountRo),
        (1, OnError::Continue),
        (2, OnError::RemountRo),
        (3, OnError::Panic),
    ] {
        let mut image = rw::ext4_image(16 * MIB, &[]);
        patch_superblock(&mut image, |sb| sb[0x3C] = stored);
        let rig = Rig::mount(image);
        assert_eq!(rig.fs.defaults().on_error, on_error);
    }
}

/// What ends the changes goes past the journal, beside what commits told, and
/// what one had yet to tell. The replay that follows leaves all of it.
#[test]
fn damage_that_ends_the_changes_is_told_in_place() {
    let mut rig = Rig::mount(rw::ext4_image(16 * MIB, &[]));
    let first = fault(Error::Checksum("inode"), 12, 1_700_000_300);
    rig.fs.tell_faults(&faults(&[first])).unwrap();
    rig.create(2, b"one", NodeKind::Regular).unwrap();
    rig.commit();
    let second = fault(Error::Corrupt("extent header"), 13, 1_700_000_400);
    rig.fs.tell_faults(&faults(&[second])).unwrap();
    rig.create(2, b"two", NodeKind::Regular).unwrap();
    let last = Fault {
        block: (1 << 33) + 7,
        is_of_journal: true,
        ..fault(Error::Io, 0, 1_700_000_500)
    };
    rig.fs.abort();
    let soon = rig.fs.told(&faults(&[last])).unwrap();
    rig.fs.tell_faults_in_place(&faults(&[last])).unwrap();
    let all = rig.fs.told(&Faults::new()).unwrap();
    assert_eq!(all, soon);
    assert_eq!(
        (all.count, all.first.ino, all.first.time),
        (3, 12, 1_700_000_300)
    );
    assert_eq!((all.last.block, all.last.code), ((1 << 33) + 7, 2));
    assert!(all.last.what.starts_with(b"journal\0"));
    assert_eq!(rig.fs.commit(), Err(Error::Io));

    let mut rig = Rig::mount(rig.dev.bytes());
    let root = rig.fs.root().unwrap();
    assert!(rig.fs.lookup(&root, b"one").unwrap().is_some());
    assert_eq!(rig.fs.lookup(&root, b"two").unwrap(), None);
    rig.fs.unmount().unwrap();
    let image = rig.dev.bytes();
    let field = |name: &str| told(&image, name);
    assert_eq!(
        field("Filesystem state").as_deref(),
        Some("clean with errors")
    );
    assert_eq!(field("FS Error count").as_deref(), Some("3"));
    assert_eq!(field("First error inode #").as_deref(), Some("12"));
    assert_eq!(field("Last error function").as_deref(), Some("journal"));
    assert_eq!(field("Last error block #").as_deref(), Some("8589934599"));
    assert_eq!(field("Last error err").as_deref(), Some("EIO"));
    let (_, text) = run("e2fsck", &["-p"], &image);
    assert!(text.contains("check forced"), "{text}");
}

/// Whoever has a handle may have made it up, so an inode that no file ever had
/// is no damage.
#[test]
fn a_handle_may_name_an_inode_that_is_not_in_use() {
    let mut rig = Rig::mount(rw::ext4_image(16 * MIB, &[]));
    let made: Vec<u32> = (0..20)
        .map(|n| rig.create(2, &[b'a' + n], NodeKind::Regular).unwrap())
        .collect();
    let mut image = rig.finish();
    let (gap, last) = (made[9], made[19]);
    let place = debugfs(&image, &format!("imap <{gap}>"));
    let mut numbers = place.rsplit(|c: char| !c.is_ascii_hexdigit());
    let offset = numbers.find(|number| !number.is_empty()).unwrap();
    let block = place.split("located at block ").nth(1).unwrap();
    let block: usize = block.split(',').next().unwrap().parse().unwrap();
    let at = block * 4096 + usize::from_str_radix(offset, 16).unwrap();
    image[at..at + 256].fill(0);
    let fs = Filesystem::mount(Mem::new(image), rw::at(1_800_000_000)).unwrap();
    assert_eq!(fs.inode_made_with(gap, 0), Ok(None));
    assert_eq!(fs.inode_made_with(last + 1000, 0), Ok(None));
    assert_eq!(fs.inode(gap), Err(Error::Corrupt("unused inode")));
    let generation = fs.inode(last).unwrap().generation;
    let found = fs.inode_made_with(last, generation).unwrap();
    assert_eq!(found.map(|inode| inode.ino), Some(last));
    assert_eq!(fs.inode_made_with(last, generation ^ 1), Ok(None));
}
