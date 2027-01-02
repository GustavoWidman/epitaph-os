//! Changes with more block groups in them than the journal has blocks, as a
//! filesystem has that was made small and grew: each goes in several
//! transactions, and a power cut after any of them, or in the mount that
//! follows, leaves a filesystem that is whole.

use crate::common;
use crate::rw;

use std::process::Command;

use common::patch_superblock;
use ext4::{Attr, Error, Filesystem, Inode, NewNode, NodeKind};
use rw::{assert_clean, at, crashed, mkfs, mkfs_tree, pattern, Event, Mem, TempFile};

const BLOCK: u64 = 1024;
/// The groups are as small as they can be, to have many of them.
const GROUP: u64 = 256 * BLOCK;
const SIZE: u64 = 640 * GROUP;
/// More than half of the log's blocks in bitmaps alone.
const LARGE: u64 = 600 * GROUP;
const PIECE: u64 = 32 * GROUP;

const FEATURES: &str = "none,has_journal,ext_attr,filetype,sparse_super,large_file,huge_file,\
                        extra_isize,64bit,flex_bg";

/// A filesystem with many small groups and the smallest journal.
fn image() -> Vec<u8> {
    let features = format!("{FEATURES},extent,metadata_csum");
    let args = [
        "-b", "1024", "-g", "256", "-I", "256", "-N", "7680", "-J", "size=1", "-O", &features,
    ];
    mkfs(SIZE, &args)
}

fn mount(image: Vec<u8>) -> Filesystem<Mem> {
    Filesystem::mount(Mem::new(image), at(10)).unwrap()
}

/// What the device holds, without the junk it has in blocks that were freed.
fn contents(device: &Mem) -> Vec<u8> {
    let mut image = device.bytes();
    for block in image.chunks_mut(BLOCK as usize) {
        if block == [0xDD; BLOCK as usize] {
            block.fill(0);
        }
    }
    image
}

/// Fails unless e2fsck has nothing to do on `image` but to replay the journal
/// and to go through the orphans, as Linux does at mount.
fn assert_whole(image: &[u8]) {
    let file = TempFile::new("whole");
    file.fill(image);
    let out = Command::new("e2fsck")
        .args(["-fy", "-E", "no_optimize_extents"])
        .arg(&file.0)
        .output()
        .expect("e2fsck runs (it ships in the dev shell)");
    let text = String::from_utf8_lossy(&out.stdout);
    let is_whole = out.status.code().is_some_and(|code| code <= 1) && !text.contains("? yes");
    assert!(is_whole, "e2fsck repaired something:\n{text}");
}

/// Goes on from `image` as after a power cut: it is whole, a mount leaves what
/// `check` wants, and so does another one after each flush of the first.
fn survives(image: &[u8], check: &dyn Fn(&Filesystem<Mem>)) {
    assert_whole(image);
    let mut fs = mount(image.to_vec());
    check(&fs);
    fs.unmount().unwrap();
    assert_clean(&contents(fs.source()));
    let events = fs.source().events.borrow().clone();
    let flushes = (0..events.len()).filter(|&at| matches!(events[at], Event::Flush));
    for flush in flushes {
        let cut = Mem::new(crashed(image, &events, flush + 1, &mut || true));
        let mut fs = mount(contents(&cut));
        check(&fs);
        fs.unmount().unwrap();
        assert_clean(&contents(fs.source()));
    }
}

/// Commits, and checks what a power cut leaves then.
fn commit(fs: &mut Filesystem<Mem>, check: &dyn Fn(&Filesystem<Mem>)) {
    let most = 2 * fs.transaction_limit() + 32;
    let pending = fs.pending_blocks();
    assert!(pending <= most, "{pending} blocks in a transaction");
    fs.commit().unwrap();
    survives(&contents(fs.source()), check);
}

fn create(fs: &mut Filesystem<Mem>, name: &[u8]) -> u32 {
    let node = NewNode {
        kind: NodeKind::Regular,
        perm: 0o644,
        uid: 0,
        gid: 0,
        xattrs: &[],
    };
    fs.create(2, name, node, at(1)).unwrap().inode.ino
}

/// A file of `len` bytes that has blocks for all of them.
fn allocated(fs: &mut Filesystem<Mem>, name: &[u8], len: u64) -> u32 {
    let ino = create(fs, name);
    for piece in 0..len.div_ceil(PIECE) {
        let from = piece * PIECE;
        fs.fallocate(ino, from, PIECE.min(len - from), false, at(2))
            .unwrap();
        fs.commit().unwrap();
    }
    ino
}

fn free_blocks(fs: &Filesystem<Mem>) -> u64 {
    fs.stats().free_blocks
}

/// Files whose inodes have more blocks than a step leaves in a transaction.
fn others(fs: &mut Filesystem<Mem>) -> Vec<u32> {
    let count = 8 * fs.transaction_limit() + 32;
    let mut inos = Vec::new();
    for i in 0..count {
        inos.push(create(fs, format!("other{i}").as_bytes()));
        if fs.pending_blocks() > fs.transaction_limit() {
            fs.commit().unwrap();
        }
    }
    fs.commit().unwrap();
    inos
}

/// Changes `others` until the transaction has no room, as other programs may
/// between two steps: the next one frees as little as a step can.
fn crowd(fs: &mut Filesystem<Mem>, others: &[u32]) {
    let most = 2 * fs.transaction_limit();
    for &ino in others {
        if fs.pending_blocks() < most {
            fs.set_attr(ino, Attr::default(), at(5)).unwrap();
        }
    }
    assert_eq!(fs.pending_blocks(), most);
}

/// Removes `ino`, the file `name`, which leaves `free` blocks, and returns how
/// many transactions that took. The first `crowded` of them have `others` in
/// them too.
fn remove(
    fs: &mut Filesystem<Mem>,
    (name, ino): (&[u8], u32),
    free: u64,
    others: &[u32],
    crowded: usize,
) -> usize {
    fs.unlink(2, name, at(3)).unwrap();
    fs.orphan(ino).unwrap();
    let is_gone = |fs: &Filesystem<Mem>| {
        assert_eq!(free_blocks(fs), free);
        assert!(fs.orphans().is_empty());
    };
    commit(fs, &is_gone);
    let mut steps = 0;
    loop {
        if steps < crowded {
            crowd(fs, others);
        }
        fs.release(ino, at(4)).unwrap();
        let goes_on = fs.is_unfinished(ino);
        match steps < crowded && steps % 8 != 0 {
            true => fs.commit().unwrap(),
            false => commit(fs, &is_gone),
        }
        steps += 1;
        if !goes_on {
            is_gone(fs);
            return steps;
        }
    }
}

#[test]
#[ignore = "takes long"]
fn long_a_large_file_is_removed_in_steps() {
    let mut fs = mount(image());
    let free = free_blocks(&fs);
    let ino = allocated(&mut fs, b"large", LARGE);
    assert!(remove(&mut fs, (b"large", ino), free, &[], 0) > 2);
}

/// One that fits goes in one transaction, with a bitmap for each group it has
/// blocks of, their descriptors, the inode, its bitmap and the superblock.
#[test]
fn a_file_that_fits_is_removed_at_once() {
    let mut fs = mount(image());
    let free = free_blocks(&fs);
    let ino = allocated(&mut fs, b"fits", 100 * GROUP);
    fs.unlink(2, b"fits", at(3)).unwrap();
    fs.release(ino, at(4)).unwrap();
    assert_eq!(fs.pending_blocks(), 116);
    fs.commit().unwrap();
    assert_eq!(free_blocks(&fs), free);
    assert!(fs.orphans().is_empty());
}

/// What `data` has at `at`, in blocks of file `ino` that are marked written.
fn write(fs: &mut Filesystem<Mem>, ino: u32, at: u64, data: &[u8]) {
    let (first, count) = (at / BLOCK, data.len() as u64 / BLOCK);
    let mut from = 0;
    for run in fs.allocate_unwritten(ino, first, count).unwrap() {
        let len = (run.len * BLOCK) as usize;
        fs.source()
            .put(run.physical * BLOCK, &data[from..from + len]);
        from += len;
    }
    fs.written(ino, first, count, 0, None).unwrap();
}

fn read(fs: &Filesystem<Mem>, ino: u32, at: u64, len: usize) -> Vec<u8> {
    let mut data = vec![0; len];
    let inode = fs.inode(ino).unwrap();
    assert_eq!(fs.read(&inode, at, &mut data).unwrap(), len);
    data
}

/// The size is on the disk with the first step, and what the file keeps is as
/// it was all the time.
#[test]
fn a_large_file_is_cut_in_steps() {
    let mut fs = mount(image());
    let ino = allocated(&mut fs, b"large", LARGE);
    let kept = pattern(7, 8 * BLOCK as usize);
    let size = 3 * GROUP + 8 * BLOCK;
    write(&mut fs, ino, 3 * GROUP, &kept);
    write(&mut fs, ino, 300 * GROUP, &pattern(8, 4096));
    fs.commit().unwrap();
    let is_cut = |fs: &Filesystem<Mem>| {
        let inode = fs.inode(ino).unwrap();
        assert_eq!((inode.size, inode.links), (size, 1));
        assert!(inode.blocks * 512 < size + 16 * BLOCK);
        assert_eq!(read(fs, ino, 3 * GROUP, kept.len()), kept);
        assert!(fs.orphans().is_empty());
    };
    let mut steps = 0;
    loop {
        let inode = fs.truncate(ino, size, at(4)).unwrap();
        assert_eq!(inode, fs.inode(ino).unwrap());
        let goes_on = fs.is_unfinished(ino);
        assert_eq!(fs.orphans(), if goes_on { vec![ino] } else { vec![] });
        commit(&mut fs, &is_cut);
        steps += 1;
        if !goes_on {
            break;
        }
    }
    assert!(steps > 2);
    is_cut(&fs);
    // A larger size shows none of what was there.
    fs.truncate(ino, LARGE, at(5)).unwrap();
    assert!(!fs.is_unfinished(ino));
    assert_eq!(read(&fs, ino, 300 * GROUP, 4096), [0; 4096]);
}

/// A file that gets its first name while it is cut stays on the orphan list
/// until that is over, and one that loses its last name after that.
#[test]
#[ignore = "takes long"]
fn long_a_file_is_linked_and_removed_while_it_is_cut() {
    let mut fs = mount(image());
    let ino = allocated(&mut fs, b"large", LARGE);
    fs.unlink(2, b"large", at(3)).unwrap();
    fs.orphan(ino).unwrap();
    fs.commit().unwrap();
    fs.truncate(ino, 0, at(4)).unwrap();
    assert!(fs.is_unfinished(ino));
    fs.link(2, b"named", ino, at(4)).unwrap();
    assert_eq!(fs.orphans(), [ino]);
    commit(&mut fs, &|fs| {
        assert_eq!(fs.inode(ino).unwrap().blocks, 0);
        assert!(fs.orphans().is_empty());
    });
    fs.truncate(ino, 0, at(5)).unwrap();
    assert!(fs.is_unfinished(ino));
    fs.unlink(2, b"named", at(5)).unwrap();
    fs.orphan(ino).unwrap();
    commit(&mut fs, &|fs| assert!(fs.orphans().is_empty()));
    while fs.is_unfinished(ino) {
        fs.truncate(ino, 0, at(6)).unwrap();
        fs.commit().unwrap();
    }
    assert_eq!(fs.orphans(), [ino]);
    fs.release(ino, at(7)).unwrap();
    assert!(!fs.is_unfinished(ino) && fs.orphans().is_empty());
    commit(&mut fs, &|_| {});
}

/// Makes `change` of file `ino` until it is over, with a power cut after each
/// step, and returns how many there were.
fn in_steps(
    fs: &mut Filesystem<Mem>,
    ino: u32,
    check: &dyn Fn(&Filesystem<Mem>),
    change: impl Fn(&mut Filesystem<Mem>) -> Result<Inode, Error>,
) -> usize {
    for steps in 1.. {
        let inode = change(fs).unwrap();
        assert_eq!(inode, fs.inode(ino).unwrap());
        assert!(fs.orphans().is_empty());
        let goes_on = fs.is_unfinished(ino);
        commit(fs, check);
        if !goes_on {
            return steps;
        }
    }
    unreachable!()
}

/// Whether `ino` has blocks for all of the bytes from `from` to `to`, or for
/// none of them.
fn all(fs: &Filesystem<Mem>, ino: u32, from: u64, to: u64) -> Option<bool> {
    let inode = fs.inode(ino).unwrap();
    let mut block = from / BLOCK;
    let mut has = None;
    while block < to / BLOCK {
        let (mapping, _) = fs.allocation(&inode, block).unwrap();
        let here = mapping.physical.is_some();
        if has.is_some_and(|has| has != here) {
            return None;
        }
        has = Some(here);
        block += mapping.len.max(1);
    }
    has
}

#[test]
fn a_large_file_gets_its_blocks_in_steps() {
    let mut fs = mount(image());
    let ino = create(&mut fs, b"large");
    let size = |fs: &Filesystem<Mem>| fs.inode(ino).unwrap().size;
    let steps = in_steps(
        &mut fs,
        ino,
        &|fs| assert!([0, LARGE].contains(&size(fs))),
        |fs| fs.fallocate(ino, 0, LARGE, false, at(2)),
    );
    assert_eq!(steps, 2);
    assert_eq!(size(&fs), LARGE);
    assert_eq!(all(&fs, ino, 0, LARGE), Some(true));
}

/// What is around the hole stays.
#[test]
fn a_large_hole_is_punched_in_steps() {
    let mut fs = mount(image());
    let ino = allocated(&mut fs, b"large", LARGE);
    let (from, to) = (GROUP + BLOCK, LARGE - 3 * BLOCK);
    let edges = [(from - BLOCK, pattern(1, 1024)), (to, pattern(2, 2048))];
    for (at, data) in &edges {
        write(&mut fs, ino, *at, data);
    }
    write(&mut fs, ino, 200 * GROUP, &pattern(3, 4096));
    fs.commit().unwrap();
    let keeps = |fs: &Filesystem<Mem>| {
        for (at, data) in &edges {
            assert_eq!(read(fs, ino, *at, data.len()), *data);
        }
        assert_eq!(fs.inode(ino).unwrap().size, LARGE);
    };
    let steps = in_steps(&mut fs, ino, &keeps, |fs| {
        fs.punch(ino, from, to - from, at(4))
    });
    assert_eq!(steps, 2);
    assert_eq!(all(&fs, ino, from, to), Some(false));
}

/// The holes get their blocks first, and what was there reads as zeros with
/// the last step.
#[test]
#[ignore = "takes long"]
fn long_a_large_range_is_zeroed_in_steps() {
    let mut fs = mount(image());
    let ino = create(&mut fs, b"large");
    let data = pattern(5, 4096);
    write(&mut fs, ino, 100 * GROUP, &data);
    fs.written(ino, 0, 0, 100 * GROUP + 4096, None).unwrap();
    fs.commit().unwrap();
    let zeroed = |fs: &Filesystem<Mem>| {
        let mut found = vec![0; 4096];
        let mut inode = fs.inode(ino).unwrap();
        let is_over = inode.size == LARGE;
        inode.size = LARGE;
        fs.read(&inode, 100 * GROUP, &mut found).unwrap();
        assert_eq!(found, if is_over { vec![0; 4096] } else { data.clone() });
    };
    let steps = in_steps(&mut fs, ino, &zeroed, |fs| {
        fs.zero(ino, 0, LARGE, false, at(4))
    });
    assert_eq!(steps, 2);
    assert_eq!(all(&fs, ino, 0, LARGE), Some(true));
}

/// The rest moves up once the blocks are free.
#[test]
fn a_large_range_is_taken_out_in_steps() {
    let mut fs = mount(image());
    let ino = allocated(&mut fs, b"large", LARGE);
    let data = pattern(6, 4096);
    write(&mut fs, ino, LARGE - 4096, &data);
    fs.commit().unwrap();
    let size = GROUP + 4096;
    let moved = |fs: &Filesystem<Mem>| {
        let end = fs.inode(ino).unwrap().size;
        assert!([LARGE, size].contains(&end));
        assert_eq!(read(fs, ino, end - 4096, 4096), data);
    };
    let steps = in_steps(&mut fs, ino, &moved, |fs| {
        fs.collapse(ino, GROUP, LARGE - size, at(4))
    });
    assert_eq!(steps, 2);
    assert_eq!(fs.inode(ino).unwrap().size, size);
}

/// `image` with the smallest journal there is.
fn with_small_journal(image: &[u8]) -> Vec<u8> {
    let file = TempFile::new("journal");
    file.fill(image);
    for args in [["-O", "^has_journal"], ["-J", "size=1"]] {
        let out = Command::new("tune2fs").args(args).arg(&file.0).output();
        let out = out.expect("tune2fs runs (it ships in the dev shell)");
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "tune2fs: {text}");
    }
    std::fs::read(&file.0).unwrap()
}

/// A change in the middle of a file whose map has more blocks than the journal
/// is refused, and the filesystem goes on. A cut writes only the end of the
/// map.
#[test]
fn a_map_larger_than_the_journal_is_refused() {
    let features = format!("{FEATURES},extent,metadata_csum");
    let args = ["-b", "1024", "-I", "256", "-J", "size=32", "-O", &features];
    let mut fs = mount(mkfs(160 << 20, &args));
    let free = free_blocks(&fs);
    let ino = create(&mut fs, b"many");
    let blocks: Vec<_> = (0..80_000).map(|at| 2 * at..2 * at + 1).collect();
    fs.allocate_ranges(ino, &blocks, 0).unwrap();
    fs.written(ino, 0, 0, 160_000 * BLOCK, None).unwrap();
    fs.unmount().unwrap();
    let mut fs = mount(with_small_journal(&contents(fs.source())));
    let refused = fs.fallocate(ino, 5 * BLOCK, BLOCK, true, at(3));
    assert_eq!(refused.map(drop), Err(Error::NoSpace));
    fs.commit().unwrap();
    create(&mut fs, b"other");
    fs.commit().unwrap();
    while {
        fs.truncate(ino, 90_000 * BLOCK, at(4)).unwrap();
        fs.commit().unwrap();
        fs.is_unfinished(ino)
    } {}
    assert_eq!(fs.inode(ino).unwrap().size, 90_000 * BLOCK);
    assert!(free_blocks(&fs) < free);
    fs.unmount().unwrap();
    assert_clean(&contents(fs.source()));
}

/// A file with every other block of its first ones is freed extent by extent,
/// through several leaves of its tree.
#[test]
fn a_file_with_many_extents_is_removed_in_steps() {
    let features = format!("{FEATURES},extent,metadata_csum");
    let args = [
        "-b", "1024", "-I", "256", "-N", "4096", "-J", "size=1", "-O", &features,
    ];
    let mut fs = mount(mkfs(16 << 20, &args));
    let others = others(&mut fs);
    let free = free_blocks(&fs);
    let ino = create(&mut fs, b"many");
    for i in 0..1000 {
        fs.fallocate(ino, 2 * i * BLOCK, BLOCK, false, at(2))
            .unwrap();
    }
    fs.commit().unwrap();
    let steps = remove(&mut fs, (b"many", ino), free, &others, 100);
    assert_eq!(steps, 101);
}

/// So is one whose blocks ext3 mapped, with one, two and three blocks of
/// pointers above them.
#[test]
fn a_block_map_is_freed_in_steps() {
    let mut data = vec![0; 68 << 20];
    for (at, len) in [(0, 700), (30 << 10, 600), (67 << 10, 1000)] {
        let from = at * BLOCK as usize;
        let bytes = pattern(at as u32 + 1, len * BLOCK as usize);
        data[from..from + bytes.len()].copy_from_slice(&bytes);
    }
    let features = FEATURES.replace(",64bit", "");
    let args = [
        "-b", "1024", "-I", "256", "-N", "4096", "-J", "size=1", "-O", &features,
    ];
    let tree: [(&str, &[u8]); 1] = [("mapped", &data)];
    let mut image = mkfs_tree(16 << 20, &args, &tree);
    // As `tune2fs -O extents` leaves it.
    patch_superblock(&mut image, |sb| sb[0x60] |= 0x40);
    let mut fs = mount(image);
    let others = others(&mut fs);
    let root = fs.inode(2).unwrap();
    let ino = fs.lookup(&root, b"mapped").unwrap().unwrap().ino;
    let mapped = fs.inode(ino).unwrap();
    assert!(!mapped.has_extents());
    let free = free_blocks(&fs) + mapped.blocks * 512 / BLOCK;
    let steps = remove(&mut fs, (b"mapped", ino), free, &others, 100);
    assert!(steps > 9, "{steps} steps");
}
