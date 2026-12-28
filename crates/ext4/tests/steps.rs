//! Changes with more block groups in them than the journal has blocks, as a
//! filesystem has that was made small and grew: each goes in several
//! transactions, and a power cut after any of them, or in the mount that
//! follows, leaves a filesystem that is whole.

mod common;
mod rw;

use std::process::Command;

use common::patch_superblock;
use ext4::{Attr, Filesystem, NewNode, NodeKind};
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
        .args(["-fy"])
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
fn a_large_file_is_removed_in_steps() {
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
