//! What the directories keep of names that are gone, which is nothing, and
//! how a listing goes on once names that it passed or had yet to come to are
//! removed.

use crate::rw;

use std::collections::BTreeSet;

use ext4::{NodeKind, Rename};
use rw::churn::Rng;
use rw::{ext4_image, Rig};

const ROOT: u32 = 2;
const MIB: u64 = 1 << 20;

fn image(block_size: &str, features: &str) -> Vec<u8> {
    let args = ["-b", block_size, "-I", "256", "-O", features];
    rw::mkfs(32 * MIB, &args)
}

/// Images with directories in 4 KiB and in 1 KiB blocks, and in the inode
/// as long as they are small.
fn images() -> [(&'static str, Vec<u8>); 3] {
    let inline = format!("none,{},inline_data", rw::EXT4);
    let small = format!("none,{}", rw::EXT4);
    [
        ("4 KiB", ext4_image(32 * MIB, &[])),
        ("1 KiB", image("1024", &small)),
        ("inline", image("4096", &inline)),
    ]
}

/// The names, of a few lengths, none of which is in another.
fn name(kind: &str, i: usize) -> Vec<u8> {
    format!("{kind}<{i:04}>{}", "-".repeat(i % 23)).into_bytes()
}

/// Fails if `image` has a name of `kind` outside of its journal, which holds
/// blocks as they were.
#[track_caller]
fn assert_gone(what: &str, image: &[u8], kind: &str) {
    let bs = 1024 << u32::from_le_bytes(image[1024 + 24..1024 + 28].try_into().unwrap());
    let journal: BTreeSet<u64> = rw::journal_blocks(image).into_iter().collect();
    let start = format!("{kind}<");
    for (block, bytes) in image.chunks(bs).enumerate() {
        if journal.contains(&(block as u64)) {
            continue;
        }
        let found = bytes
            .windows(start.len())
            .position(|bytes| bytes == start.as_bytes());
        if let Some(at) = found {
            let end = (at + 16).min(bytes.len());
            let text = String::from_utf8_lossy(&bytes[at..end]);
            panic!("{what}: block {block} has {text:?} at {at}");
        }
    }
}

#[test]
fn nothing_of_a_removed_name_stays() {
    for (what, image) in images() {
        // 3 names are in the inode, 40 in a block, and 700 in a tree.
        for count in [3, 40, 700] {
            let mut rig = Rig::mount(image.clone());
            let dir = rig.create(ROOT, b"dir", NodeKind::Directory).unwrap();
            let other = rig.create(ROOT, b"other", NodeKind::Directory).unwrap();
            let file = rig.create(ROOT, b"file", NodeKind::Regular).unwrap();
            let mut gone: Vec<Vec<u8>> = (0..count).map(|i| name("gone", i)).collect();
            for (i, name) in gone.iter().enumerate() {
                match i % 7 {
                    0 => rig.create(dir, name, NodeKind::Directory).map(drop),
                    _ => rig.link(dir, name, file),
                }
                .unwrap();
                rig.maybe_commit();
            }
            // In no order, so that the first one of a block goes with others
            // behind it, and ones behind it that went before.
            let mut rng = Rng(count as u64);
            for i in (1..gone.len()).rev() {
                gone.swap(i, rng.below(i as u64 + 1) as usize);
            }
            for (i, old) in gone.iter().enumerate() {
                let subdir = matches!(
                    rig.model.nodes[&rig.model_lookup(dir, old)],
                    rw::Node::Dir(_)
                );
                match i % 4 {
                    0 => rig.rename(dir, old, dir, &name("kept", i), Rename::Replace),
                    1 => rig.rename(dir, old, other, &name("kept", i), Rename::Replace),
                    _ if subdir => rig.rmdir(dir, old),
                    _ => rig.unlink(dir, old),
                }
                .unwrap();
                rig.maybe_commit();
            }
            rig.check_live();
            assert_gone(&format!("{what}, {count} names"), &rig.finish(), "gone");
        }
    }
}

/// Names that leave a block because it is split, or because the directory
/// leaves the inode or gets its index, are in their new place only.
#[test]
fn nothing_of_a_moved_name_stays() {
    for (what, image) in images() {
        let mut rig = Rig::mount(image);
        let dir = rig.create(ROOT, b"dir", NodeKind::Directory).unwrap();
        let file = rig.create(ROOT, b"file", NodeKind::Regular).unwrap();
        for i in 0..700 {
            rig.link(dir, &name("gone", i), file).unwrap();
            rig.maybe_commit();
        }
        for i in 0..700 {
            rig.unlink(dir, &name("gone", i)).unwrap();
            rig.maybe_commit();
        }
        assert_gone(what, &rig.finish(), "gone");
    }
}

/// The names of `dir` from `cookie` on, at most `most`, and where to go on.
fn piece(rig: &Rig, dir: u32, cookie: &mut u64, most: usize) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    let inode = rig.fs.inode(dir).unwrap();
    rig.fs
        .read_dir(&inode, *cookie, &mut |entry| {
            names.push(entry.name.to_vec());
            *cookie = entry.next;
            names.len() < most
        })
        .unwrap();
    names
}

/// Two listings go on where they were, which is in the middle of an entry
/// that took the place of removed ones, or in one that is gone.
#[test]
fn listings_go_on_among_removed_names() {
    for (what, image) in images() {
        for count in [2, 6, 40, 700] {
            for seed in 1..=4 {
                let mut rng = Rng(seed);
                let mut rig = Rig::mount(image.clone());
                let dir = rig.create(ROOT, b"dir", NodeKind::Directory).unwrap();
                let file = rig.create(ROOT, b"file", NodeKind::Regular).unwrap();
                let mut there = BTreeSet::new();
                for i in 0..count {
                    rig.link(dir, &name("name", i), file).unwrap();
                    there.insert(name("name", i));
                    rig.maybe_commit();
                }
                let order = piece(&rig, dir, &mut 0, usize::MAX);
                let mut cookies = [0; 2];
                let mut listed = [const { Vec::<Vec<u8>>::new() }; 2];
                loop {
                    let mut over = true;
                    for (cookie, listed) in cookies.iter_mut().zip(&mut listed) {
                        let names = piece(&rig, dir, cookie, 1 + rng.below(5) as usize);
                        over &= names.is_empty();
                        for name in &names {
                            assert!(there.contains(name), "{what}: a removed name");
                        }
                        listed.extend(names);
                    }
                    if over {
                        break;
                    }
                    // Some of what was just read, and some that follow.
                    let read = listed[rng.below(2) as usize].last();
                    let at = order.iter().position(|name| Some(name) == read);
                    let first = at.unwrap_or(0).saturating_sub(rng.below(4) as usize);
                    for name in order.iter().skip(first).take(rng.below(7) as usize) {
                        if there.remove(name) {
                            rig.unlink(dir, name).unwrap();
                        }
                    }
                }
                for listed in listed {
                    let names: BTreeSet<_> = listed.iter().cloned().collect();
                    assert_eq!(names.len(), listed.len(), "{what}: a name twice");
                    assert!(names.is_superset(&there), "{what}: a name is missing");
                }
                rig.finish();
            }
        }
    }
}
