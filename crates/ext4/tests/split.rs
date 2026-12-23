//! Splits of an htree directory: a name that finds no room must leave every
//! other name where it was.

mod common;
mod rw;

use common::patch_superblock;
use ext4::craft::{Builder, DirFormat, Options};
use ext4::{Error, NodeKind};
use rw::{assert_clean, Model, Node, Rig};

const ROOT: u32 = 2;
const MIB: u64 = 1 << 20;

/// An image with a directory `full` whose index is full on the way to half
/// of all names.
fn full_index(block_size: u32, levels: u8, largedir: bool) -> Vec<u8> {
    let mut builder = Builder::new(Options {
        block_size,
        blocks: if block_size == 1024 { 8000 } else { 8192 },
        inodes_per_group: 256,
        ..Options::default()
    });
    builder.dir(ROOT, b"full", DirFormat::FullHtree { levels });
    let mut image = builder.finish();
    if largedir {
        patch_superblock(&mut image, |sb| sb[0x61] |= 0x40);
    }
    assert_clean(&image);
    image
}

/// Name `i`, as long as a name can be, so that few fill a leaf.
fn name(i: u32) -> Vec<u8> {
    format!("{i:0>255}").into_bytes()
}

/// Counts of free blocks and inodes, and the size and names of `dir`.
fn state(rig: &Rig, dir: u32) -> (u64, u32, String) {
    let stats = rig.fs.stats();
    let mut names = Vec::new();
    let inode = rig.fs.inode(dir).unwrap();
    rig.fs
        .read_dir(&inode, 0, &mut |entry| {
            let name = String::from_utf8_lossy(entry.name);
            names.push(name.trim_start_matches('0').to_string());
            true
        })
        .unwrap();
    names.sort();
    let text = format!("{} {} {names:?}", inode.size, inode.blocks);
    (stats.free_blocks, stats.free_inodes, text)
}

/// Every name of the model is found through the index.
fn assert_found(rig: &Rig, dir: u32) {
    let inode = rig.fs.inode(dir).unwrap();
    let Node::Dir(entries) = &rig.model.nodes[&dir] else {
        panic!("no directory");
    };
    for (name, &ino) in entries {
        let found = rig.fs.lookup(&inode, name).unwrap();
        assert_eq!(found.map(|entry| entry.ino), Some(ino));
    }
}

/// Links names to one file of `dir` until one finds the index full or there
/// are `most`. Before each name is added for good, every allocation it makes
/// fails once. Returns how many names there are.
fn fill(rig: &mut Rig, dir: u32, most: u32) -> u32 {
    let file = rig.create(dir, b"file", NodeKind::Regular).unwrap();
    let mut steps = 0;
    for i in 0..most {
        let name = name(i);
        let before = state(rig, dir);
        for after in 0.. {
            rig.fs.fail_allocation(Some(after));
            let now = rw::at(1_700_000_300);
            let linked = rig.fs.link(dir, &name, file, now);
            if rig.fs.fail_allocation(None) || linked.is_ok() {
                // It never got as far as the allocation that fails.
                match linked {
                    Ok(_) => {
                        let Some(Node::Dir(entries)) = rig.model.nodes.get_mut(&dir) else {
                            panic!("no directory");
                        };
                        entries.insert(name.clone(), file);
                        break;
                    }
                    Err(Error::NoSpace) => {
                        assert_eq!(state(rig, dir), before, "name {i}, the index full");
                        println!("full at {i} names, {steps} allocations failed");
                        return i;
                    }
                    Err(err) => panic!("name {i}: {err}"),
                }
            }
            assert_eq!(linked, Err(Error::NoSpace));
            assert_eq!(state(rig, dir), before, "name {i}, allocation {after}");
            steps += 1;
        }
        rig.maybe_commit();
    }
    println!("{most} names, {steps} allocations failed");
    most
}

fn check(block_size: u32, levels: u8, largedir: bool, is_full: bool) {
    let mut rig = Rig::mount(full_index(block_size, levels, largedir));
    let dir = rig.model_lookup(ROOT, b"full");
    let count = fill(&mut rig, dir, 120);
    assert_eq!(count < 120, is_full, "{count} names");
    assert_found(&rig, dir);
    rig.check_live();
    rig.finish();
}

#[test]
fn a_full_index_of_one_level_grows_another() {
    for block_size in [1024, 4096] {
        check(block_size, 0, false, false);
        check(block_size, 0, true, false);
    }
}

#[test]
fn a_full_index_of_two_levels_grows_only_with_large_dir() {
    for block_size in [1024, 4096] {
        check(block_size, 1, false, true);
        check(block_size, 1, true, false);
    }
}

#[test]
fn a_full_index_of_three_levels_takes_no_more() {
    for block_size in [1024, 4096] {
        check(block_size, 2, true, true);
    }
}

/// Names of one hash are in more than one leaf, and the next one finds no room
/// in the first of them, which then gets another leaf behind it.
#[test]
fn names_of_one_hash_fill_more_than_a_leaf() {
    /// The names that [`name`] makes of the numbers in a row have the same
    /// hash, with the seed of the image.
    const SAME: [[u32; 4]; 3] = [
        [5_065_827, 20_453_907, 27_899_623, 44_986_960],
        [835_406, 2_695_592, 26_895_833, 46_154_011],
        [21_180_989, 31_402_446, 40_060_069, 49_413_566],
    ];
    let image = Builder::new(Options {
        block_size: 1024,
        blocks: 8000,
        inodes_per_group: 256,
        ..Options::default()
    });
    let mut rig = Rig::mount(image.finish());
    for others in 0..60 {
        let dir = format!("dir-{others}");
        let dir = rig.create(ROOT, dir.as_bytes(), NodeKind::Directory);
        let dir = dir.unwrap();
        let file = rig.create(dir, b"file", NodeKind::Regular).unwrap();
        for i in 0..others {
            rig.link(dir, &name(i), file).unwrap();
        }
        for at in 0..4 {
            for same in SAME {
                rig.link(dir, &name(same[at]), file).unwrap();
                assert_found(&rig, dir);
            }
        }
        rig.commit();
    }
    rig.check_live();
    rig.finish();
}

/// Fills a directory with real names until its index is full.
#[test]
fn a_directory_filled_to_its_limit_keeps_every_name() {
    let features = format!("none,{}", rw::EXT4);
    let image = rw::mkfs(64 * MIB, &["-b", "1024", "-I", "256", "-O", &features]);
    let mut rig = Rig::mount(image);
    let dir = rig.create(ROOT, b"dir", NodeKind::Directory).unwrap();
    let file = rig.create(dir, b"file", NodeKind::Regular).unwrap();
    let mut refused = 0;
    let mut count = 0;
    for i in 0..60_000 {
        match rig.link(dir, &name(i), file) {
            Ok(()) => count += 1,
            // A leaf with room may be left for the next.
            Err(Error::NoSpace) => refused += 1,
            Err(err) => panic!("name {i}: {err}"),
        }
        if refused == 200 {
            break;
        }
        rig.maybe_commit();
    }
    println!("{count} names");
    assert_eq!(refused, 200);
    assert_eq!(Model::read(&rig.fs).nodes, rig.model.nodes);
    assert_found(&rig, dir);
    rig.finish();
}

/// Without checksums a leaf that lost all its names looks like an index
/// block, but the index says which it is.
#[test]
fn emptied_leaves_take_names_again() {
    let old = "none,has_journal,ext_attr,dir_index,filetype,extent,sparse_super";
    let new = format!("none,{}", rw::EXT4);
    for (features, block_size) in [(old, "1024"), (old, "4096"), (&new, "1024"), (&new, "4096")] {
        let args = ["-b", block_size, "-N", "4000", "-O", features];
        let mut rig = Rig::mount(rw::mkfs(32 * MIB, &args));
        let dir = rig.create(ROOT, b"dir", NodeKind::Directory).unwrap();
        for _ in 0..2 {
            let names: Vec<_> = (0..1000).map(|i| format!("name-{i:0>40}")).collect();
            for name in &names {
                rig.create(dir, name.as_bytes(), NodeKind::Fifo).unwrap();
                rig.maybe_commit();
            }
            assert_found(&rig, dir);
            let inode = rig.fs.inode(dir).unwrap();
            assert_eq!(rig.fs.lookup(&inode, b"absent"), Ok(None));
            for name in &names {
                rig.unlink(dir, name.as_bytes()).unwrap();
                assert_eq!(rig.fs.lookup(&inode, name.as_bytes()), Ok(None));
                rig.maybe_commit();
            }
        }
        rig.check_live();
        rig.finish();
    }
}
