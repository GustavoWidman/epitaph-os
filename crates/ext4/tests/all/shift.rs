//! Taking a range out of a file and putting a hole into one, which moves
//! the rest of it.

use crate::rw;

use ext4::{Error, NodeKind, FILE_BLOCKS_MAX};
use rw::churn::Rng;
use rw::cut::cut_everywhere;
use rw::{ext4_image, pattern, Node, Rig};

const MIB: u64 = 1 << 20;
const BLOCK: u64 = 4096;
const ROOT: u32 = 2;

fn file(rig: &mut Rig, name: &str, len: u64) -> u32 {
    let ino = rig.create(ROOT, name.as_bytes(), NodeKind::Regular);
    let ino = ino.unwrap();
    rig.write(ino, 0, &pattern(ino, len as usize)).unwrap();
    ino
}

fn size(rig: &Rig, ino: u32) -> u64 {
    let Node::File(content) = &rig.model.nodes[&ino] else {
        panic!("{ino} is no file");
    };
    content.len() as u64
}

#[test]
fn moves_the_rest_of_the_file() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let ino = file(&mut rig, "f", 40 * BLOCK + 100);
    let before = rig.fs.inode(ino).unwrap().blocks;
    rig.collapse(ino, 0, BLOCK).unwrap();
    rig.collapse(ino, 7 * BLOCK, 5 * BLOCK).unwrap();
    assert_eq!(rig.fs.inode(ino).unwrap().blocks, before - 6 * 8);
    rig.check_live();
    rig.insert_range(ino, 7 * BLOCK, 5 * BLOCK).unwrap();
    rig.insert_range(ino, 0, 3 * BLOCK).unwrap();
    assert_eq!(rig.fs.inode(ino).unwrap().blocks, before - 6 * 8);
    rig.check_live();
    // The holes that went in come out again, and what is written to one
    // stays between its neighbours.
    rig.collapse(ino, 0, 3 * BLOCK).unwrap();
    rig.write(ino, 8 * BLOCK, &pattern(9, 5000)).unwrap();
    rig.check_live();
    rig.commit();
    rig.finish();
}

#[test]
fn refuses_what_linux_does() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let ino = file(&mut rig, "f", 10 * BLOCK);
    for (offset, len) in [
        (1, BLOCK),
        (0, BLOCK - 1),
        (0, 0),
        (0, 10 * BLOCK),
        (9 * BLOCK, BLOCK),
        (20 * BLOCK, BLOCK),
    ] {
        let got = rig.collapse(ino, offset, len);
        assert_eq!(got, Err(Error::Invalid), "{offset} {len}");
    }
    for (offset, len) in [(1, BLOCK), (0, BLOCK - 1), (0, 0), (10 * BLOCK, BLOCK)] {
        let got = rig.insert_range(ino, offset, len);
        assert_eq!(got, Err(Error::Invalid), "{offset} {len}");
    }
    let most = BLOCK * FILE_BLOCKS_MAX;
    let got = rig.insert_range(ino, 0, most - 9 * BLOCK);
    assert_eq!(got, Err(Error::FileTooBig));
    let now = rig.now();
    // Blocks past the end move too, and have to stay in reach.
    rig.fs
        .fallocate(ino, most - BLOCK, BLOCK, true, now)
        .unwrap();
    assert_eq!(rig.insert_range(ino, 0, BLOCK), Err(Error::Invalid));
    assert_eq!(rig.fs.inode(ino).unwrap().size, 10 * BLOCK);
    rig.check_live();
    rig.finish();
}

/// A larger tree may find no block. The file is as before then.
#[test]
fn a_failure_changes_nothing() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    let ino = file(&mut rig, "f", 9 * BLOCK);
    // Four extents fit in the inode; a hole inside one makes five.
    for hole in [1, 3, 5] {
        rig.insert_range(ino, hole * BLOCK, BLOCK).unwrap();
    }
    rig.commit();
    let now = rig.now();
    // A few files, as one of many extents wants a block for its tree.
    let fills: Vec<u32> = (0..8)
        .map(|n| {
            let name = format!("fill{n}");
            rig.create(ROOT, name.as_bytes(), NodeKind::Regular)
                .unwrap()
        })
        .collect();
    for some in [256, 16, 1] {
        for &fill in &fills {
            let mut at = rig.fs.inode(fill).unwrap().blocks / 8;
            while rig
                .fs
                .fallocate(fill, at * BLOCK, some * BLOCK, true, now)
                .is_ok()
            {
                at += some;
            }
        }
    }
    let before = rig.fs.inode(ino).unwrap();
    assert_eq!(rig.fs.stats().free_blocks, 0);
    let got = rig.insert_range(ino, 8 * BLOCK, BLOCK);
    assert_eq!(got, Err(Error::NoSpace));
    assert_eq!(rig.fs.inode(ino).unwrap(), before);
    rig.check_live();
    rig.finish();
}

/// Random shifts among writes, truncates and zeroed ranges, with blocks
/// smaller than a page too, and the power going at any point of them.
#[test]
#[ignore = "takes long"]
fn long_random_shifts_survive_power_cuts() {
    let features = format!("none,{}", rw::EXT4);
    let small = rw::mkfs(16 * MIB, &["-b", "1024", "-I", "256", "-O", &features]);
    for (seed, base) in [(1, ext4_image(32 * MIB, &[])), (2, small)] {
        let mut rig = Rig::mount(base.clone());
        let bs = u64::from(rig.fs.block_size());
        let mut rng = Rng(seed);
        let files: Vec<u32> = (0..4)
            .map(|n| file(&mut rig, &format!("f{n}"), 50 * bs))
            .collect();
        for step in 0..400 {
            let ino = rng.pick(&files).unwrap();
            let size = size(&rig, ino);
            let blocks = size.div_ceil(bs);
            match rng.below(9) {
                0..=2 if blocks > 2 => {
                    let at = rng.below(blocks - 2);
                    let len = 1 + rng.below((blocks - 2 - at).min(9));
                    rig.collapse(ino, at * bs, len * bs).unwrap();
                }
                3..=5 if blocks > 0 && size < 600 * bs => {
                    let at = rng.below(blocks);
                    let len = 1 + rng.below(9);
                    rig.insert_range(ino, at * bs, len * bs).unwrap();
                }
                6 => rig.truncate(ino, rng.below(size + bs)).unwrap(),
                7 => {
                    let at = rng.below(blocks + 2);
                    rig.zero(ino, at * bs, (1 + rng.below(9)) * bs).unwrap();
                }
                _ => {
                    let len = 1 + rng.below(6 * bs) as usize;
                    let at = rng.below(size + 1);
                    let data = pattern(rng.next() as u32, len);
                    rig.write(ino, at, &data).unwrap();
                }
            }
            if step % 20 == 19 {
                rig.commit();
                rig.check_live();
            }
            rig.maybe_commit();
        }
        rig.fs.unmount().unwrap();
        rig.commits
            .push((rig.dev.events.borrow().len(), rig.model.clone()));
        cut_everywhere(&base, &rig, &mut rng, 25);
    }
}
