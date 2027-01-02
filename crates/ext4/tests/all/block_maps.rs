//! Files and directories that an ext3 filesystem left mapped by direct and
//! indirect blocks, on one that `tune2fs -O extents` made ext4 since:
//! changing them works, and leaves extent trees that e2fsck finds in order.

use crate::common;
use crate::rw;

use common::{le32, patch_superblock, set32};
use ext4::{Error, NodeKind, Rename};
use rw::churn::churn;
use rw::{assert_clean, mkfs_tree, pattern, Node, Rig};

const ROOT: u32 = 2;
const MIB: u64 = 1 << 20;

/// A filesystem of `size` bytes whose files and directories have block
/// maps, in blocks of `bs`.
fn converted(size: u64, bs: &str, csum: bool) -> Vec<u8> {
    let mut features = String::from("none,has_journal,ext_attr,dir_index,filetype,sparse_super");
    features += if csum { ",metadata_csum" } else { "" };
    let args = [
        "-b", bs, "-I", "256", "-J", "size=4", "-N", "4000", "-O", &features,
    ];
    // Every other KiB is a hole, or nearly every block an extent.
    let mut holes = pattern(3, 700_000);
    for hole in holes.chunks_mut(8192) {
        let half = hole.len() / 2;
        hole[..half].fill(0);
    }
    let (small, dense) = (pattern(1, 3000), pattern(2, 400_000));
    let mut tree: Vec<(String, &[u8])> = vec![
        ("few/one".into(), &small),
        ("dense".into(), &dense),
        ("holes".into(), &holes),
        ("empty".into(), b""),
        ("moved/file".into(), &small),
    ];
    for i in 0..100 {
        tree.push((format!("many/{i:0>100}"), b""));
    }
    let tree: Vec<(&str, &[u8])> = tree.iter().map(|(name, data)| (&name[..], *data)).collect();
    let mut image = mkfs_tree(size, &args, &tree);
    patch_superblock(&mut image, |sb| sb[0x60] |= 0x40);
    assert_clean(&image);
    image
}

fn images() -> Vec<Vec<u8>> {
    let kinds = [
        ("1024", true),
        ("1024", false),
        ("4096", true),
        ("4096", false),
    ];
    kinds
        .map(|(bs, csum)| converted(32 * MIB, bs, csum))
        .to_vec()
}

#[test]
fn directories_grow() {
    for image in images() {
        let mut rig = Rig::mount(image);
        for dir in [&b"few"[..], b"many"] {
            let dir = rig.model_lookup(ROOT, dir);
            for i in 0..400 {
                let name = format!("{i:0>150}");
                rig.create(dir, name.as_bytes(), NodeKind::Fifo).unwrap();
                rig.maybe_commit();
            }
        }
        rig.check_live();
        rig.finish();
    }
}

/// The halves of a pointer past block 327680 are a count of extents that no
/// inode has room for.
#[test]
fn a_directory_far_into_the_disk_grows() {
    const FAR: usize = 330_000;
    let mut image = converted(400 * MIB, "1024", false);
    let few = rw::debugfs(&image, "bmap few 0");
    let near: usize = few.trim().parse().unwrap();
    let block = image[near * 1024..][..1024].to_vec();
    image[FAR * 1024..][..1024].copy_from_slice(&block);
    let script = format!("sif few block[0] {FAR}\nsetb {FAR}\nfreeb {near}\n");
    // debugfs leaves the free counts of the groups as they were.
    let image = repaired(&rw::debugfs_script(&image, &script, &[]));
    assert_clean(&image);
    let mut rig = Rig::mount(image);
    let few = rig.model_lookup(ROOT, b"few");
    for i in 0..20 {
        let name = format!("{i:0>250}");
        rig.create(few, name.as_bytes(), NodeKind::Fifo).unwrap();
    }
    rig.check_live();
    rig.finish();
}

fn repaired(image: &[u8]) -> Vec<u8> {
    let file = rw::TempFile::new("repaired");
    std::fs::write(&file.0, image).unwrap();
    let mut e2fsck = std::process::Command::new("e2fsck");
    let out = e2fsck
        .arg("-fy")
        .arg(&file.0)
        .output()
        .expect("e2fsck runs");
    assert_eq!(out.status.code(), Some(1), "e2fsck -fy repairs it");
    std::fs::read(&file.0).unwrap()
}

#[test]
fn files_take_every_change() {
    for image in images() {
        let mut rig = Rig::mount(image);
        let file = |rig: &Rig, name: &[u8]| rig.model_lookup(ROOT, name);
        for name in [&b"dense"[..], b"holes", b"empty"] {
            let ino = file(&rig, name);
            rig.write(ino, 5000, &pattern(9, 30_000)).unwrap();
            rig.write(ino, 900_000, &pattern(8, 30_000)).unwrap();
            rig.check_live();
        }
        rig.finish();
    }
    for image in images() {
        let mut rig = Rig::mount(image);
        let (dense, holes) = (
            rig.model_lookup(ROOT, b"dense"),
            rig.model_lookup(ROOT, b"holes"),
        );
        for size in [350_000, 270_001, 13_000, 1, 0] {
            rig.truncate(dense, size).unwrap();
            rig.truncate(holes, size + 100_000).unwrap();
            rig.check_live();
        }
        rig.finish();
    }
    for image in images() {
        let mut rig = Rig::mount(image);
        let bs = u64::from(rig.fs.block_size());
        for name in [&b"dense"[..], b"holes"] {
            let ino = rig.model_lookup(ROOT, name);
            let before = rig.fs.inode(ino).unwrap().blocks;
            let (at, len) = (8 * bs, 40 * bs);
            let now = rig.now();
            rig.fs.punch(ino, at, len, now).unwrap();
            let after = rig.fs.inode(ino).unwrap().blocks;
            assert!(after < before, "a hole freed nothing");
            let Some(Node::File(content)) = rig.model.nodes.get_mut(&ino) else {
                panic!("no file");
            };
            content[at as usize..(at + len) as usize].fill(0);
            rig.check_live();
            rig.fs.fallocate(ino, 0, 60 * bs, false, now).unwrap();
            rig.check_live();
        }
        rig.finish();
    }
}

#[test]
fn random_operations_on_block_maps() {
    for (seed, image) in (1..).zip(images()) {
        let mut rig = Rig::mount(image);
        churn(&mut rig, seed, 800, 20_000);
        rig.check_live();
        rig.finish();
    }
}

/// Removing a file needs no block, however its map would look as extents,
/// and neither does moving a directory.
#[test]
fn a_full_disk_lets_files_go() {
    for image in images() {
        let mut rig = Rig::mount(image);
        let full = rig.create(ROOT, b"full", NodeKind::Regular).unwrap();
        let bs = u64::from(rig.fs.block_size());
        let mut end = 0;
        for count in [1000, 100, 10, 1] {
            loop {
                rig.maybe_commit();
                match rig.fs.allocate_unwritten(full, end, count) {
                    Ok(_) => end += count,
                    Err(Error::NoSpace) => break,
                    Err(err) => panic!("{err}"),
                }
            }
        }
        let free = rig.fs.stats().free_blocks;
        assert!(free < 5, "{free} blocks of {bs} bytes are free");
        rig.commit();
        let moved = rig.model_lookup(ROOT, b"moved");
        rig.rename(ROOT, b"moved", ROOT, b"elsewhere", Rename::NoReplace)
            .unwrap();
        rig.unlink(moved, b"file").unwrap();
        rig.unlink(ROOT, b"holes").unwrap();
        rig.unlink(ROOT, b"dense").unwrap();
        let many = rig.model_lookup(ROOT, b"many");
        for i in 0..100 {
            rig.unlink(many, format!("{i:0>100}").as_bytes()).unwrap();
        }
        rig.rmdir(ROOT, b"many").unwrap();
        rig.check_live();
        rig.finish();
    }
}

/// A map that names an indirect block again, or more blocks than there are,
/// is an error, and not a list that takes all memory.
#[test]
fn a_map_that_loops_is_an_error() {
    let mut image = converted(32 * MIB, "1024", false);
    let blocks = rw::debugfs(&image, "stat /holes");
    let double = blocks.split("(DIND):").nth(1).expect("a double map");
    let double: usize = double.split(',').next().unwrap().parse().unwrap();
    let indirect = le32(&image, double * 1024);
    for i in 0..256 {
        set32(&mut image, double * 1024 + 4 * i, indirect);
    }
    let mut rig_fs = ext4::Filesystem::mount(rw::Mem::new(image), rw::at(10)).unwrap();
    let ino = {
        let root = rig_fs.root().unwrap();
        rig_fs.lookup(&root, b"holes").unwrap().unwrap().ino
    };
    let cut = rig_fs.truncate(ino, 5000, rw::at(11));
    assert_eq!(cut.map(drop), Err(Error::Corrupt("repeated block")));
}
