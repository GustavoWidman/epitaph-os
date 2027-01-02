//! Listings that are read in pieces, while the directory changes or with an
//! index that is not as it should be.

use crate::common;
use crate::rw;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use common::{le32, patch_superblock, set32};
use ext4::{Filesystem, NewNode, NodeKind, Rename};
use rw::churn::Rng;
use rw::{assert_clean, at, debugfs, mkfs, Mem};

const ROOT: u32 = 2;
const MIB: u64 = 1 << 20;
const BS: usize = 1024;
/// Where the entries of an index begin, in the root and in a node.
const ROOT_ENTRIES: usize = 32;
const NODE_ENTRIES: usize = 8;
/// The hash versions of a superblock.
const LEGACY: u8 = 0;
const HALF_MD4: u8 = 1;
const TEA: u8 = 2;

const FIFO: NewNode<'_> = NewNode {
    kind: NodeKind::Fifo,
    perm: 0o644,
    uid: 0,
    gid: 0,
    xattrs: &[],
};

fn image(mib: u64, features: &str) -> Vec<u8> {
    let features = format!("none,{features},ext_attr,filetype,extent,sparse_super,large_file");
    let args = ["-b", "1024", "-I", "256", "-N", "256", "-O", &features];
    mkfs(mib * MIB, &args)
}

const PLAIN: &str = "has_journal,dir_index";

/// A filesystem with the empty directory `dir`, and a file to link into it.
fn mount(image: &[u8]) -> (Filesystem<Mem>, u32, u32) {
    let mut fs = Filesystem::mount(Mem::new(image.to_vec()), at(1)).unwrap();
    let kind = NodeKind::Directory;
    let dir = fs.create(ROOT, b"dir", NewNode { kind, ..FIFO }, at(2));
    let file = fs.create(ROOT, b"file", FIFO, at(2));
    (fs, dir.unwrap().inode.ino, file.unwrap().inode.ino)
}

fn link(fs: &mut Filesystem<Mem>, dir: u32, name: &[u8], file: u32) {
    fs.link(dir, name, file, at(3)).unwrap();
    if fs.pending_blocks() > fs.transaction_limit() {
        fs.commit().unwrap();
    }
}

/// Where a listing goes on.
#[derive(Clone, Default)]
struct Place {
    cookie: u64,
    after: Vec<u8>,
}

/// The next names of `dir`, `most` at most.
fn piece(fs: &Filesystem<Mem>, dir: u32, place: &mut Place, most: usize) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    let Place { cookie, after } = place.clone();
    let inode = fs.inode(dir).unwrap();
    fs.read_dir_after(&inode, cookie, &after, &mut |entry| {
        if names.len() == most {
            return false;
        }
        assert!(entry.next >= place.cookie, "it goes back");
        names.push(entry.name.to_vec());
        *place = Place {
            cookie: entry.next,
            after: entry.name.to_vec(),
        };
        true
    })
    .unwrap();
    names
}

fn whole(fs: &Filesystem<Mem>, dir: u32) -> Vec<Vec<u8>> {
    piece(fs, dir, &mut Place::default(), usize::MAX)
}

/// The names, whatever its pieces are, each of them once.
fn in_pieces(fs: &Filesystem<Mem>, dir: u32, most: usize) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    let mut place = Place::default();
    loop {
        let next = piece(fs, dir, &mut place, most);
        if next.is_empty() {
            return names;
        }
        names.extend(next);
    }
}

/// A listing that stops anywhere, and goes on after names were added, has each
/// name that stays once, though the directory grows out of its inode and out
/// of its block, and its leaves are split.
#[test]
fn names_stay_in_a_listing_while_the_directory_grows() {
    let stays = |i: usize| format!("stays-{i}").into_bytes();
    let images = [
        image(8, PLAIN),
        image(8, "has_journal,dir_index,metadata_csum,64bit"),
        image(8, "has_journal,dir_index,inline_data"),
    ];
    let (mut missed, mut twice) = (Vec::new(), Vec::new());
    for (number, image) in images.iter().enumerate() {
        for (names, added) in [(3, 1), (3, 60), (20, 60), (60, 60), (200, 60), (200, 3)] {
            for most in (1..names).step_by(1 + names / 20) {
                let (mut fs, dir, file) = mount(image);
                for i in 0..names {
                    link(&mut fs, dir, &stays(i), file);
                }
                let mut seen = BTreeMap::<Vec<u8>, usize>::new();
                let mut place = Place::default();
                let mut new = 0;
                loop {
                    let next = piece(&fs, dir, &mut place, most);
                    if next.is_empty() {
                        break;
                    }
                    for name in next {
                        *seen.entry(name).or_default() += 1;
                    }
                    // Not more than it lists, or it has no end.
                    for i in new..(new + added).min(200) {
                        link(&mut fs, dir, format!("{i:0>100}").as_bytes(), file);
                    }
                    new += added;
                }
                for i in 0..names {
                    match seen.get(&stays(i)) {
                        None => missed.push((number, names, added, most, i)),
                        Some(1) => {}
                        Some(_) => twice.push((number, names, added, most, i)),
                    }
                }
                fs.unmount().unwrap();
                assert_clean(&fs.source().bytes());
            }
        }
    }
    let counts = (missed.len(), twice.len());
    assert_eq!(counts, (0, 0), "missed {missed:?}\ntwice {twice:?}");
}

/// The hash of `name` in a directory with the oldest kind of hash.
fn legacy_hash(name: &[u8]) -> u32 {
    let (mut hash, mut before) = (0x12A3_FE2D_u32, 0x37AB_E8F9_u32);
    for &byte in name {
        let mixed = hash ^ u32::from(byte).wrapping_mul(7_152_373);
        let mut next = before.wrapping_add(mixed);
        if next & 0x8000_0000 != 0 {
            next = next.wrapping_sub(0x7FFF_FFFF);
        }
        (before, hash) = (hash, next);
    }
    hash << 1
}

/// Groups of names, those of each with one hash of the oldest kind, which has
/// 31 bits.
fn groups() -> Vec<Vec<Vec<u8>>> {
    let mut by_hash = HashMap::<u32, Vec<Vec<u8>>>::new();
    for i in 0..400_000_u32 {
        let name = format!("{:x}", i.wrapping_mul(0x9E37_79B1)).into_bytes();
        by_hash.entry(legacy_hash(&name)).or_default().push(name);
    }
    let mut groups: Vec<_> = by_hash.into_values().collect();
    groups.retain(|names| names.len() > 1);
    groups.sort();
    assert!(groups.len() >= 20, "{} groups", groups.len());
    groups.truncate(60);
    groups
}

/// Names with one hash have one position. A caller with room for one name at a
/// time gets each of them once, also when the one it goes on after is gone.
#[test]
fn names_that_share_a_position_are_listed_once() {
    let mut image = image(8, PLAIN);
    patch_superblock(&mut image, |sb| sb[0xFC] = LEGACY);
    let groups = groups();
    // In the block and in an index.
    for count in [3, groups.len()] {
        let groups = &groups[..count];
        let (mut fs, dir, file) = mount(&image);
        for name in groups.iter().flatten() {
            link(&mut fs, dir, name, file);
        }
        let all = whole(&fs, dir);
        assert_eq!(all.len(), groups.iter().flatten().count());
        for most in 1..4 {
            assert_eq!(in_pieces(&fs, dir, most), all, "{most} at a time");
        }
        // A caller that forgets its last name misses none.
        let (mut cookie, mut seen) = (0, BTreeSet::new());
        loop {
            let mut place = Place {
                cookie,
                after: Vec::new(),
            };
            let next = piece(&fs, dir, &mut place, 8);
            if next.is_empty() {
                break;
            }
            seen.extend(next);
            cookie = place.cookie;
        }
        assert_eq!(seen.len(), all.len());

        // A last name from elsewhere says nothing.
        for group in groups {
            let mut place = Place {
                cookie: u64::from(legacy_hash(&group[0]) >> 1) << 32,
                after: b"~".to_vec(),
            };
            let mut names = group.clone();
            names.sort();
            assert_eq!(piece(&fs, dir, &mut place, names.len()), names);
        }

        let mut place = Place::default();
        let mut listed = Vec::new();
        while let Some(name) = piece(&fs, dir, &mut place, 1).pop() {
            fs.unlink(dir, &name, at(4)).unwrap();
            listed.push(name);
        }
        assert_eq!(listed, all, "while they go");
        assert_eq!(whole(&fs, dir), Vec::<Vec<u8>>::new());
        fs.unmount().unwrap();
        assert_clean(&fs.source().bytes());
    }
}

/// Where in the image block `block` of `dir` is.
fn place_of(fs: &Filesystem<Mem>, dir: u32, block: u32) -> usize {
    let extent = fs.map(&fs.inode(dir).unwrap(), block.into()).unwrap();
    extent.physical.unwrap() as usize * BS
}

/// The places of the index entries at `entries`, and their children.
fn index(image: &[u8], entries: usize) -> Vec<(usize, u32)> {
    let count = le32(image, entries) as usize >> 16;
    let entry = |i| (entries + 8 * i, le32(image, entries + 8 * i + 4));
    (0..count).map(entry).collect()
}

fn indexed(names: u32) -> (Filesystem<Mem>, u32) {
    let (mut fs, dir, file) = mount(&image(32, PLAIN));
    for i in 0..names {
        link(&mut fs, dir, format!("{i:0>90}").as_bytes(), file);
    }
    fs.unmount().unwrap();
    (fs, dir)
}

/// As far as the index says, the names with one hash go on from each leaf to
/// the next, or it has no root or a node that can be read. The names and their
/// order are the same in any case, more of them than are held in memory.
#[test]
fn an_index_that_says_little_hides_no_name() {
    for (names, levels) in [(30, 0), (6000, 1)] {
        let (fs, dir) = indexed(names);
        let expected = whole(&fs, dir);
        assert_eq!(expected.len(), names as usize);
        let plain = fs.source().bytes();
        let root = place_of(&fs, dir, 0);
        assert_eq!(plain[root + 24 + 6], levels, "levels");
        let nodes = index(&plain, root + ROOT_ENTRIES);

        let mut goes_on = plain.clone();
        let mut hashes = nodes[1..].to_vec();
        if levels == 1 {
            for &(_, node) in &nodes {
                hashes.extend(&index(&plain, place_of(&fs, dir, node) + NODE_ENTRIES)[1..]);
            }
        }
        for (hash, _) in hashes {
            let odd = le32(&plain, hash) | 1;
            set32(&mut goes_on, hash, odd);
        }
        let mut no_root = plain.clone();
        no_root[root + 24 + 6] = 9;
        let mut images = vec![("one hash", goes_on), ("no root", no_root)];
        if levels == 1 {
            let mut no_node = plain.clone();
            let node = place_of(&fs, dir, nodes[nodes.len() / 2].1);
            set32(&mut no_node, node + NODE_ENTRIES, 0);
            images.push(("no node", no_node));
            // All of the index leads to the first leaves.
            let mut loops = plain.clone();
            for &(entry, _) in &nodes {
                set32(&mut loops, entry + 4, nodes[0].1);
            }
            images.push(("one node", loops));
        }
        for (what, image) in images {
            let fs = Filesystem::mount(Mem::new(image), at(4)).unwrap();
            if what == "one node" {
                // It has an end.
                assert!(whole(&fs, dir).len() <= names as usize);
                continue;
            }
            assert_eq!(whole(&fs, dir), expected, "{what}, {names} names");
            assert_eq!(in_pieces(&fs, dir, 701), expected, "{what}, {names} names");
        }
    }
}

/// Without an index 4096 names are held at a time. The last of them and the
/// first of the others have one position here.
#[test]
fn a_position_goes_on_beyond_the_names_that_are_held() {
    let mut image = image(16, PLAIN);
    patch_superblock(&mut image, |sb| sb[0xFC] = LEGACY);
    let group = groups()
        .into_iter()
        .max_by_key(|names| legacy_hash(&names[0]));
    let group = group.unwrap();
    let hash = legacy_hash(&group[0]);
    let before = (0_u32..).map(|i| format!("{i}").into_bytes());
    let before = before.filter(|name| legacy_hash(name) < hash);
    let (mut fs, dir, file) = mount(&image);
    for name in before.take(4095).chain(group) {
        link(&mut fs, dir, &name, file);
    }
    fs.unmount().unwrap();
    let expected = whole(&fs, dir);
    assert!(expected.len() > 4096);
    let mut image = fs.source().bytes();
    let root = place_of(&fs, dir, 0);
    image[root + 24 + 6] = 9;
    let fs = Filesystem::mount(Mem::new(image), at(4)).unwrap();
    assert_eq!(whole(&fs, dir), expected);
    assert_eq!(in_pieces(&fs, dir, 1000), expected);
}

/// Where an index entry has a hash that is too low or too high, names are in a
/// leaf where no search looks for them. A listing has the names that a search
/// finds.
#[test]
fn a_listing_has_the_names_that_a_search_finds() {
    let names = 300;
    let (fs, dir) = indexed(names);
    let plain = fs.source().bytes();
    let entries = index(&plain, place_of(&fs, dir, 0) + ROOT_ENTRIES);
    let middle = entries.len() / 2;
    let hash = |i: usize| le32(&plain, entries[i].0);
    for wrong in [hash(middle - 1) + 2, hash(middle + 1) - 2] {
        let mut image = plain.clone();
        set32(&mut image, entries[middle].0, wrong);
        let fs = Filesystem::mount(Mem::new(image), at(4)).unwrap();
        let inode = fs.inode(dir).unwrap();
        let mut expected = whole(&fs, dir);
        assert_eq!(in_pieces(&fs, dir, 7), expected);
        expected.sort();
        let all = (0..names).map(|i| format!("{i:0>90}").into_bytes());
        let found = all.filter(|name| fs.lookup(&inode, name).unwrap().is_some());
        let found: Vec<_> = found.collect();
        assert!(found.len() < names as usize);
        assert_eq!(expected, found);
    }
}

/// A listing can begin at any number, and has what comes behind it.
#[test]
fn a_listing_begins_anywhere() {
    for names in [5, 700] {
        let (fs, dir) = indexed(names);
        let inode = fs.inode(dir).unwrap();
        let from = |cookie| {
            let mut names = Vec::new();
            fs.read_dir(&inode, cookie, &mut |entry| {
                names.push(entry.next);
                true
            })
            .unwrap();
            names
        };
        let all = from(0);
        assert!(all.is_sorted());
        let mut rng = Rng(7);
        let mut cookies = vec![
            0,
            1,
            1 << 32,
            i64::MAX as u64,
            i64::MAX as u64 - 2,
            u64::MAX,
        ];
        cookies.extend((0..200).map(|_| rng.below(1 << 31) << 32 | rng.below(1 << 32)));
        cookies.extend(all.iter().flat_map(|&next| [next - 1, next, next + 1]));
        for cookie in cookies {
            let behind = all.iter().copied().filter(|&next| next > cookie);
            assert_eq!(from(cookie), behind.collect::<Vec<_>>(), "from {cookie:#x}");
        }
    }
}

/// The positions are the hashes that e2fsprogs has for the names.
#[test]
fn positions_are_the_hashes_of_names() {
    for (version, kind) in [(LEGACY, "legacy"), (HALF_MD4, "half_md4"), (TEA, "tea")] {
        let mut image = image(8, PLAIN);
        patch_superblock(&mut image, |sb| sb[0xFC] = version);
        let seed: Vec<String> = image[1024 + 0xEC..][..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let part = |range: std::ops::Range<usize>| seed[range].concat();
        let seed = [0..4, 4..6, 6..8, 8..10, 10..16].map(part).join("-");
        let (mut fs, dir, file) = mount(&image);
        for i in 0..12 {
            link(&mut fs, dir, "name".repeat(1 + i).as_bytes(), file);
        }
        let inode = fs.inode(dir).unwrap();
        fs.read_dir(&inode, 0, &mut |entry| {
            let name = String::from_utf8_lossy(entry.name);
            let said = debugfs(&image, &format!("dx_hash -h {kind} -s {seed} {name}"));
            let hashes: Vec<u64> = said
                .split("0x")
                .skip(1)
                .map(|hash| {
                    let end = hash.find(|c: char| !c.is_ascii_hexdigit());
                    u64::from_str_radix(&hash[..end.unwrap_or(hash.len())], 16).unwrap()
                })
                .collect();
            let [major, minor] = hashes[..] else {
                panic!("{said:?}");
            };
            let position = major >> 1 << 32 | minor;
            assert_eq!(entry.next, position + 1, "{kind} {name}: {said:?}");
            true
        })
        .unwrap();
    }
}

/// Names that are added, removed and renamed between any two pieces do not
/// change what the listing says of the others.
#[test]
fn a_listing_goes_on_beside_all_changes() {
    for features in [PLAIN, "has_journal,dir_index,inline_data"] {
        let image = image(8, features);
        for seed in 1..=20 {
            let mut rng = Rng(seed);
            let (mut fs, dir, file) = mount(&image);
            let files = [4, 30, 300][seed as usize % 3];
            let mut there = BTreeSet::new();
            for i in 0..files {
                let name = format!("{i}{}", "-".repeat(i % 60)).into_bytes();
                link(&mut fs, dir, &name, file);
                there.insert(name);
            }
            let mut stays = there.clone();
            let mut listed = Vec::new();
            let mut place = Place::default();
            let mut new = 0;
            loop {
                let next = piece(&fs, dir, &mut place, 1 + rng.below(9) as usize);
                if next.is_empty() {
                    break;
                }
                listed.extend(next);
                for _ in 0..rng.below(8) {
                    let nth = rng.below(there.len().max(1) as u64) as usize;
                    let old = there.iter().nth(nth).cloned();
                    new += 1;
                    let name = format!("new-{new}-{}", "+".repeat(new % 90)).into_bytes();
                    match (rng.below(4), old) {
                        (0, Some(old)) => {
                            fs.unlink(dir, &old, at(5)).unwrap();
                            there.remove(&old);
                            stays.remove(&old);
                        }
                        (1, Some(old)) => {
                            let how = Rename::NoReplace;
                            fs.rename(dir, &old, dir, &name, how, at(5)).unwrap();
                            there.remove(&old);
                            stays.remove(&old);
                            there.insert(name);
                        }
                        _ if new < 400 => {
                            link(&mut fs, dir, &name, file);
                            there.insert(name);
                        }
                        _ => {}
                    }
                }
            }
            let names: BTreeSet<_> = listed.iter().cloned().collect();
            assert_eq!(names.len(), listed.len(), "seed {seed}: a name twice");
            let missing: Vec<_> = stays.difference(&names).collect();
            assert!(missing.is_empty(), "seed {seed}: {missing:?} missing");
            fs.unmount().unwrap();
            assert_clean(&fs.source().bytes());
        }
    }
}
