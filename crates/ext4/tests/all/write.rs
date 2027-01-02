//! The writer against e2fsck: each test changes an image mke2fs made,
//! unmounts it, and has `e2fsck -fn` find it clean and the reader find
//! what the test wrote.

use crate::rw;

use std::slice::from_ref;

use ext4::{
    Error, Filesystem, NewNode, NodeKind, Rename, Run, Xattr, XattrSet, CHANGEABLE_FLAGS,
    FILE_BLOCKS_MAX,
};
use rw::churn::{churn, churn_dirs};
use rw::{assert_clean, at, debugfs_script, ext4_image, Mem, Rig};

const ROOT: u32 = 2;
const MIB: u64 = 1 << 20;

#[test]
fn mount_and_unmount_leave_the_image_clean() {
    let rig = Rig::mount(ext4_image(32 * MIB, &[]));
    rig.finish();
}

#[test]
fn inode_flags_last_and_pass_to_new_inodes() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let dir = rig.create(ROOT, b"dir", NodeKind::Directory).unwrap();
    let now = rig.now();
    const COMPR_SYNC_DAX: u32 = 0x0200_000c;
    const NODUMP_NOATIME: u32 = 0xc0;
    rig.fs.set_flags(dir, u32::MAX, now).unwrap();
    let file = rig.create(dir, b"file", NodeKind::Regular).unwrap();
    let link = rig.create(dir, b"link", NodeKind::Symlink(b"to")).unwrap();
    let mut rig = Rig::mount(rig.finish());
    let flags = |ino| rig.fs.inode(ino).unwrap().flags & CHANGEABLE_FLAGS;
    assert_eq!(flags(dir), CHANGEABLE_FLAGS);
    assert_eq!(flags(file), NODUMP_NOATIME | COMPR_SYNC_DAX);
    assert_eq!(flags(link), NODUMP_NOATIME);
    rig.fs.set_flags(dir, 0, now).unwrap();
    rig.fs.set_flags(file, 0, now).unwrap();
    rig.finish();
}

#[test]
fn creates_files_directories_and_links() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let file = rig.create(ROOT, b"hello.txt", NodeKind::Regular).unwrap();
    rig.write(file, 0, b"hello, ext4\n").unwrap();
    let dir = rig.create(ROOT, b"sub", NodeKind::Directory).unwrap();
    let nested = rig.create(dir, b"nested", NodeKind::Regular).unwrap();
    rig.write(nested, 0, &rw::pattern(1, 100_000)).unwrap();
    rig.create(dir, b"short", NodeKind::Symlink(b"nested"))
        .unwrap();
    rig.create(dir, b"long", NodeKind::Symlink(&[b'x'; 200]))
        .unwrap();
    rig.create(ROOT, b"fifo", NodeKind::Fifo).unwrap();
    rig.link(ROOT, b"again", nested).unwrap();
    rig.rename(ROOT, b"hello.txt", dir, b"moved.txt", Rename::NoReplace)
        .unwrap();
    rig.check_live();
    rig.finish();
}

/// The whiteout takes the place of the source in the same directory block,
/// whether the source is a directory, and whether a target is replaced.
#[test]
fn a_rename_leaves_a_whiteout() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let dir = rig.create(ROOT, b"dir", NodeKind::Directory).unwrap();
    for name in [&b"a"[..], b"b", b"c"] {
        rig.create(ROOT, name, NodeKind::Regular).unwrap();
    }
    let whiteout = |replace| Rename::Whiteout {
        replace,
        uid: 7,
        gid: 8,
    };
    rig.rename(ROOT, b"a", ROOT, b"moved", whiteout(false))
        .unwrap();
    rig.rename(ROOT, b"b", dir, b"moved", whiteout(true))
        .unwrap();
    let taken = rig.rename(ROOT, b"c", ROOT, b"moved", whiteout(false));
    assert!(matches!(taken, Err(Error::Exists)), "{taken:?}");
    rig.rename(ROOT, b"c", ROOT, b"moved", whiteout(true))
        .unwrap();
    rig.create(ROOT, b"other", NodeKind::Directory).unwrap();
    rig.rename(ROOT, b"other", dir, b"other", whiteout(false))
        .unwrap();
    let root = rig.fs.root().unwrap();
    for name in [&b"a"[..], b"b", b"c", b"other"] {
        let ino = rig.fs.lookup(&root, name).unwrap().unwrap().ino;
        let inode = rig.fs.inode(ino).unwrap();
        assert_eq!((inode.uid, inode.gid, inode.perm()), (7, 8, 0));
        assert_eq!(inode.links, 1);
    }
    rig.check_live();
    rig.finish();
}

#[test]
fn a_directory_does_not_move_below_itself() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let top = rig.create(ROOT, b"top", NodeKind::Directory).unwrap();
    let mid = rig.create(top, b"mid", NodeKind::Directory).unwrap();
    let low = rig.create(mid, b"low", NodeKind::Directory).unwrap();
    rig.create(low, b"file", NodeKind::Regular).unwrap();
    for (from, to) in [
        ((ROOT, &b"top"[..]), (low, &b"new"[..])),
        ((top, b"mid"), (low, b"new")),
        ((mid, b"low"), (low, b"new")),
    ] {
        for mode in [Rename::Replace, Rename::NoReplace] {
            let moved = rig.rename(from.0, from.1, to.0, to.1, mode);
            assert!(matches!(moved, Err(Error::Invalid)), "{moved:?}");
        }
        for (from, to) in [(from, (low, &b"file"[..])), ((low, b"file"), from)] {
            let moved = rig.rename(from.0, from.1, to.0, to.1, Rename::Exchange);
            assert!(matches!(moved, Err(Error::Invalid)), "{moved:?}");
        }
    }
    rig.rename(mid, b"low", top, b"low", Rename::Replace)
        .unwrap();
    rig.rename(top, b"mid", low, b"mid", Rename::Replace)
        .unwrap();
    let moved = rig.rename(top, b"low", mid, b"new", Rename::Replace);
    assert!(matches!(moved, Err(Error::Invalid)), "{moved:?}");
    rig.check_live();
    rig.finish();
}

/// The `..` of the directory at the top of a damaged tree leads to each of
/// those below it in turn, and a walk up goes round for ever.
#[test]
fn a_directory_does_not_move_into_a_tree_that_goes_round() {
    let mut rig = Rig::mount(ext4_image(
        32 * MIB,
        &["-O", "^metadata_csum,^metadata_csum_seed"],
    ));
    rig.create(ROOT, b"moved", NodeKind::Directory).unwrap();
    let mut dirs = vec![ROOT];
    for _ in 0..9 {
        let above = *dirs.last().unwrap();
        dirs.push(rig.create(above, b"dir", NodeKind::Directory).unwrap());
    }
    let image = rig.finish();
    // The directory's own block starts with `.` and `..`, and a copy of it in
    // the journal does too.
    let dot = [&dirs[1].to_le_bytes()[..], &[12, 0, 1, 2, b'.', 0, 0, 0]].concat();
    let dots = [&dot[..], &ROOT.to_le_bytes()].concat();
    let blocks = image.chunks(4096).enumerate();
    let blocks: Vec<_> = blocks
        .filter(|(_, block)| block.starts_with(&dots))
        .map(|(number, _)| number * 4096 + dot.len())
        .collect();
    assert!(!blocks.is_empty());
    for to in &dirs[1..] {
        let mut image = image.clone();
        for &above in &blocks {
            image[above..above + 4].copy_from_slice(&to.to_le_bytes());
        }
        let mut fs = Filesystem::mount(Mem::new(image), rw::at(1_700_000_100)).unwrap();
        let now = rw::at(1_700_000_200);
        let moved = fs.rename(ROOT, b"moved", dirs[9], b"moved", Rename::Replace, now);
        assert!(matches!(moved, Err(Error::Corrupt(_))), "{moved:?}");
    }
}

/// Directories that move, trade places, go and come again with the inode of
/// another: each is known to be where it is, so none moves below itself and
/// any other move works.
#[test]
fn directories_move_anywhere_but_below_themselves() {
    for seed in 1..=8 {
        let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
        let refused = churn_dirs(&mut rig, seed, 1500);
        assert!(refused > 100, "{refused}");
        rig.check_live();
        rig.finish();
    }
}

fn churn_image(image: Vec<u8>, seeds: std::ops::RangeInclusive<u64>, steps: usize, max_write: u64) {
    for seed in seeds {
        let mut rig = Rig::mount(image.clone());
        churn(&mut rig, seed, steps, max_write);
        rig.check_live();
        rig.finish();
    }
}

#[test]
fn random_operations_match_the_model() {
    churn_image(ext4_image(64 * MIB, &[]), 1..=4, 1500, 40_000);
}

#[test]
fn random_operations_on_1k_blocks() {
    let features = format!("none,{}", rw::EXT4);
    let image = rw::mkfs(32 * MIB, &["-b", "1024", "-I", "256", "-O", &features]);
    churn_image(image, 1..=3, 1500, 20_000);
}

#[test]
fn random_operations_with_inline_data() {
    churn_image(
        ext4_image(32 * MIB, &["-O", "inline_data"]),
        1..=3,
        1500,
        6_000,
    );
}

#[test]
fn random_operations_without_metadata_csum() {
    let image = rw::mkfs(
        32 * MIB,
        &[
            "-b",
            "4096",
            "-O",
            "none,has_journal,ext_attr,dir_index,filetype,extent,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,uninit_bg",
        ],
    );
    churn_image(image, 1..=2, 1500, 20_000);
}

#[test]
fn random_operations_with_descriptors_in_their_meta_groups() {
    // A block describes 16 groups, of which the first, the second and the last
    // hold it.
    let features = format!("none,{},meta_bg,^resize_inode", rw::EXT4);
    let image = rw::mkfs(
        32 * MIB,
        &["-b", "1024", "-g", "1024", "-N", "2048", "-O", &features],
    );
    churn_image(image, 1..=2, 1500, 20_000);
}

#[test]
fn random_operations_without_a_journal_on_small_inodes() {
    let image = rw::mkfs(
        32 * MIB,
        &["-b", "4096", "-I", "128", "-O", "none,ext_attr,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,metadata_csum"],
    );
    churn_image(image, 1..=2, 1500, 20_000);
}

#[test]
fn large_directories_grow_an_htree_and_shrink() {
    let mut rig = Rig::mount(ext4_image(64 * MIB, &["-N", "12000"]));
    let dir = rig.create(ROOT, b"big", NodeKind::Directory).unwrap();
    for i in 0..10_000 {
        let name = format!("a-file-with-a-longish-name-{i:05}");
        rig.create(dir, name.as_bytes(), NodeKind::Regular).unwrap();
        rig.maybe_commit();
    }
    rig.check_live();
    rig.fs.commit().unwrap();
    for i in (0..10_000).step_by(3) {
        let name = format!("a-file-with-a-longish-name-{i:05}");
        rig.unlink(dir, name.as_bytes()).unwrap();
        rig.maybe_commit();
    }
    rig.check_live();
    let image = rig.finish();
    let inode = rw::debugfs(&image, "stat /big");
    assert!(
        inode.contains("Flags: 0x81000"),
        "the directory is not indexed:\n{inode}"
    );
}

#[test]
fn inline_files_and_directories_grow_out_of_the_inode() {
    let mut tree: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..12 {
        tree.push((format!("small-{i}"), rw::pattern(i, 20 + 10 * i as usize)));
        tree.push((format!("dir-{i}/"), Vec::new()));
        for j in 0..i {
            tree.push((
                format!("dir-{i}/f{j}"),
                rw::pattern(100 + j, j as usize * 7),
            ));
        }
    }
    let tree: Vec<(&str, &[u8])> = tree
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_slice()))
        .collect();
    let image = rw::mkfs_tree(
        32 * MIB,
        &[
            "-b",
            "4096",
            "-I",
            "256",
            "-O",
            &format!("none,{},inline_data", rw::EXT4),
        ],
        &tree,
    );
    let listing = rw::debugfs(&image, "stat /small-3");
    assert!(
        listing.contains("Size of inline data"),
        "mke2fs made no inline file:\n{listing}"
    );
    for seed in 1..=3 {
        let mut rig = Rig::mount(image.clone());
        churn(&mut rig, seed, 800, 3_000);
        rig.check_live();
        rig.finish();
    }
    // Fill an inline directory until it moves to a block, then empty it.
    let mut rig = Rig::mount(image);
    let small = rig.model_lookup(ROOT, b"small-3");
    let inode = rig.fs.inode(small).unwrap();
    let (offset, len, inline) = rig.fs.resident_extent(&inode, false).unwrap().unwrap();
    assert!(inline && offset != 0);
    assert_eq!(len, inode.size);
    let dir = rig.model_lookup(ROOT, b"dir-2");
    for i in 0..200 {
        rig.create(dir, format!("entry-{i}").as_bytes(), NodeKind::Regular)
            .unwrap();
    }
    for i in 0..200 {
        rig.unlink(dir, format!("entry-{i}").as_bytes()).unwrap();
    }
    let small = rig.model_lookup(ROOT, b"small-5");
    rig.truncate(small, 10).unwrap();
    rig.truncate(small, 100).unwrap();
    rig.truncate(small, 5000).unwrap();
    rig.finish();
}

/// Where inode `ino` is in `image`, whose blocks have 4096 bytes.
fn place(image: &[u8], ino: u32) -> std::ops::Range<usize> {
    let said = rw::debugfs(image, &format!("imap <{ino}>"));
    let (block, offset) = said
        .split_once("located at block ")
        .and_then(|(_, at)| at.trim().split_once(", offset 0x"))
        .unwrap_or_else(|| panic!("no place of inode {ino}: {said}"));
    let offset = usize::from_str_radix(offset, 16).unwrap();
    let start = block.parse::<usize>().unwrap() * 4096 + offset;
    start..start + 256
}

/// Where the hash of the attribute `name` with the prefix `index` is in
/// `inode`.
fn hash_of(inode: &[u8], index: u8, name: &[u8]) -> usize {
    let head = [name.len() as u8, index];
    let entry = (160..inode.len() - 16)
        .find(|&at| inode[at..].starts_with(&head) && inode[at + 16..].starts_with(name));
    entry.expect("the attribute is in the inode") + 12
}

/// Gives the inline directory `dir` of `image` more names for `file`, its
/// only one, in the attribute, as Linux does once the block map is full.
fn grow_inline(image: &mut [u8], dir: u32, file: u32, names: [&[u8; 24]; 2]) {
    let links = place(image, file).start + 0x1a;
    image[links] += 2;
    let at = place(image, dir);
    let inode = &mut image[at];
    inode[4] = 128;
    // The offset of the value from the first entry, at 164, and its length.
    inode[166] = 24;
    inode[172] = 68;
    for (at, len, name) in [(188, 32, names[0]), (220, 36, names[1])] {
        inode[at..at + 4].copy_from_slice(&file.to_le_bytes());
        inode[at + 4..at + 8].copy_from_slice(&[len, 0, 24, 1]);
        inode[at + 8..at + 32].copy_from_slice(name);
    }
}

/// As on Linux, which changes the names of an inline directory in place and
/// leaves the rest of the attribute that holds them, a hash too.
#[test]
fn attributes_in_the_inode_have_no_hash() {
    const DATA: (u8, &[u8]) = (7, b"data");
    const FIRST: &[u8; 24] = b"1-name-of-twenty-four-ch";
    const SECOND: &[u8; 24] = b"2-name-of-twenty-four-ch";
    // Without checksums, so that the test can write to an inode.
    let features = rw::EXT4.replace("metadata_csum,metadata_csum_seed,", "");
    let features = format!("none,{features},inline_data");
    let options = ["-b", "4096", "-I", "256", "-O", &features];
    let tree: [(&str, &[u8]); 2] = [("dir/", b""), ("dir/0-name-of-twenty-four-ch", b"")];
    let mut image = rw::mkfs_tree(16 * MIB, &options, &tree);
    let rig = Rig::mount(image.clone());
    let dir = rig.model_lookup(ROOT, b"dir");
    let only = rig.model_lookup(dir, b"0-name-of-twenty-four-ch");
    grow_inline(&mut image, dir, only, [FIRST, SECOND]);
    rw::assert_clean(&image);

    let mut rig = Rig::mount(image);
    let now = rig.now();
    rig.unlink(dir, FIRST).unwrap();
    let file = rig.create(ROOT, b"file", NodeKind::Regular).unwrap();
    for (name, value) in [
        (&b"user.small"[..], &b"value"[..]),
        (b"security.capability", &[1, 0, 0, 2, 0, 4, 0, 0]),
    ] {
        rig.fs
            .set_xattr(file, name, value, XattrSet::Any, now)
            .unwrap();
    }
    let mut image = rig.finish();
    for (ino, (index, name)) in [
        (dir, DATA),
        (file, (1, b"small")),
        (file, (6, b"capability")),
    ] {
        let inode = &image[place(&image, ino)];
        let at = hash_of(inode, index, name);
        assert_eq!(inode[at..at + 4], [0; 4], "the hash of {index} {name:?}");
    }

    let inode = place(&image, dir);
    let name = inode.start + 220 + 8;
    assert!(image[name..].starts_with(SECOND));
    image[name] = b'3';
    rw::assert_clean(&image);

    // A hash that an entry has all the same is gone with the next change.
    let hash = inode.start + hash_of(&image[inode], DATA.0, DATA.1);
    image[hash..hash + 4].copy_from_slice(&[1, 2, 3, 4]);
    assert!(!rw::fsck(&image).0, "e2fsck takes a hash that is wrong");
    let mut rig = Rig::mount(image);
    rig.unlink(dir, b"3-name-of-twenty-four-ch").unwrap();
    let image = rig.finish();
    assert_eq!(image[hash..hash + 4], [0; 4]);
}

#[test]
fn extended_attributes_in_the_inode_and_a_block() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    let now = rig.now();
    let a = rig.create(ROOT, b"a", NodeKind::Regular).unwrap();
    let b = rig.create(ROOT, b"b", NodeKind::Directory).unwrap();
    let mut want: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for i in 0..40u32 {
        let name = format!("user.attr-{i}").into_bytes();
        let value = rw::pattern(i, (i as usize * 37) % 120);
        rig.fs
            .set_xattr(a, &name, &value, XattrSet::Create, now)
            .unwrap();
        want.push((name, value));
    }
    rig.fs
        .set_xattr(b, b"trusted.small", b"x", XattrSet::Any, now)
        .unwrap();
    assert_eq!(
        rig.fs
            .set_xattr(a, b"user.attr-3", b"again", XattrSet::Create, now),
        Err(ext4::Error::Exists)
    );
    assert_eq!(
        rig.fs
            .set_xattr(a, b"user.missing", b"v", XattrSet::Replace, now),
        Err(ext4::Error::NotFound)
    );
    rig.fs
        .set_xattr(a, b"user.attr-5", b"replaced", XattrSet::Replace, now)
        .unwrap();
    want[5].1 = b"replaced".to_vec();
    for i in (0..40).step_by(3) {
        rig.fs.remove_xattr(a, &want[i].0.clone(), now).unwrap();
    }
    want = want
        .into_iter()
        .enumerate()
        .filter(|(i, _)| i % 3 != 0)
        .map(|(_, w)| w)
        .collect();
    let check = |fs: &ext4::Filesystem<rw::Mem>| {
        let inode = fs.inode(a).unwrap();
        let mut have: Vec<_> = fs
            .xattrs(&inode)
            .unwrap()
            .into_iter()
            .map(|x| (x.name, x.value))
            .collect();
        have.sort();
        let mut sorted = want.clone();
        sorted.sort();
        assert_eq!(have, sorted);
    };
    check(&rig.fs);
    rig.commit();
    let image = rig.finish();
    let fs = ext4::Filesystem::open(
        rw::Mem::new(image.clone()),
        ext4::Options { read_only: true },
    )
    .unwrap();
    check(&fs);
    let listing = rw::debugfs(&image, "ea_list /a");
    assert!(
        listing.contains("user.attr-5 (8) = \"replaced\""),
        "{listing}"
    );
    // Remove them all: the block goes.
    let mut rig = Rig::mount(image);
    let now = rig.now();
    for (name, _) in &want {
        rig.fs.remove_xattr(a, name, now).unwrap();
    }
    let image = rig.finish();
    let stat = rw::debugfs(&image, "stat /a");
    assert!(stat.contains("File ACL: 0"), "{stat}");
}

/// The value of an access control list with an entry for each user from 0
/// up to `users`.
fn acl(users: u32) -> Vec<u8> {
    const NO_ID: u32 = u32::MAX;
    let named = (0..users).map(|user| (2, 7, user));
    let entries = [(1, 6, NO_ID)].into_iter().chain(named).chain([
        (4, 4, NO_ID),
        (16, 6, NO_ID),
        (32, 0, NO_ID),
    ]);
    let mut value = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        value.extend(u16::to_le_bytes(tag));
        value.extend(u16::to_le_bytes(perm));
        value.extend(u32::to_le_bytes(id));
    }
    value
}

#[test]
fn new_inodes_have_their_attributes_from_the_start() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    let lists = |users| {
        ["system.posix_acl_access", "system.posix_acl_default"].map(|name| Xattr {
            name: name.into(),
            value: acl(users),
        })
    };
    let make = |rig: &mut Rig, name: &[u8], kind, xattrs: &[Xattr]| {
        let now = rig.now();
        let node = NewNode {
            xattrs,
            ..Rig::new_node(kind)
        };
        rig.fs.create(ROOT, name, node, now)
    };
    // A short one is in the inode, and a long one in a block.
    let (short, long) = (lists(2), lists(200));
    let kinds = [
        (&b"dir"[..], NodeKind::Directory, &short[..]),
        (b"longdir", NodeKind::Directory, &long[..]),
        (b"file", NodeKind::Regular, &short[..1]),
        (b"longfile", NodeKind::Regular, &long[..1]),
        (b"fifo", NodeKind::Fifo, &long[..1]),
    ];
    for (name, kind, xattrs) in kinds {
        let inode = make(&mut rig, name, kind, xattrs).unwrap().inode;
        assert_eq!(
            inode.blocks != 0,
            kind == NodeKind::Directory || xattrs[0] == long[0]
        );
        assert_eq!(rig.fs.xattrs(&inode).unwrap(), xattrs);
    }

    // What has no room leaves nothing.
    let (too_long, before) = (lists(2000), rig.fs.stats());
    for (name, kind, xattrs) in [
        (&b"none"[..], NodeKind::Directory, &too_long[..1]),
        (b"none", NodeKind::Regular, &too_long[..1]),
        // The first has a block, which the second does not fit.
        (
            b"none",
            NodeKind::Directory,
            &[long[0].clone(), too_long[1].clone()],
        ),
    ] {
        let made = make(&mut rig, name, kind, xattrs);
        assert!(matches!(made, Err(Error::NoSpace)), "{made:?}");
    }
    let now = rig.now();
    let node = NewNode {
        xattrs: &too_long[..1],
        ..Rig::new_node(NodeKind::Regular)
    };
    let made = rig.fs.create_unnamed(ROOT, node, now);
    assert!(matches!(made, Err(Error::NoSpace)), "{made:?}");
    let after = rig.fs.stats();
    assert_eq!(after.free_blocks, before.free_blocks);
    assert_eq!(after.free_inodes, before.free_inodes);

    let node = NewNode {
        xattrs: &long[..1],
        ..Rig::new_node(NodeKind::Regular)
    };
    let unnamed = rig.fs.create_unnamed(ROOT, node, now).unwrap();
    assert_eq!(rig.fs.xattrs(&unnamed).unwrap(), long[..1]);
    rig.fs.link(ROOT, b"linked", unnamed.ino, now).unwrap();
    let image = rig.fs.unmount().map(|_| rig.dev.bytes()).unwrap();
    rw::assert_clean(&image);
    let listing = rw::debugfs(&image, "ea_list /dir");
    let names = ["system.posix_acl_access", "system.posix_acl_default"];
    assert!(names.iter().all(|name| listing.contains(name)), "{listing}");
}

#[test]
fn fallocate_punch_and_unwritten_extents() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let now = rig.now();
    let ino = rig.create(ROOT, b"f", NodeKind::Regular).unwrap();
    // Reserve 4 MiB without changing the size, then 1 MiB past the end.
    rig.fs.fallocate(ino, 0, 4 * MIB, true, now).unwrap();
    assert_eq!(rig.fs.inode(ino).unwrap().size, 0);
    let inode = rig.fs.inode(ino).unwrap();
    let read = rig.now();
    let after = rig.fs.accessed(ino, read).unwrap();
    assert_eq!(after.atime, read);
    assert_eq!(after.ctime, inode.ctime);
    let (blocks, unwritten) = rig.fs.allocation(&inode, 0).unwrap();
    assert!(unwritten && blocks.physical.is_some());
    assert_eq!(rig.fs.map(&inode, 0).unwrap().physical, None);
    assert_eq!(rig.fs.allocation(&inode, 1024).unwrap().0.physical, None);
    // Room is a change of the file, even where it has some.
    let later = rig.now();
    let inode = rig.fs.fallocate(ino, 0, MIB, true, later).unwrap();
    assert_eq!((inode.mtime, inode.ctime), (later, later));
    rig.fs.fallocate(ino, 4 * MIB, MIB, false, now).unwrap();
    rig.model
        .nodes
        .insert(ino, rw::Node::File(vec![0; 5 * MIB as usize]));
    rig.check_live();
    // Writes into the unwritten blocks turn them written.
    rig.write(ino, 100_000, &rw::pattern(4, 300_000)).unwrap();
    rig.write(ino, 4 * MIB + 5, &rw::pattern(5, 10)).unwrap();
    rig.check_live();
    // A hole punched through written and unwritten blocks.
    rig.fs.punch(ino, 200_000, 2 * MIB, now).unwrap();
    let rw::Node::File(content) = rig.model.nodes.get_mut(&ino).unwrap() else {
        unreachable!()
    };
    let bs = 4096u64;
    let (first, end) = (200_000u64.div_ceil(bs) * bs, (200_000 + 2 * MIB) / bs * bs);
    content[first as usize..end as usize].fill(0);
    rig.check_live();
    rig.commit();
    let image = rig.finish();
    let stat = rw::debugfs(&image, "stat /f");
    assert!(stat.contains("[u]"), "no unwritten extent left:\n{stat}");
}

/// What a file has becomes unwritten where it is, so a range larger than
/// what is free can be zeroed, and only its holes take blocks.
#[test]
fn zeroing_takes_room_for_holes_only() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    let ino = rig.create(ROOT, b"f", NodeKind::Regular).unwrap();
    let fill = rig.create(ROOT, b"fill", NodeKind::Regular).unwrap();
    let len = 4 * MIB;
    const BLOCK: u64 = 4096;
    let data = rw::pattern(3, len as usize);
    rig.write(ino, 0, &data).unwrap();
    // A hole of three blocks at the end of the range.
    rig.truncate(ino, len + 3 * BLOCK).unwrap();
    rig.commit();
    let now = rig.now();
    let leave = |rig: &mut Rig, blocks: u64| {
        let free = rig.fs.stats().free_blocks - blocks;
        let at = rig.fs.inode(fill).unwrap().blocks / 8;
        let grown = rig.fs.fallocate(fill, at * BLOCK, free * BLOCK, true, now);
        grown.unwrap();
        assert_eq!(rig.fs.stats().free_blocks, blocks);
    };
    leave(&mut rig, 100);
    let before = rig.fs.inode(ino).unwrap();
    let places = |rig: &Rig| -> Vec<Option<u64>> {
        let inode = rig.fs.inode(ino).unwrap();
        let place = |block| rig.fs.allocation(&inode, block).unwrap().0.physical;
        (0..len / BLOCK).map(place).collect()
    };
    let at = places(&rig);

    // With less room than the holes need, nothing changes.
    leave(&mut rig, 2);
    let got = rig.zero(ino, BLOCK, len + 2 * BLOCK);
    assert_eq!(got, Err(Error::NoSpace));
    assert_eq!(rig.fs.inode(ino).unwrap(), before);
    rig.check_live();

    rig.truncate(ino, len + 2 * BLOCK).unwrap();
    rig.zero(ino, BLOCK, len + BLOCK).unwrap();
    assert_eq!(rig.fs.stats().free_blocks, 0);
    assert_eq!(places(&rig), at);
    rig.check_live();
    rig.finish();
}

/// A block that joins its neighbours leaves a tree that fits in the inode.
/// The file gets a block and loses one of its tree, so its block count stays.
#[test]
fn a_filled_hole_gives_back_the_tree_block() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let now = rig.now();
    let ino = rig.create(ROOT, b"f", NodeKind::Regular).unwrap();
    const BLOCK: u64 = 4096;
    rig.fs.fallocate(ino, 0, 9 * BLOCK, false, now).unwrap();
    for hole in [1, 3, 5, 7] {
        rig.fs.punch(ino, hole * BLOCK, BLOCK, now).unwrap();
    }
    let content = vec![0; 9 * BLOCK as usize];
    rig.model.nodes.insert(ino, rw::Node::File(content));
    // The blocks of the holes are free to use from here on.
    rig.commit();
    let before = rig.fs.inode(ino).unwrap().blocks;
    let runs = rig.fs.allocate_unwritten(ino, 1, 1).unwrap();
    assert_eq!(rig.fs.inode(ino).unwrap().blocks, before);
    assert_eq!(
        rig.fs.allocate_unwritten(ino, 1, 1).unwrap()[0].physical,
        runs[0].physical
    );
    rig.write(ino, BLOCK, &rw::pattern(1, BLOCK as usize))
        .unwrap();
    rig.check_live();
    rig.truncate(ino, 0).unwrap();
    rig.check_live();
    rig.finish();
}

#[test]
fn deep_extent_trees_grow_and_shrink() {
    let features = format!("none,{}", rw::EXT4);
    let image = rw::mkfs(64 * MIB, &["-b", "1024", "-I", "256", "-O", &features]);
    let mut rig = Rig::mount(image);
    let ino = rig.create(ROOT, b"sparse", NodeKind::Regular).unwrap();
    // Every other block: one extent each, enough for a tree of depth 2.
    for i in 0..3000u64 {
        rig.write(ino, i * 2048, &rw::pattern(i as u32, 1024))
            .unwrap();
        rig.maybe_commit();
    }
    rig.check_live();
    rig.commit();
    // debugfs reads the blocks in place, not the log.
    rig.fs.checkpoint().unwrap();
    let stat = rw::debugfs(&rig.dev.bytes(), "ex /sparse");
    assert!(
        stat.lines().any(|l| l.trim_start().starts_with("1/ 2")),
        "no depth-2 tree:\n{}",
        &stat[..stat.len().min(2000)]
    );
    // Fill the holes: the extents merge.
    for i in 0..3000u64 {
        rig.write(ino, i * 2048 + 1024, &rw::pattern(i as u32 + 7, 1024))
            .unwrap();
        rig.maybe_commit();
    }
    rig.check_live();
    rig.truncate(ino, 1_000_000).unwrap();
    rig.truncate(ino, 1_000).unwrap();
    rig.check_live();
    rig.finish();
}

/// A time that inodes cannot hold becomes the nearest they can, and is that
/// when the disk is read again.
#[test]
fn times_out_of_range_go_to_its_ends() {
    let small = format!("none,{}", rw::EXT4.replace("extra_isize,", ""));
    let small = small.replace("metadata_csum,metadata_csum_seed,", "");
    let args = ["-b", "4096", "-I", "128", "-O", &small];
    for (image, last, nsec) in [
        (ext4_image(16 * MIB, &[]), 0x3_7FFF_FFFF, 7),
        (rw::mkfs(16 * MIB, &args), i64::from(i32::MAX), 0),
    ] {
        let mut rig = Rig::mount(image);
        let ino = rig.create(ROOT, b"old", NodeKind::Regular).unwrap();
        let first = i64::from(i32::MIN);
        let time = |sec, nsec| ext4::Time { sec, nsec };
        for (set, held) in [
            (time(last + 1, 7), time(last, 0)),
            (time(i64::MAX, 7), time(last, 0)),
            (time(first - 1, 7), time(first, 0)),
            (time(i64::MIN, 7), time(first, 0)),
            (time(last - 1, 7), time(last - 1, nsec)),
            (time(first + 1, 7), time(first + 1, nsec)),
        ] {
            let attr = ext4::Attr {
                atime: Some(set),
                mtime: Some(set),
                ..ext4::Attr::default()
            };
            let inode = rig.fs.set_attr(ino, attr, rw::at(5)).unwrap();
            assert_eq!((inode.atime, inode.mtime), (held, held), "{set:?}");
            let read = rig.fs.inode(ino).unwrap();
            assert_eq!((read.atime, read.mtime), (held, held), "{set:?} read");
        }
        rig.finish();
    }
}

/// Blocks reserved past the end go when a file is cut to where programs see
/// it end, though the disk has not heard of what they wrote.
#[test]
fn blocks_past_an_end_the_disk_does_not_know_go() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    let ino = rig.create(ROOT, b"reserved", NodeKind::Regular).unwrap();
    let kib = |n: u64| n * 1024;
    let sectors = |bytes: u64| bytes / 512;
    let now = rw::at(5);
    let inode = rig.fs.fallocate(ino, 0, kib(256), true, now).unwrap();
    assert_eq!((inode.size, inode.blocks), (0, sectors(kib(256))));
    // Programs see 128 KiB that wait in memory: a growth keeps the rest.
    let grown = rig.fs.truncate_from(ino, kib(128), kib(192), now).unwrap();
    assert_eq!(grown.blocks, sectors(kib(256)));
    let ino = rig.create(ROOT, b"cut", NodeKind::Regular).unwrap();
    rig.fs.fallocate(ino, 0, kib(256), true, now).unwrap();
    let same = rig.fs.truncate_from(ino, kib(128), kib(128), now).unwrap();
    assert_eq!((same.size, same.blocks), (kib(128), sectors(kib(128))));
    let ino = rig.create(ROOT, b"shorter", NodeKind::Regular).unwrap();
    rig.fs.fallocate(ino, 0, kib(256), true, now).unwrap();
    let less = rig.fs.truncate_from(ino, kib(128), kib(64), now).unwrap();
    assert_eq!((less.size, less.blocks), (kib(64), sectors(kib(64))));
}

/// The images the crafting builder lays out, which carry no journal, take
/// changes as well as mke2fs's do.
#[test]
fn crafted_images_take_changes() {
    use ext4::craft::{Builder, DirFormat, Options};
    let mut builder = Builder::new(Options {
        blocks: 8192,
        inodes_per_group: 1024,
        ..Options::default()
    });
    let dir = builder.dir(ROOT, b"many", DirFormat::Htree { levels: 1 });
    for i in 0..300 {
        builder.file(dir, format!("name-{i}").as_bytes(), b"x");
    }
    builder.inline_file(ROOT, b"inline", b"kept in the inode");
    let image = builder.finish();
    rw::assert_clean(&image);
    let mut rig = Rig::mount(image);
    let many = rig.model_lookup(ROOT, b"many");
    for i in 0..300 {
        rig.unlink(many, format!("name-{i}").as_bytes()).unwrap();
    }
    let file = rig.create(ROOT, b"big", NodeKind::Regular).unwrap();
    rig.write(file, 0, &rw::pattern(4, 3 * MIB as usize))
        .unwrap();
    let inline = rig.model_lookup(ROOT, b"inline");
    rig.write(inline, 0, &rw::pattern(5, 9000)).unwrap();
    rig.check_live();
    rig.finish();
}

/// Writeback's order: blocks given room unwritten and committed, the data
/// written to them, then marked written. A crash before the last step
/// leaves zeros where the data was going, never what the blocks held.
#[test]
fn writeback_marks_blocks_written_after_their_data() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let ino = rig.create(ROOT, b"f", NodeKind::Regular).unwrap();
    // Garbage where the file's blocks will go, as freed blocks hold.
    let runs = rig.fs.allocate_unwritten(ino, 0, 64).unwrap();
    assert!(runs.iter().all(|run| run.unwritten && run.fresh));
    assert_eq!(runs.iter().map(|run| run.len).sum::<u64>(), 64);
    for run in &runs {
        rig.dev.put(
            run.physical * 4096,
            &rw::pattern(9, run.len as usize * 4096),
        );
    }
    rig.commit();
    let before = rig.dev.bytes();
    // A mount replays the log, as after a crash here.
    let fs = ext4::Filesystem::mount(rw::Mem::new(before), rig.now()).unwrap();
    let mut buf = vec![1u8; 64 * 4096];
    let read = fs.read(&fs.inode(ino).unwrap(), 0, &mut buf).unwrap();
    assert_eq!(read, 0, "the size grew before the data was written");

    // Again with a size: the blocks read as zeros until marked written.
    let data = rw::pattern(3, 64 * 4096 - 100);
    let runs = rig.fs.allocate_unwritten(ino, 0, 64).unwrap();
    assert!(runs.iter().all(|run| run.unwritten && !run.fresh));
    let now = rig.now();
    rig.fs
        .written(ino, 0, 0, data.len() as u64, Some(now))
        .unwrap();
    let view = rig.fs.inode(ino).unwrap();
    let read = rig.fs.read(&view, 0, &mut buf).unwrap();
    assert_eq!(read, data.len());
    assert!(
        buf[..read].iter().all(|&b| b == 0),
        "unwritten blocks read garbage"
    );

    let mut at = 0;
    for run in &runs {
        let len = (run.len as usize * 4096).min(data.len() - at);
        rig.dev.put(run.physical * 4096, &data[at..at + len]);
        at += len;
    }
    rig.fs
        .written(ino, 0, 64, data.len() as u64, Some(now))
        .unwrap();
    // A change made after the write keeps its time.
    let (wrote, changed) = (rig.now(), rig.now());
    rig.fs
        .set_attr(ino, ext4::Attr::default(), changed)
        .unwrap();
    let size = data.len() as u64;
    let inode = rig.fs.written(ino, 0, 0, size, Some(wrote)).unwrap();
    assert_eq!((inode.mtime, inode.ctime), (wrote, changed));
    rig.model.nodes.insert(ino, rw::Node::File(data));
    rig.check_live();
    rig.commit();
    rig.finish();
}

/// Writes back a hole of 1000 blocks in a file of `extents` extents while
/// the allocator has only `room` single blocks, then again after a commit.
fn run_out_of_blocks(extents: u64, room: u64) {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &["-O", "^inline_data"]));
    let file = rig.create(ROOT, b"file", NodeKind::Regular).unwrap();
    let block = rw::pattern(7, 4096);
    for at in (0..extents / 2).chain(1500..1500 + extents / 2) {
        rig.write(file, 2 * at * 4096, &block).unwrap();
    }
    let filler = rig.create(ROOT, b"filler", NodeKind::Regular).unwrap();
    rig.commit();
    // All but a few blocks, which the filler's own tree may take.
    let free = rig.fs.stats().free_blocks;
    rig.fs.allocate_unwritten(filler, 0, free - 10).unwrap();
    let left = rig.fs.stats().free_blocks;
    rig.fs.allocate_unwritten(filler, free - 10, left).unwrap();
    assert_eq!(rig.fs.stats().free_blocks, 0);
    // A run of one block leaves the filler's tree without taking a block for
    // it, as the middle of a longer one may.
    let runs = rig.fs.allocate_unwritten(filler, 0, free - 10 + left);
    let single = runs.unwrap().into_iter().filter(|run| run.len == 1);
    let now = rig.now();
    for run in single.step_by(2).take(room as usize) {
        rig.fs.punch(filler, run.logical * 4096, 4096, now).unwrap();
    }
    assert_eq!(rig.fs.stats().free_blocks, room);
    rig.commit();
    rig.unlink(ROOT, b"filler").unwrap();

    // The filler's blocks count as free, but come back with the commit.
    let stats = rig.fs.stats();
    assert!(stats.free_blocks > 2000);
    assert!(stats.free_blocks - stats.uncommitted_blocks <= room);
    let mapped = rig.fs.allocate_unwritten(file, 1400, 1000);
    assert_eq!(mapped, Err(Error::NoSpace));
    rig.check_live();
    rig.commit();
    let runs = rig.fs.allocate_unwritten(file, 1400, 1000).unwrap();
    assert_eq!(runs.iter().map(|run| run.len).sum::<u64>(), 1000);
    rig.check_live();
    rig.commit();
    rig.finish();
}

#[test]
fn a_writeback_that_runs_out_of_blocks_leaves_the_file_whole() {
    // Some of the hole is mapped, and the tree grows, before it fails.
    run_out_of_blocks(340, 60);
    // One leaf is full: the one block there is goes to data, and none is
    // left for the second leaf.
    run_out_of_blocks(340, 1);
    // Four leaves are full: a fifth and an index block over them are
    // needed, and the second of the two is not there.
    run_out_of_blocks(1360, 2);
}

/// The first block changes from leaf to index before commit. Other edited
/// leaves split or disappear in the same transaction. Only surviving leaves
/// should get a leaf checksum, also on a filesystem without a journal.
#[test]
fn edited_leaves_can_become_indexes_or_be_freed_before_commit() {
    for journal in ["has_journal", "none,ext_attr,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,metadata_csum"] {
        let mut rig = Rig::mount(ext4_image(32 * MIB, &["-O", journal]));
        let dir = rig.create(ROOT, b"grow", NodeKind::Directory).unwrap();
        let gone = rig.create(ROOT, b"gone", NodeKind::Directory).unwrap();
        for i in 0..512 {
            let name = format!("name-{i:04}-with-some-length");
            rig.create(dir, name.as_bytes(), NodeKind::Regular).unwrap();
        }
        rig.create(gone, b"file", NodeKind::Regular).unwrap();
        rig.unlink(gone, b"file").unwrap();
        rig.rmdir(ROOT, b"gone").unwrap();
        rig.rename(
            dir,
            b"name-0001-with-some-length",
            dir,
            b"name-0002-with-some-length",
            Rename::Replace,
        )
        .unwrap();
        rig.check_live();
        rig.commit();
        rig.finish();
    }
}

/// Blocks that a caller has to leave are not handed out, while a name that
/// needs none is still made, and the next caller may take them.
#[test]
fn kept_blocks_stay_free() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let free = rig.fs.stats().free_blocks;
    rig.fs.keep_blocks(free - 1);
    rig.create(ROOT, b"last", NodeKind::Directory).unwrap();
    let full = rig.create(ROOT, b"another", NodeKind::Directory);
    assert!(matches!(full, Err(Error::NoSpace)), "{full:?}");
    rig.create(ROOT, b"file", NodeKind::Regular).unwrap();
    assert_eq!(rig.fs.stats().free_blocks, free - 1);
    rig.fs.keep_blocks(0);
    rig.create(ROOT, b"another", NodeKind::Directory).unwrap();
    rig.finish();
}

/// Scattered blocks get their place, and are marked written, all in one call
/// as they do one by one.
#[test]
fn scattered_ranges_go_in_one_pass() {
    const BLOCKS: u64 = 3000;
    let mut rig = Rig::mount(ext4_image(64 * MIB, &[]));
    let ranges: Vec<_> = (0..BLOCKS).map(|i| 3 * i..3 * i + 1 + i % 2).collect();
    let mut maps = Vec::new();
    for name in [&b"together"[..], b"apart"] {
        let ino = rig.create(ROOT, name, NodeKind::Regular).unwrap();
        // Something in the middle is there already.
        rig.fs.allocate_unwritten(ino, 1000, 50).unwrap();
        let runs = match name {
            b"together" => rig.fs.allocate_ranges(ino, &ranges, 0).unwrap(),
            _ => {
                let one = |range: &std::ops::Range<u64>| {
                    let count = range.end - range.start;
                    rig.fs.allocate_unwritten(ino, range.start, count).unwrap()
                };
                ranges.iter().flat_map(one).collect()
            }
        };
        let mut content = vec![0u8; (3 * BLOCKS * 4096) as usize];
        for run in &runs {
            let at = (run.logical * 4096) as usize;
            let data = rw::pattern(run.logical as u32, run.len as usize * 4096);
            rig.dev.put(run.physical * 4096, &data);
            content[at..at + data.len()].copy_from_slice(&data);
        }
        let (size, now) = (content.len() as u64, rig.now());
        // The last hundred stay unwritten and read as zeros.
        let (done, left) = ranges.split_at(ranges.len() - 100);
        content[(left[0].start * 4096) as usize..].fill(0);
        match name {
            b"together" => {
                rig.fs.ranges_written(ino, done, size, Some(now)).unwrap();
            }
            _ => {
                for range in done {
                    let count = range.end - range.start;
                    rig.fs.written(ino, range.start, count, 0, None).unwrap();
                }
                rig.fs.written(ino, 0, 0, size, Some(now)).unwrap();
            }
        }
        rig.model.nodes.insert(ino, rw::Node::File(content));
        let inode = rig.fs.inode(ino).unwrap();
        let map = |block| {
            let (mapping, unwritten) = rig.fs.allocation(&inode, block).unwrap();
            (mapping.physical.is_some(), unwritten)
        };
        maps.push((0..3 * BLOCKS).map(map).collect::<Vec<_>>());
    }
    assert_eq!(maps[0], maps[1]);
    rig.check_live();
    rig.finish();
}

/// No file gets the last of 2^32 blocks, but one may have it that a kernel
/// wrote which allowed that. It can be read, cut and removed.
#[test]
fn a_file_with_the_last_block_can_be_read_and_removed() {
    let bs = 4096;
    let most = FILE_BLOCKS_MAX * bs;
    for cut in [None, Some(most), Some(100)] {
        let data = [7; 4096];
        // Moves the one extent of the file to the end.
        let script = "write {dir}/data far\n\
                      set_inode_field far block[3] 0xffffffff\n\
                      set_inode_field far size 17592186044416\n";
        let image = debugfs_script(&ext4_image(8 * MIB, &[]), script, &[("data", &data)]);
        let dev = Mem::new(image);
        let mut fs = Filesystem::mount(dev.clone(), at(1_700_000_100)).unwrap();
        let free = fs.stats().free_blocks;
        let ino = fs
            .lookup(&fs.inode(ROOT).unwrap(), b"far")
            .unwrap()
            .unwrap()
            .ino;
        let inode = fs.inode(ino).unwrap();
        assert_eq!(inode.size, most + bs);
        let mut held = [0; 4096];
        assert_eq!(fs.read(&inode, most, &mut held), Ok(4096));
        assert_eq!(held, data);
        assert_eq!(fs.read(&inode, most - bs, &mut held), Ok(4096));
        assert_eq!(held, [0; 4096]);
        let now = at(1_700_000_200);
        let more = fs.fallocate(ino, most - bs, 2 * bs, true, now);
        assert_eq!(more.map(drop), Err(Error::FileTooBig));
        if let Some(size) = cut {
            assert_eq!(fs.truncate(ino, size, now).unwrap().size, size);
        }
        fs.unlink(ROOT, b"far", now).unwrap();
        fs.release(ino, now).unwrap();
        assert_eq!(fs.stats().free_blocks, free + 1);
        fs.unmount().unwrap();
        assert_clean(&dev.bytes());
    }
}

/// Where the blocks `first..first + count` of file `ino` are, as the inode
/// alone tells.
fn in_place(rig: &Rig, ino: u32, first: u64, count: u64) -> Option<Vec<Run>> {
    let inode = rig.fs.inode(ino).unwrap();
    let range = first..first + count;
    inode.written_runs(from_ref(&range), &rig.fs.data_blocks())
}

/// What the inode alone says of blocks that hold data is what a writeback gets
/// that takes the filesystem to change it.
#[test]
fn blocks_that_hold_data_are_found_without_a_change() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let ino = rig.create(ROOT, b"f", NodeKind::Regular).unwrap();
    const BLOCK: u64 = 4096;
    rig.write(ino, 0, &rw::pattern(1, 8 * BLOCK as usize))
        .unwrap();
    rig.write(ino, 12 * BLOCK, &rw::pattern(2, 4 * BLOCK as usize))
        .unwrap();
    let ranges = [1..3, 5..8, 13..16];
    let given = rig.fs.allocate_ranges(ino, &ranges, 0).unwrap();
    assert!(given.iter().all(|run| !run.unwritten && !run.fresh));
    let inode = rig.fs.inode(ino).unwrap();
    let alone = inode.written_runs(&ranges, &rig.fs.data_blocks());
    assert_eq!(alone, Some(given));

    // A hole, one at the end of data, and one after the last block.
    for (first, count) in [(9, 1), (7, 2), (15, 2), (40, 1)] {
        assert_eq!(in_place(&rig, ino, first, count), None, "{first}");
    }
    // Blocks that read as zeros until their data is there.
    rig.fs.allocate_unwritten(ino, 8, 4).unwrap();
    assert_eq!(in_place(&rig, ino, 8, 1), None);
    assert_eq!(in_place(&rig, ino, 6, 4), None);
    assert!(in_place(&rig, ino, 6, 2).is_some());
    // Damage that leads out of the filesystem is not followed.
    let inode = rig.fs.inode(ino).unwrap();
    assert_eq!(inode.written_runs(from_ref(&(1..2)), &(1..2)), None);
}

/// The inode has no room for the whole map of a file in many pieces.
#[test]
fn the_inode_does_not_know_the_blocks_of_a_file_in_many_pieces() {
    let mut rig = Rig::mount(ext4_image(32 * MIB, &[]));
    let ino = rig.create(ROOT, b"f", NodeKind::Regular).unwrap();
    for piece in 0..5u64 {
        assert_eq!(in_place(&rig, ino, 0, 1).is_some(), piece > 0);
        rig.write(ino, piece * 2 * 4096, &rw::pattern(piece as u32, 4096))
            .unwrap();
    }
    assert_eq!(in_place(&rig, ino, 0, 1), None);
}

/// A directory has up to 65000 links, as on Linux. With `dir_nlink` it then
/// goes to 1, for "many", and stays there.
#[test]
fn a_directory_has_as_many_links_as_on_linux() {
    let without = rw::EXT4.replace("dir_nlink,", "");
    for (features, last) in [(rw::EXT4, 1), (&without, 65_000)] {
        let features = format!("none,{features}");
        let image = rw::mkfs(16 << 20, &["-b", "4096", "-I", "256", "-O", &features]);
        let image = rw::debugfs_script(&image, "sif / links_count 64999\n", &[]);
        let mut fs = Filesystem::mount(rw::Mem::new(image), rw::at(1)).unwrap();
        let mut make = |name: &[u8]| {
            let node = rw::Rig::new_node(NodeKind::Directory);
            fs.create(2, name, node, rw::at(2))
                .map(|made| made.dir.links)
        };
        assert_eq!(make(b"one"), Ok(65_000));
        let more = make(b"two");
        match last {
            1 => assert_eq!((more, make(b"three")), (Ok(1), Ok(1))),
            _ => assert_eq!(more, Err(Error::TooManyLinks)),
        }
    }
}
