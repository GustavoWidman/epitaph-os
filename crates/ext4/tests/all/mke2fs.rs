//! Reading an image e2fsprogs made (`tests/all/data/mke2fs.sh`): 4096-byte
//! blocks, metadata_csum with metadata_csum_seed, inline files and
//! directories, an htree directory and attributes set by debugfs.

use crate::common;
use crate::rw;

use common::*;
use ext4::{FileType, Filesystem, Mapping, Options};

const IMAGE: &[u8] = include_bytes!("data/mke2fs.img");

fn child(fs: &ext4::Filesystem<Disk<'_>>, dir: &ext4::Inode, name: &str) -> ext4::Inode {
    let entry = fs
        .lookup(dir, name.as_bytes())
        .unwrap()
        .unwrap_or_else(|| panic!("{name}"));
    fs.inode(entry.ino).unwrap()
}

fn contents(fs: &ext4::Filesystem<Disk<'_>>, inode: &ext4::Inode) -> Vec<u8> {
    let mut data = vec![0; inode.size as usize];
    assert_eq!(fs.read(inode, 0, &mut data).unwrap(), data.len());
    data
}

#[test]
fn superblock_matches_mke2fs() {
    let fs = open(IMAGE);
    let stats = fs.stats();
    assert_eq!(
        (stats.block_size, stats.blocks, stats.inodes),
        (4096, 64, 64)
    );
    assert_eq!((stats.free_blocks, stats.free_inodes), (2, 46));
    assert_eq!(&stats.label[..7], b"mke2fs\0");
    assert_eq!(stats.uuid[..4], [0x0F, 0x1E, 0x2D, 0x3C]);
}

#[test]
fn root_lists_what_mke2fs_copied() {
    let fs = open(IMAGE);
    let root = fs.root().unwrap();
    let mut names = Vec::new();
    fs.read_dir(&root, 0, &mut |entry| {
        names.push((
            String::from_utf8(entry.name.to_vec()).unwrap(),
            entry.file_type,
        ));
        true
    })
    .unwrap();
    names.sort();
    assert_eq!(
        names,
        [
            ("big.txt".into(), FileType::Regular),
            ("fast-link".into(), FileType::Symlink),
            ("hello.txt".into(), FileType::Regular),
            ("lost+found".into(), FileType::Directory),
            ("many".into(), FileType::Directory),
            ("slow-link".into(), FileType::Symlink),
            ("sub".into(), FileType::Directory),
        ]
    );
}

#[test]
fn files_read_back() {
    let fs = open(IMAGE);
    let root = fs.root().unwrap();

    let hello = child(&fs, &root, "hello.txt");
    assert!(hello.is_inline());
    assert_eq!((hello.uid, hello.gid), (501, 20));
    assert_eq!(contents(&fs, &hello), b"hello, ext4\n");

    let big = child(&fs, &root, "big.txt");
    let expected: String = (0..4000)
        .map(|i| format!("line {i:05} of a file that spans several blocks\n"))
        .collect();
    assert_eq!(contents(&fs, &big), expected.as_bytes());
    // debugfs: (0-10):7-17, (11-25):19-33, (26-45):38-57.
    assert_eq!(
        mappings(&fs, &big).unwrap(),
        [
            Mapping {
                physical: Some(7),
                len: 11
            },
            Mapping {
                physical: Some(19),
                len: 15
            },
            Mapping {
                physical: Some(38),
                len: 20
            },
        ]
    );

    let nested = child(&fs, &child(&fs, &root, "sub"), "nested.txt");
    assert_eq!(contents(&fs, &nested), b"nested\n");
    assert_eq!(nested.links, 301);
}

#[test]
fn symlinks_read_back() {
    let fs = open(IMAGE);
    let root = fs.root().unwrap();
    assert_eq!(
        fs.read_link(&child(&fs, &root, "fast-link")).unwrap(),
        b"hello.txt"
    );
    let slow = format!("{}target", "long/".repeat(20));
    assert_eq!(
        fs.read_link(&child(&fs, &root, "slow-link")).unwrap(),
        slow.as_bytes()
    );
}

#[test]
fn attributes_set_by_debugfs_read_back() {
    let fs = open(IMAGE);
    let root = fs.root().unwrap();
    let names = |inode| {
        fs.xattrs(&inode)
            .unwrap()
            .into_iter()
            .map(|xattr| (String::from_utf8(xattr.name).unwrap(), xattr.value))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(child(&fs, &root, "hello.txt")),
        [("user.color".into(), b"blue".to_vec())]
    );
    let numbers: Vec<String> = (1..=40).map(|i| i.to_string()).collect();
    let long = format!(
        "a value long enough that it will not fit in the inode body, {}\n",
        numbers.join(" ")
    );
    assert_eq!(
        names(child(&fs, &root, "big.txt")),
        [("user.long".into(), long.into_bytes())]
    );
}

#[test]
fn htree_and_inline_directories_resolve() {
    let fs = open(IMAGE);
    let root = fs.root().unwrap();
    let many = child(&fs, &root, "many");
    let sub = child(&fs, &root, "sub");
    assert!(sub.is_inline());
    let nested = fs.lookup(&sub, b"nested.txt").unwrap().unwrap().ino;
    let mut count = 0;
    fs.read_dir(&many, 0, &mut |entry| {
        assert_eq!(entry.ino, nested);
        count += 1;
        true
    })
    .unwrap();
    assert_eq!(count, 300);
    for i in 0..300 {
        let name = format!("name-{i:03}");
        assert_eq!(
            fs.lookup(&many, name.as_bytes()).unwrap().unwrap().ino,
            nested,
            "{name}"
        );
    }
    assert_eq!(fs.lookup(&many, b"name-300").unwrap(), None);
    assert_eq!(fs.lookup(&sub, b"..").unwrap().unwrap().ino, 2);
    assert!(walk(&fs).is_ok());
}

/// `mke2fs` writes how many blocks the filesystem's own tables and journal
/// take to `s_overhead_clusters`.
#[test]
fn own_blocks_match_mke2fs() {
    const MIB: u64 = 1 << 20;
    let formats: [&[&str]; 7] = [
        &["-b", "4096"],
        &["-b", "1024"],
        &["-b", "2048", "-I", "128"],
        &["-b", "1024", "-O", "^has_journal"],
        &["-b", "1024", "-O", "^resize_inode,^flex_bg"],
        &["-b", "1024", "-O", "sparse_super2"],
        &["-b", "1024", "-O", "meta_bg,^resize_inode"],
    ];
    for format in formats {
        let image = rw::mkfs(200 * MIB, format);
        let source = rw::Mem::new(image.clone());
        let fs = Filesystem::open(source, Options { read_only: true }).unwrap();
        let written = u32::from_le_bytes(image[1024 + 0x248..][..4].try_into().unwrap());
        assert_eq!(fs.stats().own_blocks, u64::from(written), "{format:?}");
    }
}
