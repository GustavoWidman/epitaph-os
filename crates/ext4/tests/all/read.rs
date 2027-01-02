//! Reading crafted images: every kind of inode, file layout and directory.

use crate::common;

use common::*;
use ext4::{DirEntry, Error, FileType, Mapping, Time};

fn both_sizes(test: impl Fn(&Sample)) {
    for block_size in [1024, 4096] {
        test(&sample(block_size, false));
    }
}

fn lookup(fs: &ext4::Filesystem<Disk<'_>>, path: &str) -> u32 {
    let mut inode = fs.root().unwrap();
    for part in path.split('/') {
        let entry = fs
            .lookup(&inode, part.as_bytes())
            .unwrap()
            .unwrap_or_else(|| panic!("{path} not found"));
        inode = fs.inode(entry.ino).unwrap();
    }
    inode.ino
}

fn read_all(fs: &ext4::Filesystem<Disk<'_>>, ino: u32) -> Vec<u8> {
    let inode = fs.inode(ino).unwrap();
    let mut data = vec![0xEE; inode.size as usize + 10];
    let n = fs.read(&inode, 0, &mut data).unwrap();
    data.truncate(n);
    data
}

fn list(fs: &ext4::Filesystem<Disk<'_>>, ino: u32) -> Vec<(Vec<u8>, u32, FileType)> {
    let dir = fs.inode(ino).unwrap();
    let mut entries = Vec::new();
    fs.read_dir(&dir, 0, &mut |entry| {
        entries.push((entry.name.to_vec(), entry.ino, entry.file_type));
        true
    })
    .unwrap();
    entries
}

#[test]
fn paths_resolve_to_the_inodes_made() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        for (&path, &ino) in &sample.inos {
            assert_eq!(lookup(&fs, path), ino, "{path}");
        }
    });
}

#[test]
fn root_lists_every_entry_with_its_type() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        let mut names: Vec<_> = list(&fs, 2)
            .into_iter()
            .map(|(name, ino, file_type)| (String::from_utf8(name).unwrap(), ino, file_type))
            .collect();
        names.sort();
        let mut expected: Vec<_> = sample
            .inos
            .iter()
            .filter(|(path, _)| !path.contains('/'))
            .map(|(&path, &ino)| {
                let file_type = fs.inode(ino).unwrap().file_type();
                (path.to_string(), ino, file_type)
            })
            .collect();
        expected.push(("lost+found".into(), 11, FileType::Directory));
        expected.sort();
        assert_eq!(names, expected);
        let types: Vec<_> = names
            .iter()
            .map(|(name, _, file_type)| (name.as_str(), *file_type))
            .collect();
        for (name, file_type) in [
            ("hello.txt", FileType::Regular),
            ("dev", FileType::Directory),
            ("fast-link", FileType::Symlink),
            ("inline-dir", FileType::Directory),
            ("small-htree", FileType::Directory),
        ] {
            assert!(types.contains(&(name, file_type)), "{name}");
        }
    });
}

#[test]
fn contiguous_file_reads_whole_and_in_pieces() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        let bs = sample.block_size as usize;
        let expected = pattern(1, 3 * bs + 123);
        assert_eq!(read_all(&fs, sample.ino("hello.txt")), expected);

        let inode = fs.inode(sample.ino("hello.txt")).unwrap();
        for (offset, len) in [
            (0, 1),
            (1, 1000),
            (bs - 3, 7),
            (3 * bs, 500),
            (3 * bs + 122, 9),
            (3 * bs + 123, 4),
        ] {
            let mut buf = vec![0; len];
            let n = fs.read(&inode, offset as u64, &mut buf).unwrap();
            let want = &expected[offset.min(expected.len())..(offset + len).min(expected.len())];
            assert_eq!(&buf[..n], want, "{offset}+{len}");
        }
        assert_eq!(
            fs.map(&inode, 0).unwrap(),
            Mapping {
                physical: fs.map(&inode, 0).unwrap().physical,
                len: 4
            }
        );
        assert_eq!(
            fs.map(&inode, 2).unwrap().physical,
            fs.map(&inode, 0).unwrap().physical.map(|block| block + 2)
        );
    });
}

#[test]
fn fragmented_file_needs_an_extent_tree_and_reads_back() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        let bs = sample.block_size as usize;
        let mut expected: Vec<u8> = (0..FRAGMENTS).flat_map(|i| pattern(10 + i, bs)).collect();
        expected.truncate(expected.len() - 100);
        assert_eq!(read_all(&fs, sample.ino("fragmented")), expected);

        let inode = fs.inode(sample.ino("fragmented")).unwrap();
        let runs = mappings(&fs, &inode).unwrap();
        assert_eq!(runs.len(), FRAGMENTS as usize, "one run per extent");
        assert!(runs
            .iter()
            .all(|run| run.len == 1 && run.physical.is_some()));
        // Data plus the leaf block, in 512-byte units.
        assert_eq!(
            inode.blocks,
            (FRAGMENTS as u64 + 1) * sample.block_size as u64 / 512
        );
    });
}

#[test]
fn sparse_file_reads_holes_and_unwritten_extents_as_zeros() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        let bs = sample.block_size as u64;
        let inode = fs.inode(sample.ino("sparse")).unwrap();
        assert_eq!(inode.size, SPARSE_BLOCKS * bs + 7);

        let mut expected = vec![0u8; inode.size as usize];
        for &(block, n, seed, unwritten) in &SPARSE_PIECES {
            if !unwritten {
                let at = block as usize * bs as usize;
                expected[at..at + n * bs as usize].copy_from_slice(&pattern(seed, n * bs as usize));
            }
        }
        assert_eq!(read_all(&fs, inode.ino), expected);

        let runs: Vec<_> = mappings(&fs, &inode)
            .unwrap()
            .into_iter()
            .map(|run| (run.physical.is_some(), run.len))
            .collect();
        assert_eq!(
            runs,
            [
                (false, 3),
                (true, 2),
                (false, 15),
                (false, 1),
                (false, 9),
                (true, 3),
                (false, SPARSE_BLOCKS + 1 - 33)
            ]
        );
        assert_eq!(
            fs.map(&inode, 7).unwrap(),
            Mapping {
                physical: None,
                len: 13
            }
        );
        assert_eq!(
            fs.map(&inode, 20).unwrap(),
            Mapping {
                physical: None,
                len: 1
            }
        );
        // Past the end, a hole up to the last block a file can have.
        assert_eq!(
            fs.map(&inode, 1000).unwrap(),
            Mapping {
                physical: None,
                len: (1 << 32) - 1000
            }
        );
    });
}

#[test]
fn block_mapped_file_reads_through_every_indirection_level() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        let bs = sample.block_size as u64;
        let inode = fs.inode(sample.ino("blockmap")).unwrap();
        for &(block, n, seed) in &block_map_pieces(sample.block_size) {
            let mut data = vec![0; n * bs as usize];
            assert_eq!(
                fs.read(&inode, block as u64 * bs, &mut data).unwrap(),
                data.len()
            );
            assert_eq!(data, pattern(seed, n * bs as usize), "piece at {block}");
            let mut before = vec![0xEE; 10];
            if block > 0 {
                fs.read(&inode, block as u64 * bs - 10, &mut before)
                    .unwrap();
                assert_eq!(before, [0; 10], "hole before {block}");
            }
        }
        let runs = mappings(&fs, &inode).unwrap();
        let mapped: Vec<_> = runs
            .iter()
            .filter(|run| run.physical.is_some())
            .map(|run| run.len)
            .collect();
        // The run at 10 crosses from the direct blocks into the single
        // indirect block, which ends a run.
        assert_eq!(mapped, [3, 2, 2, 2, 1]);
        assert!(runs.len() < 20, "holes map in large runs: {runs:?}");
        let mut tail = vec![0xEE; 20];
        assert_eq!(fs.read(&inode, inode.size - 9, &mut tail).unwrap(), 9);
    });
}

#[test]
fn inline_files_read_from_the_inode() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        let inode = fs.inode(sample.ino("inline.txt")).unwrap();
        assert!(inode.is_inline());
        assert_eq!(read_all(&fs, inode.ino), pattern(3, 100));
        let mut buf = vec![0; 30];
        assert_eq!(fs.read_inline(&inode, 50, &mut buf).unwrap(), 30);
        assert_eq!(buf, pattern(3, 100)[50..80]);
        assert_eq!(fs.read(&inode, 95, &mut buf).unwrap(), 5);
        assert_eq!(fs.read(&inode, 100, &mut buf).unwrap(), 0);
        assert!(matches!(fs.map(&inode, 0), Err(Error::Corrupt(_))));
        assert_eq!(read_all(&fs, sample.ino("tiny")), b"0123456789");
        assert_eq!(read_all(&fs, sample.ino("empty")), b"");
    });
}

#[test]
fn symlinks_read_their_targets() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        let fast = fs.inode(sample.ino("fast-link")).unwrap();
        assert_eq!(fs.read_link(&fast).unwrap(), b"hello.txt");
        assert_eq!(fast.perm(), 0o777);
        let slow = fs.inode(sample.ino("slow-link")).unwrap();
        assert_eq!(fs.read_link(&slow).unwrap(), SLOW_TARGET);
        assert!(matches!(
            fs.read_link(&fs.root().unwrap()),
            Err(Error::Corrupt(_))
        ));
    });
}

#[test]
fn only_a_valid_fast_symlink_can_be_read_from_the_inode() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        let block = u64::from(fs.block_size());
        let mut fast = fs.inode(sample.ino("fast-link")).unwrap();
        let slow = fs.inode(sample.ino("slow-link")).unwrap();
        assert_eq!(fast.fast_symlink(block).unwrap(), Some(&b"hello.txt"[..]));
        assert_eq!(slow.fast_symlink(block).unwrap(), None);
        assert!(fs.root().unwrap().fast_symlink(block).is_err());
        for size in [0, 60, block] {
            fast.size = size;
            assert!(matches!(fast.fast_symlink(block), Err(Error::Corrupt(_))));
            assert!(matches!(fs.read_link(&fast), Err(Error::Corrupt(_))));
        }
    });
}

#[test]
fn device_nodes_carry_their_numbers() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        for (path, file_type, rdev) in [
            ("dev/console", FileType::CharDevice, (5, 1)),
            ("dev/sda", FileType::BlockDevice, (8, 0)),
            ("dev/big", FileType::CharDevice, (300, 70_000)),
            ("dev/fifo", FileType::Fifo, (0, 0)),
            ("dev/socket", FileType::Socket, (0, 0)),
        ] {
            let inode = fs.inode(sample.ino(path)).unwrap();
            assert_eq!((inode.file_type(), inode.rdev), (file_type, rdev), "{path}");
            assert_eq!(inode.mode, file_type.mode_bits() | 0o600);
        }
    });
}

#[test]
fn attributes_and_timestamps_decode() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        let inode = fs.inode(sample.ino("attrs")).unwrap();
        assert_eq!((inode.uid, inode.gid), (100_000, 200_000));
        assert_eq!(inode.perm(), 0o4755);
        assert_eq!(inode.mode, 0o104755);
        assert_eq!(inode.mtime, mtime());
        assert_eq!(inode.atime, atime());
        let epoch = Time {
            sec: 1_700_000_000,
            nsec: 0,
        };
        assert_eq!((inode.ctime, inode.crtime), (epoch, Some(epoch)));
        assert_eq!(inode.links, 1);
        assert_eq!(inode.size, 15);

        let mut xattrs: Vec<_> = fs
            .xattrs(&inode)
            .unwrap()
            .into_iter()
            .map(|x| (x.name, x.value))
            .collect();
        xattrs.sort();
        let mut expected: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (
                b"security.selinux".to_vec(),
                b"system_u:object_r:etc_t:s0\0".to_vec(),
            ),
            (b"system.posix_acl_access".to_vec(), POSIX_ACL.to_vec()),
            (b"trusted.t".to_vec(), Vec::new()),
            (b"user.block".to_vec(), pattern(5, 300)),
            (b"user.inline".to_vec(), b"small".to_vec()),
        ];
        expected.sort();
        assert_eq!(xattrs, expected);

        // Inline data's system.data is not an attribute.
        assert_eq!(
            fs.xattrs(&fs.inode(sample.ino("inline.txt")).unwrap())
                .unwrap(),
            []
        );
    });
}

#[test]
fn directory_link_counts_count_subdirectories() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        // lost+found, dev, inline-dir, small-htree.
        assert_eq!(fs.root().unwrap().links, 6);
        assert_eq!(fs.inode(sample.ino("inline-dir")).unwrap().links, 3);
    });
}

#[test]
fn inline_directories_span_the_inode_and_its_attribute() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        let dir = sample.ino("inline-dir");
        let mut names: Vec<_> = list(&fs, dir)
            .into_iter()
            .map(|(name, ..)| String::from_utf8(name).unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["five", "four", "one", "six", "sub", "three", "two"]);
        let inode = fs.inode(dir).unwrap();
        assert!(inode.is_inline());
        for name in ["one", "six", "sub"] {
            let path = format!("inline-dir/{name}");
            assert_eq!(
                fs.lookup(&inode, name.as_bytes()).unwrap().unwrap().ino,
                sample.ino(&path)
            );
        }
        assert_eq!(fs.lookup(&inode, b"seven").unwrap(), None);
        assert_eq!(read_all(&fs, sample.ino("inline-dir/five")), b"five");
        let sub = fs.inode(sample.ino("inline-dir/sub")).unwrap();
        assert_eq!(list(&fs, sub.ino), []);
        assert_eq!(
            fs.lookup(&sub, b"..").unwrap(),
            Some(DirEntry {
                ino: dir,
                file_type: Some(FileType::Directory)
            })
        );
    });
}

#[test]
fn dots_name_the_directory_and_its_parent() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        for (path, parent) in [
            ("dev", 2),
            ("small-htree", 2),
            ("inline-dir", 2),
            ("inline-dir/sub", sample.ino("inline-dir")),
        ] {
            let dir = fs.inode(sample.ino(path)).unwrap();
            let entry = |ino| {
                Some(DirEntry {
                    ino,
                    file_type: Some(FileType::Directory),
                })
            };
            assert_eq!(fs.lookup(&dir, b".").unwrap(), entry(dir.ino), "{path}");
            assert_eq!(fs.lookup(&dir, b"..").unwrap(), entry(parent), "{path}");
        }
        let root = fs.root().unwrap();
        assert_eq!(fs.lookup(&root, b"..").unwrap().unwrap().ino, 2);
    });
}

#[test]
fn read_dir_resumes_from_each_cookie() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        for path in ["dev", "inline-dir", "small-htree"] {
            let dir = fs.inode(sample.ino(path)).unwrap();
            let whole = list(&fs, dir.ino);
            // One entry per call, resuming from the previous entry's cookie.
            let mut cookie = 0;
            let mut stepped = Vec::new();
            loop {
                let mut got = None;
                fs.read_dir(&dir, cookie, &mut |entry| {
                    got = Some((entry.name.to_vec(), entry.ino, entry.file_type, entry.next));
                    false
                })
                .unwrap();
                let Some((name, ino, file_type, next)) = got else {
                    break;
                };
                assert!(next > cookie);
                stepped.push((name, ino, file_type));
                cookie = next;
            }
            assert_eq!(stepped, whole, "{path}");
        }
    });
}

#[test]
fn small_htree_finds_every_name() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        let dir = fs.inode(sample.ino("small-htree")).unwrap();
        let listed = list(&fs, dir.ino);
        assert_eq!(listed.len(), 200);
        for (name, ino, _) in &listed {
            assert_eq!(
                fs.lookup(&dir, name).unwrap().map(|entry| entry.ino),
                Some(*ino)
            );
        }
        let mut names: Vec<_> = listed.into_iter().map(|(name, ..)| name).collect();
        names.sort();
        assert_eq!(names, (0..200).map(htree_name).collect::<Vec<_>>());
        assert_eq!(fs.lookup(&dir, b"entry-00200").unwrap(), None);
    });
}

#[test]
fn big_htree_directories_find_every_name() {
    for block_size in [1024, 4096] {
        let sample = sample(block_size, true);
        let fs = open(&sample.image);
        for (path, count, name) in [
            ("htree", HTREE_ENTRIES, htree_name as fn(usize) -> Vec<u8>),
            ("deep", DEEP_ENTRIES, deep_name),
        ] {
            let dir = fs.inode(sample.ino(path)).unwrap();
            assert!(
                dir.size >= 8 * block_size as u64,
                "{path} spans many blocks"
            );
            let listed = list(&fs, dir.ino);
            assert_eq!(listed.len(), count);
            let reads_before = fs.source().reads.get();
            for (entry, ino, file_type) in &listed {
                let found = fs.lookup(&dir, entry).unwrap().unwrap();
                assert_eq!((found.ino, found.file_type), (*ino, Some(*file_type)));
            }
            let reads = fs.source().reads.get() - reads_before;
            // The root, an index node for "deep", the leaf, and the extent
            // tree root lives in the inode: a handful of reads per lookup.
            assert!(
                reads <= 4 * count as u64,
                "{path}: {reads} reads for {count} lookups"
            );
            let mut names: Vec<_> = listed.into_iter().map(|(entry, ..)| entry).collect();
            names.sort();
            let mut expected: Vec<_> = (0..count).map(name).collect();
            expected.sort();
            assert_eq!(names, expected);
            for missing in [&b"entry-99999"[..], b"a-much-longer-name-5000", b"x"] {
                assert_eq!(fs.lookup(&dir, missing).unwrap(), None);
            }
        }
    }
}

#[test]
fn misuse_is_refused() {
    let sample = sample(1024, false);
    let fs = open(&sample.image);
    let file = fs.inode(sample.ino("hello.txt")).unwrap();
    assert_eq!(fs.lookup(&file, b"x"), Err(Error::NotDir));
    assert_eq!(fs.read_dir(&file, 0, &mut |_| true), Err(Error::NotDir));
    let root = fs.root().unwrap();
    assert_eq!(fs.lookup(&root, &[b'a'; 256]), Err(Error::NameTooLong));
    assert_eq!(fs.lookup(&root, b"").unwrap(), None);
    assert_eq!(fs.inode(0), Err(Error::Corrupt("inode number")));
    assert_eq!(fs.inode(100_000), Err(Error::Corrupt("inode number")));
    assert_eq!(fs.inode(255), Err(Error::Corrupt("unused inode")));
    assert!(matches!(
        fs.map(&fs.inode(sample.ino("dev/fifo")).unwrap(), 0),
        Err(Error::Corrupt(_))
    ));
}

#[test]
fn stats_add_up() {
    both_sizes(|sample| {
        let fs = open(&sample.image);
        let stats = fs.stats();
        assert_eq!(stats.block_size, sample.block_size);
        assert_eq!(
            stats.blocks as usize * sample.block_size as usize,
            sample.image.len()
        );
        assert_eq!(stats.inodes, 256);
        let used_inodes = 10 + 1 + sample.inos.len() as u32 + 200;
        assert_eq!(stats.free_inodes, stats.inodes - used_inodes);
        assert!(stats.free_blocks > 0 && stats.free_blocks < stats.blocks);
        assert_eq!(stats.name_max, 255);
        assert_eq!(&stats.uuid, b"epitaph-ext4-img");
        assert_eq!(&stats.label[..8], b"crafted\0");
        assert!(!fs.needs_recovery());
    });
}

#[test]
fn writable_open_accepts_the_crafted_features() {
    let sample = sample(4096, false);
    let fs = ext4::Filesystem::open(Disk::new(&sample.image), ext4::Options { read_only: false });
    assert!(fs.is_ok());
}

#[test]
fn crafting_is_deterministic() {
    assert!(sample(1024, false).image == sample(1024, false).image);
}

/// Writes the sample images to `$EXT4_DUMP_DIR`, for `e2fsck -fn` and
/// `debugfs`.
#[test]
#[ignore]
fn dump_samples() {
    let dir = std::env::var("EXT4_DUMP_DIR").expect("EXT4_DUMP_DIR");
    for block_size in [1024, 4096] {
        for big in [false, true] {
            let sample = sample(block_size, big);
            let path = format!(
                "{dir}/sample-{block_size}{}.img",
                if big { "-big" } else { "" }
            );
            std::fs::write(path, &sample.image).unwrap();
        }
    }
}
