//! What the ext4 tests share: an in-memory block source that enforces the
//! source contract, the crafted sample trees, and a walk that reads
//! everything a filesystem holds.

#![allow(dead_code)]

#[allow(clippy::duplicate_mod)] // Some tests use both helpers.
#[path = "../locks/mod.rs"]
mod locks;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use ext4::craft::{Builder, DirFormat, Options, Piece, Place};
use ext4::{BlockSource, Error, FileType, Filesystem, Inode, Time};

/// An image in memory. Every read is checked against the `BlockSource`
/// contract and counted; past `budget` reads the source panics, which turns
/// a reader stuck in a loop into a test failure.
pub struct Disk<'a> {
    pub bytes: &'a [u8],
    pub reads: Cell<u64>,
    pub budget: u64,
    /// The `(offset, len)` of every read, when recording.
    pub log: Option<RefCell<Vec<(u64, usize)>>>,
}

impl<'a> Disk<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            reads: Cell::new(0),
            budget: u64::MAX,
            log: None,
        }
    }
}

impl<'a> BlockSource for Disk<'a> {
    type Bytes = &'a [u8];
    type Locks = locks::Checked;

    fn read(&self, offset: u64, len: usize) -> Result<&'a [u8], Error> {
        assert!(
            offset.is_multiple_of(1024)
                && len.is_multiple_of(1024)
                && len > 0
                && offset / 4096 == (offset + len as u64 - 1) / 4096,
            "read of {len} bytes at {offset} breaks the source contract"
        );
        self.reads.set(self.reads.get() + 1);
        assert!(self.reads.get() <= self.budget, "read budget exhausted");
        if let Some(log) = &self.log {
            log.borrow_mut().push((offset, len));
        }
        let start = usize::try_from(offset).map_err(|_| Error::Io)?;
        self.bytes.get(start..start + len).ok_or(Error::Io)
    }
}

pub fn open(bytes: &[u8]) -> Filesystem<Disk<'_>> {
    Filesystem::open(Disk::new(bytes), ext4::Options { read_only: true }).expect("open")
}

/// Deterministic bytes, different for each `seed`.
pub fn pattern(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

/// An ext4 ACL: the owner rw-, user 1000 r--, the group r--, mask r--,
/// others ---.
pub const EXT4_ACL: &[u8] = &[
    1, 0, 0, 0, // version 1
    0x01, 0, 6, 0, // owner
    0x02, 0, 4, 0, 0xE8, 0x03, 0, 0, // user 1000
    0x04, 0, 4, 0, // group
    0x10, 0, 4, 0, // mask
    0x20, 0, 0, 0, // other
];

/// The same ACL as `getxattr` returns it.
pub const POSIX_ACL: &[u8] = &[
    2, 0, 0, 0, // version 2
    0x01, 0, 6, 0, 0xFF, 0xFF, 0xFF, 0xFF, // owner
    0x02, 0, 4, 0, 0xE8, 0x03, 0, 0, // user 1000
    0x04, 0, 4, 0, 0xFF, 0xFF, 0xFF, 0xFF, // group
    0x10, 0, 4, 0, 0xFF, 0xFF, 0xFF, 0xFF, // mask
    0x20, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, // other
];

/// Names of the entries in the big htree directories.
pub fn htree_name(i: usize) -> Vec<u8> {
    format!("entry-{i:05}").into_bytes()
}

pub fn deep_name(i: usize) -> Vec<u8> {
    format!("a-much-longer-name-{i}").into_bytes()
}

pub const HTREE_ENTRIES: usize = 3000;
pub const DEEP_ENTRIES: usize = 5000;

/// A crafted image and the inode numbers of what it holds, by path.
pub struct Sample {
    pub image: Vec<u8>,
    pub block_size: u32,
    pub inos: BTreeMap<&'static str, u32>,
}

impl Sample {
    pub fn ino(&self, path: &str) -> u32 {
        self.inos[path]
    }
}

/// A sparse block-mapped file's pieces, which reach the double and triple
/// indirect trees: `(logical block, blocks, seed)`.
pub fn block_map_pieces(block_size: u32) -> [(u32, usize, u32); 4] {
    let per = block_size / 4;
    [
        (0, 3, 101),
        (10, 4, 102),
        (12 + per + 5, 2, 103),
        (12 + per + per * per + 9, 1, 104),
    ]
}

/// The sparse extent file's pieces: `(logical block, blocks, seed,
/// unwritten)`.
pub const SPARSE_PIECES: [(u32, usize, u32, bool); 3] =
    [(3, 2, 201, false), (20, 1, 202, true), (30, 3, 203, false)];
pub const SPARSE_BLOCKS: u64 = 40;

pub const FRAGMENTS: u32 = 10;

pub const SLOW_TARGET: &[u8] =
    b"a/target/that/is/longer/than/sixty/bytes/so/it/needs/a/block/of/its/own/somewhere";

pub fn mtime() -> Time {
    Time {
        sec: 5_000_000_000,
        nsec: 123_456_789,
    }
}

pub fn atime() -> Time {
    Time { sec: -1, nsec: 5 }
}

/// A tree with every kind of inode the writer makes. `big` adds the two
/// large htree directories.
pub fn sample(block_size: u32, big: bool) -> Sample {
    sample_with(block_size, big, SMALL_HTREE_ENTRIES)
}

pub const SMALL_HTREE_ENTRIES: usize = 200;

/// `sample` with `small_htree` entries in `small-htree`.
pub fn sample_with(block_size: u32, big: bool, small_htree_entries: usize) -> Sample {
    let bs = block_size as usize;
    let options = match (block_size, big) {
        (1024, true) => Options {
            block_size,
            blocks: 24_000,
            inodes_per_group: 2800,
            ..Options::default()
        },
        (4096, true) => Options {
            block_size,
            blocks: 4096,
            inodes_per_group: 8448,
            ..Options::default()
        },
        _ => Options {
            block_size,
            blocks: if block_size == 1024 { 1200 } else { 400 },
            inodes_per_group: 256,
            ..Options::default()
        },
    };
    let mut b = Builder::new(options);
    let mut inos = BTreeMap::new();
    let root = ext4::craft::ROOT;

    inos.insert(
        "hello.txt",
        b.file(root, b"hello.txt", &pattern(1, 3 * bs + 123)),
    );
    let fragments: Vec<Vec<u8>> = (0..FRAGMENTS).map(|i| pattern(10 + i, bs)).collect();
    let pieces: Vec<Piece<'_>> = fragments
        .iter()
        .enumerate()
        .map(|(i, data)| Piece {
            block: i as u32,
            data,
            unwritten: false,
        })
        .collect();
    inos.insert(
        "fragmented",
        b.extent_file(
            root,
            b"fragmented",
            FRAGMENTS as u64 * bs as u64 - 100,
            &pieces,
        ),
    );

    let sparse: Vec<Vec<u8>> = SPARSE_PIECES
        .iter()
        .map(|&(_, n, seed, _)| pattern(seed, n * bs))
        .collect();
    let pieces: Vec<Piece<'_>> = SPARSE_PIECES
        .iter()
        .zip(&sparse)
        .map(|(&(block, _, _, unwritten), data)| Piece {
            block,
            data,
            unwritten,
        })
        .collect();
    inos.insert(
        "sparse",
        b.extent_file(root, b"sparse", SPARSE_BLOCKS * bs as u64 + 7, &pieces),
    );

    let mapped: Vec<Vec<u8>> = block_map_pieces(block_size)
        .iter()
        .map(|&(_, n, seed)| pattern(seed, n * bs))
        .collect();
    let pieces: Vec<Piece<'_>> = block_map_pieces(block_size)
        .iter()
        .zip(&mapped)
        .map(|(&(block, ..), data)| Piece {
            block,
            data,
            unwritten: false,
        })
        .collect();
    let last = block_map_pieces(block_size)[3].0 as u64;
    inos.insert(
        "blockmap",
        b.block_map_file(root, b"blockmap", (last + 1) * bs as u64, &pieces),
    );

    inos.insert(
        "inline.txt",
        b.inline_file(root, b"inline.txt", &pattern(3, 100)),
    );
    inos.insert("tiny", b.inline_file(root, b"tiny", b"0123456789"));
    inos.insert("empty", b.file(root, b"empty", b""));
    inos.insert("fast-link", b.symlink(root, b"fast-link", b"hello.txt"));
    inos.insert("slow-link", b.symlink(root, b"slow-link", SLOW_TARGET));

    let dev = b.dir(root, b"dev", DirFormat::Linear);
    inos.insert("dev", dev);
    inos.insert(
        "dev/console",
        b.special(dev, b"console", FileType::CharDevice, 5, 1),
    );
    inos.insert(
        "dev/sda",
        b.special(dev, b"sda", FileType::BlockDevice, 8, 0),
    );
    inos.insert(
        "dev/big",
        b.special(dev, b"big", FileType::CharDevice, 300, 70_000),
    );
    inos.insert("dev/fifo", b.special(dev, b"fifo", FileType::Fifo, 0, 0));
    inos.insert(
        "dev/socket",
        b.special(dev, b"socket", FileType::Socket, 0, 0),
    );

    let inline_dir = b.dir(root, b"inline-dir", DirFormat::Inline);
    inos.insert("inline-dir", inline_dir);
    for name in ["one", "two", "three", "four", "five", "six"] {
        let path: &'static str = Box::leak(format!("inline-dir/{name}").into_boxed_str());
        inos.insert(
            path,
            b.inline_file(inline_dir, name.as_bytes(), name.as_bytes()),
        );
    }
    inos.insert(
        "inline-dir/sub",
        b.dir(inline_dir, b"sub", DirFormat::Inline),
    );

    let small_htree = b.dir(root, b"small-htree", DirFormat::Htree { levels: 1 });
    inos.insert("small-htree", small_htree);
    for i in 0..small_htree_entries {
        b.file(small_htree, &htree_name(i), b"");
    }

    let attrs = b.file(root, b"attrs", b"with attributes");
    inos.insert("attrs", attrs);
    b.xattr(attrs, b"user.inline", b"small", Place::Inode);
    b.xattr(
        attrs,
        b"security.selinux",
        b"system_u:object_r:etc_t:s0\0",
        Place::Inode,
    );
    b.xattr(attrs, b"user.block", &pattern(5, 300), Place::Block);
    b.xattr(attrs, b"trusted.t", b"", Place::Block);
    b.xattr(attrs, b"system.posix_acl_access", EXT4_ACL, Place::Block);
    let a = b.attrs(attrs);
    a.uid = 100_000;
    a.gid = 200_000;
    a.perm = 0o4755;
    a.mtime = mtime();
    a.atime = atime();

    if big {
        let htree = b.dir(root, b"htree", DirFormat::Htree { levels: 0 });
        inos.insert("htree", htree);
        for i in 0..HTREE_ENTRIES {
            b.file(htree, &htree_name(i), b"");
        }
        let deep = b.dir(root, b"deep", DirFormat::Htree { levels: 1 });
        inos.insert("deep", deep);
        for i in 0..DEEP_ENTRIES {
            if i % 1000 == 0 {
                b.dir(deep, &deep_name(i), DirFormat::Linear);
            } else {
                b.special(deep, &deep_name(i), FileType::Fifo, 0, 0);
            }
        }
    }

    Sample {
        image: b.finish(),
        block_size,
        inos,
    }
}

/// Everything readable in a filesystem, in a comparable form: one line per
/// inode reached from the root, with its attributes, its content or
/// listing, its symlink target and its extended attributes.
pub fn walk<S: BlockSource>(fs: &Filesystem<S>) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    let stats = fs.stats();
    out.push(format!("{stats:?}"));
    let root = fs.root()?;
    let mut queue = vec![(String::from("/"), root)];
    let mut seen = BTreeSet::from([2u32]);
    while let Some((path, inode)) = queue.pop() {
        out.push(format!("{path}: {}", describe(fs, &inode)?));
        if inode.file_type() != FileType::Directory {
            continue;
        }
        let mut entries = Vec::new();
        fs.read_dir(&inode, 0, &mut |entry| {
            entries.push((entry.name.to_vec(), entry.ino, entry.file_type));
            entries.len() < 100_000
        })?;
        for dot in [&b"."[..], b".."] {
            out.push(format!(
                "{path}{}: {:?}",
                String::from_utf8_lossy(dot),
                fs.lookup(&inode, dot)?
            ));
        }
        for (name, ino, file_type) in entries {
            let found = fs.lookup(&inode, &name)?;
            let child = fs.inode(ino)?;
            let child_path = format!("{path}{}", String::from_utf8_lossy(&name));
            out.push(format!(
                "{child_path} -> {ino} {file_type:?} lookup {found:?}"
            ));
            if child.file_type() != file_type {
                return Err(Error::Corrupt("entry type disagrees with inode"));
            }
            if seen.insert(ino) {
                let suffix = if file_type == FileType::Directory {
                    "/"
                } else {
                    ""
                };
                queue.push((format!("{child_path}{suffix}"), child));
            }
        }
    }
    Ok(out)
}

fn describe<S: BlockSource>(fs: &Filesystem<S>, inode: &Inode) -> Result<String, Error> {
    let mut line = format!(
        "{} {:o} {}:{} size {} links {} blocks {} {:?} {:?} {:?} {:?} flags {:x} generation {} rdev {:?}",
        inode.ino,
        inode.mode,
        inode.uid,
        inode.gid,
        inode.size,
        inode.links,
        inode.blocks,
        inode.atime,
        inode.mtime,
        inode.ctime,
        inode.crtime,
        inode.flags,
        inode.generation,
        inode.rdev
    );
    match inode.file_type() {
        FileType::Regular => {
            let mut data = vec![0; inode.size.min(1 << 20) as usize];
            let n = fs.read(inode, 0, &mut data)?;
            line += &format!(" data {:x?}", crc(&data[..n]));
            if !inode.is_inline() {
                line += &format!(" maps {:?}", mappings(fs, inode)?);
            }
        }
        FileType::Symlink => line += &format!(" target {:?}", fs.read_link(inode)?),
        _ => {}
    }
    line += &format!(" xattrs {:?}", fs.xattrs(inode)?);
    Ok(line)
}

/// Every run of `inode`'s mapping up to its end.
pub fn mappings<S: BlockSource>(
    fs: &Filesystem<S>,
    inode: &Inode,
) -> Result<Vec<ext4::Mapping>, Error> {
    let end = inode.size.div_ceil(fs.block_size() as u64);
    let mut runs = Vec::new();
    let mut block = 0;
    while block < end {
        let mapping = fs.map(inode, block)?;
        runs.push(mapping);
        block += mapping.len;
    }
    Ok(runs)
}

/// A short digest of bytes for transcripts.
fn crc(data: &[u8]) -> u64 {
    data.iter().fold(0xCBF2_9CE4_8422_2325u64, |hash, &byte| {
        (hash ^ byte as u64).wrapping_mul(0x100_0000_01B3)
    })
}

/// The CRC-32C register update ext4 checksums use, written independently of
/// the crate, for tests that patch checksummed structures.
pub fn crc32c(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Rewrites the primary superblock of `image` with `edit` and fixes its
/// checksum.
pub fn patch_superblock(image: &mut [u8], edit: impl FnOnce(&mut [u8])) {
    let sb = &mut image[1024..2048];
    edit(sb);
    let checksum = crc32c(!0, &sb[..0x3FC]);
    sb[0x3FC..].copy_from_slice(&checksum.to_le_bytes());
}

pub fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

pub fn set32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
