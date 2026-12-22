//! Writes small ext4 images, for tests.
//!
//! A [`Builder`] collects a tree of directories, files, symlinks and device
//! nodes; [`Builder::finish`] lays out the whole filesystem in memory: ext4
//! with `metadata_csum`, `64bit`, `extents`, `flex_bg`, `sparse_super`,
//! `dir_index`, `inline_data`, `ext_attr`, `huge_file`, `large_file`,
//! `dir_nlink` and `extra_isize`, 256-byte inodes and no journal unless
//! [`Builder::journal`] adds one. Every group's bitmaps and inode table sit
//! in group 0. The same calls always give the same bytes.
//!
//! The builder panics on misuse: a duplicate or invalid name, a parent that
//! is not a directory, contents that do not fit where they were asked to go,
//! or an image too small for them.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::crc::crc32c;
use crate::data::{EXTENT_LEN, EXTENT_MAGIC, INIT_MAX_LEN};
use crate::dir::{
    dx_checksum, dx_limit, entry_len, leaf_checksum, DX_ENTRY_LEN, NAME_MAX, NODE_ENTRIES_AT,
    ROOT_ENTRIES_AT, TAIL_FILE_TYPE, TAIL_LEN,
};
use crate::hash::{name_hash, HashKind};
use crate::inode::{
    self, BLOCK_AT, BLOCK_LEN, CHECKSUM_HI_AT, CHECKSUM_LO_AT, EXTENTS_FL, INDEX_FL, INLINE_DATA_FL,
};
use crate::superblock::{
    desc_checksum, sparse_has_super, Superblock, CHECKSUM_AT, COMPAT_DIR_INDEX, COMPAT_HAS_JOURNAL,
    DESC_CHECKSUM_AT, INCOMPAT_64BIT, INCOMPAT_EXTENTS, INCOMPAT_FILETYPE, INCOMPAT_FLEX_BG,
    INCOMPAT_INLINE_DATA, MAGIC, RO_COMPAT_HUGE_FILE, RO_COMPAT_METADATA_CSUM,
    RO_COMPAT_SPARSE_SUPER,
};
use crate::xattr::{
    self, block_checksum, BLOCK_CHECKSUM_AT, BLOCK_HEADER_LEN, INDEX_SYSTEM, INLINE_DATA_NAME,
};
use crate::{journal, FileType, Options as OpenOptions, Time};

/// The root directory's inode.
pub const ROOT: u32 = inode::ROOT;
/// `lost+found`, which every image has.
pub const LOST_FOUND: u32 = 11;
/// The inode of the journal, in an image that has one.
const JOURNAL: u32 = 8;

/// Features and flags only images the writer makes use; the reader needs
/// nothing from them.
const COMPAT_EXT_ATTR: u32 = 0x8;
const RO_COMPAT_LARGE_FILE: u32 = 0x2;
const RO_COMPAT_DIR_NLINK: u32 = 0x20;
const RO_COMPAT_EXTRA_ISIZE: u32 = 0x40;
const BG_INODE_ZEROED: u16 = 0x4;

const INODE_SIZE: usize = 256;
const EXTRA_ISIZE: usize = 32;
const DESC_SIZE: usize = 64;
/// The time every timestamp starts at.
const EPOCH: Time = Time {
    sec: 1_700_000_000,
    nsec: 0,
};

/// The filesystem's shape.
#[derive(Clone, Debug)]
pub struct Options {
    /// 1024 or 4096.
    pub block_size: u32,
    /// The image size in blocks.
    pub blocks: u32,
    /// A multiple of 8 and of the inodes per block.
    pub inodes_per_group: u32,
    /// The htree hash: 0 legacy, 1 half_md4, 2 tea.
    pub hash_version: u8,
    /// Hash names as unsigned chars.
    pub unsigned_hash: bool,
    pub hash_seed: [u32; 4],
    pub uuid: [u8; 16],
    pub label: [u8; 16],
}

impl Default for Options {
    fn default() -> Self {
        Self {
            block_size: 4096,
            blocks: 2048,
            inodes_per_group: 256,
            hash_version: 1,
            unsigned_hash: false,
            hash_seed: [0x3C2D_1E0F, 0x7869_5A4B, 0xB4A5_9687, 0xF0E1_D2C3],
            uuid: *b"epitaph-ext4-img",
            label: *b"crafted\0\0\0\0\0\0\0\0\0",
        }
    }
}

/// How a directory stores its entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirFormat {
    /// Entry blocks, scanned in order.
    Linear,
    /// Entry blocks under an htree index with `levels` levels of index nodes
    /// below the root: 0 or 1. With 1 the leaves spread over at least two
    /// nodes.
    Htree { levels: u8 },
    /// No entries, under an htree index with `levels` levels of index nodes
    /// below the root. Every index block on the way to the hashes below
    /// 2^31 is full, so the leaf they share cannot split without splitting
    /// all of those. The other index blocks have one leaf each.
    FullHtree { levels: u8 },
    /// Entries in the inode: `i_block` and the `system.data` attribute.
    Inline,
}

/// A run of a file's data: `data`, padded to whole blocks, from logical
/// block `block`. Each piece is its own extent, apart from the others on
/// disk.
#[derive(Clone, Copy, Debug)]
pub struct Piece<'a> {
    pub block: u32,
    pub data: &'a [u8],
    /// An unwritten extent: allocated, filled with junk on disk, read as
    /// zeros.
    pub unwritten: bool,
}

/// Where an extended attribute is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Inode,
    Block,
}

/// An inode's owner, permissions and times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attrs {
    pub perm: u16,
    pub uid: u32,
    pub gid: u32,
    pub atime: Time,
    pub mtime: Time,
    pub ctime: Time,
    pub crtime: Time,
}

/// Collects a filesystem tree; see the [module docs](self).
pub struct Builder {
    options: Options,
    /// Indexed by inode number - 1; reserved inodes are `None`.
    nodes: Vec<Option<Node>>,
}

struct Node {
    file_type: FileType,
    attrs: Attrs,
    links: u16,
    body: Body,
    xattrs: Vec<Attribute>,
}

struct Attribute {
    place: Place,
    index: u8,
    name: Vec<u8>,
    value: Vec<u8>,
}

enum Body {
    Dir {
        parent: u32,
        format: DirFormat,
        entries: Vec<(Vec<u8>, u32, FileType)>,
    },
    File {
        size: u64,
        block_map: bool,
        pieces: Vec<(u32, Vec<u8>, bool)>,
    },
    Inline(Vec<u8>),
    Symlink(Vec<u8>),
    Device(u32, u32),
}

impl Builder {
    pub fn new(options: Options) -> Self {
        let mut builder = Self {
            options,
            nodes: (1..LOST_FOUND).map(|_| None).collect(),
        };
        builder.nodes[ROOT as usize - 1] = Some(Node::new(
            FileType::Directory,
            Body::Dir {
                parent: ROOT,
                format: DirFormat::Linear,
                entries: Vec::new(),
            },
        ));
        builder.nodes[ROOT as usize - 1].as_mut().unwrap().links = 2;
        assert_eq!(
            builder.dir(ROOT, b"lost+found", DirFormat::Linear),
            LOST_FOUND
        );
        builder
    }

    pub fn dir(&mut self, parent: u32, name: &[u8], format: DirFormat) -> u32 {
        let mut node = Node::new(
            FileType::Directory,
            Body::Dir {
                parent,
                format,
                entries: Vec::new(),
            },
        );
        node.links = 2;
        let ino = self.add(parent, name, node);
        let parent = self.node(parent);
        parent.links += 1;
        ino
    }

    /// Gives the filesystem an empty journal of `blocks` blocks, of which
    /// e2fsck wants 1024 at least.
    pub fn journal(&mut self, blocks: u32) {
        let block_size = self.options.block_size;
        let mut data = vec![0; blocks as usize * block_size as usize];
        data[..journal::SB_LEN].copy_from_slice(&journal::empty(block_size, blocks));
        let mut node = Node::new(
            FileType::Regular,
            Body::File {
                size: data.len() as u64,
                block_map: false,
                pieces: vec![(0, data, false)],
            },
        );
        node.attrs.perm = 0o600;
        self.nodes[JOURNAL as usize - 1] = Some(node);
    }

    /// A regular file with `data` in one extent.
    pub fn file(&mut self, parent: u32, name: &[u8], data: &[u8]) -> u32 {
        let pieces: &[Piece<'_>] = if data.is_empty() {
            &[]
        } else {
            &[Piece {
                block: 0,
                data,
                unwritten: false,
            }]
        };
        self.extent_file(parent, name, data.len() as u64, pieces)
    }

    /// A regular file of `size` bytes with one extent per piece, in an
    /// extent tree of depth 1 when they do not fit in the inode.
    pub fn extent_file(
        &mut self,
        parent: u32,
        name: &[u8],
        size: u64,
        pieces: &[Piece<'_>],
    ) -> u32 {
        self.mapped_file(parent, name, size, pieces, false)
    }

    /// A regular file of `size` bytes mapped through direct and indirect
    /// blocks, as before extents.
    pub fn block_map_file(
        &mut self,
        parent: u32,
        name: &[u8],
        size: u64,
        pieces: &[Piece<'_>],
    ) -> u32 {
        assert!(
            pieces.iter().all(|piece| !piece.unwritten),
            "block maps have no unwritten blocks"
        );
        self.mapped_file(parent, name, size, pieces, true)
    }

    fn mapped_file(
        &mut self,
        parent: u32,
        name: &[u8],
        size: u64,
        pieces: &[Piece<'_>],
        block_map: bool,
    ) -> u32 {
        let pieces = pieces
            .iter()
            .map(|piece| (piece.block, piece.data.to_vec(), piece.unwritten))
            .collect();
        let body = Body::File {
            size,
            block_map,
            pieces,
        };
        self.add(parent, name, Node::new(FileType::Regular, body))
    }

    /// A regular file whose data lives in the inode.
    pub fn inline_file(&mut self, parent: u32, name: &[u8], data: &[u8]) -> u32 {
        self.add(
            parent,
            name,
            Node::new(FileType::Regular, Body::Inline(data.to_vec())),
        )
    }

    /// A symlink: fast when the target is shorter than 60 bytes, else in a
    /// block.
    pub fn symlink(&mut self, parent: u32, name: &[u8], target: &[u8]) -> u32 {
        assert!(!target.is_empty() && target.len() < self.options.block_size as usize);
        self.add(
            parent,
            name,
            Node::new(FileType::Symlink, Body::Symlink(target.to_vec())),
        )
    }

    /// A device node, FIFO or socket.
    pub fn special(
        &mut self,
        parent: u32,
        name: &[u8],
        file_type: FileType,
        major: u32,
        minor: u32,
    ) -> u32 {
        assert!(matches!(
            file_type,
            FileType::CharDevice | FileType::BlockDevice | FileType::Fifo | FileType::Socket
        ));
        self.add(
            parent,
            name,
            Node::new(file_type, Body::Device(major, minor)),
        )
    }

    /// Adds the extended attribute with full name `name` (`user.x`,
    /// `system.posix_acl_access`...) to inode `ino`. ACL values are stored as
    /// given, so they must be in ext4's on-disk ACL format.
    pub fn xattr(&mut self, ino: u32, name: &[u8], value: &[u8], place: Place) {
        let (index, suffix) = [2u8, 3, 1, 4, 6, 7]
            .into_iter()
            .find_map(|index| {
                name.strip_prefix(xattr::prefix(index).unwrap())
                    .map(|suffix| (index, suffix))
            })
            .expect("known attribute prefix");
        assert!(!(index == INDEX_SYSTEM && suffix == INLINE_DATA_NAME));
        self.node(ino).xattrs.push(Attribute {
            place,
            index,
            name: suffix.to_vec(),
            value: value.to_vec(),
        });
    }

    pub fn attrs(&mut self, ino: u32) -> &mut Attrs {
        &mut self.node(ino).attrs
    }

    fn node(&mut self, ino: u32) -> &mut Node {
        self.nodes[ino as usize - 1].as_mut().expect("inode in use")
    }

    fn add(&mut self, parent: u32, name: &[u8], node: Node) -> u32 {
        assert!(
            !name.is_empty()
                && name.len() <= NAME_MAX
                && name != b"."
                && name != b".."
                && !name.contains(&b'/')
        );
        let ino = self.nodes.len() as u32 + 1;
        let file_type = node.file_type;
        let Body::Dir { entries, .. } = &mut self.node(parent).body else {
            panic!("parent is not a directory");
        };
        assert!(
            entries.iter().all(|(existing, ..)| existing != name),
            "duplicate name"
        );
        entries.push((name.to_vec(), ino, file_type));
        self.nodes.push(Some(node));
        ino
    }

    /// Lays out the filesystem and returns the image, `blocks` blocks long.
    pub fn finish(self) -> Vec<u8> {
        let options = &self.options;
        let bs = options.block_size as usize;
        assert!(bs == 1024 || bs == 4096);
        let first_data_block = (bs == 1024) as u64;
        let blocks = options.blocks as u64;
        let per_group = 8 * bs as u64;
        let groups = (blocks - first_data_block).div_ceil(per_group);
        let inodes_per_group = options.inodes_per_group as u64;
        assert!(
            inodes_per_group.is_multiple_of(8)
                && inodes_per_group.is_multiple_of((bs / INODE_SIZE) as u64)
                && inodes_per_group <= per_group
        );
        let inodes = groups * inodes_per_group;
        assert!(self.nodes.len() as u64 <= inodes, "too many inodes");
        let gdt_blocks = (groups as usize * DESC_SIZE).div_ceil(bs) as u64;
        let table_blocks = inodes_per_group * INODE_SIZE as u64 / bs as u64;

        let mut layout = Layout {
            bs,
            image: vec![0; blocks as usize * bs],
            used: vec![false; blocks as usize],
            cursor: 0,
        };
        let group_start = |group: u64| first_data_block + group * per_group;
        for group in (0..groups).filter(|&group| sparse_has_super(group)) {
            layout.mark(group_start(group), 1 + gdt_blocks);
        }
        let tables = first_data_block + 1 + gdt_blocks;
        let block_bitmap = |group: u64| tables + group;
        let inode_bitmap = |group: u64| tables + groups + group;
        let inode_table = |group: u64| tables + 2 * groups + group * table_blocks;
        let data_start = inode_table(groups);
        assert!(data_start <= group_start(1).min(blocks), "image too small");
        layout.mark(tables, data_start - tables);
        layout.cursor = data_start;

        let sb = Superblock::parse(
            &self.superblock(groups, 0, 0, 0),
            OpenOptions { read_only: true },
        )
        .expect("crafted superblock");
        let fs_seed = sb.csum_seed.unwrap();

        // Inodes.
        let mut used_inodes = vec![false; inodes as usize];
        used_inodes[..LOST_FOUND as usize - 1].fill(true);
        let mut dirs = vec![0u32; groups as usize];
        for (index, node) in self.nodes.iter().enumerate() {
            let Some(node) = node else { continue };
            let ino = index as u32 + 1;
            let raw = node.write(ino, options, fs_seed, &mut layout);
            used_inodes[index] = true;
            let group = index as u64 / inodes_per_group;
            if node.file_type == FileType::Directory {
                dirs[group as usize] += 1;
            }
            let offset =
                inode_table(group) as usize * bs + (index % inodes_per_group as usize) * INODE_SIZE;
            layout.image[offset..offset + INODE_SIZE].copy_from_slice(&raw);
        }

        // Bitmaps and group descriptors.
        let mut free_blocks_total = 0;
        let mut free_inodes_total = 0;
        let mut descriptors = vec![0u8; gdt_blocks as usize * bs];
        for group in 0..groups {
            let first = group_start(group);
            let mut bitmap = vec![0xFFu8; bs];
            let mut free_blocks = 0;
            for i in 0..per_group {
                let block = first + i;
                if block < blocks && !layout.used[block as usize] {
                    bitmap[i as usize / 8] &= !(1 << (i % 8));
                    free_blocks += 1;
                }
            }
            let block_bitmap_csum = crc32c(fs_seed, &bitmap[..per_group as usize / 8]);
            layout.write(block_bitmap(group), &bitmap);

            let mut bitmap = vec![0xFFu8; bs];
            let group_inodes =
                &used_inodes[(group * inodes_per_group) as usize..][..inodes_per_group as usize];
            for (i, &used) in group_inodes.iter().enumerate() {
                if !used {
                    bitmap[i / 8] &= !(1 << (i % 8));
                }
            }
            let free_inodes = group_inodes.iter().filter(|&&used| !used).count() as u32;
            let last_used = group_inodes
                .iter()
                .rposition(|&used| used)
                .map_or(0, |i| i + 1);
            let inode_bitmap_csum = crc32c(fs_seed, &bitmap[..inodes_per_group as usize / 8]);
            layout.write(inode_bitmap(group), &bitmap);

            let d = &mut descriptors[group as usize * DESC_SIZE..][..DESC_SIZE];
            put32(d, 0x00, block_bitmap(group) as u32);
            put32(d, 0x04, inode_bitmap(group) as u32);
            put32(d, 0x08, inode_table(group) as u32);
            put16(d, 0x0C, free_blocks as u16);
            put16(d, 0x0E, free_inodes as u16);
            put16(d, 0x10, dirs[group as usize] as u16);
            put16(d, 0x12, BG_INODE_ZEROED);
            put16(d, 0x18, block_bitmap_csum as u16);
            put16(d, 0x1A, inode_bitmap_csum as u16);
            put16(d, 0x1C, (inodes_per_group as usize - last_used) as u16);
            put16(d, 0x38, (block_bitmap_csum >> 16) as u16);
            put16(d, 0x3A, (inode_bitmap_csum >> 16) as u16);
            let checksum = desc_checksum(&sb, group as u32, d).unwrap();
            put16(d, DESC_CHECKSUM_AT, checksum);
            free_blocks_total += free_blocks;
            free_inodes_total += free_inodes;
        }

        // Superblocks and descriptor tables, the primary and the backups.
        for group in (0..groups).filter(|&group| sparse_has_super(group)) {
            let superblock =
                self.superblock(groups, group as u16, free_blocks_total, free_inodes_total);
            let start = group_start(group);
            let at = if group == 0 {
                1024
            } else {
                start as usize * bs
            };
            layout.image[at..at + 1024].copy_from_slice(&superblock);
            layout.write(start + 1, &descriptors);
        }
        layout.image
    }

    /// The superblock bytes, as backup `group` (0 for the primary).
    fn superblock(
        &self,
        groups: u64,
        group: u16,
        free_blocks: u64,
        free_inodes: u32,
    ) -> [u8; 1024] {
        let options = &self.options;
        let bs = options.block_size;
        let mut b = [0u8; 1024];
        put32(&mut b, 0x00, groups as u32 * options.inodes_per_group);
        put32(&mut b, 0x04, options.blocks);
        put32(&mut b, 0x0C, free_blocks as u32);
        put32(&mut b, 0x10, free_inodes);
        put32(&mut b, 0x14, (bs == 1024) as u32);
        put32(&mut b, 0x18, bs.trailing_zeros() - 10);
        put32(&mut b, 0x1C, bs.trailing_zeros() - 10);
        put32(&mut b, 0x20, 8 * bs);
        put32(&mut b, 0x24, 8 * bs);
        put32(&mut b, 0x28, options.inodes_per_group);
        put32(&mut b, 0x30, EPOCH.sec as u32);
        put16(&mut b, 0x36, 0xFFFF);
        put16(&mut b, 0x38, MAGIC);
        put16(&mut b, 0x3A, 1);
        put16(&mut b, 0x3C, 1);
        put32(&mut b, 0x40, EPOCH.sec as u32);
        put32(&mut b, 0x4C, 1);
        put32(&mut b, 0x54, LOST_FOUND);
        put16(&mut b, 0x58, INODE_SIZE as u16);
        put16(&mut b, 0x5A, group);
        let mut compat = COMPAT_EXT_ATTR | COMPAT_DIR_INDEX;
        if self.nodes[JOURNAL as usize - 1].is_some() {
            compat |= COMPAT_HAS_JOURNAL;
            put32(&mut b, 0xE0, JOURNAL);
        }
        put32(&mut b, 0x5C, compat);
        put32(
            &mut b,
            0x60,
            INCOMPAT_FILETYPE
                | INCOMPAT_EXTENTS
                | INCOMPAT_64BIT
                | INCOMPAT_FLEX_BG
                | INCOMPAT_INLINE_DATA,
        );
        put32(
            &mut b,
            0x64,
            RO_COMPAT_SPARSE_SUPER
                | RO_COMPAT_LARGE_FILE
                | RO_COMPAT_HUGE_FILE
                | RO_COMPAT_DIR_NLINK
                | RO_COMPAT_EXTRA_ISIZE
                | RO_COMPAT_METADATA_CSUM,
        );
        b[0x68..0x78].copy_from_slice(&options.uuid);
        b[0x78..0x88].copy_from_slice(&options.label);
        for (i, word) in options.hash_seed.iter().enumerate() {
            put32(&mut b, 0xEC + 4 * i, *word);
        }
        b[0xFC] = options.hash_version;
        put16(&mut b, 0xFE, DESC_SIZE as u16);
        put32(&mut b, 0x108, EPOCH.sec as u32);
        put16(&mut b, 0x15C, EXTRA_ISIZE as u16);
        put16(&mut b, 0x15E, EXTRA_ISIZE as u16);
        put32(&mut b, 0x160, if options.unsigned_hash { 2 } else { 1 });
        b[0x174] = 4;
        b[0x175] = 1;
        let checksum = crc32c(!0, &b[..CHECKSUM_AT]);
        put32(&mut b, CHECKSUM_AT, checksum);
        b
    }
}

/// The image being written and which of its blocks are taken.
struct Layout {
    bs: usize,
    image: Vec<u8>,
    used: Vec<bool>,
    /// Where the next allocation starts looking.
    cursor: u64,
}

impl Layout {
    fn mark(&mut self, start: u64, len: u64) {
        for block in start..start + len {
            self.used[block as usize] = true;
        }
    }

    /// `len` free blocks in a row at or after the cursor.
    fn alloc(&mut self, len: u64) -> u64 {
        let mut start = self.cursor;
        loop {
            assert!(start + len <= self.used.len() as u64, "image too small");
            match (start..start + len).rfind(|&block| self.used[block as usize]) {
                Some(taken) => start = taken + 1,
                None => break,
            }
        }
        self.mark(start, len);
        self.cursor = start + len;
        start
    }

    /// Leaves a free block before the next allocation, so runs allocated on
    /// either side never merge.
    fn gap(&mut self) {
        self.cursor += 1;
    }

    fn write(&mut self, block: u64, bytes: &[u8]) {
        let at = block as usize * self.bs;
        self.image[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// Allocates blocks for `bytes` and writes them there.
    fn store(&mut self, bytes: &[u8]) -> u64 {
        let block = self.alloc(bytes.len().div_ceil(self.bs).max(1) as u64);
        self.write(block, bytes);
        block
    }
}

/// One extent: logical start, physical start, length, unwritten.
type Extent = (u32, u64, u32, bool);

/// What an inode's body comes to on disk.
struct Laid {
    block: [u8; BLOCK_LEN],
    flags: u32,
    size: u64,
    /// Blocks it owns: data and tree blocks.
    blocks: u64,
    /// `system.data`, for inline data.
    inline_tail: Option<Vec<u8>>,
}

impl Node {
    fn new(file_type: FileType, body: Body) -> Self {
        let perm = match file_type {
            FileType::Directory => 0o755,
            FileType::Symlink => 0o777,
            FileType::Regular => 0o644,
            _ => 0o600,
        };
        Self {
            file_type,
            attrs: Attrs {
                perm,
                uid: 0,
                gid: 0,
                atime: EPOCH,
                mtime: EPOCH,
                ctime: EPOCH,
                crtime: EPOCH,
            },
            links: 1,
            body,
            xattrs: Vec::new(),
        }
    }

    /// Writes this node's blocks and returns its inode bytes.
    fn write(
        &self,
        ino: u32,
        options: &Options,
        fs_seed: u32,
        layout: &mut Layout,
    ) -> [u8; INODE_SIZE] {
        let bs = layout.bs;
        let generation = ino.wrapping_mul(0x9E37_79B9);
        let seed = inode::csum_seed(fs_seed, ino, generation);
        let laid = self.lay_out(ino, options, seed, layout);

        let mut raw = [0u8; INODE_SIZE];
        let mode = self.file_type.mode_bits() | (self.attrs.perm & 0o7777);
        put16(&mut raw, 0x00, mode);
        put16(&mut raw, 0x02, self.attrs.uid as u16);
        put32(&mut raw, 0x04, laid.size as u32);
        put16(&mut raw, 0x18, self.attrs.gid as u16);
        put16(&mut raw, 0x1A, self.links);
        put32(&mut raw, 0x20, laid.flags);
        raw[BLOCK_AT..BLOCK_AT + BLOCK_LEN].copy_from_slice(&laid.block);
        put32(&mut raw, 0x64, generation);
        put32(&mut raw, 0x6C, (laid.size >> 32) as u32);
        put16(&mut raw, 0x78, (self.attrs.uid >> 16) as u16);
        put16(&mut raw, 0x7A, (self.attrs.gid >> 16) as u16);
        put16(&mut raw, 0x80, EXTRA_ISIZE as u16);
        for (time, at, extra_at) in [
            (self.attrs.atime, 0x08, 0x8C),
            (self.attrs.ctime, 0x0C, 0x84),
            (self.attrs.mtime, 0x10, 0x88),
            (self.attrs.crtime, 0x90, 0x94),
        ] {
            let (seconds, extra) = encode_time(time);
            put32(&mut raw, at, seconds);
            put32(&mut raw, extra_at, extra);
        }

        let mut in_inode: Vec<(u8, &[u8], &[u8])> = Vec::new();
        if let Some(tail) = &laid.inline_tail {
            in_inode.push((INDEX_SYSTEM, INLINE_DATA_NAME, tail));
        }
        let mut in_block = Vec::new();
        for attribute in &self.xattrs {
            let entry = (attribute.index, &attribute.name[..], &attribute.value[..]);
            match attribute.place {
                Place::Inode => in_inode.push(entry),
                Place::Block => in_block.push(entry),
            }
        }
        let area_at = inode::GOOD_OLD_SIZE + EXTRA_ISIZE;
        if !in_inode.is_empty() {
            raw[area_at..].copy_from_slice(&ibody(&in_inode, INODE_SIZE - area_at));
        }
        let mut blocks = laid.blocks;
        if !in_block.is_empty() {
            let number = layout.alloc(1);
            layout.write(number, &xattr_block(&mut in_block, bs, fs_seed, number));
            put32(&mut raw, 0x68, number as u32);
            put16(&mut raw, 0x76, (number >> 32) as u16);
            blocks += 1;
        }
        let sectors = blocks * (bs as u64 / 512);
        put32(&mut raw, 0x1C, sectors as u32);
        put16(&mut raw, 0x74, (sectors >> 32) as u16);

        let checksum = inode::checksum(seed, &raw, EXTRA_ISIZE);
        put16(&mut raw, CHECKSUM_LO_AT, checksum as u16);
        put16(&mut raw, CHECKSUM_HI_AT, (checksum >> 16) as u16);
        raw
    }

    fn lay_out(&self, ino: u32, options: &Options, seed: u32, layout: &mut Layout) -> Laid {
        let bs = layout.bs;
        match &self.body {
            Body::Dir {
                parent,
                format: DirFormat::Inline,
                entries,
            } => {
                let entries: Vec<_> = entries
                    .iter()
                    .map(|(name, ino, file_type)| (&name[..], *ino, *file_type))
                    .collect();
                let mut block = [0u8; BLOCK_LEN];
                put32(&mut block, 0, *parent);
                let split = fit(&entries, BLOCK_LEN - 4);
                pack(&mut block[4..], &entries[..split]);
                let tail_len: usize = entries[split..]
                    .iter()
                    .map(|(name, ..)| entry_len(name.len()))
                    .sum();
                let mut tail = vec![0u8; tail_len];
                pack(&mut tail, &entries[split..]);
                Laid {
                    block,
                    flags: INLINE_DATA_FL,
                    size: (BLOCK_LEN + tail_len) as u64,
                    blocks: 0,
                    inline_tail: Some(tail),
                }
            }
            Body::Dir {
                parent,
                format,
                entries,
            } => {
                let image = match *format {
                    DirFormat::Htree { levels } => {
                        htree(ino, *parent, entries, levels, options, seed)
                    }
                    DirFormat::FullHtree { levels } => {
                        assert!(entries.is_empty(), "a full index takes no entries");
                        full_htree(ino, *parent, levels, options, seed)
                    }
                    _ => {
                        let mut all = vec![
                            (&b"."[..], ino, FileType::Directory),
                            (&b".."[..], *parent, FileType::Directory),
                        ];
                        all.extend(
                            entries
                                .iter()
                                .map(|(name, ino, file_type)| (&name[..], *ino, *file_type)),
                        );
                        leaves(&all, bs, seed).concat()
                    }
                };
                let count = (image.len() / bs) as u32;
                let start = layout.store(&image);
                let (block, tree) = extent_tree(&contiguous(0, start, count), bs, seed, layout);
                Laid {
                    block,
                    flags: EXTENTS_FL
                        | if matches!(
                            format,
                            DirFormat::Htree { .. } | DirFormat::FullHtree { .. }
                        ) {
                            INDEX_FL
                        } else {
                            0
                        },
                    size: image.len() as u64,
                    blocks: count as u64 + tree,
                    inline_tail: None,
                }
            }
            Body::File {
                size,
                block_map,
                pieces,
            } => {
                let mut extents = Vec::new();
                let mut data_blocks = 0;
                for (logical, data, unwritten) in pieces {
                    let count = data.len().div_ceil(bs).max(1) as u32;
                    let start = if *unwritten {
                        layout.store(&vec![0xA5; count as usize * bs])
                    } else {
                        layout.store(data)
                    };
                    layout.gap();
                    data_blocks += count as u64;
                    let mut piece = contiguous(*logical, start, count);
                    for extent in &mut piece {
                        extent.3 = *unwritten;
                    }
                    extents.extend(piece);
                }
                let (block, tree, flags) = if *block_map {
                    let (block, tree) = write_block_map(&extents, bs, layout);
                    (block, tree, 0)
                } else {
                    let (block, tree) = extent_tree(&extents, bs, seed, layout);
                    (block, tree, EXTENTS_FL)
                };
                Laid {
                    block,
                    flags,
                    size: *size,
                    blocks: data_blocks + tree,
                    inline_tail: None,
                }
            }
            Body::Inline(data) => {
                let mut block = [0u8; BLOCK_LEN];
                let head = data.len().min(BLOCK_LEN);
                block[..head].copy_from_slice(&data[..head]);
                Laid {
                    block,
                    flags: INLINE_DATA_FL,
                    size: data.len() as u64,
                    blocks: 0,
                    inline_tail: Some(data[head..].to_vec()),
                }
            }
            Body::Symlink(target) if target.len() < BLOCK_LEN => {
                let mut block = [0u8; BLOCK_LEN];
                block[..target.len()].copy_from_slice(target);
                Laid {
                    block,
                    flags: 0,
                    size: target.len() as u64,
                    blocks: 0,
                    inline_tail: None,
                }
            }
            Body::Symlink(target) => {
                let start = layout.store(target);
                let (block, tree) = extent_tree(&contiguous(0, start, 1), bs, seed, layout);
                Laid {
                    block,
                    flags: EXTENTS_FL,
                    size: target.len() as u64,
                    blocks: 1 + tree,
                    inline_tail: None,
                }
            }
            Body::Device(major, minor) => {
                let mut block = [0u8; BLOCK_LEN];
                if *major < 256 && *minor < 256 {
                    put32(&mut block, 0, (major << 8) | minor);
                } else {
                    put32(
                        &mut block,
                        4,
                        (minor & 0xFF) | (major << 8) | ((minor & !0xFF) << 12),
                    );
                }
                Laid {
                    block,
                    flags: 0,
                    size: 0,
                    blocks: 0,
                    inline_tail: None,
                }
            }
        }
    }
}

/// Extents for `count` blocks from `physical` mapped at `logical`, split at
/// the longest extent length.
fn contiguous(logical: u32, physical: u64, count: u32) -> Vec<Extent> {
    (0..count)
        .step_by(INIT_MAX_LEN as usize - 1)
        .map(|offset| {
            let len = (count - offset).min(INIT_MAX_LEN - 1);
            (logical + offset, physical + offset as u64, len, false)
        })
        .collect()
}

/// `i_block` with the extent tree of `extents`, writing leaf blocks when
/// they do not fit in the inode, and the number of those blocks.
fn extent_tree(
    extents: &[Extent],
    bs: usize,
    seed: u32,
    layout: &mut Layout,
) -> ([u8; BLOCK_LEN], u64) {
    let mut root = [0u8; BLOCK_LEN];
    let root_max = BLOCK_LEN / EXTENT_LEN - 1;
    if extents.len() <= root_max {
        extent_node(
            &mut root,
            root_max,
            0,
            extents.iter().map(|&extent| leaf_entry(extent)),
        );
        return (root, 0);
    }
    let leaf_max = bs / EXTENT_LEN - 1;
    let leaves: Vec<_> = extents.chunks(leaf_max).collect();
    assert!(leaves.len() <= root_max, "too many extents");
    let mut index = Vec::new();
    for leaf in &leaves {
        let mut block = vec![0u8; bs];
        extent_node(
            &mut block,
            leaf_max,
            0,
            leaf.iter().map(|&extent| leaf_entry(extent)),
        );
        let tail = EXTENT_LEN * (leaf_max + 1);
        let checksum = crc32c(seed, &block[..tail]);
        put32(&mut block, tail, checksum);
        let number = layout.store(&block);
        let mut entry = [0u8; EXTENT_LEN];
        put32(&mut entry, 0, leaf[0].0);
        put32(&mut entry, 4, number as u32);
        put16(&mut entry, 8, (number >> 32) as u16);
        index.push(entry);
    }
    extent_node(&mut root, root_max, 1, index.into_iter());
    (root, leaves.len() as u64)
}

fn leaf_entry((logical, physical, len, unwritten): Extent) -> [u8; EXTENT_LEN] {
    let mut entry = [0u8; EXTENT_LEN];
    put32(&mut entry, 0, logical);
    put16(
        &mut entry,
        4,
        (len + if unwritten { INIT_MAX_LEN } else { 0 }) as u16,
    );
    put16(&mut entry, 6, (physical >> 32) as u16);
    put32(&mut entry, 8, physical as u32);
    entry
}

fn extent_node(
    node: &mut [u8],
    max: usize,
    depth: u16,
    entries: impl Iterator<Item = [u8; EXTENT_LEN]>,
) {
    let mut count = 0;
    for (i, entry) in entries.enumerate() {
        node[EXTENT_LEN * (i + 1)..EXTENT_LEN * (i + 2)].copy_from_slice(&entry);
        count += 1;
    }
    put16(node, 0, EXTENT_MAGIC);
    put16(node, 2, count);
    put16(node, 4, max as u16);
    put16(node, 6, depth);
}

/// `i_block` with direct and indirect block pointers for `extents`, writing
/// the indirect blocks, and the number of those blocks.
fn write_block_map(extents: &[Extent], bs: usize, layout: &mut Layout) -> ([u8; BLOCK_LEN], u64) {
    let mut map = BTreeMap::new();
    for &(logical, physical, len, _) in extents {
        for k in 0..len {
            map.insert(logical as u64 + k as u64, (physical + k as u64) as u32);
        }
    }
    let mut block = [0u8; BLOCK_LEN];
    for logical in 0..12 {
        put32(
            &mut block,
            4 * logical,
            map.get(&(logical as u64)).copied().unwrap_or(0),
        );
    }
    let per_block = bs as u64 / 4;
    let mut first = 12;
    let mut span = per_block;
    let mut tree = 0;
    for level in 0..3 {
        if map.range(first..first + span).next().is_some() {
            let pointer = indirect(&map, first, span, bs, layout, &mut tree);
            put32(&mut block, 4 * (12 + level), pointer);
        }
        first += span;
        span *= per_block;
    }
    (block, tree)
}

/// Writes the indirect block covering `span` logical blocks from `first`.
fn indirect(
    map: &BTreeMap<u64, u32>,
    first: u64,
    span: u64,
    bs: usize,
    layout: &mut Layout,
    tree: &mut u64,
) -> u32 {
    let child_span = span / (bs as u64 / 4);
    let mut words = vec![0u8; bs];
    for i in 0..bs / 4 {
        let start = first + i as u64 * child_span;
        let pointer = if child_span == 1 {
            map.get(&start).copied().unwrap_or(0)
        } else if map.range(start..start + child_span).next().is_some() {
            indirect(map, start, child_span, bs, layout, tree)
        } else {
            0
        };
        put32(&mut words, 4 * i, pointer);
    }
    *tree += 1;
    layout.store(&words) as u32
}

/// How many of `entries` fit in `room` bytes.
fn fit(entries: &[(&[u8], u32, FileType)], room: usize) -> usize {
    let mut used = 0;
    entries
        .iter()
        .take_while(|(name, ..)| {
            used += entry_len(name.len());
            used <= room
        })
        .count()
}

/// Writes `entries` into `region`, the last one stretched to its end, or
/// one free entry spanning it when there are none.
fn pack(region: &mut [u8], entries: &[(&[u8], u32, FileType)]) {
    if entries.is_empty() {
        if !region.is_empty() {
            put16(region, 4, region.len() as u16);
        }
        return;
    }
    let mut at = 0;
    for (i, (name, ino, file_type)) in entries.iter().enumerate() {
        let len = if i + 1 == entries.len() {
            region.len() - at
        } else {
            entry_len(name.len())
        };
        put32(region, at, *ino);
        put16(region, at + 4, len as u16);
        region[at + 6] = name.len() as u8;
        region[at + 7] = file_type.dirent_code();
        region[at + 8..at + 8 + name.len()].copy_from_slice(name);
        at += len;
    }
}

/// Leaf blocks holding `entries` in order, each with its checksum tail.
fn leaves(entries: &[(&[u8], u32, FileType)], bs: usize, seed: u32) -> Vec<Vec<u8>> {
    let room = bs - TAIL_LEN;
    let mut blocks = Vec::new();
    let mut rest = entries;
    loop {
        let count = fit(rest, room);
        assert!(count > 0 || rest.is_empty());
        let mut block = vec![0u8; bs];
        pack(&mut block[..room], &rest[..count]);
        put16(&mut block, room + 4, TAIL_LEN as u16);
        block[room + 7] = TAIL_FILE_TYPE;
        let checksum = leaf_checksum(seed, &block[..room]);
        put32(&mut block, room + 8, checksum);
        blocks.push(block);
        rest = &rest[count..];
        if rest.is_empty() {
            return blocks;
        }
    }
}

/// The blocks of an htree directory: the root, the index nodes, then the
/// leaves, with entries in hash order.
fn htree(
    ino: u32,
    parent: u32,
    entries: &[(Vec<u8>, u32, FileType)],
    levels: u8,
    options: &Options,
    seed: u32,
) -> Vec<u8> {
    let bs = options.block_size as usize;
    let kind = HashKind::from_version(options.hash_version).expect("hash version");
    let hash = |name: &[u8]| name_hash(kind, options.unsigned_hash, options.hash_seed, name);
    let mut sorted: Vec<_> = entries
        .iter()
        .map(|(name, ino, file_type)| (hash(name), &name[..], *ino, *file_type))
        .collect();
    sorted.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));

    // Fill leaves; an index hash with its low bit set says the leaf
    // continues the previous one's last hash.
    let room = bs - TAIL_LEN;
    let mut leaf_entries: Vec<Vec<(&[u8], u32, FileType)>> = vec![Vec::new()];
    let mut leaf_hashes = vec![0u32];
    let mut used = 0;
    let mut last_hash = None;
    for &(hash, name, ino, file_type) in &sorted {
        let len = entry_len(name.len());
        if used + len > room {
            leaf_entries.push(Vec::new());
            leaf_hashes.push(hash | (last_hash == Some(hash)) as u32);
            used = 0;
        }
        used += len;
        leaf_entries
            .last_mut()
            .unwrap()
            .push((name, ino, file_type));
        last_hash = Some(hash);
    }

    let root_limit = dx_limit(bs, ROOT_ENTRIES_AT, true);
    let node_limit = dx_limit(bs, NODE_ENTRIES_AT, true);
    // With a level of nodes, each node indexes a range of leaves.
    let nodes: Vec<core::ops::Range<usize>> = match levels {
        0 => Vec::new(),
        1 => {
            let per_node = node_limit.min(leaf_entries.len().div_ceil(2)).max(1);
            (0..leaf_entries.len())
                .step_by(per_node)
                .map(|start| start..(start + per_node).min(leaf_entries.len()))
                .collect()
        }
        _ => panic!("htree levels must be 0 or 1"),
    };
    let first_leaf = 1 + nodes.len();
    let leaf_index = |leaves: core::ops::Range<usize>| -> Vec<(u32, u32)> {
        leaves
            .map(|i| (leaf_hashes[i], (first_leaf + i) as u32))
            .collect()
    };

    let mut root = dx_root(ino, parent, levels, options);
    let root_index = if nodes.is_empty() {
        leaf_index(0..leaf_entries.len())
    } else {
        nodes
            .iter()
            .enumerate()
            .map(|(i, leaves)| (leaf_hashes[leaves.start], (1 + i) as u32))
            .collect()
    };
    dx_block(&mut root, ROOT_ENTRIES_AT, root_limit, &root_index, seed);
    let mut image = root;
    for leaves in &nodes {
        let mut node = vec![0u8; bs];
        put16(&mut node, 4, bs as u16);
        dx_block(
            &mut node,
            NODE_ENTRIES_AT,
            node_limit,
            &leaf_index(leaves.clone()),
            seed,
        );
        image.extend(node);
    }
    for entries in &leaf_entries {
        image.extend(leaves(entries, bs, seed).concat());
    }
    image
}

/// An htree root without its index: the dots and the root info.
fn dx_root(ino: u32, parent: u32, levels: u8, options: &Options) -> Vec<u8> {
    let mut root = vec![0u8; options.block_size as usize];
    let dots = [
        (&b"."[..], ino, FileType::Directory),
        (&b".."[..], parent, FileType::Directory),
    ];
    pack(&mut root[..entry_len(1)], &dots[..1]);
    pack(&mut root[entry_len(1)..], &dots[1..]);
    root[24..32].copy_from_slice(&[0, 0, 0, 0, options.hash_version, 8, levels, 0]);
    root
}

/// The blocks of a [`DirFormat::FullHtree`] directory.
fn full_htree(ino: u32, parent: u32, levels: u8, options: &Options, seed: u32) -> Vec<u8> {
    let bs = options.block_size as usize;
    let mut blocks = vec![dx_root(ino, parent, levels, options)];
    // Index blocks without their entries yet: the block, the levels of nodes
    // below it, its first hash and whether it is to be full.
    let mut open = vec![(0, levels, 0, true)];
    while let Some((block, below, first, full)) = open.pop() {
        let at = match block {
            0 => ROOT_ENTRIES_AT,
            _ => NODE_ENTRIES_AT,
        };
        let limit = dx_limit(bs, at, true);
        let mut index = Vec::new();
        for i in 0..if full { limit } else { 1 } {
            let hash = match i {
                0 => first,
                // The range of the first entry holds those of the levels
                // below it.
                _ => 0x8000_0000 + ((below as u32) << 28) + ((i as u32) << 16),
            };
            let child = blocks.len();
            index.push((hash, child as u32));
            if below == 0 {
                blocks.push(leaves(&[], bs, seed).concat());
            } else {
                let mut node = vec![0u8; bs];
                put16(&mut node, 4, bs as u16);
                blocks.push(node);
                open.push((child, below - 1, hash, full && i == 0));
            }
        }
        dx_block(&mut blocks[block], at, limit, &index, seed);
    }
    blocks.concat()
}

/// Writes index entries `(hash, block)` at `at` of an index block, with the
/// count and limit in the first one's hash field, and its checksum tail.
fn dx_block(block: &mut [u8], at: usize, limit: usize, index: &[(u32, u32)], seed: u32) {
    assert!(index.len() <= limit, "htree index too large");
    for (i, &(hash, child)) in index.iter().enumerate() {
        put32(block, at + i * DX_ENTRY_LEN, hash);
        put32(block, at + i * DX_ENTRY_LEN + 4, child);
    }
    put16(block, at, limit as u16);
    put16(block, at + 2, index.len() as u16);
    let tail = at + limit * DX_ENTRY_LEN;
    let checksum = dx_checksum(seed, block, at, index.len(), limit);
    put32(block, tail + 4, checksum);
}

/// The in-inode attribute area: magic, entries, values packed at the end.
fn ibody(entries: &[(u8, &[u8], &[u8])], len: usize) -> Vec<u8> {
    let mut area = vec![0u8; len];
    put32(&mut area, 0, xattr::MAGIC);
    let mut at = 4;
    let mut values = len;
    for &(index, name, value) in entries {
        let offset = if value.is_empty() {
            0
        } else {
            values -= value.len().next_multiple_of(4);
            area[values..values + value.len()].copy_from_slice(value);
            values - 4
        };
        write_xattr_entry(&mut area[at..], index, name, offset, value.len(), 0);
        at += xattr::entry_len(name.len());
        assert!(at + 4 <= values, "in-inode attributes do not fit");
    }
    area
}

/// An attribute block holding `entries`, sorted as the kernel keeps them.
fn xattr_block(
    entries: &mut [(u8, &[u8], &[u8])],
    bs: usize,
    fs_seed: u32,
    number: u64,
) -> Vec<u8> {
    entries.sort_by(|a, b| (a.0, a.1.len(), a.1).cmp(&(b.0, b.1.len(), b.1)));
    let mut block = vec![0u8; bs];
    put32(&mut block, 0, xattr::MAGIC);
    put32(&mut block, 4, 1);
    put32(&mut block, 8, 1);
    let mut at = BLOCK_HEADER_LEN;
    let mut values = bs;
    let mut block_hash = 0u32;
    for &mut (index, name, value) in entries {
        let offset = if value.is_empty() {
            0
        } else {
            values -= value.len().next_multiple_of(4);
            block[values..values + value.len()].copy_from_slice(value);
            values
        };
        let hash = entry_hash(name, value);
        write_xattr_entry(&mut block[at..], index, name, offset, value.len(), hash);
        block_hash = (block_hash << 16) ^ (block_hash >> 16) ^ hash;
        at += xattr::entry_len(name.len());
        assert!(at + 4 <= values, "attribute block overflows");
    }
    put32(&mut block, 12, block_hash);
    let checksum = block_checksum(fs_seed, number, &block);
    put32(&mut block, BLOCK_CHECKSUM_AT, checksum);
    block
}

fn write_xattr_entry(
    out: &mut [u8],
    index: u8,
    name: &[u8],
    value_offset: usize,
    value_len: usize,
    hash: u32,
) {
    out[0] = name.len() as u8;
    out[1] = index;
    put16(out, 2, value_offset as u16);
    put32(out, 8, value_len as u32);
    put32(out, 12, hash);
    out[xattr::ENTRY_LEN..xattr::ENTRY_LEN + name.len()].copy_from_slice(name);
}

/// The hash e2fsck checks on each attribute block entry.
fn entry_hash(name: &[u8], value: &[u8]) -> u32 {
    let mut hash = 0u32;
    for &byte in name {
        hash = (hash << 5) ^ (hash >> 27) ^ byte as u32;
    }
    for word in value.chunks(4) {
        let mut padded = [0u8; 4];
        padded[..word.len()].copy_from_slice(word);
        hash = (hash << 16) ^ (hash >> 16) ^ u32::from_le_bytes(padded);
    }
    hash
}

/// The low 32 bits of the seconds and the `_extra` word: two epoch bits and
/// the nanoseconds.
fn encode_time(time: Time) -> (u32, u32) {
    let seconds = time.sec as u32;
    let epoch = ((time.sec - seconds as i32 as i64) >> 32) as u32 & 3;
    (seconds, epoch | time.nsec << 2)
}

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
