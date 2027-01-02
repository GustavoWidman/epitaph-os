//! What an inode that is not in memory is read together with: the blocks of
//! the table around it, up to the last inode in use.

use std::cell::RefCell;
use std::ops::Range;

use ext4::craft::{Builder, DirFormat, Options, ROOT};
use ext4::{BlockSource, Error, Filesystem};

const BLOCK: u64 = 4096;
const NAMES: usize = 900;

/// An image in memory that keeps what each read came with.
struct Disk<'a> {
    bytes: &'a [u8],
    reads: RefCell<Vec<(u64, Option<Range<u64>>)>>,
}

impl<'a> BlockSource for Disk<'a> {
    type Bytes = &'a [u8];

    fn read(&self, offset: u64, len: usize) -> Result<&'a [u8], Error> {
        self.reads.borrow_mut().push((offset / BLOCK, None));
        let start = offset as usize;
        self.bytes.get(start..start + len).ok_or(Error::Io)
    }

    fn read_with(&self, offset: u64, len: usize, among: Range<u64>) -> Result<&'a [u8], Error> {
        assert!(among.contains(&offset) && among.contains(&(offset + len as u64 - 1)));
        assert!(among.start.is_multiple_of(BLOCK) && among.end.is_multiple_of(BLOCK));
        let bytes = self.read(offset, len)?;
        let blocks = among.start / BLOCK..among.end / BLOCK;
        self.reads.borrow_mut().last_mut().unwrap().1 = Some(blocks);
        Ok(bytes)
    }
}

impl Disk<'_> {
    /// The reads since the last call that came with others.
    fn with(&self) -> Vec<(u64, Range<u64>)> {
        let reads = self.reads.take().into_iter();
        reads
            .filter_map(|(block, with)| Some((block, with?)))
            .collect()
    }
}

/// An image with more inodes in one group than those of the blocks that are
/// read at once.
fn image() -> Vec<u8> {
    let mut image = Builder::new(Options {
        inodes_per_group: 1024,
        ..Options::default()
    });
    let dir = image.dir(ROOT, b"dir", DirFormat::Linear);
    for n in 0..NAMES {
        image.file(dir, format!("{n}").as_bytes(), b"");
    }
    image.finish()
}

fn open(bytes: &[u8]) -> Filesystem<Disk<'_>> {
    let disk = Disk {
        bytes,
        reads: RefCell::default(),
    };
    Filesystem::open(disk, ext4::Options { read_only: true }).expect("open")
}

#[test]
fn an_inode_comes_with_the_blocks_around_it() {
    let bytes = image();
    let fs = open(&bytes);
    fs.source().with();
    fs.inode(ROOT).unwrap();
    let table = fs.source().with()[0].0;
    for ino in 12..NAMES as u32 {
        fs.inode(ino).unwrap();
        let [(block, with)] = &fs.source().with()[..] else {
            panic!("inode {ino} took other reads");
        };
        assert_eq!(*block, table + u64::from(ino - 1) / 16);
        assert!(with.contains(block) && with.start >= table);
        assert!(with.start == table || with.start.is_multiple_of(32));
        assert!(with.end - with.start <= 32 && with.end <= table + 64);
    }
}
