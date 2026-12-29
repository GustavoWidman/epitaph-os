//! What the writing tests share: a device in memory that records its
//! writes and flushes, images made by mke2fs, e2fsck runs, and a model of
//! the tree that a filesystem must match.

#![allow(dead_code)]

pub mod churn;
pub mod cut;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

use ext4::{BlockDevice, BlockSource, Error, FileType, Filesystem, Inode, NewNode, NodeKind, Time};

/// The bytes of a disk in pages of 4 KiB, which an image and its copies share
/// until one of them changes: a copy costs next to nothing.
#[derive(Clone)]
pub struct Image {
    pages: Vec<Rc<[u8]>>,
}

const PAGE: usize = 4096;

impl From<Vec<u8>> for Image {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            pages: bytes.chunks(PAGE).map(Rc::from).collect(),
        }
    }
}

impl Image {
    fn len(&self) -> usize {
        let last = self.pages.last().map_or(0, |page| page.len());
        (self.pages.len().max(1) - 1) * PAGE + last
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.pages.concat()
    }

    /// The `len` bytes at `start`, which have to lie in one page.
    fn get(&self, start: usize, len: usize) -> Option<&[u8]> {
        let at = start % PAGE;
        assert!(at + len <= PAGE, "a read of more than one page");
        self.pages.get(start / PAGE)?.get(at..at + len)
    }

    fn put(&mut self, mut start: usize, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let page = Rc::make_mut(&mut self.pages[start / PAGE]);
            let place = &mut page[start % PAGE..];
            let (now, rest) = bytes.split_at(bytes.len().min(place.len()));
            place[..now.len()].copy_from_slice(now);
            start += now.len();
            bytes = rest;
        }
    }

    /// The pages that are not as in `other`, with their numbers. Two images of
    /// one size are the same if theirs are.
    pub fn changes(&self, other: &Image) -> Vec<(usize, Rc<[u8]>)> {
        let both = self.pages.iter().zip(&other.pages).enumerate();
        both.filter(|(_, (own, other))| !Rc::ptr_eq(own, other) && own != other)
            .map(|(at, (own, _))| (at, own.clone()))
            .collect()
    }
}

/// One thing the device was told.
#[derive(Clone)]
pub enum Event {
    Write(u64, Vec<u8>),
    Flush,
}

/// An image in memory. Reads see every write; `events` records the writes
/// and flushes since the device was made, so a test can rebuild what a
/// disk would hold had the power gone at any point.
#[derive(Clone)]
pub struct Mem {
    image: Rc<RefCell<Image>>,
    pub events: Rc<RefCell<Vec<Event>>>,
    /// Writes and flushes fail once `events` holds this many.
    pub fail_at: Rc<RefCell<Option<usize>>>,
    /// The read after this many more fails, that one only.
    pub fail_read: Rc<Cell<Option<usize>>>,
    /// What it fails with.
    pub read_error: Rc<Cell<Error>>,
    /// The 4 KiB pages of which every read fails.
    pub bad: Rc<RefCell<BTreeSet<u64>>>,
    /// The 4 KiB pages that a read has to wait for, until one does.
    pub cold: Rc<RefCell<BTreeSet<u64>>>,
}

impl Mem {
    pub fn new(image: impl Into<Image>) -> Self {
        Self {
            image: Rc::new(RefCell::new(image.into())),
            events: Rc::new(RefCell::new(Vec::new())),
            fail_at: Rc::new(RefCell::new(None)),
            fail_read: Rc::new(Cell::new(None)),
            read_error: Rc::new(Cell::new(Error::Io)),
            bad: Rc::default(),
            cold: Rc::default(),
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.image.borrow().bytes()
    }

    /// What the disk holds.
    pub fn image(&self) -> Image {
        self.image.borrow().clone()
    }

    fn failing(&self) -> bool {
        matches!(*self.fail_at.borrow(), Some(at) if self.events.borrow().len() >= at)
    }

    /// Writes `data` at byte `offset`, as file data reaches the disk.
    pub fn put(&self, offset: u64, data: &[u8]) {
        self.write(&[(offset, data)]).expect("data write");
    }
}

impl BlockSource for Mem {
    type Bytes = Vec<u8>;

    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        assert!(
            offset.is_multiple_of(1024)
                && len.is_multiple_of(1024)
                && len > 0
                && offset / 4096 == (offset + len as u64 - 1) / 4096,
            "read of {len} bytes at {offset} breaks the source contract"
        );
        let fail = self.fail_read.get();
        self.fail_read
            .set(fail.and_then(|after| after.checked_sub(1)));
        if fail == Some(0) {
            return Err(self.read_error.get());
        }
        if self.bad.borrow().contains(&(offset / 4096)) {
            return Err(Error::Io);
        }
        self.cold.borrow_mut().remove(&(offset / 4096));
        let image = self.image.borrow();
        let found = image.get(offset as usize, len).ok_or(Error::Io)?;
        let mut bytes = Vec::new();
        let room = bytes.try_reserve_exact(len);
        room.map_err(|_| Error::NoMemory)?;
        bytes.extend_from_slice(found);
        Ok(bytes)
    }

    fn is_at_hand(&self, offset: u64) -> bool {
        !self.cold.borrow().contains(&(offset / 4096))
    }
}

thread_local! {
    /// Whether a device writes, whose memory is not the filesystem's.
    pub static WRITES: Cell<bool> = const { Cell::new(false) };
}

/// Marks [`WRITES`] until it is dropped.
struct Writing(bool);

impl Writing {
    fn begin() -> Self {
        Self(WRITES.replace(true))
    }
}

impl Drop for Writing {
    fn drop(&mut self) {
        WRITES.set(self.0);
    }
}

impl BlockDevice for Mem {
    fn write(&self, blocks: &[(u64, &[u8])]) -> Result<(), Error> {
        let _writing = Writing::begin();
        for (offset, bytes) in blocks {
            if self.failing() {
                return Err(Error::Io);
            }
            let start = *offset as usize;
            let mut image = self.image.borrow_mut();
            let end = start + bytes.len();
            assert!(end <= image.len(), "write past the end of the device");
            image.put(start, bytes);
            self.events
                .borrow_mut()
                .push(Event::Write(*offset, bytes.to_vec()));
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), Error> {
        let _writing = Writing::begin();
        if self.failing() {
            return Err(Error::Io);
        }
        self.events.borrow_mut().push(Event::Flush);
        Ok(())
    }

    /// Leaves junk in the blocks, as a disk may, so that one that is still
    /// in use, or that a crash brings back, shows.
    fn discard(&self, runs: &[(u64, u64)]) -> Result<(), Error> {
        let _writing = Writing::begin();
        for &(start, len) in runs {
            let junk = vec![0xDD; len as usize];
            self.write(&[(start, &junk)])?;
        }
        Ok(())
    }
}

/// What a disk holds if the power goes after `upto` of `events`, applied
/// to `base`: every write before the last flush, and of the writes after
/// it those `keep` picks.
pub fn crashed(
    base: &[u8],
    events: &[Event],
    upto: usize,
    keep: &mut dyn FnMut() -> bool,
) -> Vec<u8> {
    let mut image = base.to_vec();
    let last_flush = events[..upto]
        .iter()
        .rposition(|e| matches!(e, Event::Flush))
        .map_or(0, |at| at + 1);
    for (at, event) in events[..upto].iter().enumerate() {
        if let Event::Write(offset, bytes) = event {
            if at < last_flush || keep() {
                let start = *offset as usize;
                image[start..start + bytes.len()].copy_from_slice(bytes);
            }
        }
    }
    image
}

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A file in the system's temporary directory, removed when dropped.
pub struct TempFile(pub PathBuf);

impl TempFile {
    pub fn new(tag: &str) -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!("ext4-{tag}-{}-{n}.img", std::process::id())))
    }

    /// Makes the file `image`.
    pub fn fill(&self, image: &[u8]) {
        write_sparse(&self.0, image.chunks(PAGE)).expect("write the image");
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Writes `pages` to the file `path` one after the other, and leaves holes for
/// those of zeros alone, which most of an image is.
fn write_sparse<'a>(path: &Path, pages: impl Iterator<Item = &'a [u8]>) -> io::Result<()> {
    let mut file = File::create(path)?;
    let mut len = 0;
    for page in pages {
        if page != &[0; PAGE][..page.len()] {
            file.seek(SeekFrom::Start(len))?;
            file.write_all(page)?;
        }
        len += page.len() as u64;
    }
    file.set_len(len)
}

/// An image mke2fs makes: `size` bytes, with `args` added to `-q -F`.
pub fn mkfs(size: u64, args: &[&str]) -> Vec<u8> {
    let file = TempFile::new("mkfs");
    let out = Command::new("mke2fs")
        .args(["-q", "-F"])
        .args(args)
        .arg(&file.0)
        .arg(format!("{}k", size / 1024))
        .env("MKE2FS_CONFIG", "/dev/null")
        .env("E2FSPROGS_FAKE_TIME", "1700000000")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("mke2fs runs (it ships in the dev shell)");
    assert!(
        out.status.success(),
        "mke2fs: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(&file.0).expect("read the image")
}

/// `image` with a filesystem that resize2fs made `size` bytes long.
pub fn grow(image: &[u8], size: u64) -> Vec<u8> {
    let file = TempFile::new("grow");
    file.fill(image);
    let out = Command::new("resize2fs")
        .arg(&file.0)
        .arg(format!("{}k", size / 1024))
        .stdin(std::process::Stdio::null())
        .output()
        .expect("resize2fs runs (it ships in the dev shell)");
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "resize2fs: {text}");
    std::fs::read(&file.0).expect("read the image")
}

/// The features mke2fs gives an ext4 filesystem today, written out so the
/// tests do not depend on the host's mke2fs.conf.
pub const EXT4: &str = "has_journal,ext_attr,resize_inode,dir_index,filetype,extent,64bit,flex_bg,\
                        sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum,\
                        metadata_csum_seed,orphan_file";

/// A 4 KiB-block ext4 image of `size` bytes, as mke2fs makes them.
pub fn ext4_image(size: u64, extra: &[&str]) -> Vec<u8> {
    let features = format!("none,{EXT4}");
    let mut args = vec!["-b", "4096", "-I", "256", "-O", &features];
    args.extend_from_slice(extra);
    mkfs(size, &args)
}

/// Runs `e2fsck -fn` on `image` and returns whether it found it clean,
/// with what it printed.
pub fn fsck(image: &[u8]) -> (bool, String) {
    fsck_pages(image.chunks(PAGE))
}

/// [`fsck`], for an image in pages.
pub fn fsck_image(image: &Image) -> (bool, String) {
    fsck_pages(image.pages.iter().map(|page| &page[..]))
}

fn fsck_pages<'a>(pages: impl Iterator<Item = &'a [u8]>) -> (bool, String) {
    let file = TempFile::new("fsck");
    write_sparse(&file.0, pages).expect("write the image");
    let out = Command::new("e2fsck")
        .args(["-fn"])
        .arg(&file.0)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("e2fsck runs (it ships in the dev shell)");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

/// Fails the test unless e2fsck finds `image` clean.
#[track_caller]
pub fn assert_clean(image: &[u8]) {
    let (clean, text) = fsck(image);
    assert!(clean, "e2fsck -fn found problems:\n{text}");
}

/// Replays `image`'s journal with e2fsck, as Linux would at mount.
pub fn e2fsck_replay(image: &[u8]) -> Vec<u8> {
    e2fsck(image, &["-E", "journal_only", "-y"])
}

/// `image` after e2fsck has repaired what it found.
pub fn repaired(image: &[u8]) -> Vec<u8> {
    e2fsck(image, &["-fy"])
}

fn e2fsck(image: &[u8], args: &[&str]) -> Vec<u8> {
    let file = TempFile::new("e2fsck");
    file.fill(image);
    let out = Command::new("e2fsck")
        .args(args)
        .arg(&file.0)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("e2fsck runs");
    assert!(
        out.status.code().is_some_and(|code| code <= 1),
        "e2fsck {args:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(&file.0).expect("read the image")
}

/// Runs debugfs request `request` against `image` and returns its output.
pub fn debugfs(image: &[u8], request: &str) -> String {
    let file = TempFile::new("debugfs");
    file.fill(image);
    let out = Command::new("debugfs")
        .args(["-R", request])
        .arg(&file.0)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("debugfs runs");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The log blocks of `image`'s journal, which debugfs's `bmap` finds.
pub fn journal_blocks(image: &[u8]) -> Vec<u64> {
    let out = debugfs(image, "stat <8>");
    let extents = out.split("EXTENTS:").nth(1).expect("journal extents");
    let mut blocks = Vec::new();
    for part in extents.split(',') {
        let Some((_, phys)) = part.trim().split_once(':') else {
            continue;
        };
        let phys = phys.trim();
        match phys.split_once('-') {
            Some((a, b)) => {
                blocks.extend(a.parse::<u64>().unwrap()..=b.trim().parse::<u64>().unwrap())
            }
            None => blocks.push(phys.parse().unwrap()),
        }
    }
    blocks
}

pub fn at(sec: i64) -> Time {
    Time { sec, nsec: 0 }
}

/// A node of the model tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    File(Vec<u8>),
    Dir(BTreeMap<Vec<u8>, u32>),
    Link(Vec<u8>),
    Fifo,
    /// A character device with number 0, 0.
    Whiteout,
}

/// What a filesystem should hold: inodes by number, with the root at 2.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Model {
    pub nodes: BTreeMap<u32, Node>,
}

impl Model {
    /// The model of the tree `fs` holds, read through the reader.
    pub fn read<S: BlockSource>(fs: &Filesystem<S>) -> Model {
        let mut model = Model::default();
        let root = fs.root().expect("root");
        model.walk(fs, &root);
        model
    }

    fn walk<S: BlockSource>(&mut self, fs: &Filesystem<S>, inode: &Inode) {
        if self.nodes.contains_key(&inode.ino) {
            return;
        }
        let node = match inode.file_type() {
            FileType::Regular => {
                let mut data = vec![0; inode.size as usize];
                let n = fs.read(inode, 0, &mut data).expect("read file");
                assert_eq!(n, data.len(), "short read of inode {}", inode.ino);
                Node::File(data)
            }
            FileType::Symlink => Node::Link(fs.read_link(inode).expect("readlink")),
            FileType::Fifo => Node::Fifo,
            FileType::CharDevice if inode.rdev == (0, 0) => Node::Whiteout,
            FileType::Directory => {
                let mut entries = BTreeMap::new();
                fs.read_dir(inode, 0, &mut |entry| {
                    entries.insert(entry.name.to_vec(), entry.ino);
                    true
                })
                .expect("read_dir");
                for &ino in entries.values() {
                    let child = fs.inode(ino).expect("child inode");
                    self.walk(fs, &child);
                }
                Node::Dir(entries)
            }
            other => panic!("unexpected {other:?}"),
        };
        self.nodes.insert(inode.ino, node);
    }
}

/// A mounted filesystem with the model it should match, and the helpers
/// that change both.
pub struct Rig {
    pub dev: Mem,
    pub fs: Filesystem<Mem>,
    pub model: Model,
    pub clock: i64,
    /// The model at each commit, with the count of device events once
    /// it was durable.
    pub commits: Vec<(usize, Model)>,
}

impl Rig {
    pub fn mount(image: Vec<u8>) -> Self {
        let dev = Mem::new(image);
        let fs = Filesystem::mount(dev.clone(), at(1_700_000_100)).expect("mount");
        let model = Model::read(&fs);
        // The mount changes no file or directory: the image held this
        // tree before it.
        let commits = vec![(0, model.clone())];
        Self {
            dev,
            fs,
            model,
            clock: 1_700_000_200,
            commits,
        }
    }

    /// Commits, and records the model the commit made durable.
    pub fn commit(&mut self) {
        self.fs.commit().expect("commit");
        self.commits
            .push((self.dev.events.borrow().len(), self.model.clone()));
    }

    /// Commits if the transaction is past its limit, as the kernel does.
    pub fn maybe_commit(&mut self) {
        if self.fs.pending_blocks() > self.fs.transaction_limit() {
            self.commit();
        }
    }

    pub fn now(&mut self) -> Time {
        self.clock += 1;
        at(self.clock)
    }

    pub fn new_node(kind: NodeKind<'_>) -> NewNode<'_> {
        NewNode {
            kind,
            perm: 0o644,
            uid: 1000,
            gid: 100,
            xattrs: &[],
        }
    }

    pub fn create(&mut self, dir: u32, name: &[u8], kind: NodeKind<'_>) -> Result<u32, Error> {
        let node = match kind {
            NodeKind::Regular => Node::File(Vec::new()),
            NodeKind::Directory => Node::Dir(BTreeMap::new()),
            NodeKind::Symlink(target) => Node::Link(target.to_vec()),
            NodeKind::Fifo => Node::Fifo,
            _ => panic!("the model holds no devices"),
        };
        let now = self.now();
        let made = self.fs.create(dir, name, Self::new_node(kind), now)?;
        self.expect_on_disk([&made.inode, &made.dir]);
        let inode = made.inode;
        self.model.nodes.insert(inode.ino, node);
        self.dir_mut(dir).insert(name.to_vec(), inode.ino);
        Ok(inode.ino)
    }

    /// What a change returns is what a reader finds.
    fn expect_on_disk<'a>(&self, inodes: impl IntoIterator<Item = &'a ext4::Inode>) {
        for inode in inodes {
            assert_eq!(self.fs.unlinked_inode(inode.ino).as_ref(), Ok(inode));
        }
    }

    fn dir_mut(&mut self, dir: u32) -> &mut BTreeMap<Vec<u8>, u32> {
        match self.model.nodes.get_mut(&dir) {
            Some(Node::Dir(entries)) => entries,
            _ => panic!("{dir} is no directory of the model"),
        }
    }

    /// Writes `data` at `offset` of file `ino`, data blocks first, as
    /// ordered mode has the kernel do.
    pub fn write(&mut self, ino: u32, offset: u64, data: &[u8]) -> Result<(), Error> {
        let bs = self.fs.block_size() as u64;
        let Some(Node::File(content)) = self.model.nodes.get(&ino) else {
            panic!("{ino} is no file of the model");
        };
        let mut content = content.clone();
        let end = offset as usize + data.len();
        if content.len() < end {
            content.resize(end, 0);
        }
        content[offset as usize..end].copy_from_slice(data);
        if data.is_empty() {
            return Ok(());
        }
        let now = self.now();
        self.uninline(ino, now)?;
        let first = offset / bs;
        let last = (end as u64).div_ceil(bs);
        let runs = self.fs.allocate_unwritten(ino, first, last - first)?;
        for run in &runs {
            for i in 0..run.len {
                let logical = (run.logical + i) as usize;
                let mut block = vec![0u8; bs as usize];
                let from = logical * bs as usize;
                let to = (from + bs as usize).min(content.len());
                block[..to - from].copy_from_slice(&content[from..to]);
                self.dev.put((run.physical + i) * bs, &block);
            }
        }
        for run in runs.iter().filter(|run| run.unwritten) {
            self.fs.written(ino, run.logical, run.len, 0, None)?;
        }
        self.fs
            .written(ino, 0, 0, content.len() as u64, Some(now))?;
        self.model.nodes.insert(ino, Node::File(content));
        Ok(())
    }

    fn uninline(&mut self, ino: u32, now: Time) -> Result<(), Error> {
        let bs = self.fs.block_size() as u64;
        let dev = self.dev.clone();
        self.fs
            .uninline(ino, now, |block, data| dev.write(&[(block * bs, data)]))
    }

    pub fn truncate(&mut self, ino: u32, size: u64) -> Result<(), Error> {
        let bs = self.fs.block_size() as u64;
        let now = self.now();
        let Some(Node::File(content)) = self.model.nodes.get(&ino) else {
            panic!("{ino} is no file of the model");
        };
        let mut content = content.clone();
        let inode = match self.fs.truncate(ino, size, now) {
            Err(Error::FileTooBig) if self.fs.inode(ino)?.is_inline() => {
                self.uninline(ino, now)?;
                self.fs.truncate(ino, size, now)?
            }
            result => result?,
        };
        // Zero the tail of the last block, as the page cache would.
        if !size.is_multiple_of(bs) && size < content.len() as u64 && !inode.is_inline() {
            let block = size / bs;
            if let Some(physical) = self.fs.map(&inode, block)?.physical {
                let mut bytes = vec![0u8; bs as usize];
                let from = (block * bs) as usize;
                bytes[..(size as usize - from)].copy_from_slice(&content[from..size as usize]);
                self.dev.put(physical * bs, &bytes);
            }
        }
        content.resize(size as usize, 0);
        self.model.nodes.insert(ino, Node::File(content));
        Ok(())
    }

    /// Takes `len` bytes at `offset` out of file `ino`.
    pub fn collapse(&mut self, ino: u32, offset: u64, len: u64) -> Result<(), Error> {
        let now = self.now();
        let inode = self.fs.collapse(ino, offset, len, now)?;
        self.shifted(&inode, |content| {
            content.drain(offset as usize..(offset + len) as usize);
        });
        Ok(())
    }

    /// Puts a hole of `len` bytes at `offset` of file `ino`.
    pub fn insert_range(&mut self, ino: u32, offset: u64, len: u64) -> Result<(), Error> {
        let now = self.now();
        let inode = self.fs.insert_range(ino, offset, len, now)?;
        self.shifted(&inode, |content| {
            let at = offset as usize;
            content.splice(at..at, std::iter::repeat_n(0, len as usize));
        });
        Ok(())
    }

    /// Has the `len` bytes at `offset` of file `ino`, whole blocks, read as
    /// zeros.
    pub fn zero(&mut self, ino: u32, offset: u64, len: u64) -> Result<(), Error> {
        let now = self.now();
        let inode = self.fs.zero(ino, offset, len, false, now)?;
        self.shifted(&inode, |content| {
            let (start, end) = (offset as usize, (offset + len) as usize);
            content.resize(content.len().max(end), 0);
            content[start..end].fill(0);
        });
        Ok(())
    }

    fn shifted(&mut self, inode: &Inode, change: impl FnOnce(&mut Vec<u8>)) {
        let Some(Node::File(content)) = self.model.nodes.get_mut(&inode.ino) else {
            panic!("{} is no file of the model", inode.ino);
        };
        change(content);
        assert_eq!(inode.size, content.len() as u64);
    }

    pub fn unlink(&mut self, dir: u32, name: &[u8]) -> Result<(), Error> {
        let now = self.now();
        let gone = self.fs.unlink(dir, name, now)?;
        self.expect_on_disk([&gone.inode, &gone.dir]);
        let inode = gone.inode;
        self.dir_mut(dir).remove(name);
        if inode.links == 0 {
            self.fs.release(inode.ino, now)?;
            self.model.nodes.remove(&inode.ino);
        }
        Ok(())
    }

    pub fn rmdir(&mut self, dir: u32, name: &[u8]) -> Result<(), Error> {
        let now = self.now();
        let gone = self.fs.rmdir(dir, name, now)?;
        self.expect_on_disk([&gone.inode, &gone.dir]);
        let inode = gone.inode;
        self.dir_mut(dir).remove(name);
        self.fs.release(inode.ino, now)?;
        self.model.nodes.remove(&inode.ino);
        Ok(())
    }

    pub fn link(&mut self, dir: u32, name: &[u8], ino: u32) -> Result<(), Error> {
        let now = self.now();
        let linked = self.fs.link(dir, name, ino, now)?;
        self.expect_on_disk([&linked.inode, &linked.dir]);
        self.dir_mut(dir).insert(name.to_vec(), ino);
        Ok(())
    }

    pub fn rename(
        &mut self,
        from: u32,
        old: &[u8],
        to: u32,
        new: &[u8],
        mode: ext4::Rename,
    ) -> Result<(), Error> {
        let now = self.now();
        let renamed = self.fs.rename(from, old, to, new, mode, now)?;
        let same = self.model_get(to, new) == self.model_get(from, old);
        assert_eq!(renamed.is_none(), same);
        let Some(renamed) = renamed else {
            return Ok(());
        };
        self.expect_on_disk([&renamed.from, &renamed.moved]);
        self.expect_on_disk(renamed.to.iter().chain(&renamed.other));
        let left = self.fs.lookup(&renamed.from, old)?.map(|entry| entry.ino);
        assert_eq!(renamed.left, left);
        let moved = self.dir_mut(from).remove(old).expect("source in the model");
        if mode == ext4::Rename::Exchange {
            let other = self
                .dir_mut(to)
                .insert(new.to_vec(), moved)
                .expect("target in the model");
            self.dir_mut(from).insert(old.to_vec(), other);
        } else {
            self.dir_mut(to).insert(new.to_vec(), moved);
        }
        if matches!(mode, ext4::Rename::Whiteout { .. }) {
            let dir = self.fs.inode(from)?;
            let left = self.fs.lookup(&dir, old)?.expect("a whiteout");
            self.dir_mut(from).insert(old.to_vec(), left.ino);
            self.model.nodes.insert(left.ino, Node::Whiteout);
        }
        if let Some(victim) = renamed.other {
            if victim.links == 0 {
                self.fs.release(victim.ino, now)?;
                self.model.nodes.remove(&victim.ino);
            }
        }
        Ok(())
    }

    /// The inode entry `name` of model directory `dir` names, if any.
    pub fn model_get(&self, dir: u32, name: &[u8]) -> Option<u32> {
        match self.model.nodes.get(&dir) {
            Some(Node::Dir(entries)) => entries.get(name).copied(),
            _ => None,
        }
    }

    pub fn model_lookup(&self, dir: u32, name: &[u8]) -> u32 {
        self.model_get(dir, name).expect("entry in the model")
    }

    /// Checks the filesystem against the model through the mounted
    /// filesystem, the transaction included.
    #[track_caller]
    pub fn check_live(&self) {
        let seen = Model::read(&self.fs);
        assert_eq!(
            seen.nodes, self.model.nodes,
            "the mounted filesystem differs from the model"
        );
    }

    /// Unmounts, checks the image with e2fsck and against the model
    /// through a fresh read-only open, and returns the image.
    #[track_caller]
    pub fn finish(mut self) -> Vec<u8> {
        self.fs.unmount().expect("unmount");
        let image = self.dev.bytes();
        assert_clean(&image);
        let reopened = Filesystem::open(Mem::new(image.clone()), ext4::Options { read_only: true })
            .expect("open");
        assert!(!reopened.needs_recovery());
        let seen = Model::read(&reopened);
        assert_eq!(
            seen.nodes, self.model.nodes,
            "the image differs from the model"
        );
        image
    }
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

/// Runs the debugfs requests `script` against `image` with `-w`, after
/// writing each `(name, bytes)` of `files` where the script can name it
/// as `{dir}/name`, and returns the changed image.
pub fn debugfs_script(image: &[u8], script: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
    let file = TempFile::new("script");
    let dir = std::env::temp_dir().join(format!(
        "ext4-files-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in files {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    let script = script.replace("{dir}", dir.to_str().unwrap());
    let commands = dir.join("commands");
    std::fs::write(&commands, script).unwrap();
    file.fill(image);
    let out = Command::new("debugfs")
        .arg("-w")
        .arg("-f")
        .arg(&commands)
        .arg(&file.0)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("debugfs runs");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "debugfs: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(&file.0).unwrap()
}

/// An image mke2fs makes from directory tree `tree`: `(path, contents)`,
/// a path ending in `/` a directory.
pub fn mkfs_tree(size: u64, args: &[&str], tree: &[(&str, &[u8])]) -> Vec<u8> {
    let dir = std::env::temp_dir().join(format!(
        "ext4-tree-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    for (path, contents) in tree {
        let at = dir.join(path);
        if path.ends_with('/') {
            std::fs::create_dir_all(&at).unwrap();
        } else {
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            write_sparse(&at, contents.chunks(PAGE)).unwrap();
        }
    }
    std::fs::create_dir_all(&dir).unwrap();
    let mut all = args.to_vec();
    let root = dir.to_str().unwrap().to_owned();
    all.extend_from_slice(&["-d", &root]);
    let image = mkfs(size, &all);
    let _ = std::fs::remove_dir_all(&dir);
    image
}
