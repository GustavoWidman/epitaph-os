//! What memory a volume takes. An allocation that cannot fail and finds none
//! ends the test, as it would end the kernel.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ptr;

use cairn::{Device, Format, HeapBlock, Result, Volume, ROOT};

const SECTOR: usize = 512;
const FORMAT: Format = Format {
    uuid: [7; 16],
    label: b"",
    secret: [3; 16],
    now: 1,
};

thread_local! {
    /// The bytes in use, counted from the start of [`most_of`].
    static USED: Cell<isize> = const { Cell::new(0) };
    static MOST: Cell<isize> = const { Cell::new(0) };
    /// Whether this is the memory of the device.
    static IS_DEVICE: Cell<bool> = const { Cell::new(false) };
    /// There is no memory for more bytes than these in one piece.
    static LONGEST: Cell<usize> = const { Cell::new(usize::MAX) };
}

struct Counted;

impl Counted {
    fn count(bytes: isize) {
        if !IS_DEVICE.get() {
            USED.set(USED.get() + bytes);
            MOST.set(MOST.get().max(USED.get()));
        }
    }
}

// SAFETY: all of it is the system's, or null.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() > LONGEST.get() && !IS_DEVICE.get() {
            return ptr::null_mut();
        }
        Counted::count(layout.size() as isize);
        // SAFETY: the caller's promise.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, start: *mut u8, layout: Layout) {
        Counted::count(-(layout.size() as isize));
        // SAFETY: the caller's promise.
        unsafe { System.dealloc(start, layout) }
    }
}

#[global_allocator]
static MEMORY: Counted = Counted;

/// How many bytes `work` has at most beyond those from before.
fn most_of<T>(work: impl FnOnce() -> T) -> (T, usize) {
    USED.set(0);
    MOST.set(0);
    let done = work();
    (done, MOST.get() as usize)
}

/// A disk whose memory does not count.
struct Disk {
    blocks: u32,
    /// How many bytes the last checkpoint asked for.
    asked: usize,
    sectors: BTreeMap<u64, [u8; SECTOR]>,
}

impl Device for Disk {
    type Block = HeapBlock;

    fn blocks(&self) -> u32 {
        self.blocks
    }

    fn has_memory(&mut self, bytes: usize) -> bool {
        self.asked = bytes;
        true
    }

    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()> {
        for (at, part) in (sector..).zip(data.as_chunks_mut().0) {
            *part = self.sectors.get(&at).copied().unwrap_or([0; SECTOR]);
        }
        Ok(())
    }

    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()> {
        // There is a lot of nothing in a large file.
        if data.iter().all(|&byte| byte == 0) {
            return Ok(());
        }
        IS_DEVICE.set(true);
        self.sectors
            .extend((sector..).zip(data.as_chunks().0.iter().copied()));
        IS_DEVICE.set(false);
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// A volume of 100 GiB with `files` that a checkpoint has.
fn with_files(files: usize) -> Volume<Disk> {
    let disk = Disk {
        blocks: 100 << 18,
        asked: 0,
        sectors: BTreeMap::new(),
    };
    let mut fs = Volume::format(disk, &FORMAT).unwrap();
    for i in 0..files {
        let name = format!("{i:06}");
        fs.file(ROOT, name.as_bytes(), &[1; 4000]).unwrap();
    }
    fs.checkpoint().unwrap();
    fs
}

/// A mount reads much at once, but goes on with a piece at a time.
#[test]
fn a_mount_needs_no_long_buffer() {
    let disk = with_files(10_000).into_device();
    LONGEST.set(40 << 10);
    let mounted = Volume::mount(disk);
    LONGEST.set(usize::MAX);
    let mut fs = mounted.unwrap();
    assert!(fs.look(|fs| fs.lookup(ROOT, b"009999")).is_ok());
}

/// What a checkpoint takes for one more file in a volume with `files`.
fn taken_with(files: usize) -> usize {
    let mut fs = with_files(files);
    fs.file(ROOT, b"another", b"").unwrap();
    most_of(|| fs.checkpoint().unwrap()).1
}

#[test]
fn a_checkpoint_takes_little_memory_for_many_files() {
    let (few, many) = (taken_with(100), taken_with(10_000));
    println!("{few} bytes, {many} with a hundred times the files");
    assert!(many < few + 8192, "{many} bytes, {few} for few files");
}

/// Checkpoints take no more than they ask for before they change anything.
#[test]
fn a_checkpoint_asks_for_its_memory() {
    const PIECE: usize = 1 << 20;
    let mut fs = with_files(10_000);
    let mut check = |what: &str, change: &dyn Fn(&mut Volume<Disk>)| {
        change(&mut fs);
        let (_, most) = most_of(|| fs.checkpoint().unwrap());
        let asked = fs.device().asked;
        println!("{what}: {most} bytes, asked for {asked}");
        assert!(most <= asked, "{what}: {most} bytes, asked for {asked}");
        asked
    };
    let one = check("one file", &|fs| {
        fs.file(ROOT, b"one", b"").unwrap();
    });
    // As much is always at hand in the kernel.
    assert!(one < 128 << 10, "{one} bytes for one file");
    check("many files", &|fs| {
        for i in 0..2000 {
            fs.file(ROOT, format!("new {i}").as_bytes(), &[2; 3000])
                .unwrap();
        }
    });
    check("a large file", &|fs| {
        let id = fs.file(ROOT, b"large", b"").unwrap();
        (0..4096).for_each(|i| fs.write(id, i * PIECE, &[0; PIECE]).unwrap());
    });
    check("nothing large any more", &|fs| {
        fs.remove(ROOT, b"large").unwrap()
    });
    check("half of all files", &|fs| {
        for i in (0..10_000).filter(|i| i % 20 < 10) {
            fs.remove(ROOT, format!("{i:06}").as_bytes()).unwrap();
        }
    });
    check("every fourth file", &|fs| {
        for i in (0..10_000).filter(|i| i % 20 >= 10 && i % 4 == 0) {
            fs.remove(ROOT, format!("{i:06}").as_bytes()).unwrap();
        }
    });
}
