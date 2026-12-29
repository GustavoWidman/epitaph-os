//! `fallocate` on a tmpfs: it fills a file in steps, and takes the pages back
//! that nobody uses if it does not get to the end.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};

use abi::{FallocFlags, Seals, Timespec};
use vfs::{tmpfs::Tmpfs, Dev, Errno, FileSystem, Host, Inode, Page, Result, WriteAt, PAGE_SIZE};

const PAGE: u64 = PAGE_SIZE as u64;

thread_local! {
    /// The most bytes that this thread allocated in one piece.
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

struct Watching;

#[global_allocator]
static ALLOCATOR: Watching = Watching;

// SAFETY: the system's allocator does all of it.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LARGEST.set(LARGEST.get().max(layout.size()));
        // SAFETY: the caller's promise.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's promise.
        unsafe { System.dealloc(ptr, layout) }
    }
}

type Step = Box<dyn Fn() + Send + Sync>;

/// A machine that ends the caller after some steps of a change.
struct Machine {
    steps: AtomicU64,
    /// What somebody else does between two steps.
    beside: OnceLock<Step>,
    /// The addresses of the pages that a program has mapped.
    mapped: Mutex<Vec<usize>>,
}

impl Machine {
    fn new(steps: u64) -> Arc<Machine> {
        Arc::new(Machine {
            steps: AtomicU64::new(steps),
            beside: OnceLock::new(),
            mapped: Mutex::default(),
        })
    }
}

impl Host for Machine {
    fn now(&self) -> Timespec {
        Timespec::default()
    }

    fn total_pages(&self) -> u64 {
        1 << 20
    }

    fn is_mapped(&self, page: &Page) -> bool {
        let mapped = self.mapped.lock().unwrap();
        mapped.contains(&(page.as_ptr() as usize))
    }

    fn settle(&self) -> Result<()> {
        if let Some(beside) = self.beside.get() {
            beside();
        }
        let left = self.steps.load(Ordering::Relaxed);
        self.steps.store(left.saturating_sub(1), Ordering::Relaxed);
        match left {
            0 => Err(Errno::EINTR),
            _ => Ok(()),
        }
    }
}

fn file_on(machine: &Arc<Machine>) -> (Arc<Tmpfs>, Arc<dyn Inode>) {
    let fs = Tmpfs::new(Dev::new(0, 9), machine.clone(), 0o755);
    let file = fs.unnamed_file(0o600, 0, 0, false, Seals::empty()).unwrap();
    (fs, file)
}

/// The indexes of the pages that `file` has.
fn pages(file: &Arc<dyn Inode>) -> Vec<u64> {
    let mut pages = vec![];
    let all = 0..u64::MAX;
    file.with_pages(all, &mut |index, _| pages.push(index))
        .unwrap();
    pages
}

#[test]
fn a_file_is_filled_in_small_pieces() {
    const PAGES: u64 = 10_000;

    let (_fs, file) = file_on(&Machine::new(u64::MAX));
    LARGEST.set(0);
    let made = file.fallocate(FallocFlags::empty(), 0, PAGES * PAGE);
    let largest = LARGEST.get();
    assert_eq!(made, Ok(()));
    assert_eq!(file.metadata().blocks, PAGES * 8);
    assert!(largest <= PAGE_SIZE, "{largest} bytes in one piece");
}

#[test]
fn an_end_midway_takes_back_what_nobody_uses() {
    let machine = Machine::new(3);
    let (fs, file) = file_on(&machine);
    let left = || fs.stats().unwrap().free_blocks;
    let at_first = left();
    file.write_at(WriteAt::Offset(999 * PAGE), &[1]).unwrap();
    // A page of zeroes that an earlier call made room with.
    file.fallocate(FallocFlags::empty(), 7 * PAGE, PAGE)
        .unwrap();

    let other = (file.clone(), machine.clone());
    let beside = move || {
        let (file, machine) = &other;
        file.with_page(20, true, &mut |page| {
            let page = page.unwrap().as_ptr() as usize;
            machine.mapped.lock().unwrap().push(page);
        })
        .unwrap();
        file.with_page(30, true, &mut |page| {
            // SAFETY: a byte of the page, which nobody else uses now.
            unsafe { page.unwrap().as_ptr().add(5).write(9) };
        })
        .unwrap();
    };
    assert!(machine.beside.set(Box::new(beside)).is_ok());

    let made = file.fallocate(FallocFlags::empty(), 0, 2000 * PAGE);
    assert_eq!(made, Err(Errno::EINTR));
    assert_eq!(pages(&file), [7, 20, 30, 999]);
    assert_eq!(file.metadata().size, 999 * PAGE + 1, "the size stays");
    assert_eq!(at_first - left(), 4, "the others have their room again");
}

#[test]
fn room_is_that_of_the_holes() {
    let machine = Machine::new(u64::MAX);
    let size = format!("size={}k", 3000 * PAGE / 1024);
    let cred = vfs::Cred::root();
    let fs = Tmpfs::mounted(Dev::new(0, 9), machine, size.as_bytes(), &cred).unwrap();
    let file = fs.unnamed_file(0o600, 0, 0, false, Seals::empty()).unwrap();
    let grow = FallocFlags::empty();
    file.fallocate(grow, 100 * PAGE, 2500 * PAGE).unwrap();
    assert_eq!(file.fallocate(grow, 0, 3001 * PAGE), Err(Errno::ENOSPC));
    assert_eq!(file.metadata().blocks, 2500 * 8, "none of it was made");
    let far = i64::MAX as u64 / PAGE * PAGE;
    assert_eq!(file.fallocate(grow, 0, far), Err(Errno::ENOSPC));
    assert_eq!(file.fallocate(grow, 0, 3000 * PAGE), Ok(()));
    assert_eq!(fs.stats().unwrap().free_blocks, 0);
}

#[test]
fn a_long_run_of_data_has_one_end() {
    let (_fs, file) = file_on(&Machine::new(u64::MAX));
    let grow = FallocFlags::empty();
    file.fallocate(grow, 3 * PAGE, 5000 * PAGE).unwrap();
    file.fallocate(grow, 6000 * PAGE, PAGE).unwrap();
    let mut data = file.next_data(0).unwrap().unwrap();
    assert_eq!(data.start, 3 * PAGE);
    assert!(data.end < 2000 * PAGE, "a part at a time");
    while let Some(more) = file.next_data(data.end).unwrap() {
        if more.start != data.end {
            assert_eq!(more, 6000 * PAGE..6001 * PAGE);
            break;
        }
        data.end = more.end;
    }
    assert_eq!(data.end, 5003 * PAGE);
}
