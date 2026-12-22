//! A store through a shared mapping of a file sets its modification and change
//! times, whatever dirtied the page before: a `write`, a store that a
//! write-back followed, or a store of another process. The stores after it go
//! through without a fault. A file that may not change any more takes none.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::thread;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::memory::{fault, Region, MAP_SHARED, PAGE, PROT_READ, PROT_RW, SIGBUS};
use cases::overlays::Layers;
use cases::raw::{call, Sys};
use cases::{fail, sys};

/// As many as a fault maps at once.
const PAGES: usize = 16;
/// `MS_SYNC`
const SYNC: u64 = 4;
const BUS_ADRERR: i32 = 2;
const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
const FS_IMMUTABLE_FL: u32 = 0x10;

struct Mapped {
    file: File,
    pages: Region,
}

impl Mapped {
    /// The file at `path` with every page just written, mapped with
    /// `protection`.
    fn new(path: &str, protection: i32) -> Mapped {
        let _ = fs::remove_file(path);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        let file = must(options.open(path), "create");
        let pages = Region::map(PAGES, protection, MAP_SHARED, file.as_raw_fd());
        let mapped = Mapped {
            file,
            pages: must(pages, "map"),
        };
        mapped.write();
        mapped
    }

    fn write(&self) {
        must(self.file.write_all_at(&[1; PAGES * PAGE], 0), "write");
    }

    /// The modification and the change time.
    fn times(&self) -> [(i64, i64); 2] {
        let file = must(self.file.metadata(), "stat");
        [
            (file.mtime(), file.mtime_nsec()),
            (file.ctime(), file.ctime_nsec()),
        ]
    }

    /// Checks that `store` sets both times.
    fn sets_times(&self, what: &str, store: impl FnOnce()) {
        let before = self.times();
        // Longer than a tick, which is how exact the times are.
        thread::sleep(Duration::from_millis(20));
        store();
        let after = self.times();
        let moved = [after[0] > before[0], after[1] > before[1]];
        expect(moved, [true; 2], &format!("{what} sets mtime, ctime"));
    }

    fn sync(&self) {
        let args = [self.pages.at as u64, (PAGES * PAGE) as u64, SYNC];
        expect(call(Sys::msync, args), Ok(0), "msync");
    }
}

/// The page faults of this process that read nothing.
fn faults() -> u64 {
    let mut usage = [0u64; 18];
    let args = [0, usage.as_mut_ptr() as u64];
    must(call(Sys::getrusage, args), "getrusage");
    usage[8]
}

fn stores(path: &str) {
    let mapped = Mapped::new(path, PROT_RW);
    let pages = &mapped.pages;
    mapped.sets_times("a store to a written page", || pages.set(0, 2));
    expect(pages.get(1), 1, "a read");
    mapped.sets_times("a store to a page that was read", || pages.set(1, 2));
    mapped.sets_times("a store to a page next to one", || pages.set(2, 2));
    mapped.sync();
    mapped.sets_times("a store after msync", || pages.set(0, 3));
    mapped.write();
    mapped.sets_times("a store of a child", || {
        let child = sys::spawn(|| {
            pages.set(3, 2);
            0
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    });
    expect(pages.get(3), 2, "what the child stored");
    must(fs::remove_file(path), "remove");
}

/// A page that is dirty but was only mapped for reading.
fn made_writable(path: &str) {
    let mapped = Mapped::new(path, PROT_READ);
    let pages = &mapped.pages;
    expect(pages.get(0), 1, "a read");
    pages.protect(0..PAGES, PROT_RW);
    mapped.sets_times("a store after mprotect", || pages.set(0, 2));
    must(fs::remove_file(path), "remove");
}

/// A write-back at any time makes the page fault again, so one try of many
/// without a fault is enough.
fn faults_once(path: &str) {
    let mapped = Mapped::new(path, PROT_RW);
    let is_free = (0..20).any(|_| {
        mapped.pages.set(0, 2);
        let before = faults();
        mapped.pages.set(0, 3);
        faults() == before
    });
    expect(is_free, true, "a second store goes without a fault");
    must(fs::remove_file(path), "remove");
}

fn set_immutable(file: &File, on: bool) {
    let mut flags = 0u32;
    let fd = file.as_raw_fd() as u64;
    let at = &raw mut flags as u64;
    must(call(Sys::ioctl, [fd, FS_IOC_GETFLAGS, at]), "get flags");
    let flags = match on {
        true => flags | FS_IMMUTABLE_FL,
        false => flags & !FS_IMMUTABLE_FL,
    };
    let at = &raw const flags as u64;
    must(call(Sys::ioctl, [fd, FS_IOC_SETFLAGS, at]), "set flags");
}

fn immutable(path: &str) {
    let mapped = Mapped::new(path, PROT_RW);
    expect(mapped.pages.get(0), 1, "a read");
    set_immutable(&mapped.file, true);
    let raised = fault(|| mapped.pages.set(0, 2));
    set_immutable(&mapped.file, false);
    let want = Some((SIGBUS, BUS_ADRERR));
    expect(raised, want, "a store to an immutable file");
    must(fs::remove_file(path), "remove");
}

fn main() {
    let path = "/mapped-times";
    stores(path);
    made_writable(path);
    faults_once(path);
    immutable(path);

    let layers = Layers::new("/mapped-times-overlay");
    layers.mount("");
    stores(&layers.at("merged/file"));
    layers.unmount();
    if let Err(err) = fs::remove_dir_all("/mapped-times-overlay") {
        fail(format!("remove the layers: {err}"));
    }
}
