//! Writes over pages of which memory holds some, some are gone and some are
//! being read or dropped by others. Whatever memory held, the file has the
//! new bytes, a write that comes to memory it cannot read ends there, and
//! nobody ever reads anything but what was written.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use cases::fail;
use cases::identity::{expect, must};
use cases::memory::Region;
use cases::raw::{call, Sys};

const PAGE: usize = 4096;
/// Several times the pages that a kernel looks at together, and some more.
const PAGES: usize = 75;
const POSIX_FADV_DONTNEED: u64 = 4;
const ROUNDS: usize = 400;

fn open(path: &str) -> File {
    let mut options = File::options();
    must(
        options.read(true).write(true).create(true).open(path),
        "open",
    )
}

/// Has the kernel forget the pages of `file` that nobody uses.
fn forget(file: &File, pages: std::ops::Range<usize>) {
    let (start, len) = (pages.start * PAGE, pages.len() * PAGE);
    let args = [
        file.as_raw_fd() as u64,
        start as u64,
        len as u64,
        POSIX_FADV_DONTNEED,
    ];
    expect(call(Sys::fadvise64, args), Ok(0), "fadvise");
}

/// The content of the file after `round`: each byte says where it is.
fn bytes(round: usize) -> Vec<u8> {
    let of = |at: usize| (at / PAGE * 7 + at % 251 + round * 31) as u8;
    (0..PAGES * PAGE).map(of).collect()
}

fn content(file: &File) -> Vec<u8> {
    let mut found = vec![0; PAGES * PAGE];
    must(file.read_exact_at(&mut found, 0), "read");
    found
}

/// Leaves in memory only the pages that `is_held` names.
fn hold_only(file: &File, is_held: impl Fn(usize) -> bool) {
    must(file.sync_all(), "fsync");
    forget(file, 0..PAGES);
    for page in (0..PAGES).filter(|&page| is_held(page)) {
        must(file.read_exact_at(&mut [0], (page * PAGE) as u64), "read");
    }
    // The kernel may have read on.
    for page in (0..PAGES).filter(|&page| !is_held(page)) {
        forget(file, page..page + 1);
    }
}

/// Writes of several sizes and places over pages that are there and pages
/// that are not.
fn over_some_pages() {
    let file = open("/write-over");
    let mut wanted = bytes(0);
    must(file.write_all_at(&wanted, 0), "write");
    let holds: [fn(usize) -> bool; 4] = [
        |_| false,
        |page| page % 2 == 0,
        |page| page % 16 >= 13,
        |page| page / 16 == 1,
    ];
    let places = [
        (0, PAGES * PAGE),
        (PAGE * 5, PAGE * 30),
        (PAGE * 14 + 100, PAGE * 20),
        (PAGE * 16 - 1, 2),
        (PAGE * 15, PAGE),
        (PAGE * 33 + 7, 1),
    ];
    for (round, (&holds, &(at, len))) in holds
        .iter()
        .flat_map(|holds| places.iter().map(move |place| (holds, place)))
        .enumerate()
    {
        hold_only(&file, holds);
        let new = &bytes(round + 1)[at..at + len];
        expect(must(file.write_at(new, at as u64), "write"), len, "written");
        wanted[at..at + len].copy_from_slice(new);
        let what = format!("round {round}: ");
        if content(&file) != wanted {
            fail(format!("{what}another content in memory"));
        }
        must(file.sync_all(), "fsync");
        forget(&file, 0..PAGES);
        if content(&file) != wanted {
            fail(format!("{what}another content on the disk"));
        }
    }
}

/// A write whose memory ends in the middle says how much it took, and has
/// changed nothing behind that.
fn from_memory_that_ends() {
    let file = open("/write-over");
    let memory = Region::anonymous(PAGES, 0x2);
    for (round, readable) in [1, 15, 16, 17, 40].into_iter().enumerate() {
        for (held, within) in [(true, 0), (false, 0), (true, 100), (false, 100)] {
            let old = bytes(round);
            must(file.write_all_at(&old, 0), "write");
            hold_only(&file, |_| held);
            memory.protect(0..PAGES, 0x3);
            // SAFETY: the pages can be written.
            unsafe { std::ptr::write_bytes(memory.page(0), 0xee, PAGES * PAGE) };
            memory.protect(readable..PAGES, 0);
            let from = memory.page(0) as u64 + within as u64;
            let len = (PAGES * PAGE - within) as u64;
            let written = call(Sys::pwrite64, [file.as_raw_fd() as u64, from, len, 50]);
            let written = written.map_or_else(
                |err| fail(format!("a write from {readable} pages: {err}")),
                |written| written as usize,
            );
            let most = readable * PAGE - within;
            let what = format!("{readable} pages, held {held}, from {within}");
            if written == 0 || written > most || written + PAGE <= most {
                fail(format!("{what}: {written} of {most} bytes were written"));
            }
            let found = content(&file);
            let is_new = |byte: &u8| *byte == 0xee;
            expect(
                found[50..50 + written].iter().all(is_new),
                true,
                &format!("{what}: what was written is there"),
            );
            expect(&found[..50], &old[..50], "the bytes before");
            if found[50 + written..] != old[50 + written..] {
                fail(format!("{what}: bytes changed behind the end"));
            }
        }
    }
    memory.protect(0..PAGES, 0x3);
}

/// One writes all pages again and again while others read them and have them
/// dropped.
fn beside_others() {
    let file = open("/write-over-beside");
    // One of few bytes, so that a page that nobody wrote does not have them.
    let stamped = |round: usize| vec![0xa0 | (round % 16) as u8; PAGES * PAGE];
    must(file.write_all_at(&stamped(0), 0), "write");
    let over = AtomicBool::new(false);
    thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                let mut page = [0; PAGE];
                for at in (0..PAGES).cycle() {
                    if over.load(Ordering::Relaxed) {
                        break;
                    }
                    must(file.read_exact_at(&mut page, (at * PAGE) as u64), "read");
                    if let Some(byte) = page.iter().find(|&byte| byte & 0xf0 != 0xa0) {
                        fail(format!("page {at} had {byte:#x}, which nobody wrote"));
                    }
                }
            });
        }
        scope.spawn(|| {
            while !over.load(Ordering::Relaxed) {
                forget(&file, 0..PAGES);
                thread::yield_now();
            }
        });
        for round in 1..=ROUNDS {
            must(file.write_all_at(&stamped(round), 0), "write");
            if round % 8 == 0 {
                // Clean pages can go.
                must(file.sync_data(), "fdatasync");
            }
            if content(&file) != stamped(round) {
                fail(format!("round {round} is not what the file has"));
            }
        }
        over.store(true, Ordering::Relaxed);
    });
}

fn main() {
    over_some_pages();
    from_memory_that_ends();
    beside_others();
    for path in ["/write-over", "/write-over-beside"] {
        must(fs::remove_file(path), "remove");
    }
}
