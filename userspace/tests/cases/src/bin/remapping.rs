//! What `mremap` does beyond growing one mapping: it moves several at once,
//! shows shared memory twice, and leaves an empty mapping behind. And
//! `remap_file_pages`, mappings of `/dev/zero`, `munmap` of nothing, and calls
//! that fail.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::memory::{self, *};
use cases::raw::{call, Sys, EBADF, EOVERFLOW};
use cases::sys::{self, SIGSEGV};

const MAYMOVE: u64 = 1;
const FIXED: u64 = 2;
const DONTUNMAP: u64 = 4;

type Moved = Result<Region, i32>;

fn remap(old: &Region, pages: [usize; 2], flags: u64, to: Option<&Region>) -> Moved {
    let [old_len, new_len] = pages.map(|pages| (pages * PAGE) as u64);
    let to = to.map_or(0, |to| to.at as u64);
    let at = call(Sys::mremap, [old.at as u64, old_len, new_len, flags, to])?;
    Ok(Region {
        at: at as *mut u8,
        pages: pages[1],
    })
}

fn error(moved: Moved) -> Option<i32> {
    moved.err()
}

/// Fails unless page `page` of `region` is not mapped.
fn gone(region: &Region, page: usize, what: &str) {
    let access = || {
        region.get(page);
    };
    expect(fault(access), Some((SIGSEGV, SEGV_MAPERR)), what);
}

/// Several mappings, next to each other and with a hole, go to another place
/// as they are.
fn several() {
    let old = Region::anonymous(5, MAP_PRIVATE);
    old.number();
    old.protect(1..2, PROT_READ);
    old.unmap(2..3);
    let to = Region::anonymous(5, MAP_PRIVATE);
    to.set(2, 9);
    let grown = remap(&old, [5, 6], MAYMOVE, None);
    expect(error(grown), Some(EFAULT), "growing several");

    let moved = must(remap(&old, [5, 5], MAYMOVE | FIXED, Some(&to)), "move");
    expect(moved.at, to.at, "where they are");
    let bytes = [0, 1, 3, 4].map(|page| moved.get(page));
    expect(bytes, [1, 2, 4, 5], "what they hold");
    expect(
        fault(|| moved.set(1, 0)),
        Some((SIGSEGV, SEGV_ACCERR)),
        "rights",
    );
    expect(moved.get(2), 9, "what was where the hole went");
    gone(&old, 0, "where they were");

    // Taking pages off the end may take whole mappings.
    let shrunk = must(remap(&moved, [5, 1], 0, None), "shrink");
    expect(shrunk.get(0), 1, "what is left");
    gone(&moved, 3, "what is not");
    // Both regions are the same memory.
    std::mem::forget(shrunk);
    std::mem::forget(to);
}

/// An old length of 0 maps shared memory once more.
fn twice() {
    let first = Region::anonymous(3, MAP_SHARED);
    first.number();
    let second = must(remap(&first, [0, 3], MAYMOVE, None), "a second view");
    expect(second.first_bytes(), vec![1, 2, 3], "what it shows");
    second.set(1, 9);
    expect(first.get(1), 9, "a write through it");

    let private = Region::anonymous(3, MAP_PRIVATE);
    let again = remap(&private, [0, 3], MAYMOVE, None);
    expect(error(again), Some(EINVAL), "private memory twice");
}

/// `MREMAP_DONTUNMAP` takes the pages and leaves the mapping.
fn left_behind() {
    let old = Region::anonymous(2, MAP_PRIVATE);
    old.number();
    let new = remap(&old, [2, 2], MAYMOVE | DONTUNMAP, None);
    let new = must(new, "MREMAP_DONTUNMAP");
    expect(new.first_bytes(), vec![1, 2], "what was moved");
    expect(old.first_bytes(), vec![0, 0], "what was left");
    old.set(0, 5);
    expect(new.get(0), 1, "two mappings");
    let grown = remap(&old, [2, 3], MAYMOVE | DONTUNMAP, None);
    expect(error(grown), Some(EINVAL), "growing it at once");
    let there = remap(&old, [2, 2], DONTUNMAP, None);
    expect(error(there), Some(EINVAL), "without MREMAP_MAYMOVE");
}

/// `remap_file_pages` shows another part of a file in place of one.
fn other_part() {
    let file = memory::file(4);
    let mapped = Region::map(4, PROT_RW, MAP_SHARED, file.as_raw_fd());
    let mapped = must(mapped, "a file");
    mapped.number();
    let show = |region: &Region, at: usize, pages: usize, from: u64| {
        let (at, len) = (region.page(at) as u64, (pages * PAGE) as u64);
        call(Sys::remap_file_pages, [at, len, 0, from, 0])
    };
    expect(show(&mapped, 0, 2, 2), Ok(0), "remap_file_pages");
    expect(mapped.first_bytes(), vec![3, 4, 3, 4], "what it shows");
    mapped.set(0, 7);
    expect(mapped.get(2), 7, "the same page");
    let private = Region::anonymous(4, MAP_PRIVATE);
    expect(show(&private, 0, 2, 2), Err(EINVAL), "private memory");
    // Offsets in bytes that no file has.
    let shared = Region::anonymous(1, MAP_SHARED);
    for from in [(i64::MAX as u64) / PAGE as u64, u64::MAX - 1] {
        expect(show(&shared, 0, 1, from), Err(EOVERFLOW), "no such offset");
    }
}

/// `/dev/zero` maps as new memory.
fn zero() {
    let open = |writes| {
        OpenOptions::new()
            .read(true)
            .write(writes)
            .open("/dev/zero")
    };
    let zero: File = must(open(true), "/dev/zero");
    for (sharing, seen) in [(MAP_PRIVATE, 0), (MAP_SHARED, 8)] {
        let mapped = must(Region::map(2, PROT_RW, sharing, zero.as_raw_fd()), "map");
        expect(mapped.first_bytes(), vec![0, 0], "zeroes");
        let child = sys::spawn(|| {
            mapped.set(1, 8);
            0
        });
        sys::wait(child);
        expect(mapped.get(1), seen, "what a child wrote");
    }
    let zero = must(open(false), "/dev/zero");
    let mapped = must(
        Region::map(1, PROT_READ, MAP_SHARED, zero.as_raw_fd()),
        "map",
    );
    expect(mapped.get(0), 0, "a zero");
    let args = [mapped.at as u64, PAGE as u64, PROT_RW as u64];
    expect(
        call(Sys::mprotect, args),
        Err(EACCES),
        "a file not open for writing",
    );
    let written = Region::map(1, PROT_RW, MAP_SHARED, zero.as_raw_fd());
    expect(written.err(), Some(EACCES), "mapping it for writing");
}

fn refused() {
    // Closed, and so is the descriptor.
    let fd = must(File::open("/dev/null"), "/dev/null").as_raw_fd();
    let args = [0, 0, PROT_READ as u64, MAP_SHARED as u64, fd as u64, 0];
    expect(call(Sys::mmap, args), Err(EBADF), "no length of no file");

    let sealed = Region::anonymous(1, MAP_PRIVATE);
    let args = [sealed.at as u64, PAGE as u64, 0];
    if call(Sys::mseal, args) == Ok(0) {
        let moved = remap(&sealed, [1, 2], MAYMOVE, None);
        expect(error(moved), Some(EPERM), "growing sealed memory");
        let shrunk = remap(&sealed, [1, 1], MAYMOVE | DONTUNMAP, None);
        expect(error(shrunk), Some(EPERM), "emptying sealed memory");
    }

    // A futex in memory that cannot be read is nowhere.
    const FUTEX_WAKE: u64 = 1;
    let hidden = must(
        Region::map(1, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1),
        "map",
    );
    let wake = call(Sys::futex, [hidden.at as u64, FUTEX_WAKE, 1]);
    expect(wake, Err(EFAULT), "waking a futex nobody can read");
}

/// `munmap` takes any whole pages, also where nothing can be.
fn nothing_there() {
    let unmap = |at: u64, len: u64| call(Sys::munmap, [at, len]);
    expect(unmap(0, PAGE as u64), Ok(0), "the first page");
    expect(unmap(0, 1 << 16), Ok(0), "all that is never mapped");
    expect(unmap(0, 0), Err(EINVAL), "nothing at all");
    expect(unmap(1, PAGE as u64), Err(EINVAL), "half of two pages");
    expect(unmap(0, 1 << 63), Err(EINVAL), "more than there can be");
}

fn main() {
    several();
    twice();
    left_behind();
    other_part();
    zero();
    refused();
    nothing_there();
}
