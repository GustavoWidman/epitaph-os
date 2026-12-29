//! What `madvise` promises: which memory loses its contents, which a child
//! gets, and where no access is allowed.

use std::ffi::c_int;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;

use cases::fail;
use cases::memory::*;
use cases::raw::{call, Sys};
use cases::sys::{self, SIGSEGV};

const MADV_NORMAL: c_int = 0;
const MADV_WILLNEED: c_int = 3;
const MADV_FREE: c_int = 8;
const MADV_REMOVE: c_int = 9;
const MADV_DONTFORK: c_int = 10;
const MADV_DOFORK: c_int = 11;
const MADV_WIPEONFORK: c_int = 18;
const MADV_KEEPONFORK: c_int = 19;
const MADV_POPULATE_READ: c_int = 22;
const MADV_POPULATE_WRITE: c_int = 23;
const MADV_GUARD_INSTALL: c_int = 102;
const MADV_GUARD_REMOVE: c_int = 103;

const FALLOC_FL_KEEP_SIZE: c_int = 1;
const FALLOC_FL_PUNCH_HOLE: c_int = 2;

extern "C" {
    fn memfd_create(name: *const u8, flags: u32) -> c_int;
    fn fallocate(fd: c_int, mode: c_int, offset: i64, len: i64) -> c_int;
}

/// A file in memory whose pages start with 1, 2, 3 and so on.
fn numbered_file(pages: usize) -> File {
    // SAFETY: the name ends in a NUL, and the descriptor is new.
    let mut file = unsafe { File::from_raw_fd(memfd_create(c"pages".as_ptr().cast(), 0)) };
    for page in 0..pages {
        if let Err(err) = file.write_all(&[page as u8 + 1; PAGE]) {
            fail(format!("writing a file in memory: {err}"));
        }
    }
    file
}

fn shared(file: &File, pages: usize) -> Region {
    Region::map(pages, PROT_RW, MAP_SHARED, file.as_raw_fd())
        .unwrap_or_else(|errno| fail(format!("mapping a file failed with {errno}")))
}

fn private(file: &File, pages: usize) -> Region {
    Region::map(pages, PROT_RW, MAP_PRIVATE, file.as_raw_fd())
        .unwrap_or_else(|errno| fail(format!("mapping a file failed with {errno}")))
}

fn byte_of(file: &File, page: usize) -> u8 {
    let mut byte = [0];
    match file.read_exact_at(&mut byte, (page * PAGE) as u64) {
        Ok(()) => byte[0],
        Err(err) => fail(format!("reading a file: {err}")),
    }
}

/// What every byte of a child's copy of `region` starts with, as the child
/// sees it.
fn in_child(region: &Region) -> Vec<u8> {
    let (mut reader, mut writer) =
        std::io::pipe().unwrap_or_else(|err| fail(format!("pipe failed: {err}")));
    let child = sys::spawn(|| c_int::from(writer.write_all(&region.first_bytes()).is_err()));
    drop(writer);
    let mut bytes = Vec::new();
    let read = reader.read_to_end(&mut bytes);
    if read.is_err() || sys::exit_code(sys::wait(child)) != Some(0) {
        fail("a child could not read a mapping");
    }
    bytes
}

fn dontneed() {
    let memory = Region::anonymous(4, MAP_PRIVATE);
    memory.number();
    check("MADV_DONTNEED", memory.advise(1..3, MADV_DONTNEED), Ok(()));
    check("memory that went", memory.first_bytes(), vec![1, 0, 0, 4]);
    memory.set(1, 9);
    check("memory used again", memory.first_bytes(), vec![1, 9, 0, 4]);

    let common = Region::anonymous(2, MAP_SHARED);
    common.number();
    check(
        "on shared memory",
        common.advise(0..2, MADV_DONTNEED),
        Ok(()),
    );
    check("shared memory stays", common.first_bytes(), vec![1, 2]);

    let file = numbered_file(2);
    let copy = private(&file, 2);
    copy.set(0, 77);
    check("on a file", copy.advise(0..2, MADV_DONTNEED), Ok(()));
    check("a private copy goes", copy.first_bytes(), vec![1, 2]);

    // A child keeps what its parent drops.
    memory.number();
    let (mut ready, mut go) = std::io::pipe().expect("a pipe");
    let child = sys::spawn(|| {
        let waited = ready.read(&mut [0]);
        let kept = memory.first_bytes() == [1, 2, 3, 4];
        c_int::from(waited.is_err() || !kept)
    });
    check("after a fork", memory.advise(0..4, MADV_DONTNEED), Ok(()));
    let _ = go.write_all(b"g");
    check(
        "the child's memory",
        sys::exit_code(sys::wait(child)),
        Some(0),
    );
}

fn ranges() {
    let memory = Region::anonymous(5, MAP_PRIVATE);
    memory.number();
    memory.unmap(2..3);
    check(
        "over a hole",
        memory.advise(1..4, MADV_DONTNEED),
        Err(ENOMEM),
    );
    let bytes = [0, 1, 3, 4].map(|page| memory.get(page));
    check("both sides of a hole", bytes, [1, 0, 0, 5]);
    check("an empty range", memory.advise(2..2, MADV_DONTNEED), Ok(()));
    check("unknown advice", memory.advise(0..1, 999), Err(EINVAL));
    check("unknown and empty", memory.advise(0..0, 999), Err(EINVAL));
    let crooked = Region {
        at: memory.at.wrapping_add(1),
        pages: 0,
    };
    check(
        "within a page",
        crooked.advise(0..1, MADV_NORMAL),
        Err(EINVAL),
    );
    std::mem::forget(crooked);
    check("no change", memory.advise(0..1, MADV_WILLNEED), Ok(()));
}

fn free() {
    let memory = Region::anonymous(2, MAP_PRIVATE);
    memory.number();
    check("MADV_FREE", memory.advise(0..2, MADV_FREE), Ok(()));
    memory.set(0, 5);
    check("a store after it stays", memory.get(0), 5);
    let old = memory.get(1);
    if old != 0 && old != 2 {
        fail(format!("freed memory holds {old}, not zero or what it was"));
    }
    let common = Region::anonymous(1, MAP_SHARED);
    check(
        "of shared memory",
        common.advise(0..1, MADV_FREE),
        Err(EINVAL),
    );
}

fn forks() {
    let memory = Region::anonymous(3, MAP_PRIVATE);
    memory.number();
    check("wipe", memory.advise(1..2, MADV_WIPEONFORK), Ok(()));
    check("a wiped page", in_child(&memory), vec![1, 0, 3]);
    check("still here", memory.first_bytes(), vec![1, 2, 3]);
    check("keep", memory.advise(1..2, MADV_KEEPONFORK), Ok(()));
    check("a kept page", in_child(&memory), vec![1, 2, 3]);

    check("do not fork", memory.advise(1..2, MADV_DONTFORK), Ok(()));
    let missing = fault(|| _ = memory.get(1));
    check("a page not forked", missing, Some((SIGSEGV, SEGV_MAPERR)));
    check("its neighbour", fault(|| _ = memory.get(2)), None);
    check("fork again", memory.advise(1..2, MADV_DOFORK), Ok(()));
    check("a page forked again", in_child(&memory), vec![1, 2, 3]);

    let common = Region::anonymous(1, MAP_SHARED);
    let wiped = common.advise(0..1, MADV_WIPEONFORK);
    check("shared memory is not wiped", wiped, Err(EINVAL));
}

fn remove() {
    let common = Region::anonymous(3, MAP_SHARED);
    common.number();
    check("of shared memory", common.advise(1..2, MADV_REMOVE), Ok(()));
    check("shared memory", common.first_bytes(), vec![1, 0, 3]);
    let child = sys::spawn(|| {
        common.set(1, 8);
        0
    });
    sys::wait(child);
    check("shared as before", common.first_bytes(), vec![1, 8, 3]);

    let file = numbered_file(3);
    let mapped = shared(&file, 3);
    check("of a file", mapped.advise(1..2, MADV_REMOVE), Ok(()));
    check("a hole in the file", byte_of(&file, 1), 0);
    check("through the mapping", mapped.first_bytes(), vec![1, 0, 3]);

    let copy = private(&file, 3);
    check(
        "through a copy",
        copy.advise(0..1, MADV_REMOVE),
        Err(EACCES),
    );
    let own = Region::anonymous(1, MAP_PRIVATE);
    check("of own memory", own.advise(0..1, MADV_REMOVE), Err(EINVAL));
}

/// A hole punched in a file shows in every mapping of it, and what a
/// mapping stores there afterwards is in the file.
fn punched_file() {
    let file = numbered_file(4);
    let mapped = shared(&file, 4);
    let copy = private(&file, 4);
    mapped.first_bytes();
    copy.first_bytes();
    copy.set(1, 42);
    let (page, size) = (PAGE as i64, 2 * PAGE as i64 + 100);
    // SAFETY: the file is this test's own.
    let result = unsafe {
        fallocate(
            file.as_raw_fd(),
            FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
            page,
            size,
        )
    };
    check("punching a hole", done(result), Ok(()));
    check("shared", mapped.first_bytes(), vec![1, 0, 0, 0]);
    // SAFETY: the last page is mapped.
    let rest = unsafe { mapped.page(3).add(100).read_volatile() };
    check("past the hole", rest, 4);
    check("the copy stays", copy.first_bytes(), vec![1, 42, 0, 0]);
    mapped.set(1, 7);
    check("stored in the hole", byte_of(&file, 1), 7);

    // SAFETY: as above.
    let grown = unsafe { fallocate(file.as_raw_fd(), 0, 4 * page, page) };
    check("room past the end", done(grown), Ok(()));
    let len = file.metadata().map(|data| data.len());
    check("the longer file", len.ok(), Some(5 * PAGE as u64));
}

fn populate() {
    let memory = Region::anonymous(4, MAP_PRIVATE);
    check("nothing yet", memory.resident(), Ok(vec![false; 4]));
    memory.set(2, 1);
    let one = vec![false, false, true, false];
    check("one page", memory.resident(), Ok(one));
    let result = memory.advise(0..2, MADV_POPULATE_WRITE);
    check("for stores", result, Ok(()));
    let three = vec![true, true, true, false];
    check("three pages", memory.resident(), Ok(three));
    let result = memory.advise(0..4, MADV_POPULATE_READ);
    check("for reads", result, Ok(()));
    check("all pages", memory.resident(), Ok(vec![true; 4]));

    memory.protect(1..2, PROT_READ);
    let result = memory.advise(0..4, MADV_POPULATE_WRITE);
    check("a page without stores", result, Err(EINVAL));
    memory.unmap(1..2);
    let result = memory.advise(0..4, MADV_POPULATE_READ);
    check("a hole", result, Err(ENOMEM));
    let mut found = [7u8; 4];
    let args = [memory.at as u64, 4 * PAGE as u64, found.as_mut_ptr() as u64];
    check("mincore of a hole", call(Sys::mincore, args), Err(ENOMEM));
    check("the pages before it", found, [1, 7, 7, 7]);
}

fn guards() {
    let maperr = Some((SIGSEGV, SEGV_MAPERR));
    let memory = Region::anonymous(4, MAP_PRIVATE);
    memory.number();
    let guarded = memory.advise(1..3, MADV_GUARD_INSTALL);
    check("guarding", guarded, Ok(()));
    check("a guarded page", fault(|| _ = memory.get(1)), maperr);
    check("a store", fault(|| memory.set(2, 1)), maperr);
    check("a neighbour", fault(|| _ = memory.get(3)), None);
    let pipe = std::io::pipe().expect("a pipe");
    // SAFETY: the kernel finds that it may not read the page.
    let written = unsafe { sys::write(pipe.1.as_raw_fd(), memory.page(1).cast(), 8) };
    check("write from it", (written, sys::errno()), (-1, EFAULT));

    check("again", memory.advise(1..2, MADV_GUARD_INSTALL), Ok(()));
    check("dropping", memory.advise(0..4, MADV_DONTNEED), Ok(()));
    check("guards stay", fault(|| _ = memory.get(1)), maperr);
    memory.protect(0..4, PROT_READ);
    memory.protect(0..4, PROT_RW);
    check("protected", fault(|| memory.set(1, 1)), maperr);

    let result = memory.advise(0..4, MADV_GUARD_REMOVE);
    check("taking them away", result, Ok(()));
    check("the pages are new", memory.first_bytes(), vec![0; 4]);

    let long = Region::anonymous(8192, MAP_PRIVATE);
    let guarded = long.advise(100..8000, MADV_GUARD_INSTALL);
    check("guarding many pages", guarded, Ok(()));
    for page in [100, 611, 612, 4096, 7999] {
        check("one of many", fault(|| _ = long.get(page)), maperr);
    }
    for page in [99, 8000] {
        check("beside many", fault(|| _ = long.get(page)), None);
    }
}

/// A mapping changed page by page, and back, is one mapping.
fn one_mapping() {
    let memory = Region::anonymous(64, MAP_PRIVATE);
    // Whatever lies next to it does not go on in it.
    memory.protect(0..1, PROT_NONE);
    memory.protect(63..64, PROT_NONE);
    let mappings = || {
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
        let (start, end) = (memory.page(1) as u64, memory.page(63) as u64);
        let address = |text: &str| u64::from_str_radix(text, 16).unwrap_or(0);
        maps.lines()
            .filter_map(|line| line.split_once(' ')?.0.split_once('-'))
            .filter(|(from, to)| address(from) < end && address(to) > start)
            .count()
    };
    check("a mapping", mappings(), 1);
    (2..62).for_each(|page| memory.protect(page..page + 1, PROT_READ));
    check("a range in between", mappings(), 3);
    (2..62).for_each(|page| memory.protect(page..page + 1, PROT_RW));
    check("whole again", mappings(), 1);
}

fn main() {
    dontneed();
    ranges();
    free();
    forks();
    remove();
    punched_file();
    populate();
    guards();
    one_mapping();
}
