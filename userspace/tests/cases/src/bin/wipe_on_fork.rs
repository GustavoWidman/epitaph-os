//! `MADV_WIPEONFORK` and `MAP_DROPPABLE` memory: a child finds zeros where
//! its parent's bytes are, and so does a grandchild.

use cases::identity::{expect, isolated, must};
use cases::raw::{call, Sys, EINVAL, ENOMEM};
use cases::sys;

const PAGE: u64 = 4096;
const READ_WRITE: u64 = 3;
const SHARED: u64 = 0x01;
const PRIVATE: u64 = 0x02;
const DROPPABLE: u64 = 0x08;
const ANONYMOUS: u64 = 0x20;
const GROWSDOWN: u64 = 0x100;
const LOCKED: u64 = 0x2000;

const WIPEONFORK: u64 = 18;
const KEEPONFORK: u64 = 19;

fn map(pages: u64, flags: u64, fd: u64) -> Result<u64, i32> {
    call(Sys::mmap, [0, pages * PAGE, READ_WRITE, flags, fd, 0])
}

fn anonymous(pages: u64, kind: u64) -> u64 {
    let base = must(map(pages, kind | ANONYMOUS, u64::MAX), "mmap");
    (0..pages).for_each(|page| put(base + page * PAGE, page as u8 + 1));
    base
}

fn put(at: u64, byte: u8) {
    // SAFETY: the test mapped the page.
    unsafe { (at as *mut u8).write_volatile(byte) };
}

/// The first byte of each of `pages` pages.
fn first_bytes(base: u64, pages: u64) -> Vec<u8> {
    let at = |page| (base + page * PAGE) as *const u8;
    // SAFETY: the test mapped the pages.
    (0..pages)
        .map(|page| unsafe { at(page).read_volatile() })
        .collect()
}

fn advise(at: u64, len: u64, advice: u64) -> Result<u64, i32> {
    call(Sys::madvise, [at, len, advice])
}

/// What a child finds in the pages.
fn in_child(base: u64, want: &[u8], what: &str) {
    isolated(|| expect(first_bytes(base, want.len() as u64), want.to_vec(), what));
}

fn main() {
    let base = anonymous(4, PRIVATE);
    in_child(base, &[1, 2, 3, 4], "no advice");
    expect(
        advise(base + PAGE, 2 * PAGE, WIPEONFORK),
        Ok(0),
        "WIPEONFORK",
    );
    in_child(base, &[1, 0, 0, 4], "the middle wiped");
    expect(first_bytes(base, 4), vec![1, 2, 3, 4], "the parent's own");
    isolated(|| {
        put(base + PAGE, 9);
        put(base + 3 * PAGE, 9);
        in_child(base, &[1, 0, 0, 9], "a grandchild");
        expect(first_bytes(base, 4), vec![1, 9, 0, 9], "the child's own");
    });
    expect(advise(base, 2 * PAGE, KEEPONFORK), Ok(0), "KEEPONFORK");
    in_child(base, &[1, 2, 0, 4], "half of it kept");
    expect(first_bytes(base, 4), vec![1, 2, 3, 4], "the parent's own");

    let droppable = anonymous(2, DROPPABLE);
    in_child(droppable, &[0, 0], "droppable");
    expect(first_bytes(droppable, 2), vec![1, 2], "the parent's own");
    expect(advise(droppable, PAGE, WIPEONFORK), Ok(0), "as it is");
    expect(
        advise(droppable, PAGE, KEEPONFORK),
        Err(EINVAL),
        "never kept",
    );

    let shared = anonymous(1, SHARED);
    expect(advise(shared, PAGE, WIPEONFORK), Err(EINVAL), "shared");
    expect(advise(shared, PAGE, KEEPONFORK), Ok(0), "shared stays");
    let name = cases::raw::text("a file");
    let file = must(call(Sys::memfd_create, [cases::raw::at(&name), 0]), "memfd");
    must(call(Sys::write, [file, base, PAGE]), "write");
    let mapped = must(map(1, PRIVATE, file), "mmap");
    expect(advise(mapped, PAGE, WIPEONFORK), Err(EINVAL), "a file");
    expect(map(1, DROPPABLE, file), Err(EINVAL), "a droppable file");
    for flag in [GROWSDOWN, LOCKED] {
        let flags = DROPPABLE | ANONYMOUS | flag;
        expect(map(1, flags, u64::MAX), Err(EINVAL), "droppable and more");
    }
    // SAFETY: closes a descriptor this program owns.
    unsafe { sys::close(file as i32) };

    expect(
        advise(base + 1, PAGE, WIPEONFORK),
        Err(EINVAL),
        "not a page",
    );
    expect(advise(base, 0, WIPEONFORK), Ok(0), "no pages");
    must(call(Sys::munmap, [base + PAGE, PAGE]), "munmap");
    let hole = advise(base, 4 * PAGE, WIPEONFORK);
    expect(hole, Err(ENOMEM), "across a hole");
    isolated(|| {
        expect(first_bytes(base, 1), vec![0], "before the hole");
        expect(first_bytes(base + 2 * PAGE, 2), vec![0, 0], "after it");
    });
}
