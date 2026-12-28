//! `mprotect`, `mlock` and `munlock` go through a range from its start to the
//! first hole or mapping that refuses. What lies before that is changed, and
//! what lies behind it is not.

use std::fs::File;
use std::os::fd::AsRawFd;

use cases::identity::must;
use cases::memory::*;
use cases::raw::{call, Sys};

/// Makes a call that takes a range, and more, for the first `pages` pages.
fn over(sys: Sys, memory: &Region, pages: usize, more: u64) -> Result<u64, i32> {
    call(sys, [memory.at as u64, (pages * PAGE) as u64, more])
}

/// Of each page whether it takes a store.
fn writable(memory: &Region, pages: usize) -> Vec<bool> {
    let takes = |page| fault(|| memory.set(page, 1)).is_none();
    (0..pages).map(takes).collect()
}

fn read_only(memory: &Region, pages: usize) -> Result<u64, i32> {
    over(Sys::mprotect, memory, pages, PROT_READ as u64)
}

/// Four pages without the third. They are far below the rest of the memory,
/// where the heap does not grow into the hole.
fn with_hole(sharing: i32) -> Region {
    const PLACE: u64 = 0x2000_0000_0000;
    let flags = sharing | MAP_ANONYMOUS | MAP_FIXED;
    let args = [
        PLACE,
        4 * PAGE as u64,
        PROT_RW as u64,
        flags as u64,
        u64::MAX,
    ];
    let memory = Region {
        at: must(call(Sys::mmap, args), "mmap") as *mut u8,
        pages: 4,
    };
    memory.unmap(2..3);
    memory
}

fn protecting() {
    let holed = with_hole(MAP_PRIVATE);
    check("a hole", read_only(&holed, 4), Err(ENOMEM));
    let after = [false, false, false, true];
    check("the pages around it", writable(&holed, 4), after.to_vec());
    let from_hole = [holed.page(2) as u64, 2 * PAGE as u64, PROT_READ as u64];
    check("from a hole", call(Sys::mprotect, from_hole), Err(ENOMEM));
    check("the page behind it", writable(&holed, 4), after.to_vec());

    let sealed = Region::anonymous(3, MAP_PRIVATE);
    let middle = [sealed.page(1) as u64, PAGE as u64, 0];
    must(call(Sys::mseal, middle), "mseal");
    check("a sealed page", read_only(&sealed, 3), Err(EPERM));
    let after = [false, true, true];
    check("the pages around it", writable(&sealed, 3), after.to_vec());
}

/// A page of a file that is open for reading only, mapped shared between two
/// others.
fn refusing() {
    let memory = Region::anonymous(3, MAP_PRIVATE);
    memory.protect(0..3, PROT_READ);
    let file = file(1);
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let file = must(File::open(path), "opening the file again");
    let middle = [
        memory.page(1) as u64,
        PAGE as u64,
        PROT_READ as u64,
        (MAP_SHARED | MAP_FIXED) as u64,
        file.as_raw_fd() as u64,
        0,
    ];
    must(call(Sys::mmap, middle), "mmap");
    let store = over(Sys::mprotect, &memory, 3, PROT_RW as u64);
    check("a file open for reading", store, Err(EACCES));
    let after = [true, false, false];
    check("the pages around it", writable(&memory, 3), after.to_vec());
}

fn locking() {
    let holed = with_hole(MAP_SHARED);
    let locked = || kib("status", "VmLck");
    check(
        "locking a hole",
        over(Sys::mlock, &holed, 4, 0),
        Err(ENOMEM),
    );
    check("before it", locked(), 8);
    let last = [holed.page(3) as u64, PAGE as u64];
    check("the last page", call(Sys::mlock, last), Ok(0));
    check("and that", locked(), 12);
    let unlocked = over(Sys::munlock, &holed, 4, 0);
    check("unlocking a hole", unlocked, Err(ENOMEM));
    check("behind it", locked(), 4);
}

fn main() {
    protecting();
    refusing();
    locking();
}
