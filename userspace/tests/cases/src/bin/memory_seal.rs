//! `mseal`, after which nobody changes a mapping, protection with keys, and
//! protections there are not.

use std::ffi::c_int;

use cases::memory::*;
use cases::raw::{call, Sys, ENOSPC};
use cases::sys;

const MADV_FREE: c_int = 8;
const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;

fn seal(memory: &Region, pages: std::ops::Range<usize>) -> Result<u64, i32> {
    let len = pages.len() * PAGE;
    call(Sys::mseal, [memory.page(pages.start) as u64, len as u64, 0])
}

/// Every call that would change one of the first two pages.
fn refuses(memory: &Region) {
    let at = memory.at as u64;
    let two = 2 * PAGE as u64;
    let fixed = (MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS) as u64;
    let spare = Region::anonymous(2, MAP_PRIVATE);
    let from = spare.at as u64;
    let moves = MREMAP_MAYMOVE | MREMAP_FIXED;
    for (what, sys, args) in [
        ("munmap", Sys::munmap, [at, two, 0, 0, 0, 0]),
        ("a part", Sys::munmap, [at + two / 2, two, 0, 0, 0, 0]),
        ("mprotect", Sys::mprotect, [at, two, 1, 0, 0, 0]),
        ("mmap over it", Sys::mmap, [at, two, 3, fixed, u64::MAX, 0]),
        ("shrinking", Sys::mremap, [at, two, two / 2, 0, 0, 0]),
        ("moving", Sys::mremap, [at, two, two, moves, from, 0]),
        (
            "moving over it",
            Sys::mremap,
            [from, two, two, moves, at, 0],
        ),
    ] {
        check(what, call(sys, args), Err(EPERM));
    }
}

fn sealing() {
    let memory = Region::anonymous(4, MAP_PRIVATE);
    memory.number();
    check("mseal", seal(&memory, 0..2), Ok(0));
    check("again", seal(&memory, 0..2), Ok(0));
    refuses(&memory);
    let child = sys::spawn(|| {
        refuses(&memory);
        0
    });
    check("in a child", sys::exit_code(sys::wait(child)), Some(0));
    check("as it was", memory.first_bytes(), vec![1, 2, 3, 4]);
    // Who may write may as well drop the page.
    check("dropping", memory.advise(1..2, MADV_DONTNEED), Ok(()));
    check("the page", memory.get(1), 0);
    memory.protect(2..4, PROT_READ);
    memory.unmap(3..4);

    check("read-only memory", seal(&memory, 2..3), Ok(0));
    for advice in [MADV_DONTNEED, MADV_FREE] {
        check("dropping it", memory.advise(2..3, advice), Err(EPERM));
    }
    check("its page", memory.get(2), 3);

    check("into a hole", seal(&memory, 2..4), Err(ENOMEM));
    check("nothing", seal(&memory, 0..0), Ok(0));
    let at = memory.at as u64;
    let odd = call(Sys::mseal, [at + 1, PAGE as u64, 0]);
    check("half a page", odd, Err(EINVAL));
    let flags = call(Sys::mseal, [at, PAGE as u64, 1]);
    check("flags", flags, Err(EINVAL));
}

/// The key that all memory has is there on every machine, but for an x86_64
/// one without keys, where Linux refuses it too.
fn keys() {
    let memory = Region::anonymous(1, MAP_PRIVATE);
    let protect = |prot: c_int, key: i32| {
        let args = [memory.at as u64, PAGE as u64, prot as u64, key as u64];
        call(Sys::pkey_mprotect, args)
    };
    check("without a key", protect(PROT_READ, -1), Ok(0));
    let refused = Some((sys::SIGSEGV, SEGV_ACCERR));
    check("read-only", fault(|| memory.set(0, 1)), refused);
    let first = protect(PROT_RW, 0);
    if !cfg!(target_arch = "x86_64") || first != Err(EINVAL) {
        check("with the first", first, Ok(0));
        check("writable", fault(|| memory.set(0, 1)), None);
    }
    check("with one not given", protect(PROT_RW, 9), Err(EINVAL));
    check("flags", call(Sys::pkey_alloc, [1, 0]), Err(EINVAL));
    check("odd rights", call(Sys::pkey_alloc, [0, 64]), Err(EINVAL));
    match call(Sys::pkey_alloc, [0, 0]) {
        // Linux on such an x86_64 machine gives the first key out and then
        // finds no use for it.
        Err(EINVAL) if cfg!(target_arch = "x86_64") => {}
        Err(errno) => check("no keys", errno, ENOSPC),
        Ok(key) => check("a key", call(Sys::pkey_free, [key]), Ok(0)),
    }
    check("not given", call(Sys::pkey_free, [9]), Err(EINVAL));
}

fn unknown() {
    const PROT_SEM: c_int = 8;
    let memory = Region::anonymous(1, MAP_PRIVATE);
    let protect = |len: usize, prot: c_int| {
        let args = [memory.at as u64, len as u64, prot as u64];
        call(Sys::mprotect, args)
    };
    check("for atomics", protect(PAGE, PROT_RW | PROT_SEM), Ok(0));
    check("no such bit", protect(PAGE, PROT_READ | 0x40), Err(EINVAL));
    check("as it was", fault(|| memory.set(0, 1)), None);
    check("of nothing", protect(0, 0x40), Ok(0));
}

fn main() {
    sealing();
    keys();
    unknown();
}
