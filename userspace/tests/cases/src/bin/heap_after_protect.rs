//! `brk` gives new memory that can be read and written, whatever the program
//! did to the end of the heap before.

use cases::identity::{expect, must};
use cases::memory::{fault, PAGE, PROT_NONE, PROT_RW, SEGV_ACCERR};
use cases::raw::{call, Sys};
use cases::sys::SIGSEGV;

const MADV_DONTFORK: u64 = 10;

fn brk(to: u64) -> u64 {
    must(call(Sys::brk, [to]), "brk")
}

fn touch(at: u64) -> Option<(i32, i32)> {
    fault(|| {
        // SAFETY: the page is the heap's, or the access faults, which is
        // caught.
        unsafe { (at as *mut u8).write_volatile(1) };
    })
}

fn main() {
    let page = PAGE as u64;
    let start = brk(0).next_multiple_of(page);
    let mut end = start;
    let mut grow = |what: &str| {
        let old = end;
        end += 8 * page;
        expect(brk(end), end, what);
        for at in (old..end).step_by(PAGE) {
            expect(touch(at), None, what);
        }
        old
    };
    let first = grow("a heap");
    let change = [first + 4 * page, 4 * page, PROT_NONE as u64];
    must(call(Sys::mprotect, change), "mprotect");
    grow("a heap whose end nobody may use");
    expect(
        touch(first + 4 * page),
        Some((SIGSEGV, SEGV_ACCERR)),
        "the end from before",
    );
    let change = [first + 4 * page, 4 * page, PROT_RW as u64];
    must(call(Sys::mprotect, change), "mprotect");

    let second = grow("a heap in one piece");
    let advice = [second, 8 * page, MADV_DONTFORK];
    must(call(Sys::madvise, advice), "MADV_DONTFORK");
    grow("a heap whose end no child gets");
    expect(brk(start), start, "the heap from the start");
}
