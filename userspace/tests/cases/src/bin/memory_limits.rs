//! `RLIMIT_AS` bounds what a process maps, and `RLIMIT_DATA` the private
//! memory of it that the process may change. What takes the place of
//! another mapping counts once.

use std::ffi::c_int;
use std::fs::File;
use std::io::Read;

use cases::memory::{
    check, Region, EAGAIN, ENOMEM, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, PAGE,
    PROT_READ, PROT_RW,
};
use cases::raw::{call, Sys};
use cases::{fail, sys};

const DATA: u64 = 2;
const MEMLOCK: u64 = 8;
const AS: u64 = 9;

/// How many pages a limit leaves room for.
const ROOM: usize = 64;

const MREMAP_MAYMOVE: u64 = 1;
const MAP_LOCKED: c_int = 0x2000;

/// The value of `name` in `/proc/self/status` in bytes, found without
/// memory from the heap, which would count.
fn status(name: &str) -> u64 {
    let mut text = [0; 8192];
    let len = File::open("/proc/self/status").and_then(|mut file| file.read(&mut text));
    let text = std::str::from_utf8(&text[..len.unwrap_or(0)]).unwrap_or_default();
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .and_then(|rest| rest.trim().strip_suffix(" kB")?.parse::<u64>().ok())
        .unwrap_or_else(|| fail(format!("status says nothing of {name}")))
        * 1024
}

/// Limits `resource` to `ROOM` pages more than `bytes`.
fn limit(resource: u64, bytes: u64) {
    let bytes = bytes + (ROOM * PAGE) as u64;
    let limit = [bytes, bytes];
    let args = [0, resource, limit.as_ptr() as u64, 0];
    if let Err(errno) = call(Sys::prlimit64, args) {
        fail(format!("prlimit of {resource} failed with {errno}"));
    }
}

fn map(pages: usize, prot: c_int, flags: c_int) -> Result<Region, i32> {
    Region::map(pages, prot, flags | MAP_ANONYMOUS, -1)
}

fn grow(region: &Region, pages: usize) -> Result<u64, i32> {
    let len = |pages: usize| (pages * PAGE) as u64;
    let at = region.at as u64;
    let args = [at, len(region.pages), len(pages), MREMAP_MAYMOVE];
    call(Sys::mremap, args)
}

fn brk(address: u64) -> u64 {
    call(Sys::brk, [address]).unwrap_or_else(|errno| fail(format!("brk failed with {errno}")))
}

/// Runs `test` in a child, which a limit is for.
fn apart(what: &str, test: fn()) {
    let child = sys::spawn(|| {
        test();
        0
    });
    if sys::exit_code(sys::wait(child)) != Some(0) {
        fail(format!("{what} failed"));
    }
}

fn main() {
    apart("RLIMIT_AS", address_space);
    apart("RLIMIT_DATA", data);
    apart("RLIMIT_MEMLOCK", locked);
}

fn address_space() {
    limit(AS, status("VmSize"));
    let error = |result: Result<Region, i32>| result.err();
    for (prot, flags) in [(PROT_RW, MAP_PRIVATE), (PROT_READ, MAP_SHARED)] {
        let past = error(map(ROOM + 1, prot, flags));
        check("a mapping past the limit", past, Some(ENOMEM));
    }
    let region = map(ROOM, PROT_RW, MAP_PRIVATE)
        .unwrap_or_else(|errno| fail(format!("mmap up to the limit failed with {errno}")));
    let past = error(map(1, PROT_RW, MAP_PRIVATE));
    check("one page more", past, Some(ENOMEM));
    let past = grow(&region, ROOM + 1);
    check("a mapping that grows", past, Err(ENOMEM));
    let old = brk(0);
    check("the break", brk(old + PAGE as u64 * 2), old);

    let again = [
        region.at as u64,
        (ROOM * PAGE) as u64,
        PROT_RW as u64,
        (MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED) as u64,
        u64::MAX,
        0,
    ];
    let again = call(Sys::mmap, again);
    check("a mapping in place of another", again, Ok(region.at as u64));
}

fn data() {
    limit(DATA, status("VmData"));
    let error = |result: Result<Region, i32>| result.err();
    let past = error(map(ROOM + 1, PROT_RW, MAP_PRIVATE));
    check("data past the limit", past, Some(ENOMEM));
    let shared = error(map(ROOM + 1, PROT_RW, MAP_SHARED));
    check("shared memory", shared, None);
    let constant = map(ROOM + 1, PROT_READ, MAP_PRIVATE)
        .unwrap_or_else(|errno| fail(format!("mmap of constant data failed with {errno}")));
    let args = [
        constant.at as u64,
        (constant.pages * PAGE) as u64,
        PROT_RW as u64,
    ];
    let past = call(Sys::mprotect, args);
    check("data that could change", past, Err(ENOMEM));
    let region = map(ROOM, PROT_RW, MAP_PRIVATE)
        .unwrap_or_else(|errno| fail(format!("mmap up to the limit failed with {errno}")));
    let past = grow(&region, ROOM + 1);
    check("data that grows", past, Err(ENOMEM));
}

fn locked() {
    for call_made in [call(Sys::setgid, [1000]), call(Sys::setuid, [1000])] {
        check("giving up root", call_made, Ok(0));
    }
    limit(MEMLOCK, 0);
    let region = map(ROOM - 1, PROT_RW, MAP_PRIVATE | MAP_LOCKED)
        .unwrap_or_else(|errno| fail(format!("mmap of locked memory failed with {errno}")));
    let past = grow(&region, ROOM + 1);
    check("locked memory that grows", past, Err(EAGAIN));
    let at = grow(&region, ROOM)
        .unwrap_or_else(|errno| fail(format!("mremap of locked memory failed with {errno}")));
    let grown = Region {
        at: at as *mut u8,
        pages: ROOM,
    };
    std::mem::forget(region);
    check(
        "the new page of locked memory",
        grown.resident().map(|pages| pages[ROOM - 1]),
        Ok(true),
    );
}
