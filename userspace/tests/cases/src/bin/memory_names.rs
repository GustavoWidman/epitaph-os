//! `PR_SET_VMA_ANON_NAME`: `maps` shows memory without a file under the name
//! that its program gave it.

use std::os::fd::AsRawFd;
use std::{fs, ptr};

use cases::identity::must;
use cases::memory::*;
use cases::raw::{call, Sys};
use cases::sys;
use cases::turns::is_epitaph;

const PR_SET_VMA: u64 = 0x5356_4d41;
const PR_SET_VMA_ANON_NAME: u64 = 0;
const EBADF: i32 = 9;
const LEN: u64 = PAGE as u64;

fn set(address: u64, len: u64, name: u64) -> Result<u64, i32> {
    let args = [PR_SET_VMA, PR_SET_VMA_ANON_NAME, address, len, name];
    call(Sys::prctl, args)
}

/// Names `pages` pages of `memory` from `first` on.
fn name(memory: &Region, first: usize, pages: usize, name: &str) -> Result<u64, i32> {
    let name = format!("{name}\0");
    let at = memory.page(first) as u64;
    set(at, pages as u64 * LEN, name.as_ptr() as u64)
}

/// How many pages each mapping in the range of `memory` has, and its name.
fn shown(memory: &Region) -> Vec<(usize, String)> {
    let maps = must(fs::read_to_string("/proc/self/maps"), "maps");
    let (start, end) = (memory.at as usize, memory.page(memory.pages) as usize);
    let parts = maps.lines().filter_map(|line| {
        let mut fields = line.splitn(6, ' ');
        let (from, to) = fields.next()?.split_once('-')?;
        let place = |text| usize::from_str_radix(text, 16).ok();
        let (from, to) = (place(from)?.max(start), place(to)?.min(end));
        let name = fields.nth(4).unwrap_or("").trim();
        (from < to).then(|| ((to - from) / PAGE, name.to_string()))
    });
    parts.collect()
}

fn check_shown(what: &str, memory: &Region, wanted: &[(usize, &str)]) {
    let wanted = wanted
        .iter()
        .map(|&(pages, name)| (pages, name.to_string()));
    check(what, shown(memory), wanted.collect());
}

fn private() {
    let memory = Region::anonymous(4, MAP_PRIVATE);
    // Whatever lies beside it is no part of it.
    memory.protect(0..4, PROT_READ);
    check("a part", name(&memory, 1, 2, "a worker"), Ok(0));
    let part = [(1, ""), (2, "[anon:a worker]"), (1, "")];
    check_shown("a part", &memory, &part);
    let child = sys::spawn(|| {
        check_shown("in a child", &memory, &part);
        0
    });
    check("a child", sys::exit_code(sys::wait(child)), Some(0));

    memory.protect(2..3, PROT_RW);
    let cut = [
        (1, ""),
        (1, "[anon:a worker]"),
        (1, "[anon:a worker]"),
        (1, ""),
    ];
    check_shown("cut in two", &memory, &cut);
    memory.protect(2..3, PROT_READ);

    check("another", name(&memory, 0, 4, "all"), Ok(0));
    check_shown("another", &memory, &[(4, "[anon:all]")]);
    check("no name", set(memory.at as u64, 4 * LEN, 0), Ok(0));
    check_shown("no name", &memory, &[(4, "")]);
}

fn others() {
    let memory = Region::anonymous(2, MAP_SHARED);
    check("shared memory", name(&memory, 0, 1, "both"), Ok(0));
    let first = shown(&memory).swap_remove(0);
    check("shared memory", first, (1, "[anon_shmem:both]".to_string()));

    let file = file(1);
    let mapped = Region::map(1, PROT_RW, MAP_PRIVATE, file.as_raw_fd());
    let mapped = must(mapped, "a file");
    check("a file", name(&mapped, 0, 1, "mine"), Err(EBADF));

    let memory = Region::anonymous(3, MAP_PRIVATE);
    let around = c"around".as_ptr() as u64;
    memory.unmap(1..2);
    // The heap could grow into the hole, so nothing uses it until that is full.
    let named = set(memory.at as u64, 3 * LEN, around);
    let fixed = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
    let filled = map_at(memory.page(1), 1, PROT_RW, fixed, -1, 0);
    must(filled, "memory for the hole");
    check("a hole", named, Err(ENOMEM));
    let parts = [(1, "[anon:around]"), (1, ""), (1, "[anon:around]")];
    check_shown("a hole", &memory, &parts);
}

fn refused() {
    let memory = Region::anonymous(1, MAP_PRIVATE);
    let at = memory.at as u64;
    let longest = "n".repeat(79);
    check("the longest", name(&memory, 0, 1, &longest), Ok(0));
    check(
        "too long",
        name(&memory, 0, 1, &"n".repeat(80)),
        Err(EINVAL),
    );
    for odd in ["a\nline", "a[part]", "$HOME", "`run`", "a\\b", "\u{7f}"] {
        check(odd, name(&memory, 0, 1, odd), Err(EINVAL));
    }
    check(
        "no string",
        set(at, LEN, ptr::dangling::<u8>() as u64),
        Err(EFAULT),
    );
    check("half a page", set(at + 1, LEN, 0), Err(EINVAL));
    check("past the end", set(at, u64::MAX, 0), Err(EINVAL));
    check("no pages", set(at, 0, 0), Ok(0));
    let unknown = call(Sys::prctl, [PR_SET_VMA, 1, at, LEN, 0]);
    check("another request", unknown, Err(EINVAL));
    let name = format!("[anon:{longest}]");
    check_shown("as it was", &memory, &[(1, &name)]);
}

fn main() {
    let memory = Region::anonymous(1, MAP_PRIVATE);
    if name(&memory, 0, 1, "first") == Err(EINVAL) && !is_epitaph() {
        cases::skip("Linux is built without CONFIG_ANON_VMA_NAME");
    }
    private();
    others();
    refused();
}
