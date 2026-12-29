//! `vm.max_map_count` holds for every call that makes one mapping into
//! several: at the limit it fails, and changes nothing.

use std::ffi::c_int;
use std::fs;

use cases::identity::must;
use cases::memory::*;
use cases::raw::{call, Sys};
use cases::sys;
use cases::turns::is_epitaph;

const COUNT: &str = "/proc/sys/vm/max_map_count";
const MOST: usize = 300;

const PAGES: usize = 2 * MOST;
const LEN: u64 = PAGE as u64;
const MADV_DONTDUMP: u64 = 16;
const MADV_DODUMP: u64 = 17;
const MLOCK_ONFAULT: u64 = 1;
const PR_SET_VMA: u64 = 0x5356_4d41;

/// How many mappings the process has, but for one that x86_64 shows of the
/// kernel's own.
fn mappings() -> usize {
    let maps = must(fs::read_to_string("/proc/self/maps"), "maps");
    let own = |line: &&str| !line.ends_with("[vsyscall]");
    maps.lines().filter(own).count()
}

/// Has `cut` change every second page of new memory, which takes two more
/// mappings each time, until it fails.
fn fails_at_the_limit(what: &str, error: i32, cut: impl Fn(u64) -> Result<u64, i32>) -> Region {
    let memory = Region::anonymous(PAGES, MAP_PRIVATE);
    let pages = (1..PAGES).step_by(2).map(|page| memory.page(page) as u64);
    let failed = pages.map(cut).find_map(Result::err);
    check(what, failed, Some(error));
    let count = mappings();
    check(what, (MOST - 2..=MOST).contains(&count), true);
    memory
}

fn calls() {
    let advise = |page| call(Sys::madvise, [page, LEN, MADV_DONTDUMP]);
    let memory = fails_at_the_limit("madvise", EAGAIN, advise);
    let len = PAGES as u64 * LEN;
    let whole = call(Sys::madvise, [memory.at as u64, len, MADV_DODUMP]);
    check("advice for all of it", whole, Ok(0));
    check("one mapping again", mappings() < MOST / 2, true);
    drop(memory);

    fails_at_the_limit("mprotect", ENOMEM, |page| {
        call(Sys::mprotect, [page, LEN, PROT_READ as u64])
    });
    fails_at_the_limit("munmap", ENOMEM, |page| call(Sys::munmap, [page, LEN]));
    fails_at_the_limit("mlock", ENOMEM, |page| {
        call(Sys::mlock2, [page, LEN, MLOCK_ONFAULT])
    });
    // Linux need not be built with names.
    let name = |page| {
        call(
            Sys::prctl,
            [PR_SET_VMA, 0, page, LEN, c"a name".as_ptr() as u64],
        )
    };
    if name(Region::anonymous(1, MAP_PRIVATE).at as u64) != Err(EINVAL) || is_epitaph() {
        fails_at_the_limit("a name", EAGAIN, name);
    }
    // It stays until the process ends.
    std::mem::forget(fails_at_the_limit("mseal", ENOMEM, |page| {
        call(Sys::mseal, [page, LEN, 0])
    }));
}

fn main() {
    let before = must(fs::read_to_string(COUNT), COUNT);
    must(fs::write(COUNT, MOST.to_string()), COUNT);
    let child: c_int = sys::spawn(|| {
        calls();
        0
    });
    let status = sys::exit_code(sys::wait(child));
    must(fs::write(COUNT, before), COUNT);
    check("the child", status, Some(0));
}
