// standalone: Executes a copy of itself.
//! `PR_SET_MDWE`, with which a program gives up that its memory becomes
//! executable once it is mapped, or is executable while it is writable.

use std::process::{exit, Command};
use std::{env, fs};

use cases::identity::must;
use cases::memory::*;
use cases::raw::{call, Sys};
use cases::sys;

const PR_SET_MDWE: u64 = 65;
const PR_GET_MDWE: u64 = 66;
const REFUSE: u64 = 1;
const REFUSE_HERE: u64 = 3;
const RX: i32 = 5;
const RWX: i32 = 7;
const LEN: u64 = PAGE as u64;
const SHM_EXEC: u64 = 0o100_000;
const IPC_RMID: u64 = 0;

fn refuse(bits: u64) -> Result<u64, i32> {
    call(Sys::prctl, [PR_SET_MDWE, bits, 0, 0, 0])
}

fn refused() -> Result<u64, i32> {
    call(Sys::prctl, [PR_GET_MDWE, 0, 0, 0, 0])
}

fn map(prot: i32) -> Result<Region, i32> {
    Region::map(1, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1)
}

fn protect(memory: &Region, pages: u64, prot: i32) -> Result<u64, i32> {
    let args = [memory.at as u64, pages * LEN, prot as u64];
    call(Sys::mprotect, args)
}

/// What `maps` says may be done with the page at the start of `memory`.
fn protection(memory: &Region) -> String {
    let maps = must(fs::read_to_string("/proc/self/maps"), "maps");
    let at = memory.at as usize;
    let found = maps.lines().find_map(|line| {
        let (range, rest) = line.split_once(' ')?;
        let (start, end) = range.split_once('-')?;
        let [start, end] = [start, end].map(|text| usize::from_str_radix(text, 16));
        (start.ok()?..end.ok()?).contains(&at).then(|| &rest[..4])
    });
    must(found.ok_or("not there"), "the mapping").to_string()
}

fn wrong() {
    for args in [
        [PR_SET_MDWE, 2, 0, 0, 0],
        [PR_SET_MDWE, 4, 0, 0, 0],
        [PR_SET_MDWE, 1 << 32 | REFUSE, 0, 0, 0],
        [PR_SET_MDWE, REFUSE, 1, 0, 0],
        [PR_SET_MDWE, REFUSE, 0, 1, 0],
        [PR_SET_MDWE, REFUSE, 0, 0, 1],
        [PR_GET_MDWE, 1, 0, 0, 0],
        [PR_GET_MDWE, 0, 0, 0, 1],
    ] {
        check(&format!("{args:?}"), call(Sys::prctl, args), Err(EINVAL));
    }
    check("nothing to refuse", refuse(0), Ok(0));
    check("at first", refused(), Ok(0));
}

fn mappings() {
    let old = must(map(RWX), "memory for everything");
    let pages = Region::anonymous(2, MAP_PRIVATE);
    pages.number();
    check("the first page", protect(&pages, 1, RX), Ok(0));

    check("refusing", refuse(REFUSE), Ok(0));
    check("again", refuse(REFUSE), Ok(0));
    check("as it is", refused(), Ok(REFUSE));
    check("taking it back", refuse(0), Err(EPERM));
    check("another way", refuse(REFUSE_HERE), Err(EPERM));

    check("mmap", map(RWX).err(), Some(EACCES));
    let code = must(map(RX), "memory that only runs");
    let fixed = (MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED) as u64;
    let over = [pages.at as u64, LEN, RWX as u64, fixed, u64::MAX, 0];
    check("mmap over a page", call(Sys::mmap, over), Err(EACCES));
    check("the page", pages.first_bytes(), vec![1, 2]);

    let data = must(map(PROT_RW), "memory for data");
    check("data that runs", protect(&data, 1, RX), Err(EACCES));
    check("data to read", protect(&data, 1, PROT_READ), Ok(0));
    check("code to run", protect(&code, 1, RX), Ok(0));
    check("code to write", protect(&code, 1, RWX), Err(EACCES));
    check("code as data", protect(&code, 1, PROT_RW), Ok(0));
    check("code again", protect(&code, 1, RX), Err(EACCES));
    check("what was both", protect(&old, 1, RWX), Err(EACCES));
    check("only code", protect(&old, 1, RX), Ok(0));

    // Up to the first page that may not.
    check("the first one", protection(&pages), "r-xp".to_string());
    check("both pages", protect(&pages, 2, 4), Err(EACCES));
    check("the first one", protection(&pages), "--xp".to_string());
}

fn segments() {
    let id = must(call(Sys::shmget, [0, LEN, 0o700]), "shmget");
    check("shmat", call(Sys::shmat, [id, 0, SHM_EXEC]), Err(EACCES));
    must(call(Sys::shmctl, [id, IPC_RMID, 0]), "IPC_RMID");
}

/// What the next program is held to.
fn of_next_program() -> Option<i32> {
    let program = must(env::current_exe(), "the program");
    must(Command::new(program).arg("next").status(), "a program").code()
}

fn in_child(what: &str, child: impl FnOnce()) {
    let child = sys::spawn(|| {
        child();
        0
    });
    check(what, sys::exit_code(sys::wait(child)), Some(0));
}

fn main() {
    if env::args().nth(1).as_deref() == Some("next") {
        exit(must(refused(), "PR_GET_MDWE") as i32);
    }
    wrong();
    in_child("a program that refuses", || {
        mappings();
        segments();
        in_child("its child", || {
            check("in a child", refused(), Ok(REFUSE));
            check("mmap in a child", map(RWX).err(), Some(EACCES));
        });
        check("the next program", of_next_program(), Some(REFUSE as i32));
    });
    in_child("a program that refuses for itself", || {
        check("refusing", refuse(REFUSE_HERE), Ok(0));
        check("as it is", refused(), Ok(REFUSE_HERE));
        in_child("its child", || {
            check("in a child", refused(), Ok(0));
            check("mmap in a child", map(RWX).err(), None);
        });
        check("mmap", map(RWX).err(), Some(EACCES));
        check("the next program", of_next_program(), Some(0));
    });
    check("in the end", refused(), Ok(0));
}
