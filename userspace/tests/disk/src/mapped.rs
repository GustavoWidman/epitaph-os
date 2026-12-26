//! Files that programs have mapped under one kernel after another. What they
//! store there reaches the file, also when nobody has it open besides.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

use cases::identity::{expect, must};
use cases::memory::{
    Region, EACCES, EPERM, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_NONE, PROT_READ, PROT_RW,
};
use cases::raw::{at, call, text, Sys, EAGAIN};

use crate::{control, flock, new, open, KERNELS, LOCK_EX, LOCK_NB, LOCK_SH};

const EBUSY: i32 = 16;
const ETXTBSY: i32 = 26;
/// More than a page of a file has blocks, and more than one table of pages.
const PAGES: usize = 600;

fn map(file: &File, pages: usize, prot: i32, flags: i32) -> Region {
    must(Region::map(pages, prot, flags, file.as_raw_fd()), "mmap")
}

fn protect(region: &Region, prot: i32) -> Result<u64, i32> {
    let len = region.pages * PAGE;
    call(Sys::mprotect, [region.at as u64, len as u64, prot as u64])
}

fn byte_of(file: &File, page: usize) -> u8 {
    let mut byte = [0];
    let result = file.read_exact_at(&mut byte, (page * PAGE) as u64);
    must(result, "reading a byte");
    byte[0]
}

/// Stores to files right before each kernel starts, and leaves it to that one
/// to have what was stored. The files have pages nowhere on the disk at first,
/// and one has lost its name.
pub fn stores(place: &str) -> impl FnMut() {
    let path = format!("{place}/stored");
    let file = new(&path);
    must(file.set_len((PAGES * PAGE) as u64), "the length");
    let shared = map(&file, PAGES, PROT_RW, MAP_SHARED);
    drop(file);
    let reader = open(&path, File::options().read(true));
    let seen = map(&reader, PAGES, PROT_READ, MAP_SHARED);
    // Those that it stores to are its own, and the others are the file's.
    let private = map(&reader, PAGES, PROT_RW, MAP_PRIVATE);
    private.set(1, b'p');
    let name = format!("{place}/stored-and-removed");
    let file = new(&name);
    must(file.set_len(PAGE as u64), "the length");
    let removed = map(&file, 1, PROT_RW, MAP_SHARED);
    drop(file);
    must(fs::remove_file(&name), &name);
    let writer = open(&path, File::options().write(true));
    let mut number = 0;
    // Each time others, among them the first and the last one.
    let pages_of =
        |number: usize| (0..PAGES).filter(move |page| page % 7 == number % 7 || *page == PAGES - 1);
    let mut wanted = vec![0; PAGES];
    move || {
        let is = |found: Vec<u8>, wanted: &[u8], what: &str| {
            let first = (0..PAGES).find(|&page| found[page] != wanted[page]);
            let first = first.map(|page| (page, found[page], wanted[page]));
            expect(first, None, what);
        };
        is(shared.first_bytes(), &wanted, "what was stored");
        is(seen.first_bytes(), &wanted, "what others see");
        let read = (0..PAGES).map(|page| byte_of(&reader, page)).collect();
        is(read, &wanted, "what the file has");
        expect(private.get(1), b'p', "a page of its own");
        expect(private.get(8), wanted[8], "a page of the file");
        expect(removed.get(0), number as u8, "a file without a name");
        // Others write, and it sees that.
        let result = writer.write_all_at(b"w", 3 * PAGE as u64);
        must(result, "writing");
        expect(shared.get(3), b'w', "what others write");
        wanted[3] = b'w';
        number += 1;
        for page in pages_of(number) {
            wanted[page] = number as u8;
            shared.set(page, number as u8);
        }
        expect(seen.get(PAGES - 1), number as u8, "what is stored");
        removed.set(0, number as u8);
    }
}

/// Keeps files open by nothing but a mapping: with a lock, so that nobody runs
/// them, and for stores or for none.
pub fn keeps_open(place: &str) -> impl FnMut() {
    let path = format!("{place}/mapped");
    let first = new(&path);
    must(first.set_len(PAGE as u64), "the length");
    // Nothing but the lock keeps this one open.
    let first = open(&path, File::options().read(true));
    must(flock(&first, LOCK_EX), "flock");
    let locked = map(&first, 1, PROT_READ, MAP_PRIVATE);
    drop(first);
    let writable = map(&new(&path), 1, PROT_READ, MAP_SHARED);
    let reader = open(&path, File::options().read(true));
    let readable = map(&reader, 1, PROT_READ, MAP_SHARED);
    let program = format!("{place}/mapped-program");
    must(fs::copy("/proc/self/exe", &program), &program);
    let busy = map(&new(&program), 1, PROT_READ, MAP_PRIVATE);
    let mut kept = Some((locked, busy));
    let mut number = 0;
    move || {
        number += 1;
        expect(protect(&readable, PROT_RW), Err(EACCES), "a file to read");
        must(protect(&writable, PROT_RW), "mprotect");
        writable.set(0, number);
        expect(readable.get(0), number, "what is stored");
        must(protect(&writable, PROT_READ), "mprotect");
        let take = || flock(&reader, LOCK_SH | LOCK_NB);
        expect(take(), Err(EAGAIN), "a lock that a mapping keeps");
        let name = text(&program);
        let runs = [at(&name), 0, 0];
        expect(call(Sys::execve, runs), Err(ETXTBSY), "a program in use");
        if u32::from(number) == KERNELS + 1 {
            kept = None;
            must(take(), "a lock that nobody keeps");
        }
        let _ = &kept;
    }
}

/// Stores to a file that is sealed against that since it was mapped.
pub fn sealed() -> impl FnMut() {
    const F_ADD_SEALS: u64 = 1033;
    const MFD_ALLOW_SEALING: u64 = 2;
    const F_SEAL_WRITE: u64 = 8;
    const F_SEAL_FUTURE_WRITE: u64 = 0x10;
    let name = text("sealed");
    let fd = must(
        call(Sys::memfd_create, [at(&name), MFD_ALLOW_SEALING]),
        "memfd_create",
    );
    // SAFETY: the descriptor is nobody else's.
    let file = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(fd as i32) };
    must(file.set_len(PAGE as u64), "the length");
    let mut before = Some(map(&file, 1, PROT_RW, MAP_SHARED));
    must(control(&file, F_ADD_SEALS, F_SEAL_FUTURE_WRITE), "a seal");
    let after = map(&file, 1, PROT_READ, MAP_SHARED);
    let mut number = 0;
    move || {
        let stores = before.as_ref().expect("it stays to the end");
        expect(stores.get(0), number, "what was stored");
        number += 1;
        stores.set(0, number);
        expect(after.get(0), number, "what is stored");
        expect(protect(&after, PROT_RW), Err(EACCES), "a mapping to read");
        let new = Region::map(1, PROT_RW, MAP_SHARED, file.as_raw_fd());
        expect(new.map(drop), Err(EPERM), "a new mapping for stores");
        let seal = control(&file, F_ADD_SEALS, F_SEAL_WRITE);
        expect(seal, Err(EBUSY), "a seal against the mapping");
        if u32::from(number) == KERNELS + 1 {
            before = None;
            let seal = control(&file, F_ADD_SEALS, F_SEAL_WRITE);
            must(seal, "a seal once the mapping is gone");
        }
    }
}

/// Has a file in locked memory, and one that it does not use.
pub fn locked(place: &str) -> impl FnMut() {
    const PAGES: usize = 40;
    let [kept, other] = ["kept", "other"].map(|name| {
        let path = format!("{place}/{name}-in-memory");
        must(fs::write(&path, vec![b'k'; PAGES * PAGE]), &path);
        open(&path, File::options().read(true))
    });
    let kept = map(&kept, PAGES, PROT_READ, MAP_SHARED);
    let len = PAGES * PAGE;
    must(call(Sys::mlock, [kept.at as u64, len as u64]), "mlock");
    // Nobody may read this one, and no page of it is read for that.
    let unused = map(&other, PAGES, PROT_NONE, MAP_SHARED);
    move || {
        let resident = must(kept.resident(), "mincore");
        expect(resident, vec![true; PAGES], "locked pages");
        expect(kept.first_bytes(), vec![b'k'; PAGES], "locked pages");
        let ([locked], _) = kept.smaps(["Locked"]);
        expect(locked, (len / 1024) as u64, "what is locked, in KiB");
        let _ = &unused;
    }
}
