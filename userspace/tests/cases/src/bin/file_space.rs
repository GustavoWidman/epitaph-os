//! `fallocate` in memory, and what `posix_fadvise` and `readahead` take.

use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileExt, MetadataExt};

use cases::memory::{self, check, Region, MAP_SHARED, PAGE, PROT_RW};
use cases::raw::{self, call, Sys, EBADF, EINVAL, EOPNOTSUPP, EPERM, ESPIPE};
use cases::{fail, sys};

const KEEP_SIZE: u64 = 1;
const PUNCH_HOLE: u64 = 2;
const ZERO_RANGE: u64 = 16;
const MFD_ALLOW_SEALING: u64 = 2;
const F_ADD_SEALS: u64 = 1033;
const F_SEAL_GROW: u64 = 4;
const F_SEAL_WRITE: u64 = 8;

const P: u64 = PAGE as u64;

fn memfd() -> File {
    let name = raw::text("space");
    let fd = call(Sys::memfd_create, [raw::at(&name), MFD_ALLOW_SEALING])
        .unwrap_or_else(|errno| fail(format!("memfd_create: {errno}")));
    // SAFETY: the descriptor is new and no one else's.
    unsafe { File::from_raw_fd(fd as i32) }
}

fn fallocate(file: &File, mode: u64, offset: u64, len: u64) -> Result<u64, i32> {
    call(Sys::fallocate, [file.as_raw_fd() as u64, mode, offset, len])
}

/// The size, and how much memory the file takes.
fn space(file: &File) -> (u64, u64) {
    let metadata = file
        .metadata()
        .unwrap_or_else(|err| fail(format!("fstat: {err}")));
    (metadata.size(), metadata.blocks() * 512)
}

fn filling() {
    let mut file = memfd();
    check("at first", space(&file), (0, 0));
    check("room", fallocate(&file, 0, 100, P), Ok(0));
    check("takes two pages", space(&file), (P + 100, 2 * P));
    check("beyond", fallocate(&file, KEEP_SIZE, 4 * P, P), Ok(0));
    check("the end stays", space(&file), (P + 100, 3 * P));
    let mut bytes = vec![];
    let read = file.read_to_end(&mut bytes).map_err(|err| err.to_string());
    check("reading it", read, Ok(P as usize + 100));
    check("zeros", bytes.iter().any(|byte| *byte != 0), false);
    for (what, mode, offset, len, errno) in [
        ("no length", 0, 0, 0, EINVAL),
        ("before the start", 0, u64::MAX, 1, EINVAL),
        ("a hole that moves the end", PUNCH_HOLE, 0, P, EOPNOTSUPP),
        ("zeros", ZERO_RANGE, 0, P, EOPNOTSUPP),
    ] {
        check(what, fallocate(&file, mode, offset, len), Err(errno));
    }
}

fn punching() {
    let mut file = memfd();
    let written = file.write_all(&vec![7; 4 * PAGE]);
    check("writing", written.is_ok(), true);
    let mapped = Region::map(4, PROT_RW, MAP_SHARED, file.as_raw_fd())
        .unwrap_or_else(|errno| fail(format!("mmap: {errno}")));
    check("mapped", mapped.first_bytes(), vec![7; 4]);
    let hole = fallocate(&file, PUNCH_HOLE | KEEP_SIZE, P + 10, 2 * P);
    check("a hole", hole, Ok(0));
    check("one page went", space(&file), (4 * P, 3 * P));
    check("the mapping", mapped.first_bytes(), vec![7, 7, 0, 0]);
    let mut bytes = vec![];
    let read = file.rewind().and_then(|()| file.read_to_end(&mut bytes));
    check("reading", read.is_ok(), true);
    let hole = PAGE + 10..3 * PAGE + 10;
    let wrong = (0..4 * PAGE).find(|at| (bytes[*at] == 0) != hole.contains(at));
    check("the first wrong byte", wrong, None);
}

/// Room and a cut move the times of a file whose size they leave, and the cut
/// takes the room past the end back.
fn within() {
    let file = memfd();
    check("room", fallocate(&file, 0, 0, 2 * P), Ok(0));
    let times = || {
        let metadata = file.metadata();
        let metadata = metadata.unwrap_or_else(|err| fail(format!("fstat: {err}")));
        [
            (metadata.mtime(), metadata.mtime_nsec()),
            (metadata.ctime(), metadata.ctime_nsec()),
        ]
    };
    let moves_both = |what: &str, change: &dyn Fn()| {
        let before = times();
        change();
        let after = times();
        let is_later = [0, 1].map(|at| after[at] > before[at]);
        check(what, is_later, [true; 2]);
    };
    moves_both("the times of room that is there", &|| {
        check("room again", fallocate(&file, 0, 0, P), Ok(0));
    });
    moves_both("the times of room past the end", &|| {
        let room = fallocate(&file, KEEP_SIZE, 4 * P, P);
        check("room past the end", room, Ok(0));
    });
    check("three pages", space(&file), (2 * P, 3 * P));
    moves_both("the times of a cut at the end", &|| {
        let cut = file.set_len(2 * P).map_err(|err| err.to_string());
        check("a cut at the end", cut, Ok(()));
    });
    check("the room past the end went", space(&file), (2 * P, 2 * P));
    moves_both("the times of a cut at the end by name", &|| {
        let path = raw::text(&format!("/proc/self/fd/{}", file.as_raw_fd()));
        let cut = call(Sys::truncate, [raw::at(&path), 2 * P]);
        check("a cut at the end by name", cut, Ok(0));
    });
}

fn seals() {
    let file = memfd();
    check("room", fallocate(&file, 0, 0, P), Ok(0));
    let seal = |seals: u64| {
        let args = [file.as_raw_fd() as u64, F_ADD_SEALS, seals];
        check("sealing", call(Sys::fcntl, args), Ok(0));
    };
    seal(F_SEAL_GROW);
    check("growing", fallocate(&file, 0, P, P), Err(EPERM));
    check("within", fallocate(&file, 0, 0, P), Ok(0));
    seal(F_SEAL_WRITE);
    let hole = fallocate(&file, PUNCH_HOLE | KEEP_SIZE, 0, P);
    check("a hole", hole, Err(EPERM));
}

/// A kill ends a call that is under way. The room it made goes, but for what
/// somebody has mapped by then, which stays in the file.
fn killed() {
    const PAGES: usize = 12 << 10;
    let all = PAGES as u64 * P;
    for _ in 0..100 {
        let file = memory::file(PAGES);
        let mapped = Region::map(1, PROT_RW, MAP_SHARED, file.as_raw_fd())
            .unwrap_or_else(|errno| fail(format!("mmap: {errno}")));
        let child = sys::spawn(|| i32::from(fallocate(&file, 0, 0, all).is_err()));
        while space(&file).1 == 0 {
            std::thread::yield_now();
        }
        check("a new page", mapped.first_bytes(), vec![0]);
        // SAFETY: the child is this process's own, which has not waited for it.
        unsafe { sys::kill(child, sys::SIGKILL) };
        sys::wait(child);
        let (size, taken) = space(&file);
        check("the size", size, all);
        if taken == all {
            // The call was through before the signal.
            continue;
        }
        // The pages beside it may be mapped as well.
        check("the room is back", taken <= 512 * P, true);
        mapped.set(0, 7);
        let mut byte = [0];
        let read = file.read_at(&mut byte, 0).map_err(|err| err.to_string());
        check("a store to the mapped page", (read, byte), (Ok(1), [7]));
        return;
    }
    fail("each call was through before its caller was killed");
}

fn advice() {
    let file = memfd();
    check("room", fallocate(&file, 0, 0, 4 * P), Ok(0));
    let advise = |fd: i32, len: u64, advice: u64| call(Sys::fadvise64, [fd as u64, 0, len, advice]);
    let ahead = |fd: i32| call(Sys::readahead, [fd as u64, 0, 2 * P]);
    let fd = file.as_raw_fd();
    for known in 0..6 {
        check("advice", advise(fd, 0, known), Ok(0));
    }
    check("odd advice", advise(fd, 0, 6), Err(EINVAL));
    check("a negative length", advise(fd, u64::MAX, 0), Err(EINVAL));
    check("ahead", ahead(fd), Ok(0));
    check(
        "no file",
        (advise(-1, 0, 0), ahead(-1)),
        (Err(EBADF), Err(EBADF)),
    );
    let (read_end, write_end) = sys::pipe_pair();
    let pipe = (advise(read_end, 0, 0), ahead(read_end), ahead(write_end));
    check("a pipe", pipe, (Err(ESPIPE), Err(EINVAL), Err(EBADF)));
    let space = call(Sys::fallocate, [write_end as u64, 0, 0, P]);
    check("room in a pipe", space, Err(ESPIPE));
    let closed = call(Sys::fallocate, [read_end as u64, 0, 0, P]);
    check("where it cannot write", closed, Err(EBADF));
}

fn main() {
    filling();
    punching();
    within();
    seals();
    killed();
    advice();
}
