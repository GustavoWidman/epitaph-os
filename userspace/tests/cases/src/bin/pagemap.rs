//! `/proc/<pid>/pagemap`: a number for each page of a process, which says
//! whether it is in memory and of what kind it is.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, PermissionsExt};

use cases::identity::{become_user, expect, isolated, must};
use cases::memory::{self, Region, MADV_DONTNEED, MAP_PRIVATE, MAP_SHARED, PAGE};
use cases::raw::{call, Sys, EINVAL};
use cases::sys;

const FRAME: u64 = (1 << 55) - 1;
/// Set by Linux, on the architectures where it keeps track, on a page
/// written since the bits were last cleared.
const SOFT_DIRTY: u64 = 1 << 55;
const EXCLUSIVE: u64 = 1 << 56;
const GUARD: u64 = 1 << 58;
const FILE: u64 = 1 << 61;
const SWAPPED: u64 = 1 << 62;
const PRESENT: u64 = 1 << 63;
const KINDS: u64 = EXCLUSIVE | GUARD | FILE | SWAPPED | PRESENT;

const MADV_GUARD_INSTALL: i32 = 102;

fn open() -> File {
    must(File::open("/proc/self/pagemap"), "open pagemap")
}

fn entries(file: &File, region: &Region) -> Vec<u64> {
    let mut bytes = vec![0; region.pages * 8];
    let at = (region.at as usize / PAGE * 8) as u64;
    expect(
        file.read_at(&mut bytes, at).ok(),
        Some(bytes.len()),
        "a read",
    );
    let entry = |bytes: &[u8]| u64::from_ne_bytes(bytes.try_into().expect("8 bytes"));
    bytes.chunks(8).map(entry).collect()
}

fn kinds(file: &File, region: &Region) -> Vec<u64> {
    let entries = entries(file, region).into_iter();
    entries.map(|entry| entry & KINDS).collect()
}

fn main() {
    let map = open();
    let mode = must(map.metadata(), "metadata").permissions().mode();
    expect(mode & 0o777, 0o400, "its mode");

    let private = Region::anonymous(4, MAP_PRIVATE);
    expect(kinds(&map, &private), vec![0; 4], "untouched pages");
    private.set(1, 1);
    let _ = private.get(2);
    private.set(3, 1);
    must(private.advise(3..4, MADV_GUARD_INSTALL), "a guard");
    let wanted = vec![0, PRESENT | EXCLUSIVE, PRESENT, GUARD | SWAPPED];
    expect(kinds(&map, &private), wanted, "private pages");
    must(private.advise(1..2, MADV_DONTNEED), "drop a page");
    expect(kinds(&map, &private)[1], 0, "a page given back");

    let shared = Region::anonymous(2, MAP_SHARED);
    shared.set(0, 1);
    let wanted = vec![PRESENT | FILE | EXCLUSIVE, 0];
    expect(kinds(&map, &shared), wanted, "shared memory");

    let file = memory::file(2);
    let [first, second] = [(); 2].map(|()| {
        let mapped = Region::map(2, 3, MAP_SHARED, file.as_raw_fd());
        mapped.expect("a mapping")
    });
    first.set(1, 1);
    expect(kinds(&map, &first)[1], PRESENT | FILE | EXCLUSIVE, "a file");
    let _ = second.get(1);
    expect(kinds(&map, &first)[1], PRESENT | FILE, "one mapped twice");

    // Who administers the system sees where the pages are.
    let frames = [&first, &second].map(|region| entries(&map, region)[1] & FRAME);
    expect(frames[0] != 0, true, "a frame");
    expect(frames[0], frames[1], "the frame of the same page");
    // A child has the same page until one of the two writes to it.
    private.set(0, 1);
    let own = entries(&map, &private)[0];
    let child = sys::spawn(|| {
        let map = open();
        let copied = entries(&map, &private)[0];
        expect(copied & KINDS, PRESENT, "a page after fork");
        expect(copied & FRAME, own & FRAME, "where it is");
        private.set(0, 2);
        let copy = entries(&map, &private)[0];
        expect(copy & KINDS, PRESENT | EXCLUSIVE, "a page of its own");
        expect(copy & FRAME != own & FRAME, true, "another frame");
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");

    // Whole numbers only, and nothing past the end of the address space.
    let mut bytes = [0u8; 16];
    let odd = |at, len| map.read_at(&mut [0u8; 16][..len], at);
    for (at, len) in [(4, 8), (0, 12)] {
        let error = odd(at, len).expect_err("an odd read").raw_os_error();
        expect(error, Some(EINVAL), "a part of a number");
    }
    // The last page below 2^56, past the end of x86_64's five levels of
    // tables. aarch64 ignores the byte above it.
    let past = ((1u64 << 56) / PAGE as u64 - 1) * 8;
    expect(map.read_at(&mut bytes, past).ok(), Some(0), "the end");

    isolated(|| {
        become_user(1000, 1000, &[]);
        const PR_SET_DUMPABLE: u64 = 4;
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "prctl");
        let map = open();
        // A fork may leave the pages of files to be mapped on a touch, and so
        // does another kernel in all processes.
        let _ = [&first, &second].map(|mapped| mapped.get(1));
        let entry = entries(&map, &first)[1];
        expect(
            entry & !SOFT_DIRTY,
            PRESENT | FILE,
            "what others see of a page",
        );
    });
}
