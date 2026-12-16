//! `vm.overcommit_memory` decides whether a program may ask for more memory
//! than the machine has. Left alone, one that says `MAP_NORESERVE` may, and
//! others may not.

use std::ffi::c_int;
use std::fs;

use cases::identity::expect;
use cases::memory::{Region, EINVAL, ENOMEM, MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED};
use cases::memory::{PAGE, PROT_NONE, PROT_READ, PROT_RW};
use cases::raw::{call, Sys};

const POLICY: &str = "/proc/sys/vm/overcommit_memory";
const MAP_NORESERVE: c_int = 0x4000;
const MREMAP_MAYMOVE: u64 = 1;

/// More pages than the machine has.
fn too_many() -> usize {
    let memory = fs::read_to_string("/proc/meminfo").expect("meminfo");
    let total = memory.split_whitespace().nth(1);
    let total: usize = total.and_then(|kib| kib.parse().ok()).expect("MemTotal");
    (total + total / 4) * 1024 / PAGE
}

fn map(pages: usize, prot: c_int, flags: c_int) -> Result<Region, i32> {
    Region::map(pages, prot, flags | MAP_ANONYMOUS, -1)
}

/// What the calls that ask for `pages` pages say: new memory, memory to
/// share, memory that becomes writable and memory that grows.
fn asking(pages: usize) -> [Result<(), i32>; 4] {
    let room = map(pages, PROT_NONE, MAP_PRIVATE).expect("no memory, only room");
    let little = Region::anonymous(1, MAP_PRIVATE);
    let len = (pages * PAGE) as u64;
    let becomes = call(Sys::mprotect, [room.at as u64, len, PROT_RW as u64]);
    let grows = [little.at as u64, PAGE as u64, len, MREMAP_MAYMOVE];
    let grows = call(Sys::mremap, grows);
    if let Ok(at) = grows {
        call(Sys::munmap, [at, len]).expect("munmap");
        std::mem::forget(little);
    }
    [
        map(pages, PROT_RW, MAP_PRIVATE).map(drop),
        map(pages, PROT_RW, MAP_SHARED).map(drop),
        becomes.map(drop),
        grows.map(drop),
    ]
}

/// Whoever needs no promise gets as much room as fits.
fn without_promise(pages: usize) {
    map(pages, PROT_READ, MAP_PRIVATE).expect("memory that is only read");
    for sharing in [MAP_PRIVATE, MAP_SHARED] {
        map(pages, PROT_RW, sharing | MAP_NORESERVE).expect("MAP_NORESERVE");
    }
    let room = map(pages, PROT_NONE, MAP_PRIVATE | MAP_NORESERVE).expect("room");
    room.protect(0..pages, PROT_RW);
    room.set(pages - 1, 42);
    expect(room.get(pages - 1), 42, "the last page");
    let (_, flags) = room.smaps(["Size"]);
    let has = |flag: &str| flags.split(' ').any(|known| known == flag);
    expect(["nr", "ac"].map(has), [true, false], "nr without ac");
}

fn main() {
    let read = || fs::read_to_string(POLICY).expect(POLICY);
    let pages = too_many();
    let previous = read();
    for (policy, answer) in [("0\n", Err(ENOMEM)), ("1\n", Ok(()))] {
        fs::write(POLICY, policy).expect("the policy");
        expect(read().as_str(), policy, "the policy");
        expect(asking(pages), [answer; 4], policy);
        without_promise(pages);
    }
    let refused = fs::write(POLICY, "3").map_err(|err| err.raw_os_error());
    expect(refused, Err(Some(EINVAL)), "a policy that is none");
    fs::write(POLICY, previous).expect("the old policy");
}
