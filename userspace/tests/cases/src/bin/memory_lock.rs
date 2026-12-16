// standalone: Declares setrlimit with different Rust types from other tests.
//! `mlock` and its kin: what they lock, what limits them, and what `/proc`
//! says of it.

use std::ffi::{c_int, c_void};

use cases::memory::*;
use cases::{fail, sys};

const MLOCK_ONFAULT: u32 = 1;
const MCL_CURRENT: c_int = 1;
const MCL_FUTURE: c_int = 2;
const MCL_ONFAULT: c_int = 4;
const MADV_DODUMP: c_int = 17;
const MAP_DROPPABLE: c_int = 0x08;
const MAP_LOCKED: c_int = 0x2000;
const MAP_POPULATE: c_int = 0x8000;
const RLIMIT_MEMLOCK: c_int = 8;
const MS_INVALIDATE: c_int = 2;
const EBUSY: i32 = 16;

extern "C" {
    fn mlock(addr: *const c_void, len: usize) -> c_int;
    fn mlock2(addr: *const c_void, len: usize, flags: u32) -> c_int;
    fn munlock(addr: *const c_void, len: usize) -> c_int;
    fn mlockall(flags: c_int) -> c_int;
    fn munlockall() -> c_int;
    fn msync(addr: *mut c_void, len: usize, flags: c_int) -> c_int;
    fn setrlimit(resource: c_int, limit: *const [u64; 2]) -> c_int;
    fn setresuid(real: u32, effective: u32, saved: u32) -> c_int;
}

fn lock(memory: &Region, pages: usize) -> Result<(), i32> {
    // SAFETY: locking changes no contents.
    done(unsafe { mlock(memory.at.cast(), pages * PAGE) })
}

fn unlock(memory: &Region, pages: usize) -> Result<(), i32> {
    // SAFETY: as in `lock`.
    done(unsafe { munlock(memory.at.cast(), pages * PAGE) })
}

fn lock_all(flags: c_int) -> Result<(), i32> {
    // SAFETY: as in `lock`.
    done(unsafe { mlockall(flags) })
}

fn unlock_all() {
    // SAFETY: as in `lock`.
    check("munlockall", done(unsafe { munlockall() }), Ok(()));
}

fn locked() -> u64 {
    kib("status", "VmLck")
}

/// Whether the mapping of `memory` is locked. Counting it all would count
/// what the heap takes meanwhile, too.
fn is_locked(memory: &Region) -> bool {
    let (_, flags) = memory.smaps(["Locked"]);
    flags.split(' ').any(|flag| flag == "lo")
}

fn set_limit(bytes: u64) {
    // SAFETY: the limit is two numbers.
    let result = unsafe { setrlimit(RLIMIT_MEMLOCK, &[bytes, bytes]) };
    check("setrlimit", done(result), Ok(()));
}

/// New memory that joins no mapping next to it: it is shared.
fn apart(pages: usize) -> Region {
    Region::anonymous(pages, MAP_SHARED)
}

fn locking() {
    let memory = Region::anonymous(4, MAP_PRIVATE);
    check("at first", locked(), 0);
    check("mlock", lock(&memory, 2), Ok(()));
    check("two pages", locked(), 8);
    let there = vec![true, true, false, false];
    check("they came in", memory.resident(), Ok(there));
    check("again, and more", lock(&memory, 3), Ok(()));
    check("three pages", locked(), 12);
    let dropped = memory.advise(0..1, MADV_DONTNEED);
    check("dropping a locked page", dropped, Err(EINVAL));
    // SAFETY: the memory is this test's.
    let synced = unsafe { msync(memory.at.cast(), PAGE, MS_INVALIDATE) };
    check("invalidating one", done(synced), Err(EBUSY));
    let child = sys::spawn(|| c_int::from(locked() != 0));
    let status = sys::exit_code(sys::wait(child));
    check("a child has none locked", status, Some(0));
    check("munlock", unlock(&memory, 4), Ok(()));
    check("at last", locked(), 0);

    // From within one page into the next.
    // SAFETY: as in `lock`.
    let inner = unsafe { mlock(memory.at.wrapping_add(PAGE - 1).cast(), 2) };
    check("a few bytes", done(inner), Ok(()));
    check("take two pages", locked(), 8);
    check("munlock", unlock(&memory, 4), Ok(()));

    // SAFETY: as in `lock`.
    let later = unsafe { mlock2(memory.page(3).cast(), PAGE, MLOCK_ONFAULT) };
    check("mlock2", done(later), Ok(()));
    check("a locked page", locked(), 4);
    let third = memory.resident().map(|pages| pages[3]);
    check("not there yet", third, Ok(false));
    // SAFETY: as in `lock`.
    let odd = unsafe { mlock2(memory.page(3).cast(), PAGE, 2) };
    check("unknown flags", done(odd), Err(EINVAL));

    memory.protect(2..3, PROT_NONE);
    check("no access", lock(&memory, 4), Err(ENOMEM));
    memory.unmap(2..3);
    check("a hole", lock(&memory, 4), Err(ENOMEM));
    unlock_all();
}

fn everything() {
    check("no flags", lock_all(0), Err(EINVAL));
    check("only a mode", lock_all(MCL_ONFAULT), Err(EINVAL));
    check("unknown flags", lock_all(8), Err(EINVAL));
    let old = apart(1);
    check("what comes later", lock_all(MCL_FUTURE), Ok(()));
    let memory = apart(3);
    check("old memory", is_locked(&old), false);
    check("new memory", is_locked(&memory), true);
    check("is there", memory.resident(), Ok(vec![true; 3]));
    check("later on use", lock_all(MCL_FUTURE | MCL_ONFAULT), Ok(()));
    let lazy = apart(3);
    check("is not", lazy.resident(), Ok(vec![false; 3]));
    unlock_all();
    check("all unlocked", locked(), 0);
    check("what is there", lock_all(MCL_CURRENT), Ok(()));
    check("came in", lazy.resident(), Ok(vec![true; 3]));
    unlock_all();

    for (flag, kept) in [(MAP_POPULATE, false), (MAP_LOCKED, true)] {
        let memory = Region::map(2, PROT_RW, flag | MAP_SHARED | MAP_ANONYMOUS, -1);
        let ready = memory.map(|memory| (memory.resident(), is_locked(&memory)));
        check("ready memory", ready, Ok((Ok(vec![true; 2]), kept)));
    }
}

/// Memory that the kernel may take at any time cannot be made to stay.
fn droppable() {
    let flags = MAP_DROPPABLE | MAP_ANONYMOUS;
    let map = || match Region::map(2, PROT_RW, flags, -1) {
        Ok(memory) => memory,
        Err(errno) => fail(format!("droppable memory: {errno}")),
    };
    let memory = map();
    let (_, shown) = memory.smaps(["Locked"]);
    check(
        "its flags",
        shown.contains("wf dd") || shown.contains("dd wf"),
        true,
    );
    check("mlock", lock(&memory, 2), Ok(()));
    check("droppable memory", is_locked(&memory), false);
    check("dumping it", memory.advise(0..2, MADV_DODUMP), Err(EINVAL));
    check("what comes later", lock_all(MCL_FUTURE), Ok(()));
    check("new droppable memory", is_locked(&map()), false);
    unlock_all();
}

/// What a user without privileges may lock. Runs last, as it gives them up.
fn limits() {
    let memory = Region::anonymous(4, MAP_PRIVATE);
    set_limit(2 * PAGE as u64);
    check("past the limit as root", lock(&memory, 3), Ok(()));
    unlock_all();
    // SAFETY: it takes numbers alone.
    check(
        "setresuid",
        done(unsafe { setresuid(1000, 1000, 1000) }),
        Ok(()),
    );
    check("past the limit", lock(&memory, 3), Err(ENOMEM));
    check("within the limit", lock(&memory, 2), Ok(()));
    check("the same again", lock(&memory, 2), Ok(()));
    let more = Region::map(1, PROT_RW, MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, -1);
    check("one more, mapped", more.err(), Some(EAGAIN));
    check("all there is", lock_all(MCL_CURRENT), Err(ENOMEM));
    unlock_all();
    set_limit(0);
    check("with no limit at all", lock(&memory, 1), Err(EPERM));
    check("everything", lock_all(MCL_FUTURE), Err(EPERM));
}

fn main() {
    locking();
    everything();
    droppable();
    limits();
}
