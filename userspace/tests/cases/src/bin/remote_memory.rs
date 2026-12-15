//! Reading, writing and advising the memory of another process.

use std::ffi::c_int;

use cases::memory::{check, done, Region, MADV_DONTNEED, MAP_PRIVATE, MAP_SHARED, PAGE};
use cases::raw::{call, Sys, EFAULT, EINVAL, EPERM, ESRCH};
use cases::{fail, sys};

const MADV_WILLNEED: u64 = 3;
const MADV_COLD: u64 = 20;
const SIGKILL: c_int = 9;

/// Bytes of a process: where they are, and how many.
type Piece = (*mut u8, usize);

fn vectors(pieces: &[Piece]) -> Vec<[u64; 2]> {
    let vector = |(at, len): &Piece| [*at as u64, *len as u64];
    pieces.iter().map(vector).collect()
}

fn copy(sys: Sys, pid: i32, here: &[Piece], there: &[Piece]) -> Result<u64, i32> {
    let (here, there) = (vectors(here), vectors(there));
    let args = [
        pid as u64,
        here.as_ptr() as u64,
        here.len() as u64,
        there.as_ptr() as u64,
        there.len() as u64,
        0,
    ];
    call(sys, args)
}

fn read(pid: i32, here: &[Piece], there: &[Piece]) -> Result<u64, i32> {
    copy(Sys::process_vm_readv, pid, here, there)
}

fn write(pid: i32, here: &[Piece], there: &[Piece]) -> Result<u64, i32> {
    copy(Sys::process_vm_writev, pid, here, there)
}

/// A child that stays until it is killed.
fn sleeper() -> i32 {
    // SAFETY: waiting for a signal touches nothing.
    sys::spawn(|| loop {
        unsafe { sys::pause() };
    })
}

fn end(child: i32) {
    // SAFETY: the child is this test's.
    check("kill", done(unsafe { sys::kill(child, SIGKILL) }), Ok(()));
    sys::wait(child);
}

fn copies() {
    let memory = Region::anonymous(40, MAP_PRIVATE);
    memory.number();
    let child = sleeper();
    // The child has the old bytes, in pages it shares until someone writes.
    (0..memory.pages).for_each(|page| memory.set(page, 0xee));

    let mut bytes = vec![0u8; 3];
    let all = bytes.as_mut_ptr();
    let here = [(all, 1), (all.wrapping_add(1), 0), (all.wrapping_add(1), 2)];
    let there = [
        (memory.page(0), 1),
        (memory.page(4), 1),
        (memory.page(39), 1),
    ];
    check("pieces", read(child, &here, &there), Ok(3));
    check("of the child", &bytes[..], &[1, 5, 40][..]);

    let mut long = vec![0u8; memory.pages * PAGE - 100];
    let len = long.len();
    let here = [(long.as_mut_ptr(), len)];
    check(
        "a long piece",
        read(child, &here, &[(memory.page(0).wrapping_add(100), len)]),
        Ok(len as u64),
    );
    let firsts: Vec<u8> = long[PAGE - 100..].iter().step_by(PAGE).copied().collect();
    let wanted: Vec<u8> = (2..=40).collect();
    check("of the child", firsts, wanted);

    let mut word = *b"hello";
    let here = [(word.as_mut_ptr(), 5)];
    let across = memory.page(2).wrapping_sub(2);
    check("writing", write(child, &here, &[(across, 5)]), Ok(5));
    check("not to this process", memory.get(2), 0xee);
    let mut back = [0u8; 5];
    let here = [(back.as_mut_ptr(), 5)];
    check("reading back", read(child, &here, &[(across, 5)]), Ok(5));
    check("what was written", &back, b"hello");

    // It stops where either side does.
    let gone = Region::anonymous(3, MAP_PRIVATE);
    let holed = sys::spawn(|| {
        gone.number();
        gone.unmap(1..2);
        // SAFETY: as in `sleeper`.
        loop {
            unsafe { sys::pause() };
        }
    });
    let mut bytes = vec![0u8; 3 * PAGE];
    let here = [(bytes.as_mut_ptr(), 3 * PAGE)];
    let there = [(gone.page(0), 3 * PAGE)];
    // The child may not have come that far yet.
    while read(holed, &here, &there) == Ok(3 * PAGE as u64) {
        std::thread::yield_now();
    }
    check("up to a hole", read(holed, &here, &there), Ok(PAGE as u64));
    let beyond = [(gone.page(1), 8)];
    check("from a hole", read(holed, &here, &beyond), Err(EFAULT));
    check("into a hole", write(holed, &here, &beyond), Err(EFAULT));
    end(holed);

    check("nothing", read(child, &[], &there), Ok(0));
    end(child);
    let here = [(back.as_mut_ptr(), 5)];
    check("a process gone", read(child, &here, &there), Err(ESRCH));
    let flags = call(Sys::process_vm_readv, [child as u64, 0, 0, 0, 0, 1]);
    check("flags", flags, Err(EINVAL));
}

/// The memory of a process that the caller could not trace.
fn refused() {
    let memory = Region::anonymous(1, MAP_PRIVATE);
    // SAFETY: it takes nothing.
    let parent = unsafe { sys::getpid() };
    let child = sys::spawn(|| {
        let user = call(Sys::setresuid, [1000, 1000, 1000]);
        check("setresuid", user, Ok(0));
        let here = [(memory.page(0), 8)];
        check("as a user", read(parent, &here, &here), Err(EPERM));
        check("writing as one", write(parent, &here, &here), Err(EPERM));
        0
    });
    check("the user", sys::exit_code(sys::wait(child)), Some(0));
}

fn advice() {
    let advise = |fd: u64, pieces: &[Piece], advice: u64| {
        let vector = vectors(pieces);
        let args = [fd, vector.as_ptr() as u64, vector.len() as u64, advice, 0];
        call(Sys::process_madvise, args)
    };
    let pidfd = |pid: i32| {
        call(Sys::pidfd_open, [pid as u64, 0])
            .unwrap_or_else(|errno| fail(format!("pidfd_open: {errno}")))
    };
    let memory = Region::anonymous(4, MAP_SHARED);
    memory.number();
    let pieces = [(memory.page(0), PAGE), (memory.page(2), 2 * PAGE)];
    let child = sleeper();
    let there = pidfd(child);
    for harmless in [MADV_COLD, MADV_WILLNEED] {
        let taken = advise(there, &pieces, harmless);
        check("harmless advice", taken, Ok(3 * PAGE as u64));
    }
    let drop = advise(there, &pieces, MADV_DONTNEED as u64);
    check("what changes the memory", drop, Err(EINVAL));
    let odd = [(memory.page(0).wrapping_add(1), PAGE)];
    check("half a page", advise(there, &odd, MADV_COLD), Err(EINVAL));
    end(child);
    check(
        "a process gone",
        advise(there, &pieces, MADV_COLD),
        Err(ESRCH),
    );

    let own = Region::anonymous(2, MAP_PRIVATE);
    own.number();
    // SAFETY: it takes nothing.
    let here = pidfd(unsafe { sys::getpid() });
    let drop = advise(here, &[(own.page(1), PAGE)], MADV_DONTNEED as u64);
    check("any advice to oneself", drop, Ok(PAGE as u64));
    check("is taken", own.first_bytes(), vec![1, 0]);
}

fn main() {
    copies();
    refused();
    advice();
}
