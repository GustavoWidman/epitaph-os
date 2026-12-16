// standalone: Imports the cipher by a relative path.
//! The vDSO's `getrandom`, called the way glibc calls it: its state, that
//! it makes no system call, that its streams differ between threads and
//! after a fork, and what it leaves to the kernel.

use std::collections::HashSet;
use std::ffi::c_int;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;

use cases::identity::{expect, isolated, must};
use cases::raw::{call, Sys, EFAULT, EINVAL};
use cases::vgetrandom::{self, State, Vgetrandom};
use cases::{fail, sys};

/// The kernel's own ChaCha20, whose tests hold it to the published vectors.
#[path = "../../../../../crates/random/src/chacha.rs"]
mod chacha;

const PAGE: usize = 4096;

fn main() {
    let vdso = Vgetrandom::find().unwrap_or_else(|| fail("the vDSO has no getrandom"));
    describes_its_state(&vdso);
    every_length(&vdso);
    follows_the_cipher(&vdso);
    refusals(&vdso);
    threads(&vdso);
    forks(&vdso);
    signals(&vdso);
    reseeds(&vdso);
    keeps_registers(&vdso);
    without_a_system_call(&vdso);
}

/// A state's memory comes zeroed, so no bytes and no generation.
fn describes_its_state(vdso: &Vgetrandom) {
    expect(vdso.prot, 3, "the protection to map states with");
    expect(vdso.flags, 0x28, "the flags to map states with");
    if vdso.size == 0 || vdso.size > PAGE {
        fail(format!("a state of {} bytes", vdso.size));
    }
    // The reserved words are zero, whatever was there.
    let mut words = [u32::MAX; 16];
    expect(
        vdso.raw(0, 0, 0, words.as_mut_ptr() as u64, usize::MAX),
        0,
        "describing",
    );
    expect(
        words[3..].iter().all(|&word| word == 0),
        true,
        "the reserved words",
    );
}

/// The bytes asked for and no others, all different.
fn every_length(vdso: &Vgetrandom) {
    let mut state = vdso.state();
    let lengths = (0..1300).chain([4096, 10_000, (1 << 20) + 3]);
    for len in lengths {
        let mut bytes = vec![0xaa; len + 2];
        let inner = &mut bytes[1..=len];
        expect(vdso.fill(inner, 0, &mut state), len as i64, "its result");
        if len >= 48 {
            let distinct: HashSet<_> = inner.as_chunks::<16>().0.iter().collect();
            expect(
                distinct.len(),
                len / 16,
                &format!("the words of {len} bytes"),
            );
        }
        expect(
            (bytes[0], bytes[len + 1]),
            (0xaa, 0xaa),
            "around the buffer",
        );
    }
    // Short requests take a batch apart; none of it comes twice.
    let mut seen = HashSet::new();
    for len in (8..40).cycle().take(5000) {
        let mut bytes = vec![0; len];
        vdso.fill(&mut bytes, 0, &mut state);
        if !seen.insert(bytes[..8].to_vec()) {
            fail(format!("{bytes:x?} came twice"));
        }
    }
}

/// On Epitaph, whose states begin with a key and the rest of the pass that
/// made it: a request takes what is left of that, then passes from the
/// second on under the key, then the first, whose beginning is the next key.
fn follows_the_cipher(vdso: &Vgetrandom) {
    const KEY: usize = chacha::KEY;
    const PASS: usize = chacha::PASS;
    const TAKEN: usize = 50;
    if vdso.size != PASS + 16 {
        return;
    }
    let mut state = vdso.state();
    for whole in [0, 1, 3] {
        // The kernel may take a new key just then, but not time after time.
        let followed = (0..10).any(|_| {
            // Emptied, then begun.
            let left = PASS - KEY;
            vdso.fill(&mut vec![0; left], 0, &mut state);
            let used = vdso.fill(&mut [0; TAKEN], 0, &mut state);
            expect(used, TAKEN as i64, "the start of a batch");
            let before = state.bytes();
            let key: &[u8; KEY] = before[..KEY].try_into().unwrap();
            let next = usize::from(u16::from_ne_bytes([before[PASS + 8], before[PASS + 9]]));

            let mut stream = vec![0; (1 + whole) * PASS];
            chacha::stream(key, 0, &mut stream);
            let (first, passes) = stream.split_at(PASS);
            let want = [&before[next..PASS], passes, &first[KEY..KEY + 33]].concat();
            let mut got = vec![0; want.len()];
            vdso.fill(&mut got, 0, &mut state);
            let after = state.bytes();
            let wiped = after[KEY..KEY + 33].iter().all(|&byte| byte == 0);
            got == want && after[..KEY] == first[..KEY] && wiped
        });
        expect(
            followed,
            true,
            &format!("ChaCha20 with {whole} whole passes"),
        );
    }
}

/// What it does not do itself ends as the system call would.
fn refusals(vdso: &Vgetrandom) {
    let mut state = vdso.state();
    let mut bytes = [0u8; 64];
    let at = bytes.as_mut_ptr() as u64;
    let opaque = state.address();
    expect(
        vdso.raw(at, 64, 8, opaque, vdso.size),
        -i64::from(EINVAL),
        "flags",
    );
    expect(
        vdso.raw(8, 64, 8, opaque, vdso.size),
        -i64::from(EINVAL),
        "flags",
    );
    expect(
        vdso.raw(at, 64, 0, opaque, vdso.size + 1),
        64,
        "another size",
    );
    expect(vdso.raw(0, 0, 0, opaque, vdso.size), 0, "no bytes");
    let straddles = (opaque | (PAGE as u64 - 1)) - 7;
    expect(
        vdso.raw(at, 64, 0, straddles, vdso.size),
        -i64::from(EFAULT),
        "a state across two pages",
    );
    for flags in [1, 2, 4, 3, 5] {
        bytes.fill(0);
        expect(vdso.fill(&mut bytes, flags, &mut state), 64, "known flags");
        expect(bytes == [0; 64], false, "known flags");
    }
}

fn take(vdso: &Vgetrandom, state: &mut State) -> [u8; 16] {
    let mut bytes = [0; 16];
    expect(vdso.fill(&mut bytes, 0, state), 16, "16 bytes");
    bytes
}

/// Each with a state of its own, side by side in one page.
fn threads(vdso: &Vgetrandom) {
    let all: Vec<[u8; 16]> = thread::scope(|scope| {
        let threads: Vec<_> = vdso
            .states(4)
            .into_iter()
            .map(|mut state| {
                scope.spawn(move || {
                    let take = |_| take(vdso, &mut state);
                    (0..20_000).map(take).collect::<Vec<_>>()
                })
            })
            .collect();
        let done = threads
            .into_iter()
            .flat_map(|thread| thread.join().unwrap());
        done.collect()
    });
    let count = all.len();
    let distinct: HashSet<_> = all.into_iter().collect();
    expect(distinct.len(), count, "the requests of four threads");
}

/// A child finds its state empty and gets a key of its own.
fn forks(vdso: &Vgetrandom) {
    let mut state = vdso.state();
    take(vdso, &mut state);
    expect(
        state.bytes().iter().any(|&byte| byte != 0),
        true,
        "a used state",
    );
    let (read_end, write_end) = sys::pipe_pair();
    let child = sys::spawn(|| {
        let empty = state.bytes().iter().all(|&byte| byte == 0);
        expect(empty, true, "the state in a child is empty");
        // A grandchild's is too.
        let used = take(vdso, &mut state);
        isolated(|| {
            let empty = state.bytes().iter().all(|&byte| byte == 0);
            expect(empty, true, "the state in a grandchild is empty");
        });
        i32::from(sys::write_all(write_end, &used).is_err())
    });
    let ours: Vec<_> = (0..100).map(|_| take(vdso, &mut state).to_vec()).collect();
    expect(sys::wait(child), 0, "the child");
    // SAFETY: closes the parent's copy of the write end.
    unsafe { sys::close(write_end) };
    let theirs = sys::read_to_end(read_end).unwrap_or_default();
    expect(theirs.len(), 16, "what the child got");
    expect(ours.contains(&theirs), false, "a child repeats its parent");
}

const SIGALRM: c_int = 14;
static HANDLED: AtomicU32 = AtomicU32::new(0);
static mut SHARED: Option<(Vgetrandom, State)> = None;

/// Fills `bytes` from the state the main program uses too.
fn shared_fill(bytes: &mut [u8]) -> i64 {
    let shared = &raw mut SHARED;
    // SAFETY: one thread runs, and the vDSO lets a handler share its state.
    let (vdso, state) = unsafe { (*shared).as_mut() }.expect("set before");
    vdso.fill(bytes, 0, state)
}

/// May have interrupted a request on the state it uses.
extern "C" fn on_alarm(_signal: c_int) {
    let mut bytes = [0; 40];
    if shared_fill(&mut bytes) != 40 || bytes == [0; 40] {
        std::process::abort();
    }
    HANDLED.fetch_add(1, Ordering::Relaxed);
}

fn signals(vdso: &Vgetrandom) {
    isolated(|| {
        // SAFETY: no handler is installed yet.
        unsafe { SHARED = Some((*vdso, vdso.state())) };
        sys::set_handler(SIGALRM, on_alarm as extern "C" fn(c_int) as usize, 0);
        let timer = [0u64, 200, 0, 200];
        let start = [0, timer.as_ptr() as u64, 0];
        must(call(Sys::setitimer, start), "setitimer");
        let mut last = [0; 16];
        while HANDLED.load(Ordering::Relaxed) < 50 {
            let mut bytes = [0; 16];
            expect(shared_fill(&mut bytes), 16, "a request under signals");
            expect(bytes != last, true, "new bytes under signals");
            last = bytes;
        }
    });
}

/// The kernel moves on to another key, and the state follows.
fn reseeds(vdso: &Vgetrandom) {
    const RNDRESEEDCRNG: u64 = 0x5207;
    let mut state = vdso.state();
    take(vdso, &mut state);
    let device = File::open("/dev/urandom").unwrap_or_else(|err| fail(format!("{err}")));
    let mut seen = HashSet::new();
    for _ in 0..50 {
        let reseed = [device.as_raw_fd() as u64, RNDRESEEDCRNG, 0];
        must(call(Sys::ioctl, reseed), "RNDRESEEDCRNG");
        for _ in 0..3 {
            expect(seen.insert(take(vdso, &mut state)), true, "new bytes");
        }
    }
}

fn keeps_registers(vdso: &Vgetrandom) {
    let mut state = vdso.state();
    expect(vdso.keeps_registers(&mut state), true, "registers");
}

/// With `getrandom` refused by a filter it still works, for it makes the
/// call only for a first key and when the kernel takes a new one. That the
/// kernel does so just then happens, but not time after time.
fn without_a_system_call(vdso: &Vgetrandom) {
    let served = || {
        let child = sys::spawn(|| {
            let mut state = vdso.state();
            take(vdso, &mut state);
            vgetrandom::refuse_the_call();
            expect(call(Sys::getrandom, [0, 0, 0]), Err(EINVAL), "the call");
            let mut bytes = vec![0; 64 << 10];
            let short = (0..1000).all(|_| vdso.fill(&mut bytes[..16], 0, &mut state) == 16);
            let long = vdso.fill(&mut bytes, 0, &mut state) == 64 << 10;
            i32::from(!(short && long))
        });
        sys::wait(child) == 0
    };
    expect((0..10).any(|_| served()), true, "working without the call");
}
