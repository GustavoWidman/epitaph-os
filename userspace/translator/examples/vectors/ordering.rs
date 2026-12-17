//! Litmus tests. Two host threads execute generated code on distinct
//! states. Only the setup and collection of results have a barrier.

use super::{host, translate, Arch, Code, Exit, State, DATA, HOST};
use std::sync::Barrier;
use translate::Features;

const X: u64 = DATA as u64;
const Y: u64 = X + 128;

fn function(guest: Arch, bytes: &[u8], features: Features) -> Code {
    let block = translate(guest, HOST, features, 0, bytes).unwrap();
    assert_eq!(block.exit, Exit::Direct(bytes.len() as u64));
    Code::new(&block.code)
}

fn words(code: &[u32]) -> Vec<u8> {
    code.iter().flat_map(|w| w.to_le_bytes()).collect()
}

pub(super) fn check(rounds: usize) {
    run(rounds, Features::default());
    let features = host::features();
    if features.lse || features.rcpc {
        run(rounds, features)
    }
}

fn run(rounds: usize, features: Features) {
    // A 64-bit store and load at an odd address must take the barrier
    // path even on CPUs with naturally aligned RCpc instructions.
    let unaligned = function(Arch::X86, &[0x48, 0x89, 6, 0x48, 0x8b, 0x0e], features);
    let mut state = State::default();
    state.r[6] = X + 1;
    state.r[0] = 0x0102030405060708;
    // SAFETY: No worker has started. Both accesses fit in the test page.
    unsafe { unaligned.run(&mut state) }
    assert_eq!(state.r[1], state.r[0]);

    for guest in [Arch::X86, Arch::Arm] {
        // Publish a payload before its flag. The reader loads the flag
        // first. Arm uses STLR and LDAR for the flag.
        let (send, receive, buffer, add) = match guest {
            Arch::X86 => (
                vec![0x48, 0x89, 6, 0x48, 0x89, 2],
                vec![0x48, 0x8b, 2, 0x48, 0x8b, 0x0e],
                vec![0x48, 0x89, 6, 0x0f, 0xae, 0xf0, 0x48, 0x8b, 2],
                vec![0xf0, 0x48, 0x01, 6],
            ),
            Arch::Arm => (
                words(&[0xf90000c0, 0xc89ffc40]),
                words(&[0xc8dffc40, 0xf94000c1]),
                words(&[0xc89ffcc0, 0xc8dffc40]),
                words(&[0xf8e000df]),
            ),
        };
        let left = function(guest, &send, features);
        let right = function(guest, &receive, features);
        together(&left, &right, rounds, false);
        // Store buffering with a full fence (STLR then LDAR on Arm)
        // must not let both loads see the old value.
        let code = function(guest, &buffer, features);
        together(&code, &code, rounds, true);
        let add = function(guest, &add, features);
        clear();
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    let mut s = State::default();
                    s.r[0] = 1;
                    s.r[6] = X;
                    for _ in 0..rounds {
                        // SAFETY: Both guest sequences only perform an
                        // atomic increment at X. Each call owns its state.
                        unsafe { add.run(&mut s) }
                    }
                });
            }
        });
        // SAFETY: The workers have joined and the test page still exists.
        assert_eq!(unsafe { (X as *const u64).read() }, 2 * rounds as u64)
    }
}

fn clear() {
    // SAFETY: Both aligned words are in the reserved data page. The
    // workers are either absent or stopped at the start barrier.
    unsafe {
        (X as *mut u64).write(0);
        (Y as *mut u64).write(0)
    }
}

fn together(left: &Code, right: &Code, rounds: usize, buffer: bool) {
    let barrier = Barrier::new(2);
    std::thread::scope(|scope| {
        let worker = |code: &Code, first: bool| {
            let mut results = Vec::with_capacity(rounds);
            for _ in 0..rounds {
                let mut s = State::default();
                s.r[0] = 1;
                (s.r[6], s.r[2]) = if !first && buffer { (Y, X) } else { (X, Y) };
                if first {
                    clear()
                }
                barrier.wait();
                // SAFETY: The translated sequences touch only X and Y,
                // with native aligned loads and stores, and private states.
                unsafe { code.run(&mut s) }
                barrier.wait();
                results.push((s.r[0], s.r[1]));
            }
            results
        };
        let peer = scope.spawn(move || worker(right, false));
        let own = worker(left, true);
        for ((a, _), (b, c)) in own.into_iter().zip(peer.join().unwrap()) {
            if buffer {
                assert_ne!((a, b), (0, 0))
            } else {
                assert_ne!((b, c), (1, 0))
            }
        }
    });
}

#[cfg(test)]
mod litmus;
