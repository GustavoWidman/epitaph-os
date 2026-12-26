//! Litmus tests. Two host threads execute generated code on distinct
//! states. They block for each other only between batches of rounds.

use super::{host, translate, Arch, Code, Exit, State, DATA, HOST};
use std::sync::{
    atomic::{
        AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
    Barrier,
};
use translate::Features;

const X: u64 = DATA as u64;
const Y: u64 = X + 128;

#[derive(Clone, Copy)]
struct Mode {
    features: Features,
    linked: bool,
    fallback: bool,
}

struct Program {
    code: Code,
    linked: bool,
}

impl Program {
    unsafe fn run(&self, state: &mut State) {
        if self.linked {
            static LOOKUP: [[u64; 2]; 4096] = [[0; 2]; 4096];
            // SAFETY: only eager units with no patchable countdown are
            // copied here. Their ABI takes State and a read-only table.
            let enter: extern "C" fn(*mut State, *const [u64; 2]) -> usize =
                unsafe { std::mem::transmute(self.code.address) };
            assert_eq!(enter(state, LOOKUP.as_ptr()), 0);
        } else {
            // SAFETY: the caller supplies the memory accessed by the test.
            unsafe {
                self.code.run(state);
            }
        }
    }
}

fn function(guest: Arch, bytes: &[u8], mode: Mode) -> Program {
    let code = if mode.linked {
        let mut unit = translate::unit(guest, HOST, mode.features, 0, 0, |pc| {
            bytes.get(pc as usize..)
        })
        .unwrap();
        assert!(unit.stops.is_empty());
        if mode.fallback {
            // Install the precise replacements used after an alignment
            // fault, before any thread enters the test.
            for (offset, branch) in unit.alignment {
                unit.text.code[offset..offset + 4].copy_from_slice(&branch);
            }
        }
        Code::new(&unit.text.code)
    } else {
        let block = translate(guest, HOST, mode.features, 0, bytes).unwrap();
        assert_eq!(block.exit, Exit::Direct(bytes.len() as u64));
        Code::new(&block.code)
    };
    Program {
        code,
        linked: mode.linked,
    }
}

fn modes() -> Vec<Mode> {
    let full = host::features();
    let mut result = Vec::new();
    for linked in [false, true] {
        let mut add = |features| {
            result.push(Mode {
                features,
                linked,
                fallback: false,
            })
        };
        add(full);
        if full.lse || full.rcpc || full.flagm {
            add(Features::default());
            if linked {
                add(Features { lse: false, ..full });
                add(Features {
                    flagm: false,
                    ..full
                });
                add(Features {
                    rcpc2: false,
                    ..full
                });
                add(Features {
                    rcpc: false,
                    rcpc2: false,
                    ..full
                });
                result.push(Mode {
                    features: full,
                    linked,
                    fallback: true,
                });
            }
        }
    }
    result
}

fn words(code: &[u32]) -> Vec<u8> {
    code.iter().flat_map(|w| w.to_le_bytes()).collect()
}

pub(super) fn check(rounds: usize) {
    for mode in modes() {
        run(rounds, mode);
    }
    // Grouped private accesses have no concurrent observer. Check both
    // words after the pair of stores and pair of loads.
    let mode = Mode {
        features: Features {
            private_memory: true,
            ..host::features()
        },
        linked: true,
        fallback: false,
    };
    let pairs = function(
        Arch::X86,
        &[
            0x48, 0x89, 6, 0x48, 0x89, 0x56, 8, 0x48, 0x8b, 0x0e, 0x48, 0x8b, 0x5e, 8,
        ],
        mode,
    );
    let mut state = State::default();
    state.r[6] = X;
    state.r[0] = 7;
    state.r[2] = 19;
    // SAFETY: the workers have joined and X has two writable words.
    unsafe {
        pairs.run(&mut state);
    }
    assert_eq!((state.r[1], state.r[3]), (7, 19));
    for private in [false, true] {
        for mut mode in modes() {
            mode.features.private_memory = private;
            scalars(mode);
        }
    }
}

/// Scalar moves copy the bits of any value, clear the rest of the register
/// only when they load it, and need no alignment.
fn scalars(mode: Mode) {
    let code = function(
        Arch::X86,
        &[
            0xf2, 0x0f, 0x10, 0x4e, 8, // MOVSD XMM1,[RSI+8]
            0xf2, 0x0f, 0x10, 0x14, 0xfe, // MOVSD XMM2,[RSI+RDI*8]
            0xf3, 0x0f, 0x7e, 0x5e, 8, // MOVQ XMM3,[RSI+8]
            0xf3, 0x0f, 0x10, 0x24, 0xbe, // MOVSS XMM4,[RSI+RDI*4]
            0xf2, 0x0f, 0x10, 0xea, // MOVSD XMM5,XMM2
            0x0f, 0x12, 0x76, 8, // MOVLPS XMM6,[RSI+8]
            0xf2, 0x0f, 0x11, 0x4e, 32, // MOVSD [RSI+32],XMM1
            0xf3, 0x0f, 0x11, 0x4e, 40, // MOVSS [RSI+40],XMM1
            0x66, 0x0f, 0xd6, 0x5e, 48, // MOVQ [RSI+48],XMM3
        ],
        mode,
    );
    // An ordered access that is not aligned needs its replacement here, as
    // no handler puts it in.
    let ordered = mode.features.rcpc && !mode.features.private_memory && mode.linked;
    let offsets: &[u64] = if ordered && !mode.fallback {
        &[0]
    } else {
        &[0, 1, 7, 13, 60]
    };
    const OLD: u64 = 0x5555_5555_5555_5555;
    // Signaling and quiet NaNs, a subnormal number and a plain one.
    for value in [
        0x7ff0_0000_7f80_0001,
        0xfff8_0000_ffc0_1234,
        0x0000_0000_0000_0001,
        0x3ff0_0000_3f80_0000,
    ] {
        for &offset in offsets {
            let at = X + offset;
            let mut state = State::default();
            state.r[6] = at;
            state.r[7] = 1;
            state.v = [[OLD, !OLD]; 32];
            let slot = |n: u64| (at + 8 * n) as *mut u64;
            // SAFETY: all eight words fit in the test page, and no other
            // thread uses it.
            let stored = unsafe {
                for n in 0..8 {
                    slot(n).write_unaligned(if n == 1 { value } else { OLD });
                }
                slot(0).write_unaligned(value << 32 | OLD >> 32);
                code.run(&mut state);
                [3, 4, 5, 6, 7].map(|n| slot(n).read_unaligned())
            };
            let low = value & 0xffff_ffff;
            assert_eq!(
                state.v[..7],
                [
                    [OLD, !OLD],
                    [value, 0],
                    [value, 0],
                    [value, 0],
                    [low, 0],
                    [value, !OLD],
                    [value, !OLD],
                ],
                "{value:x} at {offset}, private {}",
                mode.features.private_memory
            );
            let short = OLD & !0xffff_ffff | low;
            assert_eq!(
                stored,
                [OLD, value, short, value, OLD],
                "{value:x} at {offset}"
            );
        }
    }
    clear();
}

fn run(rounds: usize, features: Mode) {
    // A 64-bit store and load at an odd address must take the barrier
    // path even on CPUs with naturally aligned RCpc instructions.
    let unaligned = function(
        Arch::X86,
        &[0x48, 0x89, 6, 0x48, 0x8b, 0x0e],
        Mode {
            fallback: true,
            ..features
        },
    );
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
        Litmus::Passing.check([&left, &right], rounds);
        if guest == Arch::X86 {
            // The same through vector registers.
            let send = [
                0x66, 0x48, 0x0f, 0x6e, 0xc0, // MOVQ XMM0,RAX
                0xf2, 0x0f, 0x11, 6, // MOVSD [RSI],XMM0
                0xf2, 0x0f, 0x11, 2, // MOVSD [RDX],XMM0
            ];
            let receive = [
                0xf2, 0x0f, 0x10, 2, // MOVSD XMM0,[RDX]
                0xf2, 0x0f, 0x10, 0x0e, // MOVSD XMM1,[RSI]
                0x66, 0x48, 0x0f, 0x7e, 0xc0, // MOVQ RAX,XMM0
                0x66, 0x48, 0x0f, 0x7e, 0xc9, // MOVQ RCX,XMM1
            ];
            let left = function(guest, &send, features);
            let right = function(guest, &receive, features);
            Litmus::Passing.check([&left, &right], rounds);
        }
        let code = function(guest, &buffer, features);
        Litmus::Buffering.check([&code, &code], rounds);
        let add = function(guest, &add, features);
        let lost = lost(&add, rounds);
        assert_eq!(lost, 0, "of {} additions", 2 * rounds);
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

/// After so many rounds the two threads wait for each other, if one was left
/// behind.
const BATCH: usize = 256;
/// How often a thread looks for the other one before a round.
const PATIENCE: usize = 1000;

/// A word on a cache line of its own.
#[repr(align(128))]
#[derive(Default)]
struct Word(AtomicU64);

/// What two threads do with the words X and Y at the same time.
#[derive(Clone, Copy, Debug)]
enum Litmus {
    /// One stores X and then Y, the other one loads Y and then X. It must not
    /// see the new Y and the old X.
    Passing,
    /// Each stores one word and loads the other, with a full fence between
    /// (STLR then LDAR on Arm). They must not both see the old value.
    Buffering,
}

impl Litmus {
    fn check(self, codes: [&Program; 2], rounds: usize) {
        let count = self.forbidden(codes, rounds);
        assert_eq!(count, 0, "{self:?}: forbidden in {count} of {rounds}");
    }

    /// Counts the rounds with an outcome that is forbidden.
    ///
    /// The threads meet before each round without a system call: one that has to
    /// be woken comes when the other one is long through. Each round has words of
    /// its own, so none waits after it. If the machine has no CPU for one of
    /// them, the other one does the rest of the batch alone.
    fn forbidden(self, codes: [&Program; 2], rounds: usize) -> usize {
        let words: Vec<[Word; 2]> = (0..rounds).map(|_| Default::default()).collect();
        let (barrier, arrived) = (Barrier::new(2), <[Word; 2]>::default());
        let worker = |side: usize| {
            let mut state = State::default();
            let mut loaded = Vec::with_capacity(rounds);
            let mut meets = true;
            for (round, [x, y]) in words.iter().enumerate() {
                if round % BATCH == 0 {
                    barrier.wait();
                    meets = true;
                }
                // The word that this side comes to last is in its cache already.
                // Without anything that orders the two accesses the last one is
                // then often done first.
                let last = match (self, side) {
                    (Litmus::Passing, 0) => {
                        y.0.store(0, Relaxed);
                        y
                    }
                    (Litmus::Buffering, 0) => y,
                    _ => x,
                };
                std::hint::black_box(last.0.load(Relaxed));
                let [x, y] = [x, y].map(|word| word.0.as_ptr() as u64);
                (state.r[6], state.r[2]) = match (self, side) {
                    (Litmus::Buffering, 1) => (y, x),
                    _ => (x, y),
                };
                (state.r[0], state.r[1]) = (1, 0);
                arrived[side].0.store(round as u64 + 1, Release);
                meets = meets
                    && (0..PATIENCE).any(|_| {
                        std::hint::spin_loop();
                        arrived[1 - side].0.load(Acquire) > round as u64
                    });
                // SAFETY: The translated sequences touch only the two words of
                // this round, with native aligned atomic accesses, and private
                // states.
                unsafe { codes[side].run(&mut state) }
                loaded.push([state.r[0], state.r[1]]);
            }
            loaded
        };
        let [left, right] = std::thread::scope(|scope| {
            let peer = scope.spawn(|| worker(1));
            [worker(0), peer.join().unwrap()]
        });
        let is_forbidden = |(left, right): &([u64; 2], [u64; 2])| match self {
            Litmus::Passing => *right == [1, 0],
            Litmus::Buffering => left[0] == 0 && right[0] == 0,
        };
        left.into_iter().zip(right).filter(is_forbidden).count()
    }
}

/// Has two threads run `add`, which adds one to a word, `rounds` times each,
/// and returns how many of the additions are missing.
fn lost(add: &Program, rounds: usize) -> usize {
    let (sum, start) = (Word::default(), Barrier::new(2));
    let worker = || {
        let mut state = State::default();
        state.r[0] = 1;
        state.r[6] = sum.0.as_ptr() as u64;
        // One alone would be through before the other one exists.
        start.wait();
        for _ in 0..rounds {
            // SAFETY: The guest sequence only adds to the word, which outlives
            // the threads. Each thread owns its state.
            unsafe { add.run(&mut state) }
        }
    };
    std::thread::scope(|scope| {
        scope.spawn(worker);
        worker();
    });
    2 * rounds - sum.0.load(Relaxed) as usize
}

#[cfg(test)]
mod litmus;
