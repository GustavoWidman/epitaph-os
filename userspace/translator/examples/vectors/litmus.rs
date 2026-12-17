//! Run the x86 sequences on host cores. Per-worker mailboxes delimit
//! rounds without adding synchronization between the accesses under test.
use super::{function, modes, Arch, Mode, Program, State};
use std::sync::atomic::{
    AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};

#[derive(Debug, Clone, Copy)]
enum Test {
    StoreBuffering,
    MessagePassing,
    LoadBuffering,
    IndependentReads,
}
#[derive(Debug, Clone, Copy, PartialEq)]
enum Barrier {
    Plain,
    Fenced,
    Locked,
}

#[repr(align(128))]
#[derive(Default)]
struct Line(AtomicU64);

impl Test {
    fn programs(self, barrier: Barrier, mode: Mode) -> Vec<Program> {
        // RSI and RDX point to X and Y, exchanged on the other side.
        // RDI points at a different line for each worker, so the locked
        // operations themselves never transfer data between workers.
        const STORE_X: &[u8] = &[0x48, 0x89, 0x06]; // MOV [RSI],RAX
        const STORE_Y: &[u8] = &[0x48, 0x89, 0x02];
        const READ_X: &[u8] = &[0x48, 0x8b, 0x0e]; // MOV RCX,[RSI]
        const READ_Y: &[u8] = &[0x48, 0x8b, 0x02]; // MOV RAX,[RDX]
        let fence: &[u8] = match barrier {
            Barrier::Plain => &[],
            Barrier::Fenced => &[0x0f, 0xae, 0xf0], // MFENCE
            Barrier::Locked => &[0xf0, 0x48, 0x83, 0x07, 0], // LOCK ADD [RDI],0
        };
        let pair = |a: &[u8], b: &[u8]| function(Arch::X86, &[a, fence, b].concat(), mode);
        match self {
            Self::StoreBuffering => vec![pair(STORE_X, READ_Y), pair(STORE_X, READ_Y)],
            Self::LoadBuffering => vec![pair(READ_X, STORE_Y), pair(READ_X, STORE_Y)],
            Self::MessagePassing => vec![pair(STORE_X, STORE_Y), pair(READ_Y, READ_X)],
            Self::IndependentReads => vec![
                pair(STORE_X, &[]),
                pair(STORE_X, &[]),
                pair(READ_Y, READ_X),
                pair(READ_Y, READ_X),
            ],
        }
    }

    fn check(self, barrier: Barrier, rounds: u64, mode: Mode) -> u64 {
        let code = self.programs(barrier, mode);
        let (x, y, start) = (Line::default(), Line::default(), Line::default());
        let results: [Line; 4] = Default::default();
        let mut observed = 0;
        std::thread::scope(|scope| {
            for (i, (program, out)) in code.iter().zip(&results).enumerate() {
                let (mut a, mut b) = (x.0.as_ptr() as u64, y.0.as_ptr() as u64);
                if i % 2 == 1 && !matches!(self, Self::MessagePassing) {
                    std::mem::swap(&mut a, &mut b);
                }
                let start = &start.0;
                scope.spawn(move || {
                    let scratch = Line::default();
                    let mut s = State::default();
                    s.r[6] = a;
                    s.r[2] = b;
                    s.r[7] = scratch.0.as_ptr() as u64;
                    for round in 1..=rounds {
                        s.r[0] = 1;
                        s.r[1] = 0;
                        while start.load(Acquire) != round {
                            std::hint::spin_loop()
                        }
                        // SAFETY: all guest pointers are live aligned words.
                        // Each worker owns its State and executes only native
                        // atomic-width accesses to the two shared words.
                        unsafe { program.run(&mut s) }
                        out.0.store((round << 2) | (s.r[1] << 1) | s.r[0], Release);
                    }
                });
            }
            for round in 1..=rounds {
                x.0.store(0, Relaxed);
                y.0.store(0, Relaxed);
                start.0.store(round, Release);
                let mut r = [0; 4];
                for (value, result) in r.iter_mut().zip(&results[..code.len()]) {
                    loop {
                        let report = result.0.load(Acquire);
                        if report >> 2 == round {
                            *value = report & 3;
                            break;
                        }
                        std::hint::spin_loop();
                    }
                }
                // A zero in both loads is legal only for plain store buffering.
                let pattern = match self {
                    Self::StoreBuffering => r[0] == 0 && r[1] == 0,
                    Self::LoadBuffering => r[0] == 3 && r[1] == 3,
                    Self::MessagePassing => r[1] == 1,
                    Self::IndependentReads => r[2] == 1 && r[3] == 1,
                };
                observed += u64::from(pattern);
            }
        });
        println!("{self:?} {barrier:?}: {observed} in {rounds}");
        if !matches!(self, Self::StoreBuffering) || barrier != Barrier::Plain {
            assert_eq!(observed, 0, "{self:?} {barrier:?}");
        }
        observed
    }
}

#[test]
fn x86_ordering() {
    let rounds = std::env::var("EPITAPH_LITMUS_ROUNDS").map_or(1000, |n| n.parse().unwrap());
    let mut observed = 0;
    for mode in modes() {
        for test in [
            Test::StoreBuffering,
            Test::MessagePassing,
            Test::LoadBuffering,
            Test::IndependentReads,
        ] {
            for barrier in [Barrier::Plain, Barrier::Fenced, Barrier::Locked] {
                observed += test.check(barrier, rounds, mode);
            }
        }
    }
    // A long stress run must distinguish ordinary store buffering from
    // the forbidden outcomes. A short smoke run can miss it by chance.
    if rounds >= 100_000 {
        assert!(observed > 0, "no plain store buffering observed");
    }
}
