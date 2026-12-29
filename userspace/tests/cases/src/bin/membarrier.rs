//! `membarrier`: what it takes, and that the barrier it raises on the other
//! threads' CPUs spares them one of their own.

use std::sync::atomic::{compiler_fence, AtomicU32, Ordering};
use std::thread;

use cases::memory::check;
use cases::raw::{call, Sys, EINVAL, EPERM};
use cases::{cpu, fail, sys};

const QUERY: u64 = 0;
const GLOBAL: u64 = 1;
const GLOBAL_EXPEDITED: u64 = 1 << 1;
const REGISTER_GLOBAL_EXPEDITED: u64 = 1 << 2;
const PRIVATE_EXPEDITED: u64 = 1 << 3;
const REGISTER_PRIVATE_EXPEDITED: u64 = 1 << 4;
const PRIVATE_EXPEDITED_SYNC_CORE: u64 = 1 << 5;
const REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: u64 = 1 << 6;
const PRIVATE_EXPEDITED_RSEQ: u64 = 1 << 7;
const REGISTER_PRIVATE_EXPEDITED_RSEQ: u64 = 1 << 8;
const GET_REGISTRATIONS: u64 = 1 << 9;
/// The flag that says that the third argument is a CPU.
const FLAG_CPU: u64 = 1;

const ROUNDS: u32 = 20_000;

fn membarrier(command: u64) -> Result<u64, i32> {
    call(Sys::membarrier, [command, 0, 0])
}

fn commands() {
    let known = membarrier(QUERY).unwrap_or_else(|errno| fail(format!("query: {errno}")));
    let wanted = GLOBAL
        | GLOBAL_EXPEDITED
        | REGISTER_GLOBAL_EXPEDITED
        | PRIVATE_EXPEDITED
        | REGISTER_PRIVATE_EXPEDITED
        | PRIVATE_EXPEDITED_SYNC_CORE
        | REGISTER_PRIVATE_EXPEDITED_SYNC_CORE
        | PRIVATE_EXPEDITED_RSEQ
        | REGISTER_PRIVATE_EXPEDITED_RSEQ
        | GET_REGISTRATIONS;
    check("the commands it knows", known & wanted, wanted);
    check("two at once", membarrier(3), Err(EINVAL));
    for (command, flags) in [
        (GLOBAL, 8),
        (PRIVATE_EXPEDITED, FLAG_CPU),
        (PRIVATE_EXPEDITED_RSEQ, FLAG_CPU | 2),
    ] {
        let flags = call(Sys::membarrier, [command, flags, 0]);
        check("flags", flags, Err(EINVAL));
    }

    check("at first", membarrier(GET_REGISTRATIONS), Ok(0));
    for special in [
        REGISTER_PRIVATE_EXPEDITED_SYNC_CORE,
        REGISTER_PRIVATE_EXPEDITED_RSEQ,
    ] {
        let child = sys::spawn(|| {
            check("registering", membarrier(special), Ok(0));
            let shown = Ok(special | REGISTER_PRIVATE_EXPEDITED);
            check("a special one", membarrier(GET_REGISTRATIONS), shown);
            check("a plain one", membarrier(PRIVATE_EXPEDITED), Err(EPERM));
            0
        });
        let status = sys::exit_code(sys::wait(child));
        check("a child with a special one", status, Some(0));
    }
    for (command, register) in [
        (PRIVATE_EXPEDITED, REGISTER_PRIVATE_EXPEDITED),
        (
            PRIVATE_EXPEDITED_SYNC_CORE,
            REGISTER_PRIVATE_EXPEDITED_SYNC_CORE,
        ),
        (PRIVATE_EXPEDITED_RSEQ, REGISTER_PRIVATE_EXPEDITED_RSEQ),
    ] {
        check("unregistered", membarrier(command), Err(EPERM));
        check("registering", membarrier(register), Ok(0));
        check("registered", membarrier(command), Ok(0));
    }
    for cpu in [0, 1 << 20, u64::MAX] {
        let one = call(Sys::membarrier, [PRIVATE_EXPEDITED_RSEQ, FLAG_CPU, cpu]);
        check("for one CPU", one, Ok(0));
    }
    check("for everyone", membarrier(GLOBAL_EXPEDITED), Ok(0));
    check("registering", membarrier(REGISTER_GLOBAL_EXPEDITED), Ok(0));
    let all = REGISTER_GLOBAL_EXPEDITED
        | REGISTER_PRIVATE_EXPEDITED
        | REGISTER_PRIVATE_EXPEDITED_SYNC_CORE
        | REGISTER_PRIVATE_EXPEDITED_RSEQ;
    check("at last", membarrier(GET_REGISTRATIONS), Ok(all));
    let child = sys::spawn(|| i32::from(membarrier(GET_REGISTRATIONS) != Ok(all)));
    let status = sys::exit_code(sys::wait(child));
    check("a forked child's", status, Some(0));
}

/// A word in a cache line of its own.
#[repr(align(256))]
struct Apart(AtomicU32);

/// Two threads each store to a word of their own and load the other's. With
/// a barrier between the two on both sides, one of them sees the other's
/// store. The fast side leaves its barrier to the slow side's call. A system
/// call alone often takes longer than a store stays unseen, so this rather
/// shows what the calls are for, many times at once, than finds one that
/// does nothing.
fn one_side_pays(command: u64, cpus: &[usize]) {
    static WORDS: [Apart; 2] = [const { Apart(AtomicU32::new(0)) }; 2];
    static SEEN: Apart = Apart(AtomicU32::new(0));
    /// How often each side has come to a point where it waits for the other.
    static ARRIVED: [Apart; 2] = [const { Apart(AtomicU32::new(0)) }; 2];
    let meet = |side: usize, step: u32| {
        ARRIVED[side].0.store(step, Ordering::Release);
        while ARRIVED[1 - side].0.load(Ordering::Acquire) < step {
            std::hint::spin_loop();
        }
    };
    for word in &ARRIVED {
        word.0.store(0, Ordering::Relaxed);
    }
    thread::scope(|scope| {
        scope.spawn(|| {
            cpu::pin(cpus[1]);
            for round in 0..ROUNDS {
                meet(0, 3 * round + 1);
                WORDS[0].0.store(1, Ordering::Relaxed);
                compiler_fence(Ordering::SeqCst);
                let seen = WORDS[1].0.load(Ordering::Relaxed);
                SEEN.0.store(seen, Ordering::Relaxed);
                meet(0, 3 * round + 2);
                meet(0, 3 * round + 3);
            }
        });
        cpu::pin(cpus[0]);
        for round in 0..ROUNDS {
            meet(1, 3 * round + 1);
            WORDS[1].0.store(1, Ordering::Relaxed);
            let result = membarrier(command);
            let seen = WORDS[0].0.load(Ordering::Relaxed);
            meet(1, 3 * round + 2);
            if result != Ok(0) || seen | SEEN.0.load(Ordering::Relaxed) == 0 {
                fail(format!(
                    "command {command}, round {round}: neither saw the other, after {result:?}"
                ));
            }
            for word in &WORDS {
                word.0.store(0, Ordering::Relaxed);
            }
            meet(1, 3 * round + 3);
        }
    });
}

fn main() {
    commands();
    let cpus = cpu::usable();
    if cpus.len() < 2 {
        return;
    }
    for command in [PRIVATE_EXPEDITED, PRIVATE_EXPEDITED_SYNC_CORE] {
        one_side_pays(command, &cpus);
    }
}
