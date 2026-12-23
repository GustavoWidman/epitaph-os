//! The word that `CLONE_CHILD_CLEARTID` names is cleared once as a thread
//! ends. Where it is a lock that the thread holds until its end, as musl has
//! one, a thread on another CPU that takes it at that moment keeps it.

use std::arch::asm;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::{cpu, fail};

const CLONE_VM: u64 = 0x100;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SYSVSEM: u64 = 0x4_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;

/// What the word says: the thread that ends clears it.
const FREE: u32 = 0;
const HELD: u32 = 1;
const TAKEN: u32 = 2;
const DONE: u32 = 3;

/// How long threads end.
const WHILE: Duration = Duration::from_secs(2);
/// How many looks a thread that took the word has at it.
const LOOKS: u32 = 2000;

/// In a cache line that nothing else is in.
#[repr(align(128))]
struct Word(AtomicU32);

/// Starts a thread that ends at once, for which the kernel clears `word`.
fn start_ending(word: &'static AtomicU32) -> i64 {
    let flags = CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_THREAD
        | CLONE_SYSVSEM
        | CLONE_CHILD_CLEARTID;
    let result: i64;
    // SAFETY: the new thread has the stack of its maker, which it does not
    // touch: it makes one call, `exit`.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!(
            "syscall",
            "test rax, rax",
            "jnz 2f",
            "mov eax, 60",
            "xor edi, edi",
            "syscall",
            "2:",
            inlateout("rax") 56i64 => result,
            inlateout("rdi") flags => _,
            in("rsi") 0u64,
            in("rdx") 0u64,
            in("r10") word.as_ptr(),
            in("r8") 0u64,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    // SAFETY: as above.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!(
            "svc #0",
            "cbnz x0, 2f",
            "mov x8, #93",
            "svc #0",
            "2:",
            inlateout("x0") flags => result,
            in("x1") 0u64,
            in("x2") 0u64,
            in("x3") 0u64,
            in("x4") word.as_ptr(),
            inlateout("x8") 220u64 => _,
        );
    }
    result
}

/// Has threads end one after the other until the time is up, each of which
/// holds `word`, and says how many did.
fn end_threads(word: &'static AtomicU32) -> u32 {
    let end = Instant::now() + WHILE;
    let mut ended = 0;
    while Instant::now() < end {
        word.store(HELD, Ordering::SeqCst);
        let started = start_ending(word);
        if started < 0 {
            fail(format!("clone failed with error {}", -started));
        }
        while word.load(Ordering::Relaxed) != DONE {
            // The new thread may be on this CPU.
            thread::yield_now();
        }
        ended += 1;
    }
    ended
}

/// Takes `word` whenever it is free, and says how often it then was not
/// this thread's any more.
fn take(word: &'static AtomicU32, over: &AtomicBool, alone: bool) -> u32 {
    let mut lost = 0;
    while !over.load(Ordering::Relaxed) {
        let taken = word.compare_exchange(FREE, TAKEN, Ordering::SeqCst, Ordering::Relaxed);
        if taken.is_err() {
            if alone {
                thread::yield_now();
            }
            continue;
        }
        let kept = (0..LOOKS).all(|_| word.load(Ordering::Relaxed) == TAKEN);
        lost += u32::from(!kept);
        word.store(DONE, Ordering::SeqCst);
    }
    lost
}

fn main() {
    let cpus = cpu::usable();
    // Two CPUs for each word, or the only one for both threads.
    let pairs: Vec<[usize; 2]> = match cpus[..] {
        [only] => vec![[only; 2]],
        _ => cpus.as_chunks().0.to_vec(),
    };
    let over = AtomicBool::new(false);
    let (mut ended, mut lost) = (0, 0);
    thread::scope(|scope| {
        let pairs: Vec<_> = pairs
            .into_iter()
            .map(|[here, there]| {
                let word = &Box::leak(Box::new(Word(AtomicU32::new(DONE)))).0;
                let over = &over;
                let taker = scope.spawn(move || {
                    cpu::pin(there);
                    take(word, over, here == there)
                });
                let maker = scope.spawn(move || {
                    cpu::pin(here);
                    end_threads(word)
                });
                (maker, taker)
            })
            .collect();
        let mut takers = Vec::new();
        for (maker, taker) in pairs {
            ended += maker.join().unwrap_or_else(|_| fail("a thread panicked"));
            takers.push(taker);
        }
        over.store(true, Ordering::Relaxed);
        for taker in takers {
            lost += taker.join().unwrap_or_else(|_| fail("a thread panicked"));
        }
    });
    if lost > 0 {
        fail(format!("{lost} of {ended} threads cleared the word twice"));
    }
    println!("{ended} threads ended");
}
