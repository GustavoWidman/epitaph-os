//! Processes that take a futex as a mutex of a C library does, with
//! `FUTEX_LOCK_PI` only when another has it, while waits end early and
//! processes are killed: one has it at a time, and none is lost.

use std::hint::spin_loop;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

use cases::cputime::clock;
use cases::identity::{isolated, must};
use cases::networks::eventually_or;
use cases::raw::{call, Sys, ETIMEDOUT};
use cases::sched::{set, FIFO, OTHER};
use cases::supervise::{put_down, shared};
use cases::{fail, sys};

const UNLOCK_PI: u64 = 7;
const LOCK_PI2: u64 = 13;
/// `CLOCK_MONOTONIC`.
const MONOTONIC: i32 = 1;

const TID: u32 = 0x3fff_ffff;
const OWNER_DIED: u32 = 0x4000_0000;

const PROCESSES: usize = 5;
const TIME: Duration = Duration::from_millis(1500);

/// `struct robust_list_head`.
#[repr(C)]
struct Robust {
    list: u64,
    offset: i64,
    pending: u64,
}

struct Mutex {
    word: &'static AtomicU32,
    /// Who has it, by their own word.
    holder: &'static AtomicU64,
    /// How often each process had it.
    counts: &'static [AtomicU64],
}

impl Mutex {
    /// Takes it, unless `patience` ends before.
    fn lock(&self, own: u32, patience: Duration) -> bool {
        if self.word.compare_exchange(0, own, SeqCst, SeqCst).is_ok() {
            return true;
        }
        let end = clock(MONOTONIC) + patience;
        let end = [end.as_secs() as i64, end.subsec_nanos().into()];
        let (address, end) = (self.word.as_ptr() as u64, end.as_ptr() as u64);
        match call(Sys::futex, [address, LOCK_PI2, 0, end, 0, 0]) {
            Ok(_) => true,
            Err(ETIMEDOUT) => false,
            Err(error) => fail(format!("FUTEX_LOCK_PI2 failed with error {error}")),
        }
    }

    fn unlock(&self, own: u32) {
        if self.word.compare_exchange(own, 0, SeqCst, SeqCst).is_err() {
            let args = [self.word.as_ptr() as u64, UNLOCK_PI, 0, 0, 0, 0];
            must(call(Sys::futex, args), "FUTEX_UNLOCK_PI");
        }
    }

    /// Takes it and gives it back until the process is killed.
    fn work(&self, index: usize, entry: &AtomicU64) -> ! {
        let own = must(call(Sys::gettid, []), "gettid") as u32;
        let address = entry.as_ptr() as u64;
        let head = Robust {
            list: address | 1,
            offset: self.word.as_ptr() as i64 - address as i64,
            pending: 0,
        };
        let start = &head as *const Robust as u64;
        entry.store(start, SeqCst);
        let args = [start, size_of::<Robust>() as u64];
        must(call(Sys::set_robust_list, args), "set_robust_list");
        let policy = if index == 0 { (FIFO, 2) } else { (OTHER, 0) };
        must(set(0, policy.0, policy.1), "sched_setscheduler");
        let mut random = own;
        loop {
            random = random.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let patience = Duration::from_micros((random >> 16) as u64 % 300);
            if self.lock(own, patience) {
                self.hold(own);
                self.counts[index].fetch_add(1, SeqCst);
                self.unlock(own);
            }
            if index == 0 {
                std::thread::sleep(Duration::from_micros(200));
            }
        }
    }

    fn hold(&self, own: u32) {
        let word = self.word.load(SeqCst);
        if word & TID != own {
            fail(format!("{own} has it, and the word is {word:#x}"));
        }
        let before = self.holder.swap(own.into(), SeqCst);
        if before != 0 && word & OWNER_DIED == 0 {
            fail(format!("{before} and {own} have it"));
        }
        for _ in 0..200 {
            spin_loop();
        }
        let after = self.holder.swap(0, SeqCst);
        if after != own.into() {
            fail(format!("{own} had it, and {after} took it"));
        }
    }
}

fn storm() {
    let memory: &'static [AtomicU64; 2 + 2 * PROCESSES] = shared();
    let (entries, rest) = memory.split_at(PROCESSES);
    let (counts, rest) = rest.split_at(PROCESSES);
    let mutex = Mutex {
        // SAFETY: the first half of a word of 64 bits is one of 32.
        word: unsafe { AtomicU32::from_ptr(rest[0].as_ptr().cast()) },
        holder: &rest[1],
        counts,
    };
    let start = |index: usize| sys::spawn(|| mutex.work(index, &entries[index]));
    let mut children: [sys::Pid; PROCESSES] = std::array::from_fn(start);
    let began = Instant::now();
    let mut next = 0;
    while began.elapsed() < TIME {
        std::thread::sleep(Duration::from_millis(3));
        put_down(children[next]);
        children[next] = start(next);
        next = (next + 1) % PROCESSES;
    }
    // Every one still gets it.
    let had = || counts.iter().map(|count| count.load(SeqCst));
    let before: Vec<u64> = had().collect();
    let again = || had().zip(&before).all(|(now, before)| now > *before);
    eventually_or("each has it again", again, || {
        format!(
            ", as {} of {children:?} has it, whose word is {:#x}: {before:?} became {:?}",
            mutex.holder.load(SeqCst),
            mutex.word.load(SeqCst),
            had().collect::<Vec<_>>(),
        )
    });
    children.into_iter().for_each(put_down);
}

fn main() {
    isolated(storm);
}
