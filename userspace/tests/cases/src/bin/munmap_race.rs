//! Unmapping memory that another thread is using. One thread keeps writing
//! and reading back every page of a region while the other thread unmaps
//! it. Once `munmap` has returned, the next access must fault: the toucher
//! dies with `SIGSEGV`, and never reads or writes the old pages. With two
//! CPUs or more the two threads run on different ones, so the toucher may
//! hold the old translation in its CPU's TLB. Each race runs in a forked
//! child and repeats, to catch an access that slips through.

use std::ffi::{c_int, c_void};
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::{cpu, fail, sys};

const RACES: usize = 50;
const PAGES: usize = 16;
const PAGE: usize = 4096;
/// The toucher's passes over the region before it is unmapped.
const PASSES_FIRST: u64 = 3;
/// How long the toucher may survive the unmap.
const SURVIVE: Duration = Duration::from_secs(2);

/// Exit codes of the child for the outcomes other than a fault.
const TOUCHED_AFTER: c_int = 2;
const NEVER_FAULTED: c_int = 3;
const READ_BACK_WRONG: c_int = 4;

const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_PRIVATE: c_int = 2;
const MAP_ANONYMOUS: c_int = 0x20;

extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
}

static UNMAPPED: AtomicBool = AtomicBool::new(false);
static PASSES: AtomicU64 = AtomicU64::new(0);

fn main() {
    let cpus = cpu::usable();
    for race in 0..RACES {
        let child = sys::spawn(|| run_race(&cpus));
        let status = sys::wait(child);
        let why = match (sys::term_signal(status), sys::exit_code(status)) {
            (Some(sys::SIGSEGV), _) => continue,
            (_, Some(TOUCHED_AFTER)) => {
                "the toucher wrote and read the pages after munmap returned".to_string()
            }
            (_, Some(NEVER_FAULTED)) => format!(
                "the toucher still ran {} s after munmap returned",
                SURVIVE.as_secs()
            ),
            (_, Some(READ_BACK_WRONG)) => {
                "the toucher read back a value it did not write".to_string()
            }
            _ => format!("the child ended with wait status {status:#x}"),
        };
        fail(format!("race {race}: {why}"));
    }
}

/// One race, in a fresh child: returns only when the toucher did not die.
fn run_race(cpus: &[usize]) -> c_int {
    let len = PAGES * PAGE;
    // SAFETY: a fresh anonymous private mapping.
    let region = unsafe {
        mmap(
            ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if region as isize == -1 {
        eprintln!("mmap failed: {}", io::Error::last_os_error());
        return 1;
    }
    let base = region as usize;
    let toucher_cpu = cpus.get(1).copied();
    thread::spawn(move || touch(base, toucher_cpu));
    if cpus.len() > 1 {
        cpu::pin(cpus[0]);
    }
    while PASSES.load(Ordering::SeqCst) < PASSES_FIRST {
        std::hint::spin_loop();
    }
    // SAFETY: the region is this child's own mapping; the toucher's accesses
    // after this are the faults under test.
    if unsafe { munmap(region, len) } != 0 {
        eprintln!("munmap failed: {}", io::Error::last_os_error());
        return 1;
    }
    UNMAPPED.store(true, Ordering::SeqCst);
    let unmapped = Instant::now();
    while unmapped.elapsed() < SURVIVE {
        thread::sleep(Duration::from_millis(10));
    }
    NEVER_FAULTED
}

/// Writes and reads back every page of the region, pass after pass. An
/// access that starts after `munmap` returned and does not fault ends the
/// child with `TOUCHED_AFTER`.
fn touch(base: usize, cpu: Option<usize>) {
    if let Some(cpu) = cpu {
        cpu::pin(cpu);
    }
    for pass in 1u64.. {
        for page in 0..PAGES {
            let word = (base + page * PAGE) as *mut u64;
            let gone = UNMAPPED.load(Ordering::SeqCst);
            // SAFETY: the region is mapped until the other thread unmaps
            // it; an access after that faults, which is the point.
            let read = unsafe {
                ptr::write_volatile(word, pass);
                ptr::read_volatile(word)
            };
            if gone {
                // SAFETY: `_exit` ends the child from any thread.
                unsafe { sys::_exit(TOUCHED_AFTER) };
            }
            if read != pass {
                // SAFETY: as above.
                unsafe { sys::_exit(READ_BACK_WRONG) };
            }
        }
        PASSES.store(pass, Ordering::SeqCst);
    }
}
