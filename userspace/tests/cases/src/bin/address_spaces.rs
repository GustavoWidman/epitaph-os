//! What a CPU remembers of an address space while it runs another one. It
//! must not leak into a process that maps something else at the same
//! address, and must not outlive a change made while the process ran on
//! another CPU.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Barrier;
use std::thread;

use cases::identity::must;
use cases::raw::{call, Sys};
use cases::{cpu, ev, fail, sys};

const PAGE: u64 = 4096;
const PAGES: u64 = 32;
const READ_WRITE: u64 = 3;
const MAP_FIXED: u64 = 0x10;
const MAP_PRIVATE_ANONYMOUS: u64 = 0x22;

fn main() {
    let cpus = cpu::usable();
    cpu::pin(cpus[0]);
    let region = Region::new();
    region.after_its_parent();
    region.beside_one_out_of_reach();
    if let [here, there, ..] = cpus[..] {
        region.changed_on_another_cpu(here, there);
        let neighbour = sys::spawn(|| loop {
            thread::yield_now();
        });
        region.changed_on_another_cpu(here, there);
        // SAFETY: plain libc call.
        unsafe { sys::kill(neighbour, sys::SIGKILL) };
        sys::wait(neighbour);
        region.writable_again(here, there);
    }
}

/// [`PAGES`] private pages of which every word used is the first.
#[derive(Clone, Copy)]
struct Region {
    start: u64,
}

impl Region {
    fn new() -> Self {
        Self { start: map(0, 0) }
    }

    /// Puts zeroed pages in place of those there.
    fn replace(self) {
        map(self.start, MAP_FIXED);
    }

    fn words(self) -> impl Iterator<Item = &'static AtomicU64> {
        (0..PAGES).map(move |page| {
            // SAFETY: the region stays mapped, and is only accessed here.
            unsafe { &*((self.start + page * PAGE) as *const AtomicU64) }
        })
    }

    fn fill(self, value: u64) {
        self.words()
            .for_each(|word| word.store(value, Ordering::Relaxed));
    }

    fn check(self, value: u64, what: &str) {
        for (page, word) in self.words().enumerate() {
            let found = word.load(Ordering::Relaxed);
            if found != value {
                fail(format!("{what}: page {page} holds {found}, not {value}"));
            }
        }
    }

    /// Each child sees what its parent wrote last, and not the pages of a
    /// child before it.
    fn after_its_parent(self) {
        for round in 1..300 {
            self.fill(round);
            let child = sys::spawn(|| {
                self.check(round, "a child reads its parent's pages");
                self.fill(u64::MAX - round);
                self.check(u64::MAX - round, "a child reads its own pages");
                0
            });
            expect_success(child);
            self.check(round, "a parent reads its pages after a child's end");
        }
    }

    /// A process uses pages at addresses that its neighbour on the CPU maps
    /// with no access.
    fn beside_one_out_of_reach(self) {
        for page in 0..PAGES {
            let at = self.start + page * PAGE;
            let (start_read, start_write) = sys::pipe_pair();
            let user = sys::spawn(|| {
                ev::read_bytes(start_read, &mut [0]);
                self.fill(7);
                self.check(7, "a process beside one without access");
                0
            });
            let locked_out = sys::spawn(|| {
                must(call(Sys::mprotect, [at, PAGE, 0, 0, 0, 0]), "mprotect");
                // SAFETY: none. The read ends this process.
                unsafe { (at as *const u64).read_volatile() };
                0
            });
            let status = sys::wait(locked_out);
            if sys::term_signal(status) != Some(sys::SIGSEGV) {
                fail(format!("reading a PROT_NONE page ended with {status:#x}"));
            }
            ev::write_bytes(start_write, b"x");
            expect_success(user);
            for fd in [start_read, start_write] {
                // SAFETY: closes descriptors this program owns.
                unsafe { sys::close(fd) };
            }
        }
    }

    /// A process comes back to a CPU after it replaced pages on another one.
    fn changed_on_another_cpu(self, here: usize, there: usize) {
        for round in 1..500 {
            cpu::pin(here);
            self.fill(round);
            self.check(round, "before the pages are replaced");
            cpu::pin(there);
            self.replace();
            self.fill(round + 1);
            cpu::pin(here);
            self.check(round + 1, "after the pages were replaced");
        }
    }

    /// Two threads write pages that both have read while a fork kept them
    /// from being written. The first one makes a page writable, and the other
    /// one's CPU still remembers that it is not.
    fn writable_again(self, here: usize, there: usize) {
        const ROUNDS: usize = 200;
        let step = Barrier::new(2);
        thread::scope(|scope| {
            scope.spawn(|| {
                cpu::pin(there);
                for round in 0..ROUNDS as u64 {
                    step.wait();
                    self.check(round, "another thread reads the pages");
                    step.wait();
                    step.wait();
                    self.words().for_each(|word| {
                        word.fetch_add(1, Ordering::Relaxed);
                    });
                    step.wait();
                }
            });
            cpu::pin(here);
            for round in 0..ROUNDS as u64 {
                self.fill(round);
                expect_success(sys::spawn(|| 0));
                step.wait();
                step.wait();
                self.fill(round + 10);
                step.wait();
                step.wait();
                self.check(round + 11, "after both threads wrote");
            }
        });
    }
}

fn map(at: u64, flags: u64) -> u64 {
    let flags = flags | MAP_PRIVATE_ANONYMOUS;
    let args = [at, PAGES * PAGE, READ_WRITE, flags, u64::MAX, 0];
    must(call(Sys::mmap, args), "mmap")
}

fn expect_success(child: c_int) {
    let status = sys::wait(child);
    if sys::exit_code(status) != Some(0) {
        fail(format!("a child ended with wait status {status:#x}"));
    }
}
