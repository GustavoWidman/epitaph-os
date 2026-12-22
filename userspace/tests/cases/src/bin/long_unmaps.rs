//! Memory that goes, however much that is, goes without keeping others from
//! the CPU, or from the rest of the address space, for as long as that takes.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use cases::memory::{Region, MADV_DONTNEED, MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_RW};
use cases::supervise::end_with_parent;
use cases::{cpu, emulated, fail, gap, shared_host, sys};

const MAP_NORESERVE: c_int = 0x4000;
const MADV_GUARD_INSTALL: c_int = 102;
/// 32 million pages. A guard in each takes an entry in a table, but no memory
/// of its own.
const LEN: usize = 128 << 30;
/// A gap up to this says nothing.
const SHORT: Duration = Duration::from_millis(40);

/// What the one that frees the memory says.
struct Words {
    /// Its memory is there.
    ready: AtomicU32,
    /// It may let go of it.
    go: AtomicU32,
    /// The memory is gone.
    done: AtomicU32,
}

fn filled() -> Region {
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    let memory = Region::map(LEN / PAGE, PROT_RW, flags, -1).expect("mapping");
    let guarded = memory.advise(0..memory.pages, MADV_GUARD_INSTALL);
    guarded.unwrap_or_else(|errno| fail(format!("MADV_GUARD_INSTALL failed with {errno}")));
    memory
}

fn judge(what: &str, who: &str, longest: Duration, whole: Duration) -> bool {
    eprintln!("{what}: {who} waited for {longest:?} of {whole:?}");
    longest <= SHORT.max(whole / 4)
}

/// Whether another process on the CPU where memory goes has its turns.
fn leaves_the_cpu(words: &Words, what: &str, free: fn(Region)) -> bool {
    for word in [&words.ready, &words.go, &words.done] {
        word.store(0, Ordering::SeqCst);
    }
    cpu::pin(0);
    let child = sys::spawn(|| {
        end_with_parent();
        let memory = filled();
        words.ready.store(1, Ordering::SeqCst);
        while words.go.load(Ordering::SeqCst) == 0 {
            std::thread::yield_now();
        }
        free(memory);
        words.done.store(1, Ordering::SeqCst);
        0
    });
    while words.ready.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(Duration::from_millis(1));
    }
    let begun = Instant::now();
    words.go.store(1, Ordering::SeqCst);
    let longest = gap::longest(begun, &words.done, || {});
    let whole = begun.elapsed();
    sys::wait(child);
    judge(what, "another process", longest, whole)
}

/// Whether another process has its turns while one ends that has a lot of
/// memory, on the same CPU.
fn ends_without_the_cpu(words: &Words) -> bool {
    words.ready.store(0, Ordering::SeqCst);
    words.done.store(0, Ordering::SeqCst);
    cpu::pin(0);
    let watcher = sys::spawn(|| {
        end_with_parent();
        // The last time that is known to be from before the end of the other
        // began: this one may not run again until that is over.
        let mut begun = Instant::now();
        loop {
            let now = Instant::now();
            if words.ready.load(Ordering::SeqCst) != 0 {
                break;
            }
            begun = now;
        }
        let longest = gap::longest(begun, &words.done, || {});
        i32::from(!judge(
            "the end of a process",
            "another one",
            longest,
            begun.elapsed(),
        ))
    });
    let child = sys::spawn(|| {
        end_with_parent();
        std::mem::forget(filled());
        words.ready.store(1, Ordering::SeqCst);
        0
    });
    sys::wait(child);
    words.done.store(1, Ordering::SeqCst);
    sys::exit_code(sys::wait(watcher)) == Some(0)
}

/// Whether a thread that uses other memory meanwhile, on another CPU, gets to
/// it.
fn leaves_the_memory(what: &str, free: fn(Region)) -> bool {
    let memory = filled();
    let done = AtomicU32::new(0);
    let begun = Instant::now();
    let started = AtomicU32::new(0);
    let longest = std::thread::scope(|scope| {
        let (done, started) = (&done, &started);
        let watcher = scope.spawn(move || {
            cpu::pin(1);
            let page = Region::anonymous(1, MAP_PRIVATE);
            started.store(1, Ordering::SeqCst);
            gap::longest(Instant::now(), done, || {
                // SAFETY: the page is there, and only this thread uses it.
                unsafe { page.at.write_volatile(1) };
                page.advise(0..1, MADV_DONTNEED).expect("dropping a page");
            })
        });
        cpu::pin(0);
        while started.load(Ordering::SeqCst) == 0 {
            std::thread::yield_now();
        }
        free(memory);
        done.store(1, Ordering::SeqCst);
        watcher.join().expect("the other thread")
    });
    judge(what, "another thread", longest, begun.elapsed())
}

fn unmap(memory: Region) {
    drop(memory);
}

fn main() {
    if emulated() || shared_host() {
        return;
    }
    let state = Region::anonymous(1, MAP_SHARED);
    // SAFETY: the page is there for as long as the test, is all zeroes and
    // only used as this.
    let words = unsafe { &*state.at.cast::<Words>() };
    let mut good = leaves_the_cpu(words, "munmap", unmap);
    good &= ends_without_the_cpu(words);
    if cpu::usable().len() > 1 {
        good &= leaves_the_memory("munmap", unmap);
    }
    if !good {
        fail("others waited for memory to go");
    }
}
