//! Whether a test gives back the memory it takes, and who has what is missing.

use alloc::{format, string::String, vec::Vec};
use core::time::Duration;

use cgroup::memory::Kind;

use super::TestResult;
use crate::{
    cgroup::memory::in_use,
    mm::{
        self,
        tally::{pages, Use},
        PAGE_SIZE,
    },
    sched::{self, report::kernel_threads},
    time,
};

/// How far apart the looks are before a test, and how many in a row have to find
/// what the one before them did. On a busy host a thread that ends may stand
/// still for some milliseconds with memory in its hands.
const APART: Duration = Duration::from_millis(5);
const SAME: u32 = 10;
/// How long what others began before a test may go on.
const LIMIT: Duration = Duration::from_secs(2);

const SLABS: &str = "slabs";

/// What each use of memory has, in pages.
type Uses = [(&'static str, u64); 7];

/// Free memory and who has the rest, with nothing in the caches of the CPUs.
/// Its own text and lists would count, so it takes no memory.
#[derive(PartialEq)]
pub(super) struct Memory {
    free: u64,
    uses: Uses,
    slabs: [mm::Slabs; mm::SLAB_SIZES],
    threads: usize,
}

impl Memory {
    /// What there is once nobody takes or gives back any: a thread that an
    /// earlier test ended may still hold some. Fails if that goes on.
    pub(super) fn at_rest() -> Result<Memory, &'static str> {
        let deadline = time::now() + LIMIT;
        let (mut last, mut same) = (Memory::now(), 0);
        while same < SAME {
            sched::sleep(APART);
            let now = Memory::now();
            if now == last {
                same += 1;
                continue;
            }
            if time::now() >= deadline {
                let changes = last.changes(&now);
                return Err(String::leak(format!(
                    "others take or give back memory before the test: {changes}"
                )));
            }
            (last, same) = (now, 0);
        }
        Ok(last)
    }

    fn now() -> Memory {
        let free = mm::settled_stats().free_bytes / PAGE_SIZE as u64;
        Memory {
            free,
            uses: [
                ("page tables", pages(Use::Tables)),
                ("kernel stacks", pages(Use::Stacks)),
                (SLABS, pages(Use::Slabs)),
                ("large buffers", pages(Use::Buffers)),
                ("private pages", in_use(Kind::Private)),
                ("shared pages", in_use(Kind::Shared)),
                ("file pages", in_use(Kind::File)),
            ],
            slabs: mm::slabs(),
            threads: kernel_threads(),
        }
    }

    /// Fails unless as much memory is free as when this was taken, but for
    /// pages of slabs that no more objects are in, with the uses that have more
    /// or fewer pages. What none of them has belongs to one that nobody counts.
    pub(super) fn is_back(&self) -> TestResult {
        match self.missing() {
            None => Ok(()),
            // The text stays for good, as the reasons of all tests do.
            Some(text) => Err(String::leak(text)),
        }
    }

    /// Why [`Memory::is_back`] would fail.
    pub(super) fn missing(&self) -> Option<String> {
        let now = Memory::now();
        let is_back = now.free == self.free || self.is_only_spread(&now);
        (!is_back).then(|| self.changes(&now))
    }

    /// Whether the difference is only in how many pages the slabs have for the
    /// same objects. A slab keeps its page while one object is left in it, which
    /// may be another thread's. A leak has an object more.
    fn is_only_spread(&self, now: &Memory) -> bool {
        let mut slab_pages = 0;
        for (before, now) in self.slabs.iter().zip(&now.slabs) {
            if now.objects > before.objects {
                return false;
            }
            slab_pages += now.pages - before.pages;
        }
        self.free as i64 - now.free as i64 == slab_pages
            && self
                .uses
                .iter()
                .zip(&now.uses)
                .all(|(before, now)| before == now || now.0 == SLABS)
    }

    fn changes(&self, now: &Memory) -> String {
        let more = |now: u64, before: u64| now as i64 - before as i64;
        let missing = more(self.free, now.free);
        let mut parts = Vec::new();
        let mut unnamed = missing;
        let mut add = |name: &str, change: i64| {
            if change != 0 {
                parts.push(format!("{name} {change:+}"));
            }
        };
        for ((name, before), (_, now)) in self.uses.iter().zip(now.uses) {
            let change = more(now, *before);
            unnamed -= change;
            add(name, change);
        }
        add("others", unnamed);
        for (before, now) in self.slabs.iter().zip(now.slabs) {
            let (pages, objects) = (now.pages - before.pages, now.objects - before.objects);
            if (pages, objects) != (0, 0) {
                let size = now.size;
                parts.push(format!(
                    "slabs of {size} bytes {pages:+} with {objects:+} objects"
                ));
            }
        }
        format!(
            "{missing} pages did not come back: {}; {} kernel threads before, {} after",
            parts.join(", "),
            self.threads,
            now.threads,
        )
    }
}
