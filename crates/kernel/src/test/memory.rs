//! Whether a test gives back the memory it takes, and who has what is missing.

use alloc::{format, string::String, vec::Vec};

use cgroup::memory::Kind;

use super::TestResult;
use crate::{
    cgroup::memory::in_use,
    mm::{
        self,
        tally::{pages, Use},
        PAGE_SIZE,
    },
    sched::report::kernel_threads,
};

/// What each use of memory has, in pages.
type Uses = [(&'static str, u64); 7];

/// Free memory and who has the rest, with nothing in the caches of the CPUs.
/// Its own text and lists would count, so it takes no memory.
pub(super) struct Memory {
    free: u64,
    uses: Uses,
    slabs: mm::Slabs,
    threads: usize,
}

impl Memory {
    pub(super) fn now() -> Memory {
        let free = mm::settled_stats().free_bytes / PAGE_SIZE as u64;
        Memory {
            free,
            uses: [
                ("page tables", pages(Use::Tables)),
                ("kernel stacks", pages(Use::Stacks)),
                ("slabs", pages(Use::Slabs)),
                ("large buffers", pages(Use::Buffers)),
                ("private pages", in_use(Kind::Private)),
                ("shared pages", in_use(Kind::Shared)),
                ("file pages", in_use(Kind::File)),
            ],
            slabs: mm::slabs(),
            threads: kernel_threads(),
        }
    }

    /// Fails unless as much memory is free as when this was taken, with the
    /// uses that have more or fewer pages. What none of them has belongs to
    /// one that nobody counts.
    pub(super) fn is_back(&self) -> TestResult {
        let now = Memory::now();
        if now.free == self.free {
            return Ok(());
        }
        // The text stays for good, as the reasons of all tests do.
        Err(String::leak(self.changes(&now)))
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
        for ((size, before), (_, now)) in self.slabs.iter().zip(now.slabs) {
            add(&format!("slabs of {size} bytes"), more(now, *before));
        }
        add("others", unnamed);
        format!(
            "{missing} pages did not come back: {}; {} kernel threads before, {} after",
            parts.join(", "),
            self.threads,
            now.threads,
        )
    }
}
