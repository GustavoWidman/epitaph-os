//! The reverse index includes speculative reads of the unit being built.
extern crate alloc;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::ops::Range;

#[derive(Default)]
pub struct Sources {
    pages: BTreeMap<u64, Vec<u64>>,
    compiling: Option<u64>,
}

impl Sources {
    pub fn begin(&mut self, root: u64) {
        self.compiling = Some(root);
    }

    pub fn record(&mut self, page: u64, root: u64) {
        // Keep the short per-page lists contiguous. Build the union only
        // on invalidation, when roots can occur on several source pages.
        let roots = self.pages.entry(page).or_default();
        if let Err(i) = roots.binary_search(&root) {
            roots.insert(i, root);
        }
    }

    pub fn valid(&self) -> bool {
        self.compiling.is_some()
    }

    pub fn reads(&self, page: u64, root: u64) -> bool {
        let roots = self.pages.get(&page);
        roots.is_some_and(|roots| roots.binary_search(&root).is_ok())
    }

    /// Roots that read this page. A unit being built from it is discarded.
    pub fn touch(&mut self, page: u64) -> Vec<u64> {
        let roots = self.pages.get(&page).cloned().unwrap_or_default();
        if self.compiling.is_some_and(|pc| roots.contains(&pc)) {
            self.compiling = None;
        }
        roots
    }

    pub fn take(&mut self, r: Range<u64>) -> BTreeSet<u64> {
        let mut victims = BTreeSet::new();
        while let Some((&key, _)) = self.pages.range(r.clone()).next() {
            victims.extend(self.pages.remove(&key).unwrap());
        }
        // A later read of the same page cannot repair an earlier stale read.
        if self.compiling.is_some_and(|pc| victims.contains(&pc)) {
            self.compiling = None;
        }
        victims
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Barrier, Mutex};

    #[test]
    fn compile_progress_during_invalidation() {
        let sources = Mutex::new(Sources::default());
        let step = Barrier::new(2);
        let mut installed = 0;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..32 {
                    step.wait();
                    let mut s = sources.lock().unwrap();
                    s.record(0, 0);
                    assert!(s.take(0..4096).contains(&0));
                    drop(s);
                    step.wait();
                }
            });
            for page in (1..=32).map(|n| n * 4096) {
                sources.lock().unwrap().begin(page);
                let bytes = [0xb8, 1, 0, 0, 0, 0xc3];
                let unit = translate::unit(
                    translate::Arch::X86,
                    crate::HOST,
                    Default::default(),
                    page,
                    0,
                    |pc| {
                        if pc == page {
                            sources.lock().unwrap().record(page, page);
                            step.wait();
                            step.wait();
                        }
                        bytes.get((pc - page) as usize..)
                    },
                )
                .unwrap();
                assert!(!unit.text.code.is_empty());
                installed += usize::from(sources.lock().unwrap().valid());
            }
        });
        assert_eq!(installed, 32);
        let mut s = sources.lock().unwrap();
        s.begin(4096);
        s.record(8192, 4096);
        s.take(8192..12288);
        s.record(8192, 4096);
        assert!(!s.valid());
    }
}
