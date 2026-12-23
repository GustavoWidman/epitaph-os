//! A search for ids that nobody uses, among more users than there may be
//! room to list.

use core::ops::Range;

use crate::Pid;

const WORDS: usize = 512;

/// Which ids are used, of those in a row of [`Window::SIZE`].
pub struct Window {
    first: Pid,
    used: [u64; WORDS],
}

impl Window {
    pub const SIZE: Pid = (WORDS * 64) as Pid;

    pub const fn new() -> Window {
        Window {
            first: 0,
            used: [0; WORDS],
        }
    }

    /// Looks at the ids from `first` on, none of which is used yet.
    pub fn open(&mut self, first: Pid) {
        self.first = first;
        self.used.fill(0);
    }

    /// `pid` is used, which need not be in the window.
    pub fn mark(&mut self, pid: Pid) {
        if let Some(at @ 0..Self::SIZE) = pid.checked_sub(self.first) {
            self.used[at as usize / 64] |= 1 << (at % 64);
        }
    }

    /// The first ids in a row that are free, as far as the window goes. It
    /// is empty, at the end of the window, if none is.
    pub fn free(&self) -> Range<Pid> {
        let start = self.next(0, |word| !word);
        let end = self.next(start, |word| word);
        self.first + start..self.first + end
    }

    /// The first bit from `from` on that is set in what `of` makes of its
    /// word.
    fn next(&self, from: Pid, of: impl Fn(u64) -> u64) -> Pid {
        let mut skipped = from % 64;
        for (at, &used) in self.used.iter().enumerate().skip(from as usize / 64) {
            let word = of(used) & u64::MAX << skipped;
            if word != 0 {
                return (at * 64) as Pid + word.trailing_zeros() as Pid;
            }
            skipped = 0;
        }
        Self::SIZE
    }
}

impl Default for Window {
    fn default() -> Window {
        Window::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn free(first: Pid, used: impl IntoIterator<Item = Pid>) -> Range<Pid> {
        let mut window = Window::new();
        window.open(1);
        window.mark(first);
        window.open(first);
        used.into_iter().for_each(|pid| window.mark(pid));
        window.free()
    }

    #[test]
    fn the_first_free_ids_in_a_row() {
        const END: Pid = 300 + Window::SIZE;
        assert_eq!(free(300, []), 300..END);
        assert_eq!(free(300, [1, 299, END, Pid::MAX]), 300..END);
        assert_eq!(free(300, [305, 301, 300]), 302..305);
        assert_eq!(free(300, 300..364), 364..END);
        assert_eq!(free(300, (300..428).chain([500])), 428..500);
        assert_eq!(free(300, [END - 1]), 300..END - 1);
        assert_eq!(free(300, 300..END - 1), END - 1..END);
        assert_eq!(free(300, 300..END), END..END);
        assert_eq!(free(crate::MAX - 1, []).start, crate::MAX - 1);
    }
}
