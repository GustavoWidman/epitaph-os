//! A byte that says whether the lock is held, and one that says that somebody
//! waits for it.
//!
//! Who has looked a few times sets the mark, and a newcomer does not take a
//! marked lock. The mark is a plain store, which no other CPU can make fail.
//! Once it is seen, the CPUs that would take the lock only look at it, so
//! nobody writes the line and the store of a waiter that takes the lock goes
//! through.
//!
//! Who takes the lock while it waits clears the mark, and others who wait set
//! it again. They are in no order. A mark holds newcomers off for [`PATIENCE`]
//! looks at a free lock, as the CPU that set it may be one that its host does
//! not run. Those looks need not be in a row: a CPU that only tries passes the
//! mark, and may have the lock again and again in between.

use word::Word;

/// How often a CPU looks at the lock before it sets the mark. Most holders are
/// through by then, and a mark has the lock go to another CPU each time, which
/// costs more than to let one CPU have it a few times in a row.
const LOOKS: usize = 16;

/// How often a newcomer looks at a lock that is free and marked before it
/// counts as one of those who wait. One that waits needs a look or two.
const PATIENCE: usize = 1000;

const FREE: u16 = 0;
const HELD: u16 = u16::from_ne_bytes([1, 0]);
const MARK: u16 = u16::from_ne_bytes([0, 1]);

/// A lock without a value. Whoever takes it sees what its last holder wrote.
#[derive(Default)]
pub struct Raw(Word);

impl Raw {
    pub const fn new() -> Raw {
        Raw(Word::new())
    }

    /// Takes the lock, and calls `relax` between the looks at one that another
    /// CPU holds. Returns whether the first try did it.
    #[inline(always)]
    pub fn take(&self, relax: impl FnMut()) -> bool {
        let is_taken = self.0.replace::<FREE, false>();
        if !is_taken {
            self.wait::<false>(relax);
        }
        is_taken
    }

    /// [`Raw::take`], as one step in the order of all `SeqCst` steps.
    #[inline(always)]
    pub fn take_in_order(&self, relax: impl FnMut()) -> bool {
        let is_taken = self.0.replace::<FREE, true>();
        if !is_taken {
            self.wait::<true>(relax);
        }
        is_taken
    }

    /// Takes the lock if nobody holds it, marked or not. A mark stays, so
    /// those who wait come before others all the same.
    #[inline]
    pub fn try_take(&self) -> bool {
        self.0.try_hold()
    }

    /// Asks that newcomers leave the lock to the caller, who tries again soon.
    #[inline]
    pub fn mark(&self) {
        // Every store takes the line from the CPU that holds the lock.
        if self.0.look() & MARK == 0 {
            self.0.mark();
        }
    }

    /// Takes back what [`Raw::mark`] asked, for a caller who has the lock or
    /// gives up on it. Others who wait mark the lock again.
    #[inline]
    pub fn unmark(&self) {
        self.0.unmark();
    }

    /// Whether somebody holds it, in the order of all `SeqCst` steps.
    #[inline(always)]
    pub fn is_held(&self) -> bool {
        self.0.is_held()
    }

    /// Lets go of the lock.
    ///
    /// # Safety
    ///
    /// The caller holds it.
    #[inline(always)]
    pub unsafe fn free(&self) {
        self.0.free();
    }

    #[cold]
    #[inline(never)]
    fn wait<const IN_ORDER: bool>(&self, mut relax: impl FnMut()) {
        let (mut looks, mut free_looks) = (0, 0);
        let mut is_known = false;
        loop {
            looks += 1;
            let seen = self.0.look();
            let is_taken = match seen {
                _ if seen & MARK == 0 && looks > LOOKS => {
                    self.0.mark();
                    is_known = true;
                    false
                }
                FREE => self.0.replace::<FREE, IN_ORDER>(),
                MARK if is_known => self.0.replace::<MARK, IN_ORDER>(),
                MARK => {
                    free_looks += 1;
                    is_known = free_looks > PATIENCE;
                    false
                }
                _ => false,
            };
            if is_taken {
                return;
            }
            relax();
        }
    }

    #[cfg(test)]
    pub fn is_marked(&self) -> bool {
        self.0.look() & MARK != 0
    }
}

/// The two bytes, which are read and written both one by one and together.
/// Rust's atomics leave that open, so the instructions are written out.
#[cfg(target_arch = "aarch64")]
mod word {
    use core::{arch::asm, cell::UnsafeCell};

    use super::HELD;

    #[derive(Default)]
    #[repr(C, align(2))]
    pub struct Word(UnsafeCell<[u8; 2]>);

    // SAFETY: every access is one of the atomic instructions below.
    unsafe impl Sync for Word {}

    impl Word {
        pub const fn new() -> Word {
            Word(UnsafeCell::new([0; 2]))
        }

        #[inline(always)]
        pub fn look(&self) -> u16 {
            let seen: u16;
            // SAFETY: the word is there and aligned.
            unsafe {
                asm!("ldrh {:w}, [{}]", out(reg) seen, in(reg) self.0.get(),
                    options(nostack, preserves_flags, readonly));
            }
            seen
        }

        #[inline(always)]
        pub fn is_held(&self) -> bool {
            let held: u8;
            // SAFETY: as above.
            unsafe {
                asm!("ldarb {:w}, [{}]", out(reg) held, in(reg) self.0.get(),
                    options(nostack, preserves_flags));
            }
            held != 0
        }

        /// Makes [`HELD`] of `FROM`, unless it is something else or another CPU
        /// writes the word meanwhile.
        #[inline(always)]
        pub fn replace<const FROM: u16, const IN_ORDER: bool>(&self) -> bool {
            let failed: u32;
            // SAFETY: as above. What the word was less `FROM` is 0 only if the
            // two are the same.
            unsafe {
                match IN_ORDER {
                    false => asm!(
                        "ldaxrh {failed:w}, [{word}]",
                        "sub {failed:w}, {failed:w}, {from}",
                        "cbnz {failed:w}, 2f",
                        "stxrh {failed:w}, {held:w}, [{word}]",
                        "2:",
                        failed = out(reg) failed,
                        word = in(reg) self.0.get(),
                        held = in(reg) HELD,
                        from = const FROM,
                        options(nostack, preserves_flags),
                    ),
                    true => asm!(
                        "ldaxrh {failed:w}, [{word}]",
                        "sub {failed:w}, {failed:w}, {from}",
                        "cbnz {failed:w}, 2f",
                        "stlxrh {failed:w}, {held:w}, [{word}]",
                        "2:",
                        failed = out(reg) failed,
                        word = in(reg) self.0.get(),
                        held = in(reg) HELD,
                        from = const FROM,
                        options(nostack, preserves_flags),
                    ),
                }
            }
            failed == 0
        }

        /// Sets the byte of the holder alone, unless it is set.
        #[inline(always)]
        pub fn try_hold(&self) -> bool {
            let held: u32;
            // SAFETY: as above.
            unsafe {
                asm!(
                    "2:",
                    "ldaxrb {held:w}, [{word}]",
                    "cbnz {held:w}, 3f",
                    "stlxrb {lost:w}, {one:w}, [{word}]",
                    "cbnz {lost:w}, 2b",
                    "3:",
                    held = out(reg) held,
                    lost = out(reg) _,
                    word = in(reg) self.0.get(),
                    one = in(reg) 1,
                    options(nostack, preserves_flags),
                );
            }
            held == 0
        }

        #[inline(always)]
        pub fn mark(&self) {
            // SAFETY: as above.
            unsafe {
                asm!("strb {:w}, [{}, #1]", in(reg) 1, in(reg) self.0.get(),
                    options(nostack, preserves_flags));
            }
        }

        #[inline(always)]
        pub fn unmark(&self) {
            // SAFETY: as above.
            unsafe {
                asm!("strb wzr, [{}, #1]", in(reg) self.0.get(),
                    options(nostack, preserves_flags));
            }
        }

        #[inline(always)]
        pub fn free(&self) {
            // SAFETY: as above.
            unsafe {
                asm!("stlrb wzr, [{}]", in(reg) self.0.get(),
                    options(nostack, preserves_flags));
            }
        }
    }
}

/// For the tests of the rules on other machines.
#[cfg(not(target_arch = "aarch64"))]
mod word {
    use core::sync::atomic::{AtomicU16, Ordering::SeqCst};

    use super::{HELD, MARK};

    #[derive(Default)]
    pub struct Word(AtomicU16);

    impl Word {
        pub const fn new() -> Word {
            Word(AtomicU16::new(0))
        }

        pub fn look(&self) -> u16 {
            self.0.load(SeqCst)
        }

        pub fn is_held(&self) -> bool {
            self.look() & HELD != 0
        }

        pub fn replace<const FROM: u16, const IN_ORDER: bool>(&self) -> bool {
            self.0.compare_exchange(FROM, HELD, SeqCst, SeqCst).is_ok()
        }

        pub fn try_hold(&self) -> bool {
            self.0.fetch_or(HELD, SeqCst) & HELD == 0
        }

        pub fn mark(&self) {
            self.0.fetch_or(MARK, SeqCst);
        }

        pub fn unmark(&self) {
            self.0.fetch_and(!MARK, SeqCst);
        }

        pub fn free(&self) {
            self.0.fetch_and(!HELD, SeqCst);
        }
    }
}
