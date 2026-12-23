//! What is kept in an inode for those who know a file by its object.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// A number that nothing else has or had, unlike an address, which goes to
/// something new once nothing is there. It is given when somebody first asks
/// for it, as few do.
#[derive(Default)]
pub struct Serial(AtomicU64);

impl Serial {
    pub const fn new() -> Serial {
        Serial(AtomicU64::new(0))
    }

    /// One that has its number already.
    pub fn given() -> Serial {
        Serial(AtomicU64::new(Self::next()))
    }

    fn next() -> u64 {
        static LAST: AtomicU64 = AtomicU64::new(0);
        LAST.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn get(&self) -> u64 {
        match self.0.load(Ordering::Relaxed) {
            0 => {
                let new = Self::next();
                let ordering = Ordering::Relaxed;
                let set = self.0.compare_exchange(0, new, ordering, ordering);
                set.err().unwrap_or(new)
            }
            serial => serial,
        }
    }
}

/// See [`Inode::tag`].
///
/// [`Inode::tag`]: crate::Inode::tag
#[derive(Default)]
pub struct Tag {
    pub serial: Serial,
    /// The events that watches and marks on the object want, for
    /// [`notify`](crate::notify) alone to change, as is the next one.
    pub(crate) wanted: AtomicU32,
    /// Whether they were told that the object is deleted.
    pub(crate) is_over: AtomicBool,
}

impl Drop for Tag {
    /// Whatever still wants something let the object go.
    #[inline]
    fn drop(&mut self) {
        if *self.wanted.get_mut() != 0 {
            crate::notify::evicted();
        }
    }
}
