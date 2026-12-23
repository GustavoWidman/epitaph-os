//! Filesystems that are synchronous as a whole, as the `sync` and `dirsync`
//! options ask.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::flags::SYNCHRONOUS;

/// That there was a mount, whose options hold for those that share its
/// filesystem.
const MOUNTED: u32 = 1;

/// Which of [`SYNCHRONOUS`] every file of a filesystem has.
#[derive(Default)]
pub struct Synchrony(AtomicU32);

impl Synchrony {
    pub fn get(&self) -> u32 {
        self.0.load(Ordering::Relaxed) & SYNCHRONOUS
    }

    /// Sets it to `flags` for the filesystem's first mount.
    pub fn mounted(&self, flags: u32) {
        let first = flags & SYNCHRONOUS | MOUNTED;
        let (set, unset) = (Ordering::Relaxed, Ordering::Relaxed);
        let _ = self.0.compare_exchange(0, first, set, unset);
    }

    /// Sets those in `mask` to what they are in `flags`, for a remount.
    pub fn change(&self, mask: u32, flags: u32) {
        let mask = mask & SYNCHRONOUS;
        let new = |old: u32| Some(old & !mask | flags & mask | MOUNTED);
        let _ = self.0.try_update(Ordering::Relaxed, Ordering::Relaxed, new);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flags::{DIRSYNC, SYNC};

    #[test]
    fn the_first_mount_and_remounts_decide() {
        let synchrony = Synchrony::default();
        assert_eq!(synchrony.get(), 0);
        synchrony.mounted(0);
        synchrony.mounted(SYNC);
        assert_eq!(synchrony.get(), 0, "a second mount changes nothing");
        synchrony.change(SYNC, SYNC | DIRSYNC);
        assert_eq!(synchrony.get(), SYNC, "outside of the mask");
        synchrony.change(DIRSYNC, DIRSYNC);
        synchrony.change(SYNC, 0);
        assert_eq!(synchrony.get(), DIRSYNC);
    }
}
