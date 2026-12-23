use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// The last pages that were dropped, in a table of fixed size. A large
/// machine keeps one page in so many, which the hash of the page chooses, and
/// all counts are of those.
pub struct Dropped<const LEN: usize> {
    /// The upper half of the hash of a page, and the number of its drop.
    slots: [AtomicU64; LEN],
    /// How many were dropped, and how many of them came back soon.
    dropped: AtomicU32,
    returned: AtomicU32,
}

impl<const LEN: usize> Default for Dropped<LEN> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const LEN: usize> Dropped<LEN> {
    pub const fn new() -> Self {
        assert!(LEN.is_power_of_two() && LEN <= 1 << 16);
        Dropped {
            slots: [const { AtomicU64::new(0) }; LEN],
            dropped: AtomicU32::new(0),
            returned: AtomicU32::new(0),
        }
    }

    /// Of how many pages the table keeps one on a machine with `pages` of
    /// them, so that it remembers the drops of an eighth of the memory.
    pub fn one_in(pages: u64) -> u32 {
        let one_in = pages / (8 * LEN as u64);
        one_in.clamp(1, 1 << 15).next_power_of_two() as u32
    }

    /// The hash of the page `key` if the table keeps it.
    fn kept(key: [u64; 2], one_in: u32) -> Option<u64> {
        let mut hash = key[0] ^ key[1].wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for by in [0xbf58_476d_1ce4_e5b9u64, 0x94d0_49bb_1331_11eb] {
            hash = (hash ^ (hash >> 30)).wrapping_mul(by);
        }
        hash ^= hash >> 31;
        // Neither the bits of the slot nor those that are compared.
        ((hash >> 16) & u64::from(one_in - 1) == 0).then_some(hash)
    }

    fn slot(&self, hash: u64) -> &AtomicU64 {
        &self.slots[hash as usize & (LEN - 1)]
    }

    /// Notes that the page `key` is dropped, of which one `one_in` is kept.
    pub fn drop_page(&self, key: [u64; 2], one_in: u32) {
        if let Some(hash) = Self::kept(key, one_in) {
            let number = self.dropped.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            let entry = (hash >> 32 << 32) | u64::from(number);
            self.slot(hash).store(entry, Ordering::Relaxed);
        }
    }

    /// Notes that the page `key` is read. It came back soon if no more pages
    /// were dropped after it than `files`, those in memory: with that many
    /// more it would never have gone.
    pub fn read_page(&self, key: [u64; 2], one_in: u32, files: impl FnOnce() -> u64) {
        let Some(hash) = Self::kept(key, one_in) else {
            return;
        };
        let slot = self.slot(hash);
        let entry = slot.load(Ordering::Relaxed);
        if entry == 0 || entry >> 32 != hash >> 32 {
            return;
        }
        let after = self
            .dropped
            .load(Ordering::Relaxed)
            .wrapping_sub(entry as u32);
        let taken = slot.compare_exchange(entry, 0, Ordering::Relaxed, Ordering::Relaxed);
        if taken.is_ok() && u64::from(after) * u64::from(one_in) <= files() {
            self.returned.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// How many pages were dropped, and how many of them came back soon.
    pub fn counts(&self) -> [u32; 2] {
        [&self.dropped, &self.returned].map(|count| count.load(Ordering::Relaxed))
    }
}
