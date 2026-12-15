use crate::{
    chacha::{self, BLOCK, KEY, PASS},
    wipe,
};

/// What a pass leaves besides a new key.
pub const BATCH: usize = PASS - KEY;

/// A key that is good for one expansion, which makes another of it.
pub struct Key([u8; KEY]);

impl Key {
    /// The key `seed` is.
    pub const fn new(seed: [u8; KEY]) -> Key {
        Key(seed)
    }

    /// Fills `out` and replaces the key by other bytes of the same stream,
    /// so that nothing that stays behind tells what `out` got.
    pub fn expand(&mut self, out: &mut [u8]) {
        let mut pass = [0; PASS];
        chacha::stream(&self.0, 0, &mut pass);
        let mut spent = Key([0; KEY]);
        spent.0.copy_from_slice(&pass[..KEY]);
        core::mem::swap(self, &mut spent);

        let (first, rest) = out.split_at_mut(out.len().min(BATCH));
        first.copy_from_slice(&pass[KEY..][..first.len()]);
        let (whole, last) = rest.split_at_mut(rest.len() / PASS * PASS);
        chacha::stream(&spent.0, (PASS / BLOCK) as u64, whole);
        if !last.is_empty() {
            let made = PASS + whole.len();
            chacha::stream(&spent.0, (made / BLOCK) as u64, &mut pass);
            last.copy_from_slice(&pass[..last.len()]);
        }
        wipe(&mut pass);
    }

    /// Another key, which tells nothing of this one.
    pub fn derive(&mut self) -> Key {
        let mut key = Key([0; KEY]);
        self.expand(&mut key.0);
        key
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// A key and the bytes of its last expansion that no one took yet. A request
/// wipes the bytes it takes, and the key that made them is long replaced.
pub struct Generator {
    key: Key,
    batch: [u8; BATCH],
    /// How much of `batch` is gone.
    taken: usize,
    /// Which of the caller's seeds the key comes from.
    generation: u64,
}

impl Generator {
    /// One without a seed, of generation 0.
    pub const fn new() -> Generator {
        Generator {
            key: Key([0; KEY]),
            batch: [0; BATCH],
            taken: BATCH,
            generation: 0,
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Goes on from `key`, and forgets what is left of the one before.
    pub fn reseed(&mut self, key: Key, generation: u64) {
        self.key = key;
        self.generation = generation;
        wipe(&mut self.batch);
        self.taken = BATCH;
    }

    pub fn fill(&mut self, mut out: &mut [u8]) {
        assert!(self.generation != 0, "a generator without a seed");
        while !out.is_empty() {
            if self.taken == BATCH {
                self.key.expand(&mut self.batch);
                self.taken = 0;
            }
            let take = out.len().min(BATCH - self.taken);
            let (now, later) = out.split_at_mut(take);
            let bytes = &mut self.batch[self.taken..][..take];
            now.copy_from_slice(bytes);
            wipe(bytes);
            self.taken += take;
            out = later;
        }
    }

    /// A key of its own, for who makes many bytes.
    pub fn derive(&mut self) -> Key {
        let mut key = Key([0; KEY]);
        self.fill(&mut key.0);
        key
    }
}

impl Default for Generator {
    fn default() -> Self {
        Generator::new()
    }
}
