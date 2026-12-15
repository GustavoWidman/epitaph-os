use crate::{wipe, Blake2s};

/// What the machine offered that no one can guess, hashed together.
///
/// Input is never harmful: whatever an attacker adds, the pool is at least
/// as hard to guess as it was.
pub struct Pool {
    hash: Blake2s,
}

impl Pool {
    pub const fn new() -> Pool {
        Pool {
            hash: Blake2s::new(),
        }
    }

    /// Adds `input`.
    pub fn mix(&mut self, input: &[u8]) {
        self.hash.update(input);
    }

    /// A seed that depends on all input so far and on `fresh`, for which the
    /// caller takes whatever it can get right now.
    ///
    /// The hash of the pool keys two more: one gives the pool's next state
    /// and the other the seed. Neither tells anything of the other or of the
    /// state before, so a seed gives nothing away of the pool, nor does the
    /// pool of the seeds it gave.
    pub fn extract(&mut self, fresh: &[u8; 32]) -> [u8; 32] {
        let mut secret = core::mem::take(&mut self.hash).finish();
        let derive = |purpose: u8| {
            let mut hash = Blake2s::keyed(&secret);
            hash.update(fresh);
            hash.update(&[purpose]);
            hash.finish()
        };
        let mut next = derive(0);
        let seed = derive(1);
        self.hash = Blake2s::keyed(&next);
        wipe(&mut next);
        wipe(&mut secret);
        seed
    }
}

impl Default for Pool {
    fn default() -> Self {
        Pool::new()
    }
}
