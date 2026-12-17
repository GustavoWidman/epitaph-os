//! What an extended program can see of a map.

use alloc::{sync::Arc, vec::Vec};
use core::{ops::Range, sync::atomic::AtomicU64};

pub trait Map: Send + Sync {
    fn id(&self) -> u32;
    fn key_size(&self) -> usize;
    fn value_size(&self) -> usize;
    fn lookup(&self, key: &[u8]) -> Option<Value<'_>>;
}

/// Array entries live as long as the array. A trie entry may disappear
/// between lookup and use, so the lookup takes a reference of its own.
pub enum Value<'a> {
    Array(&'a Arc<Vec<AtomicU64>>, Range<usize>),
    Entry(Arc<[AtomicU64]>),
}

impl Value<'_> {
    pub fn words(&self) -> &[AtomicU64] {
        match self {
            Self::Array(words, range) => &words[range.clone()],
            Self::Entry(words) => words,
        }
    }
}
