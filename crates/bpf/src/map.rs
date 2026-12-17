//! What an extended program can see of a map.

use alloc::sync::Arc;
use core::sync::atomic::AtomicU64;

pub trait Map: Send + Sync {
    fn id(&self) -> u32;
    fn key_size(&self) -> usize;
    fn value_size(&self) -> usize;
    fn lookup(&self, key: &[u8]) -> Option<Value<'_>>;
}

/// Array entries live as long as the array. A trie entry may disappear
/// between lookup and use, so the lookup takes a reference of its own.
pub enum Value<'a> {
    Array(&'a [AtomicU64]),
    Entry(Arc<[AtomicU64]>),
}

impl Value<'_> {
    pub fn words(&self) -> &[AtomicU64] {
        match self {
            Self::Array(words) => words,
            Self::Entry(words) => words,
        }
    }
}
