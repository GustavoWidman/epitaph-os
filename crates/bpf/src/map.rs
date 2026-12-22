//! What an extended program can see of a map.

use alloc::{sync::Arc, vec::Vec};
use core::{
    ops::Range,
    sync::atomic::{AtomicU64, Ordering},
};

pub trait Map: Send + Sync {
    fn id(&self) -> u32;
    fn key_size(&self) -> usize;
    fn value_size(&self) -> usize;
    /// Incremented after changing which keys are present. Permanent
    /// arrays have no such dependency, even when a word is reset.
    fn revision(&self) -> Option<&Arc<AtomicU64>> {
        None
    }
    fn lookup(&self, key: &[u8]) -> Option<Value<'_>>;
    /// The entry a program names without a lookup, as it does with its
    /// global data: the one of an array that has no other.
    fn only(&self) -> Option<Value<'_>> {
        None
    }
    /// Whether programs may write to the entries.
    fn writable(&self) -> bool {
        true
    }
    /// Whether neither programs nor processes can change the entries.
    fn constant(&self) -> bool {
        false
    }
}

/// Array entries live as long as the array. A trie entry may disappear
/// between lookup and use, so the lookup takes a reference of its own.
#[derive(Clone, Debug)]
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
    /// The number that `size` bytes at byte `at` hold. Each word is read at
    /// once, so an aligned number is never torn.
    pub fn load(&self, at: usize, size: usize) -> Option<u64> {
        let words = self.words();
        let mut bytes = [0; 8];
        let mut from = None;
        for (byte, into) in (at..).zip(bytes.get_mut(..size)?) {
            let word = match from {
                Some((index, word)) if index == byte / 8 => word,
                _ => words.get(byte / 8)?.load(Ordering::Relaxed),
            };
            from = Some((byte / 8, word));
            *into = word.to_ne_bytes()[byte % 8];
        }
        Some(u64::from_ne_bytes(bytes))
    }

    /// Puts the low `size` bytes of `number` at byte `at`.
    pub fn store(&self, at: usize, size: usize, number: u64) -> Option<()> {
        let words = self.words();
        let bytes = number.to_ne_bytes();
        let (mut at, mut rest) = (at, bytes.get(..size)?);
        while !rest.is_empty() {
            let start = at % 8;
            let (now, later) = rest.split_at(rest.len().min(8 - start));
            let change = |word: u64| {
                let mut word = word.to_ne_bytes();
                word[start..start + now.len()].copy_from_slice(now);
                Some(u64::from_ne_bytes(word))
            };
            let word = words.get(at / 8)?;
            let _ = word.try_update(Ordering::Relaxed, Ordering::Relaxed, change);
            at += now.len();
            rest = later;
        }
        Some(())
    }

    /// Adds `number` to the aligned four or eight bytes at byte `at`.
    pub fn add(&self, at: usize, size: usize, number: u64) -> Option<()> {
        let word = self.words().get(at / 8)?;
        if size == 8 {
            word.fetch_add(number, Ordering::Relaxed);
            return Some(());
        }
        let start = at % 8;
        let change = |word: u64| {
            let mut word = word.to_ne_bytes();
            let half: &mut [u8; 4] = word.get_mut(start..)?.first_chunk_mut()?;
            *half = u32::from_ne_bytes(*half)
                .wrapping_add(number as u32)
                .to_ne_bytes();
            Some(u64::from_ne_bytes(word))
        };
        word.try_update(Ordering::Relaxed, Ordering::Relaxed, change)
            .ok()?;
        Some(())
    }
}
