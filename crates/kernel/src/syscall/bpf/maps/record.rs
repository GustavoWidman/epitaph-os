//! Maps on their way to the next kernel, with their entries.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    cmp::Reverse,
    sync::atomic::{AtomicU64, Ordering},
};

use abi::Errno;
use handover::{
    parts::{BpfMap, BpfMapKind},
    Bytes, Why,
};

use super::{address, prefix, Data, Table, Trie, ARRAY, HASH, LPM_TRIE, MAPS};
use crate::{
    kexec::{
        memory::{gather, list_of},
        programs::refused,
    },
    sync::IrqSpinLock,
};

const WORD: usize = size_of::<u64>();
const NO_PREFIX: Why = Why::Value("no such prefix");

/// All maps that there are, in the order of their numbers.
pub fn all() -> Result<Vec<Arc<Table>>, Errno> {
    let mut all = Vec::new();
    gather(&mut all, |take| {
        let maps = MAPS.lock();
        maps.known
            .values()
            .filter_map(Weak::upgrade)
            .for_each(|map| take(&map));
    })?;
    Ok(all)
}

/// The number of the last one that somebody made.
pub fn last() -> u32 {
    MAPS.lock().last
}

/// Has `maps` be known, and no other get a number up to `last`.
pub fn go_on<'a>(maps: impl Iterator<Item = &'a Arc<Table>>, last: u32) {
    let mut all = MAPS.lock();
    all.last = last;
    all.known
        .extend(maps.map(|map| (map.id, Arc::downgrade(map))));
}

/// The numbers in these bytes.
fn words(bytes: &[u8]) -> impl ExactSizeIterator<Item = AtomicU64> + '_ {
    let (words, _) = bytes.as_chunks::<WORD>();
    words
        .iter()
        .map(|word| AtomicU64::new(u64::from_ne_bytes(*word)))
}

/// The kind as `BPF_MAP_CREATE` has it.
fn number_of(kind: &BpfMapKind) -> u32 {
    match kind {
        BpfMapKind::Array => ARRAY,
        BpfMapKind::Hash => HASH,
        BpfMapKind::Prefixes => LPM_TRIE,
    }
}

/// The entries of `left`, which is no array, as keys and values.
fn pairs(left: &BpfMap) -> impl Iterator<Item = (&[u8], &[u8])> + Clone {
    let entries = left.entries.0.chunks_exact(left.entry_room());
    entries.map(|entry| entry.split_at(left.key as usize))
}

fn add_words(entries: &mut Vec<u8>, words: &[AtomicU64]) {
    for word in words {
        entries.extend(word.load(Ordering::Relaxed).to_ne_bytes());
    }
}

impl Table {
    /// The bytes of its entries in a record.
    fn room(&self) -> usize {
        let of_key = self.key + self.value.next_multiple_of(WORD);
        match &self.data {
            Data::Array(words) => words.len() * WORD,
            Data::Hash(entries, _) => entries.lock().len() * of_key,
            Data::Trie(trie, _) => trie.lock().entries.len() * of_key,
        }
    }

    pub fn number(&self) -> u32 {
        self.id
    }

    /// Whether it has more than a record takes.
    pub fn is_too_large(&self) -> bool {
        self.room() > BpfMap::MOST
    }

    /// What the next kernel makes it of. Nobody changes it meanwhile.
    pub fn recorded(&self) -> Result<BpfMap, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            id,
            name,
            key,
            value,
            limit,
            flags,
            frozen,
            data,
            // A map that goes on has nobody who waits.
            head: _,
        } = self;
        if self.is_too_large() {
            return Err(refused(&format_args!("BPF map {id} is too large")));
        }
        let mut bytes = list_of(self.room())?;
        let kind = match data {
            Data::Array(words) => {
                add_words(&mut bytes, words);
                BpfMapKind::Array
            }
            Data::Hash(entries, _) => {
                for (key, value) in entries.lock().iter() {
                    bytes.extend_from_slice(key);
                    add_words(&mut bytes, value);
                }
                BpfMapKind::Hash
            }
            Data::Trie(trie, _) => {
                for ((_, Reverse(bits)), (address, value)) in &trie.lock().entries {
                    bytes.extend(bits.to_ne_bytes());
                    bytes.extend_from_slice(&address.to_be_bytes()[..key - size_of::<u32>()]);
                    add_words(&mut bytes, value);
                }
                BpfMapKind::Prefixes
            }
        };
        Ok(BpfMap {
            number: *id,
            kind,
            name: *name,
            key: *key as u32,
            value: *value as u32,
            most_entries: *limit,
            flags: *flags,
            is_frozen: *frozen.lock(),
            entries: Bytes(bytes),
        })
    }

    /// Whether this kernel takes `left` for a map. This takes no memory.
    pub fn check_left(left: &BpfMap) -> Result<(), Why> {
        let (kind, key, value) = (
            number_of(&left.kind),
            left.key as usize,
            left.value as usize,
        );
        Self::check(kind, key, value, left.most_entries, left.flags)
            .map_err(|_| Why::Value("a map that this kernel does not have"))?;
        let keys = pairs(left).map(|(key, _)| key);
        let rise = match left.kind {
            BpfMapKind::Array => true,
            BpfMapKind::Hash => keys.is_sorted_by(|one, next| one < next),
            BpfMapKind::Prefixes => {
                if !keys.clone().all(|key| address(key).is_some()) {
                    return Err(NO_PREFIX);
                }
                let places = keys.filter_map(address);
                let places = places.map(|(address, bits)| prefix(address, bits));
                places.is_sorted_by(|one, next| one < next)
            }
        };
        rise.then_some(())
            .ok_or(Why::Value("keys out of order, or one that is there twice"))
    }

    /// The map of the last kernel, which nobody knows yet.
    pub fn arrived(left: &BpfMap) -> Result<Arc<Self>, Why> {
        Self::check_left(left)?;
        let BpfMap {
            number,
            kind,
            name,
            key,
            value,
            most_entries,
            flags,
            is_frozen,
            entries: Bytes(entries),
        } = left;
        let (key, value) = (*key as usize, *value as usize);
        let data = match kind {
            BpfMapKind::Array => {
                let given = words(entries);
                let mut all = list_of(given.len()).map_err(|_| Why::NoMemory)?;
                all.extend(given);
                Data::Array(Arc::new(all))
            }
            BpfMapKind::Hash => {
                let mut all = BTreeMap::new();
                for (key, value) in pairs(left) {
                    all.insert(key.to_vec(), words(value).collect());
                }
                Data::Hash(IrqSpinLock::new(all), Arc::default())
            }
            BpfMapKind::Prefixes => {
                let mut all = Trie::default();
                for (key, value) in pairs(left) {
                    let (address, bits) = address(key).ok_or(NO_PREFIX)?;
                    let prefix = prefix(address, bits);
                    let entry = (address, words(value).collect());
                    all.entries.insert(prefix, entry);
                    *all.lengths.entry(prefix.1).or_default() += 1;
                }
                Data::Trie(IrqSpinLock::new(all), Arc::default())
            }
        };
        Ok(Arc::new(Self {
            id: *number,
            name: *name,
            key,
            value,
            limit: *most_entries,
            flags: *flags,
            frozen: IrqSpinLock::new(*is_frozen),
            data,
            head: Arc::default(),
        }))
    }
}
