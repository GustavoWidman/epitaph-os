//! Array, hash and longest-prefix maps held by descriptors and loaded programs.

pub mod record;

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    cmp::Reverse,
    fmt,
    ops::Bound,
    sync::atomic::{AtomicU64, Ordering},
};

use abi::{Errno, OpenFlags};
use bpf::map::{Map, Value};
use cred::Capability;
use vfs::{FileOps, OpenFile, PollEvents, PollHead};

use super::{capable, file, name, Attributes, Fields, Result};
use crate::{
    mm::asked,
    poll, process,
    sync::{IrqSpinLock, SpinLock},
    uaccess,
};

const HASH: u32 = 1;
const ARRAY: u32 = 2;
const LPM_TRIE: u32 = 11;
const NO_PREALLOC: u32 = 1;
/// `BPF_F_RDONLY_PROG`: programs do not write to the entries.
const READ_ONLY: u32 = 1 << 7;
/// `MAX_BPF_STACK`, the longest key: a program has one on its stack.
const LONGEST_KEY: usize = 512;
const NOEXIST: u64 = 1;
const EXIST: u64 = 2;

/// The maps there are, by number.
static MAPS: SpinLock<Maps> = SpinLock::new(Maps {
    known: BTreeMap::new(),
    last: 0,
});

struct Maps {
    known: BTreeMap<u32, Weak<Table>>,
    last: u32,
}

pub struct Table {
    id: u32,
    name: [u8; 16],
    key: usize,
    value: usize,
    limit: u32,
    flags: u32,
    /// `BPF_MAP_FREEZE`: processes do not write to the entries any more.
    /// Held during each write of theirs.
    frozen: IrqSpinLock<bool>,
    data: Data,
    /// Nothing about a map changes what `poll` says, so it wakes nobody.
    head: Arc<poll::Head>,
}

enum Data {
    Array(Arc<Vec<AtomicU64>>),
    Hash(IrqSpinLock<Entries>, Arc<AtomicU64>),
    Trie(IrqSpinLock<Trie>, Arc<AtomicU64>),
}

type Entries = BTreeMap<Vec<u8>, Arc<[AtomicU64]>>;

/// The last address in a prefix sorts after every address in its left
/// subtree. Among equal ends, longer prefixes come first. This gives
/// GET_NEXT_KEY the postorder of Linux's trie without a walk from the root.
type Prefix = (u128, Reverse<u32>);

#[derive(Default)]
struct Trie {
    entries: BTreeMap<Prefix, (u128, Arc<[AtomicU64]>)>,
    /// Only lengths present in the table need a probe, at most 129.
    lengths: BTreeMap<Reverse<u32>, usize>,
}

fn prefix(address: u128, bits: u32) -> Prefix {
    (
        address | u128::MAX.checked_shr(bits).unwrap_or(0),
        Reverse(bits),
    )
}

fn index(key: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(key.get(..4)?.try_into().ok()?))
}

fn address(key: &[u8]) -> Option<(u128, u32)> {
    let bits = index(key)?;
    let bytes = &key[4..];
    if bits as usize > bytes.len() * 8 || bytes.len() > 16 {
        return None;
    }
    let mut full = [0; 16];
    full[..bytes.len()].copy_from_slice(bytes);
    Some((u128::from_be_bytes(full), bits))
}

impl Map for Table {
    fn id(&self) -> u32 {
        self.id
    }
    fn key_size(&self) -> usize {
        self.key
    }
    fn value_size(&self) -> usize {
        self.value
    }

    fn revision(&self) -> Option<&Arc<AtomicU64>> {
        match &self.data {
            Data::Array(_) => None,
            Data::Hash(_, revision) | Data::Trie(_, revision) => Some(revision),
        }
    }

    fn lookup(&self, key: &[u8]) -> Option<Value<'_>> {
        match &self.data {
            Data::Array(words) => {
                let stride = self.value.div_ceil(8);
                let start = index(key)? as usize * stride;
                (start + stride <= words.len())
                    .then_some(Value::Array(words, start..start + stride))
            }
            Data::Hash(entries, _) => entries.lock().get(key).cloned().map(Value::Entry),
            Data::Trie(trie, _) => {
                let (ip, bits) = address(key)?;
                let trie = trie.lock();
                // A single prefix needs only a masked comparison.
                if trie.entries.len() == 1 {
                    let (&p, (_, value)) = trie.entries.first_key_value()?;
                    let (_, Reverse(length)) = p;
                    return (length <= bits && prefix(ip, length) == p)
                        .then(|| Value::Entry(value.clone()));
                }
                for (&Reverse(length), _) in trie.lengths.range(Reverse(bits)..) {
                    if let Some((_, value)) = trie.entries.get(&prefix(ip, length)) {
                        return Some(Value::Entry(value.clone()));
                    }
                }
                None
            }
        }
    }

    fn only(&self) -> Option<Value<'_>> {
        let is_one = matches!(self.data, Data::Array(_)) && self.limit == 1;
        is_one.then(|| self.lookup(&[0; 4])).flatten()
    }

    fn writable(&self) -> bool {
        self.flags & READ_ONLY == 0
    }

    fn constant(&self) -> bool {
        !self.writable() && *self.frozen.lock()
    }
}

impl Table {
    /// `EINVAL` or `E2BIG` unless there is such a map.
    fn check(kind: u32, key: usize, value: usize, limit: u32, flags: u32) -> Result<()> {
        if limit == 0 || value == 0 {
            return Err(Errno::EINVAL);
        }
        match (kind, flags) {
            (ARRAY, _) if key == 4 && flags & !READ_ONLY == 0 => Ok(()),
            (HASH, _) if key != 0 && flags & !(NO_PREALLOC | READ_ONLY) == 0 => {
                match key > LONGEST_KEY || value > 65536 {
                    true => Err(Errno::E2BIG),
                    false => Ok(()),
                }
            }
            (LPM_TRIE, NO_PREALLOC) if (5..=20).contains(&key) && value <= 65536 => Ok(()),
            _ => Err(Errno::EINVAL),
        }
    }

    fn update(&self, key: &[u8], value: &[u8], flags: u64) -> Result {
        if flags > EXIST {
            return Err(Errno::EINVAL);
        }
        let words = value.chunks(8).map(|chunk| {
            let mut bytes = [0; 8];
            bytes[..chunk.len()].copy_from_slice(chunk);
            u64::from_ne_bytes(bytes)
        });
        let frozen = self.frozen.lock();
        if *frozen {
            return Err(Errno::EPERM);
        }
        match &self.data {
            Data::Array(_) => {
                let entry = self.lookup(key).ok_or(Errno::E2BIG)?;
                if flags == NOEXIST {
                    return Err(Errno::EEXIST);
                }
                for (word, new) in entry.words().iter().zip(words) {
                    word.store(new, Ordering::Relaxed);
                }
            }
            Data::Hash(entries, revision) => {
                let value = words.map(AtomicU64::new).collect();
                let mut entries = entries.lock();
                match entries.contains_key(key) {
                    true if flags == NOEXIST => return Err(Errno::EEXIST),
                    false if flags == EXIST => return Err(Errno::ENOENT),
                    false if entries.len() >= self.limit as usize => return Err(Errno::E2BIG),
                    _ => {}
                }
                entries.insert(key.to_vec(), value);
                revision.fetch_add(1, Ordering::Release);
            }
            Data::Trie(trie, revision) => {
                let (ip, bits) = address(key).ok_or(Errno::EINVAL)?;
                let p = prefix(ip, bits);
                let value = words.map(AtomicU64::new).collect();
                let mut trie = trie.lock();
                if trie.entries.contains_key(&p) {
                    if flags == NOEXIST {
                        return Err(Errno::EEXIST);
                    }
                } else {
                    if flags == EXIST {
                        return Err(Errno::ENOENT);
                    }
                    if trie.entries.len() >= self.limit as usize {
                        return Err(Errno::ENOSPC);
                    }
                    *trie.lengths.entry(p.1).or_default() += 1;
                }
                trie.entries.insert(p, (ip, value));
                revision.fetch_add(1, Ordering::Release);
            }
        }
        Ok(0)
    }

    fn delete(&self, key: &[u8]) -> Result {
        let frozen = self.frozen.lock();
        if *frozen {
            return Err(Errno::EPERM);
        }
        let (trie, revision) = match &self.data {
            Data::Array(_) => return Err(Errno::EINVAL),
            Data::Hash(entries, revision) => {
                entries.lock().remove(key).ok_or(Errno::ENOENT)?;
                revision.fetch_add(1, Ordering::Release);
                return Ok(0);
            }
            Data::Trie(trie, revision) => (trie, revision),
        };
        let (ip, bits) = address(key).ok_or(Errno::EINVAL)?;
        let p = prefix(ip, bits);
        let mut trie = trie.lock();
        trie.entries.remove(&p).ok_or(Errno::ENOENT)?;
        revision.fetch_add(1, Ordering::Release);
        if let Some(count) = trie.lengths.get_mut(&p.1) {
            *count -= 1;
            if *count == 0 {
                trie.lengths.remove(&p.1);
            }
        }
        Ok(0)
    }

    fn next(&self, key: Option<&[u8]>) -> Result<Vec<u8>> {
        match &self.data {
            Data::Array(_) => {
                let next = key
                    .and_then(index)
                    .filter(|&i| i < self.limit)
                    .map_or(0, |i| i + 1);
                if next == self.limit {
                    return Err(Errno::ENOENT);
                }
                Ok(next.to_ne_bytes().to_vec())
            }
            Data::Hash(entries, _) => {
                let entries = entries.lock();
                let after = key.filter(|&key| entries.contains_key(key));
                let after = after.map_or(Bound::Unbounded, Bound::Excluded);
                let mut rest = entries.range::<[u8], _>((after, Bound::Unbounded));
                Ok(rest.next().ok_or(Errno::ENOENT)?.0.clone())
            }
            Data::Trie(trie, _) => {
                let trie = trie.lock();
                let after = key
                    .and_then(address)
                    .map(|(ip, bits)| prefix(ip, bits))
                    .filter(|p| trie.entries.contains_key(p))
                    .map_or(Bound::Unbounded, Bound::Excluded);
                let ((_, Reverse(bits)), (ip, _)) = trie
                    .entries
                    .range((after, Bound::Unbounded))
                    .next()
                    .ok_or(Errno::ENOENT)?;
                let mut next = bits.to_ne_bytes().to_vec();
                next.extend_from_slice(&ip.to_be_bytes()[..self.key - 4]);
                Ok(next)
            }
        }
    }

    fn kind(&self) -> u32 {
        match self.data {
            Data::Array(_) => ARRAY,
            Data::Hash(..) => HASH,
            Data::Trie(..) => LPM_TRIE,
        }
    }

    pub(super) fn info(&self, attr: &Attributes) -> Result {
        let mut info = Fields::<26>::read(attr.long(8), attr.word(4))?;
        info.words.fill(0);
        info.words[..6].copy_from_slice(&[
            self.kind(),
            self.id,
            self.key as u32,
            self.value as u32,
            self.limit,
            self.flags,
        ]);
        for (word, bytes) in info.words[6..10].iter_mut().zip(self.name.as_chunks().0) {
            *word = u32::from_ne_bytes(*bytes);
        }
        let bytes: Vec<_> = info
            .words
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect();
        uaccess::copy_to_user(info.address, &bytes[..info.size])?;
        attr.put(4, info.size as u32)?;
        Ok(0)
    }
}

impl FileOps for Table {
    fn read(&self, _: &OpenFile, _: &mut [u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }
    fn write(&self, _: &OpenFile, _: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }
    /// As Linux's `bpf_map_poll` for a map that has nothing to wait for.
    fn poll(&self, _: &OpenFile) -> PollEvents {
        PollEvents::ERR
    }
    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }
    fn name(&self) -> Vec<u8> {
        b"anon_inode:bpf-map".to_vec()
    }
    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        write!(out, "map_type:\t{}\nkey_size:\t{}\nvalue_size:\t{}\nmax_entries:\t{}\nmap_flags:\t{:#x}\nmap_id:\t{}\nfrozen:\t{}\n", self.kind(), self.key, self.value, self.limit, self.flags, self.id, u32::from(*self.frozen.lock()))
    }
}

pub(super) fn create(attr: &Attributes) -> Result {
    attr.end_at(44)?;
    let (kind, key, value, limit, flags) = (
        attr.word(0),
        attr.word(4) as usize,
        attr.word(8) as usize,
        attr.word(12),
        attr.word(16),
    );
    if attr.long(20) != 0 {
        return Err(Errno::EINVAL);
    }
    Table::check(kind, key, value, limit, flags)?;
    if !capable(Capability::Bpf) && (super::unprivileged_disabled() != 0 || kind == LPM_TRIE) {
        return Err(Errno::EPERM);
    }
    let name = name(attr, 28)?;
    let data = match kind {
        ARRAY => {
            let count = value.div_ceil(8).saturating_mul(limit as usize);
            if count > 8 * 1024 * 1024 {
                return Err(Errno::ENOMEM);
            }
            let words = asked::list(count, (0..count).map(|_| AtomicU64::default()))?;
            Data::Array(Arc::new(words))
        }
        HASH => Data::Hash(IrqSpinLock::default(), Arc::default()),
        _ => Data::Trie(IrqSpinLock::default(), Arc::default()),
    };
    let table = {
        let mut maps = MAPS.lock();
        maps.known.retain(|_, map| map.strong_count() > 0);
        let id = loop {
            maps.last = maps.last % (i32::MAX as u32) + 1;
            if !maps.known.contains_key(&maps.last) {
                break maps.last;
            }
        };
        let table = Arc::new(Table {
            id,
            name,
            key,
            value,
            limit,
            flags,
            frozen: IrqSpinLock::new(false),
            data,
            head: Arc::default(),
        });
        maps.known.insert(id, Arc::downgrade(&table));
        table
    };
    let file = OpenFile::anonymous(table, OpenFlags::O_RDWR)?;
    Ok(process::install(file, true)? as u64)
}

pub(super) fn table(fd: u32) -> Result<Arc<Table>> {
    file(fd)?.ops_as::<Table>().ok_or(Errno::EINVAL)
}

/// `BPF_MAP_FREEZE`
pub(super) fn freeze(attr: &Attributes) -> Result {
    attr.end_at(4)?;
    let table = table(attr.word(0))?;
    let mut frozen = table.frozen.lock();
    match core::mem::replace(&mut *frozen, true) {
        // Its descriptors do not count as writable any more.
        true => Err(Errno::EPERM),
        false => Ok(0),
    }
}

pub(super) fn element(command: u32, attr: &Attributes) -> Result {
    attr.end_at(32)?;
    let table = table(attr.word(0))?;
    let flags = attr.long(24);
    if command != 2 && flags != 0 {
        return Err(Errno::EINVAL);
    }
    let key = attr.long(8);
    let value = attr.long(16);
    if command == 4 {
        let key = (key != 0)
            .then(|| uaccess::read_vec(key, table.key))
            .transpose()?;
        uaccess::copy_to_user(value, &table.next(key.as_deref())?)?;
        return Ok(0);
    }
    let key = uaccess::read_vec(key, table.key)?;
    match command {
        1 => {
            let entry = table.lookup(&key).ok_or(Errno::ENOENT)?;
            let words = entry.words().iter();
            let bytes = words.flat_map(|word| word.load(Ordering::Relaxed).to_ne_bytes());
            let bytes = asked::list(table.value, bytes)?;
            uaccess::copy_to_user(value, &bytes)?;
            Ok(0)
        }
        2 => table.update(&key, &uaccess::read_vec(value, table.value)?, flags),
        _ => table.delete(&key),
    }
}
