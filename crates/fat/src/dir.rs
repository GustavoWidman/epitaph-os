use alloc::{collections::BTreeSet, string::String, vec, vec::Vec};

use crate::{long, names, put, time, word, BlockDevice, Error, Filesystem, Result};

const MAX_DIR: usize = 65536 * 32;

pub struct Entry {
    pub name: String,
    pub alias: String,
    /// Partition byte address of the short slot. Stable until a rename.
    pub position: u64,
    pub next: u64,
    start: usize,
    pub(super) slot: [u8; 32],
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.slot[11] & 16 != 0
    }
    fn matches(&self, name: &str) -> bool {
        names::matches(&self.name, name) || names::matches(&self.alias, name)
    }
}

/// Keep one handle per open inode. A handle with no position is still
/// usable after unlink, until the last user releases its clusters.
pub struct File {
    pub(super) position: Option<u64>,
    pub(super) slot: [u8; 32],
    pub(super) chain: Vec<u32>,
}

impl File {
    pub fn directory(&self) -> Result<u32> {
        if self.slot[11] & 16 == 0 {
            return Err(Error::NotDir);
        }
        self.chain.first().copied().ok_or(Error::Corrupt)
    }
    pub fn size(&self) -> u64 {
        long(&self.slot, 28) as u64
    }
    pub fn allocated(&self) -> usize {
        self.chain.len()
    }
    pub fn readonly(&self) -> bool {
        self.slot[11] & 1 != 0
    }
    pub fn mtime(&self) -> i64 {
        time::decode(word(&self.slot, 24), word(&self.slot, 22))
    }
    pub fn atime(&self) -> i64 {
        time::decode(word(&self.slot, 18), 0)
    }
    pub fn detach(&mut self) {
        self.position = None;
    }
    pub fn moved(&mut self, entry: &Entry) {
        self.position = Some(entry.position);
        self.slot = entry.slot;
    }
}

pub(super) struct Directory {
    pub(super) chain: Vec<u32>,
    bytes: Vec<u8>,
    original: Vec<u8>,
}

impl Directory {
    fn delete(&mut self, entry: &Entry) {
        for s in self.bytes[entry.start..entry.next as usize]
            .as_chunks_mut::<32>()
            .0
        {
            s[0] = 0xe5;
        }
    }
    fn insert(&mut self, slots: &[u8]) -> Result<usize> {
        let mut gap = 0;
        let mut start = self.bytes.len();
        for (i, s) in self.bytes.as_chunks::<32>().0.iter().enumerate() {
            if s[0] == 0 {
                start = i * 32 - gap;
                break;
            }
            if s[0] == 0xe5 {
                gap += 32;
                if gap == slots.len() {
                    start = (i + 1) * 32 - gap;
                    break;
                }
            } else {
                gap = 0;
            }
        }
        if start == self.bytes.len() {
            start -= gap;
        }
        let end = start + slots.len();
        if end > MAX_DIR {
            return Err(Error::NoSpace);
        }
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
        }
        self.bytes[start..end].copy_from_slice(slots);
        Ok(end - 32)
    }
}

pub(super) fn timestamp(slot: &mut [u8], now: i64) {
    let (date, clock) = time::encode(now);
    put(slot, 22, clock);
    put(slot, 24, date);
}

impl<D: BlockDevice> Filesystem<D> {
    pub(super) fn set_first(&self, slot: &mut [u8], cluster: u32) {
        put(slot, 26, cluster as u16);
        if self.bits == 32 {
            put(slot, 20, (cluster >> 16) as u16);
        }
    }
    fn first(&self, slot: &[u8]) -> u32 {
        let high = if self.bits == 32 {
            word(slot, 20) as u32
        } else {
            0
        };
        high << 16 | word(slot, 26) as u32
    }
    fn offset(&self, dir: &Directory, i: usize) -> u64 {
        let size = self.stats.cluster_bytes as usize;
        if dir.chain.is_empty() {
            self.data - self.fixed_root as u64 + i as u64
        } else {
            self.cluster(dir.chain[i / size]) + (i % size) as u64
        }
    }
    fn entry(&self, dir: &Directory, i: usize) -> Entry {
        let slot = dir.bytes[i..i + 32].try_into().unwrap();
        let alias = names::short_name(&dir.bytes[i..], self.short, self.page);
        let (start, name) = names::long_name(&dir.bytes, i).unwrap_or_else(|| (i, alias.clone()));
        Entry {
            name,
            alias,
            position: self.offset(dir, i),
            next: (i + 32) as u64,
            start,
            slot,
        }
    }

    pub(super) fn directory(&self, n: u32) -> Result<Directory> {
        let size = self.stats.cluster_bytes as usize;
        let chain = self.chain(n, MAX_DIR / size)?;
        let mut bytes = if chain.is_empty() {
            if self.fixed_root == 0 {
                return Err(Error::Corrupt);
            }
            let mut buf = vec![0; self.fixed_root];
            self.device
                .read(self.data - self.fixed_root as u64, &mut buf)?;
            buf
        } else {
            let mut buf = vec![0; size * chain.len()];
            for (&cluster, chunk) in chain.iter().zip(buf.chunks_exact_mut(size)) {
                self.device.read(self.cluster(cluster), chunk)?;
            }
            buf
        };
        let original = bytes.clone();
        if let Some(i) = bytes.as_chunks::<32>().0.iter().position(|s| s[0] == 0) {
            bytes[i * 32..].fill(0);
        }
        Ok(Directory {
            bytes,
            original,
            chain,
        })
    }
    fn entries<'a>(&'a self, dir: &'a Directory) -> impl Iterator<Item = Entry> + 'a {
        dir.bytes
            .as_chunks::<32>()
            .0
            .iter()
            .take_while(|s| s[0] != 0)
            .enumerate()
            .filter(|(_, s)| {
                s[0] != 0xe5
                    && s[11] & 8 == 0
                    && !matches!(&s[..11], b".          " | b"..         ")
            })
            .map(|(i, _)| self.entry(dir, 32 * i))
    }
    /// Directory slots record a size of zero. Derive stat's size and
    /// link count from the current chain and immediate subdirectories.
    pub fn directory_stats(&self, n: u32) -> Result<(u64, u32)> {
        let dir = self.directory(n)?;
        let children = self.entries(&dir).filter(Entry::is_dir).count();
        Ok((dir.bytes.len() as u64, 2 + children as u32))
    }

    pub fn list(&self, n: u32) -> Result<Vec<Entry>> {
        Ok(self.entries(&self.directory(n)?).collect())
    }
    fn find(&self, dir: &Directory, name: &str) -> Option<Entry> {
        self.entries(dir).find(|e| e.matches(name))
    }
    pub fn lookup(&self, n: u32, name: &str) -> Result<Entry> {
        self.find(&self.directory(n)?, name).ok_or(Error::Missing)
    }
    pub fn open(&self, entry: &Entry) -> Result<File> {
        let bytes = if entry.is_dir() {
            MAX_DIR
        } else {
            u32::MAX as usize
        };
        let size = self.stats.cluster_bytes as usize;
        let chain = self.chain(self.first(&entry.slot), bytes.div_ceil(size))?;
        if chain.len() * size < (long(&entry.slot, 28) as usize)
            || (entry.is_dir() && chain.is_empty())
        {
            return Err(Error::Corrupt);
        }
        Ok(File {
            position: Some(entry.position),
            slot: entry.slot,
            chain,
        })
    }

    fn save(&mut self, dir: &mut Directory) -> Result<()> {
        let size = self.stats.cluster_bytes as usize;
        if dir.chain.is_empty() {
            if dir.bytes.len() > self.fixed_root {
                return Err(Error::NoSpace);
            }
        } else {
            let used = dir
                .bytes
                .as_chunks::<32>()
                .0
                .iter()
                .rposition(|s| s[0] != 0 && s[0] != 0xe5)
                .map_or(0, |i| (i + 1) * 32);
            let count = used.div_ceil(size).max(1);
            self.resize(&mut dir.chain, count)?;
            dir.bytes.resize(count * size, 0);
        }
        for (i, chunk) in dir.bytes.chunks(self.sector).enumerate() {
            let at = i * self.sector;
            if dir.original.get(at..at + self.sector) != Some(chunk) {
                self.device.write(self.offset(dir, at), chunk)?;
            }
        }
        self.persist()
    }
    fn insert(&self, dir: &mut Directory, name: &str, slot: [u8; 32]) -> Result<usize> {
        let records = names::encode(name, slot, self.short, |alias| {
            dir.bytes
                .as_chunks::<32>()
                .0
                .iter()
                .any(|s| s[0] != 0xe5 && s[11] != 15 && s[..11].eq_ignore_ascii_case(alias))
        })?;
        dir.insert(&records)
    }
    pub fn create(
        &mut self,
        parent: u32,
        name: &str,
        is_dir: bool,
        readonly: bool,
        now: i64,
    ) -> Result<Entry> {
        self.check_write()?;
        let mut dir = self.directory(parent)?;
        if self.find(&dir, name).is_some() {
            return Err(Error::Exists);
        }
        let mut slot = [0; 32];
        slot[11] = if is_dir { 16 } else { 32 | u8::from(readonly) };
        timestamp(&mut slot, now);
        let (date, clock) = time::encode(now);
        put(&mut slot, 14, clock);
        put(&mut slot, 16, date);
        put(&mut slot, 18, date);
        slot[13] = (now.rem_euclid(2) * 100) as u8;
        let at = self.insert(&mut dir, name, slot)?;
        let mut chain = Vec::new();
        if is_dir {
            self.resize(&mut chain, 1)?;
            self.set_first(&mut dir.bytes[at..], chain[0]);
            let mut data = vec![0; self.stats.cluster_bytes as usize];
            slot[..11].copy_from_slice(b".          ");
            self.set_first(&mut slot, chain[0]);
            data[..32].copy_from_slice(&slot);
            slot[1] = b'.';
            self.set_first(&mut slot, if parent == self.root { 0 } else { parent });
            data[32..64].copy_from_slice(&slot);
            self.device.write(self.cluster(chain[0]), &data)?;
        }
        if let Err(error) = self.save(&mut dir) {
            if error == Error::NoSpace {
                self.resize(&mut chain, 0)?;
            }
            return Err(error);
        }
        Ok(self.entry(&dir, at))
    }

    fn removable(&self, e: &Entry, is_dir: bool) -> Result<()> {
        if e.is_dir() != is_dir {
            return Err(if is_dir { Error::NotDir } else { Error::IsDir });
        }
        if is_dir && !self.list(self.open(e)?.directory()?)?.is_empty() {
            return Err(Error::NotEmpty);
        }
        Ok(())
    }

    /// Whether directory `dir` is directory `other` or lies below it, as the
    /// `..` of each says.
    fn is_within(&self, mut dir: u32, other: u32) -> Result<bool> {
        let mut seen = BTreeSet::new();
        while dir != self.root {
            if dir == other {
                return Ok(true);
            }
            // The entries of a damaged volume may go round.
            if !seen.insert(dir) {
                return Err(Error::Corrupt);
            }
            let above = self.directory(dir)?;
            if above.bytes[32..43] != *b"..         " {
                return Err(Error::Corrupt);
            }
            dir = match self.first(&above.bytes[32..64]) {
                0 => self.root,
                above => above,
            };
        }
        Ok(false)
    }

    /// The caller releases the removed entry once no open file uses it.
    pub fn remove(&mut self, parent: u32, name: &str, is_dir: bool) -> Result<Entry> {
        self.check_write()?;
        let mut dir = self.directory(parent)?;
        let entry = self.find(&dir, name).ok_or(Error::Missing)?;
        self.removable(&entry, is_dir)?;
        dir.delete(&entry);
        self.save(&mut dir)?;
        Ok(entry)
    }
    pub fn release(&mut self, mut file: File) -> Result<()> {
        file.detach();
        self.free_detached(&mut file)
    }

    pub fn free_detached(&mut self, file: &mut File) -> Result<()> {
        if file.position.is_some() {
            return Err(Error::Invalid);
        }
        self.resize(&mut file.chain, 0)?;
        self.persist()
    }

    /// Return the old and new short slots, and a displaced entry whose
    /// storage is now the caller's to release. `Invalid` for a directory
    /// that would come to lie below itself.
    pub fn rename(
        &mut self,
        parent: u32,
        old: &str,
        target: u32,
        new: &str,
        replace: bool,
    ) -> Result<(Entry, Entry, Option<Entry>)> {
        self.check_write()?;
        let mut source = self.directory(parent)?;
        let from = self.find(&source, old).ok_or(Error::Missing)?;
        let mut other = if parent == target {
            None
        } else {
            Some(self.directory(target)?)
        };
        if from.is_dir() && parent != target && self.is_within(target, self.first(&from.slot))? {
            return Err(Error::Invalid);
        }
        let dest = other.as_mut().unwrap_or(&mut source);
        let victim = self.find(dest, new);
        if victim.is_some() && !replace {
            return Err(Error::Exists);
        }
        let victim = victim.filter(|v| v.position != from.position);
        if let Some(e) = &victim {
            self.removable(e, from.is_dir())?;
            dest.delete(e);
        }
        if parent == target {
            dest.delete(&from);
        }
        let at = self.insert(dest, new, from.slot)?;
        self.save(dest)?;
        let to = self.entry(dest, at);
        if parent != target {
            if from.is_dir() {
                let cluster = self.first(&from.slot);
                let mut child = self.directory(cluster)?;
                self.set_first(
                    &mut child.bytes[32..],
                    if target == self.root { 0 } else { target },
                );
                self.save(&mut child)?;
            }
            source.delete(&from);
            self.save(&mut source)?;
        }
        Ok((from, to, victim))
    }
}
