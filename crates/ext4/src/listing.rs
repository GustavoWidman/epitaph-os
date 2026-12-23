//! Listings of directories, which are read in pieces while others change them.
//!
//! In a directory that has an index, or gets one when it grows, names move to
//! other blocks. The position in a listing is the hash of a name there, as on
//! Linux, and the names come in the order of their positions. In any other
//! directory names stay in their places, which are the positions.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::dir::{is_dot, walk, Level, Raw, ENTRY_HEAD, MAX_LEVELS};
use crate::hash::{name_hashes, HashKind};
use crate::inode::Inode;
use crate::{BlockSource, Error, FileType, Filesystem};

/// How many names are held at a time where they are not all in one leaf.
const HELD: usize = 4096;

/// One entry `read_dir` emits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub ino: u32,
    pub file_type: FileType,
    pub name: &'a [u8],
    /// The cookie that resumes right after this entry, or with it if the next
    /// one has the same position: see [`Filesystem::read_dir_after`].
    pub next: u64,
}

/// Behind the position of every name.
const END: u64 = first_position(u32::MAX);

/// The first position of the names with the hash `major`.
const fn first_position(major: u32) -> u64 {
    ((major >> 1) as u64) << 32
}

/// The hash of the names around `position`.
fn major_at(position: u64) -> u32 {
    ((position >> 32) << 1) as u32
}

fn name_at(region: &[u8], at: usize) -> &[u8] {
    &region[at + ENTRY_HEAD..][..usize::from(region[at + 6])]
}

/// A listing in the order of the hashes, and where it is.
struct ByHash<'a, S: BlockSource> {
    fs: &'a Filesystem<S>,
    dir: &'a Inode,
    kind: HashKind,
    /// The position of the next name.
    from: u64,
    /// The names up to this one are through at that position.
    after: Option<Vec<u8>>,
    emit: &'a mut dyn FnMut(Entry<'_>) -> bool,
}

impl<S: BlockSource> ByHash<'_, S> {
    fn position(&self, name: &[u8]) -> u64 {
        self.fs.position(self.kind, name)
    }

    /// The position of `raw` if it is one of the names that are still to come,
    /// before `end`.
    fn still_comes(&self, raw: &Raw<'_>, end: u64) -> Option<u64> {
        if raw.ino == 0 || is_dot(raw.name) {
            return None;
        }
        let position = self.position(raw.name);
        let is_through = match &self.after {
            Some(after) if position == self.from => raw.name <= &after[..],
            _ => position < self.from,
        };
        (!is_through && position < end).then_some(position)
    }

    /// Emits a name. `is_shared` says that another one may follow at the same
    /// `position`. Returns whether to go on.
    fn emit(
        &mut self,
        (ino, file_type): (u32, u8),
        name: &[u8],
        position: u64,
        is_shared: bool,
    ) -> Result<bool, Error> {
        let next = position + u64::from(!is_shared);
        let entry = Entry {
            ino,
            file_type: self.fs.listed_type(ino, file_type)?,
            name,
            next,
        };
        self.from = next;
        self.after = is_shared.then(|| name.to_vec());
        Ok((self.emit)(entry))
    }

    /// Emits the names of `regions` that are before `end`. Returns whether to
    /// go on.
    fn list_regions(&mut self, regions: &[&[u8]], end: u64) -> Result<bool, Error> {
        let mut names: Vec<(u64, usize, usize)> = Vec::new();
        for (number, region) in regions.iter().enumerate() {
            walk(region, self.fs.sb.inodes_count, |at, raw| {
                if let Some(position) = self.still_comes(&raw, end) {
                    names.try_reserve(1).map_err(|_| Error::NoMemory)?;
                    names.push((position, number, at));
                }
                Ok(true)
            })?;
        }
        let name = |&(_, region, at): &(u64, usize, usize)| name_at(regions[region], at);
        names.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| name(a).cmp(name(b))));
        for (i, entry) in names.iter().enumerate() {
            let &(position, region, at) = entry;
            let is_shared = names.get(i + 1).is_some_and(|next| next.0 == position);
            let head = &regions[region][at..];
            let what = (crate::le32(head, 0), head[7]);
            if !self.emit(what, name(entry), position, is_shared)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Emits the names before `end` that are in the regions `each` has, in any
    /// order, with a bounded number of them in memory. Returns whether to go
    /// on.
    fn list_scattered(
        &mut self,
        end: u64,
        each: impl Fn(&mut dyn FnMut(&[u8]) -> Result<(), Error>) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        loop {
            let mut names: BTreeMap<(u64, Vec<u8>), (u32, u8)> = BTreeMap::new();
            let mut has_more = false;
            each(&mut |region| {
                walk(region, self.fs.sb.inodes_count, |_, raw| {
                    let Some(position) = self.still_comes(&raw, end) else {
                        return Ok(true);
                    };
                    if names.len() == HELD {
                        has_more = true;
                        let last = names.last_key_value().map(|(last, _)| last);
                        if last.is_some_and(|last| (last.0, &last.1[..]) < (position, raw.name)) {
                            return Ok(true);
                        }
                        names.pop_last();
                    }
                    names.insert((position, raw.name.to_vec()), (raw.ino, raw.file_type));
                    Ok(true)
                })
                .map(drop)
            })?;
            let mut names = names.into_iter().peekable();
            while let Some(((position, name), what)) = names.next() {
                let is_shared = match names.peek() {
                    Some(((next, _), _)) => *next == position,
                    None => has_more,
                };
                if !self.emit(what, &name, position, is_shared)? {
                    return Ok(false);
                }
            }
            if !has_more {
                return Ok(true);
            }
        }
    }

    /// Lists the directory through its index.
    fn list_indexed(&mut self) -> Result<(), Error> {
        let (fs, dir) = (self.fs, self.dir);
        let mut path = [Level::default(); MAX_LEVELS];
        let from = major_at(self.from);
        let (levels, _, mut leaf) = fs.dx_leaf(dir, &mut path, |_| from)?;
        let path = &mut path[..=levels];
        // It has no more leaves than blocks.
        let mut left = dir.size.div_ceil(u64::from(fs.sb.block_size));
        loop {
            let mut leaves = alloc::vec![leaf];
            let mut next = fs.dx_following(dir, path)?;
            // Names with the hash that the next leaf begins with are in this
            // one, too, if its lowest bit is set.
            while let Some(following) = next.filter(|next| next.hash & 1 != 0) {
                leaves.push(fs.dx_follow(dir, path, following)?);
                next = fs.dx_following(dir, path)?;
                if leaves.len() as u64 > left {
                    return Err(Error::Corrupt("htree loop"));
                }
            }
            left = left
                .checked_sub(leaves.len() as u64)
                .ok_or(Error::Corrupt("htree loop"))?;
            let end = next.map_or(u64::MAX, |next| first_position(next.hash));
            let goes_on = match leaves[..] {
                [leaf] => {
                    let block = fs.dx_leaf_block(dir, leaf)?;
                    self.list_regions(&[fs.leaf_entries(dir, &block)?], end)?
                }
                _ => self.list_scattered(end, |f| {
                    leaves.iter().try_for_each(|&leaf| {
                        let block = fs.dx_leaf_block(dir, leaf)?;
                        f(fs.leaf_entries(dir, &block)?)
                    })
                })?,
            };
            let Some(next) = next.filter(|_| goes_on) else {
                return Ok(());
            };
            if end > self.from {
                (self.from, self.after) = (end, None);
            }
            leaf = fs.dx_follow(dir, path, next)?;
        }
    }

    fn list(&mut self) -> Result<(), Error> {
        let (fs, dir) = (self.fs, self.dir);
        if dir.is_inline() {
            let regions = fs.inline_regions(dir)?.map(|(region, _)| region);
            return self.list_regions(&regions, u64::MAX).map(drop);
        }
        if !dir.is_indexed() {
            let block = fs.dir_block(dir, 0)?;
            let entries = fs.leaf_entries(dir, &block)?;
            return self.list_regions(&[entries], u64::MAX).map(drop);
        }
        match self.list_indexed() {
            // The names are all there without the index, too.
            Err(Error::Corrupt(_)) => self
                .list_scattered(u64::MAX, |f| {
                    fs.for_each_leaf(dir, 0, |_, region| f(region).map(|()| true))
                })
                .map(drop),
            result => result,
        }
    }
}

impl<S: BlockSource> Filesystem<S> {
    fn position(&self, kind: HashKind, name: &[u8]) -> u64 {
        let sb = &self.sb;
        let (major, minor) = name_hashes(kind, sb.unsigned_hash, sb.hash_seed, name);
        first_position(major) | u64::from(minor)
    }

    /// Whether the positions in a listing of `dir` are hashes, which say
    /// nothing about its size: it has an index, or gets one when it grows.
    pub fn lists_by_hash(&self, dir: &Inode) -> bool {
        let is_small = dir.is_inline() || dir.size == u64::from(self.sb.block_size);
        self.sb.dir_index && (is_small || dir.is_indexed())
    }

    /// The kind of the hashes that are the positions in `dir`.
    fn listed_kind(&self, dir: &Inode) -> Result<HashKind, Error> {
        if dir.is_inline() || !dir.is_indexed() {
            return Ok(self.hash_kind());
        }
        let root = self.dir_block(dir, 0)?;
        match self.dx_root(dir, &root) {
            Ok((kind, ..)) => Ok(kind),
            Err(Error::Corrupt(_)) => Ok(self.hash_kind()),
            Err(err) => Err(err),
        }
    }

    /// The type of the entry for inode `ino` that has the type byte
    /// `file_type`. Without the `filetype` feature it costs an inode read.
    fn listed_type(&self, ino: u32, file_type: u8) -> Result<FileType, Error> {
        let recorded = self.sb.filetype.then(|| FileType::from_dirent(file_type));
        match recorded.flatten() {
            Some(file_type) => Ok(file_type),
            None => Ok(self.inode(ino)?.file_type()),
        }
    }

    /// Emits the entries of `dir` from `cookie` on, without `.` and `..`,
    /// until `emit` returns false. Cookie 0 starts; each entry's `next`
    /// resumes right after it, whatever became of that entry and the others.
    /// It is less than 2^63 - 2^32, and grows with the entries.
    pub fn read_dir(
        &self,
        dir: &Inode,
        cookie: u64,
        emit: &mut dyn FnMut(Entry<'_>) -> bool,
    ) -> Result<(), Error> {
        self.read_dir_after(dir, cookie, b"", emit)
    }

    /// [`Filesystem::read_dir`] for a caller whose last name was `after`. More
    /// names can share a position than a caller has room for: with the name it
    /// goes on in their midst, and without it with the first of them.
    pub fn read_dir_after(
        &self,
        dir: &Inode,
        cookie: u64,
        after: &[u8],
        emit: &mut dyn FnMut(Entry<'_>) -> bool,
    ) -> Result<(), Error> {
        if dir.file_type() != FileType::Directory {
            return Err(Error::NotDir);
        }
        if !self.lists_by_hash(dir) {
            return self.list_by_place(dir, cookie, emit);
        }
        if cookie >= END {
            return Ok(());
        }
        let kind = self.listed_kind(dir)?;
        let is_there = !after.is_empty() && self.position(kind, after) == cookie;
        ByHash {
            fs: self,
            dir,
            kind,
            from: cookie,
            after: is_there.then(|| after.to_vec()),
            emit,
        }
        .list()
    }

    /// Emits the entries of `dir` where they are, from `cookie` on, the byte
    /// position of an entry in the directory, or in `i_block` followed by
    /// `system.data`. Finds each entry, whatever the index says.
    pub(crate) fn list_by_place(
        &self,
        dir: &Inode,
        cookie: u64,
        emit: &mut dyn FnMut(Entry<'_>) -> bool,
    ) -> Result<(), Error> {
        let mut visit = |base: u64, at: usize, raw: Raw<'_>| -> Result<bool, Error> {
            let position = base + at as u64;
            if position < cookie || raw.ino == 0 || is_dot(raw.name) {
                return Ok(true);
            }
            Ok(emit(Entry {
                ino: raw.ino,
                file_type: self.listed_type(raw.ino, raw.file_type)?,
                name: raw.name,
                next: position + raw.len as u64,
            }))
        };
        if dir.is_inline() {
            for (region, base) in self.inline_regions(dir)? {
                if !walk(region, self.sb.inodes_count, |at, raw| visit(base, at, raw))? {
                    break;
                }
            }
            return Ok(());
        }
        let bs = u64::from(self.sb.block_size);
        self.for_each_leaf(dir, cookie / bs, |block, region| {
            walk(region, self.sb.inodes_count, |at, raw| {
                visit(block * bs, at, raw)
            })
        })
    }
}
