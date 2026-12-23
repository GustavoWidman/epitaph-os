//! What is in a directory of an overlay.
//!
//! A directory that one layer has alone is listed as the layer lists it. Of
//! one that is merged the entries are read from every layer once, and kept
//! by a hash of their names, so that the place in a listing that a cookie
//! stands for is the same in a listing made anew.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Weak},
    vec::Vec,
};
use core::ops::Range;

use lock::Mutex;
use vfs::{DirEntry, FileType, Listing, Result};

use crate::{
    layer::Real,
    node::{Body, Node},
    shared::Shared,
};

/// More than the cookies of merged listings, which leaves room for names that
/// have the same hash.
const COOKIES: u64 = 1 << 62;

/// How many entries are taken out of a layer, or a listing, at a time: what
/// is made of them takes locks that may not be taken under those of theirs.
const STEP: usize = 64;

/// How many directories keep their listing.
const KEPT: usize = 64;

/// The directories that keep their listing, the oldest first.
static LISTED: Mutex<VecDeque<Weak<Node>>> = Mutex::new(VecDeque::new());

#[derive(Clone)]
struct Entry {
    name: Box<[u8]>,
    /// `None` if the layer does not tell.
    file_type: Option<FileType>,
    /// `None` for what is in the upper layer: whether the number is that of
    /// the file it was copied from takes a lookup to know.
    ino: Option<u64>,
}

/// The type and the number of an [`Entry`].
type Found = (Option<FileType>, Option<u64>);

/// The entries of a merged directory, by the hashes of their names.
pub struct Merged {
    entries: Mutex<BTreeMap<u64, Entry>>,
}

impl Merged {
    /// The place for `name`: the one it has, or a free one.
    fn key(shared: &Shared, entries: &BTreeMap<u64, Entry>, name: &[u8]) -> u64 {
        let mut key = shared.hash(name) & (COOKIES / 2 - 1);
        while entries.get(&key).is_some_and(|entry| *entry.name != *name) {
            key += 1;
        }
        key
    }

    /// Entry `name` is a file of the upper layer of this type now, or gone.
    pub fn set(&self, shared: &Shared, name: &[u8], file_type: Option<FileType>) {
        let mut entries = self.entries.lock();
        let key = Merged::key(shared, &entries, name);
        match file_type {
            Some(file_type) => entries.insert(
                key,
                Entry {
                    name: name.into(),
                    file_type: Some(file_type),
                    ino: None,
                },
            ),
            None => entries.remove(&key),
        };
    }
}

/// Some entries of a directory of a layer.
#[derive(Default)]
struct Step {
    names: Vec<u8>,
    entries: Vec<Raw>,
}

struct Raw {
    name: Range<usize>,
    file_type: Option<FileType>,
    ino: u64,
    next: u64,
}

impl Step {
    /// Takes the entries from `cookie` on in, and returns whether there may
    /// be more after them.
    fn fill(&mut self, dir: &Real, listing: &mut Listing, cookie: u64) -> Result<bool> {
        self.names.clear();
        self.entries.clear();
        let mut more = false;
        dir.inode.readdir_from(listing, cookie, &mut |entry| {
            more = self.entries.len() == STEP;
            if !more {
                let start = self.names.len();
                self.names.extend_from_slice(entry.name);
                self.entries.push(Raw {
                    name: start..self.names.len(),
                    file_type: entry.file_type,
                    ino: entry.ino,
                    next: entry.next,
                });
            }
            !more
        })?;
        if let Some(last) = self.entries.last() {
            listing.after.clear();
            listing
                .after
                .extend_from_slice(&self.names[last.name.clone()]);
        }
        Ok(more)
    }
}

impl Node {
    /// Lists the directory from `cookie` on. What the cookies are is settled
    /// when a listing begins: a copy of the directory to the upper layer
    /// changes nothing about it.
    pub fn list(
        &self,
        listing: &mut Listing,
        cookie: u64,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Result<()> {
        let body = self.body();
        if body.gone {
            return Ok(());
        }
        let alone = !body.is_merged() && !body.impure;
        if cookie == 0 {
            (listing.merged, listing.below) = (None, None);
        }
        if !*listing.merged.get_or_insert(!alone) {
            let dir = match body.lower.first() {
                Some(began) if !alone => began,
                _ => body.top(),
            };
            return self.list_layer(&body, dir, !alone, listing, cookie, emit);
        }
        let merged = match self.kept_listing() {
            Some(listing) => listing,
            None => {
                let _changes = self.shared.changes.lock_killable()?;
                self.listing_now()?
            }
        };
        let mut at = cookie;
        loop {
            let step: Vec<(u64, Entry)> = {
                let entries = merged.entries.lock();
                let rest = entries.range(at..).take(STEP);
                rest.map(|(&key, entry)| (key, entry.clone())).collect()
            };
            for (
                key,
                Entry {
                    name,
                    file_type,
                    ino,
                },
            ) in &step
            {
                at = key + 1;
                let ino = match ino {
                    Some(ino) => *ino,
                    None => match self.child(name)? {
                        Some(node) => vfs::Inode::metadata(&*node).ino,
                        None => continue,
                    },
                };
                let entry = DirEntry {
                    ino,
                    file_type: *file_type,
                    name,
                    next: at,
                };
                if !emit(entry) {
                    return Ok(());
                }
            }
            if step.len() < STEP {
                return Ok(());
            }
        }
    }

    /// Lists `dir`, a directory of a layer. With `stale` its entries are
    /// asked for in the overlay, which may have others by now.
    fn list_layer(
        &self,
        body: &Body,
        dir: &Real,
        stale: bool,
        listing: &mut Listing,
        cookie: u64,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Result<()> {
        let below = listing.below.get_or_insert_default();
        below.after.clone_from(&listing.after);
        let mut step = Step::default();
        let mut at = cookie;
        loop {
            let more = step.fill(dir, below, at)?;
            for Raw {
                name,
                file_type,
                ino,
                next,
            } in &step.entries
            {
                at = *next;
                let name = &step.names[name.clone()];
                let doubtful = stale || may_be_whiteout(body, *file_type);
                if doubtful && self.child(name)?.is_none() {
                    continue;
                }
                let entry = DirEntry {
                    ino: self.shared.listed_number(dir, *ino),
                    file_type: *file_type,
                    name,
                    next: at,
                };
                if !emit(entry) {
                    return Ok(());
                }
            }
            if !more {
                return Ok(());
            }
        }
    }

    fn kept_listing(&self) -> Option<Arc<Merged>> {
        self.listing.lock().clone()
    }

    /// The entries of the directory. The caller holds [`Shared::changes`].
    fn listing_now(&self) -> Result<Arc<Merged>> {
        if let Some(listing) = self.kept_listing() {
            return Ok(listing);
        }
        let shared = &self.shared;
        let body = self.body();
        // Without a type: there is none, whatever is below.
        let mut merged: BTreeMap<Vec<u8>, Option<Found>> = BTreeMap::new();
        for real in body.upper.iter().chain(&*body.lower) {
            for listed in real.list(shared.reader())? {
                if merged.contains_key(&listed.name) {
                    continue;
                }
                let mut entry = Some((
                    listed.file_type,
                    match real.layer.at {
                        0 => None,
                        _ => Some(shared.listed_number(real, listed.ino)),
                    },
                ));
                if may_be_whiteout(&body, listed.file_type) {
                    let file = real.child(&listed.name, None)?;
                    if file.is_none_or(|file| shared.whiteout(&file, &file.metadata())) {
                        entry = None;
                    }
                }
                merged.insert(listed.name, entry);
            }
        }
        let mut entries = BTreeMap::new();
        for (name, entry) in merged {
            if let Some((file_type, ino)) = entry {
                let key = Merged::key(shared, &entries, &name);
                let name = name.into();
                entries.insert(
                    key,
                    Entry {
                        name,
                        file_type,
                        ino,
                    },
                );
            }
        }
        let listing = Arc::new(Merged {
            entries: Mutex::new(entries),
        });
        self.keep_listing(listing.clone());
        Ok(listing)
    }

    /// Keeps `listing` until enough others are.
    fn keep_listing(&self, listing: Arc<Merged>) {
        let old = self.listing.lock().replace(listing);
        drop(old);
        let oldest = {
            let mut listed = LISTED.lock();
            listed.push_back(self.weak());
            match listed.len() > KEPT {
                true => listed.pop_front(),
                false => None,
            }
        };
        if let Some(oldest) = oldest.and_then(|oldest| oldest.upgrade()) {
            if !core::ptr::eq(&*oldest, self) {
                let listing = oldest.listing.lock().take();
                drop(listing);
            }
        }
    }

    /// Whether nothing is in the directory. The caller holds
    /// [`Shared::changes`].
    pub fn is_empty(&self) -> Result<bool> {
        let body = self.body();
        if body.is_merged() || body.impure {
            return Ok(self.listing_now()?.entries.lock().is_empty());
        }
        let mut empty = true;
        let mut listing = Listing::default();
        self.list_layer(&body, body.top(), false, &mut listing, 0, &mut |_| {
            empty = false;
            false
        })?;
        Ok(empty)
    }
}

/// Whether an entry of this type may stand for the absence of its name.
fn may_be_whiteout(body: &Body, file_type: Option<FileType>) -> bool {
    match file_type {
        Some(FileType::CharDevice) | None => true,
        Some(file_type) => body.marked && file_type == FileType::Regular,
    }
}

impl Shared {
    /// The number that an entry of `dir`, a directory of a layer, is listed
    /// with.
    fn listed_number(&self, dir: &Real, ino: u64) -> u64 {
        self.number(dir.layer.fs, ino, false, 0).1
    }
}
