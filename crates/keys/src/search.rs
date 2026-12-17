//! Finding a key in a keyring and those in it.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::Errno;
use cred::Cred;

use crate::key::{Index, Key, KeyType, Need};
use crate::Result;

/// How many keyrings deep a search goes, and a link may nest them.
pub(crate) const DEPTH_MAX: usize = 6;

/// What a search looks for, and on whose behalf.
pub(crate) struct Search<'a> {
    pub(crate) index: &'a Index,
    /// The very key, for one that is there under its name already.
    pub(crate) wanted: Option<&'a Arc<Key>>,
    pub(crate) cred: &'a Cred,
    pub(crate) now: i64,
    /// Whether it may be any key, of use or not.
    pub(crate) any_state: bool,
    /// Whether an expired key is as good as none.
    pub(crate) skips_expired: bool,
    /// Whether it goes into the keyrings in the keyring.
    pub(crate) recurses: bool,
    /// Why it found nothing: the last thing that kept it from a key.
    pub(crate) failure: Errno,
    /// The keyrings it has been in, with how deep it was there. One may be
    /// in many others, so that the ways to it are far more than there are
    /// keyrings.
    pub(crate) seen: BTreeMap<i32, usize>,
}

enum Verdict {
    Found,
    /// The key it looks for, and not one it may have.
    Withheld,
    Other,
}

impl Search<'_> {
    /// The key in or below `ring`, or `ring` itself. `ENOTDIR` if that is no
    /// keyring, `EACCES` if it may not be searched, and `EAGAIN` if the key
    /// is not there.
    pub(crate) fn run(&mut self, ring: &Arc<Key>, possessed: bool) -> Result<Arc<Key>> {
        if ring.kind() != KeyType::Keyring {
            return Err(Errno::ENOTDIR);
        }
        ring.permits(self.cred, possessed, Need::Search)?;
        self.failure = Errno::EAGAIN;
        self.seen.clear();
        if ring.index == *self.index {
            match self.judge(ring, possessed) {
                Verdict::Found => return Ok(ring.clone()),
                Verdict::Withheld => return Err(self.failure),
                Verdict::Other => {}
            }
        }
        self.descend(ring, possessed, 0).ok_or(self.failure)
    }

    fn judge(&mut self, key: &Arc<Key>, possessed: bool) -> Verdict {
        if !self.any_state {
            let body = key.body.lock();
            if body.gone() {
                self.failure = Errno::EKEYREVOKED;
                return Verdict::Withheld;
            }
            if body.expired(self.now) {
                if !self.skips_expired {
                    self.failure = Errno::EKEYEXPIRED;
                }
                return Verdict::Withheld;
            }
            if body.negative {
                self.failure = Errno::ENOKEY;
                return Verdict::Withheld;
            }
        }
        if self.wanted.is_some_and(|wanted| !Arc::ptr_eq(wanted, key)) {
            return Verdict::Other;
        }
        if key.permits(self.cred, possessed, Need::Search).is_err() {
            self.failure = Errno::EACCES;
            return Verdict::Withheld;
        }
        Verdict::Found
    }

    fn descend(&mut self, ring: &Arc<Key>, possessed: bool, depth: usize) -> Option<Arc<Key>> {
        let (found, below) = {
            let body = ring.body.lock();
            if body.gone() {
                return None;
            }
            let below = match self.recurses && depth < DEPTH_MAX {
                true => keyrings(&body.links),
                false => Vec::new(),
            };
            (body.links.get(self.index).cloned(), below)
        };
        if let Some(key) = found {
            if let Verdict::Found = self.judge(&key, possessed) {
                return Some(key);
            }
        }
        for inner in below {
            if inner.permits(self.cred, possessed, Need::Search).is_err()
                || self.seen.get(&inner.serial).is_some_and(|&at| at <= depth)
            {
                continue;
            }
            self.seen.insert(inner.serial, depth);
            if let Some(found) = self.descend(&inner, possessed, depth + 1) {
                return Some(found);
            }
        }
        None
    }
}

/// The numbers of the keys that who has `cred` possesses through `rings`,
/// as a search for each would find them.
pub(crate) fn possessed(rings: &[Arc<Key>], cred: &Cred) -> BTreeSet<i32> {
    let permitted = |key: &Arc<Key>| key.permits(cred, true, Need::Search).is_ok();
    let mut all = BTreeSet::new();
    let mut seen: BTreeMap<i32, usize> = BTreeMap::new();
    let rings = rings.iter().filter(|ring| permitted(ring));
    let mut left: Vec<(Arc<Key>, usize)> = rings.map(|ring| (ring.clone(), 0)).collect();
    while let Some((ring, depth)) = left.pop() {
        all.insert(ring.serial);
        let body = ring.body.lock();
        if body.gone() {
            continue;
        }
        for key in body.links.values().filter(|key| permitted(key)) {
            all.insert(key.serial);
            let nearer = seen.get(&key.serial).is_none_or(|&at| at > depth);
            if key.kind() == KeyType::Keyring && depth < DEPTH_MAX && nearer {
                seen.insert(key.serial, depth);
                left.push((key.clone(), depth + 1));
            }
        }
    }
    all
}

pub(crate) fn keyrings(links: &BTreeMap<Index, Arc<Key>>) -> Vec<Arc<Key>> {
    let of_type = links
        .iter()
        .take_while(|((kind, _), _)| *kind == KeyType::Keyring);
    of_type.map(|(_, key)| key.clone()).collect()
}

/// `EDEADLK` if `outer` is `inner` or somewhere in it, so that a link to
/// `inner` in `outer` would close a circle, and `ELOOP` if `inner` nests
/// deeper than a search goes.
pub(crate) fn check_nesting(outer: &Arc<Key>, inner: &Arc<Key>) -> Result<()> {
    if Arc::ptr_eq(outer, inner) {
        return Err(Errno::EDEADLK);
    }
    let mut seen: BTreeMap<i32, usize> = BTreeMap::new();
    let mut left = alloc::vec![(inner.clone(), 0)];
    while let Some((ring, depth)) = left.pop() {
        for key in keyrings(&ring.body.lock().links) {
            if Arc::ptr_eq(&key, outer) {
                return Err(Errno::EDEADLK);
            }
            if depth == DEPTH_MAX {
                return Err(Errno::ELOOP);
            }
            if seen.get(&key.serial).is_none_or(|&at| at < depth) {
                seen.insert(key.serial, depth);
                left.push((key, depth + 1));
            }
        }
    }
    Ok(())
}
