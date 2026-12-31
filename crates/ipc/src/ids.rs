//! The table of one kind of object.
//!
//! An id is the place of the object in the table and, above it, a number
//! that changes when places are used again, so the id of an object that is
//! gone does not name the next one.

use alloc::collections::{BTreeMap, BTreeSet};

use abi::Errno;
use cred::{Cred, UserNs};

use super::{Perm, Result, IPC_PRIVATE};

/// How many bits of an id are the place in the table.
pub const INDEX_BITS: u32 = 15;
const INDEX_MASK: u32 = (1 << INDEX_BITS) - 1;
const SEQUENCES: u32 = 1 << (31 - INDEX_BITS);
/// Places are used again only after this many others, if there are so few
/// objects.
const CYCLE: u32 = 64;

const IPC_CREAT: u32 = 0o1000;
const IPC_EXCL: u32 = 0o2000;

pub struct Ids<T> {
    /// The user namespace whose administrators may use every object.
    owner: UserNs,
    entries: BTreeMap<u32, Entry<T>>,
    /// The key of each object that has one, with its place.
    keys: BTreeSet<(i32, u32)>,
    /// The place to try first for the next object.
    next: u32,
    /// The id that the next object is to have.
    requested: Option<u32>,
    last: Option<u32>,
    sequence: u32,
}

struct Entry<T> {
    sequence: u32,
    perm: Perm,
    object: T,
}

/// What the ids of the next objects of a table follow from, besides those that
/// it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Next {
    /// The place to try first.
    pub place: u32,
    /// What [`Ids::request_id`] chose.
    pub requested: Option<u32>,
    /// The place that was given last, and the number above it.
    pub last: Option<u32>,
    pub sequence: u32,
}

fn id_of(index: u32, sequence: u32) -> i32 {
    (sequence << INDEX_BITS | index) as i32
}

fn index_of(id: i32) -> Result<u32> {
    let id = u32::try_from(id).map_err(|_| Errno::EINVAL)?;
    Ok(id & INDEX_MASK)
}

impl<T> Ids<T> {
    pub const fn new(owner: UserNs) -> Ids<T> {
        Ids {
            owner,
            entries: BTreeMap::new(),
            keys: BTreeSet::new(),
            next: 0,
            requested: None,
            last: None,
            sequence: 0,
        }
    }

    /// The id that [`Ids::request_id`] chose, until it is used.
    pub fn next_id(&self) -> Option<u32> {
        self.requested
    }

    /// Has the next object get `id`, or if another is in its place the next
    /// free one of the same sequence.
    pub fn request_id(&mut self, id: u32) {
        self.requested = Some(id);
    }

    /// What a table takes to give the same ids from here on.
    pub fn next(&self) -> Next {
        Next {
            place: self.next,
            requested: self.requested,
            last: self.last,
            sequence: self.sequence,
        }
    }

    /// Gives the ids that another table would have, which said this is `next`.
    pub fn go_on_with(&mut self, next: Next) {
        let Next {
            place,
            requested,
            last,
            sequence,
        } = next;
        self.next = place;
        self.requested = requested;
        self.last = last;
        self.sequence = sequence % SEQUENCES;
    }

    /// Adds an object that has the `id` already. `EINVAL` if that is none, and
    /// `EEXIST` if another has its place.
    pub fn put(&mut self, id: i32, perm: Perm, object: T) -> Result<()> {
        let index = index_of(id)?;
        let sequence = id as u32 >> INDEX_BITS;
        if self.entries.contains_key(&index) {
            return Err(Errno::EEXIST);
        }
        self.enter(index, sequence, perm, object);
        Ok(())
    }

    /// Puts an object in the free place `index`, and returns its id.
    fn enter(&mut self, index: u32, sequence: u32, perm: Perm, object: T) -> i32 {
        if perm.key != IPC_PRIVATE {
            self.keys.insert((perm.key, index));
        }
        let entry = Entry {
            sequence,
            perm,
            object,
        };
        self.entries.insert(index, entry);
        id_of(index, sequence)
    }

    pub fn owner(&self) -> &UserNs {
        &self.owner
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// What `shmget` and its like do with `key` and `flags`: the id of the
    /// object that has the key, if `suits` finds it good enough and `cred`
    /// may use it as the mode in `flags` asks, or `None` when the caller has
    /// to make one.
    pub fn find(
        &self,
        key: i32,
        flags: u32,
        cred: &Cred,
        suits: impl FnOnce(&T) -> bool,
    ) -> Result<Option<i32>> {
        if key == IPC_PRIVATE {
            return Ok(None);
        }
        let found = self.keys.range((key, 0)..=(key, u32::MAX)).next();
        let found = found.and_then(|&(_, index)| Some((index, self.entries.get(&index)?)));
        let Some((index, entry)) = found else {
            return match flags & IPC_CREAT {
                0 => Err(Errno::ENOENT),
                _ => Ok(None),
            };
        };
        if flags & (IPC_CREAT | IPC_EXCL) == IPC_CREAT | IPC_EXCL {
            return Err(Errno::EEXIST);
        }
        if !suits(&entry.object) {
            return Err(Errno::EINVAL);
        }
        if !entry.perm.allows(cred, flags & 0o777, &self.owner) {
            return Err(Errno::EACCES);
        }
        Ok(Some(id_of(index, entry.sequence)))
    }

    /// Adds an object and returns its id; `ENOSPC` when there are `limit`
    /// already.
    pub fn insert(&mut self, limit: usize, perm: Perm, object: T) -> Result<i32> {
        let count = self.entries.len();
        if count >= limit.min(1 << INDEX_BITS) {
            return Err(Errno::ENOSPC);
        }
        if let Some(id) = self.requested.take() {
            let sequence = id >> INDEX_BITS;
            let index = (id & INDEX_MASK..=INDEX_MASK)
                .find(|idx| !self.entries.contains_key(idx))
                .ok_or(Errno::ENOSPC)?;
            return Ok(self.enter(index, sequence, perm, object));
        }
        let end = (count as u32 * 3 / 2).clamp(CYCLE, 1 << INDEX_BITS);
        let start = if self.next < end { self.next } else { 0 };
        let mut places = (start..end).chain(0..start);
        let index = places.find(|index| !self.entries.contains_key(index));
        let index = index.expect("there are more places than objects");
        self.next = index + 1;
        if self.last.is_some_and(|last| index <= last) {
            self.sequence = (self.sequence + 1) % SEQUENCES;
        }
        self.last = Some(index);
        Ok(self.enter(index, self.sequence, perm, object))
    }

    fn entry(&self, id: i32) -> Result<&Entry<T>> {
        let entry = self.entries.get(&index_of(id)?).ok_or(Errno::EINVAL)?;
        match id as u32 >> INDEX_BITS == entry.sequence {
            true => Ok(entry),
            false => Err(Errno::EIDRM),
        }
    }

    /// The object `id`: `EINVAL` if its place is empty and `EIDRM` if
    /// another has taken it.
    pub fn get(&self, id: i32) -> Result<(&Perm, &T)> {
        self.entry(id).map(|entry| (&entry.perm, &entry.object))
    }

    pub fn get_mut(&mut self, id: i32) -> Result<(&mut Perm, &mut T)> {
        self.entry(id)?;
        let entry = self.entries.get_mut(&index_of(id)?);
        let entry = entry.expect("it was there just now");
        Ok((&mut entry.perm, &mut entry.object))
    }

    /// The object `id` if `cred` has the rights `want`.
    pub fn access(&mut self, id: i32, cred: &Cred, want: u32) -> Result<(&mut Perm, &mut T)> {
        match self.get(id)?.0.allows(cred, want, &self.owner) {
            true => self.get_mut(id),
            false => Err(Errno::EACCES),
        }
    }

    /// The object `id` if `cred` may change its owner and remove it.
    pub fn own(&mut self, id: i32, cred: &Cred) -> Result<(&mut Perm, &mut T)> {
        match self.get(id)?.0.owned_by(cred, &self.owner) {
            true => self.get_mut(id),
            false => Err(Errno::EPERM),
        }
    }

    /// Has no key lead to the object `id` any more, as if it was made without.
    pub fn forget_key(&mut self, id: i32) -> Result<()> {
        self.entry(id)?;
        let index = index_of(id)?;
        if let Some(entry) = self.entries.get_mut(&index) {
            self.keys.remove(&(entry.perm.key, index));
            entry.perm.key = IPC_PRIVATE;
        }
        Ok(())
    }

    pub fn remove(&mut self, id: i32) -> Result<T> {
        self.forget_key(id)?;
        let entry = self.entries.remove(&index_of(id)?);
        Ok(entry.expect("it was there just now").object)
    }

    /// The id of whatever is in the place `index`, as `SHM_STAT` and its
    /// like name objects.
    pub fn at(&self, index: i32) -> Result<i32> {
        let index = index_of(index)?;
        let entry = self.entries.get(&index).ok_or(Errno::EINVAL)?;
        Ok(id_of(index, entry.sequence))
    }

    /// The highest place in use, 0 when there is none, as `SHM_INFO` and
    /// its like return it.
    pub fn highest(&self) -> i32 {
        let last = self.entries.last_key_value();
        last.map_or(0, |(&index, _)| index as i32)
    }

    /// Every object with its id, in the order of their places.
    pub fn iter(&self) -> impl Iterator<Item = (i32, &Perm, &T)> {
        self.iter_from(0)
    }

    /// Those from the place `index` on.
    pub fn iter_from(&self, index: u32) -> impl Iterator<Item = (i32, &Perm, &T)> {
        self.entries
            .range(index..)
            .map(|(&index, entry)| (id_of(index, entry.sequence), &entry.perm, &entry.object))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.entries.values_mut().map(|entry| &mut entry.object)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;
    use crate::{READ, WRITE};

    fn add(ids: &mut Ids<u32>, key: i32, object: u32) -> i32 {
        let perm = Perm::new(key, &Cred::user(1, 1), 0o600);
        ids.insert(1000, perm, object).unwrap()
    }

    #[test]
    fn ids_of_the_gone_name_nothing_else() {
        let mut ids = Ids::new(UserNs::INITIAL);
        let first = add(&mut ids, 0, 1);
        assert_eq!(ids.remove(first), Ok(1));
        assert_eq!(ids.get(first).err(), Some(Errno::EINVAL));
        for _ in 0..CYCLE {
            let id = add(&mut ids, 0, 2);
            assert_ne!(id, first);
            if index_of(id) == index_of(first) {
                assert_eq!(ids.get(first).err(), Some(Errno::EIDRM));
                assert_eq!(ids.at(index_of(first).unwrap() as i32), Ok(id));
            }
            ids.remove(id).unwrap();
        }
        assert_eq!(ids.get(-1).err(), Some(Errno::EINVAL));
    }

    #[test]
    fn a_table_goes_on_as_another() {
        let mut ids = Ids::new(UserNs::INITIAL);
        let first = add(&mut ids, 0, 0);
        for object in 1..CYCLE + 7 {
            let id = add(&mut ids, 9, object);
            if object % 3 != 0 {
                ids.remove(id).unwrap();
            }
        }
        for requested in [None, Some(5 << INDEX_BITS | 3)] {
            if let Some(id) = requested {
                ids.request_id(id);
            }
            let mut other = Ids::new(UserNs::INITIAL);
            other.go_on_with(ids.next());
            for (id, perm, object) in ids.iter() {
                other.put(id, *perm, *object).unwrap();
            }
            let all = |ids: &Ids<u32>| -> Vec<_> {
                ids.iter().map(|(id, perm, at)| (id, *perm, *at)).collect()
            };
            assert_eq!(all(&other), all(&ids));
            assert_eq!(other.next(), ids.next());
            for object in 0..2 * CYCLE {
                assert_eq!(add(&mut other, 0, object), add(&mut ids, 0, object));
            }
        }
        let perm = Perm::new(0, &Cred::root(), 0);
        assert_eq!(ids.put(first, perm, 1), Err(Errno::EEXIST));
        assert_eq!(ids.put(-1, perm, 1), Err(Errno::EINVAL));
    }

    #[test]
    fn keys_find_objects() {
        let mut ids = Ids::new(UserNs::INITIAL);
        let (owner, other) = (Cred::user(1, 1), Cred::user(2, 2));
        let find = |ids: &Ids<u32>, key, flags, cred| ids.find(key, flags, cred, |it| *it == 5);
        assert_eq!(find(&ids, 9, 0o600, &owner), Err(Errno::ENOENT));
        assert_eq!(find(&ids, 9, 0o1600, &owner), Ok(None));
        let id = add(&mut ids, 9, 5);
        add(&mut ids, IPC_PRIVATE, 5);
        assert_eq!(find(&ids, IPC_PRIVATE, 0, &owner), Ok(None));
        assert_eq!(find(&ids, 9, 0o1600, &owner), Ok(Some(id)));
        assert_eq!(find(&ids, 9, 0o3600, &owner), Err(Errno::EEXIST));
        assert_eq!(find(&ids, 9, 0o600, &other), Err(Errno::EACCES));
        assert_eq!(find(&ids, 9, 0, &other), Ok(Some(id)));
        assert_eq!(ids.find(9, 0, &owner, |_| false), Err(Errno::EINVAL));

        ids.forget_key(id).unwrap();
        assert_eq!(ids.get(id).unwrap().0.key, IPC_PRIVATE);
        assert_eq!(find(&ids, 9, 0, &owner), Err(Errno::ENOENT));
        let id = add(&mut ids, 9, 5);
        assert_eq!(find(&ids, 9, 0, &owner), Ok(Some(id)));
        assert_eq!(find(&ids, 8, 0, &owner), Err(Errno::ENOENT));
        ids.remove(id).unwrap();
        assert_eq!(find(&ids, 9, 0, &owner), Err(Errno::ENOENT));
        ids.put(id, Perm::new(9, &owner, 0o600), 5).unwrap();
        assert_eq!(find(&ids, 9, 0, &owner), Ok(Some(id)));
    }

    #[test]
    fn rights_are_checked() {
        let mut ids = Ids::new(UserNs::INITIAL);
        let id = add(&mut ids, 0, 1);
        let (owner, other) = (Cred::user(1, 1), Cred::user(2, 2));
        assert!(ids.access(id, &owner, READ | WRITE).is_ok());
        assert_eq!(ids.access(id, &other, READ).err(), Some(Errno::EACCES));
        assert_eq!(ids.own(id, &other).err(), Some(Errno::EPERM));
        assert!(ids.own(id, &owner).is_ok());
    }

    #[test]
    fn the_table_fills_up() {
        let mut ids = Ids::new(UserNs::INITIAL);
        let perm = Perm::new(0, &Cred::root(), 0);
        for at in 0..100 {
            let id = ids.insert(100, perm, at).unwrap();
            assert_eq!(ids.get(id).unwrap().1, &at);
        }
        assert_eq!(ids.insert(100, perm, 0), Err(Errno::ENOSPC));
        assert_eq!((ids.len(), ids.highest()), (100, 99));
    }
}
