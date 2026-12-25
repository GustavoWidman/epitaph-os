//! An ordered map in many small pieces of memory, for one that is changed under
//! a lock that nobody may wait for memory with. Whoever adds to it brings the
//! memory along, made before the lock was taken.

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use core::ops::{Deref, DerefMut, Range};

use abi::Errno;

/// Entries leave most often from the front.
type Piece<K, V> = VecDeque<(K, V)>;

/// How many the list of pieces has room for at first.
const FEW_PIECES: usize = 4;

/// The most entries of a piece, all of which it has room for.
const MOST: usize = 256;

/// The entries by their keys. Each piece has some, all of them lower than those
/// of the next.
pub(crate) struct Pieces<K, V> {
    pieces: Vec<Piece<K, V>>,
    len: usize,
}

/// Memory for what is added to a [`Pieces`]: what the last try found missing,
/// and what is made of that.
pub(crate) struct Spare<K, V> {
    needs_piece: bool,
    /// How many pieces the list of them is to have room for, or 0.
    needs_list: usize,
    piece: Option<Piece<K, V>>,
    /// Also the last list, which is to be freed without the lock.
    list: Option<Vec<Piece<K, V>>>,
}

impl<K, V> Spare<K, V> {
    pub const fn new() -> Spare<K, V> {
        Spare {
            needs_piece: false,
            needs_list: 0,
            piece: None,
            list: None,
        }
    }

    /// Has the memory for the first piece of a map made.
    pub fn need_first_piece(&mut self) {
        self.needs_piece = true;
        self.needs_list = FEW_PIECES;
    }

    /// Makes what was missing. The caller holds no lock.
    pub fn make(&mut self) -> Result<(), Errno> {
        if core::mem::take(&mut self.needs_piece) {
            let mut piece = Piece::new();
            let made = piece.try_reserve_exact(MOST);
            self.piece = Some(made.map(|()| piece).map_err(|_| Errno::ENOMEM)?);
        }
        match core::mem::take(&mut self.needs_list) {
            0 => {}
            count => self.list = Some(room(count)?),
        }
        Ok(())
    }
}

/// An empty list with room for `count`.
fn room<T>(count: usize) -> Result<Vec<T>, Errno> {
    let mut list = Vec::new();
    list.try_reserve_exact(count).map_err(|_| Errno::ENOMEM)?;
    Ok(list)
}

/// A box that is made only if there is memory for it.
pub(crate) struct Thin<T>(Box<[T; 1]>);

impl<T> Thin<T> {
    pub fn new(value: T) -> Result<Thin<T>, Errno> {
        let mut one = room(1)?;
        one.push(value);
        let one = one.into_boxed_slice().try_into();
        Ok(Thin(one.unwrap_or_else(|_| unreachable!("it has one"))))
    }
}

impl<T> Deref for Thin<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0[0]
    }
}

impl<T> DerefMut for Thin<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0[0]
    }
}

impl<K: Copy + Ord, V> Pieces<K, V> {
    pub const fn new() -> Pieces<K, V> {
        Pieces {
            pieces: Vec::new(),
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// The piece that `key` is in or would be, which is the first if it is
    /// lower than all.
    fn piece_of(&self, key: &K) -> usize {
        let after = self.pieces.partition_point(|piece| piece[0].0 <= *key);
        after.saturating_sub(1)
    }

    /// Adds `value` by `key`, which is not there yet. Gives it back if `spare`
    /// has not what that takes, which it knows then.
    pub fn insert(&mut self, key: K, value: V, spare: &mut Spare<K, V>) -> Result<(), V> {
        if !self.fits(&key, spare) {
            return Err(value);
        }
        let mut at = self.piece_of(&key);
        if self.is_full(at) {
            at = self.add_piece(at, &key, spare);
        }
        let piece = &mut self.pieces[at];
        let place = piece.partition_point(|(other, _)| *other < key);
        piece.insert(place, (key, value));
        self.len += 1;
        Ok(())
    }

    /// Whether [`Pieces::insert`] would add something by `key`.
    pub fn fits(&mut self, key: &K, spare: &mut Spare<K, V>) -> bool {
        !self.is_full(self.piece_of(key)) || self.has_for_a_piece(spare)
    }

    /// Whether the piece `at` has no room, or is not there.
    fn is_full(&self, at: usize) -> bool {
        let piece = self.pieces.get(at);
        piece.is_none_or(|piece| piece.len() == MOST)
    }

    /// Whether `spare` has what one more piece takes. The list of pieces gets
    /// its room of that already.
    fn has_for_a_piece(&mut self, spare: &mut Spare<K, V>) -> bool {
        let count = self.pieces.len();
        if count == self.pieces.capacity() {
            match &mut spare.list {
                Some(list) if list.capacity() > count => {
                    list.append(&mut self.pieces);
                    core::mem::swap(list, &mut self.pieces);
                }
                _ => spare.needs_list = (2 * count).max(FEW_PIECES),
            }
        }
        spare.needs_piece = spare.piece.is_none();
        spare.needs_list == 0 && !spare.needs_piece
    }

    /// Puts one more piece where `key` finds no room in the piece `at`, and
    /// returns which it goes in.
    fn add_piece(&mut self, at: usize, key: &K, spare: &mut Spare<K, V>) -> usize {
        let mut piece = spare.piece.take().expect("the caller saw to that");
        let Some(full) = self.pieces.get_mut(at) else {
            self.pieces.push(piece);
            return at;
        };
        // Keys that only grow leave full pieces behind.
        let is_last = full.back().is_some_and(|(last, _)| last < key);
        if !is_last {
            piece.extend(full.drain(MOST / 2..));
        }
        let is_after = is_last || piece[0].0 <= *key;
        self.pieces.insert(at + 1, piece);
        at + usize::from(is_after)
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let at = self.piece_of(key);
        let piece = self.pieces.get_mut(at)?;
        let place = piece.binary_search_by(|(other, _)| other.cmp(key)).ok()?;
        let (_, value) = piece.remove(place)?;
        self.len -= 1;
        self.close_up(at);
        Some(value)
    }

    pub fn pop_first(&mut self) -> Option<(K, V)> {
        let &(key, _) = self.pieces.first()?.front()?;
        Some((key, self.remove(&key)?))
    }

    /// Joins the piece `at` with the next or the last if both have few entries,
    /// or lets go of it if it has none.
    fn close_up(&mut self, at: usize) {
        let len = |at: usize| self.pieces.get(at).map(Piece::len);
        let few = |one: usize, other: usize| {
            let both = len(one).zip(len(other));
            both.is_some_and(|(one, other)| one + other <= MOST / 2)
        };
        if len(at) == Some(0) {
            self.pieces.remove(at);
        } else if few(at, at + 1) {
            let mut next = self.pieces.remove(at + 1);
            self.pieces[at].append(&mut next);
        } else if at > 0 && few(at - 1, at) {
            let mut this = self.pieces.remove(at);
            self.pieces[at - 1].append(&mut this);
        }
    }

    /// The entries from `key` on.
    pub fn from(&self, key: &K) -> impl Iterator<Item = (&K, &V)> {
        let at = self.piece_of(key);
        let first = self.pieces.get(at);
        let place = first.map_or(0, |piece| piece.partition_point(|(other, _)| other < key));
        let rest = self.pieces.iter().skip(at).flatten().skip(place);
        rest.map(|(key, value)| (key, value))
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        let all = self.pieces.iter().flatten();
        all.map(|(key, value)| (key, value))
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.pieces.iter_mut().flatten().map(|(_, value)| value)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let at = self.piece_of(key);
        let piece = self.pieces.get_mut(at)?;
        let place = piece.binary_search_by(|(other, _)| other.cmp(key)).ok()?;
        Some(&mut piece[place].1)
    }

    /// Hands the first `most` values by `keys` that `is_meant`, which leave, to
    /// `each` in order with their keys, and returns how many that were.
    pub fn extract(
        &mut self,
        keys: Range<K>,
        most: u32,
        is_meant: impl Fn(&V) -> bool,
        mut each: impl FnMut(K, V),
    ) -> u32 {
        let mut count = 0;
        let mut at = self.piece_of(&keys.start);
        while at < self.pieces.len() && count < most {
            let piece = &mut self.pieces[at];
            if piece[0].0 >= keys.end {
                break;
            }
            let leaves = |(key, value): &(K, V)| keys.contains(key) && is_meant(value);
            while count < most && piece.front().is_some_and(leaves) {
                let (key, value) = piece.pop_front().expect("it has a first");
                count += 1;
                each(key, value);
            }
            if count < most && piece.iter().any(leaves) {
                // Once around, which leaves the others in their order.
                for _ in 0..piece.len() {
                    let entry = piece.pop_front().expect("as many as there were");
                    if count < most && leaves(&entry) {
                        count += 1;
                        each(entry.0, entry.1);
                    } else {
                        piece.push_back(entry);
                    }
                }
            }
            match piece.is_empty() {
                true => drop(self.pieces.remove(at)),
                false => at += 1,
            }
        }
        self.len -= count as usize;
        count
    }
}

#[cfg(test)]
mod tests {
    use alloc::{
        collections::{btree_map::Entry, BTreeMap},
        vec::Vec,
    };

    use super::*;

    /// Adds as the owner of a lock does.
    fn insert(pieces: &mut Pieces<u32, u32>, key: u32, value: u32) {
        let mut spare = Spare::new();
        let mut tries = 0;
        while pieces.insert(key, value, &mut spare).is_err() {
            spare.make().unwrap();
            tries += 1;
        }
        assert!(tries <= 1, "it did not say all that it needs");
    }

    fn check(pieces: &Pieces<u32, u32>, model: &BTreeMap<u32, u32>) {
        assert_eq!(pieces.len(), model.len());
        assert!(pieces.iter().eq(model.iter()));
        let sizes: Vec<usize> = pieces.pieces.iter().map(Piece::len).collect();
        let is_fit = |piece: &Piece<_, _>| piece.capacity() == MOST;
        assert!(pieces.pieces.iter().all(is_fit), "a piece grew");
        assert!(!sizes.contains(&0), "{sizes:?}");
    }

    #[test]
    fn it_is_a_map_in_order() {
        let mut random = 7u32;
        let mut below = |limit: u32| {
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (random >> 8) % limit
        };
        let (mut pieces, mut model) = (Pieces::new(), BTreeMap::new());
        let mut longest = 0;
        for round in 0..60_000 {
            let key = below(8000);
            let grows = (round / 15_000) % 2 == 0;
            match below(8) {
                0 => assert_eq!(pieces.pop_first(), model.pop_first()),
                1 => {
                    let from: Vec<_> = pieces.from(&key).take(9).collect();
                    assert_eq!(from, model.range(key..).take(9).collect::<Vec<_>>());
                    assert_eq!(pieces.get_mut(&key), model.get_mut(&key));
                }
                2 if below(100) == 0 => {
                    let (most, part) = (below(500), below(5));
                    let is_meant = |value: &u32| *value % 5 == part;
                    let mut got = Vec::new();
                    let keys = key..key + below(6000);
                    let mut take = |key, value| got.push((key, value));
                    let count = pieces.extract(keys.clone(), most, is_meant, &mut take);
                    let meant = model.extract_if(keys, |_, value| is_meant(value));
                    let want: Vec<_> = meant.take(most as usize).collect();
                    assert_eq!((count as usize, got), (want.len(), want));
                }
                choice if (choice < 7) == grows => {
                    if let Entry::Vacant(free) = model.entry(key) {
                        insert(&mut pieces, key, round);
                        free.insert(round);
                    }
                }
                _ => assert_eq!(pieces.remove(&key), model.remove(&key)),
            }
            longest = longest.max(model.len());
            if round % 64 == 0 {
                check(&pieces, &model);
            }
        }
        check(&pieces, &model);
        assert!(longest > 2000, "it had no more than {longest}");
    }

    #[test]
    fn keys_that_grow_fill_the_pieces() {
        let mut pieces = Pieces::new();
        for key in 0..10_000 {
            insert(&mut pieces, key, key);
        }
        assert_eq!(pieces.pieces.len(), 10_000usize.div_ceil(256));
        for key in (0..10_000).filter(|key| key % 100 != 0) {
            assert_eq!(pieces.remove(&key), Some(key));
        }
        assert!(pieces.pieces.len() <= 2, "few entries keep many pieces");
    }
}
