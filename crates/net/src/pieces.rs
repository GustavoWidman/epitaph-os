//! A list that no allocation holds whole.
//!
//! A program may make some lists as long as it likes, and room for one long
//! list in one piece may not be there. This one is in pieces of a kilobyte or
//! four items. Most lists are short, so the first piece is the list's own: such
//! a list is a vector. Copies share the others, and a change makes those anew
//! that it touches and a copy has too. The list of them takes eight bytes for
//! each.

use alloc::{sync::Arc, vec::Vec};
use core::{
    cmp::Ordering,
    mem,
    ops::{Index, IndexMut},
    slice,
};

/// How many bytes a piece takes at most, unless four items take more.
const PIECE: usize = 1024;

#[derive(Debug)]
pub struct Pieces<T> {
    /// Empty if the list is.
    first: Vec<T>,
    /// None of them is empty.
    rest: Vec<Arc<Vec<T>>>,
}

/// Items of a list in their order.
pub struct Iter<'a, T> {
    front: slice::Iter<'a, T>,
    /// The pieces between the two.
    between: slice::Iter<'a, Arc<Vec<T>>>,
    back: slice::Iter<'a, T>,
}

impl<T> Clone for Iter<'_, T> {
    fn clone(&self) -> Self {
        Iter {
            front: self.front.clone(),
            between: self.between.clone(),
            back: self.back.clone(),
        }
    }
}

impl<'a, T> Iterator for Iter<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<&'a T> {
        if let Some(item) = self.front.next() {
            return Some(item);
        }
        self.front = match self.between.next() {
            Some(piece) => piece.iter(),
            None => mem::take(&mut self.back),
        };
        self.front.next()
    }
}

impl<T> DoubleEndedIterator for Iter<'_, T> {
    fn next_back(&mut self) -> Option<Self::Item> {
        if let Some(item) = self.back.next_back() {
            return Some(item);
        }
        self.back = match self.between.next_back() {
            Some(piece) => piece.iter(),
            None => mem::take(&mut self.front),
        };
        self.back.next_back()
    }
}

/// What [`Pieces::edit`] makes of an item.
pub enum Edit<T> {
    Keep,
    Remove,
    Replace(T),
    /// This one and all behind it stay as they are.
    Stop,
}

impl<T: Clone> Clone for Pieces<T> {
    fn clone(&self) -> Pieces<T> {
        Pieces {
            first: self.first.clone(),
            rest: self.rest.clone(),
        }
    }
}

impl<T> Default for Pieces<T> {
    fn default() -> Pieces<T> {
        Pieces::new()
    }
}

impl<T> Pieces<T> {
    /// How many items a piece has at most.
    const MOST: usize = match PIECE.checked_div(size_of::<T>()) {
        None => PIECE,
        Some(0..4) => 4,
        Some(most) => most,
    };

    pub const fn new() -> Pieces<T> {
        Pieces {
            first: Vec::new(),
            rest: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.first.len() + self.rest.iter().map(|piece| piece.len()).sum::<usize>()
    }

    pub fn is_empty(&self) -> bool {
        self.first.is_empty()
    }

    /// How many bytes of its own a copy takes.
    pub fn copied(&self) -> usize {
        size_of_val(&self.first[..]) + size_of_val(&self.rest[..])
    }

    fn piece(&self, index: usize) -> Option<&[T]> {
        match index.checked_sub(1) {
            None => Some(&self.first[..]).filter(|first| !first.is_empty()),
            Some(index) => self.rest.get(index).map(|piece| &piece[..]),
        }
    }

    /// How many items the first `count` pieces have.
    fn len_of(&self, count: usize) -> usize {
        let pieces = (0..count).map_while(|index| self.piece(index));
        pieces.map(<[T]>::len).sum()
    }

    #[inline]
    pub fn iter(&self) -> Iter<'_, T> {
        Iter {
            front: self.first.iter(),
            between: self.rest.iter(),
            back: slice::Iter::default(),
        }
    }

    /// The items from `at` on.
    #[inline]
    pub fn from(&self, at: usize) -> Iter<'_, T> {
        let (index, at) = self.place(at);
        let piece = self.piece(index).unwrap_or_default();
        Iter {
            front: piece[at.min(piece.len())..].iter(),
            between: self.rest.get(index..).unwrap_or_default().iter(),
            back: slice::Iter::default(),
        }
    }

    pub fn get(&self, at: usize) -> Option<&T> {
        let (index, at) = self.place(at);
        self.piece(index)?.get(at)
    }

    /// The piece that item `at` is in, and where in that.
    #[inline]
    fn place(&self, mut at: usize) -> (usize, usize) {
        if at < self.first.len() {
            return (0, at);
        }
        let mut index = 0;
        while let Some(piece) = self.piece(index) {
            if at < piece.len() {
                break;
            }
            at -= piece.len();
            index += 1;
        }
        (index, at)
    }

    /// The first item that `is_before` does not pick. It picks none after that
    /// one.
    #[inline]
    pub fn seek(&self, mut is_before: impl FnMut(&T) -> bool) -> Option<&T> {
        let piece = match self.rest.is_empty() {
            true => &self.first[..],
            false => self.piece(self.pieces_before(&mut is_before))?,
        };
        piece.get(Self::before_in(piece, is_before))
    }

    /// How many items there are before that of [`Pieces::seek`].
    pub fn partition_point(&self, is_before: impl FnMut(&T) -> bool) -> usize {
        let (index, at) = self.seat(is_before);
        self.len_of(index) + at
    }

    /// The items that `is_before` picks, and those that it does not. It picks
    /// none after the first of these.
    pub fn split(&self, is_before: impl FnMut(&T) -> bool) -> (Iter<'_, T>, Iter<'_, T>) {
        let (index, at) = self.seat(is_before);
        let (last, next) = self.piece(index).unwrap_or_default().split_at(at);
        let (first, before) = match index.checked_sub(1) {
            None => (&[][..], &[][..]),
            Some(count) => (&self.first[..], &self.rest[..count]),
        };
        let before = Iter {
            front: first.iter(),
            between: before.iter(),
            back: last.iter(),
        };
        let after = Iter {
            front: next.iter(),
            between: self.rest.get(index..).unwrap_or_default().iter(),
            back: slice::Iter::default(),
        };
        (before, after)
    }

    /// The items that `of` finds equal to what is looked for. It finds those
    /// before them less, and those behind them greater.
    pub fn equal(&self, of: impl Fn(&T) -> Ordering) -> Iter<'_, T> {
        let (first, at) = self.seat(|item| of(item).is_lt());
        let (last, end) = self.seat(|item| of(item).is_le());
        let piece = |index| self.piece(index).unwrap_or_default();
        let (front, between, back) = match first == last {
            true => (&piece(first)[at..end], &[][..], &[][..]),
            false => (
                &piece(first)[at..],
                &self.rest[first..last - 1],
                &piece(last)[..end],
            ),
        };
        Iter {
            front: front.iter(),
            between: between.iter(),
            back: back.iter(),
        }
    }

    /// How many items of `piece` `is_before` picks, which are the first ones.
    #[inline]
    fn before_in(piece: &[T], mut is_before: impl FnMut(&T) -> bool) -> usize {
        // It takes longer to halve a few than to go through them.
        if piece.len() <= 8 {
            let first = piece.iter().position(|item| !is_before(item));
            return first.unwrap_or(piece.len());
        }
        piece.partition_point(is_before)
    }

    /// The piece and the place in it that `is_before` leads to.
    fn seat(&self, mut is_before: impl FnMut(&T) -> bool) -> (usize, usize) {
        let index = self.pieces_before(&mut is_before);
        let piece = self.piece(index);
        let at = piece.map_or(0, |piece| Self::before_in(piece, is_before));
        (index, at)
    }

    #[inline]
    fn pieces_before(&self, mut is_before: impl FnMut(&T) -> bool) -> usize {
        let mut whole = |piece: &[T]| piece.last().is_some_and(&mut is_before);
        match whole(&self.first) {
            true => 1 + self.rest.partition_point(|piece| whole(piece)),
            false => 0,
        }
    }
}

impl<T: PartialEq> Pieces<T> {
    pub fn contains(&self, item: &T) -> bool {
        self.first.contains(item) || self.rest.iter().any(|piece| piece.contains(item))
    }
}

impl<T: Clone> Pieces<T> {
    fn piece_mut(&mut self, index: usize) -> Option<&mut Vec<T>> {
        match index.checked_sub(1) {
            None => Some(&mut self.first).filter(|first| !first.is_empty()),
            Some(index) => self.rest.get_mut(index).map(Arc::make_mut),
        }
    }

    /// Has `items` in the place of a piece.
    fn set_piece(&mut self, index: usize, items: Vec<T>) {
        match index.checked_sub(1) {
            _ if items.is_empty() => self.remove_piece(index),
            None => self.first = items,
            Some(index) => self.rest[index] = Arc::new(items),
        }
    }

    fn remove_piece(&mut self, index: usize) {
        match index.checked_sub(1) {
            None if self.rest.is_empty() => self.first = Vec::new(),
            None => self.first = Arc::unwrap_or_clone(self.rest.remove(0)),
            Some(index) => drop(self.rest.remove(index)),
        }
    }

    pub fn get_mut(&mut self, at: usize) -> Option<&mut T> {
        let (index, at) = self.place(at);
        self.piece_mut(index)?.get_mut(at)
    }

    /// [`Pieces::seek`], for a change.
    pub fn seek_mut(&mut self, is_before: impl FnMut(&T) -> bool) -> Option<&mut T> {
        let (index, at) = self.seat(is_before);
        self.piece_mut(index)?.get_mut(at)
    }

    /// Copies each shared piece that the iterator comes to.
    pub fn iter_mut(&mut self) -> impl DoubleEndedIterator<Item = &mut T> {
        let rest = self.rest.iter_mut();
        let rest = rest.flat_map(|piece| Arc::make_mut(piece).iter_mut());
        self.first.iter_mut().chain(rest)
    }

    pub fn push(&mut self, item: T) {
        let last = match self.rest.last_mut() {
            None => &mut self.first,
            Some(last) if last.len() < Self::MOST => Arc::make_mut(last),
            Some(_) => return self.rest.push(Arc::new(Vec::from([item]))),
        };
        if last.len() < Self::MOST {
            Self::with_room(last).push(item);
        } else {
            self.rest.push(Arc::new(Vec::from([item])));
        }
    }

    /// Puts `item` before item `at`, or at the end if there are `at`.
    pub fn insert(&mut self, at: usize, item: T) {
        self.insert_at(self.place(at), item);
    }

    /// Puts `item` behind those that `is_before` picks, which it does with
    /// none after them. If `is_it` picks the one that comes next, the list
    /// stays as it is, and a copy of that one comes back.
    pub fn insert_new(
        &mut self,
        is_before: impl FnMut(&T) -> bool,
        is_it: impl FnOnce(&&T) -> bool,
        item: T,
    ) -> Option<T> {
        let seat @ (index, at) = self.seat(is_before);
        let next = self.piece(index).and_then(|piece| piece.get(at));
        if let Some(there) = next.filter(is_it) {
            return Some(there.clone());
        }
        self.insert_at(seat, item);
        None
    }

    fn insert_at(&mut self, (index, at): (usize, usize), item: T) {
        let Some(piece) = self.piece_mut(index) else {
            assert_eq!(at, 0, "the place is behind the end of the list");
            return self.push(item);
        };
        if piece.len() < Self::MOST {
            Self::with_room(piece).insert(at, item);
            return;
        }
        let mut second = Vec::with_capacity(Self::MOST);
        second.extend(piece.drain(Self::MOST / 2..));
        match at.checked_sub(piece.len()) {
            Some(at) => second.insert(at, item),
            None => piece.insert(at, item),
        }
        self.rest.insert(index, Arc::new(second));
    }

    /// The items of `piece`, which has not the most, with room for one more.
    fn with_room(piece: &mut Vec<T>) -> &mut Vec<T> {
        if piece.len() == piece.capacity() {
            piece.reserve_exact(piece.len().clamp(1, Self::MOST - piece.len()));
        }
        piece
    }

    pub fn remove(&mut self, at: usize) -> T {
        self.remove_at(self.place(at)).expect("the list is shorter")
    }

    /// Takes out the item that [`Pieces::seek`] finds.
    pub fn take(&mut self, is_before: impl FnMut(&T) -> bool) -> Option<T> {
        self.remove_at(self.seat(is_before))
    }

    fn remove_at(&mut self, (index, at): (usize, usize)) -> Option<T> {
        self.piece(index)?.get(at)?;
        let piece = self.piece_mut(index)?;
        let removed = piece.remove(at);
        if piece.is_empty() {
            self.remove_piece(index);
        }
        Some(removed)
    }

    /// Keeps the items that `keep` picks.
    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        self.edit(0, |item| match keep(item) {
            true => Edit::Keep,
            false => Edit::Remove,
        });
    }

    /// Changes the items from `at` on as `edit` says. Returns where the one is
    /// then that it stopped at, if it did.
    pub fn edit(&mut self, at: usize, mut edit: impl FnMut(&T) -> Edit<T>) -> Option<usize> {
        let (mut index, mut within) = self.place(at);
        let mut stop = None;
        while let Some(piece) = self.piece(index).filter(|_| stop.is_none()) {
            // The items as they are then, once one differs.
            let mut items: Option<Vec<T>> = None;
            for (place, item) in piece.iter().enumerate().skip(within) {
                let edited = edit(item);
                if let Edit::Stop = edited {
                    stop = Some(items.as_ref().map_or(place, Vec::len));
                    if let Some(items) = &mut items {
                        items.extend_from_slice(&piece[place..]);
                    }
                    break;
                }
                if let (None, Edit::Remove | Edit::Replace(_)) = (&items, &edited) {
                    let mut before = Vec::with_capacity(piece.len());
                    before.extend_from_slice(&piece[..place]);
                    items = Some(before);
                }
                if let Some(items) = &mut items {
                    match edited {
                        Edit::Replace(item) => items.push(item),
                        Edit::Remove => {}
                        Edit::Keep | Edit::Stop => items.push(item.clone()),
                    }
                }
            }
            within = 0;
            let is_gone = items.as_ref().is_some_and(Vec::is_empty);
            if let Some(items) = items {
                self.set_piece(index, items);
            }
            index += usize::from(stop.is_none() && !is_gone);
        }
        stop.map(|within| self.len_of(index) + within)
    }
}

impl<T> Index<usize> for Pieces<T> {
    type Output = T;

    fn index(&self, at: usize) -> &T {
        self.get(at).expect("the list is shorter")
    }
}

impl<T: Clone> IndexMut<usize> for Pieces<T> {
    fn index_mut(&mut self, at: usize) -> &mut T {
        self.get_mut(at).expect("the list is shorter")
    }
}

impl<T: Clone> Extend<T> for Pieces<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, items: I) {
        items.into_iter().for_each(|item| self.push(item));
    }
}

impl<T: Clone> FromIterator<T> for Pieces<T> {
    fn from_iter<I: IntoIterator<Item = T>>(items: I) -> Pieces<T> {
        let mut list = Pieces::new();
        list.extend(items);
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::iter;

    /// Numbers that take enough room for a few in a piece.
    type Wide = [u64; 16];

    fn wide(n: u64) -> Wide {
        [n; 16]
    }

    #[test]
    fn a_copy_takes_little() {
        let list: Pieces<Wide> = (0..800).map(wide).collect();
        assert_eq!(list.copied(), PIECE + 99 * size_of::<usize>());
        let copy = list.clone();
        let is_shared = |(one, other)| Arc::ptr_eq(one, other);
        assert!(list.rest.iter().zip(&copy.rest).all(is_shared));
    }

    #[test]
    fn it_is_the_list_that_a_vector_is() {
        assert_eq!(Pieces::<Wide>::MOST, 8);
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |end: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 32) as usize % end
        };
        let mut list = Pieces::new();
        let mut wanted: Vec<Wide> = Vec::new();
        for round in 0..4000 {
            let (before, held) = (list.clone(), wanted.clone());
            let at = below(wanted.len() + 1);
            match below(if round < 2000 { 6 } else { 9 }) {
                0..3 => {
                    list.insert(at, wide(round));
                    wanted.insert(at, wide(round));
                }
                3 => {
                    list.push(wide(round));
                    wanted.push(wide(round));
                }
                4 if round % 40 == 0 => {
                    let part = 2 + below(9) as u64;
                    list.retain(|item| item[0] % part != 0);
                    wanted.retain(|item| item[0] % part != 0);
                }
                5 => {
                    let picks = |item: &Wide| item[0] % 97 == round % 97;
                    let picked = list.iter_mut().filter(|item| picks(item));
                    picked.for_each(|item| *item = wide(item[0] + 1));
                    let picked = wanted.iter_mut().filter(|item| picks(item));
                    picked.for_each(|item| *item = wide(item[0] + 1));
                }
                6 => {
                    let most = below(30);
                    let mut left = most + 1;
                    let fate = |item: &Wide| {
                        left -= 1;
                        match item[0] % 5 {
                            _ if left == 0 => Edit::Stop,
                            0 => Edit::Remove,
                            1 => Edit::Replace(wide(item[0] + 5)),
                            _ => Edit::Keep,
                        }
                    };
                    let end = (at + most).min(wanted.len());
                    let stops = end < wanted.len();
                    let edited = wanted[at..end].iter().filter(|item| item[0] % 5 != 0);
                    let new = |item: &Wide| wide(item[0] + if item[0] % 5 == 1 { 5 } else { 0 });
                    let edited: Vec<Wide> = edited.map(new).collect();
                    let stop = stops.then_some(at + edited.len());
                    wanted.splice(at..end, edited);
                    assert_eq!(list.edit(at, fate), stop);
                }
                _ if at < wanted.len() => assert_eq!(list.remove(at), wanted.remove(at)),
                _ => {}
            }
            assert!(before.iter().eq(&held), "a copy changed with the list");
            assert!(list.iter().eq(&wanted));
            assert!(list.iter().rev().eq(wanted.iter().rev()));
            assert_eq!(list.len(), wanted.len());
            assert_eq!(list.is_empty(), wanted.is_empty());
            let at = below(wanted.len() + 3);
            assert!(list.from(at).eq(wanted.iter().skip(at)));
            assert_eq!(list.get(at), wanted.get(at));
            let first = (list.first.len(), list.first.capacity());
            let rest = (list.rest.iter()).map(|piece| (piece.len(), piece.capacity()));
            assert!(rest.clone().all(|(len, _)| len > 0));
            assert!(iter::once(first).chain(rest).all(|(_, room)| room <= 8));
            assert!(!list.first.is_empty() || list.rest.is_empty());
        }
        assert!(list.rest.len() > 20);
    }

    #[test]
    fn a_change_copies_the_pieces_it_touches() {
        let list: Pieces<Wide> = (0..80).map(wide).collect();
        assert_eq!(list.rest.len(), 9);
        let shared = |other: &Pieces<Wide>| {
            let same = |piece: &&Arc<Vec<Wide>>| list.rest.iter().any(|it| Arc::ptr_eq(it, piece));
            other.rest.iter().filter(same).count()
        };
        let mut other = list.clone();
        other[30] = wide(0);
        assert_eq!(shared(&other), 8);
        other.retain(|item| item[0] != 71);
        assert_eq!(shared(&other), 7);
        other.push(wide(80));
        assert_eq!(shared(&other), 7);
        other.insert(0, wide(81));
        assert_eq!(shared(&other), 7);
        assert_eq!(other.rest.len(), 11);
    }

    #[test]
    fn it_finds_those_that_are_equal() {
        let list: Pieces<Wide> = (0..200).map(|n: u64| wide(n.isqrt())).collect();
        for n in 0..16 {
            let found = list.equal(|item| item[0].cmp(&n));
            assert!(found.eq(list.iter().filter(|item| item[0] == n)));
            let found = list.equal(|item| item[0].cmp(&n)).rev();
            assert!(found.eq(list.iter().rev().filter(|item| item[0] == n)));
        }
    }

    #[test]
    fn it_finds_a_place_in_an_order() {
        for len in 0..40 {
            let list: Pieces<Wide> = (0..len).map(|n| wide(2 * n)).collect();
            for n in 0..2 * len + 2 {
                let wanted = n.div_ceil(2).min(len) as usize;
                assert_eq!(list.partition_point(|item| item[0] < n), wanted);
                assert_eq!(list.seek(|item| item[0] < n), list.get(wanted));
                let (before, after) = list.split(|item| item[0] < n);
                assert!(before.chain(after).eq(list.iter()));
                let (before, after) = list.split(|item| item[0] < n);
                assert!(before
                    .rev()
                    .eq(list.iter().rev().skip(len as usize - wanted)));
                assert!(after.eq(list.iter().skip(wanted)));

                let mut other = list.clone();
                let mut items: Vec<Wide> = list.iter().copied().collect();
                if let Some(item) = other.seek_mut(|item| item[0] < n) {
                    item[1] = 1;
                    items[wanted][1] = 1;
                }
                assert!(other.iter().eq(&items));
                let is_it = |item: &&Wide| item[0] == n;
                let there = other.insert_new(|item| item[0] < n, is_it, wide(n));
                assert_eq!(there.as_ref(), items.get(wanted).filter(is_it));
                if there.is_none() {
                    items.insert(wanted, wide(n));
                }
                assert!(other.iter().eq(&items));
                let one = items.remove(wanted);
                assert_eq!(other.take(|item| item[0] < n), Some(one));
                assert!(other.iter().eq(&items));
                assert_eq!(other.take(|_| true), None);
            }
        }
    }
}
