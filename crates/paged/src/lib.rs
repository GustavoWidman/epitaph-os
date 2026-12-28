//! Lists in pieces of a page. One that grows moves no more than its first
//! piece and needs no memory for more than a page at once, so a spin lock may be
//! held meanwhile, however long the list is.

#![no_std]

extern crate alloc;

use alloc::{
    boxed::Box,
    collections::{vec_deque, VecDeque},
    vec::Vec,
};
use core::{
    iter, mem,
    ops::{Index, IndexMut},
};

/// The most bytes of a piece.
const PAGE: usize = 4096;

/// How many `T` fit a piece, as a power of two.
const fn fit<T>() -> usize {
    let fit = PAGE / size_of::<T>();
    assert!(fit > 0, "one alone is larger than a page");
    1 << fit.ilog2()
}

/// The capacity that a piece with room for `room` gets for one more.
fn more(room: usize, fit: usize) -> usize {
    (2 * room).clamp(4.min(fit), fit)
}

/// A list whose members have places, counted from 0.
pub struct Pieces<T> {
    /// Those with the lowest places. Most lists have no others.
    first: Vec<T>,
    /// The others. All pieces are full but for the last.
    #[expect(
        clippy::vec_box,
        reason = "a page has places for three times as many boxes"
    )]
    rest: Vec<Box<Vec<T>>>,
}

impl<T> Pieces<T> {
    const FIT: usize = fit::<T>();

    pub const fn new() -> Pieces<T> {
        Pieces {
            first: Vec::new(),
            rest: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        match self.rest.last() {
            Some(last) => self.rest.len() * Self::FIT + last.len(),
            None => self.first.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.first.is_empty()
    }

    #[inline]
    fn piece(&self, piece: usize) -> Option<&Vec<T>> {
        match piece.checked_sub(1) {
            None => Some(&self.first),
            Some(piece) => self.rest.get(piece).map(|piece| &**piece),
        }
    }

    #[inline]
    fn piece_mut(&mut self, piece: usize) -> Option<&mut Vec<T>> {
        match piece.checked_sub(1) {
            None => Some(&mut self.first),
            Some(piece) => self.rest.get_mut(piece).map(|piece| &mut **piece),
        }
    }

    #[inline]
    pub fn get(&self, place: usize) -> Option<&T> {
        self.piece(place / Self::FIT)?.get(place % Self::FIT)
    }

    #[inline]
    pub fn get_mut(&mut self, place: usize) -> Option<&mut T> {
        let piece = self.piece_mut(place / Self::FIT)?;
        piece.get_mut(place % Self::FIT)
    }

    pub fn push(&mut self, one: T) {
        let last = match self.rest.last_mut() {
            Some(last) => &mut **last,
            None => &mut self.first,
        };
        if last.len() == Self::FIT {
            let mut piece = Vec::with_capacity(Self::FIT);
            piece.push(one);
            self.rest.push(Box::new(piece));
            return;
        }
        if last.len() == last.capacity() {
            last.reserve_exact(more(last.len(), Self::FIT) - last.len());
        }
        last.push(one);
    }

    /// Takes the last one.
    pub fn pop(&mut self) -> Option<T> {
        let Some(last) = self.rest.last_mut() else {
            return self.first.pop();
        };
        let one = last.pop();
        if last.is_empty() {
            self.rest.pop();
        }
        one
    }

    /// Takes the one at `place`, where the last one goes.
    pub fn swap_remove(&mut self, place: usize) -> T {
        let last = self.len() - 1;
        if place != last {
            self.swap(place, last);
        }
        self.pop().expect("it has one")
    }

    #[inline]
    pub fn swap(&mut self, a: usize, b: usize) {
        let (low, high) = (a.min(b), a.max(b));
        let (piece, other) = (low / Self::FIT, high / Self::FIT);
        let (low, high) = (low % Self::FIT, high % Self::FIT);
        if piece == other {
            let piece = self.piece_mut(piece).expect("a place past the end");
            return piece.swap(low, high);
        }
        let (before, from) = self.rest.split_at_mut(other - 1);
        let piece = match piece {
            0 => &mut self.first,
            _ => &mut *before[piece - 1],
        };
        mem::swap(&mut piece[low], &mut from[0][high]);
    }

    /// Takes the first one that `is`; the last one goes where it was.
    pub fn take(&mut self, is: impl FnMut(&T) -> bool) -> Option<T> {
        let place = self.iter().position(is)?;
        Some(self.swap_remove(place))
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &T> {
        self.first
            .iter()
            .chain(self.rest.iter().flat_map(|piece| piece.iter()))
    }
}

impl<T> Index<usize> for Pieces<T> {
    type Output = T;

    #[inline]
    fn index(&self, place: usize) -> &T {
        self.get(place).expect("a place past the end")
    }
}

impl<T> IndexMut<usize> for Pieces<T> {
    #[inline]
    fn index_mut(&mut self, place: usize) -> &mut T {
        self.get_mut(place).expect("a place past the end")
    }
}

impl<T> Default for Pieces<T> {
    fn default() -> Pieces<T> {
        Pieces::new()
    }
}

/// The members of a [`Row`]. Adapters would do, but take several times as long
/// for the few members that most have.
pub struct Members<'a, T> {
    /// What is left of the piece that the next one is in.
    front: vec_deque::Iter<'a, T>,
    /// The pieces between.
    rest: vec_deque::Iter<'a, VecDeque<T>>,
    /// What is left of the piece that the last one is in, if that was asked for.
    back: vec_deque::Iter<'a, T>,
}

impl<'a, T> Iterator for Members<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<&'a T> {
        loop {
            if let Some(one) = self.front.next() {
                return Some(one);
            }
            let Some(piece) = self.rest.next() else {
                return self.back.next();
            };
            self.front = piece.iter();
        }
    }
}

impl<'a, T> DoubleEndedIterator for Members<'a, T> {
    #[inline]
    fn next_back(&mut self) -> Option<&'a T> {
        loop {
            if let Some(one) = self.back.next_back() {
                return Some(one);
            }
            let Some(piece) = self.rest.next_back() else {
                return self.front.next_back();
            };
            self.back = piece.iter();
        }
    }
}

/// A queue that members may also leave from its middle. The list of the pieces
/// behind the first is one allocation, a page for 128 of them, which have room for
/// 65,536 members of 8 bytes, and larger for more.
pub struct Row<T> {
    /// Those that came first. There are none only in an empty queue.
    first: VecDeque<T>,
    /// The others, in pieces that have a member each. Few queues have any.
    #[expect(
        clippy::box_collection,
        reason = "every wait queue has room for it, and a box is a quarter of its own size"
    )]
    rest: Option<Box<VecDeque<VecDeque<T>>>>,
}

impl<T> Row<T> {
    const FIT: usize = fit::<T>();

    pub const fn new() -> Row<T> {
        Row {
            first: VecDeque::new(),
            rest: None,
        }
    }

    pub fn len(&self) -> usize {
        let rest = self.rest.iter().flat_map(|rest| rest.iter());
        self.first.len() + rest.map(VecDeque::len).sum::<usize>()
    }

    pub fn is_empty(&self) -> bool {
        self.first.is_empty()
    }

    /// The member that has no others before it.
    pub fn first(&self) -> Option<&T> {
        self.first.front()
    }

    /// The member that has `at` others before it.
    pub fn get(&self, mut at: usize) -> Option<&T> {
        let rest = self.rest.iter().flat_map(|rest| rest.iter());
        for piece in iter::once(&self.first).chain(rest) {
            if let Some(one) = piece.get(at) {
                return Some(one);
            }
            at -= piece.len();
        }
        None
    }

    pub fn push_back(&mut self, one: T) {
        let last = match &mut self.rest {
            Some(rest) => rest.back_mut().expect("the rest has a piece"),
            None => &mut self.first,
        };
        if last.len() == Self::FIT {
            let rest = self.rest.get_or_insert_default();
            return rest.push_back(Self::piece_of(one));
        }
        Self::make_room(last);
        last.push_back(one);
    }

    pub fn push_front(&mut self, one: T) {
        if self.first.len() == Self::FIT {
            let full = mem::replace(&mut self.first, Self::piece_of(one));
            return self.rest.get_or_insert_default().push_front(full);
        }
        Self::make_room(&mut self.first);
        self.first.push_front(one);
    }

    fn piece_of(one: T) -> VecDeque<T> {
        let mut piece = VecDeque::with_capacity(Self::FIT);
        piece.push_back(one);
        piece
    }

    fn make_room(piece: &mut VecDeque<T>) {
        if piece.len() == piece.capacity() {
            piece.reserve_exact(more(piece.len(), Self::FIT) - piece.len());
        }
    }

    pub fn pop_front(&mut self) -> Option<T> {
        let one = self.first.pop_front();
        if self.first.is_empty() {
            self.move_up();
        }
        one
    }

    /// Has the first piece of the rest be the first, which is empty.
    fn move_up(&mut self) {
        let Some(rest) = &mut self.rest else {
            return;
        };
        self.first = rest.pop_front().expect("the rest has a piece");
        if rest.is_empty() {
            self.rest = None;
        }
    }

    /// Takes the member that has `at` others before it.
    pub fn remove(&mut self, mut at: usize) -> Option<T> {
        if at < self.first.len() {
            let one = self.first.remove(at);
            self.close_up();
            return one;
        }
        at -= self.first.len();
        for piece in self.rest.as_mut()?.iter_mut() {
            if at < piece.len() {
                let one = piece.remove(at);
                self.close_up();
                return one;
            }
            at -= piece.len();
        }
        None
    }

    /// Keeps those that `stay`.
    pub fn retain(&mut self, mut stay: impl FnMut(&T) -> bool) {
        self.first.retain(&mut stay);
        for piece in self.rest.iter_mut().flat_map(|rest| rest.iter_mut()) {
            piece.retain(&mut stay);
        }
        self.close_up();
    }

    /// Puts pieces together that have few members left, and leaves none that
    /// has no member. With others behind it a piece has all its room, so that
    /// takes no memory.
    fn close_up(&mut self) {
        let Some(rest) = &mut self.rest else {
            return;
        };
        let mut at = 0;
        while at < rest.len() {
            let before = match at {
                0 => self.first.len(),
                _ => rest[at - 1].len(),
            };
            let both = before + rest[at].len();
            if before > 0 && both > before && both > Self::FIT / 2 {
                at += 1;
                continue;
            }
            let mut piece = rest.remove(at).expect("a piece of the rest");
            match at {
                0 => self.first.append(&mut piece),
                _ => rest[at - 1].append(&mut piece),
            }
        }
        if rest.is_empty() {
            self.rest = None;
        }
    }

    pub fn iter(&self) -> Members<'_, T> {
        Members {
            front: self.first.iter(),
            rest: self
                .rest
                .as_ref()
                .map_or_else(Default::default, |rest| rest.iter()),
            back: Default::default(),
        }
    }
}

impl<'a, T> IntoIterator for &'a Row<T> {
    type Item = &'a T;
    type IntoIter = Members<'a, T>;

    fn into_iter(self) -> Members<'a, T> {
        self.iter()
    }
}

impl<T> Default for Row<T> {
    fn default() -> Row<T> {
        Row::new()
    }
}

impl<T> Extend<T> for Row<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, more: I) {
        more.into_iter().for_each(|one| self.push_back(one));
    }
}

impl<T> FromIterator<T> for Row<T> {
    fn from_iter<I: IntoIterator<Item = T>>(all: I) -> Row<T> {
        let mut row = Row::new();
        row.extend(all);
        row
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::VecDeque, vec::Vec};

    use super::{Pieces, Row, PAGE};

    /// Of which 16 fit a piece.
    type Large = [u64; 30];

    fn large(one: u64) -> Large {
        [one; 30]
    }

    /// Numbers in no order, the same ones each time.
    struct Numbers(u64);

    impl Numbers {
        fn next(&mut self, below: usize) -> usize {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005) + 1;
            (self.0 >> 33) as usize % below
        }
    }

    fn check_pieces(pieces: &Pieces<Large>, like: &[u64]) {
        assert_eq!(pieces.len(), like.len());
        assert_eq!(pieces.is_empty(), like.is_empty());
        assert!(pieces.iter().map(|one| one[0]).eq(like.iter().copied()));
        assert!(pieces
            .iter()
            .rev()
            .map(|one| one[0])
            .eq(like.iter().rev().copied()));
        for (place, one) in like.iter().enumerate() {
            assert_eq!(pieces[place], large(*one));
        }
        assert!(pieces.get(like.len()).is_none());
        let all = [&pieces.first]
            .into_iter()
            .chain(pieces.rest.iter().map(|piece| &**piece));
        assert!(all
            .into_iter()
            .all(|piece| piece.capacity() * size_of::<Large>() <= PAGE));
    }

    #[test]
    fn pieces_are_a_list() {
        let (mut pieces, mut like) = (Pieces::<Large>::new(), Vec::new());
        let mut numbers = Numbers(1);
        for round in 0..4000 {
            // It grows to a hundred and shrinks to none, again and again.
            let grows = round / 200 % 2 == 0;
            match numbers.next(8) {
                0..=1 if like.len() > 1 => {
                    let (a, b) = (numbers.next(like.len()), numbers.next(like.len()));
                    pieces.swap(a, b);
                    like.swap(a, b);
                }
                2 if !like.is_empty() => {
                    let place = numbers.next(like.len());
                    assert_eq!(pieces.swap_remove(place)[0], like.swap_remove(place));
                }
                3 if !like.is_empty() => {
                    let place = numbers.next(like.len());
                    let found = pieces.take(|one| one[0] == like[place]);
                    assert_eq!(found.map(|one| one[0]), Some(like.swap_remove(place)));
                }
                _ if grows => {
                    pieces.push(large(round));
                    like.push(round);
                }
                _ => assert_eq!(pieces.pop().map(|one| one[0]), like.pop()),
            }
            check_pieces(&pieces, &like);
        }
    }

    fn check_row(row: &Row<Large>, like: &VecDeque<u64>) {
        assert_eq!(row.len(), like.len());
        assert_eq!(row.is_empty(), like.is_empty());
        assert_eq!(row.first().map(|one| one[0]), like.front().copied());
        assert!(row.iter().map(|one| one[0]).eq(like.iter().copied()));
        assert!(row
            .iter()
            .rev()
            .map(|one| one[0])
            .eq(like.iter().rev().copied()));
        for at in 0..=like.len() {
            assert_eq!(row.get(at).map(|one| one[0]), like.get(at).copied());
        }
        // From both ends in turn, until they meet.
        let (mut ours, mut theirs) = (row.iter(), like.iter());
        for _ in 0..=like.len() / 2 {
            assert_eq!(ours.next().map(|one| one[0]), theirs.next().copied());
            assert_eq!(
                ours.next_back().map(|one| one[0]),
                theirs.next_back().copied()
            );
        }
        let all: Vec<_> = [&row.first]
            .into_iter()
            .chain(row.rest.iter().flat_map(|rest| rest.iter()))
            .collect();
        assert!(all
            .iter()
            .all(|piece| piece.capacity() * size_of::<Large>() <= PAGE));
        assert!(all.len() == 1 || all.iter().all(|piece| !piece.is_empty()));
        // Two next to each other are more than half full.
        assert!(all.len() <= 2 + like.len() / 4);
    }

    #[test]
    fn row_is_a_queue() {
        let (mut row, mut like) = (Row::<Large>::new(), VecDeque::new());
        let mut numbers = Numbers(2);
        for round in 0..4000 {
            let grows = round / 200 % 2 == 0;
            match numbers.next(12) {
                0 => {
                    row.push_front(large(round));
                    like.push_front(round);
                }
                1..=4 if !like.is_empty() => {
                    let at = numbers.next(like.len() + 1);
                    assert_eq!(row.remove(at).map(|one| one[0]), like.remove(at));
                }
                5 if round % 5 == 0 => {
                    let rest = numbers.next(3) as u64;
                    row.retain(|one| one[0] % 3 != rest);
                    like.retain(|one| one % 3 != rest);
                }
                _ if grows => {
                    row.push_back(large(round));
                    like.push_back(round);
                }
                _ => assert_eq!(row.pop_front().map(|one| one[0]), like.pop_front()),
            }
            check_row(&row, &like);
        }
        check_row(&(0..100).map(large).collect(), &(0..100).collect());
    }
}
