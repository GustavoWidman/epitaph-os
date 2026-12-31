//! Lists that become long and short again a piece at a time.

use alloc::vec::Vec;

use crate::{NoMemory, Short};

/// A list in pieces of at most half a page, with two levels above them of which
/// no part is larger than a page either until the list has millions of values. So
/// it finds memory where there is hardly any left, and never moves its values.
///
/// It asks nobody for memory once it is there: it becomes longer with a
/// [`Piece`] that somebody made before.
pub struct Row<T> {
    /// With room for all groups from the start.
    groups: Vec<Vec<Vec<T>>>,
    len: usize,
}

/// Memory for a [`Row`] to become longer.
pub struct Piece<T> {
    values: Vec<T>,
    /// For when the last group is full.
    group: Vec<Vec<T>>,
}

impl<T> Piece<T> {
    pub fn new() -> Result<Self, NoMemory> {
        Ok(Self {
            values: with_room(Row::<T>::VALUES)?,
            group: with_room(Row::<T>::PIECES)?,
        })
    }
}

/// The bytes of a piece.
const PIECE: usize = 2048;

fn with_room<T>(count: usize) -> Result<Vec<T>, NoMemory> {
    let mut list = Vec::new();
    list.try_reserve_exact(count).map_err(|_| NoMemory)?;
    Ok(list)
}

impl<T> Row<T> {
    /// The values of a piece, and the pieces of a group.
    const VALUES: usize = PIECE / size_of::<T>();
    const PIECES: usize = PIECE / size_of::<Vec<T>>();

    /// One for at least `most` values.
    pub fn new(most: usize) -> Result<Self, NoMemory> {
        Ok(Self {
            groups: with_room(most.div_ceil(Self::VALUES * Self::PIECES))?,
            len: 0,
        })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// The group, the piece in there and the place in that of value `at`.
    fn place(at: usize) -> (usize, usize, usize) {
        let piece = at / Self::VALUES;
        (
            piece / Self::PIECES,
            piece % Self::PIECES,
            at % Self::VALUES,
        )
    }

    pub fn get(&self, at: usize) -> Option<&T> {
        let (group, piece, place) = Self::place(at);
        self.groups.get(group)?.get(piece)?.get(place)
    }

    pub fn get_mut(&mut self, at: usize) -> Option<&mut T> {
        let (group, piece, place) = Self::place(at);
        self.groups.get_mut(group)?.get_mut(piece)?.get_mut(place)
    }

    /// Has a place for the next [`Row::push`], for which it takes `spare` if it
    /// has to. [`Short::List`] if that is not there.
    pub fn make_room(&mut self, spare: &mut Option<Piece<T>>) -> Result<(), Short> {
        let (group, piece, _) = Self::place(self.len);
        if self.groups.get(group).is_some_and(|it| piece < it.len()) {
            return Ok(());
        }
        let is_new = group == self.groups.len();
        if is_new && group == self.groups.capacity() {
            return Err(Short::Room);
        }
        let more = spare.take().ok_or(Short::List)?;
        if is_new {
            self.groups.push(more.group);
        }
        self.groups[group].push(more.values);
        Ok(())
    }

    /// Adds `value` at the end, where [`Row::make_room`] was called.
    pub fn push(&mut self, value: T) {
        let (group, piece, _) = Self::place(self.len);
        self.groups[group][piece].push(value);
        self.len += 1;
    }

    pub fn pop(&mut self) -> Option<T> {
        let last = self.len.checked_sub(1)?;
        let (group, piece, _) = Self::place(last);
        let pieces = &mut self.groups[group];
        // There may be room for the next value in a piece after this one.
        pieces.truncate(piece + 1);
        let value = pieces[piece].pop();
        if pieces[piece].is_empty() {
            pieces.pop();
        }
        let groups = if pieces.is_empty() { group } else { group + 1 };
        self.groups.truncate(groups);
        self.len = last;
        value
    }

    /// Takes the value at `at` out and puts the last one there.
    pub fn swap_remove(&mut self, at: usize) -> Option<T> {
        self.get(at)?;
        let last = self.pop()?;
        match self.get_mut(at) {
            Some(place) => Some(core::mem::replace(place, last)),
            // It was the last one.
            None => Some(last),
        }
    }

    #[cfg(test)]
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.groups.iter_mut().flatten().flatten()
    }
}
