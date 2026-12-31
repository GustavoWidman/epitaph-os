//! The frames of a [`Shard`] by the lists that they are in, from which another
//! kernel makes it again with the frames where they are.

use core::{array, ops::Range};

pub use crate::shard::ENTRIES;
use crate::{
    objects::SIZES,
    row::{Piece, Row},
    Broken, Frame, NoMemory, Shard, Stored,
};

/// What some frames of a shard have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum List {
    /// The entries of the pages, [`ENTRIES`] each.
    Table,
    /// The objects of one size, by its place among the [`SIZES`].
    Objects(usize),
    /// A page each.
    Whole,
}

impl List {
    /// All that a shard has, in order.
    pub fn all() -> impl Iterator<Item = Self> {
        let objects = (0..SIZES).map(Self::Objects);
        [Self::Table]
            .into_iter()
            .chain(objects)
            .chain([Self::Whole])
    }
}

/// A shard without its frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Left {
    /// The numbers of pages and bytes count. The others follow from the frames.
    pub stored: Stored,
    /// How many objects there are of each size.
    pub objects: [u32; SIZES],
}

/// Why a frame cannot go into a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Misplaced {
    /// It has no such place, or something is there.
    Broken,
    NoMemory,
}

impl From<NoMemory> for Misplaced {
    fn from(_: NoMemory) -> Self {
        Self::NoMemory
    }
}

/// Puts `value` at the end of `row`.
fn lengthen<T>(row: &mut Row<T>, value: T) -> Result<(), Misplaced> {
    if row.make_room(&mut None).is_err() {
        let mut piece = Some(Piece::new()?);
        row.make_room(&mut piece).map_err(|_| Misplaced::Broken)?;
    }
    row.push(value);
    Ok(())
}

impl<F: Frame> Shard<F> {
    /// How many places `list` has. Those of the table may have no frame.
    pub fn places(&self, list: List) -> usize {
        match list {
            List::Table => self.table.len(),
            List::Objects(size) => self.objects[size].frames(),
            List::Whole => self.whole.len(),
        }
    }

    /// Calls `each` with the frames at `places` of `list` and with what each is
    /// for: its place in the table, or the page that is in it, and 0 for one of
    /// objects.
    pub fn frames_at(&self, list: List, places: Range<usize>, mut each: impl FnMut(u32, &F)) {
        for at in places {
            let found = match list {
                List::Table => {
                    (self.table.get(at)).and_then(|frame| Some((at as u32, frame.as_ref()?)))
                }
                List::Objects(size) => self.objects[size].list().get(at).map(|frame| (0, frame)),
                List::Whole => self.whole.get(at).map(|(page, frame)| (*page, frame)),
            };
            if let Some((what, frame)) = found {
                each(what, frame);
            }
        }
    }

    pub fn leave(&self) -> Left {
        Left {
            stored: self.stored,
            objects: array::from_fn(|size| self.objects[size].count()),
        }
    }

    /// Has `frame` be the next one of `list` that [`Shard::frames_at`] gave of
    /// the shard which this one, that is new, takes the place of. `what` is as
    /// there.
    pub fn take_again(&mut self, list: List, what: u32, frame: F) -> Result<(), Misplaced> {
        match list {
            List::Table => {
                let place = self.table.get_mut(what as usize);
                let place = place.filter(|place| place.is_none());
                *place.ok_or(Misplaced::Broken)? = Some(frame);
                Ok(())
            }
            List::Objects(size) => {
                let objects = self.objects.get_mut(size).ok_or(Misplaced::Broken)?;
                lengthen(objects.list_mut(), frame)
            }
            List::Whole => lengthen(&mut self.whole, (what, frame)),
        }
    }

    /// Goes on as what `left` says, once all frames are there. Nothing of it is
    /// read, so what is broken shows when somebody asks for it.
    pub fn go_on(&mut self, left: &Left) -> Result<(), Broken> {
        let mut all = self.objects.iter_mut().zip(left.objects);
        if !all.all(|(own, count)| own.go_on(count)) {
            return Err(Broken);
        }
        let whole = self.whole.len() as u64;
        let frames: usize = self.objects.iter().map(|own| own.frames()).sum();
        self.stored = Stored {
            whole,
            frames: frames as u64 + whole,
            ..left.stored
        };
        Ok(())
    }
}
