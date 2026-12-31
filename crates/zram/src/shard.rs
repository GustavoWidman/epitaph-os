//! The pages of a part of a disk.

use alloc::vec::Vec;
use core::iter::Sum;

use crate::{
    entry::Entry,
    objects::{size_for, Objects, SIZES},
    row::{Piece, Row},
    Broken, Frame, NoMemory, LONGEST, PAGE,
};

/// How many entries are in a frame of the table.
pub const ENTRIES: usize = PAGE / Entry::SIZE;

/// Some pages of a disk. A page is in the table with its [`Entry`], and what
/// that names is in lists of frames. It names a place in a list and never the
/// frame, so the store is the same wherever the frames are.
///
/// It calls nobody while it works but the [`Frame`]s and asks for no memory, so
/// that a lock around it is held for a copy or two of less than a page.
pub struct Shard<F> {
    /// The frames that have the entries, once one of them says something.
    pub(crate) table: Vec<Option<F>>,
    pages: u32,
    /// Of each size, in order.
    pub(crate) objects: Vec<Objects<F>>,
    /// The pages that are kept as they are, with their numbers.
    pub(crate) whole: Row<(u32, F)>,
    pub(crate) stored: Stored,
}

/// How much is in a store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    /// The pages that are there.
    pub pages: u64,
    /// Those of them that need no memory but their entry.
    pub filled: u64,
    /// Those that take a whole frame, now and ever.
    pub whole: u64,
    pub whole_ever: u64,
    /// The bytes that the pages came to.
    pub bytes: u64,
    /// The frames that have them, without those of the table.
    pub frames: u64,
}

impl Sum for Stored {
    fn sum<I: Iterator<Item = Self>>(all: I) -> Self {
        all.fold(Self::default(), |sum, more| Self {
            pages: sum.pages + more.pages,
            filled: sum.filled + more.filled,
            whole: sum.whole + more.whole,
            whole_ever: sum.whole_ever + more.whole_ever,
            bytes: sum.bytes + more.bytes,
            frames: sum.frames + more.frames,
        })
    }
}

/// What a page is, on its way into the store.
pub enum What<'a, F> {
    /// These four bytes over and over.
    Filled(u32),
    /// These bytes, at most [`LONGEST`].
    Packed(&'a [u8]),
    /// All of this frame, which is taken if there is room for it.
    Whole(&'a mut Option<F>),
}

/// Why a page did not go into the store, which has what it had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Short {
    /// There are too few frames in [`Spare`].
    Frames,
    /// It would take more frames than it may.
    Room,
    /// A list is full, and [`Spare::lengthen`] was not called for it.
    List,
    /// The disk has no such page.
    Page,
}

/// What [`Shard::get`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Got {
    /// The page is these four bytes over and over.
    Filled(u32),
    /// So many bytes are in the buffer, for [`Stream::open`](crate::Stream::open).
    Packed(usize),
    /// The page is in the buffer as it is.
    Whole,
}

/// Frames for a store to take, and those that it gives back, with memory for its
/// lists. Whoever holds a lock around the store takes them from elsewhere before
/// and drops them after.
pub struct Spare<F> {
    frames: [Option<F>; MOST_FRAMES],
    /// For the frames of objects, and for pages that have their own.
    pub(crate) piece: Option<Piece<F>>,
    whole: Option<Piece<(u32, F)>>,
}

/// The most that a page can need: one for the table and one for its object.
const MOST_FRAMES: usize = 2;

impl<F> Spare<F> {
    pub const fn new() -> Self {
        Self {
            frames: [const { None }; MOST_FRAMES],
            piece: None,
            whole: None,
        }
    }

    fn len(&self) -> usize {
        self.frames.iter().flatten().count()
    }

    /// Whether there is room for one more.
    pub fn lacks(&self) -> bool {
        self.len() < MOST_FRAMES
    }

    /// Keeps `frame`, or drops it if there are enough.
    pub fn give(&mut self, frame: F) {
        if let Some(place) = self.frames.iter_mut().find(|place| place.is_none()) {
            *place = Some(frame);
        }
    }

    /// Has memory for a list to become longer, which [`Short::List`] asks for.
    /// Few pages need it.
    pub fn lengthen(&mut self) -> Result<(), NoMemory> {
        if self.piece.is_none() {
            self.piece = Some(Piece::new()?);
        }
        if self.whole.is_none() {
            self.whole = Some(Piece::new()?);
        }
        Ok(())
    }

    /// Takes one of them out again.
    pub fn take(&mut self) -> Option<F> {
        self.frames.iter_mut().find_map(Option::take)
    }
}

impl<F> Default for Spare<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: Frame> Shard<F> {
    /// One for `pages` pages with nothing in them.
    pub fn new(pages: u32) -> Result<Self, NoMemory> {
        let mut table = Vec::new();
        let frames = (pages as usize).div_ceil(ENTRIES);
        table.try_reserve_exact(frames).map_err(|_| NoMemory)?;
        table.resize_with(frames, || None);
        let mut objects = Vec::new();
        objects.try_reserve_exact(SIZES).map_err(|_| NoMemory)?;
        // A page has its new object before the old one goes.
        let most = pages as usize + 1;
        for size in 0..SIZES {
            objects.push(Objects::new(size, most)?);
        }
        Ok(Self {
            table,
            pages,
            objects,
            whole: Row::new(most)?,
            stored: Stored::default(),
        })
    }

    pub fn stored(&self) -> Stored {
        self.stored
    }

    fn entry(&self, page: u32) -> Result<Entry, Broken> {
        let page = page as usize;
        let Some(frame) = self.table.get(page / ENTRIES).ok_or(Broken)? else {
            return Ok(Entry::Empty);
        };
        let mut bytes = [0; Entry::SIZE];
        frame.read(page % ENTRIES * Entry::SIZE, &mut bytes);
        Entry::of(bytes)
    }

    /// Changes the entry of `page`, for which the table has a frame.
    fn set(&mut self, page: u32, entry: Entry) {
        let page = page as usize;
        if let Some(Some(frame)) = self.table.get_mut(page / ENTRIES) {
            frame.write(page % ENTRIES * Entry::SIZE, &entry.bytes());
        }
    }

    /// Copies what there is for `page` to `out`. The rest of that has anything
    /// in it afterwards.
    pub fn get(&self, page: u32, out: &mut [u8; PAGE]) -> Result<Got, Broken> {
        match self.entry(page)? {
            Entry::Empty => Ok(Got::Filled(0)),
            Entry::Filled(value) => Ok(Got::Filled(value)),
            Entry::Packed { len, place } => {
                let objects = &self.objects[size_for(len)];
                objects.get(place, page, &mut out[..len])?;
                Ok(Got::Packed(len))
            }
            Entry::Whole(place) => match self.whole.get(place as usize) {
                Some((owner, frame)) if *owner == page => {
                    frame.read(0, out);
                    Ok(Got::Whole)
                }
                _ => Err(Broken),
            },
        }
    }

    /// Has `page` be `what`, for which it may take `room` more frames. If it
    /// fails, the page is as before.
    pub fn put(
        &mut self,
        page: u32,
        what: What<'_, F>,
        room: usize,
        spare: &mut Spare<F>,
    ) -> Result<(), Short> {
        if page >= self.pages {
            return Err(Short::Page);
        }
        let grows = match &what {
            What::Filled(_) => 0,
            What::Packed(data) => self.objects[size_for(data.len())].grows_by(),
            What::Whole(_) => 1,
        };
        if grows > room {
            return Err(Short::Room);
        }
        let of_table = usize::from(self.table[page as usize / ENTRIES].is_none());
        let of_spare = match &what {
            What::Whole(_) => of_table,
            _ => of_table + grows,
        };
        if spare.len() < of_spare {
            return Err(Short::Frames);
        }
        let entry = self.add(page, what, spare)?;
        if of_table != 0 {
            let mut frame = spare.take().ok_or(Short::Frames)?;
            frame.write(0, &[0; PAGE]);
            self.table[page as usize / ENTRIES] = Some(frame);
        }
        // Taking the old one out may move the new one, by its entry.
        let old = self.entry(page);
        self.set(page, entry);
        self.remove(page, old, spare);
        Ok(())
    }

    /// Adds `what` to its list, and returns the entry for it.
    fn add(&mut self, page: u32, what: What<'_, F>, spare: &mut Spare<F>) -> Result<Entry, Short> {
        let entry = match what {
            What::Filled(value) => {
                self.stored.filled += 1;
                Entry::Filled(value)
            }
            What::Packed(data) => {
                debug_assert!((1..=LONGEST).contains(&data.len()));
                let objects = &mut self.objects[size_for(data.len())];
                let before = objects.frames();
                let place = objects.add(page, data, spare)?;
                self.stored.frames += (objects.frames() - before) as u64;
                self.stored.bytes += data.len() as u64;
                Entry::Packed {
                    len: data.len(),
                    place,
                }
            }
            What::Whole(frame) => {
                let place = u32::try_from(self.whole.len()).map_err(|_| Short::Room)?;
                self.whole.make_room(&mut spare.whole)?;
                self.whole.push((page, frame.take().ok_or(Short::Frames)?));
                self.stored.frames += 1;
                self.stored.bytes += PAGE as u64;
                self.stored.whole += 1;
                self.stored.whole_ever += 1;
                Entry::Whole(place)
            }
        };
        self.stored.pages += 1;
        Ok(entry)
    }

    /// Takes what `old` names, which `page` had, out of its list.
    fn remove(&mut self, page: u32, old: Result<Entry, Broken>, spare: &mut Spare<F>) {
        // An entry that is broken may say more than there is.
        let less = |count: &mut u64, by: usize| *count = count.saturating_sub(by as u64);
        let stored = &mut self.stored;
        let moved = match old {
            Ok(Entry::Empty) => return,
            Ok(Entry::Filled(_)) => {
                less(&mut stored.filled, 1);
                Ok(None)
            }
            Ok(Entry::Packed { len, place }) => {
                let objects = &mut self.objects[size_for(len)];
                let before = objects.frames();
                let moved = objects.remove(place, page, spare);
                less(&mut stored.frames, before - objects.frames());
                less(&mut stored.bytes, len);
                moved
            }
            Ok(Entry::Whole(place)) => {
                let moved = remove_whole(&mut self.whole, page, place, spare);
                less(&mut stored.frames, usize::from(moved.is_ok()));
                less(&mut stored.bytes, PAGE);
                less(&mut stored.whole, 1);
                moved
            }
            Err(Broken) => Err(Broken),
        };
        less(&mut stored.pages, 1);
        // What a broken entry was for stays where it is, and so does what says
        // the wrong page. Neither can be read.
        let (Ok(old), Ok(Some((last, owner)))) = (old, moved) else {
            return;
        };
        let entry = match (self.entry(owner), old) {
            (Ok(Entry::Whole(at)), Entry::Whole(place)) if at == last => Entry::Whole(place),
            (Ok(Entry::Packed { len, place: at }), Entry::Packed { len: of, place })
                if at == last && size_for(len) == size_for(of) =>
            {
                Entry::Packed { len, place }
            }
            _ => return,
        };
        self.set(owner, entry);
    }

    /// Has `page` be empty. Returns whether there was something.
    pub fn forget(&mut self, page: u32, spare: &mut Spare<F>) -> bool {
        let entry = self.entry(page);
        if entry == Ok(Entry::Empty) || page >= self.pages {
            return false;
        }
        self.set(page, Entry::Empty);
        self.remove(page, entry, spare);
        true
    }

    /// Takes a frame out of it, whatever that has, and `None` once there is
    /// none. Nothing else is asked of it after the first call.
    pub fn take_frame(&mut self) -> Option<F> {
        let whole = self.whole.pop().map(|(_, frame)| frame);
        whole
            .or_else(|| self.objects.iter_mut().find_map(Objects::take_frame))
            .or_else(|| self.table.iter_mut().find_map(Option::take))
    }

    /// Calls `each` with frames of the table and of objects, over and over,
    /// for as long as that says so.
    #[cfg(test)]
    pub fn damage(&mut self, mut each: impl FnMut(&mut F) -> bool) {
        loop {
            for frame in self.table.iter_mut().flatten() {
                if !each(frame) {
                    return;
                }
            }
            for objects in &mut self.objects {
                for frame in objects.frames_mut() {
                    if !each(frame) {
                        return;
                    }
                }
            }
        }
    }
}

/// Takes the frame of `page` at `place` out of `all`, and returns what
/// [`Objects::remove`] does.
fn remove_whole<F>(
    all: &mut Row<(u32, F)>,
    page: u32,
    place: u32,
    spare: &mut Spare<F>,
) -> Result<Option<(u32, u32)>, Broken> {
    let at = place as usize;
    if all.get(at).is_none_or(|(owner, _)| *owner != page) {
        return Err(Broken);
    }
    let last = all.len() as u32 - 1;
    let (_, frame) = all.swap_remove(at).ok_or(Broken)?;
    spare.give(frame);
    Ok(all.get(at).map(|(owner, _)| (last, *owner)))
}
