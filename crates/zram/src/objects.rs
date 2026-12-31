//! Objects of one size, one after the other over a list of frames.

use crate::{row::Row, shard::Spare, Broken, Frame, NoMemory, Short, PAGE};

/// What sizes are multiples of. As a frame is one too, no such part of an
/// object is in two frames.
const STEP: usize = 64;
/// How many sizes there are. One more would save next to nothing over a frame,
/// and take a copy.
pub const SIZES: usize = 51;
/// An object starts with the number of the page that it is for.
const HEAD: usize = 4;
/// The most bytes that an object has for its page.
pub const LONGEST: usize = SIZES * STEP - HEAD;

/// The place among the sizes of that for `len` bytes.
pub fn size_for(len: usize) -> usize {
    (len + HEAD).div_ceil(STEP) - 1
}

/// The objects have no holes between them: the last one goes to the place of
/// one that is taken out. So all of the memory is in use, but for a part of one
/// frame and what is left at the end of each object.
pub struct Objects<F> {
    size: usize,
    frames: Row<F>,
    count: u32,
}

impl<F: Frame> Objects<F> {
    /// None yet, of the size at place `size`, and `most` at some time.
    pub fn new(size: usize, most: usize) -> Result<Self, NoMemory> {
        let size = (size + 1) * STEP;
        Ok(Self {
            size,
            frames: Row::new((most * size).div_ceil(PAGE))?,
            count: 0,
        })
    }

    /// How many there are.
    pub fn count(&self) -> u32 {
        self.count
    }

    pub fn list(&self) -> &Row<F> {
        &self.frames
    }

    pub fn list_mut(&mut self) -> &mut Row<F> {
        &mut self.frames
    }

    /// Has there be `count` objects in the frames that are in the list. False if
    /// they are not as many as those take.
    pub fn go_on(&mut self, count: u32) -> bool {
        self.count = count;
        self.frames_for(count as usize) == self.frames.len()
    }

    pub fn frames(&self) -> usize {
        self.frames.len()
    }

    /// How many frames it takes more for one object more.
    pub fn grows_by(&self) -> usize {
        self.frames_for(self.count as usize + 1) - self.frames.len()
    }

    fn frames_for(&self, count: usize) -> usize {
        (count * self.size).div_ceil(PAGE)
    }

    /// The frame, and the place in there, of byte `at` of all.
    fn frame(&self, at: usize) -> Option<(&F, usize)> {
        Some((self.frames.get(at / PAGE)?, at % PAGE))
    }

    /// Copies out what is there from byte `at` of all on.
    fn read(&self, mut at: usize, mut out: &mut [u8]) -> Result<(), Broken> {
        while !out.is_empty() {
            let (frame, from) = self.frame(at).ok_or(Broken)?;
            let (now, rest) = out.split_at_mut(out.len().min(PAGE - from));
            frame.read(from, now);
            at += now.len();
            out = rest;
        }
        Ok(())
    }

    fn write(&mut self, mut at: usize, mut data: &[u8]) -> Result<(), Broken> {
        while !data.is_empty() {
            let from = at % PAGE;
            let frame = self.frames.get_mut(at / PAGE).ok_or(Broken)?;
            let (now, rest) = data.split_at(data.len().min(PAGE - from));
            frame.write(from, now);
            at += now.len();
            data = rest;
        }
        Ok(())
    }

    fn start(&self, place: u32) -> usize {
        place as usize * self.size
    }

    /// Which page the object at `place` says that it is for.
    fn owner(&self, place: u32) -> Result<u32, Broken> {
        let mut head = [0; HEAD];
        if place >= self.count {
            return Err(Broken);
        }
        self.read(self.start(place), &mut head)?;
        Ok(u32::from_le_bytes(head))
    }

    /// Copies out the object of `page` at `place`, up to the length of `out`.
    pub fn get(&self, place: u32, page: u32, out: &mut [u8]) -> Result<(), Broken> {
        if self.owner(place)? != page || out.len() + HEAD > self.size {
            return Err(Broken);
        }
        self.read(self.start(place) + HEAD, out)
    }

    /// Adds `data` for `page` and returns where it is. The frames that it takes
    /// for that are in `spare`. If it fails, nothing is there that was not.
    pub fn add(&mut self, page: u32, data: &[u8], spare: &mut Spare<F>) -> Result<u32, Short> {
        debug_assert!(data.len() + HEAD <= self.size);
        let place = self.count;
        let count = place.checked_add(1).ok_or(Short::Room)?;
        for _ in 0..self.grows_by() {
            self.frames.make_room(&mut spare.piece)?;
            self.frames.push(spare.take().ok_or(Short::Frames)?);
        }
        self.count = count;
        let start = self.start(place);
        let written = self.write(start, &page.to_le_bytes());
        let written = written.and_then(|()| self.write(start + HEAD, data));
        debug_assert_eq!(written, Ok(()), "there are frames for it");
        Ok(place)
    }

    /// Takes the object of `page` at `place` out. Returns the place that the
    /// last object had and the page that this is for, if it moved to `place`.
    pub fn remove(
        &mut self,
        place: u32,
        page: u32,
        spare: &mut Spare<F>,
    ) -> Result<Option<(u32, u32)>, Broken> {
        if self.owner(place)? != page {
            return Err(Broken);
        }
        let last = self.count - 1;
        let moved = match place == last {
            true => None,
            false => {
                self.copy(last, place)?;
                Some((last, self.owner(place)?))
            }
        };
        self.count = last;
        while self.frames.len() > self.frames_for(last as usize) {
            self.frames.pop().into_iter().for_each(|it| spare.give(it));
        }
        Ok(moved)
    }

    /// Copies the object at `from` over that at `to`.
    fn copy(&mut self, from: u32, to: u32) -> Result<(), Broken> {
        let mut part = [0; 8 * STEP];
        let (from, to) = (self.start(from), self.start(to));
        for at in (0..self.size).step_by(part.len()) {
            let part = &mut part[..(8 * STEP).min(self.size - at)];
            self.read(from + at, part)?;
            self.write(to + at, part)?;
        }
        Ok(())
    }

    /// Takes a frame, whatever is in it, once nobody asks for an object any
    /// more.
    pub fn take_frame(&mut self) -> Option<F> {
        self.count = 0;
        self.frames.pop()
    }

    #[cfg(test)]
    pub fn frames_mut(&mut self) -> impl Iterator<Item = &mut F> {
        self.frames.iter_mut()
    }
}
