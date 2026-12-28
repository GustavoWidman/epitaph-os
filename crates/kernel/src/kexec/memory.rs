//! Memory for the parts of the next kernel. They are in one piece only as the
//! next kernel sees them.

use alloc::{boxed::Box, collections::TryReserveError, vec::Vec};
use core::{mem, ops::Range, slice};

use abi::Errno;
use buffer::Buffer;
use epitaph_boot::{tables, BootRange};
use handover::{waiting::Reader, Bytes, Why};
use kexec::Taken;

use crate::{
    mm::{
        frame::{self, Purpose, MAX_ORDER},
        PhysAddr, PAGE_SIZE,
    },
    sched::reschedule_if_needed,
    sync::IrqSpinLock,
};

const PAGE: u64 = PAGE_SIZE as u64;
/// The entries of a page table.
const ENTRIES: usize = PAGE_SIZE / size_of::<u64>();
/// How many bytes are worked on before another task may have the CPU.
pub const STEP: u64 = 1 << 20;

/// An empty list with room for `count`, so that adding those does not fail.
pub fn list_of<T>(count: usize) -> Result<Vec<T>, Errno> {
    let mut list = Vec::new();
    make_room(&mut list, count)?;
    Ok(list)
}

/// Has `list` take `more` without another request for memory.
pub fn make_room<T>(list: &mut Vec<T>, more: usize) -> Result<(), Errno> {
    if list.capacity() - list.len() >= more {
        return Ok(());
    }
    ask(|| list.try_reserve(more))
}

/// Makes a `request` for memory, which may fail.
pub fn ask(request: impl FnOnce() -> Result<(), TryReserveError>) -> Result<(), Errno> {
    #[cfg(feature = "ktest")]
    if scarce::is_refused() {
        return Err(Errno::ENOMEM);
    }
    request().map_err(|_| Errno::ENOMEM)
}

/// What `make` makes of each of `items`, which does not go through them to
/// count them.
pub fn list_from<I: Iterator + Clone, T>(
    items: I,
    make: impl FnMut(I::Item) -> Result<T, Errno>,
) -> Result<Vec<T>, Errno> {
    let mut list = list_of(items.clone().count())?;
    for item in items.map(make) {
        list.push(item?);
    }
    Ok(list)
}

pub fn push<T>(list: &mut Vec<T>, item: T) -> Result<(), Errno> {
    make_room(list, 1)?;
    list.push(item);
    Ok(())
}

/// `value` on the heap.
pub fn boxed<T>(value: T) -> Result<Box<T>, Errno> {
    let mut one = Vec::new();
    // With more room it would have to move.
    ask(|| one.try_reserve_exact(1))?;
    one.push(value);
    let one: Box<[T]> = one.into_boxed_slice();
    // SAFETY: a slice of one has the layout of that one, and nobody else has
    // it.
    Ok(unsafe { Box::from_raw(Box::into_raw(one).cast()) })
}

/// Adds `more` to the end of `list`.
pub fn join<T>(list: &mut Vec<T>, more: Vec<T>) -> Result<(), Errno> {
    if list.is_empty() {
        *list = more;
        return Ok(());
    }
    make_room(list, more.len())?;
    list.extend(more);
    Ok(())
}

/// Has `all` be what `give` hands out, which takes the lock of that itself.
/// Asks for memory between two such calls, as others wait for the lock.
pub fn gather<T: Clone>(
    all: &mut Vec<T>,
    mut give: impl FnMut(&mut dyn FnMut(&T)),
) -> Result<(), Errno> {
    loop {
        // The last who has something may be this one.
        all.clear();
        let mut count = 0;
        give(&mut |one| {
            count += 1;
            if all.len() < all.capacity() {
                all.push(one.clone());
            }
        });
        if count == all.len() {
            return Ok(());
        }
        all.clear();
        make_room(all, count)?;
    }
}

/// Has the list behind `lock` take `more` without another request for memory.
/// Asks for that while the lock is free, as others wait for it.
pub fn make_room_behind<T>(lock: &IrqSpinLock<Vec<T>>, more: usize) -> Result<(), Errno> {
    let mut whole = Vec::new();
    loop {
        let count = lock.lock().len() + more;
        make_room(&mut whole, count)?;
        let mut list = lock.lock();
        if list.len() + more <= whole.capacity() {
            whole.append(&mut list);
            mem::swap(&mut *list, &mut whole);
            return Ok(());
        }
    }
}

pub fn copy_of(bytes: &[u8]) -> Result<Vec<u8>, Errno> {
    let mut copy = list_of(bytes.len())?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

/// A copy of `bytes` for a record.
pub fn bytes_of(bytes: &[u8]) -> Result<Bytes, Errno> {
    copy_of(bytes).map(Bytes)
}

/// The next `len` of `bytes`, in one piece. The kernel before counted the
/// memory for them, but not what this one keeps from packets, so they may have
/// that as well.
pub fn buffer_of(bytes: &mut Reader<'_>, len: usize) -> Result<buffer::Bytes, Why> {
    if len == 0 {
        return Ok(buffer::Bytes::default());
    }
    let mut buffer = Buffer::new_or_none(len).ok_or(Why::NoMemory)?;
    bytes.each(len, |piece| buffer.extend(piece))?;
    Ok(buffer.freeze())
}

/// Memory that a test has run out at a chosen point.
#[cfg(feature = "ktest")]
pub mod scarce {
    use core::sync::atomic::{AtomicUsize, Ordering};

    static LEFT: AtomicUsize = AtomicUsize::new(usize::MAX);

    /// Grants `count` more requests and refuses all after them. Returns how
    /// many of the last number were left.
    pub fn after(count: usize) -> usize {
        LEFT.swap(count, Ordering::Relaxed)
    }

    pub(super) fn is_refused() -> bool {
        let less = |left: usize| left.checked_sub(1);
        LEFT.try_update(Ordering::Relaxed, Ordering::Relaxed, less)
            .is_err()
    }
}

/// Where the pages of the next kernel come from: anywhere but where it wants
/// to put its notes on frames.
pub struct Supply {
    room: Range<u64>,
    /// Pages from there. They go back at the end, as the allocator would only
    /// hand them out again before that.
    set_aside: Vec<(PhysAddr, u64)>,
}

impl Supply {
    /// Keeps out of the addresses in `room`.
    pub fn new(room: Range<u64>) -> Self {
        Self {
            room,
            set_aside: Vec::new(),
        }
    }

    /// `2^order` pages in one piece.
    fn row(&mut self, order: usize) -> Option<PhysAddr> {
        #[cfg(feature = "ktest")]
        if scarce::is_refused() {
            return None;
        }
        loop {
            let frames = match order {
                0 => frame::alloc_frame(Purpose::Program)?,
                _ => frame::alloc_row(order, Purpose::Program)?,
            };
            let start = frames.as_u64();
            if start + (PAGE << order) <= self.room.start || start >= self.room.end {
                return Some(frames);
            }
            self.set_aside.push((frames, 1 << order));
            reschedule_if_needed();
        }
    }
}

impl Drop for Supply {
    fn drop(&mut self) {
        for &(frames, pages) in &self.set_aside {
            put(frames.as_u64(), pages * PAGE);
        }
    }
}

fn put(start: u64, len: u64) {
    for page in (start..start + len).step_by(PAGE_SIZE) {
        frame::put_frames(PhysAddr::new(page));
        reschedule_if_needed();
    }
}

/// Pages that go back when it is dropped.
pub struct Memory {
    /// What they are to the next kernel, by the types of the memory map.
    kind: u32,
    /// Whole pages each.
    pieces: Vec<BootRange>,
}

impl Memory {
    /// At least `len` bytes, in as few pieces as there are.
    pub fn new(kind: u32, len: u64, supply: &mut Supply) -> Option<Self> {
        let mut memory = Memory {
            kind,
            pieces: Vec::new(),
        };
        let mut left = len.div_ceil(PAGE);
        let mut order = MAX_ORDER;
        while left != 0 {
            order = order.min(left.ilog2() as usize);
            let Some(frames) = supply.row(order) else {
                order = order.checked_sub(1)?;
                continue;
            };
            memory.add(frames, 1 << order);
            left -= 1 << order;
            reschedule_if_needed();
        }
        Some(memory)
    }

    fn add(&mut self, frames: PhysAddr, pages: u64) {
        let (phys, len) = (frames.as_u64(), pages * PAGE);
        match self.pieces.last_mut() {
            Some(last) if last.phys + last.len == phys => last.len += len,
            _ => self.pieces.push(BootRange { phys, len }),
        }
    }

    pub fn len(&self) -> u64 {
        self.pieces.iter().map(|piece| piece.len).sum()
    }

    pub fn pieces(&self) -> &[BootRange] {
        &self.pieces
    }

    /// Where the bytes in `range` are.
    pub fn runs(&self, range: Range<u64>) -> impl Iterator<Item = BootRange> + '_ {
        let mut start = 0;
        self.pieces.iter().filter_map(move |piece| {
            let first = range.start.max(start);
            let end = range.end.min(start + piece.len);
            let run = (first < end).then(|| BootRange {
                phys: piece.phys + (first - start),
                len: end - first,
            });
            start += piece.len;
            run
        })
    }

    /// Has `write` fill the bytes in `range` one part after the other, each of
    /// no more than [`STEP`].
    pub fn fill(
        &mut self,
        range: Range<u64>,
        mut write: impl FnMut(&mut [u8]) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        for run in self.runs(range) {
            let end = run.phys + run.len;
            for phys in (run.phys..end).step_by(STEP as usize) {
                let start = PhysAddr::new(phys).to_virt().as_ptr();
                let len = STEP.min(end - phys) as usize;
                // SAFETY: the bytes are in this memory's own frames.
                write(unsafe { slice::from_raw_parts_mut(start, len) })?;
                reschedule_if_needed();
            }
        }
        Ok(())
    }

    /// Panics if the bytes go past the end: a kernel must not start with a
    /// part of them.
    pub fn write(&mut self, at: u64, mut bytes: &[u8]) {
        let end = at + bytes.len() as u64;
        let copy = |to: &mut [u8]| {
            let (now, later) = bytes.split_at(to.len());
            to.copy_from_slice(now);
            bytes = later;
            Ok(())
        };
        let _ = self.fill(at..end, copy);
        assert!(bytes.is_empty(), "a part of the next kernel is cut off");
    }

    /// The page with the number `index`.
    pub fn page(&mut self, index: u64) -> &mut [u8; PAGE_SIZE] {
        let place = self.runs(index * PAGE..(index + 1) * PAGE).next();
        let place = PhysAddr::new(place.expect("a page past the end").phys);
        // SAFETY: the page is this memory's own, and it is borrowed whole.
        unsafe { &mut *place.to_virt().as_ptr() }
    }

    /// The page at the physical address `phys`, which is one of these.
    pub fn bytes(&self, phys: u64) -> &[u8; PAGE_SIZE] {
        let has = |piece: &BootRange| (piece.phys..piece.phys + piece.len).contains(&phys);
        assert!(
            phys.is_multiple_of(PAGE) && self.pieces.iter().any(has),
            "a page of somebody else"
        );
        // SAFETY: as above, and who writes to it borrows all of it.
        unsafe { &*PhysAddr::new(phys).to_virt().as_ptr() }
    }

    pub fn taken(&self) -> impl Iterator<Item = Taken> + '_ {
        self.pieces.iter().map(|piece| Taken {
            memory_type: self.kind,
            start: piece.phys,
            pages: piece.len / PAGE,
        })
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        for piece in &self.pieces {
            put(piece.phys, piece.len);
        }
    }
}

/// The next kernel's page tables.
pub struct TableFrames(Vec<PhysAddr>);

impl TableFrames {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    pub fn taken(&self, memory_type: u32) -> impl Iterator<Item = Taken> + '_ {
        self.0.iter().map(move |table| Taken {
            memory_type,
            start: table.as_u64(),
            pages: 1,
        })
    }
}

/// Adds tables to `tables` with frames from `supply`.
pub struct TableBuilder<'a> {
    pub tables: &'a mut TableFrames,
    pub supply: &'a mut Supply,
}

impl tables::Frames for TableBuilder<'_> {
    fn allocate(&mut self) -> Option<u64> {
        let table = self.supply.row(0)?;
        self.tables.0.push(table);
        let table = table.as_u64();
        for index in 0..ENTRIES {
            self.write(table, index, 0);
        }
        Some(table)
    }

    fn read(&self, table: u64, index: usize) -> u64 {
        // SAFETY: `allocate` returned the table, and `index` is below 512.
        unsafe {
            PhysAddr::new(table)
                .to_virt()
                .as_ptr::<u64>()
                .add(index)
                .read()
        }
    }

    fn write(&mut self, table: u64, index: usize, entry: u64) {
        // SAFETY: as above, and no CPU translates through the table yet.
        unsafe {
            PhysAddr::new(table)
                .to_virt()
                .as_ptr::<u64>()
                .add(index)
                .write(entry)
        }
    }
}

impl Drop for TableFrames {
    fn drop(&mut self) {
        for &table in &self.0 {
            frame::put_frames(table);
        }
    }
}
