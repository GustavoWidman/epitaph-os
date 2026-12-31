use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    ops::Range,
    ptr,
    sync::atomic::{AtomicU64, Ordering},
};

use abi::Errno;
use vfs::{ahead::Nearby, Serial};

use super::{arrive::KeptPages, Fault};
use crate::{
    cgroup::memory::{self, Charge, Kind},
    mm::{
        asked,
        frame::{self, Purpose},
        PhysAddr, PAGE_SIZE,
    },
    native::pool::Pool,
    process::work::DropInTask,
    sched::reschedule_if_needed,
    sync::IrqSpinLock,
};

/// Something that supplies the frames of a mapping by page index, such as
/// the pages of a file.
///
/// The object owns one reference to each frame that belongs to it, and
/// drops it with `frame::put_frames` when the page stops belonging to it.
/// A mapping holds a reference of its own for every page it maps.
pub trait MemoryObject: Send + Sync {
    /// The number of what holds the pages, however many objects stand for
    /// it: who shares a word of memory knows it by this and its place.
    fn serial(&self) -> u64;

    /// Page `index`, with a new reference for the caller. Without
    /// `create`, a page the object does not hold may come back as the
    /// shared zero page, which only a private mapping may map, and only
    /// read-only. Fails with `Fault::Bus`
    /// past the object's end, or `Fault::Missing` when the page is not in
    /// memory and reading it would sleep: [`MemoryObject::load`] reads it.
    fn frame(&self, index: u64, create: bool) -> Result<PhysAddr, Fault>;

    /// Brings page `index` into memory, sleeping if it must, so that the
    /// next [`MemoryObject::frame`] finds it. It may bring in others near
    /// it, as `nearby` says they will be used. Never called under a lock.
    fn load(&self, _index: u64, _nearby: Nearby) -> Result<(), Fault> {
        Ok(())
    }

    /// Whether [`MemoryObject::read_on`] has something to read once the
    /// pages of `mapped` are mapped. Never sleeps.
    fn reads_on(&self, _mapped: &Range<u64>) -> bool {
        false
    }

    /// Starts to read what follows the pages of `mapped`, without waiting for
    /// it. Never called under a lock.
    fn read_on(&self, _mapped: &Range<u64>) {}

    /// Somebody maps the pages to run code in them. Never sleeps.
    fn will_run(&self) {}

    /// Hands `visit` the frames the object already holds in `range`, which
    /// stay the object's while `visit` runs: it takes a reference of its own
    /// to keep one. A fault maps them around the page it resolves, so that
    /// reading through a mapping does not fault on every page.
    fn frames_in(&self, _range: Range<u64>, _visit: &mut dyn FnMut(u64, PhysAddr)) {}

    /// Whether a shared mapping must ask [`MemoryObject::page_stored`]
    /// before it lets stores reach a page, because the object writes its
    /// pages back to a disk and must learn which ones changed, and when.
    fn tracks_writes(&self) -> bool {
        false
    }

    /// Whether page `index` changed since the object wrote it back. Never
    /// sleeps.
    fn page_writable(&self, _index: u64) -> bool {
        true
    }

    /// Tells the object of a store to page `index` through a shared mapping,
    /// which may let stores through if this is `true`. If not, the page needs
    /// [`MemoryObject::prepare_write`] first. Never sleeps.
    fn page_stored(&self, index: u64) -> bool {
        self.page_writable(index)
    }

    /// Readies page `index` for stores through a shared mapping, so that
    /// [`MemoryObject::page_stored`] lets them through. May sleep; never
    /// called under a lock.
    fn prepare_write(&self, _index: u64) -> Result<(), Fault> {
        Ok(())
    }

    /// Readies those of `pages` for stores that need nothing for it, as a
    /// program is about to get to them. May sleep; never called under a lock.
    fn ready_ahead(&self, _pages: Range<u64>) {}

    /// Takes the pages of `range` out, which read as zeroes afterwards, and
    /// gives their memory back. May sleep. The caller unmaps them.
    fn punch(&self, _range: Range<u64>) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }

    /// Starts to bring the pages of `range` into memory, without waiting
    /// for them.
    fn will_need(&self, _range: Range<u64>) {}

    /// The file whose pages these are.
    fn file(&self) -> Option<&vfs::Path> {
        None
    }

    /// The memory, if it has no file.
    fn memory(&self) -> Option<&SharedAnonymous> {
        None
    }

    /// The pages, if the last kernel left them.
    fn kept(&self) -> Option<&KeptPages> {
        None
    }

    /// The pages, if they are the ring of a context of `io_setup` or of an
    /// `io_uring`.
    fn ring(&self) -> Option<&KernelPages> {
        None
    }

    /// The memory, if a queue of connections lends it.
    fn pool(&self) -> Option<&Pool> {
        None
    }

    /// The vDSO, if this is its copy for time namespaces.
    fn copied_from(&self) -> Option<&Arc<dyn MemoryObject>> {
        None
    }

    /// The open file that was mapped, if these are the pages of one.
    fn open_file(&self) -> Option<&alloc::sync::Arc<vfs::OpenFile>> {
        None
    }

    /// The inode whose pages these are, which may be of another filesystem
    /// than the file.
    fn inode(&self) -> Option<&alloc::sync::Arc<dyn vfs::Inode>> {
        None
    }

    /// Whether a shared mapping may store to these pages: not when they are
    /// a file mapped through a descriptor opened without write access.
    fn writable(&self) -> bool {
        true
    }

    /// Whether a mapping of it may get longer, or a second one like it. What
    /// is past the object's end faults.
    fn grows(&self) -> bool {
        false
    }
}

/// The pages of a `MAP_SHARED | MAP_ANONYMOUS` mapping, allocated zeroed on
/// first use and shared by every address space that maps them.
pub struct SharedAnonymous {
    pages: u64,
    frames: IrqSpinLock<BTreeMap<u64, PhysAddr>>,
    writable: bool,
    serial: Serial,
}

impl SharedAnonymous {
    pub fn new(pages: u64) -> Self {
        Self {
            pages,
            frames: IrqSpinLock::new(BTreeMap::new()),
            writable: true,
            serial: Serial::new(),
        }
    }

    /// One that nobody may ever store to: `/dev/zero` mapped through a
    /// descriptor opened without write access.
    pub fn read_only(pages: u64) -> Self {
        let mut memory = Self::new(pages);
        memory.writable = false;
        memory
    }

    /// Memory of `pages` that has these `frames` already, with a reference to
    /// each, and may be stored to if it is `writable`.
    pub(super) fn arrived(
        pages: u64,
        writable: bool,
        frames: impl Iterator<Item = (u64, PhysAddr)>,
    ) -> Self {
        // `collect` would make a list of all of them first, and sort that.
        let mut all = BTreeMap::new();
        for (index, frame) in frames {
            all.insert(index, frame);
        }
        Self {
            pages,
            frames: IrqSpinLock::new(all),
            writable,
            serial: Serial::new(),
        }
    }

    pub(super) fn pages(&self) -> u64 {
        self.pages
    }
}

impl MemoryObject for SharedAnonymous {
    fn serial(&self) -> u64 {
        self.serial.get()
    }

    fn frame(&self, index: u64, _create: bool) -> Result<PhysAddr, Fault> {
        if index >= self.pages {
            return Err(Fault::Bus);
        }
        if let Some(&frame) = self.frames.lock().get(&index) {
            return Ok(shared_ref(frame));
        }
        // Zeroing takes longer than all the rest, and other pages of the
        // object need not wait for it.
        let new = zeroed_frame(Kind::Shared)?;
        let mut frames = self.frames.lock();
        let frame = shared_ref(*frames.entry(index).or_insert(new));
        drop(frames);
        if frame != new {
            frame::put_frames(new);
        }
        Ok(frame)
    }

    fn frames_in(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, PhysAddr)) {
        for (&index, &frame) in self.frames.lock().range(range) {
            visit(index, frame);
        }
    }

    fn writable(&self) -> bool {
        self.writable
    }

    fn memory(&self) -> Option<&SharedAnonymous> {
        Some(self)
    }

    fn grows(&self) -> bool {
        true
    }

    fn punch(&self, range: Range<u64>) -> Result<(), Errno> {
        let mut frames = self.frames.lock();
        let mut cut = frames.split_off(&range.start);
        frames.append(&mut cut.split_off(&range.end));
        drop(frames);
        for frame in cut.into_values() {
            frame::put_frames(frame);
        }
        Ok(())
    }
}

impl Drop for SharedAnonymous {
    fn drop(&mut self) {
        // With the lock let go of, so that interrupts get through.
        let frames = core::mem::take(&mut *self.frames.lock());
        for frame in frames.into_values() {
            frame::put_frames(frame);
        }
    }
}

/// One zeroed frame that every untouched private anonymous page maps
/// read-only. The kernel keeps it, so no mapping ever owns it alone and a
/// write always copies it.
static ZERO_PAGE: AtomicU64 = AtomicU64::new(0);

/// The frame that stands at an address `MADV_GUARD_INSTALL` guards, mapped
/// for the kernel only. No access gets through to it.
static GUARD_PAGE: AtomicU64 = AtomicU64::new(0);

pub(super) fn init_special_pages() {
    for page in [&ZERO_PAGE, &GUARD_PAGE] {
        let frame = frame::alloc_zeroed_frames(0).expect("no memory for a page at boot");
        frame::keep(frame);
        page.store(frame.as_u64(), Ordering::Relaxed);
    }
}

pub(super) fn zero_page() -> PhysAddr {
    PhysAddr::new(ZERO_PAGE.load(Ordering::Relaxed))
}

pub(super) fn guard_page() -> PhysAddr {
    PhysAddr::new(GUARD_PAGE.load(Ordering::Relaxed))
}

pub(super) fn is_guard(frame: PhysAddr) -> bool {
    frame == guard_page()
}

/// Takes a reference to `frame` and returns it.
pub(super) fn shared_ref(frame: PhysAddr) -> PhysAddr {
    frame::page_info(frame).get();
    frame
}

/// A new frame full of zeroes, which the calling process pays for.
pub(super) fn zeroed_frame(kind: Kind) -> Result<PhysAddr, Fault> {
    if !memory::may_grow() {
        return Err(Fault::OutOfMemory);
    }
    let frame = frame::alloc_zeroed_frame(Purpose::Program).ok_or(Fault::OutOfMemory)?;
    memory::charge(frame, kind);
    Ok(frame)
}

/// A new frame with the contents of `frame`, for the calling process alone.
pub(super) fn copy_frame(frame: PhysAddr) -> Option<PhysAddr> {
    if !memory::may_grow() {
        return None;
    }
    let copy = frame::alloc_frame(Purpose::Program)?;
    unsafe {
        ptr::copy_nonoverlapping(
            frame.to_virt().as_ptr::<u8>(),
            copy.to_virt().as_ptr::<u8>(),
            PAGE_SIZE,
        )
    };
    memory::charge(copy, Kind::Private);
    Some(copy)
}

/// Pages the kernel fills and address spaces map, such as the vDSO and its
/// data page, or a ring that a program shares with the kernel.
#[derive(Default)]
pub struct KernelPages {
    frames: Vec<PhysAddr>,
    /// Those that others have too are charged with them.
    charge: Charge,
    /// What a program had there before, in order. Its objects go on counting as
    /// mapped, so that nobody seals a file that the kernel writes to.
    sources: Option<DropInTask<Vec<Source>>>,
    is_ring: bool,
    /// The vDSO that they are a copy of, for time namespaces.
    copied_from: Option<Arc<dyn MemoryObject>>,
    serial: Serial,
}

/// Pages in a row of an object.
pub(super) struct Source {
    object: Arc<dyn MemoryObject>,
    first: u64,
    count: u64,
}

impl Source {
    /// Adds page `index` of `object` to those in `sources`.
    pub(super) fn add(sources: &mut Vec<Source>, object: &Arc<dyn MemoryObject>, index: u64) {
        let follows = |last: &&mut Source| {
            Arc::ptr_eq(&last.object, object) && last.first + last.count == index
        };
        match sources.last_mut().filter(follows) {
            Some(last) => last.count += 1,
            None => sources.push(Source {
                object: object.clone(),
                first: index,
                count: 1,
            }),
        }
    }
}

impl KernelPages {
    /// `count` zeroed pages, which the group of the calling process pays for.
    pub fn new(count: usize) -> Option<KernelPages> {
        let mut pages = KernelPages::default();
        for _ in 0..count {
            pages.frames.push(frame::alloc_zeroed_frames(0)?);
        }
        pages.charge = Charge::new(Kind::Buffer, count);
        Some(pages)
    }

    /// `count` zeroed pages for the ring of a context of `io_setup` or of an
    /// `io_uring`. Each notes who pays for it, as those of programs do, for the
    /// next kernel.
    pub fn new_ring(count: usize) -> Option<KernelPages> {
        let mut pages = KernelPages::arrived_ring(Vec::new());
        for _ in 0..count {
            let frame = frame::alloc_zeroed_frames(0)?;
            memory::charge_block(frame, Kind::Buffer, 1);
            pages.frames.push(frame);
        }
        Some(pages)
    }

    /// [`KernelPages::new_ring`] for as many pages as a program likes. It leaves
    /// others what the memory of a program does, and stops once the group of the
    /// caller, who holds nothing, has no more.
    pub fn asked_ring(count: usize) -> Result<KernelPages, Errno> {
        /// How many pages come between two looks at the limits.
        const SOME: usize = 256;
        if count as u64 > memory::available() {
            return Err(Errno::ENOMEM);
        }
        let mut pages = KernelPages::arrived_ring(asked::room(count)?);
        while pages.frames.len() < count {
            for _ in 0..SOME.min(count - pages.frames.len()) {
                let frame = frame::alloc_zeroed_frame(Purpose::Program).ok_or(Errno::ENOMEM)?;
                memory::charge_block(frame, Kind::Buffer, 1);
                pages.frames.push(frame);
            }
            memory::settle(memory::Holds::Nothing)?;
            reschedule_if_needed();
        }
        Ok(pages)
    }

    /// The ring that has these `frames`, with a reference to each.
    pub(super) fn arrived_ring(frames: Vec<PhysAddr>) -> KernelPages {
        let mut pages = KernelPages::default();
        pages.frames = frames;
        pages.is_ring = true;
        pages
    }

    /// These, as the copy of `vdso` for time namespaces.
    pub fn as_copy_of(mut self, vdso: Arc<dyn MemoryObject>) -> KernelPages {
        // That one has the lower number, by which a record has it first.
        vdso.serial();
        self.copied_from = Some(vdso);
        self
    }

    /// None yet, for [`KernelPages::push`].
    pub(super) fn none() -> KernelPages {
        KernelPages::default()
    }

    /// Adds a page that others have too, with a reference for this.
    pub(super) fn push(&mut self, frame: PhysAddr) {
        self.frames.push(frame);
    }

    /// Keeps the objects that the pages came from.
    pub(super) fn keep(&mut self, sources: Vec<Source>) {
        self.sources = Some(sources.into());
    }

    /// The object that has these pages in a row, and the first of them there:
    /// what a program had before, or these themselves.
    pub(crate) fn place(self: &Arc<Self>) -> Option<(Arc<dyn MemoryObject>, u64)> {
        match self.sources.as_deref().map(Vec::as_slice) {
            None => self.is_ring.then(|| (self.clone() as _, 0)),
            Some([own]) => Some((own.object.clone(), own.first)),
            Some(_) => None,
        }
    }

    /// How many pages there are.
    pub(crate) fn len(&self) -> usize {
        self.frames.len()
    }

    /// The frame of page `index`, for the kernel to write through the
    /// direct map.
    pub fn frame(&self, index: usize) -> PhysAddr {
        self.frames[index]
    }
}

#[cfg(all(feature = "kvm", target_arch = "x86_64"))]
impl KernelPages {
    /// What is at `offset` of page `index`, where a program may store anything
    /// at any time.
    pub(crate) fn read<T: abi::Pod>(&self, index: usize, offset: usize) -> T {
        // SAFETY: `place_of` has checked it, and any bytes are a `T`.
        unsafe { self.place_of::<T>(index, offset).read_volatile() }
    }

    pub(crate) fn write<T: abi::Pod>(&self, index: usize, offset: usize, value: T) {
        // SAFETY: as above, and only programs have the page besides.
        unsafe { self.place_of::<T>(index, offset).write_volatile(value) }
    }

    fn place_of<T>(&self, index: usize, offset: usize) -> *mut T {
        let is_fine =
            offset + size_of::<T>() <= PAGE_SIZE && offset.is_multiple_of(align_of::<T>());
        assert!(is_fine, "not in the page");
        let page = self.frames[index].to_virt().as_ptr::<u8>();
        page.wrapping_add(offset).cast()
    }
}

impl MemoryObject for KernelPages {
    fn serial(&self) -> u64 {
        self.serial.get()
    }

    fn frame(&self, index: u64, _create: bool) -> Result<PhysAddr, Fault> {
        match self.frames.get(index as usize) {
            Some(&frame) => Ok(shared_ref(frame)),
            None => Err(Fault::Bus),
        }
    }

    fn ring(&self) -> Option<&KernelPages> {
        self.is_ring.then_some(self)
    }

    fn copied_from(&self) -> Option<&Arc<dyn MemoryObject>> {
        self.copied_from.as_ref()
    }
}

impl Drop for KernelPages {
    fn drop(&mut self) {
        for &frame in &self.frames {
            frame::put_frames(frame);
        }
    }
}
