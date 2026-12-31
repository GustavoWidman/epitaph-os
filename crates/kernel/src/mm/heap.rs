//! The kernel heap: slab caches for small objects, whole buddy blocks for
//! everything else, both in the direct map. When no block of the size is
//! free, what is larger than a page is made of single frames instead, in
//! [`scattered`].
//!
//! A small object comes from this CPU's magazine for its size class, which
//! refills from and drains to the shared slab caches in batches.
//!
//! Slabs hold nothing but objects. What the heap has to know of one is in the
//! `PageInfo` of its first page. An object in use has at its end the number of
//! the account that pays for it, in 4 bytes that whoever asked for it does not
//! know of.
//!
//! A whole block starts with one reference in its `PageInfo`, the heap's.
//! Freeing it drops that reference, so a block someone else took a
//! reference to, such as a file page mapped into user space, stays
//! allocated until they drop theirs.

use alloc::vec::Vec;
use core::{
    alloc::{GlobalAlloc, Layout},
    ptr::{self, null_mut, NonNull},
    sync::atomic::{AtomicI64, Ordering},
};

#[cfg(feature = "check-heap")]
use super::heap_check;
use super::{
    cache,
    frame::{self, FrameState, Purpose, MAX_ORDER, NO_PFN},
    scattered,
    tally::{self, Use},
    PhysAddr, VirtAddr, PAGE_SIZE, PHYS_OFFSET,
};
use crate::{
    cgroup::memory::{self, Kind},
    sync::IrqSpinLock,
};

/// The sizes of small objects. Above 128 bytes there are four to a doubling,
/// so that an object wastes a fifth of its memory at most.
const SIZE_CLASSES: [usize; cache::CLASSES] = [
    16, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 640, 768, 896, 1024,
    1280, 1536, 1792, 2048, 2560, 3072,
];
const LARGEST_CLASS: usize = SIZE_CLASSES[SIZE_CLASSES.len() - 1];
/// What every class is a multiple of, and the alignment of all objects.
const STEP: usize = SIZE_CLASSES[0];

/// The smallest class for each number of steps.
static CLASS_OF_STEPS: [u8; LARGEST_CLASS / STEP + 1] = {
    let mut classes = [0; LARGEST_CLASS / STEP + 1];
    let mut steps = 1;
    let mut class = 0;
    while steps < classes.len() {
        if steps * STEP > SIZE_CLASSES[class] {
            class += 1;
        }
        classes[steps] = class as u8;
        steps += 1;
    }
    classes
};

/// The most bytes of objects of one class that a CPU keeps for itself.
const KEPT_BYTES: usize = 16 << 10;

/// How many objects of each class a CPU keeps at most, an even number.
pub(super) const fn kept_objects(class: usize) -> usize {
    let objects = KEPT_BYTES / SIZE_CLASSES[class] / 2 * 2;
    if objects < cache::OBJECTS {
        objects
    } else {
        cache::OBJECTS
    }
}

/// How many pages the slabs of each class have, as the order of a block: the
/// fewest that leave less than a tenth of the slab over.
static SLAB_ORDERS: [u8; SIZE_CLASSES.len()] = {
    let mut orders = [0; SIZE_CLASSES.len()];
    let mut class = 0;
    while class < orders.len() {
        while (PAGE_SIZE << orders[class]) % SIZE_CLASSES[class]
            >= (PAGE_SIZE << orders[class]) / 10
        {
            orders[class] += 1;
        }
        class += 1;
    }
    orders
};

/// A free object holds where the next free one of its slab is.
struct FreeObject {
    next: *mut FreeObject,
}

const _: () = assert!(size_of::<FreeObject>() <= SIZE_CLASSES[0]);

/// Slabs with at least one free object, by the frame number of their first
/// page, linked through its `PageInfo`. Full slabs belong to no list and
/// empty ones go back to the frame allocator.
struct Cache {
    partial: u32,
}

struct Heap {
    caches: [Cache; SIZE_CLASSES.len()],
}

static HEAP: IrqSpinLock<Heap> = IrqSpinLock::new(Heap {
    caches: [const { Cache { partial: NO_PFN } }; SIZE_CLASSES.len()],
});

struct KernelAllocator;

#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: KernelAllocator = KernelAllocator;

impl KernelAllocator {
    /// One try at an allocation for `purpose`, without reclaiming for a slab.
    unsafe fn alloc_once(&self, layout: Layout, purpose: Purpose) -> *mut u8 {
        match size_class(layout) {
            Some(class) => cache::with_objects(class, |magazine, ahead| {
                let object = magazine.pop().or_else(|| {
                    // The last pages are for no more than has to be.
                    let wanted = match purpose {
                        Purpose::Urgent => 1,
                        _ => magazine.refill_count(),
                    };
                    let mut heap = HEAP.lock();
                    for _ in 0..wanted {
                        let object = heap.allocate(class, purpose);
                        if object.is_null() {
                            break;
                        }
                        magazine.push(object);
                    }
                    drop(heap);
                    magazine.pop()
                });
                let Some(object) = object else {
                    return null_mut();
                };
                let payer = memory::take_bytes(ahead, SIZE_CLASSES[class] as u32);
                // SAFETY: the object is of the class and was free.
                unsafe { hand_out(class, object, payer) };
                object
            })
            .unwrap_or_else(|| {
                let object = HEAP.lock().allocate(class, purpose);
                if !object.is_null() {
                    // SAFETY: as above.
                    unsafe { hand_out(class, object, 0) };
                }
                object
            }),
            None => alloc_large(layout, purpose).map_or(null_mut(), VirtAddr::as_ptr),
        }
    }
}

/// Memory for `layout`, or null if only that is left which is not for a
/// [`Purpose::Spare`]. The heap frees it as what it gave itself.
///
/// # Safety
///
/// As for `GlobalAlloc::alloc`.
#[unsafe(no_mangle)]
pub(crate) unsafe fn alloc_if_spare(layout: Layout) -> *mut u8 {
    let once = |purpose| {
        // SAFETY: the caller's promise.
        let get = || unsafe { KernelAllocator.alloc_once(layout, purpose) };
        frame::has_spare().then(get).and_then(NonNull::new)
    };
    let found = match size_class(layout) {
        Some(_) => frame::reclaiming(0, Purpose::Spare, once),
        // That reclaims on its own once there are pages for it at all.
        None => frame::reclaiming(0, Purpose::Spare, |_| frame::has_spare().then_some(()))
            .and_then(|()| once(Purpose::Spare)),
    };
    found.map_or(null_mut(), NonNull::as_ptr)
}

/// Room for `len` bytes in one of the heap's objects, or `None` if
/// it has none and the last pages are left that go to a [`Purpose::Urgent`].
#[cfg(feature = "ktest")]
pub(crate) fn object_if_left(len: usize) -> Option<Vec<u8>> {
    let layout = Layout::array::<u8>(len).ok()?;
    let class = size_class(layout).filter(|_| len > 0);
    // SAFETY: the size is not zero.
    let start = class.map(|_| unsafe { KernelAllocator.alloc_once(layout, Purpose::Kernel) })?;
    let start = NonNull::new(start)?;
    // SAFETY: the memory is new, and the heap's in the layout that a vector
    // frees it with.
    Some(unsafe { Vec::from_raw_parts(start.as_ptr(), 0, len) })
}

/// Room for `len` values, or `None` as [`alloc_if_spare`] says.
pub fn room_if_spare<T>(len: usize) -> Option<Vec<T>> {
    let layout = Layout::array::<T>(len).ok();
    let layout = layout.filter(|layout| layout.size() > 0)?;
    // SAFETY: the size is not zero.
    let start = NonNull::new(unsafe { alloc_if_spare(layout) })?;
    // SAFETY: the memory is new, has room for `len` values, and is the heap's in
    // the layout that a vector frees it with.
    Some(unsafe { Vec::from_raw_parts(start.as_ptr().cast(), 0, len) })
}

/// `len` zeroes, or `None` as [`alloc_if_spare`] says.
pub fn zeroes_if_spare(len: usize) -> Option<Vec<u8>> {
    let mut zeroes = room_if_spare(len)?;
    zeroes.resize(len, 0);
    Some(zeroes)
}

/// An object for `layout` out of a slab made of a page that this CPU has at
/// hand, or null if it has none. The caches of the CPU are busy while it looks
/// for an object, so a new slab gets its page from the free lists alone; these
/// pages remain when there are none.
pub(crate) fn alloc_at_hand(layout: Layout) -> *mut u8 {
    let Some(class) = size_class(layout) else {
        return null_mut();
    };
    let Some(page) = frame::take_at_hand() else {
        return null_mut();
    };
    let mut heap = HEAP.lock();
    heap.caches[class].push(slab_of_block(class, page, 0));
    let object = heap.allocate(class, Purpose::Kernel);
    drop(heap);
    let size = SIZE_CLASSES[class] as u32;
    let payer = cache::with_objects(class, |_, ahead| memory::take_bytes(ahead, size));
    // SAFETY: the object is of the class and was free, as the slab had one.
    unsafe { hand_out(class, object, payer.unwrap_or(0)) };
    object
}

/// An object for `layout` whose slab found no frame while the heap was locked:
/// of a frame of this CPU's, or after a reclaim, now that nothing here holds
/// the heap.
///
/// # Safety
///
/// As for `GlobalAlloc::alloc`.
#[cold]
unsafe fn alloc_short(layout: Layout) -> *mut u8 {
    let object = alloc_at_hand(layout);
    if !object.is_null() {
        return object;
    }
    frame::after_reclaiming(0, Purpose::Kernel, |purpose| {
        // SAFETY: the caller's promise.
        NonNull::new(unsafe { KernelAllocator.alloc_once(layout, purpose) })
    })
    .map_or(null_mut(), NonNull::as_ptr)
}

unsafe impl GlobalAlloc for KernelAllocator {
    // Keeps out of each caller what follows when no object is at hand.
    #[inline(never)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let object = unsafe { self.alloc_once(layout, Purpose::Kernel) };
        // A large allocation has reclaimed already, in `alloc_large`.
        if object.is_null() && size_class(layout).is_some() {
            return unsafe { alloc_short(layout) };
        }
        object
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        match size_class(layout) {
            Some(class) => {
                let size = SIZE_CLASSES[class] as u32;
                // SAFETY: the object is of the class and in use until here.
                let payer = unsafe { payer_of(class, ptr).read() };
                #[cfg(feature = "check-heap")]
                // SAFETY: the object is the caller's to give away.
                unsafe {
                    let start = address_of(slab_of(class, ptr), 0).addr();
                    heap_check::free(ptr, SIZE_CLASSES[class], ptr.addr() - start);
                }
                let cached = cache::with_objects(class, |magazine, ahead| {
                    if payer != 0 {
                        memory::give_bytes(Some(ahead), payer, size);
                    }
                    if !magazine.push(ptr) {
                        let mut heap = HEAP.lock();
                        magazine.drain_half(|object| unsafe { heap.free(class, object) });
                        drop(heap);
                        magazine.push(ptr);
                    }
                });
                if cached.is_none() {
                    if payer != 0 {
                        memory::give_bytes(None, payer, size);
                    }
                    unsafe { HEAP.lock().free(class, ptr) }
                }
            }
            None => free_large(ptr as u64, layout),
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: the caller's promise about `size`.
        let wanted = unsafe { Layout::from_size_align_unchecked(size, layout.align()) };
        let fits = match (size_class(layout), size_class(wanted)) {
            (Some(class), Some(wanted)) => class == wanted,
            (None, None) => pages_of(layout) == pages_of(wanted),
            _ => false,
        };
        if fits {
            return ptr;
        }
        // SAFETY: as above, and the objects do not overlap, as the old one is
        // in use until it is freed.
        unsafe {
            let new = self.alloc(wanted);
            if !new.is_null() {
                ptr::copy_nonoverlapping(ptr, new, layout.size().min(size));
                self.dealloc(ptr, layout);
            }
            new
        }
    }
}

impl Heap {
    fn allocate(&mut self, class: usize, purpose: Purpose) -> *mut u8 {
        let cache = &mut self.caches[class];
        if cache.partial == NO_PFN {
            let Some(slab) = new_slab(class, purpose) else {
                return null_mut();
            };
            cache.push(slab);
        }

        let slab = cache.partial as usize;
        let info = frame::page_info(PhysAddr::from_pfn(slab));
        let object = address_of(slab, info.free_object()).cast::<FreeObject>();
        // SAFETY: the object is free, so it holds the link to the next.
        let next = unsafe { (*object).next };
        #[cfg(feature = "check-heap")]
        // SAFETY: the object is free, and the heap's.
        unsafe {
            let start = address_of(slab, 0).addr();
            let next = (!next.is_null()).then(|| next.addr().wrapping_sub(start));
            let len = PAGE_SIZE << info.order();
            heap_check::leave_slab(object.cast(), next, SIZE_CLASSES[class], len);
        }
        info.set_slab(steps_into(slab, next), info.objects() + 1);
        if next.is_null() {
            cache.remove(slab);
        }
        #[cfg(feature = "ktest")]
        OBJECTS[class].fetch_add(1, Ordering::Relaxed);
        object.cast()
    }

    /// # Safety
    ///
    /// `ptr` came from `allocate(class)` and is not in use.
    unsafe fn free(&mut self, class: usize, ptr: *mut u8) {
        let cache = &mut self.caches[class];
        let slab = slab_of(class, ptr);
        let info = frame::page_info(PhysAddr::from_pfn(slab));
        let next = match info.free_object() {
            NO_OBJECT => null_mut(),
            steps => address_of(slab, steps).cast(),
        };
        // SAFETY: the object is the caller's to give away, and any has room
        // for the link.
        unsafe { ptr.cast::<FreeObject>().write(FreeObject { next }) };
        let objects = info.objects() - 1;
        info.set_slab(steps_into(slab, ptr.cast()), objects);
        #[cfg(feature = "ktest")]
        OBJECTS[class].fetch_sub(1, Ordering::Relaxed);

        if objects == 0 {
            if !next.is_null() {
                cache.remove(slab);
            }
            let order = info.order();
            info.set_note(0);
            count_slab(class, -(1 << order));
            frame::free_frames(PhysAddr::from_pfn(slab), order);
        } else if next.is_null() {
            cache.push(slab);
        }
    }
}

/// How many pages the slabs of each class have.
static PAGES: [AtomicI64; SIZE_CLASSES.len()] = [const { AtomicI64::new(0) }; SIZE_CLASSES.len()];

/// How many objects of each class are in use or in the cache of a CPU.
#[cfg(feature = "ktest")]
static OBJECTS: [AtomicI64; SIZE_CLASSES.len()] = [const { AtomicI64::new(0) }; SIZE_CLASSES.len()];

#[cfg(feature = "ktest")]
pub(crate) const SLAB_SIZES: usize = SIZE_CLASSES.len();

/// What the slabs of a class have.
#[cfg(feature = "ktest")]
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct Slabs {
    /// Of one object, in bytes.
    pub size: usize,
    pub pages: i64,
    pub objects: i64,
}

#[cfg(feature = "ktest")]
pub(crate) fn slabs() -> [Slabs; SLAB_SIZES] {
    core::array::from_fn(|class| Slabs {
        size: SIZE_CLASSES[class],
        pages: PAGES[class].load(Ordering::Relaxed),
        objects: OBJECTS[class].load(Ordering::Relaxed),
    })
}

/// The size of the objects of each class, and how many pages its slabs have.
pub(super) fn slab_pages() -> impl Iterator<Item = (usize, i64)> {
    let pages = PAGES.iter().map(|pages| pages.load(Ordering::Relaxed));
    SIZE_CLASSES.into_iter().zip(pages)
}

/// Counts `pages` more of slabs of `class`, fewer if negative.
fn count_slab(class: usize, pages: i64) {
    tally::add(Use::Slabs, pages);
    PAGES[class].fetch_add(pages, Ordering::Relaxed);
}

/// A slab of free objects, linked in order of their addresses. When there is
/// no block of the size a class asks for, a page has to do.
fn new_slab(class: usize, purpose: Purpose) -> Option<usize> {
    let wanted = usize::from(SLAB_ORDERS[class]);
    let (slab, order) = match frame::alloc_block_once(wanted, purpose) {
        Some(slab) => (slab, wanted),
        None if wanted > 0 => (frame::alloc_block_once(0, purpose)?, 0),
        None => return None,
    };
    Some(slab_of_block(class, slab, order))
}

/// Makes the free block of `2^order` pages at `slab` one of free objects.
fn slab_of_block(class: usize, slab: PhysAddr, order: usize) -> usize {
    let size = SIZE_CLASSES[class];
    let mut next = null_mut();
    for index in (0..(PAGE_SIZE << order) / size).rev() {
        let object = (slab.to_virt().as_ptr::<u8>()).wrapping_add(index * size);
        let object = object.cast::<FreeObject>();
        // SAFETY: the object is in the block, which is new.
        unsafe { object.write(FreeObject { next }) };
        #[cfg(feature = "check-heap")]
        // SAFETY: as above.
        unsafe {
            heap_check::fill(object.cast(), size)
        };
        next = object;
    }
    frame::page_info(slab).set_slab(0, 0);
    count_slab(class, 1 << order);
    slab.pfn()
}

/// The first page of the slab of `class` that `object` is in.
fn slab_of(class: usize, object: *mut u8) -> usize {
    let page = direct_map_phys(object).pfn();
    match SLAB_ORDERS[class] {
        0 => page,
        order => match frame::page_info(PhysAddr::from_pfn(page)).state() {
            FrameState::Allocated => page,
            _ => page & !((1 << order) - 1),
        },
    }
}

/// What `PageInfo` says of the first free object of a slab without one.
const NO_OBJECT: u16 = u16::MAX;

/// How far into the slab `object` is, in steps, or [`NO_OBJECT`] for none.
fn steps_into(slab: usize, object: *mut FreeObject) -> u16 {
    match object.is_null() {
        true => NO_OBJECT,
        false => ((object.addr() - address_of(slab, 0).addr()) / STEP) as u16,
    }
}

fn address_of(slab: usize, steps: u16) -> *mut u8 {
    let start = PhysAddr::from_pfn(slab).to_virt().as_ptr::<u8>();
    start.wrapping_add(usize::from(steps) * STEP)
}

impl Cache {
    fn push(&mut self, slab: usize) {
        let info = frame::page_info(PhysAddr::from_pfn(slab));
        info.set_neighbours(NO_PFN, self.partial);
        if self.partial != NO_PFN {
            let first = frame::page_info(PhysAddr::from_pfn(self.partial as usize));
            first.set_neighbours(slab as u32, first.neighbours().1);
        }
        self.partial = slab as u32;
    }

    fn remove(&mut self, slab: usize) {
        let (prev, next) = frame::page_info(PhysAddr::from_pfn(slab)).neighbours();
        if prev == NO_PFN {
            self.partial = next;
        } else {
            let before = frame::page_info(PhysAddr::from_pfn(prev as usize));
            before.set_neighbours(before.neighbours().0, next);
        }
        if next != NO_PFN {
            let after = frame::page_info(PhysAddr::from_pfn(next as usize));
            after.set_neighbours(prev, after.neighbours().1);
        }
    }
}

/// What an object has beside what was asked for: who pays for it.
const PAYER: usize = size_of::<u32>();

/// How many bytes an `Arc<T>` takes, with its counts and who pays for it. A
/// type of which there are many asserts that this is a size class or just
/// below one.
pub const fn shared_size<T>() -> usize {
    2 * size_of::<usize>() + size_of::<T>() + PAYER
}

/// How many bytes of slabs each `Arc<T>` takes, with its part of what they
/// leave over.
pub fn slab_share<T>() -> usize {
    let class = usize::from(CLASS_OF_STEPS[shared_size::<T>().div_ceil(STEP)]);
    let slab = PAGE_SIZE << SLAB_ORDERS[class];
    slab / (slab / SIZE_CLASSES[class])
}

/// Where `object` of `class` keeps the number of the account that pays for
/// it, or 0. It is of no meaning while the object is free.
#[inline(always)]
fn payer_of(class: usize, object: *mut u8) -> *mut u32 {
    object.wrapping_add(SIZE_CLASSES[class] - PAYER).cast()
}

/// Makes `object` one in use that the account `payer` pays for.
///
/// # Safety
///
/// The object is of `class`, was free and is the caller's.
#[inline(always)]
unsafe fn hand_out(class: usize, object: *mut u8, payer: u32) {
    // Before the number is there, which a free object does not have.
    #[cfg(feature = "check-heap")]
    // SAFETY: the caller's promise.
    unsafe {
        heap_check::take(object, SIZE_CLASSES[class]);
    }
    // SAFETY: as above.
    unsafe { payer_of(class, object).write(payer) };
}

/// The class of objects that fit `layout`. Objects lie at multiples of their
/// size from the start of a block, which is aligned to more than any asks for.
#[inline]
fn size_class(layout: Layout) -> Option<usize> {
    let (size, align) = (layout.size() + PAYER, layout.align());
    if size.max(align) > LARGEST_CLASS {
        return None;
    }
    if align <= STEP {
        return Some(usize::from(CLASS_OF_STEPS[size.div_ceil(STEP)]));
    }
    let first = CLASS_OF_STEPS[size.max(align).div_ceil(STEP)];
    (usize::from(first)..SIZE_CLASSES.len())
        .find(|&class| SIZE_CLASSES[class].is_multiple_of(align))
}

fn pages_of(layout: Layout) -> usize {
    layout.size().max(layout.align()).div_ceil(PAGE_SIZE)
}

/// Memory for `layout`, which takes more than a page, unless only that is left
/// which is not for `purpose`. The heap frees it as what it gave itself.
pub(super) fn alloc_pages(layout: Layout, purpose: Purpose) -> Option<NonNull<u8>> {
    assert!(layout.size() > PAGE_SIZE, "no more than a page");
    NonNull::new(alloc_large(layout, purpose)?.as_ptr())
}

/// Pages for the heap. Memory is not reclaimed for a block, as single
/// frames serve as well.
fn alloc_large(layout: Layout, purpose: Purpose) -> Option<VirtAddr> {
    let pages = pages_of(layout);
    if is_contents(layout) {
        return frame::alloc_frame(Purpose::Contents).map(PhysAddr::to_virt);
    }
    if pages == 1 {
        let page = frame::alloc_frame(purpose)?;
        tally::add(Use::Buffers, 1);
        memory::charge_block(page, Kind::Buffer, 1);
        return Some(page.to_virt());
    }
    let order = pages.next_power_of_two().trailing_zeros() as usize;
    let block = (order <= MAX_ORDER).then(|| frame::alloc_block_once(order, purpose));
    let (buffer, taken) = match block.flatten() {
        Some(block) => {
            memory::charge_block(block, Kind::Buffer, 1 << order);
            (block.to_virt(), 1 << order)
        }
        None if pages <= scattered::MAX_PAGES => (scattered::alloc(pages, purpose)?, pages),
        None => return None,
    };
    tally::add(Use::Buffers, taken as i64);
    Some(buffer)
}

/// Frees what [`alloc_large`] gave for `layout`.
fn free_large(start: u64, layout: Layout) {
    if !is_contents(layout) {
        tally::add(Use::Buffers, -(pages_taken(start, layout) as i64));
    }
    if scattered::contains(start) {
        scattered::free(VirtAddr::new(start), pages_of(layout));
    } else {
        frame::put_frames(PhysAddr::from_direct(start));
    }
}

/// How many pages [`alloc_large`] took for the block at `start`, which it
/// gave for `layout`: a block in one piece has a power of two of them.
fn pages_taken(start: u64, layout: Layout) -> usize {
    match scattered::contains(start) {
        true => pages_of(layout),
        false => 1 << frame::page_info(PhysAddr::from_direct(start)).order(),
    }
}

/// How many bytes of memory `buffer` takes, which are more than its capacity
/// where the heap has no block of that size.
pub fn bytes_taken(buffer: &Vec<u8>) -> usize {
    let layout = Layout::array::<u8>(buffer.capacity()).expect("the layout it has");
    match size_class(layout) {
        _ if layout.size() == 0 => 0,
        Some(class) => SIZE_CLASSES[class],
        None => pages_taken(buffer.as_ptr() as u64, layout) * PAGE_SIZE,
    }
}

/// Whether `layout` is that of a `vfs::Page`. Whoever uses it counts it. A
/// `block::buffer::Bounce` of one page asks for the same, and nobody counts
/// that.
fn is_contents(layout: Layout) -> bool {
    layout.size() == PAGE_SIZE && layout.align() == PAGE_SIZE
}

fn direct_map_phys(ptr: *mut u8) -> PhysAddr {
    PhysAddr::new(ptr as u64 - PHYS_OFFSET)
}

/// Returns an object from a CPU's magazine to its slab.
///
/// # Safety
///
/// `object` came from `Heap::allocate(class)` and is not in use.
pub(super) unsafe fn free_to_slab(class: usize, object: *mut u8) {
    unsafe { HEAP.lock().free(class, object) }
}
