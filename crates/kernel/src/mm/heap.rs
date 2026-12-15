//! The kernel heap: slab caches for small objects, whole buddy blocks for
//! everything else, both in the direct map. When no block of the size is
//! free, what is larger than a page is made of single frames instead, in
//! [`scattered`].
//!
//! A small object comes from this CPU's magazine for its size class, which
//! refills from and drains to the shared slab caches in batches.
//!
//! A whole block starts with one reference in its `PageInfo`, the heap's.
//! Freeing it drops that reference, so a block someone else took a
//! reference to, such as a file page mapped into user space, stays
//! allocated until they drop theirs.

use core::{
    alloc::{GlobalAlloc, Layout},
    ptr::null_mut,
};

use super::{
    cache,
    frame::{self, Purpose, MAX_ORDER},
    scattered, PhysAddr, VirtAddr, PAGE_SIZE, PHYS_OFFSET,
};
use crate::sync::IrqSpinLock;

const SIZE_CLASSES: [usize; 7] = [16, 32, 64, 128, 256, 512, 1024];
const LARGEST_CLASS: usize = SIZE_CLASSES[SIZE_CLASSES.len() - 1];

/// The first bytes of every slab page. Objects follow at the first multiple
/// of the object size past the header, so each object is aligned to its
/// size class.
struct Slab {
    free: *mut FreeObject,
    in_use: usize,
    next: *mut Slab,
    prev: *mut Slab,
}

struct FreeObject {
    next: *mut FreeObject,
}

const _: () = assert!(size_of::<FreeObject>() <= SIZE_CLASSES[0]);
const _: () = assert!(SIZE_CLASSES.len() == cache::CLASSES);

/// Slabs with at least one free object. Full slabs belong to no list and
/// empty ones go back to the frame allocator.
struct Cache {
    partial: *mut Slab,
}

struct Heap {
    caches: [Cache; SIZE_CLASSES.len()],
}

// SAFETY: the raw pointers address slab pages owned by the heap, reached
// only under the heap lock.
unsafe impl Send for Heap {}

static HEAP: IrqSpinLock<Heap> = IrqSpinLock::new(Heap {
    caches: [const {
        Cache {
            partial: null_mut(),
        }
    }; SIZE_CLASSES.len()],
});

struct KernelAllocator;

#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: KernelAllocator = KernelAllocator;

impl KernelAllocator {
    /// One try at an allocation, without reclaiming for a slab.
    unsafe fn alloc_once(&self, layout: Layout) -> *mut u8 {
        match size_class(layout) {
            Some(class) => cache::with_objects(class, |magazine| {
                if let Some(object) = magazine.pop() {
                    return object;
                }
                let mut heap = HEAP.lock();
                for _ in 0..magazine.refill_count() {
                    let object = heap.allocate(class);
                    if object.is_null() {
                        break;
                    }
                    magazine.push(object);
                }
                drop(heap);
                magazine.pop().unwrap_or(null_mut())
            })
            .unwrap_or_else(|| HEAP.lock().allocate(class)),
            None => alloc_large(layout).map_or(null_mut(), VirtAddr::as_ptr),
        }
    }
}

unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let mut object = unsafe { self.alloc_once(layout) };
        // A slab that found no frame held the heap's lock; reclaim and try
        // again now that nothing here holds it. A large allocation has
        // reclaimed already, in `alloc_large`.
        if size_class(layout).is_some() {
            for _ in 0..frame::RECLAIM_TRIES {
                if !object.is_null() || !frame::reclaim_for(0) {
                    break;
                }
                object = unsafe { self.alloc_once(layout) };
            }
        }
        object
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        match size_class(layout) {
            Some(class) => {
                let cached = cache::with_objects(class, |magazine| {
                    if !magazine.push(ptr) {
                        let mut heap = HEAP.lock();
                        magazine.drain_half(|object| unsafe { heap.free(class, object) });
                        drop(heap);
                        magazine.push(ptr);
                    }
                });
                if cached.is_none() {
                    unsafe { HEAP.lock().free(class, ptr) }
                }
            }
            None => {
                if scattered::contains(ptr as u64) {
                    scattered::free(VirtAddr::new(ptr as u64), pages_of(layout));
                } else {
                    frame::put_frames(direct_map_phys(ptr));
                }
            }
        }
    }
}

impl Heap {
    fn allocate(&mut self, class: usize) -> *mut u8 {
        let cache = &mut self.caches[class];
        if cache.partial.is_null() {
            let Some(page) = frame::alloc_frames_once(0) else {
                return null_mut();
            };
            let slab = unsafe { Slab::create(page.to_virt(), SIZE_CLASSES[class]) };
            cache.push(slab);
        }

        let slab = unsafe { &mut *cache.partial };
        let object = slab.free;
        slab.free = unsafe { (*object).next };
        slab.in_use += 1;
        if slab.free.is_null() {
            cache.remove(slab);
        }
        object.cast()
    }

    /// # Safety
    ///
    /// `ptr` came from `allocate(class)` and is not in use.
    unsafe fn free(&mut self, class: usize, ptr: *mut u8) {
        let cache = &mut self.caches[class];
        let slab = (ptr as usize & !(PAGE_SIZE - 1)) as *mut Slab;
        let slab_ref = unsafe { &mut *slab };
        let was_full = slab_ref.free.is_null();
        let object = ptr.cast::<FreeObject>();
        unsafe {
            object.write(FreeObject {
                next: slab_ref.free,
            })
        };
        slab_ref.free = object;
        slab_ref.in_use -= 1;

        if slab_ref.in_use == 0 {
            if !was_full {
                cache.remove(slab);
            }
            frame::free_frames(direct_map_phys(slab.cast()), 0);
        } else if was_full {
            cache.push(slab);
        }
    }
}

impl Slab {
    /// # Safety
    ///
    /// `page` is a whole page the caller owns.
    unsafe fn create(page: VirtAddr, object_size: usize) -> *mut Slab {
        let slab = page.as_ptr::<Slab>();
        let first = size_of::<Slab>().next_multiple_of(object_size);
        let mut free = null_mut();
        for offset in (first..PAGE_SIZE - object_size + 1)
            .step_by(object_size)
            .rev()
        {
            let object = (page.as_u64() as usize + offset) as *mut FreeObject;
            unsafe { object.write(FreeObject { next: free }) };
            free = object;
        }
        unsafe {
            slab.write(Slab {
                free,
                in_use: 0,
                next: null_mut(),
                prev: null_mut(),
            })
        };
        slab
    }
}

impl Cache {
    fn push(&mut self, slab: *mut Slab) {
        unsafe {
            (*slab).prev = null_mut();
            (*slab).next = self.partial;
            if !self.partial.is_null() {
                (*self.partial).prev = slab;
            }
        }
        self.partial = slab;
    }

    fn remove(&mut self, slab: *mut Slab) {
        unsafe {
            let (next, prev) = ((*slab).next, (*slab).prev);
            if prev.is_null() {
                self.partial = next;
            } else {
                (*prev).next = next;
            }
            if !next.is_null() {
                (*next).prev = prev;
            }
        }
    }
}

fn size_class(layout: Layout) -> Option<usize> {
    let size = layout.size().max(layout.align());
    if size > LARGEST_CLASS {
        return None;
    }
    SIZE_CLASSES.iter().position(|&class| class >= size)
}

fn pages_of(layout: Layout) -> usize {
    layout.size().max(layout.align()).div_ceil(PAGE_SIZE)
}

/// Pages for the heap. Memory is not reclaimed for a block, as single
/// frames serve as well.
fn alloc_large(layout: Layout) -> Option<VirtAddr> {
    let pages = pages_of(layout);
    if pages == 1 {
        // Only a `vfs::Page` asks to be aligned to one.
        let purpose = match layout.align() {
            PAGE_SIZE => Purpose::Contents,
            _ => Purpose::Kernel,
        };
        return frame::alloc_frame(purpose).map(PhysAddr::to_virt);
    }
    let order = pages.next_power_of_two().trailing_zeros() as usize;
    let block = (order <= MAX_ORDER).then(|| frame::alloc_frames_once(order));
    match block.flatten() {
        Some(block) => Some(block.to_virt()),
        None if pages <= scattered::MAX_PAGES => scattered::alloc(pages),
        None => None,
    }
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
