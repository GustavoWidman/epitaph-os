//! Memory that the kernel and a device use at the same time, for drivers that
//! have no `unsafe` code of their own.
//!
//! A device reaches whatever memory its driver names to it, as there is no
//! IOMMU in the way: a driver that gives out a wrong address, or takes memory
//! back too early, breaks the kernel. What this module sees to is that the
//! kernel's own accesses are sound whatever the device does meanwhile.

use core::{
    ops::Range,
    sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering},
};

use buffer::Buffer;

use crate::mm::{frame, PhysAddr, PAGE_SIZE};

/// What the CPU reads and writes at once.
pub trait Word: Copy {
    /// # Safety
    ///
    /// `at` is aligned for it and stays mapped, and whoever else uses the
    /// memory does so in whole words too.
    unsafe fn load(at: *mut Self) -> Self;

    /// # Safety
    ///
    /// As for [`Word::load`].
    unsafe fn store(at: *mut Self, value: Self);
}

macro_rules! word {
    ($($type:ty: $atomic:ty,)*) => {$(
        impl Word for $type {
            #[inline(always)]
            unsafe fn load(at: *mut Self) -> Self {
                // SAFETY: the caller's.
                unsafe { <$atomic>::from_ptr(at) }.load(Ordering::Acquire)
            }

            #[inline(always)]
            unsafe fn store(at: *mut Self, value: Self) {
                // SAFETY: the caller's.
                unsafe { <$atomic>::from_ptr(at) }.store(value, Ordering::Release)
            }
        }
    )*};
}

word! {
    u8: AtomicU8,
    u16: AtomicU16,
    u32: AtomicU32,
    u64: AtomicU64,
}

/// Whole pages in a row that a device was told of, such as for its queues.
/// They are zero at first, and aligned to their length rounded up to a power
/// of two. Once this goes, the memory is for others, so the device has to be
/// done with it.
pub struct Shared {
    memory: PhysAddr,
    order: usize,
    len: usize,
}

#[expect(clippy::len_without_is_empty, reason = "it always has pages")]
impl Shared {
    pub fn new(len: usize) -> Result<Shared, &'static str> {
        let pages = len.div_ceil(PAGE_SIZE).next_power_of_two();
        let order = pages.trailing_zeros() as usize;
        let memory = frame::alloc_zeroed_frames(order).ok_or("out of memory for a device")?;
        Ok(Shared { memory, order, len })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// What the device calls the byte at `offset`.
    pub fn address(&self, offset: usize) -> u64 {
        assert!(offset <= self.len, "an address past shared memory");
        self.memory.as_u64() + offset as u64
    }

    /// Reads the word at `offset`. What the device wrote before that word is
    /// there for the reads that follow.
    #[inline]
    pub fn load<T: Word>(&self, offset: usize) -> T {
        // SAFETY: `at` sees to the place, and nobody has a reference to the
        // memory.
        unsafe { T::load(self.at(offset)) }
    }

    /// Writes the word at `offset`. A device that sees it sees what was
    /// written before too.
    #[inline]
    pub fn store<T: Word>(&self, offset: usize, value: T) {
        // SAFETY: as in `load`.
        unsafe { T::store(self.at(offset), value) }
    }

    /// Copies what is at `offset` to `out`.
    pub fn read(&self, offset: usize, out: &mut [u8]) {
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = self.load(offset + index);
        }
    }

    /// Copies `data` to `offset`.
    pub fn write(&self, offset: usize, data: &[u8]) {
        for (index, &byte) in data.iter().enumerate() {
            self.store(offset + index, byte);
        }
    }

    /// Sets the bytes of `range` to zero.
    pub fn clear(&self, range: Range<usize>) {
        range.for_each(|offset| self.store(offset, 0u8));
    }

    #[inline]
    fn at<T: Word>(&self, offset: usize) -> *mut T {
        let size = size_of::<T>();
        assert!(
            offset.is_multiple_of(size) && offset < self.len && self.len - offset >= size,
            "no word at {offset:#x} of {:#x} shared bytes",
            self.len
        );
        (self.memory.to_virt().as_u64() as usize + offset) as *mut T
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        frame::free_frames(self.memory, self.order);
    }
}

/// Takes `len` bytes at the end of `buffer` that a device says it wrote there,
/// whose word is as good as its writes. Fails if there was no room for them.
#[inline]
pub fn received(buffer: &mut Buffer, len: usize) -> Result<(), &'static str> {
    if len > buffer.room() {
        return Err("more bytes than a buffer has room for");
    }
    // SAFETY: the device wrote them.
    unsafe { buffer.wrote(len) };
    Ok(())
}

/// Reads the word at `address` as a device does that a test plays: the driver
/// under test named the memory to it.
#[cfg(feature = "ktest")]
pub fn device_load<T: Word>(address: u64) -> T {
    // SAFETY: the driver answers for the address, as with any device. All of
    // memory is mapped, and drivers give out aligned words of `Shared`.
    unsafe { T::load(PhysAddr::new(address).to_virt().as_u64() as *mut T) }
}

/// Writes the word at `address`, as [`device_load`] reads it.
#[cfg(feature = "ktest")]
pub fn device_store<T: Word>(address: u64, value: T) {
    // SAFETY: as in `device_load`.
    unsafe { T::store(PhysAddr::new(address).to_virt().as_u64() as *mut T, value) }
}
