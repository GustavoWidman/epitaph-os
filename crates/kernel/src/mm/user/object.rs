use alloc::collections::BTreeMap;
use core::{
    ptr,
    sync::atomic::{AtomicU64, Ordering},
};

use super::Fault;
use crate::{
    mm::{frame, PhysAddr, PAGE_SIZE},
    sync::IrqSpinLock,
};

/// Something that supplies the frames of a mapping by page index, such as
/// the pages of a file.
///
/// The object owns one reference to each frame it hands out for as long as
/// the page belongs to it, and drops it with `frame::put_frames`. A mapping
/// takes a reference of its own for every page it maps.
pub trait MemoryObject: Send + Sync {
    /// The frame of page `index`, or `Fault::Bus` past the object's end.
    fn frame(&self, index: u64) -> Result<PhysAddr, Fault>;
}

/// The pages of a `MAP_SHARED | MAP_ANONYMOUS` mapping, allocated zeroed on
/// first use and shared by every address space that maps them.
pub struct SharedAnonymous {
    pages: u64,
    frames: IrqSpinLock<BTreeMap<u64, PhysAddr>>,
}

impl SharedAnonymous {
    pub fn new(pages: u64) -> Self {
        Self {
            pages,
            frames: IrqSpinLock::new(BTreeMap::new()),
        }
    }
}

impl MemoryObject for SharedAnonymous {
    fn frame(&self, index: u64) -> Result<PhysAddr, Fault> {
        if index >= self.pages {
            return Err(Fault::Bus);
        }
        let mut frames = self.frames.lock();
        if let Some(&frame) = frames.get(&index) {
            return Ok(frame);
        }
        let frame = frame::alloc_zeroed_frames(0).ok_or(Fault::OutOfMemory)?;
        frames.insert(index, frame);
        Ok(frame)
    }
}

impl Drop for SharedAnonymous {
    fn drop(&mut self) {
        for &frame in self.frames.lock().values() {
            frame::put_frames(frame);
        }
    }
}

/// One zeroed frame that every untouched private anonymous page maps
/// read-only. It holds a reference of its own, so no mapping ever owns it
/// alone and a write always copies it.
static ZERO_PAGE: AtomicU64 = AtomicU64::new(0);

pub(super) fn init_zero_page() {
    let frame = frame::alloc_zeroed_frames(0).expect("no memory for the zero page");
    ZERO_PAGE.store(frame.as_u64(), Ordering::Relaxed);
}

pub(super) fn zero_page() -> PhysAddr {
    PhysAddr::new(ZERO_PAGE.load(Ordering::Relaxed))
}

/// A new frame with the contents of `frame`.
pub(super) fn copy_frame(frame: PhysAddr) -> Option<PhysAddr> {
    let copy = frame::alloc_frames(0)?;
    unsafe {
        ptr::copy_nonoverlapping(
            frame.to_virt().as_ptr::<u8>(),
            copy.to_virt().as_ptr::<u8>(),
            PAGE_SIZE,
        )
    };
    Some(copy)
}

/// One page of code, shared read-only by every address space that maps
/// it, such as the signal return trampoline.
pub struct Trampoline {
    frame: PhysAddr,
}

impl Trampoline {
    /// A page that starts with `code` and is zero after it.
    pub fn new(code: &[u8]) -> Option<Trampoline> {
        let frame = frame::alloc_zeroed_frames(0)?;
        let len = code.len().min(PAGE_SIZE);
        unsafe {
            ptr::copy_nonoverlapping(code.as_ptr(), frame.to_virt().as_ptr::<u8>(), len);
        }
        Some(Trampoline { frame })
    }
}

impl MemoryObject for Trampoline {
    fn frame(&self, index: u64) -> Result<PhysAddr, Fault> {
        if index == 0 {
            Ok(self.frame)
        } else {
            Err(Fault::Bus)
        }
    }
}

impl Drop for Trampoline {
    fn drop(&mut self) {
        frame::put_frames(self.frame);
    }
}
