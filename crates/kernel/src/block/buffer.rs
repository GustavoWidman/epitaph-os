//! Buffers for direct transfers to a block device.

use super::{Batch, Op, Segment, PAGE_SIZE, SECTOR_SIZE};
use crate::{mm, sync::Mutex};
use abi::Errno;
use alloc::sync::Arc;

/// Page-aligned kernel memory that direct I/O moves file data through,
/// so every page of it is one frame the disk can reach.
pub struct Bounce {
    ptr: core::ptr::NonNull<u8>,
    layout: core::alloc::Layout,
}

impl Bounce {
    /// Bytes reserved for the transfer.
    pub fn capacity(&self) -> usize {
        self.layout.size()
    }
    /// Reserves a buffer for one direct transfer.
    pub fn new(len: usize) -> Result<Self, Errno> {
        // The heap takes what is a page and aligned to one for a page of a
        // file, which gets none of the memory kept for the kernel. Anything
        // else that takes a page is as well aligned without asking.
        let align = if len == PAGE_SIZE {
            PAGE_SIZE / 2
        } else {
            PAGE_SIZE
        };
        let layout =
            core::alloc::Layout::from_size_align(len.max(1), align).map_err(|_| Errno::EINVAL)?;
        // SAFETY: the layout has a non-zero size.
        let ptr = unsafe { alloc::alloc::alloc(layout) };
        let ptr = core::ptr::NonNull::new(ptr).ok_or(Errno::ENOMEM)?;
        Ok(Self { ptr, layout })
    }

    /// Copies `bytes` in at `pos`, and returns how many they are.
    pub fn put(&mut self, pos: usize, bytes: &[u8]) -> usize {
        self.bytes_mut()[pos..pos + bytes.len()].copy_from_slice(bytes);
        bytes.len()
    }

    /// Zeroes `len` bytes at `pos`.
    pub fn zero(&mut self, pos: usize, len: usize) {
        assert!(pos <= self.capacity() && len <= self.capacity() - pos);
        // SAFETY: the range lies in the allocation.
        unsafe { core::ptr::write_bytes(self.ptr.as_ptr().add(pos), 0, len) };
    }

    /// Its bytes, for the caller to fill.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: the allocation holds `layout.size()` bytes, ours alone,
        // and any byte is a valid value.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.layout.size()) }
    }

    /// Its bytes, all of which a read or `zero` filled.
    fn bytes(&self) -> &[u8] {
        // SAFETY: as above.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.layout.size()) }
    }

    /// Adds `op` of `len` bytes at `pos` to `batch`, from `sector` on, in
    /// pieces that each stay inside one page of the buffer.
    pub fn push(
        &mut self,
        batch: &mut Batch<'_>,
        op: Op,
        mut sector: u64,
        mut pos: usize,
        len: usize,
    ) -> Result<(), Errno> {
        assert!(pos <= self.capacity() && len <= self.capacity() - pos);
        let end = pos + len;
        while pos < end {
            let piece = (pos / PAGE_SIZE + 1) * PAGE_SIZE;
            let piece = piece.min(end) - pos;
            // The heap may have made the buffer of single frames.
            let phys = mm::physical_address(&self.bytes_mut()[pos]);
            let segment = Segment {
                phys: phys.as_u64(),
                len: piece as u32,
            };
            batch.buffer(op, sector, segment, pos)?;
            sector += piece as u64 / SECTOR_SIZE;
            pos += piece;
        }
        Ok(())
    }
}

// SAFETY: the memory is the buffer's alone, whichever thread holds it.
unsafe impl Send for Bounce {}

impl Drop for Bounce {
    fn drop(&mut self) {
        // SAFETY: allocated in `new` with this layout.
        unsafe { alloc::alloc::dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

/// A direct buffer after submission. A software disk holds it too, until
/// it signals completion.
pub enum Submitted {
    Dma(Bounce),
    Shared(Arc<Mutex<Bounce>>),
}

impl Submitted {
    /// Hands the completed read to its caller.
    pub fn read(
        &self,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        match self {
            Self::Dma(bytes) => sink(&bytes.bytes()[..len]),
            Self::Shared(bytes) => sink(&bytes.lock().bytes()[..len]),
        }
    }
}
