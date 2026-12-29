//! What the disks start with that others are made of. Such a disk may have
//! nothing on it that anybody could read, as if it is encrypted. So the next
//! kernel knows it by its first bytes, where LUKS and LVM have a random number.
//!
//! They are read past the cache of the disk, as a mapped disk writes past it.

use alloc::{format, string::String, sync::Arc};

use abi::Errno;
use handover::parts::LowerDisk;
use vfs::Page;

use super::{Batch, BlockDevice, Completion, Op};

/// The first bytes of a disk or a partition on their way into memory.
struct Reading {
    page: Arc<Page>,
    len: usize,
    done: Arc<Completion>,
}

/// How many bytes one that is `len` bytes long is known by.
fn known_by(len: u64) -> usize {
    len.min(LowerDisk::KNOWN_BY as u64) as usize
}

impl Reading {
    /// Begins with the first `len` bytes of `device`.
    fn begin(device: &BlockDevice, len: usize) -> Result<Self, Errno> {
        let page = Arc::new(Page::uninit()?);
        let mut batch = Batch::new(device);
        batch.page(Op::Read, 0, &page, 0, len)?;
        let done = batch.submit();
        Ok(Self { page, len, done })
    }

    /// Their CRC-32C once they are there.
    fn end(self) -> Result<u32, Errno> {
        self.done.wait()?;
        Ok(self.sum())
    }

    fn sum(&self) -> u32 {
        // SAFETY: the disk is done with the page, which nobody else has, and
        // wrote that much of it.
        let bytes = unsafe { core::slice::from_raw_parts(self.page.as_ptr(), self.len) };
        !checksum::crc32c(!0, bytes)
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        // The disk may still write to it.
        self.done.keep(self.page.clone());
    }
}

/// Fails, with the reason, unless `device` starts with the bytes that a disk
/// with `len` of them is known by, whose CRC-32C is `first`.
pub(crate) fn starts_with(device: &BlockDevice, len: u64, first: u32) -> Result<(), String> {
    let found = Reading::begin(device, known_by(len)).and_then(Reading::end);
    match found {
        Ok(found) if found == first => Ok(()),
        Ok(_) => Err("the disk starts with something else".into()),
        Err(why) => Err(format!("the disk cannot be read: {why:?}")),
    }
}
