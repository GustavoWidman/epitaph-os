//! The initramfs archive the loader read from the boot volume, kept in
//! frames the allocator does not own until `release`.

use core::{
    slice,
    sync::atomic::{AtomicU64, Ordering},
};

use epitaph_boot::BootInfo;

use crate::mm::{frame, PhysAddr, PAGE_SIZE};

static PHYS: AtomicU64 = AtomicU64::new(0);
static LEN: AtomicU64 = AtomicU64::new(0);

pub(crate) fn init(boot_info: &BootInfo) {
    PHYS.store(boot_info.initrd_phys, Ordering::Relaxed);
    LEN.store(boot_info.initrd_len, Ordering::Relaxed);
}

/// The archive bytes through the direct map; empty without an initramfs or
/// after `release`.
pub fn archive() -> &'static [u8] {
    let len = LEN.load(Ordering::Relaxed) as usize;
    if len == 0 {
        return &[];
    }
    let start = PhysAddr::new(PHYS.load(Ordering::Relaxed)).to_virt();
    unsafe { slice::from_raw_parts(start.as_ptr(), len) }
}

/// Hands the archive's frames to the frame allocator.
///
/// # Safety
///
/// No slice from `archive` is used afterwards.
pub unsafe fn release() {
    let len = LEN.swap(0, Ordering::Relaxed);
    let start = PHYS.swap(0, Ordering::Relaxed);
    for page in 0..len.div_ceil(PAGE_SIZE as u64) {
        frame::release_boot_frame(PhysAddr::new(start + page * PAGE_SIZE as u64));
    }
}
