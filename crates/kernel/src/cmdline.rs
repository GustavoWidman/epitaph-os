//! The command line the boot entry gave the kernel. Only its own tests take
//! something from it: `/init` reads it in `/proc/cmdline`.

use core::{
    slice,
    sync::atomic::{AtomicU64, Ordering},
};

use epitaph_boot::BootInfo;

use crate::mm::PhysAddr;

static PHYS: AtomicU64 = AtomicU64::new(0);
static LEN: AtomicU64 = AtomicU64::new(0);

pub(crate) fn init(boot_info: &BootInfo) {
    PHYS.store(boot_info.cmdline_phys, Ordering::Relaxed);
    LEN.store(boot_info.cmdline_len, Ordering::Relaxed);
}

/// The command line's bytes, which the loader keeps to ASCII.
pub fn get() -> &'static [u8] {
    let start = PhysAddr::new(PHYS.load(Ordering::Relaxed)).to_virt();
    // SAFETY: the loader left that many bytes there, in frames that the
    // allocator never gets.
    unsafe { slice::from_raw_parts(start.as_ptr(), LEN.load(Ordering::Relaxed) as usize) }
}
