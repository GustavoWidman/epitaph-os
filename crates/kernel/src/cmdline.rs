//! The command line the boot entry gave the kernel. Most of it is for
//! `/init`, which reads it in `/proc/cmdline`.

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

/// What it says, up to `--`, after which it is for `/init` alone.
pub fn options() -> impl Iterator<Item = &'static str> {
    let text = core::str::from_utf8(get()).unwrap_or_default();
    text.split_whitespace().take_while(|&option| option != "--")
}

/// What follows `<key>=` the last time it is there.
pub fn value(key: &str) -> Option<&'static str> {
    options()
        .filter_map(|option| option.split_once('='))
        .filter_map(|(name, value)| (name == key).then_some(value))
        .last()
}
