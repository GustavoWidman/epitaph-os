//! The command line the boot entry gave the kernel.

use core::{
    slice,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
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

pub(crate) fn text() -> &'static str {
    core::str::from_utf8(get()).unwrap_or_default()
}

/// Arguments after the first lone separator, including any later ones.
pub(crate) fn init_args(line: &str) -> impl Iterator<Item = &str> {
    line.split_whitespace()
        .skip_while(|&word| word != "--")
        .skip(1)
}

/// What it says, up to `--`, after which it is for `/init` alone.
pub fn options() -> impl Iterator<Item = &'static str> {
    options_in(text())
}

fn options_in(line: &str) -> impl Iterator<Item = &str> {
    line.split_whitespace().take_while(|&option| option != "--")
}

/// What follows `<key>=` the last time it is there.
pub fn value(key: &str) -> Option<&'static str> {
    value_in(text(), key)
}

/// The whole seconds that `<key>=` says, if it says any.
pub(crate) fn seconds(key: &str) -> Option<Duration> {
    let seconds = value(key)?.parse::<u32>().ok()?;
    Some(Duration::from_secs(seconds.into()))
}

pub(crate) fn value_in<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    options_in(line)
        .filter_map(|option| option.split_once('='))
        .filter_map(|(name, value)| (name == key).then_some(value))
        .last()
}
