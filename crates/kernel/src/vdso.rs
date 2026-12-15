//! The vDSO: a small shared object every process maps, whose functions
//! answer `clock_gettime`, `gettimeofday`, `time` and `clock_getres` in
//! user mode from the clock counter and a data page the kernel keeps,
//! `[vvar]`, and `getrandom` from a state the program keeps, with a key of
//! the kernel's. On aarch64 it also holds `__kernel_rt_sigreturn`, where a
//! signal handler without `SA_RESTORER` returns. The image is assembled
//! into the kernel from `asm/vdso_*.S` and copied into pages of its own at
//! boot; `execve` maps it at a random address and announces it with
//! `AT_SYSINFO_EHDR`.

use alloc::sync::Arc;
use core::{
    ptr, slice,
    sync::atomic::{fence, AtomicU32, AtomicU64, Ordering},
};

use abi::Errno;
use spin::Once;

use crate::{
    mm::{
        user::{AddressSpace, KernelPages, MMAP_BASE, STACK_SIZE, STACK_TOP},
        VirtAddr, PAGE_SIZE,
    },
    random, time,
};

#[cfg(all(not(test), target_arch = "x86_64"))]
core::arch::global_asm!(
    include_str!("asm/vdso_x86_64.S"),
    include_str!("asm/vdso_elf.S"),
    include_str!("../../random/src/chacha/x86_64.S"),
    include_str!("asm/vdso_x86_64_text.S"),
);
#[cfg(all(not(test), target_arch = "aarch64"))]
core::arch::global_asm!(
    include_str!("asm/vdso_aarch64.S"),
    include_str!("asm/vdso_elf.S"),
    include_str!("../../random/src/chacha/aarch64.S"),
    include_str!("asm/vdso_aarch64_text.S"),
    options(raw)
);

unsafe extern "C" {
    static vdso_image_start: u8;
    static vdso_image_end: u8;
    #[cfg(target_arch = "aarch64")]
    static vdso_rt_sigreturn: u8;
}

/// The data page, as the vDSO reads it. `seq` is odd while the kernel
/// writes the rest.
#[repr(C)]
struct Data {
    seq: AtomicU32,
    _reserved: u32,
    base_ticks: u64,
    nanos_per_tick: u64,
    realtime_at_boot: u64,
    /// [`crate::random::generation`].
    random_generation: AtomicU64,
}

struct Vdso {
    /// The data page, then the image.
    pages: Arc<KernelPages>,
    image_pages: u64,
    /// Where `__kernel_rt_sigreturn` lies in the image.
    sigreturn: Option<u64>,
}

static VDSO: Once<Option<Vdso>> = Once::new();

fn image() -> &'static [u8] {
    let start = &raw const vdso_image_start;
    let len = &raw const vdso_image_end as usize - start as usize;
    unsafe { slice::from_raw_parts(start, len) }
}

#[cfg(target_arch = "aarch64")]
fn sigreturn_offset() -> Option<u64> {
    Some(&raw const vdso_rt_sigreturn as u64 - &raw const vdso_image_start as u64)
}

#[cfg(target_arch = "x86_64")]
fn sigreturn_offset() -> Option<u64> {
    None
}

/// Copies the image into pages of its own and fills the data page from
/// the clock. Runs once, after `time::init`.
pub fn init() {
    VDSO.call_once(|| {
        let image = image();
        let image_pages = image.len().div_ceil(PAGE_SIZE);
        let pages = KernelPages::new(1 + image_pages)?;
        for (index, chunk) in image.chunks(PAGE_SIZE).enumerate() {
            let to = pages.frame(1 + index).to_virt().as_ptr::<u8>();
            unsafe { ptr::copy_nonoverlapping(chunk.as_ptr(), to, chunk.len()) };
        }
        let data = unsafe { &mut *pages.frame(0).to_virt().as_ptr::<Data>() };
        let (base_ticks, nanos_per_tick, realtime_at_boot) = time::params();
        data.seq.fetch_add(1, Ordering::Relaxed);
        fence(Ordering::Release);
        data.base_ticks = base_ticks;
        data.nanos_per_tick = nanos_per_tick;
        data.realtime_at_boot = realtime_at_boot;
        data.seq.fetch_add(1, Ordering::Release);
        Some(Vdso {
            pages: Arc::new(pages),
            image_pages: image_pages as u64,
            sigreturn: sigreturn_offset(),
        })
    });
}

/// Tells the programs that the kernel's generation of random keys is now
/// `generation`.
pub(crate) fn set_random_generation(generation: u64) {
    if let Some(Some(vdso)) = VDSO.get() {
        // SAFETY: `init` made the page, and the field is only read and
        // written as an atomic.
        let data = unsafe { &*vdso.pages.frame(0).to_virt().as_ptr::<Data>() };
        data.random_generation.store(generation, Ordering::Release);
    }
}

/// Maps the vDSO into a new image's address space at a random page in the
/// gap between the mmap base and the stack, and returns where its image
/// starts.
pub fn map(space: &mut AddressSpace) -> Result<VirtAddr, Errno> {
    let vdso = VDSO.get().and_then(Option::as_ref).ok_or(Errno::ENOMEM)?;
    let span = (1 + vdso.image_pages) * PAGE_SIZE as u64;
    let slots = (STACK_TOP - STACK_SIZE - MMAP_BASE - span) / PAGE_SIZE as u64;
    let mut random_bytes = [0u8; 8];
    random::fill(&mut random_bytes);
    let slot = u64::from_le_bytes(random_bytes) % slots;
    let hint = VirtAddr::new(MMAP_BASE + slot * PAGE_SIZE as u64);
    space.map_vdso(vdso.pages.clone(), vdso.image_pages, vdso.sigreturn, hint)
}
