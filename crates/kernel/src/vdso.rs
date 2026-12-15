//! The vDSO: a small shared object every process maps, whose functions
//! answer `clock_gettime`, `gettimeofday`, `time` and `clock_getres` in
//! user mode from the clock counter and a data page the kernel keeps,
//! `[vvar]`, and `getrandom` from a state the program keeps, with a key of
//! the kernel's. On aarch64 it also holds `__kernel_rt_sigreturn`, where a
//! signal handler without `SA_RESTORER` returns. The image is assembled
//! into the kernel from `asm/vdso_*.S` and copied into pages of its own at
//! boot; `execve` maps it among the mappings of the new program, which start
//! at a random address, and announces it with `AT_SYSINFO_EHDR`.

use alloc::sync::Arc;
use core::{
    ptr, slice,
    sync::atomic::{fence, AtomicU32, AtomicU64, Ordering},
};

use abi::Errno;
use spin::Once;

use crate::{
    mm::{
        user::{AddressSpace, KernelPages},
        VirtAddr, PAGE_SIZE,
    },
    time::{self, Params},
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
    base_ticks: AtomicU64,
    nanos_per_tick: AtomicU64,
    base_nanos: AtomicU64,
    wall_offset: AtomicU64,
    /// The counter at boot and its own rate, which stay.
    raw_base_ticks: AtomicU64,
    raw_nanos_per_tick: AtomicU64,
    /// [`crate::random::generation`].
    random_generation: AtomicU64,
}

const _: () = assert!(core::mem::offset_of!(Data, random_generation) == 56);

impl Data {
    /// The page, which the kernel writes while programs read it.
    fn of(pages: &KernelPages) -> &Data {
        // SAFETY: the frame is the vDSO's for good, starts zeroed, and the
        // kernel only ever uses it as this, through atomics.
        unsafe { &*pages.frame(0).to_virt().as_ptr::<Data>() }
    }

    /// There is one caller at a time.
    fn write(&self, params: Params) {
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        let rate = params.nanos_per_tick;
        self.base_ticks.store(params.base_ticks, Ordering::Relaxed);
        self.nanos_per_tick.store(rate, Ordering::Relaxed);
        self.base_nanos.store(params.base_nanos, Ordering::Relaxed);
        self.wall_offset
            .store(params.wall_offset, Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }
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
        let data = Data::of(&pages);
        let (raw_base_ticks, raw_nanos_per_tick) = time::raw_params();
        data.raw_base_ticks.store(raw_base_ticks, Ordering::Relaxed);
        data.raw_nanos_per_tick
            .store(raw_nanos_per_tick, Ordering::Relaxed);
        data.write(time::params());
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
    if let Some(vdso) = VDSO.get().and_then(Option::as_ref) {
        let data = Data::of(&vdso.pages);
        data.random_generation.store(generation, Ordering::Release);
    }
}

/// Has the vDSO compute the time from `params`, as the kernel does. There is
/// one caller at a time.
pub fn update(params: Params) {
    if let Some(vdso) = VDSO.get().and_then(Option::as_ref) {
        Data::of(&vdso.pages).write(params);
    }
}

/// Maps the vDSO into a new image's address space and returns where its
/// image starts.
pub fn map(space: &mut AddressSpace) -> Result<VirtAddr, Errno> {
    let vdso = VDSO.get().and_then(Option::as_ref).ok_or(Errno::ENOMEM)?;
    space.map_vdso(vdso.pages.clone(), vdso.image_pages, vdso.sigreturn)
}
