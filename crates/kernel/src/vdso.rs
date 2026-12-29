//! The vDSO: a small shared object every process maps, whose functions
//! answer `clock_gettime`, `gettimeofday`, `time` and `clock_getres` in
//! user mode from the clock counter and a data page the kernel keeps,
//! `[vvar]`, and `getrandom` from a state the program keeps, with a key of
//! the kernel's. On aarch64 it also holds `__kernel_rt_sigreturn`, where a
//! signal handler without `SA_RESTORER` returns. The image is assembled
//! into the kernel from `asm/vdso_*.S` and copied into pages of its own at
//! boot; `execve` maps it among the mappings of the new program, which start
//! at a random address, and announces it with `AT_SYSINFO_EHDR`.
//!
//! The members of a time namespace other than the initial one have another
//! copy, whose `clock_gettime` is the system call, as only the kernel knows
//! what their clocks say.
//!
//! A program that went on from an earlier kernel keeps the vDSO of that one, as
//! it has looked up the functions in it, and in a time namespace it gets a copy
//! of the same. The record names that copy by what it is of, and the next kernel
//! makes it again.

use alloc::{sync::Arc, vec, vec::Vec};
use core::{
    iter, ptr, slice,
    sync::atomic::{fence, AtomicU32, AtomicU64, Ordering},
};

use abi::Errno;
use handover::note::VDSO_DATA;
use spin::Once;

use crate::{
    mm::{
        user::{
            arrive::KeptPages, AddressSpace, Backing, KernelPages, MemoryObject, Placement, Vma,
            VmaName,
        },
        PhysAddr, VirtAddr, PAGE_SIZE,
    },
    random,
    time::{self, Params},
};

/// The kernel of another layout has the functions at other addresses.
#[cfg(all(not(test), feature = "handover"))]
macro_rules! vdso_apart {
    () => {
        ".set VDSO_APART, 256"
    };
}
#[cfg(all(not(test), not(feature = "handover")))]
macro_rules! vdso_apart {
    () => {
        ".set VDSO_APART, 0"
    };
}

#[cfg(all(not(test), target_arch = "x86_64"))]
core::arch::global_asm!(
    include_str!("asm/vdso_x86_64.S"),
    vdso_apart!(),
    include_str!("asm/vdso_elf.S"),
    include_str!("../../random/src/chacha/x86_64.S"),
    include_str!("asm/vdso_x86_64_text.S"),
    include_str!("../../random/src/chacha/x86_64_end.S"),
);
#[cfg(all(not(test), target_arch = "aarch64"))]
core::arch::global_asm!(
    include_str!("asm/vdso_aarch64.S"),
    vdso_apart!(),
    include_str!("asm/vdso_elf.S"),
    include_str!("../../random/src/chacha/aarch64.S"),
    include_str!("asm/vdso_aarch64_text.S"),
    include_str!("../../random/src/chacha/aarch64_end.S"),
    options(raw)
);

unsafe extern "C" {
    static vdso_image_start: u8;
    static vdso_image_end: u8;
    static vdso_clock_gettime: u8;
    #[cfg(target_arch = "aarch64")]
    static vdso_rt_sigreturn: u8;
}

/// The data page, as the vDSO reads it, in the version [`VDSO_DATA`]. `seq` is odd
/// while the kernel writes the rest.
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
        unsafe { Data::at(pages.frame(0)) }
    }

    /// # Safety
    ///
    /// `frame` is the data page of a vDSO for good.
    unsafe fn at(frame: PhysAddr) -> &'static Data {
        // SAFETY: the caller's.
        unsafe { &*frame.to_virt().as_ptr::<Data>() }
    }

    /// Fills in what stays.
    fn write_raw(&self) {
        let (raw_base_ticks, raw_nanos_per_tick) = time::raw_params();
        self.raw_base_ticks.store(raw_base_ticks, Ordering::Relaxed);
        self.raw_nanos_per_tick
            .store(raw_nanos_per_tick, Ordering::Relaxed);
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

/// The instructions of a `clock_gettime` that is the system call.
#[cfg(target_arch = "aarch64")]
const CLOCK_GETTIME: &[u32] = &[
    0xd280_0e28, // mov x8, #113
    0xd400_0001, // svc #0
    0xd65f_03c0, // ret
];
#[cfg(target_arch = "x86_64")]
const CLOCK_GETTIME: &[u32] = &[
    0x0000_e4b8, // mov eax, 228
    0xc305_0f00, // the rest of it; syscall; ret
];

/// What programs look that function up by.
#[cfg(target_arch = "aarch64")]
const CLOCK_GETTIME_NAME: &str = "__kernel_clock_gettime";
#[cfg(target_arch = "x86_64")]
const CLOCK_GETTIME_NAME: &str = "__vdso_clock_gettime";

/// Puts [`CLOCK_GETTIME`] at `place` in the image of `pages`, which nothing runs
/// yet. Reports whether there is room.
fn ask(pages: &KernelPages, place: usize) -> bool {
    let (page, at) = (1 + place / PAGE_SIZE, place % PAGE_SIZE);
    if page >= pages.len() || at + size_of_val(CLOCK_GETTIME) > PAGE_SIZE {
        return false;
    }
    let to = pages.frame(page).to_virt().as_ptr::<u8>();
    // SAFETY: the function is longer than this, and starts at a multiple of 16.
    unsafe {
        let to = to.add(at).cast::<u32>();
        ptr::copy_nonoverlapping(CLOCK_GETTIME.as_ptr(), to, CLOCK_GETTIME.len());
    }
    true
}

struct Vdso {
    /// The data page, then the image.
    pages: Arc<KernelPages>,
    /// The same for time namespaces.
    asking: Arc<KernelPages>,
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

/// The image in pages of its own, behind a data page filled from the
/// clock.
fn copy() -> Option<KernelPages> {
    let image = image();
    let pages = KernelPages::new(1 + image.len().div_ceil(PAGE_SIZE))?;
    for (index, chunk) in image.chunks(PAGE_SIZE).enumerate() {
        let to = pages.frame(1 + index).to_virt().as_ptr::<u8>();
        unsafe { ptr::copy_nonoverlapping(chunk.as_ptr(), to, chunk.len()) };
    }
    let data = Data::of(&pages);
    data.write_raw();
    data.write(time::params());
    Some(pages)
}

/// Makes the copies. Runs once, after `time::init`.
pub fn init() {
    VDSO.call_once(|| {
        let pages = copy()?;
        let asking = copy()?;
        let place = &raw const vdso_clock_gettime as usize - &raw const vdso_image_start as usize;
        assert!(
            ask(&asking, place),
            "the vDSO's clock_gettime starts at the end of a page"
        );
        let pages = Arc::new(pages);
        Some(Vdso {
            asking: Arc::new(asking.as_copy_of(pages.clone())),
            pages,
            image_pages: image().len().div_ceil(PAGE_SIZE) as u64,
            sigreturn: sigreturn_offset(),
        })
    });
}

/// One of an earlier kernel that programs have mapped since.
struct Kept {
    pages: Arc<KeptPages>,
    data: &'static Data,
    /// The same for time namespaces, if there was memory for it.
    asking: Option<Arc<KernelPages>>,
}

static KEPT: Once<Vec<Kept>> = Once::new();

fn kept() -> impl Iterator<Item = &'static Kept> {
    KEPT.get().into_iter().flatten()
}

/// Whether this kernel can write the data page of `pages`.
pub fn knows(pages: &KeptPages) -> bool {
    (VDSO_DATA.oldest.into()..=VDSO_DATA.newest.into()).contains(&pages.version())
}

/// Goes on with those of earlier kernels, `all`, as their programs have looked
/// up the functions in them, each with its [copy](copy_for_time) if a program
/// has that. This kernel [knows](knows) them all. Runs once, before the programs
/// do.
pub fn keep(all: impl Iterator<Item = (Arc<KeptPages>, Option<Arc<KernelPages>>)>) {
    let kept = all.filter_map(|(pages, asking)| {
        // SAFETY: the data page comes first, and stays with `pages`, which
        // stay with `KEPT`.
        let data = unsafe { Data::at(pages.first()?) };
        // The last kernel may have stopped while it wrote.
        let seq = data.seq.load(Ordering::Relaxed);
        data.seq.store(seq.next_multiple_of(2), Ordering::Relaxed);
        data.write_raw();
        let asking = asking.or_else(|| copy_for_time(&pages).map(Arc::new));
        if let Some(asking) = &asking {
            Data::of(asking).write_raw();
        }
        Some(Kept {
            pages,
            data,
            asking,
        })
    });
    KEPT.call_once(|| kept.collect());
    time::wall::tell_vdso();
    // The pool may have been seeded already.
    if random::seeded() {
        set_random_generation(random::generation());
    }
}

/// A copy of `pages`, the vDSO of an earlier kernel, for time namespaces. Its
/// data page is empty until this kernel [keeps](keep) it.
pub fn copy_for_time(pages: &Arc<KeptPages>) -> Option<KernelPages> {
    let count = pages.bytes() as usize / PAGE_SIZE;
    let copy = KernelPages::new(count)?;
    let mut image = vec![0; count.checked_sub(1)? * PAGE_SIZE];
    pages.frames_in(1..count as u64, &mut |index, frame| {
        let index = index as usize;
        let from = frame.to_virt().as_ptr::<u8>();
        // SAFETY: nobody writes to the image, and nobody else has the copy.
        unsafe {
            let own = &mut image[(index - 1) * PAGE_SIZE..][..PAGE_SIZE];
            ptr::copy_nonoverlapping(from, own.as_mut_ptr(), PAGE_SIZE);
            ptr::copy_nonoverlapping(from, copy.frame(index).to_virt().as_ptr(), PAGE_SIZE);
        }
    });
    let place = kexec::vdso::function(&image, CLOCK_GETTIME_NAME)?;
    ask(&copy, place).then(|| copy.as_copy_of(pages.clone()))
}

/// The data pages of the copies, once there are any.
fn data() -> impl Iterator<Item = &'static Data> {
    let vdso = VDSO.get().and_then(Option::as_ref).into_iter();
    let own = vdso.flat_map(|vdso| [&vdso.pages, &vdso.asking].map(|pages| Data::of(pages)));
    let earlier = kept().flat_map(|kept| {
        let asking = kept.asking.as_ref().map(|pages| Data::of(pages));
        iter::once(kept.data).chain(asking)
    });
    own.chain(earlier)
}

/// Tells the programs that the kernel's generation of random keys is now
/// `generation`.
pub(crate) fn set_random_generation(generation: u64) {
    data().for_each(|data| data.random_generation.store(generation, Ordering::Release));
}

/// Has the vDSO compute the time from `params`, as the kernel does. There is
/// one caller at a time.
pub fn update(params: Params) {
    data().for_each(|data| data.write(params));
}

impl Kept {
    /// Whether `vma` has it or its copy.
    fn is_in(&self, vma: &Vma) -> bool {
        let Backing::Object { object, .. } = &vma.backing else {
            return false;
        };
        let asking = self.asking.as_ref().map(|pages| pages.serial());
        object.serial() == self.pages.serial() || asking == Some(object.serial())
    }
}

fn get() -> Result<&'static Vdso, Errno> {
    VDSO.get().and_then(Option::as_ref).ok_or(Errno::ENOMEM)
}

impl Vdso {
    fn map(
        &self,
        space: &mut AddressSpace,
        clocks_apart: bool,
        placement: Placement,
    ) -> Result<VirtAddr, Errno> {
        let pages = match clocks_apart {
            true => &self.asking,
            false => &self.pages,
        };
        space.map_vdso(pages.clone(), self.image_pages, self.sigreturn, placement)
    }
}

/// If `serial` is of the pages that programs of the initial time namespace
/// map: the version of the data page, and the length of all of them.
pub fn recorded(serial: u64) -> Option<(u32, u64)> {
    let vdso = get().ok()?;
    let len = (vdso.pages.len() * PAGE_SIZE) as u64;
    (vdso.pages.serial() == serial).then_some((VDSO_DATA.newest.into(), len))
}

/// The versions of the data pages that programs may have.
pub fn versions() -> Vec<u16> {
    let kept = kept().filter_map(|kept| u16::try_from(kept.pages.version()).ok());
    kept.chain([VDSO_DATA.newest]).collect()
}

/// Maps the vDSO into the address space of a new image and returns where its
/// image starts. With `clocks_apart` it is the one for time namespaces.
pub fn map(
    space: &mut AddressSpace,
    clocks_apart: bool,
    placement: Placement,
) -> Result<VirtAddr, Errno> {
    get()?.map(space, clocks_apart, placement)
}

/// Puts the copy for time namespaces, or without `clocks_apart` the other one, in
/// the place of the vDSO in `space`, if that is still where `execve` put it. It
/// is one of the same kernel, whose functions the program knows.
pub fn change(space: &mut AddressSpace, clocks_apart: bool) -> Result<(), Errno> {
    let Some(image) = space.vdso() else {
        return Ok(());
    };
    let data = VirtAddr::new(image.as_u64() - PAGE_SIZE as u64);
    let named = |at, name| space.vma_at(at).filter(|vma| vma.name == name);
    let (Some(_), Some(vma)) = (named(data, VmaName::Vvar), named(image, VmaName::Vdso)) else {
        return Ok(());
    };
    let sigreturn = space.sigreturn().map(|at| at.as_u64() - image.as_u64());
    let pages: Arc<dyn MemoryObject> = match (kept().find(|kept| kept.is_in(vma)), clocks_apart) {
        (Some(kept), true) => kept.asking.clone().ok_or(Errno::ENOMEM)?,
        (Some(kept), false) => kept.pages.clone(),
        (None, true) => get()?.asking.clone(),
        (None, false) => get()?.pages.clone(),
    };
    let image_pages = (vma.end.as_u64() - vma.start.as_u64()) / PAGE_SIZE as u64;
    space.map_vdso(pages, image_pages, sigreturn, Placement::Fixed(data))?;
    Ok(())
}
