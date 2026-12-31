//! The x87, SSE, AVX and AVX-512 registers of programs. The kernel itself
//! does not use them, so they stay in the CPU until another thread runs.

use alloc::{boxed::Box, vec::Vec};
use core::{
    arch::{
        asm,
        x86_64::{__cpuid, __cpuid_count},
    },
    sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering},
};

use abi::Errno;
use ptrace::xsave::{Layout, AVX, AVX512, FCW_DEFAULT, LEAST_SIZE, SSE, X87};
use spin::Once;

use super::{control, cpu};
use crate::{kexec::memory::list_of, process::signal};

/// The leaf about `XSAVE`, and in EAX of its second part `XSAVEOPT`.
const CPUID_STATE: u32 = 0xd;
const CPUID_XSAVEOPT: u32 = 1 << 0;

/// Where the SSE registers are in an image.
#[cfg(feature = "kvm")]
const VECTORS: core::ops::Range<usize> = 160..416;

/// The MXCSR a new program starts with: every exception masked, round to
/// nearest.
const MXCSR_DEFAULT: u32 = 0x1f80;
/// The `MXCSR_MASK` of a CPU whose FXSAVE image leaves the field zero.
const MXCSR_MASK_DEFAULT: u32 = 0xffbf;

/// What saves the registers: one of the below.
static WITH: AtomicU8 = AtomicU8::new(FXSAVE);
/// For CPUs from before 2011, whose programs have no AVX.
const FXSAVE: u8 = 0;
const XSAVE: u8 = 1;
const XSAVEOPT: u8 = 2;

/// Not on a CPU without `XSAVE`.
static LAYOUT: Once<Layout> = Once::new();

/// The CPU loads the registers without the pointers to the last x87 instruction
/// and its data, which stay another program's.
static KEEPS_POINTERS: AtomicBool = AtomicBool::new(false);

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct Line([u8; 64]);

/// The registers while the CPU has others.
#[derive(Clone)]
pub struct Area(Box<[Line]>);

/// Room for the registers of a CPU, for a check that may not allocate.
#[cfg(debug_assertions)]
pub struct Spare(core::cell::UnsafeCell<[Line; SPARE_LINES]>);

/// With AVX-512 behind registers that programs do not have here, an image takes
/// 2688 bytes.
#[cfg(debug_assertions)]
const SPARE_LINES: usize = 44;

#[cfg(debug_assertions)]
impl Spare {
    pub fn new() -> Spare {
        Spare([Line([0; 64]); SPARE_LINES].into())
    }
}

/// Those of a new program, of which the CPU reads only this much.
#[repr(C)]
struct Fresh([Line; LEAST_SIZE / 64]);

static FRESH: Fresh = {
    let mut lines = [Line([0; 64]); LEAST_SIZE / 64];
    let (fcw, mxcsr) = (FCW_DEFAULT.to_le_bytes(), MXCSR_DEFAULT.to_le_bytes());
    let first = &mut lines[0].0;
    (first[0], first[1]) = (fcw[0], fcw[1]);
    (first[24], first[25]) = (mxcsr[0], mxcsr[1]);
    Fresh(lines)
};

/// What XSAVE images look like here, or `None` if there are none.
pub fn layout() -> Option<&'static Layout> {
    LAYOUT.get()
}

impl Area {
    /// The registers of a new program.
    pub fn new() -> Area {
        Self::fresh(Vec::with_capacity(Self::lines()))
    }

    /// The same, or `ENOMEM`.
    pub fn try_new() -> Result<Area, Errno> {
        list_of(Self::lines()).map(Self::fresh)
    }

    fn lines() -> usize {
        layout().map_or(LEAST_SIZE, Layout::size).div_ceil(64)
    }

    /// Takes no memory if `lines` has room for as many as there are.
    fn fresh(mut lines: Vec<Line>) -> Area {
        lines.resize(Self::lines(), Line([0; 64]));
        lines[0] = FRESH.0[0];
        Area(lines.into_boxed_slice())
    }

    /// A copy, or `ENOMEM`.
    pub fn try_clone(&self) -> Result<Area, Errno> {
        let mut lines = list_of(self.0.len())?;
        lines.extend_from_slice(&self.0);
        Ok(Area(lines.into_boxed_slice()))
    }

    /// The registers that the CPU has.
    pub fn current() -> Area {
        let mut area = Area::new();
        area.save();
        area
    }

    pub fn bytes(&self) -> &[u8] {
        // SAFETY: bytes are always valid, and the lines have no gaps.
        unsafe { core::slice::from_raw_parts(self.0.as_ptr().cast(), self.0.len() * 64) }
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above.
        unsafe { core::slice::from_raw_parts_mut(self.0.as_mut_ptr().cast(), self.0.len() * 64) }
    }

    /// Writes the registers that the CPU has here.
    pub fn save(&mut self) {
        // SAFETY: the area is as large and aligned as the CPU asks.
        unsafe { save(self.0.as_mut_ptr()) };
    }

    /// Whether the CPU has the registers that are here. Runs with interrupts
    /// masked and `spare` of the CPU that runs it.
    #[cfg(debug_assertions)]
    pub fn is_in_cpu(&self, spare: &Spare) -> bool {
        assert!(self.0.len() <= SPARE_LINES, "a larger image than any");
        // SAFETY: nobody else has the CPU's own meanwhile, and it is as large
        // and aligned as the CPU asks.
        let there = unsafe {
            (*spare.0.get()).fill(Line([0; 64]));
            save(spare.0.get().cast());
            core::slice::from_raw_parts(spare.0.get().cast::<u8>(), self.0.len() * 64)
        };
        match layout() {
            Some(layout) => layout.is_same(self.bytes(), there),
            // `FXSAVE` writes no header.
            None => self.bytes()[..416] == there[..416],
        }
    }

    /// [`Self::save`], but it leaves out what the CPU takes to be here already,
    /// and those registers that are as in a new program.
    ///
    /// # Safety
    ///
    /// If the last [`Self::load`] of this CPU was from the memory that this has,
    /// nothing was written there since.
    pub unsafe fn update(&mut self) {
        match WITH.load(Ordering::Relaxed) {
            XSAVEOPT => {
                let to = self.0.as_mut_ptr();
                // SAFETY: as above.
                unsafe {
                    asm!("xsaveopt64 [{}]", in(reg) to, in("eax") !0, in("edx") !0, options(nostack, preserves_flags));
                }
            }
            _ => self.save(),
        }
    }

    /// Has the CPU load what is here, which are no registers of the kernel's.
    pub fn load(&self) {
        // SAFETY: whoever writes here checks that the CPU takes it.
        unsafe { load(self.0.as_ptr()) };
    }
}

#[cfg(feature = "kvm")]
impl Area {
    /// Vector register `number` of the first 16, as SSE has it.
    pub fn vector(&self, number: u8) -> u128 {
        let bytes = self.bytes();
        // Without a header all of them count.
        let has_all = layout().is_none() || ptrace::xsave::features_of(bytes) & SSE != 0;
        let at = Self::vector_at(number);
        match has_all {
            true => u128::from_le_bytes(bytes[at].try_into().expect("16 bytes")),
            false => 0,
        }
    }

    pub fn set_vector(&mut self, number: u8, value: u128) {
        let there = layout().map(|_| ptrace::xsave::features_of(self.bytes()));
        let bytes = self.bytes_mut();
        if let Some(there) = there.filter(|there| there & SSE == 0) {
            bytes[VECTORS].fill(0);
            ptrace::xsave::set_features(bytes, there | SSE);
        }
        bytes[Self::vector_at(number)].copy_from_slice(&value.to_le_bytes());
    }

    fn vector_at(number: u8) -> core::ops::Range<usize> {
        let start = VECTORS.start + 16 * usize::from(number & 15);
        start..start + 16
    }
}

/// Has the CPU load the registers of a new program.
pub fn reset() {
    // SAFETY: the header names no registers, so the CPU reads no others.
    unsafe { load(FRESH.0.as_ptr()) };
}

/// # Safety
///
/// `to` has room for the image of this CPU, on a multiple of 64.
unsafe fn save(to: *mut Line) {
    // SAFETY: the caller's.
    unsafe {
        match WITH.load(Ordering::Relaxed) {
            FXSAVE => {
                asm!("fxsave64 [{}]", in(reg) to, options(nostack, preserves_flags));
            }
            _ => {
                asm!("xsave64 [{}]", in(reg) to, in("eax") !0, in("edx") !0, options(nostack, preserves_flags));
            }
        }
    }
}

/// # Safety
///
/// There is an image at `from` that the CPU takes, with the registers that
/// its header names.
unsafe fn load(from: *const Line) {
    // SAFETY: the caller's. The kernel does not use these registers.
    unsafe {
        if KEEPS_POINTERS.load(Ordering::Relaxed) {
            // A load of an integer has the pointers be the kernel's own. An
            // exception that waits would strike there, and a full stack too.
            asm!("fnclex", "emms", "fild dword ptr [{}]", in(reg) from, options(readonly, nostack, preserves_flags));
        }
        match WITH.load(Ordering::Relaxed) {
            FXSAVE => {
                asm!("fxrstor64 [{}]", in(reg) from, options(readonly, nostack, preserves_flags));
            }
            _ => {
                asm!("xrstor64 [{}]", in(reg) from, in("eax") !0, in("edx") !0, options(readonly, nostack, preserves_flags));
            }
        }
    }
}

/// The `si_code` of the exception that the registers of the calling thread
/// raised, by an x87 instruction or by one of SSE and AVX. It is the first one
/// that they do not mask, in the order that Linux looks in.
pub(super) fn raised(is_x87: bool) -> Option<i32> {
    const CODES: [(u32, i32); 5] = [
        (0x01, signal::FPE_FLTINV),
        (0x04, signal::FPE_FLTDIV),
        (0x08, signal::FPE_FLTOVF),
        (0x12, signal::FPE_FLTUND),
        (0x20, signal::FPE_FLTRES),
    ];
    let raised = if is_x87 {
        let (mut control, mut status) = (0u16, 0u16);
        // SAFETY: neither looks at the exception that waits.
        unsafe {
            asm!("fnstcw [{}]", in(reg) &mut control, options(nostack, preserves_flags));
            asm!("fnstsw [{}]", in(reg) &mut status, options(nostack, preserves_flags));
        }
        u32::from(status & !control)
    } else {
        let mut mxcsr = 0u32;
        // SAFETY: this only writes the register to `mxcsr`.
        unsafe { asm!("stmxcsr [{}]", in(reg) &mut mxcsr, options(nostack, preserves_flags)) };
        mxcsr & !(mxcsr >> 7)
    };
    let (_, code) = CODES.into_iter().find(|(bits, _)| raised & bits != 0)?;
    Some(code)
}

/// The bits of MXCSR that this CPU has. It does not load others.
pub fn mxcsr_mask() -> u32 {
    static MASK: AtomicU32 = AtomicU32::new(0);
    match MASK.load(Ordering::Relaxed) {
        0 => {
            let area = Area::current();
            let mask = u32::from_le_bytes(area.bytes()[28..32].try_into().expect("4 bytes"));
            let mask = if mask == 0 { MXCSR_MASK_DEFAULT } else { mask };
            MASK.store(mask, Ordering::Relaxed);
            mask
        }
        mask => mask,
    }
}

/// Gives programs the registers that this CPU has.
pub(super) fn init_cpu() {
    const CPUID_SIZES: u32 = 0x8000_0008;
    const CPUID_XSAVEERPTR: u32 = 1 << 2;
    let has_pointers =
        __cpuid(0x8000_0000).eax >= CPUID_SIZES && __cpuid(CPUID_SIZES).ebx & CPUID_XSAVEERPTR != 0;
    if cpu::identity().keeps_x87_pointers(has_pointers) {
        KEEPS_POINTERS.store(true, Ordering::Relaxed);
    }
    if !control::has_xsave() {
        return;
    }
    let there = u64::from(__cpuid_count(CPUID_STATE, 0).eax);
    let mut features = X87 | SSE | there & AVX;
    if there & (AVX | AVX512) == AVX | AVX512 {
        features |= AVX512;
    }
    // SAFETY: the CPU has them, and none without one that it needs.
    unsafe {
        asm!("xsetbv", in("ecx") 0, in("eax") features as u32, in("edx") 0, options(nomem, nostack, preserves_flags));
    }
    LAYOUT.call_once(|| {
        let with = match __cpuid_count(CPUID_STATE, 1).eax & CPUID_XSAVEOPT {
            0 => XSAVE,
            _ => XSAVEOPT,
        };
        WITH.store(with, Ordering::Relaxed);
        Layout::new(features, |bit| {
            let place = __cpuid_count(CPUID_STATE, bit as u32);
            place.ebx as usize..(place.ebx + place.eax) as usize
        })
    });
}
