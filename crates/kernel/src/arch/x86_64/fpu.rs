//! The x87, SSE, AVX and AVX-512 registers of programs. The kernel itself
//! does not use them, so they stay in the CPU until another thread runs.

use alloc::{boxed::Box, vec};
use core::{
    arch::{asm, x86_64::__cpuid_count},
    sync::atomic::{AtomicU32, AtomicU8, Ordering},
};

use ptrace::xsave::{Layout, AVX, AVX512, LEAST_SIZE, SSE, X87};
use spin::Once;

use super::cpu;

const CR0_MP: u64 = 1 << 1;
const CR0_EM: u64 = 1 << 2;
const CR0_TS: u64 = 1 << 3;
const CR4_OSFXSR: u64 = 1 << 9;
const CR4_OSXMMEXCPT: u64 = 1 << 10;
const CR4_OSXSAVE: u64 = 1 << 18;
/// ECX of CPUID leaf 1.
const CPUID_XSAVE: u32 = 1 << 26;
/// The leaf about `XSAVE`, and in EAX of its second part `XSAVEOPT`.
const CPUID_STATE: u32 = 0xd;
const CPUID_XSAVEOPT: u32 = 1 << 0;

/// The x87 control word and MXCSR a new program starts with: every exception
/// masked, round to nearest.
const FCW_DEFAULT: u16 = 0x037f;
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

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct Line([u8; 64]);

/// The registers while the CPU has others.
pub struct Area(Box<[Line]>);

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
        let size = layout().map_or(LEAST_SIZE, Layout::size);
        let mut lines = vec![Line([0; 64]); size.div_ceil(64)].into_boxed_slice();
        lines[0] = FRESH.0[0];
        Area(lines)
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
        let to = self.0.as_mut_ptr();
        // SAFETY: the area is as large and aligned as the CPU asks.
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

/// Has the CPU load the registers of a new program.
pub fn reset() {
    // SAFETY: the header names no registers, so the CPU reads no others.
    unsafe { load(FRESH.0.as_ptr()) };
}

/// # Safety
///
/// There is an image at `from` that the CPU takes, with the registers that
/// its header names.
unsafe fn load(from: *const Line) {
    // SAFETY: the caller's. The kernel does not use these registers.
    unsafe {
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
    let has_xsave = cpu::feature_ecx() & CPUID_XSAVE != 0;
    // SAFETY: this only lets programs use more instructions.
    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 = (cr0 | CR0_MP) & !(CR0_EM | CR0_TS);
        asm!("mov cr0, {}", in(reg) cr0, options(nostack, preserves_flags));
        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4 |= CR4_OSFXSR | CR4_OSXMMEXCPT;
        if has_xsave {
            cr4 |= CR4_OSXSAVE;
        }
        asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
    }
    if !has_xsave {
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
