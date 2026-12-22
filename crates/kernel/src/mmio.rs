//! Reads and writes of device registers.
//!
//! A hypervisor that emulates a device sees an access as a fault. On
//! aarch64 the fault says which register and size it was only for a load or
//! store of one general-purpose register without writeback; KVM and Apple's
//! hypervisor refuse the rest. A volatile access promises no such
//! instruction, so the ones here are spelled out.

use core::arch::asm;

use crate::{
    arch::{CurrentArch, Platform},
    mm::{paging::map_mmio, PhysAddr},
};

mod sealed {
    pub trait Sealed {}
}

/// What one access to a device moves.
pub trait Register: Copy + sealed::Sealed {
    /// What a read gives where no device answers.
    const NOTHING: Self;

    /// # Safety
    ///
    /// As for [`read`].
    unsafe fn read(address: usize) -> Self;

    /// # Safety
    ///
    /// As for [`write`].
    unsafe fn write(address: usize, value: Self);
}

macro_rules! register {
    ($type:ty, $class:ident, $load:literal, $store:literal) => {
        impl sealed::Sealed for $type {}

        impl Register for $type {
            const NOTHING: Self = <$type>::MAX;

            #[inline(always)]
            unsafe fn read(address: usize) -> Self {
                let value;
                unsafe {
                    asm!(
                        $load,
                        value = out($class) value,
                        address = in(reg) address,
                        options(nostack, preserves_flags)
                    );
                }
                value
            }

            #[inline(always)]
            unsafe fn write(address: usize, value: Self) {
                unsafe {
                    asm!(
                        $store,
                        value = in($class) value,
                        address = in(reg) address,
                        options(nostack, preserves_flags)
                    );
                }
            }
        }
    };
}

#[cfg(target_arch = "aarch64")]
mod instructions {
    use super::*;

    register!(
        u8,
        reg,
        "ldrb {value:w}, [{address}]",
        "strb {value:w}, [{address}]"
    );
    register!(
        u16,
        reg,
        "ldrh {value:w}, [{address}]",
        "strh {value:w}, [{address}]"
    );
    register!(
        u32,
        reg,
        "ldr {value:w}, [{address}]",
        "str {value:w}, [{address}]"
    );
    register!(
        u64,
        reg,
        "ldr {value:x}, [{address}]",
        "str {value:x}, [{address}]"
    );
}

#[cfg(target_arch = "x86_64")]
mod instructions {
    use super::*;

    register!(
        u8,
        reg_byte,
        "mov {value}, [{address}]",
        "mov [{address}], {value}"
    );
    register!(
        u16,
        reg,
        "mov {value:x}, [{address}]",
        "mov [{address}], {value:x}"
    );
    register!(
        u32,
        reg,
        "mov {value:e}, [{address}]",
        "mov [{address}], {value:e}"
    );
    register!(
        u64,
        reg,
        "mov {value:r}, [{address}]",
        "mov [{address}], {value:r}"
    );
}

/// A range of a device's registers. An access stays inside, so the driver that
/// makes it needs no `unsafe` code. What a device does on a write is up to the
/// driver all the same: it reaches whatever memory it is told to.
#[derive(Clone, Debug)]
pub struct Registers {
    start: usize,
    len: usize,
}

impl Registers {
    /// Maps the `len` bytes of registers at `phys`, for good.
    ///
    /// # Safety
    ///
    /// There is no memory of the kernel's, but a device or nothing.
    pub unsafe fn map(phys: PhysAddr, len: usize) -> Result<Registers, &'static str> {
        let start = map_mmio(phys, len).map_err(|_| "cannot map the registers")?;
        Ok(Registers {
            start: start.as_u64() as usize,
            len,
        })
    }

    /// Memory in place of the registers of a device that a test plays.
    #[cfg(feature = "ktest")]
    pub fn simulated(memory: &'static crate::dma::Shared) -> Registers {
        Registers {
            start: PhysAddr::new(memory.address(0)).to_virt().as_u64() as usize,
            len: memory.len(),
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// The `len` bytes at `offset`, which may be what the device says.
    pub fn window(&self, offset: usize, len: usize) -> Result<Registers, &'static str> {
        match offset.checked_add(len) {
            Some(end) if end <= self.len => Ok(Registers {
                start: self.start + offset,
                len,
            }),
            _ => Err("registers past the end of their range"),
        }
    }

    /// Reads the register at `offset`. What the device wrote to memory before
    /// it answered is there for the reads that follow.
    #[inline]
    pub fn read<T: Register>(&self, offset: usize) -> T {
        let Some(address) = self.address::<T>(offset) else {
            return T::NOTHING;
        };
        // SAFETY: the register lies in the range, which is mapped and has no
        // memory of the kernel's.
        let value = unsafe { read(address) };
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        value
    }

    /// Writes `value` to the register at `offset`. The device sees what was
    /// written to memory before.
    #[inline]
    pub fn write<T: Register>(&self, offset: usize, value: T) {
        if let Some(address) = self.address::<T>(offset) {
            CurrentArch::io_barrier();
            // SAFETY: as in `read`.
            unsafe { write(address, value) }
        }
    }

    /// Where the register at `offset` is, unless that is no place for one,
    /// which leads nowhere as for a device that is gone.
    #[inline]
    fn address<T: Register>(&self, offset: usize) -> Option<usize> {
        let size = size_of::<T>();
        let is_inside =
            offset.is_multiple_of(size) && offset < self.len && self.len - offset >= size;
        debug_assert!(is_inside, "no register at {offset:#x} of {:#x}", self.len);
        is_inside.then(|| self.start + offset)
    }
}

/// Reads the register at `address`.
///
/// # Safety
///
/// `address` is that of a device register of this size, or of memory no
/// Rust reference covers, and it is mapped.
#[inline(always)]
pub unsafe fn read<T: Register>(address: usize) -> T {
    unsafe { T::read(address) }
}

/// Writes `value` to the register at `address`.
///
/// # Safety
///
/// As for [`read`], and what the device does on the write is sound.
#[inline(always)]
pub unsafe fn write<T: Register>(address: usize, value: T) {
    unsafe { T::write(address, value) }
}
