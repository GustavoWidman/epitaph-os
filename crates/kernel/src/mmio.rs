//! Reads and writes of device registers.
//!
//! A hypervisor that emulates a device sees an access as a fault. On
//! aarch64 the fault says which register and size it was only for a load or
//! store of one general-purpose register without writeback; KVM and Apple's
//! hypervisor refuse the rest. A volatile access promises no such
//! instruction, so the ones here are spelled out.

use core::arch::asm;

mod sealed {
    pub trait Sealed {}
}

/// What one access to a device moves.
pub trait Register: Copy + sealed::Sealed {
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
