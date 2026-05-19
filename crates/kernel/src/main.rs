#![no_std]
#![no_main]

use kernel as _;

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(include_str!("asm/x86_64_entry.asm"));
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(include_str!("asm/aarch64_entry.S"));
